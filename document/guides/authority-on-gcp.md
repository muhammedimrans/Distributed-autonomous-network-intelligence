# Zero Protocol — GCP Authority-Stack (PG-5) Installation Runbook

**Status:** Deployment runbook only. Read-only research against current `HEAD`. No source code, architecture, ADRs, wire formats, cryptography, B′, or CI/CD were changed to produce this document.

**Scope:** stand up **Admin DA + Trust Anchor #1 + Trust Anchor #2** as separate OS processes on one GCP VM (control plane), with a Hetzner-hosted relay fleet (Guard/Mix/Exit) connecting to it.

**Method:** every command below was verified against `src/main.rs`, `src/dirauth/dev_pg5_process.rs`, `src/dirauth/dev_pg5_service.rs`, `src/dirauth/dev_pg5_config.rs`, `src/dirauth/trust.rs`, `src/node_install.rs`, `src/directory.rs`, `Cargo.toml`, and the repository's own real, multi-process integration tests (`tests/pg5_multiprocess_dev_test.rs`, `tests/pg5_v3_node_environment_test.rs`, `tests/pg5_v3_real_traffic_test.rs`) — which spawn the actual `zero` binary as separate OS processes and are the only place in this codebase where this exact topology has been proven to work end-to-end.

**A correction this runbook depends on:** `document/AUTHORITATIVE_NODE_INSTALLATION_AND_OPERATIONS.md` Part 13 states "*there is no standalone runnable admin-DA or trust-anchor service binary... no CLI subcommand calls them*." That statement is **stale** — it was written before commit `cb90334` ("P0 runnable PG-5 Admin DA + Trust Anchor OS processes", same day, ~3.5 hours later) added exactly the `zero admin-da start` / `zero trust-anchor start` subcommands this runbook uses, and Part 13 was never corrected afterward. This runbook is grounded in `src/main.rs` and the real process-spawning tests instead, not in that stale doc section.

**⚠️ THIS RUNBOOK IS NOW PARTIALLY STALE (as of ADR 0034, 2026-09-13):** the worked example below builds with `--features dev-fixtures` and binds `submission_bind = "0.0.0.0:8091"` with **no admission control beyond a relay's self-signature** — exactly the exposure ADR 0034 (`document/decisions/0034-authenticated-relay-descriptor-publication.md`) closes. A build with `--features authority-live` (new; see `start_zero.md` §27) now **refuses to start** with a non-loopback `submission_bind` unless `require_relay_admission = true` and a `relay_admission_path` roster is provisioned. Before repeating this runbook's deployment steps on a real network-reachable host: (1) build with `--features authority-live` instead of `--features dev-fixtures`, (2) add `require_relay_admission = true` and `relay_admission_path = "..."` to the Admin DA config, (3) run `zero relay-admission admit --fingerprint <relay-fp>` for each relay before it can submit, (4) pass `--token <admission-token>` to each relay's `submit-descriptor` command. Everything else below (topology, ports, key generation, roster shape) is unchanged and still accurate.

---

## 0. Executive summary — what this stack actually is today

**PG-5 (Admin DA + Trust Anchor split-trust consensus) is a real, working, cryptographically sound `DEV_TEST_ONLY` harness — not a production directory authority.** Every process, every config field, and every wire message in this runbook is gated behind the `dev-fixtures` Cargo feature and every log line the processes print is prefixed `DEV_TEST_ONLY`. Concretely, and load-bearing for how you should think about this deployment:

- Authority private keys are written to disk as **plaintext TOML** — no encryption at rest, no passphrase, no KMS/HSM integration anywhere in this code path (§3).
- HTTP endpoints have **no authentication** — no API key, no mTLS, no IP allowlist (§9/§4).
- There is **no TLS** anywhere in this stack — plain HTTP only (§4/§5).
- Trust Anchor state is **entirely in-memory** — a restart loses all held validation state and must re-round from scratch (§10).
- There are **no health/status/metrics HTTP endpoints** (§9).
- There is **no systemd unit template** for these roles anywhere in this repository — `node_install.rs`'s systemd generation is hard-restricted to `Guard`/`Mix`/`Exit` only (§8).

None of this is a defect in this runbook — it is an accurate description of `zero_features/AUTHORITY_AND_CONSENSUS.md`'s own stated position: *"a real, cryptographically sound, tested dev/test harness exists... but no production deployment path or production key-custody decision exists in this codebase today."* Treat this GCP deployment exactly as that: a real, working test/staging topology, not a production authority.

---

## 1. Current authority implementation — what exists today

| Item | Finding |
|---|---|
| `zero admin-da` CLI | Real, `main.rs:311-393`. Subcommands: `keygen`, `start`. Gated `#[cfg(feature = "dev-fixtures")]`. |
| `zero trust-anchor` CLI | Real, `main.rs:395-651`. Subcommands: `keygen`, `run-once`, `start`, `partial-sign`, `merge-once`, `merge-start`. Same gate. |
| Admin DA implementation | `src/dirauth/dev_pg5_process.rs` (`run_admin_da_process`, `:638-760`) + `src/dirauth/dev_admin_da.rs` (submission/state logic) + `src/dirauth/dev_pg5_service.rs` (submission-server HTTP). |
| Trust Anchor implementation | `src/dirauth/dev_pg5_process.rs` (`run_trust_anchor_process`/`run_trust_anchor_once`/partial-sign/merge functions, `:1089-1669`) + `src/dirauth/dev_trust_anchor.rs` (validation logic). |
| PG-5 config | Two structs, both in `dev_pg5_process.rs`: `AdminDaConfig` (`:326-355`), `TrustAnchorConfig` (`:426-480`). Both TOML, loaded via `toml::from_str`. |
| Authority roster config | Inline `Vec<TrustedAuthority>` fields (`admin_roster`, `trust_roster`) embedded directly in the same config TOML — **not** a separate roster file for these processes. |
| Key loading | `DevKeyMaterial::load(path, expected_role)` (`dev_pg5_process.rs:262-285`) — plaintext TOML file, path given by the config's `key_path`/`signer_key_paths` fields. |
| State/persistence | Admin DA: partial (`state_dir/admin_durable_state.json`, JSON). Trust Anchor: **none** — in-memory only. See §10. |
| Consensus publication | Trust Anchor's `start_publication_server` serves `GET /api/v1/consensus` (`dev_pg5_service.rs:382-406`). |
| Relay submission | `POST /submit` on the Admin DA's `submission_bind` listener (`dev_pg5_service.rs:194-215`). |
| Directory/publication server | Same process as the Trust Anchor (or the merge process) — there is no separate "directory server" binary. |
| HTTP/TCP listeners | Hand-rolled raw `tokio::net::TcpListener` + manual HTTP/1.1 parsing — **no axum/hyper**, no framework. |
| Authentication | **None**, on any of the five HTTP routes this stack serves. |
| Health endpoints | **None exist.** |
| Logging | `eprintln!`/`println!` only, no structured logs, no `RUST_LOG`/`tracing` support. |
| Shutdown/restart | `tokio::signal::ctrl_c()` (SIGINT) only — **no SIGTERM handler**. `.abort()`-based, not a graceful drain. |
| CLI arguments | Documented exhaustively in §2/§7 below. |
| Environment variables | `ZERO_DEV_DIRAUTH`, `ZERO_KEY_PASSPHRASE`, `HOME` are relevant elsewhere in the stack, but **none of them are read by the admin-da/trust-anchor processes themselves** — all their paths/ports come from the TOML config file. See §2. |

---

## 2. Exact configuration

### Admin DA — `AdminDaConfig` (TOML file, path given to `--config`)

```toml
authority_id = "admin-da-01"
key_path = "/opt/zero/authority/keys/admin-da-01.key.toml"
admin_k = 1
submission_bind = "0.0.0.0:8091"
vote_export_bind = "0.0.0.0:8092"
measurement_export_bind = "127.0.0.1:8093"   # default "127.0.0.1:0" if omitted
probe_fingerprints = []                       # default []
probe_interval_secs = 60                      # default 60
state_dir = "/opt/zero/authority/state/admin-da-01"

[[admin_roster]]
key_id = "admin-da-01"
ml_dsa65_pk_hex = "<hex ML-DSA-65 verifying key>"
ed25519_pk_hex = "<hex Ed25519 verifying key>"
revoked = false
```

| Field | Meaning | Default |
|---|---|---|
| `authority_id` | Must be a `key_id` present in `admin_roster` | — required |
| `key_path` | Path to this authority's own `DevKeyMaterial` TOML (§3) | — required |
| `admin_roster` | `Vec<TrustedAuthority>` — the Admin-DA pool's public-key roster, inline | — required, non-empty, ≤5 members |
| `admin_k` | Threshold — **must equal `n/2 + 1`** for `n = admin_roster.len()` (ADR 0005's formula) | — required; e.g. n=1→k=1 |
| `submission_bind` | Bind address for `POST /submit` | — required |
| `vote_export_bind` | Bind address for `GET /vote?period=N` | — required |
| `measurement_export_bind` | Bind address for `GET /measurements?period=N` | `"127.0.0.1:0"` (ephemeral) |
| `probe_fingerprints` | Relay fingerprints to background-probe every `probe_interval_secs` | `[]` |
| `probe_interval_secs` | Probe loop interval | `60` |
| `state_dir` | Directory for `admin_durable_state.json` | — required |

For a single-Admin-DA deployment: `admin_roster` has exactly one entry (this Admin DA's own public keys), `admin_k = 1` (`floor(1/2)+1 = 1`).

### Trust Anchor #1 and #2 — `TrustAnchorConfig` (TOML file)

```toml
authority_id = "trust-anchor-01"
signer_key_paths = ["/opt/zero/authority/keys/trust-anchor-01.key.toml"]
admin_k = 1
trust_k = 2
admin_vote_endpoints = ["http://127.0.0.1:8092/vote"]
admin_measurement_endpoints = []              # default []
publication_bind = "127.0.0.1:0"              # unused in partial-sign mode; see below
partial_signing = true
partial_signing_bind = "0.0.0.0:8094"         # TA1; TA2 uses a different port
partial_endpoints = []                        # empty for a partial-signer; non-empty for the merger
state_dir = "/opt/zero/authority/state/trust-anchor-01"

[[admin_roster]]
key_id = "admin-da-01"
ml_dsa65_pk_hex = "<hex, same as Admin DA's own roster entry>"
ed25519_pk_hex = "<hex>"
revoked = false

[[trust_roster]]
key_id = "trust-anchor-01"
ml_dsa65_pk_hex = "<hex>"
ed25519_pk_hex = "<hex>"
revoked = false

[[trust_roster]]
key_id = "trust-anchor-02"
ml_dsa65_pk_hex = "<hex>"
ed25519_pk_hex = "<hex>"
revoked = false
```

| Field | Meaning | Default |
|---|---|---|
| `authority_id` | Must be a `key_id` present in `trust_roster` | — required |
| `signer_key_paths` | This process's own signing key file(s). **Exactly 1** if `partial_signing = true`; **≥ `trust_k`** if `partial_signing = false` | — required |
| `admin_roster`/`admin_k` | The Admin-DA pool's roster/threshold — identical content to the Admin DA's own config | — required |
| `trust_roster`/`trust_k` | The Trust-Anchor pool's roster/threshold — **`trust_k` must equal `n/2+1`** for `n = trust_roster.len()`. For 2 Trust Anchors: `n=2`, `trust_k=2` | — required |
| `admin_vote_endpoints` | `http://<admin-da-host>:<vote_export_bind-port>/vote` | — required |
| `admin_measurement_endpoints` | Same pattern for `/measurements`, if using probing | `[]` |
| `publication_bind` | Where this process serves `GET /api/v1/consensus` | — required (but not meaningfully used by a pure partial-signer, see below) |
| `partial_signing` | `true` for TA1/TA2 individually; see §How TA1/TA2 stay independent below | `false` |
| `partial_signing_bind` | Where this process serves `GET /partial?period=N` (only relevant if `partial_signing=true`) | `"127.0.0.1:0"` |
| `partial_endpoints` | List of `http://host:port/partial` URLs to fetch and merge (only relevant to a **merger**, not a plain partial-signer) | `[]` |
| `state_dir` | State directory — **Trust Anchor writes nothing here today**, see §10 | — required |

### How TA1 and TA2 remain independent — the actual, empirically-proven pattern

`trust_k = 2` for `n = 2` means **both** Trust Anchors' signatures are required — there is no way to reach threshold with only one. This codebase's own real 7-process test (`tests/pg5_v3_real_traffic_test.rs:352-441`) proves the *only* topology that gives TA1 and TA2 genuinely separate keys and separate processes requires a **third** Trust-Anchor-role process to do the merging:

```
Process: trust-anchor-01  (partial-sign)   — own key only, serves GET /partial on its own port
Process: trust-anchor-02  (partial-sign)   — own key only, serves GET /partial on its own port
Process: trust-anchor-01  (merge-start)    — REUSES TA1's own key file, additionally configured
                                              with partial_endpoints = [TA1's /partial, TA2's /partial],
                                              and a real publication_bind — this is the one that
                                              actually serves GET /api/v1/consensus to relays/clients
```

This is **four** processes total on your VM (Admin DA + TA1-partial-sign + TA2-partial-sign + merge-start), not three, if you want genuine per-authority key separation matching PG-5's actual design intent. The merge-start process's `signer_key_paths` in the proven test config is literally `ta1.key.toml` again (`tests/pg5_v3_real_traffic_test.rs:416`) — i.e., in this codebase's own precedent, the merger is TA1 wearing a second hat, not a fifth independent identity. **`partial_signing = true` requires exactly one signer key path even for the merger** — this is a real constraint in `TrustAnchorConfig::validate()` (`dev_pg5_process.rs:543-551`), not a runbook simplification.

**If your goal is literally 3 processes** (Admin DA + TA1 + TA2, nothing else) and you are willing to accept that key independence is weaker: run **one** Trust Anchor process with `partial_signing = false` and `signer_key_paths = [ta1_key_path, ta2_key_path]` (both files, loaded by the same process) — this signs with both keys locally and publishes directly, satisfying `trust_k=2` in a single process. **This does not give you two independent Trust Anchor processes** — it gives you one process holding both private keys, which defeats the "must remain independent" property you asked about. This runbook does not recommend this shape for anything beyond a quick connectivity smoke test.

**Recommendation for this deployment: the 4-process partial-signing model.** It is the only one this codebase's own tests prove correct, and it is the only one that gives TA1 and TA2 genuinely separate keys, separate state directories, and separate failure domains, as your prompt asked for.

---

## 3. Authority key security

| Question | Finding |
|---|---|
| How are keys generated? | `zero admin-da keygen --out <path> --key-id <id> [--index N]` / `zero trust-anchor keygen --out <path> --key-id <id> [--index N]` (identical implementation, `dev_pg5_process.rs:1677-1685`). Writes **one plain-TOML file** containing `role`, `key_id`, `ml_dsa65_seed_hex` (32-byte seed, hex), `ed25519_seed_hex` (32-byte seed, hex). |
| Does current code generate them? | Yes — this is real, working code, confirmed by the process-spawning tests. |
| Encryption at rest? | **No.** `key_protect.rs` (Argon2id + XChaCha20-Poly1305, used for relay `node.toml` identity keys) is never called anywhere in `src/dirauth/` — confirmed by grep, zero matches. |
| Passphrase required? | **No.** No passphrase prompt, no `ZERO_KEY_PASSPHRASE` read, anywhere in this code path. |
| KMS/HSM supported? | **No.** Zero references to KMS/HSM in `src/dirauth/`. |
| Plaintext key files possible? | **Yes — unconditionally.** There is no protected-vs-plaintext branch at all for these keys (unlike relay `node.toml`, which at least has an opt-in protected path). |
| File permissions set by code? | **None.** No `set_permissions`/`chmod`-equivalent call anywhere in the write path — files land with whatever your process umask produces (typically `0644`, world-readable, on a default Ubuntu `umask 022`). |
| `--index N` keys | **Deterministic and PUBLIC.** These derive from `dev_admin_da_seeds(i)`/`dev_trust_anchor_seeds(i)`, fixed, well-known values baked into this repository's own source and test fixtures — anyone with a copy of this codebase can derive the identical private key for a given index. **Never use `--index` for anything beyond a fully disposable, non-internet-reachable smoke test.** |

**The project's own stated position** (`zero_features/AUTHORITY_AND_CONSENSUS.md:67-71`): *"Production headcount, key-custody policy... are repeatedly stated in code comments as governance-gated... no production deployment path or production key-custody decision exists in this codebase today."* `document/AUTHORITATIVE_NODE_INSTALLATION_AND_OPERATIONS.md:345-364`: *"PRODUCTION KEY CUSTODY = NOT IMPLEMENTED... GOVERNANCE_GATED / NOT_IMPLEMENTED — do not deploy a production `dirauth_roots.toml` without a real key-custody process, which does not exist in this repository."*

**Do NOT generate production keys for this task** — this runbook does not, and none of the commands in §7 run against real relay traffic beyond a disposable test topology.

### Safest practical local-file approach supported by current code, for a test deployment

Since encryption-at-rest genuinely does not exist for these keys, the safest available mitigation is **entirely at the OS/filesystem layer, not the application layer**:

1. Generate keys with `keygen` **without** `--index` (uses `OsRng`, genuinely random, not a well-known fixture value).
2. Store the `.key.toml` files in a directory owned by a dedicated, unprivileged `zero-authority` service user, mode `0700` on the directory and `0600` on each key file (set manually — the code will not do this for you, per §3 above).
3. Use GCP Persistent Disk encryption (on by default for GCE disks; **Currently Implemented** at the infrastructure layer, not the application layer — see §11) as the actual encryption-at-rest boundary, since the application provides none.
4. Never expose `key_path`/`signer_key_paths` files, or the directories containing them, via any of this stack's own HTTP endpoints (none of them do today, but this is a discipline point for anyone extending the code).
5. Treat every key file as equivalent in sensitivity to an unencrypted SSH private key — restrict SSH access to the VM itself as the primary control (§11), since the files themselves carry no independent protection.

**There is no CLI helper to export a `TrustedAuthority` (public-key) roster entry from a `keygen`-produced key file.** Deriving the public-key hex values for `admin_roster`/`trust_roster` from a real, `OsRng`-generated key is a genuine current gap — this repository has no `zero admin-da show-pubkey` or equivalent subcommand. For this test deployment, the pragmatic path is: use `--index`-derived deterministic keys (whose public keys are already known/computable from the repository's own fixture-seed derivation, since they're not secret anyway) to build a working, fully-scripted first deployment, and treat swapping in genuinely-random (`OsRng`) keys with a hand-derived roster as a follow-up once you need this topology to hold any value worth protecting. This is stated as a **current limitation**, not worked around.

---

## 4. GCP firewall

| Port | Purpose | Protocol | Source | Destination | Public internet? | Notes |
|---|---|---|---|---|---|---|
| `8091` | Admin DA — `POST /submit` (relay descriptor submission) | TCP/HTTP (no TLS) | Hetzner relay IPs only | GCP VM | **No** — restrict to Hetzner egress IP range | Every relay needs to reach this once at startup (and on descriptor changes) |
| `8092` | Admin DA — `GET /vote?period=N` | TCP/HTTP (no TLS) | Trust Anchor processes only (localhost, if colocated on the same VM) | GCP VM (or localhost) | **No** | If TA1/TA2/merger are on the same VM as Admin DA, bind this to `127.0.0.1` and skip the firewall rule entirely |
| `8093` (or ephemeral) | Admin DA — `GET /measurements?period=N` | TCP/HTTP (no TLS) | Trust Anchor processes only | GCP VM (or localhost) | **No** | Same colocation note as above |
| `8094` (TA1 partial) | TA1 — `GET /partial?period=N` | TCP/HTTP (no TLS) | The merge-start process only | GCP VM (or localhost) | **No** | Colocated on one VM → localhost-only, no firewall rule needed |
| `8095` (TA2 partial) | TA2 — `GET /partial?period=N` | TCP/HTTP (no TLS) | The merge-start process only | GCP VM (or localhost) | **No** | Same |
| `8096` (merger publication) | Merge process — `GET /api/v1/consensus` | TCP/HTTP (no TLS) | **Hetzner relay IPs + any client** that needs to fetch consensus | GCP VM | **Yes, but scope it** — see below | This is the one port the outside world actually needs |
| `22` | SSH | TCP | Your admin IP(s) only | GCP VM | **No** — restrict to known IPs | Standard hardening, see §11 |

**Do not invent ports beyond these** — every port above corresponds to a `_bind` config field or a well-known Guard/Mix/Exit-independent authority endpoint traced in §1/§2; nothing else is opened by this stack.

**Since all four authority processes run on one VM in this deployment**, the internal ports (`8092`–`8095`, Admin DA↔Trust-Anchor and TA↔merger traffic) should be bound to `127.0.0.1` in each process's config, and **no GCP firewall rule is needed for them at all** — only `8091` (relay submission) and `8096` (consensus publication) need to cross the network boundary to Hetzner.

Exact `gcloud` firewall rules for the two boundary-crossing ports (replace `HETZNER_CIDR` with your actual Hetzner fleet's IP range/individual IPs, and `ADMIN_CIDR` with your own IP for SSH):

```bash
gcloud compute firewall-rules create zero-admin-da-submit \
  --network=default \
  --direction=INGRESS \
  --action=ALLOW \
  --rules=tcp:8091 \
  --source-ranges=HETZNER_CIDR \
  --target-tags=zero-authority

gcloud compute firewall-rules create zero-trust-anchor-publication \
  --network=default \
  --direction=INGRESS \
  --action=ALLOW \
  --rules=tcp:8096 \
  --source-ranges=HETZNER_CIDR \
  --target-tags=zero-authority

gcloud compute firewall-rules create zero-authority-ssh \
  --network=default \
  --direction=INGRESS \
  --action=ALLOW \
  --rules=tcp:22 \
  --source-ranges=ADMIN_CIDR \
  --target-tags=zero-authority
```

If clients (not just relays) also need to fetch consensus directly from this VM (rather than via a relay-provided copy), the `zero-trust-anchor-publication` rule's `--source-ranges` needs to include those client IP ranges too, or be opened to `0.0.0.0/0` if clients are arbitrary/unknown — do this deliberately, not by default, since there is no authentication on this endpoint (§9) and no rate limiting beyond what §1's submission-server has for `/submit` specifically (the consensus-fetch endpoint itself has no request-size or rate limiting either — read-only GETs, but still worth being deliberate about exposure).

---

## 5. Hetzner connection

| Question | Finding |
|---|---|
| Directory URL | `--dir http://<merger-public-ip>:8096` (or your chosen merger publication port) |
| Authority/publication endpoint | `GET {dir_url}/api/v1/consensus` — traced exactly to `DirectoryClient::fetch_nodes()` (`directory.rs:448-451`) |
| Bootstrap requirements | None beyond reachability of `--dir`'s host:port — no separate bootstrap/seed-node protocol in this stack |
| DNS requirements | None required — an IP:port works fine; DNS is a convenience, not a requirement of the code |
| TLS requirements | **None supported** — `--dir` must be `http://`, not `https://` (nothing on the server side terminates TLS; an `https://` URL will simply fail to connect) |
| Certificates | Not applicable — no TLS |
| Authentication | **None** — any host that can reach the port gets the consensus document |
| Consensus fetch URL | `GET http://<merger-ip>:8096/api/v1/consensus` |
| How Guard/Mix/Exit connect | `zero node <bind_addr> <level> --type <role> --dir http://<merger-ip>:8096` |
| How Client connects | `zero client <level> --dir http://<merger-ip>:8096` |
| How a relay submits its descriptor | `zero node submit-descriptor --admin-da http://<admin-da-public-ip>:8091/submit` (must be run once after `zero node install`, and again whenever the descriptor changes materially) |

No separate "directory server" binary exists — whichever process is currently serving `GET /api/v1/consensus` (the merger, in the 4-process model from §2) **is** the directory endpoint Hetzner relays and clients point `--dir` at.

---

## 6. Single-GCP-VM topology

```
GCP VM (control plane) — tag: zero-authority
  │
  ├── Admin DA            (zero admin-da start)
  │     submission_bind        = 0.0.0.0:8091   ← reachable from Hetzner (relay submit-descriptor)
  │     vote_export_bind       = 127.0.0.1:8092 ← local only (TA1/TA2/merger fetch votes)
  │     measurement_export_bind = 127.0.0.1:8093 ← local only
  │
  ├── Trust Anchor #1     (zero trust-anchor partial-sign)
  │     partial_signing_bind  = 127.0.0.1:8094  ← local only (merger fetches TA1's partial sig)
  │     signer_key_paths      = [ta1.key.toml]  ← TA1's own key ONLY
  │     admin_vote_endpoints  = [http://127.0.0.1:8092/vote]
  │
  ├── Trust Anchor #2     (zero trust-anchor partial-sign)
  │     partial_signing_bind  = 127.0.0.1:8095  ← local only (merger fetches TA2's partial sig)
  │     signer_key_paths      = [ta2.key.toml]  ← TA2's own key ONLY
  │     admin_vote_endpoints  = [http://127.0.0.1:8092/vote]
  │
  └── Merger              (zero trust-anchor merge-start)
        signer_key_paths      = [ta1.key.toml]  ← reuses TA1's key (this codebase's own pattern)
        partial_endpoints     = [http://127.0.0.1:8094/partial, http://127.0.0.1:8095/partial]
        publication_bind      = 0.0.0.0:8096    ← reachable from Hetzner + clients (GET /api/v1/consensus)

Hetzner (relay fleet)
  ├── Guard  — zero node <addr> <level> --type guard --dir http://<gcp-ip>:8096
  │            zero node submit-descriptor --admin-da http://<gcp-ip>:8091/submit
  ├── Mix1   — same shape, --type mix
  ├── Mix2   — same shape, --type mix
  └── Exit   — same shape, --type exit
```

**Every connection, explained:**
- Relay → Admin DA `:8091` (`POST /submit`): one-time (or on-change) descriptor registration. Must cross the GCP↔Hetzner network boundary — firewalled to Hetzner IPs only.
- Trust Anchor #1/#2 → Admin DA `:8092` (`GET /vote`): each TA independently fetches the Admin DA's vote to independently re-derive and validate before signing. Localhost-only if colocated.
- Merger → TA1 `:8094` / TA2 `:8095` (`GET /partial`): fetches both partial signatures to combine into the `trust_k=2` threshold. Localhost-only if colocated.
- Relay/Client → Merger `:8096` (`GET /api/v1/consensus`): the actual directory fetch every Guard/Mix/Exit/client performs on startup and periodically thereafter. Must cross the network boundary — this is the one authority-facing port genuinely public-facing (scoped to Hetzner + any client population, per §4).

---

## 7. Installation runbook

### 7.1 Create Ubuntu VM

```bash
gcloud compute instances create zero-authority-vm \
  --zone=us-central1-a \
  --machine-type=e2-medium \
  --image-family=ubuntu-2404-lts-amd64 \
  --image-project=ubuntu-os-cloud \
  --tags=zero-authority \
  --boot-disk-size=30GB
```

### 7.2 Install dependencies

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake pkg-config curl git
```
(`build-essential` + `cmake` are required by the `aws-lc-sys`/`ring` transitive TLS dependencies pulled in via `rustls`/`reqwest` — confirmed in `Cargo.lock`. No `libssl-dev`, no protobuf compiler, no libclang are required — this codebase has no `openssl-sys`/`prost`/`bindgen` dependency.)

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
rustup default stable
```
(No `rust-toolchain.toml` pins a version in this repo — it floats to whatever `stable` resolves to, verified working at Rust 1.98.0 in this project's own CI comments.)

### 7.3 Install Zero binary

```bash
git clone https://github.com/<your-org>/Distributed-autonomous-network-intelligence.git
cd Distributed-autonomous-network-intelligence
cargo build --release --bin zero --features dev-fixtures
sudo cp target/release/zero /usr/local/bin/zero
zero admin-da --help 2>&1 | head -1   # sanity check the subcommand exists and is enabled
```
**`--features dev-fixtures` is not optional** — without it, `admin-da`/`trust-anchor` subcommands exist at the arg-parser level but immediately print `"admin-da requires a build with --features dev-fixtures (development/testnet only — never available in a production build)"` and exit 1.

### 7.4 Create service user

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin zero-authority
```

### 7.5 Create directories

```bash
sudo mkdir -p /opt/zero/authority/{keys,config,state,logs}
sudo mkdir -p /opt/zero/authority/state/{admin-da-01,trust-anchor-01,trust-anchor-02,merge}
sudo chown -R zero-authority:zero-authority /opt/zero/authority
sudo chmod 700 /opt/zero/authority/keys
```

### 7.6 Generate authority keys

```bash
sudo -u zero-authority zero admin-da keygen \
  --out /opt/zero/authority/keys/admin-da-01.key.toml \
  --key-id admin-da-01

sudo -u zero-authority zero trust-anchor keygen \
  --out /opt/zero/authority/keys/trust-anchor-01.key.toml \
  --key-id trust-anchor-01

sudo -u zero-authority zero trust-anchor keygen \
  --out /opt/zero/authority/keys/trust-anchor-02.key.toml \
  --key-id trust-anchor-02

sudo chmod 600 /opt/zero/authority/keys/*.key.toml
```
(Omitting `--index` uses `OsRng` — genuinely random, not the well-known fixture seeds. Per §3, there is no CLI tool in this repo to extract the corresponding public-key hex values from these files. For a fully scripted first deployment where the roster's public keys must be known in advance to write the config files, either (a) use `--index 1`/`--index 2`/`--index 3` here instead — accepting that the resulting keys are publicly-known fixture values, appropriate only for a fully disposable smoke test — or (b) write a short one-off Rust snippet reusing `ml_dsa65_signing_key_from_seed`/the Ed25519 equivalent to expand the seeds in these files into their public keys. This runbook does not invent a CLI flag that does not exist; §12's readiness table marks this explicitly.)

### 7.7 Create Admin DA config

`/opt/zero/authority/config/admin-da.toml`:
```toml
authority_id = "admin-da-01"
key_path = "/opt/zero/authority/keys/admin-da-01.key.toml"
admin_k = 1
submission_bind = "0.0.0.0:8091"
vote_export_bind = "127.0.0.1:8092"
measurement_export_bind = "127.0.0.1:8093"
probe_fingerprints = []
probe_interval_secs = 60
state_dir = "/opt/zero/authority/state/admin-da-01"

[[admin_roster]]
key_id = "admin-da-01"
ml_dsa65_pk_hex = "<derived pubkey hex — see 7.6 note>"
ed25519_pk_hex = "<derived pubkey hex — see 7.6 note>"
revoked = false
```

### 7.8 Create Trust Anchor #1 config

`/opt/zero/authority/config/ta1.toml`:
```toml
authority_id = "trust-anchor-01"
signer_key_paths = ["/opt/zero/authority/keys/trust-anchor-01.key.toml"]
admin_k = 1
trust_k = 2
admin_vote_endpoints = ["http://127.0.0.1:8092/vote"]
admin_measurement_endpoints = []
publication_bind = "127.0.0.1:0"
partial_signing = true
partial_signing_bind = "127.0.0.1:8094"
partial_endpoints = []
state_dir = "/opt/zero/authority/state/trust-anchor-01"

[[admin_roster]]
key_id = "admin-da-01"
ml_dsa65_pk_hex = "<same as 7.7>"
ed25519_pk_hex = "<same as 7.7>"
revoked = false

[[trust_roster]]
key_id = "trust-anchor-01"
ml_dsa65_pk_hex = "<derived pubkey hex>"
ed25519_pk_hex = "<derived pubkey hex>"
revoked = false

[[trust_roster]]
key_id = "trust-anchor-02"
ml_dsa65_pk_hex = "<derived pubkey hex>"
ed25519_pk_hex = "<derived pubkey hex>"
revoked = false
```

### 7.9 Create Trust Anchor #2 config

`/opt/zero/authority/config/ta2.toml` — identical shape to 7.8, with:
```toml
authority_id = "trust-anchor-02"
signer_key_paths = ["/opt/zero/authority/keys/trust-anchor-02.key.toml"]
partial_signing_bind = "127.0.0.1:8095"
state_dir = "/opt/zero/authority/state/trust-anchor-02"
```
(same `admin_roster`/`trust_roster` content as 7.8 — every process needs the identical roster view).

### 7.9b Create the merger config

`/opt/zero/authority/config/merge.toml` — same `admin_roster`/`trust_roster`/`admin_k`/`trust_k` as 7.8/7.9, plus:
```toml
authority_id = "trust-anchor-01"
signer_key_paths = ["/opt/zero/authority/keys/trust-anchor-01.key.toml"]
admin_vote_endpoints = []
partial_signing = true
partial_signing_bind = "127.0.0.1:0"
partial_endpoints = [
  "http://127.0.0.1:8094/partial",
  "http://127.0.0.1:8095/partial",
]
publication_bind = "0.0.0.0:8096"
state_dir = "/opt/zero/authority/state/merge"
```

### 7.10 Start processes

```bash
sudo -u zero-authority zero admin-da start \
  --config /opt/zero/authority/config/admin-da.toml \
  >> /opt/zero/authority/logs/admin-da.log 2>&1 &

sleep 2   # let Admin DA's listeners come up before TAs try to fetch votes from it

sudo -u zero-authority zero trust-anchor partial-sign \
  --config /opt/zero/authority/config/ta1.toml \
  >> /opt/zero/authority/logs/ta1.log 2>&1 &

sudo -u zero-authority zero trust-anchor partial-sign \
  --config /opt/zero/authority/config/ta2.toml \
  >> /opt/zero/authority/logs/ta2.log 2>&1 &

sleep 2

sudo -u zero-authority zero trust-anchor merge-start \
  --config /opt/zero/authority/config/merge.toml \
  --interval-secs 10 \
  >> /opt/zero/authority/logs/merge.log 2>&1 &
```
(This is a foreground/nohup-style bring-up for the *first* verification pass — see §8 for why this is not yet a systemd-managed deployment.)

### 7.11 Verify processes

```bash
pgrep -af "zero admin-da"
pgrep -af "zero trust-anchor"
```
Expect 4 matching processes (1 admin-da, 2 partial-sign, 1 merge-start).

### 7.12 Verify ports

```bash
sudo ss -tlnp | grep -E ':(8091|8092|8093|8094|8095|8096)\b'
```
Expect `8091` and `8096` on `0.0.0.0`; `8092`–`8095` on `127.0.0.1`.

### 7.13 Verify consensus publication

```bash
curl -s http://127.0.0.1:8096/api/v1/consensus | head -c 500
```
Expect a JSON `ConsensusDocument` body. Check the log for confirmation:
```bash
grep "DEV_TEST_ONLY" /opt/zero/authority/logs/merge.log | tail -5
```
Expect a line like `[trust-anchor-merge:trust-anchor-01] DEV_TEST_ONLY — merged and published period=... relays=... on ...`.

### 7.14 Connect a test relay (on a Hetzner box, or locally for a smoke test)

```bash
zero node install --type guard --bind 0.0.0.0:9001
zero node submit-descriptor --admin-da http://<gcp-vm-ip>:8091/submit
```

### 7.15 Verify relay is recognized

```bash
curl -s http://<gcp-vm-ip>:8096/api/v1/consensus | grep -c "<relay fingerprint from step 7.14>"
```
Expect `1` once the merger has run at least one round since the descriptor was submitted (up to `--interval-secs` from 7.10, default the value you set — `10` in this runbook).

### 7.16 Shutdown

```bash
pkill -INT -f "zero admin-da"
pkill -INT -f "zero trust-anchor"
```
(SIGINT is the only signal this stack handles gracefully-ish — see §1/§9. `pkill` without `-INT` defaults to SIGTERM, which these processes do **not** specifically trap; they'll still terminate, just without the `"shutdown requested"` log line or the `.abort()` cleanup path.)

### 7.17 Restart

Re-run 7.10's four commands in the same order (Admin DA first, then both partial-signers, then the merger), with the same config files.

### 7.18 Verify recovery

```bash
grep "restored" /opt/zero/authority/logs/admin-da.log | tail -3
```
Expect `[admin-da:admin-da-01] DEV_TEST_ONLY — restored N accepted descriptor(s), M measurement(s) from /opt/zero/authority/state/admin-da-01` — confirming the previously-submitted relay descriptor(s) survived the restart (§10). Trust Anchor / merger processes will **not** print an equivalent line — they hold no persisted state to restore (§10) and will re-round from a cold, empty `TrustAnchorHeldState` instead.

---

## 8. Systemd

**No systemd unit files exist anywhere in this repository for `admin-da`/`trust-anchor`.** `node_install.rs`'s systemd-unit generator (`generate_systemd_unit`, `node_install.rs:288-320`) is hard-restricted to the `NodeRole` enum, which has exactly three variants: `Guard`, `Mix`, `Exit` (`node_install.rs:13-18`). `"admin-da"`/`"trust-anchor"` are not accepted values — `NodeRole::from_str("admin-da")` returns `None`. This is not a gap in this runbook; it is a gap in the current codebase.

**Proposed systemd wrapper — clearly labelled as NOT part of the current repository, offered only as a convenience for operating what you built in §7:**

`/etc/systemd/system/zero-admin-da.service` (proposed, hand-authored — not generated by any tool in this repo):
```ini
[Unit]
Description=Zero Protocol Admin DA (DEV_TEST_ONLY, PG-5)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=zero-authority
ExecStart=/usr/local/bin/zero admin-da start --config /opt/zero/authority/config/admin-da.toml
Restart=on-failure
RestartSec=5s
KillSignal=SIGINT
TimeoutStopSec=10
StandardOutput=append:/opt/zero/authority/logs/admin-da.log
StandardError=append:/opt/zero/authority/logs/admin-da.log

[Install]
WantedBy=multi-user.target
```
Note `KillSignal=SIGINT` — since this stack only traps SIGINT (§1/§9), a default systemd `KillSignal=SIGTERM` would bypass the process's own `"shutdown requested"` log line and `.abort()` path entirely (the process would still die, just without that log confirmation). Replicate the same shape for `zero-trust-anchor-1.service` (`trust-anchor partial-sign --config .../ta1.toml`), `zero-trust-anchor-2.service` (ta2.toml), and `zero-trust-anchor-merge.service` (`trust-anchor merge-start --config .../merge.toml --interval-secs 10`), each with `After=zero-admin-da.service` / `Requires=zero-admin-da.service` for the two partial-signers, and the merger additionally depending on both partial-signer units.

If you adopt this, treat it as your own operational addition, not an upstream-supported deployment mechanism — no test in this repository exercises a systemd-managed bring-up of this stack.

---

## 9. Monitoring

| Need | Current support | Exact command |
|---|---|---|
| Health | **None** — no `/health` route exists | N/A — use `curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:8096/api/v1/consensus` as a crude liveness proxy (a `200` means the merger's publication listener is up and serving *something*, not that its data is fresh or correct) |
| Logs | Plain stdout/stderr, redirected to files in §7.10 | `tail -f /opt/zero/authority/logs/{admin-da,ta1,ta2,merge}.log` |
| Process status | Standard OS tooling | `pgrep -af "zero admin-da\|zero trust-anchor"` |
| Consensus status | Fetch and inspect the published document directly | `curl -s http://127.0.0.1:8096/api/v1/consensus \| python3 -m json.tool \| head -30` |
| Publication status | Log-grep for the most recent successful round | `grep -E "published|refreshed" /opt/zero/authority/logs/merge.log \| tail -5` |
| Restart | See §7.16/§7.17, or `systemctl restart zero-admin-da zero-trust-anchor-1 zero-trust-anchor-2 zero-trust-anchor-merge` if you adopted §8's proposed units |

There is no `/metrics` (Prometheus-style) endpoint on this stack, unlike the separate relay-side `node_monitor.rs`/`metrics.rs` tier (which is unrelated to admin-da/trust-anchor and not part of this deployment).

---

## 10. Persistence — what survives restart

| Component | Survives restart? | Where | Format |
|---|---|---|---|
| Authority private keys | **Yes** | The `.key.toml` file itself (§3/§7.6) | Plaintext TOML |
| Roster (`admin_roster`/`trust_roster`) | **Yes** | Inline in each process's own config TOML | Plaintext TOML |
| Admin DA accepted descriptors + measurements | **Yes** | `<state_dir>/admin_durable_state.json`, atomic temp-file+rename write | Plain JSON |
| Trust Anchor held validation state, in-progress signatures | **No — in-memory only** | Nowhere on disk (`state_dir` is created but never written to by Trust Anchor code) | N/A |
| Published consensus document (the one currently being served) | **No — in-memory only**, held in the process's `PublicationState` | N/A | N/A |
| Merger's fetched partial signatures | **No — in-memory only**, refetched every round | N/A | N/A |

**Explicit statement, since the task requires it:** everything Trust-Anchor-side (both partial-signers and the merger) is in-memory only. A restart of any Trust Anchor role process loses all held state and simply re-rounds from scratch against whatever the Admin DA currently has (which *is* durable) — this is not data loss in the sense of losing relay registrations (those live in Admin DA's durable state), but it does mean a brief gap in published-consensus availability across a Trust Anchor restart until the next round completes.

---

## 11. Security

### CURRENTLY IMPLEMENTED (by this codebase)
- Dual-signature (ML-DSA-65 + Ed25519) verification on every vote, descriptor, and consensus document.
- Role-tagged key files (`WrongKeyRole` check) — an Admin DA key cannot be accidentally loaded as a Trust Anchor key or vice versa.
- Admin DA durable-state writes are atomic (temp-file + rename) and fail closed on a corrupt/missing state file (starts empty rather than crashing).
- Byte-identical re-derivation check before any Trust Anchor signs (independent recomputation, not blind trust of the Admin DA's vote).
- k-of-n threshold enforcement (`admin_k`/`trust_k`), computed and validated, not a free parameter.

### RECOMMENDED OPERATIONAL HARDENING (not implemented by the code — your responsibility as operator)
- **SSH restrictions**: key-only auth (`PasswordAuthentication no`), restrict source IPs via the firewall rule in §4, consider `gcloud compute ssh` with IAP tunneling instead of a public SSH port at all (removes the need for the SSH firewall rule entirely).
- **Firewall restrictions**: exactly the rules in §4 — nothing broader. In particular, do not open `8092`–`8095` to anything beyond `127.0.0.1` if all four processes stay colocated on one VM.
- **Service account**: run the VM with a minimal/no-scope service account — this stack makes no GCP API calls itself, so it needs no IAM permissions beyond what the VM's own boot/logging requires.
- **File permissions**: `chmod 600` on every `.key.toml` (§7.6), `chmod 700` on the keys directory (§7.5) — the application will not do this for you (§3).
- **Key permissions**: same as file permissions — no separate mechanism exists.
- **Disk encryption**: GCP Persistent Disk encryption is on by default for standard GCE disks — this is your actual encryption-at-rest boundary for the plaintext key files, since the application provides none (§3).
- **Backup handling**: back up `/opt/zero/authority/keys/` and `/opt/zero/authority/config/` off-VM (the roster and keys are what make this topology reconstructible) — Admin DA's `state_dir` is regenerable from relay resubmission and is lower priority.
- **Snapshot handling**: a GCP disk snapshot captures everything including plaintext keys — treat snapshots with the same access control as the live disk.
- **System updates**: standard `unattended-upgrades` for Ubuntu security patches; this stack has no update mechanism of its own beyond rebuilding and redeploying the `zero` binary.
- **Clock synchronization**: `chrony`/`systemd-timesyncd` (on by default on GCE images) — consensus periods are computed from `now_unix / 3600` (`main.rs:454-455` and elsewhere), so clock drift between Admin DA and Trust Anchors could cause period-boundary disagreements; GCE's default NTP is sufficient for this purpose.

---

## 12. Final readiness table

| Component | Current support | Exact command/config | Production ready? | Notes |
|---|---|---|---|---|
| Admin DA | Real, working, `dev-fixtures`-gated | `zero admin-da start --config <path>` (§7.10) | **No** | Plaintext keys, no auth, no TLS, no health endpoint |
| TA1 | Real, working, `dev-fixtures`-gated | `zero trust-anchor partial-sign --config <path>` (§7.10) | **No** | Same gaps; in-memory state only |
| TA2 | Real, working, `dev-fixtures`-gated | Same, second config (§7.10) | **No** | Same |
| Merger | Real, working, `dev-fixtures`-gated | `zero trust-anchor merge-start --config <path> --interval-secs N` (§7.10) | **No** | This is the process actually facing Hetzner/clients — highest exposure, same gaps |
| Consensus (aggregate/validate/sign) | Real, cryptographically sound | Internal to the above processes | **No** (maturity gate is the surrounding infra, not this logic) | The signing/validation math itself is solid; the deployment surface around it is not |
| Publication | Real | `GET /api/v1/consensus` on the merger's `publication_bind` | **No** | No TLS, no auth, no rate limiting |
| Relay registration | Real | `zero node submit-descriptor --admin-da <url>` | **No** | No auth on `/submit` beyond signature-content validation |
| Key custody | **Plaintext, no encryption, no KMS/HSM** | `zero admin-da keygen` / `zero trust-anchor keygen` | **No — explicitly, per the project's own docs** | This is the single largest gap for anything beyond disposable testing |
| Persistence | Partial (Admin DA only) | `state_dir` config field | **No** | Trust Anchor state loss on every restart is a real operational property to plan around |
| Monitoring | **None** (no health/metrics endpoints) | Log-grep and `curl` against `/api/v1/consensus` as a proxy | **No** | Build external monitoring around log files, not an API |

---

## 13. Troubleshooting

| Symptom | Likely cause | Check |
|---|---|---|
| `admin-da requires a build with --features dev-fixtures` | Binary built without the feature | Rebuild per §7.3 |
| `Usage: zero admin-da start --config <path>` | Missing `--config` flag | Re-run with the flag |
| Process exits immediately with a config error | `admin_k`/`trust_k` doesn't equal `n/2+1` for its roster, or `authority_id` isn't a member of its own roster | Re-check §2's threshold formula against your actual roster size |
| `WrongKeyRole` error | An admin-da key file was pointed at by a trust-anchor config (or vice versa) | Verify `key_path`/`signer_key_paths` point at the correctly-`role`-tagged `.key.toml` |
| Port bind failure, process exits non-zero | Another process already bound that port | `sudo ss -tlnp \| grep <port>`, pick a free one, matches this repo's own `test_admin_da_port_collision_fails_closed` behavior |
| Trust Anchor logs `round failed: ... — retrying in Ns` repeatedly | Admin DA unreachable, or `admin_vote_endpoints` URL wrong, or insufficient admin votes (`admin_k` not met) | Verify `curl http://127.0.0.1:8092/vote?period=<current>` returns data from the Admin DA directly |
| Merger never reaches `trust_k` | One partial-signer down, or `partial_endpoints` URLs wrong | Verify both `curl http://127.0.0.1:8094/partial?period=<current>` and `:8095` return `200`, not `503` |
| Relay descriptor never appears in consensus | `submit-descriptor` never run, or ran against the wrong `--admin-da` URL, or merger hasn't completed a round since submission | Re-check §7.14/§7.15; wait up to `--interval-secs` |
| `curl https://<vm-ip>:8096/...` fails | This stack has no TLS — use `http://`, not `https://` | §5 |

---

## 14. Current limitations (consolidated)

- No production key custody (plaintext keys, no KMS/HSM, no passphrase, no file permissions set by code).
- No authentication on any HTTP endpoint in this stack.
- No TLS anywhere in this stack.
- No health/status/metrics HTTP endpoints.
- No systemd unit templates for these roles (proposed units in §8 are this runbook's own addition, not upstream).
- Trust Anchor state is entirely in-memory; only Admin DA persists anything.
- No CLI tool to derive a public-key roster entry from a `keygen`-produced key file (§3/§7.6).
- No SIGTERM handling — only SIGINT is trapped.
- `document/AUTHORITATIVE_NODE_INSTALLATION_AND_OPERATIONS.md` Part 13 is stale regarding runnability — corrected by this runbook, not by the source doc itself (out of scope for this read-only task).
- This entire stack is `dev-fixtures`-gated and self-describes every log line as `DEV_TEST_ONLY` — treat accordingly.

---

**AUTHORITY DEPLOYMENT RUNBOOK COMPLETE**
**SOURCE CHANGES: NONE**
**IMPLEMENTATION CHANGES: NONE**
**READY FOR GCP PROVISIONING**
