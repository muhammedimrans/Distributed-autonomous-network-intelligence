# Zero Protocol — Authority Node Automation

**Status: STUDY / DESIGN DOCUMENT. This document describes the CURRENT, manually-operated
Authority workflow and proposes a FUTURE automation design. It does not implement any
automation. No source code, deployment scripts, CI/CD, or runtime configuration were
changed to produce this document.**

Labeling convention used throughout this document:

- **CURRENT / VERIFIED** — directly observed on the live Authority VM or relay hosts, or
  confirmed by reading the checked-in source/ADRs, during the sessions that produced this
  document.
- **PROPOSED AUTOMATION** — a design for future tooling. Not implemented. Not authorized to
  run automatically without the manual approval gates described in §19.
- **NOT YET IMPLEMENTED** — referenced by design documents (ADRs) but absent from the code
  as of this writing.
- **KNOWN GAP** — a real, currently-true limitation of the manual process, stated as a gap,
  not smoothed over.

Source of truth for this document: the repository itself (`start_zero.md`,
`document/decisions/0034-authenticated-relay-descriptor-publication.md`,
`zero_features/13-authoritative-nodes-and-pg5.md`,
`zero_features/GCP_AUTHORITY_NODE_INSTALLATION_RUNBOOK.md`) and live, read-only verification
performed against the running Authority VM (`zero-authority-test`) and the four live relay
hosts (Guard, Mix1, Mix2, Exit) during the sessions that produced this document. No separate
external runbook file was available when this document was written; where the requesting task
referenced one, this document instead relies on the repository and live-verified evidence
directly.

---

## 1. Executive Overview

### What the Authority does

The Authority is Zero Protocol's **directory authority**: the process (or, here, small
cluster of processes) responsible for deciding which relays are real, current, and admitted
to the network, and for publishing that decision as a single, signed **consensus document**
that every Guard, Mix, Exit, and client fetches and verifies before using the network.

### Why Zero Protocol has an Authority

Onion routing's entire security model depends on clients using relay keys that come from a
**verified consensus**, never from a handshake message (see `CLAUDE.md`'s "Relay key
handling" invariant). Something has to produce that consensus, and the production process
itself needs integrity guarantees — otherwise there is no root of trust. The Authority is
that production process.

### Control plane vs. data plane

- **Data plane**: the actual onion-routed traffic — Sphinx-wrapped cells flowing
  Client → Guard → Mix1 → Mix2 → Exit → destination. Guard/Mix/Exit relays carry this. The
  Authority never touches it.
- **Control plane**: the separate, periodic, much lower-volume process of relays announcing
  themselves (descriptor submission) and the network agreeing on who's real (voting,
  aggregation, publication). The Authority is exclusively control-plane.

### Why the Authority does not carry relay/user traffic

The Authority has no onion-routing role at all — it does not forward cells, hold circuit
state, or see client traffic. Its only inputs are relay descriptors (self-signed metadata
about a relay: identity keys, endpoint, role, capabilities) and its only output is the signed
consensus document. Keeping these concerns separate is what lets a compromised or buggy Admin
DA be caught by the Trust Anchor's independent re-derivation, without either process being
able to observe or affect actual traffic.

### What relay membership means

A relay is "in the network" from a client's perspective only once its descriptor has been:
1. submitted and accepted by Admin DA (passes identity/signature/freshness checks, and, under
   ADR 0034, passes the relay-admission allowlist check),
2. included in a produced vote,
3. aggregated into a candidate consensus document,
4. independently re-derived and confirmed by the Trust Anchor(s),
5. signed and published by the Merger.

Being "admitted" (on the relay-admission roster) and being "in consensus" are two different,
sequential facts — see §7 vs. §10.

### What the published consensus means

The published consensus (`GET /api/v1/consensus`, fronted by Caddy at
`https://dir.0protocol.net`) is the single signed document every relay and client actually
uses for path selection. It is valid only for its stated `valid_from`/`valid_until` window
(a **publication period**); a relay accepted by Admin DA does not appear in the network's
view of reality until the *next* period is published — see §10.

### How Authority and Guard/Mix/Exit interact

Relays interact with the Authority in exactly two ways: (1) they fetch the published
consensus over HTTPS from `dir.0protocol.net` (the normal, always-on client path — see
`src/directory.rs::fetch_nodes()`), and (2) they submit their own descriptor once (or
whenever it changes) via `submit-descriptor`. As documented in §8, (2) is **not** currently a
direct relay→Authority network path in this deployment — the Authority's submission endpoint
is loopback-only by design.

### The four Authority processes (PG-5 model)

This deployment runs the codebase's "PG-5" dev/test-derived-but-`authority-live`-built
governance-gated harness, split into four independent processes so that no single one is a
single point of failure or a single point of trust:

| Process | Responsibility |
|---|---|
| **Admin DA** | Descriptor intake (dual ML-DSA-65 + Ed25519 signature verification, freshness/replay/rate-limit checks), relay-admission enforcement (ADR 0034), capacity measurement, and vote production. |
| **TA1** (Trust Anchor 1) | Independently **re-derives** the candidate consensus from the same votes and **byte-compares** it against what it's asked to sign before producing its partial signature. Its own doc comment calls this re-derivation "the load-bearing security control of the whole PG-5 split." |
| **TA2** (Trust Anchor 2) | Same role as TA1 — a second, independent signer, so publication requires a threshold (`k = floor(n/2)+1`, currently 2-of-2 in this deployment) rather than trusting one signer. |
| **Merger** | Fetches both TAs' partial signatures, combines them at the threshold, and publishes the final signed consensus document on its `publication_bind` port. |

A compromised or buggy Admin DA alone cannot force a bad relay list into a valid, signed
consensus — the Trust Anchors' independent re-derivation would reject it (`AUTHORITY_AND_CONSENSUS.md`,
`zero_features/13-authoritative-nodes-and-pg5.md`).

**CURRENT / VERIFIED — production status caveat**: the PG-5 harness's own module comments
state "NOT production PG-5" throughout `src/dirauth/dev_*.rs`. This deployment runs it built
with the `authority-live` feature (ADR 0034's un-gating of the same pipeline for real,
non-fixture keys and non-loopback-capable binding), which is a step toward production use,
but headcount/key-custody/rate-limit governance remain undecided — this document does not
change that status.

---

## 2. Current Authority Host

**CURRENT / VERIFIED**, observed directly on the running VM:

| Field | Value |
|---|---|
| GCP project | `project-636a6b92-7c69-4ba0-b34` |
| VM name | `zero-authority-test` |
| Zone | `europe-west4-a` |
| External IP | `34.32.233.124` |
| Internal IP | `10.164.0.2` |
| Repository path | `~/Distributed-autonomous-network-intelligence` |

### Process supervision: tmux, not systemd

**CURRENT / VERIFIED**: all four Authority processes currently run as foreground processes
inside a single tmux session named `zero-authority` (one window per process), not as systemd
units. This is confirmed by `ps aux` showing the processes' parent as a `tmux new-session`
invocation, and by `tmux ls` showing `zero-authority: 5 windows`.

Windows / processes observed:

```
zero-authority (tmux session)
  ├── admin-da    ./target/release/zero admin-da start --config ~/.zero_protocol/authority/admin.toml
  ├── (ta1)       ./target/release/zero trust-anchor partial-sign --config ~/.zero_protocol/authority/ta1.toml
  ├── (ta2)       ./target/release/zero trust-anchor partial-sign --config ~/.zero_protocol/authority/ta2.toml
  └── (merger)    ./target/release/zero trust-anchor merge-start --config ~/.zero_protocol/authority/merge.toml --interval-secs 10
```

`--interval-secs 10` on the Merger is its own poll interval for checking whether it's time to
publish the next period — it is not the publication period length itself (the period length
observed live was 3 hours: `valid_from` 16:00 UTC, `valid_until` 19:00 UTC).

**KNOWN GAP**: tmux has no crash-restart, no boot-time auto-start, and no process
supervision of any kind. `start_zero.md` §28 documents a real incident where the VM rebooted
silently and took down all four processes, discovered only when an operator later checked —
they had to be started manually from the same on-disk config/keys/state. There is currently
no alerting for this condition.

**PROPOSED AUTOMATION ONLY**: migrating Authority process management to systemd (or a
container/orchestrator) is a reasonable future step, but it is **not implemented**, not
decided, and out of scope for this document to design in detail. Any such migration must
preserve the existing four-process separation (Admin DA / TA1 / TA2 / Merger) — it must not
collapse the independent-signer security property described in §1.

---

## 3. Authority Ports

**CURRENT / VERIFIED**, cross-checked against `ss -tlnp` on the live host and the checked-in
`GCP_AUTHORITY_NODE_INSTALLATION_RUNBOOK.md` port table:

| Port | Service | Bind | Externally reachable? |
|---|---|---|---|
| `8091` | Admin DA — descriptor submission (`POST /submit`) | `127.0.0.1:8091` | **No — loopback only** |
| `8092` | Admin DA — vote export | `127.0.0.1:8092` | No — loopback only |
| `8093` | Admin DA — measurement export | `127.0.0.1:8093` | No — loopback only |
| `8094` | TA1 — partial signing endpoint (fetched by Merger) | `127.0.0.1:8094` | No — loopback only |
| `8095` | TA2 — partial signing endpoint (fetched by Merger) | `127.0.0.1:8095` | No — loopback only |
| `8096` | Merger — published consensus (`GET /api/v1/consensus`) | `0.0.0.0:8096` | Yes — fronted by Caddy/TLS at `https://dir.0protocol.net`; `8096` itself should be firewalled from direct external access per the runbook, fronted only through Caddy |

### The load-bearing fact: `submission_bind = "127.0.0.1:8091"`

**This is the current, intentional, verified architecture and MUST be preserved.** Live
`ss -tlnp` on the Authority host and the live `admin.toml` both confirm Admin DA's submission
endpoint is bound to loopback only, not `0.0.0.0`. This document does **not** recommend
changing it to simplify future automation — doing so would remove ADR 0034's fail-closed
startup guard (`run_admin_da_process` refuses to start on a non-loopback bind unless
`require_relay_admission = true` **and** a roster is provisioned) and would expose an
authenticated control-plane endpoint to the public Internet, which ADR 0034 exists
specifically to prevent.

### Consequence: descriptor submission is currently local-to-Authority

Because `8091` is loopback-only, **no relay can currently submit its descriptor to Admin DA
directly over the network.** The only way a descriptor reaches Admin DA is a process that
runs *on the Authority host itself*, POSTing to its own `127.0.0.1:8091`. §8 documents the
exact, confirmed mechanism used for this in the current deployment.

---

## 4. Authority Configuration

**CURRENT / VERIFIED** configuration file paths, all under `~/.zero_protocol/authority/` on
the Authority host:

| Path | Purpose |
|---|---|
| `admin.toml` | Admin DA process config: `submission_bind`, `vote_export_bind`, `measurement_export_bind`, `state_dir`, the `authority_id`/`key_path`/`admin_k` fields, and (added by ADR 0034) `require_relay_admission` and `relay_admission_path`. Also carries the `[[admin_roster]]` entries (Admin DA's own signer identity — separate from the relay-admission roster). |
| `ta1.toml` | TA1's config: its own signing key path, `partial_signing_bind`. |
| `ta2.toml` | TA2's config: same shape as `ta1.toml`, independent key. |
| `merge.toml` | Merger's config: `partial_endpoints` (the two TAs' loopback URLs), `publication_bind`. |
| `relay_admission.toml` | The ADR-0034 relay-admission roster — see §7. Re-read from disk on every submission (not cached), so admitting or revoking a relay takes effect without restarting Admin DA. |

**Operational pitfall documented in the live troubleshooting notes**: if
`require_relay_admission`/`relay_admission_path` are appended *after* the first
`[[admin_roster]]` table header in `admin.toml`, TOML table-array parsing will silently treat
them as fields of the wrong table, and `POST /submit` will return `200` with no
`Authorization` header even though admission was meant to be required. They must be placed
**before** the first `[[admin_roster]]` header.

### State directories

**CURRENT / VERIFIED**, also under `~/.zero_protocol/authority/`:

| Path | Purpose |
|---|---|
| `state-admin/` | Admin DA's durable state — `admin_durable_state.json`, containing every **ever-accepted** descriptor (by fingerprint) and measurement history. Restored automatically on Admin DA restart ("restored N accepted descriptor(s)..." log line). Never mutated by revocation — see §10. |
| `state-ta1/` | TA1's durable state. |
| `state-ta2/` | TA2's durable state. |
| `state-merge/` | Merger's durable state — published period history, used for anti-rollback (a new period must chain from the previous one's real hash). |

This document does not invent any configuration field beyond what is listed above; anything
not listed here was not directly observed in the live `admin.toml`/`ta1.toml`/`ta2.toml`/
`merge.toml`/`relay_admission.toml` files.

---

## 5. Authority Binary

**CURRENT / VERIFIED**:

| Field | Value |
|---|---|
| Repository build path | `~/Distributed-autonomous-network-intelligence/target/release/zero` |
| Tested commit | `e0018c82dd6d6b9fc483d6105753668e3844781c` |
| Tested SHA256 | `bbd0dd493a6ec30d6549f85bb6a84da9b15a3bdbbc1c3e2ec9fa1b53ecd619e2` |

### Source → build artifact → running binary → relay-installed binary: four distinct things

These must be kept conceptually and operationally separate, because a match at one stage
does not imply a match at another:

1. **Source** — the checked-out commit in the git repository (`git rev-parse HEAD`).
2. **Build artifact** — the compiled binary at `target/release/zero` on the machine that ran
   `cargo build --release --bin zero --features authority-live`. This is what SHA256 is
   actually computed against.
3. **Running binary** — the binary a live process actually has open, verified via
   `sha256sum $(readlink -f /proc/<pid>/exe)`. A build artifact can be replaced on disk
   without the already-running process picking up the change — only the `/proc/<pid>/exe`
   check proves what's *actually executing*.
4. **Relay-installed binary** — each of Guard/Mix1/Mix2/Exit has its own independently-built
   or independently-copied `/usr/local/bin/zero`. Its SHA must be checked per-host; it is not
   implied by the Authority's own binary matching.

The current live-verified fleet state: Authority's build artifact, and all four relays'
`/usr/local/bin/zero` (both the `ExecStart` path and the resolved `/proc/<pid>/exe`), all
independently hash to `bbd0dd49...`, matching the tested commit `e0018c8`.

### Rollback backup convention

**CURRENT / VERIFIED**: before an Authority binary swap, the existing operational practice
(observed in `~/authority_rollback_backup_<UTC-timestamp>/`) is:

```
authority_rollback_backup_<UTC-timestamp>/
  bin/
    zero.old.<short-sha>       # the pre-upgrade binary, preserved
    zero.old.sha256
    zero.new.<short-sha>       # the incoming binary, staged
    zero.new.sha256
  config/
    admin.toml, ta1.toml, ta2.toml, merge.toml   # snapshot at backup time
    running_process_cmdlines.txt                  # exact cmdlines of the 4 live processes
    tmux_windows.txt                               # tmux layout at backup time
  git/
    old_head_commit.txt        # git HEAD before the change
```

This gives a complete, independently-checkable snapshot to roll back to (see §15).

**Do NOT** download arbitrary/unverified binaries as part of any future automation, and do
**not** propose automatic artifact publishing here — that is out of scope for this document
and is not part of the current process.

---

## 6. Authority Start/Stop Model

**CURRENT / VERIFIED** — the only supported start sequence today is manual, inside the
`zero-authority` tmux session, one window per process:

```bash
# Attach to the existing session (never kill it unless you mean to stop everything):
tmux attach -t zero-authority
# Detach safely without stopping anything: Ctrl-b then d

# Each process, in its own tmux window, from ~/Distributed-autonomous-network-intelligence:
./target/release/zero admin-da start --config ~/.zero_protocol/authority/admin.toml
./target/release/zero trust-anchor partial-sign --config ~/.zero_protocol/authority/ta1.toml
./target/release/zero trust-anchor partial-sign --config ~/.zero_protocol/authority/ta2.toml
./target/release/zero trust-anchor merge-start --config ~/.zero_protocol/authority/merge.toml --interval-secs 10
```

### Startup order

**CURRENT / VERIFIED** ordering observed in the live process start times (Admin DA first,
then TA1, then TA2, then Merger, each a few minutes apart in the observed session) is
consistent with the dependency graph: the Merger's `partial_endpoints` point at TA1/TA2's
`8094`/`8095`, and TA1/TA2 in turn need Admin DA's vote export (`8092`) to have something to
re-derive from. Starting the Merger before Admin DA/TA1/TA2 have anything to serve would just
mean its first few poll cycles find nothing to publish — not a hard crash, but a
correctness/availability argument for Admin DA → TA1/TA2 → Merger ordering.

### Health checks (read-only, currently supported)

```bash
ps aux | grep zero                                        # confirm 4 processes, not unexpectedly restarted
ss -tlnp | grep -E ':809[1-6]'                             # confirm expected ports, nothing unexpected
tmux attach -t zero-authority                              # view the 4 windows; Ctrl-b d to detach
curl -sS localhost:8096/api/v1/consensus | head -c 300     # local publication check
curl -sS https://dir.0protocol.net/api/v1/consensus | head -c 300   # public path check
```

**Do not** curl `8091`–`8095` from outside the Authority VM even if somehow reachable — they
are not meant to be public.

**PROPOSED AUTOMATION ONLY**: adding process supervision (auto-restart on crash, auto-start
on boot) is reasonable future work, but only after this manual behavior — startup order,
what "healthy" looks like per process, what a crash-and-restart does to in-memory vs. durable
state — is fully understood and encoded correctly. This document does not implement that
supervision.

---

## 7. Relay Admission System

**CURRENT / VERIFIED** — ADR 0034's fail-closed allowlist, implemented in
`src/dirauth/relay_admission.rs`, configured via `relay_admission.toml`.

### Roster file

`~/.zero_protocol/authority/relay_admission.toml` — a list of `[[entries]]`, each with
`fingerprint`, `token_hash_hex` (BLAKE2b-256 hash of the token — never the token itself),
`label`, and `revoked` (bool). The roster is **re-read from disk on every submission**, so
admitting or revoking a relay takes effect immediately without restarting Admin DA. A
missing, empty, or unparseable roster file is treated as "unavailable," and submissions are
**rejected**, never silently allowed — this is a fail-closed design, matching
`TrustedAuthoritySet`'s existing pattern (`trust.rs:84-118`).

### Admission command

```bash
zero relay-admission admit \
  --fingerprint <relay-fingerprint> \
  --label <relay-label> \
  --roster ~/.zero_protocol/authority/relay_admission.toml
```

This generates a fresh random 256-bit token (`OsRng`), stores only its BLAKE2b-256 hash in
the roster, and prints the plaintext token **exactly once**, to the terminal — the same
one-time-reveal discipline `zero admin-da keygen` already uses for key material. There is no
way to recover a lost token; the relay must be re-admitted (a new roster entry / new token)
if it is lost.

### Token storage — the convention established in this deployment

**CURRENT / VERIFIED**: the admission command's one-time output is captured to a file
(never to a terminal that gets logged) at
`~/.zero_protocol/authority/<label>.admission_token.txt`, with permissions set to `600`
immediately. This is not an API contract of `zero relay-admission admit` itself (which just
prints to stdout) — it is the operational convention this deployment uses to avoid the token
ever touching shell history, logs, or a terminal scrollback that might be captured elsewhere.
Any future automation must preserve at least this level of care; see §14.

### Revocation

`zero relay-admission revoke --fingerprint <fp> --roster <path>` sets `revoked = true` on
that roster entry. Entries are never deleted (matching `TrustedAuthority.revoked`'s existing
filter-not-remove convention). Revocation takes effect on the relay's *next* submission
attempt and, as of commit `e0018c8`, on the *next* vote — see §10.

**IMPORTANT SECURITY RULE — repeated here because it matters**: admission tokens must never
be printed to terminal output, logs, Git, CI artifacts, documentation, or chat/agent output.
This document does not include any real token value from the live deployment, only the
process by which tokens are generated and handled.

---

## 8. Relay Descriptor Submission — the confirmed existing mechanism

This is the mechanism actually used, confirmed by live execution, for Guard, Mix1, Mix2, and
Exit in this deployment. It is **not** SSH port forwarding, **not** a persistent tunnel, and
**does not** expose Admin DA publicly or change `submission_bind`.

### The flow

```
Relay (Guard/Mix1/Mix2/Exit)
   │  already has its own self-signed descriptor.json at
   │  /root/.zero_protocol/descriptor.json
   │
   │  1. scp (using the existing ~/.ssh/zero_nodes key — an ordinary,
   │     one-off file copy over SSH, not a forwarded port)
   ▼
Authority — temporary directory
   /tmp/<relay>-submit-ctx/.zero_protocol/descriptor.json
   │
   │  2. HOME=/tmp/<relay>-submit-ctx override, so the CLI's
   │     normal "read identity/descriptor from $HOME/.zero_protocol"
   │     behavior picks up the copied descriptor instead of
   │     Authority's own identity
   ▼
zero node submit-descriptor --admin-da http://127.0.0.1:8091/submit --token <token>
   │  runs LOCALLY on Authority — the actual POST is
   │  127.0.0.1 → 127.0.0.1:8091, i.e. it never leaves the host
   ▼
Admin DA — intake + relay-admission check → accepted → durable state
```

### Why the loopback bind was never actually an obstacle

The SCP step is the only part of this flow that crosses the network, and it is a plain file
copy over an already-existing SSH connection — not a tunnel, not a forwarded port, and it
does not touch port `8091` at all. The actual HTTP `POST /submit` happens entirely on
`127.0.0.1`, which is precisely why `submission_bind = "127.0.0.1:8091"` never had to be
loosened.

### Explicitly, what this is NOT

- **Not SSH local or remote port forwarding** (`ssh -L`/`ssh -R`). No such flag or
  `LocalForward`/`RemoteForward` config was used anywhere in this flow.
- **Not a persistent tunnel or proxy.** The temporary scratch directory is deleted
  (`rm -rf /tmp/<relay>-submit-ctx`) immediately after each submission attempt; nothing is
  left running or listening.
- **Not a change to `submission_bind`.** It stayed `127.0.0.1:8091` throughout.
- **Not public exposure of Admin DA.** `8091` was never reachable from outside the Authority
  host at any point in this flow.

### Exact non-secret command shape (placeholders only — no real token shown)

```bash
# 1. Copy the relay's own already-signed descriptor to Authority:
scp -i ~/.ssh/zero_nodes root@<relay-ip>:/root/.zero_protocol/descriptor.json \
    /tmp/<relay>-submit-ctx/.zero_protocol/descriptor.json

# 2. Submit it locally, against Authority's own loopback endpoint:
HOME=/tmp/<relay>-submit-ctx ~/Distributed-autonomous-network-intelligence/target/release/zero \
    node submit-descriptor --admin-da http://127.0.0.1:8091/submit \
    --token "<token from that relay's roster entry>"

# 3. Clean up:
rm -rf /tmp/<relay>-submit-ctx
```

Expected success output: `[submit-descriptor] accepted by Admin DA at
http://127.0.0.1:8091/submit (fingerprint=<relay-fingerprint>)`, exit code `0`. A wrong or
missing token, an unknown/revoked fingerprint, or an unreadable roster all produce
`HTTP 403` — see §12 for how automation should treat that.

---

## 9. Relay-by-Relay Automation Model

### Current relay inventory

**CURRENT / VERIFIED** (fingerprints and endpoints as read live from each relay's own
`descriptor.json`; binary SHA as read live from each relay's `/usr/local/bin/zero` and the
resolved `/proc/<pid>/exe`):

| Relay | Hostname | IP | Service | UDP port | Role | Fingerprint | Binary SHA256 |
|---|---|---|---|---|---|---|---|
| Guard | Guard-node | `89.167.84.13` | `zero-guard.service` | `9001` | guard | `b2:653c1bc591cd7a15567d1c091af25d7d3b827869716ad516c389aa09cf93bfd2` | `bbd0dd493a6ec30d6549f85bb6a84da9b15a3bdbbc1c3e2ec9fa1b53ecd619e2` |
| Mix1 | mixnode1 | `204.168.177.167` | `zero-mix.service` | `9002` | mix | `b2:27209efdbd2b0858a3c3a34df2a2324f6e1ab89507bd4053c7a3e01ecbbf525a` | `bbd0dd493a6ec30d6549f85bb6a84da9b15a3bdbbc1c3e2ec9fa1b53ecd619e2` |
| Mix2 | mixnode2 | `204.168.174.147` | `zero-mix.service` | `9003` | mix | `b2:48caa08e7cb96a8e8e6773052385ead7fd925c299c36812ec64b4b7e885f9c61` | `bbd0dd493a6ec30d6549f85bb6a84da9b15a3bdbbc1c3e2ec9fa1b53ecd619e2` |
| Exit | exitnode | `204.168.195.49` | `zero-exit.service` | `9004` | exit | `b2:fa9dddca2fe9fb011dcd1eb8b23919cbe4c503d252f4c7c4cef4ae14cf7c488e` | `bbd0dd493a6ec30d6549f85bb6a84da9b15a3bdbbc1c3e2ec9fa1b53ecd619e2` |

All four relays' `zero-*.service` units run `/usr/local/bin/zero node <ip>:<port> --type
<role>` under systemd (`User=zero`, `Restart=on-failure`) — this is the relays' own
supervision model, distinct from the Authority's tmux-based one (§6). All four relays' own
`dirauth_roots.toml` were also confirmed to hash identically
(`961c7c89df47ea474b59694a808bcba38ca2bc13a2e4aa2708cbca705d0428f6`), consistent with the
"every node must agree on this file" invariant.

### Intended future automation sequence: strictly sequential

**PROPOSED AUTOMATION** — the actual rollout performed in this deployment was done exactly
this way, one relay fully completed before the next began (Guard → Mix1 → Mix2 → Exit), and
this document proposes formalizing that as the required sequence, not concurrent admission of
multiple relays, unless a future change to the codebase explicitly proves concurrent
admission safe (nothing in the current roster/durable-state design was evaluated for
concurrent-write safety — it was used strictly one-at-a-time in practice).

For each relay, in order:

1. Verify SSH connectivity (`ssh -i ~/.ssh/zero_nodes root@<ip> 'hostname'`).
2. Verify expected hostname.
3. Verify expected identity/fingerprint (read live from that relay's own `descriptor.json`).
4. Verify service (`systemctl is-active zero-<role>.service` / `zero-mix.service`).
5. Verify binary SHA (both `ExecStart` path and resolved `/proc/<pid>/exe`).
6. Verify `descriptor.json` exists and its fingerprint matches step 3.
7. Admit the relay into the Authority roster (§7) — only if not already admitted.
8. Securely create/store the token (§7, §14) — never print it.
9. SCP the descriptor to a fresh Authority-side temporary directory (§8).
10. Verify the copied descriptor's fingerprint matches the expected value.
11. Submit locally to Admin DA (§8).
12. Verify durable acceptance (fingerprint present in `state-admin/admin_durable_state.json`).
13. Wait for the natural next consensus publication period — **do not force a rollover.**
14. Verify the relay appears in the newly-published active consensus, with the correct role
    and endpoint.
15. Verify revoked relays remain excluded from that same published consensus.
16. Only then proceed to the next relay.

If any step fails, automation must stop on that relay and not proceed to the next one — see
§12.

---

## 10. Consensus Lifecycle

**CURRENT / VERIFIED**, per `zero_features/13-authoritative-nodes-and-pg5.md` and the
`e0018c8` commit:

```
Relay descriptor accepted by Admin DA
        │  (dual-sig verified, freshness/rate-limit checked,
        │   relay-admission checked per ADR 0034)
        ▼
Durable "accepted" record (state-admin/admin_durable_state.json)
        │  never mutated or deleted by revocation — see below
        ▼
produce_vote()  — Admin DA's dual-signed ConsensusVote, filtered to the
        │          currently-active fingerprint set (see is_active() below)
        ▼
consensus::aggregate() — PURE, deterministic function; both TAs compute
        │                the same candidate from the same votes
        ▼
TA1 & TA2: validate_candidate() — each independently RE-DERIVES the
        │   aggregation and byte-compares it before signing; a mismatch
        │   is a hard rejection, no signature produced
        ▼
Merger: fetches both partial signatures, combines at threshold (k=2 here),
        │   chains prev_hash from the previous real published period
        ▼
Published consensus (GET /api/v1/consensus) — what relays/clients
            actually use for path selection
```

### Revocation and `RelayAdmissionRoster::is_active()`

As fixed in commit `e0018c8` ("Fix relay revocation reconciliation in active consensus"):
before that fix, a relay revoked after its descriptor was already accepted kept flowing into
every subsequent vote and published consensus forever, because
`RelayAdmissionRoster::check` only ever ran at submission time and `produce_vote` read
straight from the durable accepted map with no re-check. The fix adds
`RelayAdmissionRoster::is_active()` (token-independent — it only checks "not revoked"), which
`resolve_active_fingerprints()` uses to compute the current active set **fresh from disk on
every `/vote` fetch and every measurement probe**. This is fail-closed: if the roster is
unreadable, the active set is empty (excludes everyone), not "everyone previously accepted."

**Durable accepted history is never mutated or deleted by revocation** — a revoked relay's
descriptor remains in `admin_durable_state.json` as a historical fact, but is filtered out of
every vote (and therefore every subsequently published consensus) going forward. This is the
behavior directly observed live: the two `TEST-ADR0034-*` roster entries remain
`revoked = true` in `relay_admission.toml` and their fingerprints remain present in
`admin_durable_state.json`, while the live published consensus contains neither.

### Publication period

A period is only published when the Merger's poll (`--interval-secs`) determines it's time,
and `PublicationState::update` **never mutates an already-published period** — a descriptor
accepted mid-period does not retroactively appear in that period's already-published
document. This was directly observed: Mix1/Mix2/Exit's descriptors were durably accepted
several minutes to hours before the live period (`497104`, valid `16:00`–`19:00 UTC`) reaches
its boundary, and the published document at query time still showed only Guard. This is
**expected behavior, not a bug** — automation must wait for the next natural boundary, never
force one (see §12, §19 for why "force a rollover" is an explicit non-goal).

### Anti-rollback

Each newly published period's `prev_hash` chains from the previous period's real
`chain_hash_string()` — the Merger cannot silently skip or replace history.

### Cryptographic verification — scope of what is actually checked

**CURRENT / VERIFIED**, not overstated: descriptor submissions and votes are checked against
dual ML-DSA-65 + Ed25519 signatures (`RelayDescriptor::verify()`,
`intake::ingest_relay_descriptor`), and clients verify the published consensus against
`TrustedAuthoritySet` via `verify_consensus_raw()`. This document's own read-only checks
during rollout (e.g. "does the copied descriptor's fingerprint match") were **not**
themselves cryptographic verification of the descriptor's signature — they were a JSON field
comparison as a sanity check before submission. The actual signature verification happens
inside Admin DA's intake path and the client's consensus-verification path, not in any
manual/automation-side check described in this document.

---

## 11. Current Successful Validation

This is the actual rollout performed, stated as observed — not idealized.

### Authority

- Confirmed running commit `e0018c8`, `authority-live` feature build.
- All four processes (Admin DA, TA1, TA2, Merger) confirmed running and healthy, ports as
  documented in §3.
- `submission_bind` confirmed `127.0.0.1:8091` throughout — never changed.

### Guard

- Binary confirmed at `bbd0dd49...` (`e0018c8`).
- Admitted into `relay_admission.toml` as label `guard-01`.
- Descriptor submitted via the §8 mechanism — **accepted** by Admin DA.
- Durably accepted (`admin_durable_state.json` contains Guard's fingerprint).
- Later appeared in a published consensus period as the sole active relay
  (`roles: ["guard"]`, endpoint `89.167.84.13:9001`).
- The two `TEST-ADR0034-*` revoked placeholder entries were confirmed **excluded** from that
  same published consensus, while remaining present in durable historical state only.

### Mix1

- Binary confirmed at `bbd0dd49...`, service `zero-mix.service` active, UDP `9002` listening.
- Admitted as label `mix1-01`.
- Descriptor submitted via the §8 mechanism — **accepted on the first attempt.**
- Durably accepted (fingerprint present in `admin_durable_state.json`).
- At last live check (consensus period `497104`, valid `16:00`–`19:00 UTC` on 2026-09-16),
  Mix1 had **not yet** appeared in the published consensus — expected, per §10, since its
  submission landed after that period was already published. Awaiting the next natural
  publication boundary (`19:00 UTC`); this was not force-verified further in this document.

### Mix2

- Binary confirmed at `bbd0dd49...`, service `zero-mix.service` active, UDP `9003` listening.
- Admitted as label `mix2-01`.
- Descriptor submitted via the §8 mechanism — **accepted on the first attempt.**
- Durably accepted (fingerprint present in `admin_durable_state.json`).
- Same as Mix1: not yet in a published consensus period at last check, awaiting the same
  natural boundary.

### Exit

- Binary confirmed at `bbd0dd49...`, service `zero-exit.service` active, UDP `9004`
  listening.
- Admitted as label `exit-01`.
- Descriptor submitted via the §8 mechanism — **accepted on the first attempt.**
- Durably accepted (fingerprint present in `admin_durable_state.json`).
- Same as Mix1/Mix2: not yet in a published consensus period at last check.

As of this document's writing, `admin_durable_state.json` contains five fingerprints total:
Guard, Mix1, Mix2, Exit, and one historical revoked TEST placeholder. The live published
consensus (period `497104`) contained only Guard at last check. No rollover was forced to
change this.

---

## 12. Automation State Machine

**PROPOSED AUTOMATION** — a design for how a future automation controller should model each
relay's rollout as an explicit state machine, matching the sequence in §9.

```
INIT
  ↓
PREFLIGHT              (SSH reachable, hostname matches)
  ↓
VERIFY_AUTHORITY       (Authority's 4 processes healthy, ports as expected)
  ↓
VERIFY_RELAY           (fingerprint, binary SHA, service active, descriptor exists)
  ↓
ADMIT_RELAY            (roster check → admit if not already present)
  ↓
FETCH_DESCRIPTOR       (scp relay → Authority temp dir; verify fingerprint)
  ↓
SUBMIT_DESCRIPTOR      (local submit-descriptor against 127.0.0.1:8091)
  ↓
VERIFY_DURABLE_ACCEPTANCE  (fingerprint present in admin_durable_state.json)
  ↓
WAIT_FOR_PUBLICATION   (poll the natural period boundary — never force it)
  ↓
VERIFY_CONSENSUS       (relay present, correct role/endpoint; revoked relays absent)
  ↓
MARK_COMPLETE
```

Failure states (each is terminal for the *current relay*, not a `continue`):

| State | Meaning |
|---|---|
| `PREFLIGHT_FAILED` | SSH unreachable, or hostname doesn't match expectation. |
| `IDENTITY_MISMATCH` | Fingerprint read from the relay does not match the expected value. |
| `BINARY_MISMATCH` | SHA256 of the ExecStart path or the resolved `/proc/<pid>/exe` doesn't match the tested hash. |
| `ADMISSION_FAILED` | `zero relay-admission admit` returned nonzero, or the roster couldn't be read/written. |
| `DESCRIPTOR_FAILED` | `descriptor.json` missing on the relay, or its fingerprint doesn't match after SCP. |
| `SUBMISSION_FAILED` | `submit-descriptor` returned nonzero — most commonly `HTTP 403` (bad/missing token, unknown or revoked fingerprint, unreadable roster). |
| `DURABLE_STATE_FAILED` | Submission reported success but the fingerprint is not actually present in `admin_durable_state.json` on inspection. |
| `CONSENSUS_FAILED` | The relay did not appear in a published period with the expected role/endpoint after a reasonable wait, or a revoked relay was found still present. |
| `TIMEOUT` | `WAIT_FOR_PUBLICATION` exceeded a bounded wait without a new period publishing. |
| `ROLLBACK_REQUIRED` | A prior, already-applied step (e.g. a binary swap) needs to be undone — see §15. |

**Automation must stop safely on any failure state and must never blindly continue to the
next relay, retry a failed submission automatically, or "fix" a failure by loosening a
control (e.g. by widening `submission_bind` or disabling admission).** The one real 403
observed during this deployment's actual rollout was caused by an operator token-extraction
mistake, not a systemic issue, and the correct response was to inspect and retry with the
corrected extraction — not to retry blindly or bypass the check.

---

## 13. Idempotency

**PROPOSED AUTOMATION** — guidance for state detection, based only on the interfaces that
actually exist (no invented APIs):

| Situation | How to detect it (existing interface only) | What automation should do |
|---|---|---|
| Relay already admitted | Grep the relay's fingerprint in `relay_admission.toml` | Skip `relay-admission admit`; reuse the existing token file if it's still present, never generate a second token for the same fingerprint unless intentionally rotating (which requires a new label/entry, not overwriting). |
| Token already exists | Check for `~/.zero_protocol/authority/<label>.admission_token.txt` | Reuse it; do not print or regenerate. |
| Descriptor already accepted | Grep the fingerprint in `admin_durable_state.json` | Skip `SUBMIT_DESCRIPTOR`; proceed to `WAIT_FOR_PUBLICATION`/`VERIFY_CONSENSUS`. |
| Relay already in consensus | Fetch `GET /api/v1/consensus` and check for the fingerprint | Mark `MARK_COMPLETE` directly. |
| Relay is revoked | `revoked = true` on its roster entry | Do not attempt to submit on its behalf; this is a deliberate operator action, not a state to "fix." |
| Relay already upgraded / binary SHA already matches | `sha256sum` comparison against the expected hash | Skip any binary-replacement step (this document does not define one — see §15's scope note). |
| Service already running | `systemctl is-active` | Do not restart a healthy service merely to "ensure" state — §15 and the task's own safety rules are explicit that restarts must not happen incidentally. |

The guiding principle: **check current state via the existing read-only interfaces before
taking any write action**, and treat "already in the desired state" as success, not as a
no-op error.

---

## 14. Secret Management

**CURRENT / VERIFIED practice, to be preserved by any future automation:**

| Secret | Handling |
|---|---|
| Admission tokens | Generated once by `relay-admission admit`, captured directly to a `600`-permission file under `~/.zero_protocol/authority/`, never echoed to a terminal that gets logged, never included in command-line arguments that would appear in `ps` output for longer than the single invocation. |
| Relay private keys (`signing_sk`, `ml_dsa65_sk`, `x25519_sk`, `ml_kem_768_sk`) | Never leave the relay. The §8 flow only ever copies the relay's **public** `descriptor.json` — never a key file. |
| Authority private keys | Never printed; only fingerprints/public-key prefixes are shown in any inspection output (see §9's table — first bytes only, matching the existing `start_zero.md` convention). |
| SSH key `~/.ssh/zero_nodes` | Used for `ssh`/`scp` to the four relay hosts. Its existence and fingerprint (`ssh-keygen -lf ~/.ssh/zero_nodes.pub`) may be checked; its contents must never be printed. |
| Git remote credentials | The repository's `origin` remote may contain an embedded credential in its URL. Any command that would print the remote URL (`git remote -v`, `git config --get remote.origin.url`) must have its output redacted or avoided entirely in logs, chat, or documentation. |

Explicitly prohibited, for both the current manual process and any future automation:

- Printing tokens to terminal output, logs, or chat.
- Storing tokens in Git, in Markdown, or in any committed file.
- Command-line invocations that place a token in `argv` in a way that persists in shell
  history or process listings beyond the single call.
- Committing `.env`/secrets files.
- Embedding credentials directly in scripts.
- Exposing the Admin DA submission endpoint (`8091`) beyond loopback "just to make automation
  easier."

---

## 15. Rollback

**CURRENT / VERIFIED** methodology, as actually practiced (see §5's backup structure):

```
1. Before replacing a binary: back up the current one and record its SHA256.
2. Verify the backup's SHA256 matches what was actually running
   (sha256sum against /proc/<pid>/exe, not just the on-disk file).
3. Replace the binary.
4. Restart the affected service/process.
5. Validate (service active, expected ports listening, SHA of the now-running binary
   matches the intended new hash).

If validation fails:
6. Restore the old binary from the backup.
7. Verify its SHA256 again after restoring.
8. Restart the service/process.
9. Validate again.
```

### Rollback must be scoped — these are separate concerns, not one blanket "rollback"

- **Binary rollback**: restoring `target/release/zero` (or a relay's `/usr/local/bin/zero`)
  from a known-good backup. Independent of the below.
- **Configuration rollback**: restoring `admin.toml`/`ta1.toml`/`ta2.toml`/`merge.toml` from
  a backed-up snapshot — needed specifically if a config change (e.g. adding
  `require_relay_admission`) needs to be undone alongside a binary downgrade.
- **Admission state**: `relay_admission.toml` — rolling back a binary does **not** imply
  un-admitting a relay. If a relay was admitted under a newer binary/config and the binary is
  rolled back, the roster entry remains unless explicitly revoked.
- **Durable consensus state**: `admin_durable_state.json` and the Merger's published-period
  history. This document's own evidence (§10) is that durable accepted history is **never**
  mutated or deleted by ordinary operation (including revocation) — and no rollback procedure
  observed in this deployment ever manually edited it. **Automation must not roll back
  durable consensus state by manual edit; the only supported way to remove a relay from
  future votes is `relay-admission revoke`.**

Per the task's own explicit constraint: automation must **not** instruct a blind rollback if
state changes (e.g. a real, already-accepted, already-durable descriptor submission) have
already occurred as a side effect of the thing being rolled back — reverting a binary does
not and should not attempt to revert a relay's already-durable admission.

---

## 16. Health Checks

**CURRENT / VERIFIED**, organized by what kind of check each one actually is:

| Check | What it verifies | Kind |
|---|---|---|
| `ps aux \| grep zero` (Authority) | The 4 Authority processes are running | Liveness |
| `systemctl is-active zero-<role>.service` (relay) | The relay's systemd unit is running | Liveness |
| `ss -tlnp \| grep -E ':809[1-6]'` (Authority) | Expected ports bound, nothing unexpected | Readiness |
| `ss -lunp \| grep ':<port>'` (relay) | The relay's UDP data-plane port is listening | Readiness |
| `sha256sum` of `ExecStart` binary and resolved `/proc/<pid>/exe` | The binary on disk and the binary actually running match the expected/tested hash | Configuration validation |
| Fingerprint comparison (`descriptor.json` vs. expected) | The relay's actual identity matches what's expected before it's trusted with any action | Configuration validation |
| `dirauth_roots.toml` SHA256 across all nodes | Every node agrees on the same trust roots | Configuration validation |
| Signature verification inside Admin DA intake / client `verify_consensus_raw()` | Actual cryptographic proof of possession and consensus authenticity | Cryptographic validation |
| `GET /api/v1/consensus` relay inclusion check | The relay is actually part of the network's current view | Consensus validation |
| Revoked-relay absence check | A revoked relay does not appear in a freshly published period | Consensus validation |

Automation should not conflate these categories — e.g., a service being "active" (liveness)
says nothing about whether its binary SHA is correct (configuration validation), and a
descriptor being "durably accepted" (a database fact) says nothing about whether it has
actually been published into a signed, client-visible consensus (consensus validation).

---

## 17. Known Current Gaps

| Gap | Status |
|---|---|
| Admin DA `submission_bind` is loopback-only, so no relay can submit its own descriptor over the network — every submission requires the manual SCP + local-execution flow in §8 | **CURRENT** (intentional, by ADR 0034 design — see §3) |
| `[heartbeat] still failing (N consecutive); directory may be offline or this node is in standalone mode` log noise on all four relays | **KNOWN GAP** — cosmetic. ADR 0034 itself notes the legacy `register`/`heartbeat` client calls (`directory.rs`) have no server-side route handler anywhere in the repository; this predates and is unrelated to descriptor-publication admission, and was not fixed as part of this deployment. |
| Authority process management is tmux, not systemd — no crash-restart, no boot-time auto-start | **CURRENT / KNOWN GAP** — a real reboot-induced outage occurred and required manual recovery (§2, §6). |
| No automated/CI-driven relay rollout exists — the entire §8/§9 flow is run manually (by an operator or an agent session), command by command | **CURRENT / FUTURE AUTOMATION WORK** — this document is the design study for closing this gap, not the closure itself. |
| No verification of a relay's binary against a canonical, CI-produced `SHA256SUMS.txt` during the live rollout — binaries were checked against an operator-supplied expected hash instead | **KNOWN GAP for automation** — `document/BINARY_DISTRIBUTION_AND_INSTALLER_GUIDE.md` confirms a `SHA256SUMS.txt` release artifact is produced by CI (`sha256sum zero-node-* > SHA256SUMS.txt`); the live Authority rollout in this deployment did not cross-check against that manifest. |
| The Authority host's local git working tree currently has uncommitted modifications (`src/network_status.rs`, `src/node_monitor.rs`, `start_zero.md`) and untracked files, and local `main` is behind `origin/main` | **CURRENT — OUT OF SCOPE for this document.** Noted for operator awareness only; not resolved here, and this document's own Git workflow (§23/§24 of the originating task) does not touch these files. |
| A relay cannot easily resubmit an updated descriptor with the same or an earlier `published` timestamp | **CURRENT** — the freshness check is strictly monotonic per fingerprint by design (anti-replay); a relay must regenerate its descriptor (new `published` value) to resubmit. |

Nothing in this table is presented as solved by this document. This document proposes a
design for closing the automation-related gaps (§19) but implements none of it.

---

## 18. Automation Security Boundaries

Future automation, however it is eventually built, **must not**, under any circumstance,
automatically:

- Expose Admin DA (`8091`–`8095`) publicly, or loosen `submission_bind` from loopback.
- Regenerate any relay's or the Authority's identity/keys.
- Rotate trust roots (`dirauth_roots.toml`).
- Change consensus rules (aggregation, threshold `k`, signature requirements).
- Change the Merger's publication period logic.
- Bypass the relay-admission check (e.g. by submitting without a token, or by patching around
  `require_relay_admission`).
- Force a consensus rollover / manipulate the Merger's timing to publish early.
- Delete or edit durable historical state (`admin_durable_state.json`, Merger period history).
- Publish, or attempt to make active, a revoked relay.
- Silently replace a binary without the backup-and-verify sequence in §15.
- Auto-deploy a build that hasn't been verified against a known-good hash.
- Modify source code as a side effect of a deployment/automation run.

---

## 19. Proposed Future Automation Architecture

**Everything in this section is PROPOSED. None of it is implemented.**

Possible future components, matching the state machine in §12:

| Component | Responsibility |
|---|---|
| Authority automation controller | Orchestrates the overall sequential rollout; owns the state machine per relay. |
| Relay preflight worker | Performs steps 1–6 of §9 (SSH, hostname, identity, service, binary, descriptor checks) for one relay. |
| Admission manager | Performs steps 7–8 (roster check, admit-if-needed, secure token storage) — the only component that ever handles a plaintext token, and only transiently. |
| Descriptor transfer worker | Performs steps 9–10 (SCP, fingerprint verification). |
| Local submission worker | Performs step 11 (runs `submit-descriptor` locally on Authority with the `HOME` override) and step 12 (durable-state verification). |
| Consensus verifier | Performs steps 13–15 (waits for natural publication, verifies inclusion, verifies revoked-relay exclusion). |
| Rollback manager | Implements the scoped rollback procedures in §15, never a blanket revert. |
| Audit logger | Records what happened (which relay, which state transitions, timestamps, pass/fail) — explicitly **never** logs token contents or key material. |

### Manual approval gates

Even in a fully designed future system, at minimum the following should remain **human
(or explicitly-authorized-agent) approval gates**, not fully autonomous:

- Admitting a **new** relay for the first time (a trust decision, not a mechanical check).
- Any binary upgrade on the Authority itself.
- Any rollback that would affect durable consensus state.
- Any change to `admin.toml`/`ta1.toml`/`ta2.toml`/`merge.toml`.
- Proceeding to the next relay in the sequence after a failure state (§12) — automation
  should stop and require an explicit decision to retry or skip, never assume.

---

## 20. Example Automation Run

Illustrative only — placeholders for every secret. This does not represent an implemented
tool; it is the shape a future run should take, following §9's sequence for one relay:

```
[authority-preflight] verify Authority binary SHA ... OK (bbd0dd49...)
[authority-preflight] verify Authority health (4 processes, ports 8091-8096) ... OK
[authority-preflight] submission_bind == 127.0.0.1:8091 ... OK (unchanged)

[relay-preflight] ssh reachability to <relay-ip> ... OK
[relay-preflight] hostname == <expected> ... OK
[relay-preflight] fingerprint == <expected> ... OK
[relay-preflight] binary SHA == bbd0dd49... ... OK
[relay-preflight] descriptor.json exists ... OK

[admission] roster check for <fingerprint> ... NOT PRESENT
[admission] zero relay-admission admit --fingerprint <fp> --label <relay>-01 --roster <path>
[admission] token captured to <label>.admission_token.txt (mode 600) — NOT displayed

[transfer] scp <relay-ip>:/root/.zero_protocol/descriptor.json -> /tmp/<relay>-submit-ctx/...
[transfer] verify copied fingerprint == expected ... OK

[submit] HOME=/tmp/<relay>-submit-ctx ... node submit-descriptor --admin-da http://127.0.0.1:8091/submit --token <REDACTED>
[submit] result: accepted by Admin DA (fingerprint=<fp>)

[durable] fingerprint present in admin_durable_state.json ... OK
[cleanup] rm -rf /tmp/<relay>-submit-ctx ... OK

[publication] current period 497104 (valid 16:00-19:00 UTC) does not yet include <relay>
[publication] waiting for next natural period boundary ... (no rollover forced)
[publication] next period published; <relay> present, role=<role>, endpoint=<ip>:<port> ... OK
[publication] revoked placeholder confirmed absent ... OK

[state] MARK_COMPLETE for <relay>
[next] proceeding to next relay in sequence
```

---

## 21. Operational Checklist

**Authority**
- [ ] 4 processes running (Admin DA, TA1, TA2, Merger)
- [ ] `submission_bind` still `127.0.0.1:8091`
- [ ] `8096` still the only externally-reachable Authority port (via Caddy)
- [ ] `dir.0protocol.net` serving valid TLS and a well-formed consensus document

**Relay**
- [ ] SSH reachable via `~/.ssh/zero_nodes`
- [ ] Hostname matches expectation
- [ ] `zero-<role>.service` (or `zero-mix.service`) active
- [ ] Data-plane UDP port listening

**Binary**
- [ ] `ExecStart` binary SHA matches tested hash
- [ ] Resolved `/proc/<pid>/exe` SHA matches tested hash
- [ ] Backup of the previous binary exists before any swap

**Admission**
- [ ] Roster checked before admitting (avoid duplicate tokens)
- [ ] Token captured to a `600`-permission file, never printed
- [ ] Label follows the existing `<role><n>-01` convention

**Descriptor**
- [ ] `descriptor.json` exists on the relay
- [ ] Copied descriptor's fingerprint matches expected, post-SCP

**Submission**
- [ ] Submission run locally on Authority, against `127.0.0.1:8091` only
- [ ] Temporary `HOME` scratch directory deleted after use
- [ ] Success message references the correct fingerprint

**Consensus**
- [ ] Durable acceptance confirmed before waiting for publication
- [ ] No rollover forced
- [ ] Relay confirmed present with correct role/endpoint after natural publication

**Revocation**
- [ ] Revoked entries confirmed absent from active/published consensus
- [ ] Revoked entries confirmed still present only in durable historical state

**Rollback**
- [ ] Binary, config, admission state, and durable state treated as separate rollback scopes
- [ ] No manual edits to durable consensus state

**Security**
- [ ] No token ever printed/logged/committed
- [ ] No private key ever copied off its own host
- [ ] Git remote URL never printed if it embeds a credential

**Final validation**
- [ ] All expected relays present in the same published consensus period
- [ ] Authority remains healthy, unrestarted, unmodified beyond the roster addition

---

## 22. Command Reference

Only commands actually used/verified in this deployment or the repository's own
documentation.

```bash
# Connectivity / identity
gcloud compute ssh <instance> --zone <zone>       # per the GCP runbook's documented access path
ssh -i ~/.ssh/zero_nodes root@<relay-ip> '<cmd>'
scp -i ~/.ssh/zero_nodes root@<relay-ip>:/root/.zero_protocol/descriptor.json <dest>
sha256sum <path>
ssh-keygen -lf ~/.ssh/zero_nodes.pub               # fingerprint only, never the key itself

# Service / process state
systemctl status zero-<role>.service --no-pager
systemctl cat zero-<role>.service
systemctl is-active zero-<role>.service
systemctl show zero-<role>.service -p ExecStart -p WorkingDirectory -p User
ps aux | grep zero
tmux attach -t zero-authority
tmux ls

# Networking
ss -tlnp | grep -E ':809[1-6]'
ss -lunp | grep ':<port>'

# Consensus / directory
curl -sS localhost:8096/api/v1/consensus
curl -sS https://dir.0protocol.net/api/v1/consensus
curl -sSI https://dir.0protocol.net/
python3 -m json.tool                               # for readable consensus inspection
jq                                                  # equally valid where available

# Relay admission (Authority-side, local)
zero relay-admission admit --fingerprint <fp> --label <label> --roster ~/.zero_protocol/authority/relay_admission.toml
zero relay-admission revoke --fingerprint <fp> --roster ~/.zero_protocol/authority/relay_admission.toml
zero relay-admission list --roster ~/.zero_protocol/authority/relay_admission.toml

# Descriptor submission (Authority-side, local, loopback only)
HOME=<temp-dir> zero node submit-descriptor --admin-da http://127.0.0.1:8091/submit --token <token>

# Git (documentation workflow only — see repository CLAUDE.md for full rules)
git status
git diff
git log
git add <file>
git commit -m "<message>"
git push origin main
```

Never include a real token value, private key, or credential-bearing URL alongside any of the
above.

---

## Appendix: Related Documentation

- `start_zero.md` — the primary operator runbook this document draws its live-verified
  Authority/relay facts from (§4, §5, §9, §17, §18, §27, §28 in particular).
- `document/decisions/0034-authenticated-relay-descriptor-publication.md` — the ADR
  introducing relay-admission and the `authority-live` feature gate.
- `zero_features/13-authoritative-nodes-and-pg5.md` — canonical description of the
  Admin DA / Trust Anchor / Merger roles and the PG-5 pipeline.
- `zero_features/GCP_AUTHORITY_NODE_INSTALLATION_RUNBOOK.md` — the original GCP deployment
  runbook (now partially superseded by ADR 0034 for `submission_bind`/admission — see that
  file's own "PARTIALLY STALE" notice).
- `document/BINARY_DISTRIBUTION_AND_INSTALLER_GUIDE.md` — the CI-produced release artifact
  and `SHA256SUMS.txt` process referenced in §17.
- `CLAUDE.md` — repository-wide invariants (relay key handling, forbidden log fields,
  cryptographic invariants) that this document does not restate in full but defers to.
