# 0041 — Node Enrollment Executable (`zero node enroll`, distributed via an `npx`-style wrapper)

**Date:** 2026-09-29 (revision 3; rev 1 proposed a web portal, rev 2 an installer package)
**Status:** Proposed — the maintainer has directed implementation of the Rust CLI (working tree
of branch `feat/node-enrollment`, **uncommitted, awaiting explicit approval**). See "12.
Implementation status". The npm wrapper, release publication and signing are **not** started.
**Approved direction (maintainer):** an executable enrollment package with the **Rust
binary as the authoritative implementation**. No portal, no web application. npm/npx is a
distribution/bootstrap wrapper only.
**Affects (if implemented, not by this ADR):** `zero node enroll …` subcommands;
`zero relay-admission request|issue …` subcommands; `RelayAdmissionEntry`
(backward-compatible optional fields); `POST /submit` admission check; `node_install`
(announce endpoint, `--dir` in the service unit); `release.yml`; `install.sh`/`install.ps1`;
a new wrapper package under `packaging/npm/` (not in `src/`).
**Does not affect:** wire formats, consensus schema, cryptographic primitives, the node
runtime loop, path selection, `spec/`. No new protocol feature is introduced.

---

## 1. The approved workflow (fixed by this ADR)

| # | Step | Actor | Command (proposed) | Existing mechanism reused |
|---|---|---|---|---|
| 1 | Run the package on the server | Operator | `npx zero-node enroll init …` → execs `zero node enroll init` | `install.sh` fetch logic |
| 2 | Generate identity locally | Rust | inside `init` | `node_install::generate_identity` |
| 3 | Fingerprint exists before any request | Rust | inside `init` | `RelayDescriptor::from_parts` (fingerprint derived from ML-DSA-65 pk) |
| 4 | Prepare node + endpoint for checks | Rust | inside `init` | `install_node`, systemd unit, `stun::discover_on_socket` (proposal only) |
| 5 | Submit request details | Operator | sends `enrollment-request.json` | signed self-descriptor (proof of possession) |
| 6 | Developer reviews | Developer | `zero relay-admission request review <id>` | `path::guard::is_reachable`, `net_prefix::same_subnet`, roster/durable state |
| 7 | Approve / reject | Developer | `… request approve <id>` / `reject <id> --reason` | new small state file |
| 8 | Issue short-lived one-time code | Admin | `zero relay-admission issue <id> --ttl 30m` | `RelayAdmissionRoster::admit` (extended, **not** a second token system) |
| 9 | Supply the code | Operator | `zero node enroll activate --access-code-stdin` | — |
| 10 | Validate code + request binding | Rust | inside `activate` and on the Admin DA | extended `RelayAdmissionRoster::check` |
| 11 | Submit descriptor | Rust | inside `activate` | existing `POST /submit` + `Authorization: Bearer` |
| 12 | Authority accepts | Admin DA | (server) | `DevAdminDaState::submit_descriptor` + durable state |
| 13 | Wait for next consensus | Rust | `zero node enroll status` | Trust-Anchor round (hourly in production) |
| 14 | ACTIVE only when in consensus | Rust | `zero node enroll status` | `DirectoryClient::fetch_nodes` (dual-signature verified) |

Actors: the **Developer** decides technical acceptability; the **Admin** controls
authorization (issues the code); the **Authority** decides network membership; the
**Consensus** is the only source of "active".

## 2. Traceability (current `main`, `fae2c28`)

### A. Node install path
- `zero node install --type <r> --bind <addr>` → `node_install::install_node`
  (`src/ops/node_install.rs:585-667`): validates the bind address, generates the four-key
  identity (`generate_identity`, :219), writes `node.toml` (:594-614, keys protected by
  `key_protect`), writes the systemd unit and timers, and builds + dual-signs + writes the
  self-descriptor to `descriptor.json` (:640, `identity/relay_publish.rs:112-197`).
  Nothing is transmitted (module doc, `relay_publish.rs:10-23`).
- **`validate_bind_addr` reuses `validate_announce_addr`** (`node_install.rs:265`,
  `discovery/zero_dns.rs:934`), which **rejects `0.0.0.0`, loopback, private ranges**. The
  descriptor endpoint is derived from that same bind string (`relay_publish.rs:76-88,153`).
  Consequences: `install.sh`'s default `--bind 0.0.0.0:PORT` fails at `zero node install`;
  and a VPS whose public IP is NAT-mapped (not on an interface) cannot bind it. There is
  **one address field where two are needed** (listen vs. advertised).
- The service unit runs `zero node {bind} --type {role}` with **no `--dir`**
  (`node_install.rs:289-323`), so a service falls back to
  `DEFAULT_DIRECTORY_URL = http://127.0.0.1:8080` (`path/directory.rs:10`, `main.rs:198-203`).
  `node.toml`'s `dir_url = "https://dir.zero.network"` (`node_install.rs:609`) is written but
  **read by nothing at runtime** (only `client_runtime` uses unrelated `dir_url` params).
- `print_install_summary` (`node_install.rs:452`) tells the operator to run
  `zero admission add <token>` — the legacy fail-open `AdmissionConfig` ADR 0034 rejected.

### B. `relay-admission` and `submit-descriptor`
- `RelayAdmissionEntry { fingerprint, token_hash_hex, label, revoked }`
  (`dirauth/relay_admission.rs:38-48`). Token = 256-bit `OsRng`, stored as BLAKE2b-256,
  compared with `subtle` (:93-125). `admit` rotates the token and returns it once (:205-215).
- **No expiry, no single-use, no request binding.** `check(fingerprint, token)`
  (:160-174) is run on **every** `POST /submit`, roster reloaded from disk each time
  (`dev_pg5_service.rs:174-191`); any failure is a plain `403`.
- `is_active(fingerprint)` = present and not revoked (:194-198); it feeds
  `produce_vote(..., active_fingerprints)` (`dirauth/dev_admin_da.rs:436-449`). Accepted
  descriptors are **never aged out** of votes; only revocation removes them.
- Nothing in the repository re-submits a descriptor periodically (grep of every
  `submit_descriptor_over_http` caller: tests/orchestration only). A one-time credential is
  therefore viable: admission persists in the roster, not in the token.
- `zero node submit-descriptor --admin-da <url> [--token <t>]` (`main.rs:279+`) posts
  `read_self_descriptor()` via `submit_descriptor_over_http` (`dev_pg5_service.rs:277-303`,
  raw `TcpStream`, cleartext HTTP). **The token is an argv value** (shell history, `ps`).
- **Feature gating:** `submit-descriptor`, all `relay-admission` subcommands, and the whole
  `dirauth::dev_pg5_*` module tree require `dev-fixtures` or `authority-live`
  (`main.rs:280,752`, `dirauth/mod.rs`). The released binary is built with
  `default = []` (`release.yml`), so it contains none of them.
- Admin DA refuses a non-loopback `submission_bind` without `require_relay_admission`
  (`dev_pg5_process.rs:508-520`).

### C. How a fresh node gets `dirauth_roots.toml` and directory config
- **It does not.** `TrustedAuthoritySet::load()` reads
  `~/.zero_protocol/dirauth_roots.toml` and fails closed if absent (`dirauth/trust.rs:101-118`);
  `DirectoryClient::new` calls it (`path/directory.rs:238`). Nothing in `install_node`,
  `install.sh` or `install.ps1` creates the file or chooses a directory URL.
- `validate_directory_url` requires `https://` for any non-loopback host
  (`url_validation.rs:9-35`), so the directory URL in a network profile must be HTTPS.
- `--admin-da` is a caller-supplied `http://host:port/submit` string; nothing stores it.

### D. Determining ACTIVE from consensus
- `DirectoryClient::fetch_nodes()` GETs `{dir}/api/v1/consensus` and only returns a
  `NodeList` after `verify_consensus_raw` passes (≥ k distinct trusted authorities,
  dual ML-DSA-65 + Ed25519, period/prev_hash/validity window) (`path/directory.rs:527-600`).
  `nodelist_from_consensus` (:778) builds guards/relays/mix/exits with `RemoteNode.fingerprint`
  (:64) and honors `revocations`.
- Acceptance by the Admin DA (HTTP 200, `admin_durable_state.json`) is **not** consensus
  presence; publication waits for the next Trust-Anchor round (production `period =
  unix_hour`).

### E. Reachability, diversity, duplicates
- **Reachability:** `path::guard::is_reachable(addr)` (`path/guard.rs:2954`, ADR 0040) sends
  one V3 `CREATE` with an unsupported suite and treats the relay's `RETRY` as "reachable".
  UDP, **IPv4 only**, unauthenticated (proves reachability, never identity), needs no
  consensus: the relay answers RETRY before any consensus-dependent work
  (`relay/node_loop.rs:1752` vs. `:1836`). Works for guard, mix and exit alike.
- **Diversity:** `path::net_prefix::same_subnet` (`net_prefix.rs:69`) is a pure function of two
  addresses (IPv4 /16, IPv6 /32). `DiversityValidator::check_diversity` is path-level and is
  **not** wired into admission. Rules 4/5 and the country rule need `network_attribution`,
  populated only when DirAuths have a dataset configured (CLAUDE.md, ADR 0010).
- **Duplicates:** the durable `accepted` map is keyed by fingerprint
  (`dev_admin_da.rs:272-282`); there is **no** endpoint-duplicate check anywhere.
- STUN exists but only for NodeAd announce (`relay/node_loop.rs:601-632`), not for the descriptor.

## 3. Reusable components

| Need | Reuse | Change needed |
|---|---|---|
| Identity, keys, at-rest protection | `generate_identity`, `key_protect` | none |
| Signed request artifact | `RelayDescriptor` (dual-signed) | none — embed it; no new signing code |
| Admission credential | `RelayAdmissionRoster` + `POST /submit` bearer | add optional fields (§5) |
| Reachability | `path::guard::is_reachable` | expose to reviewer command |
| Subnet check | `net_prefix::same_subnet` | none |
| ACTIVE check | `DirectoryClient::fetch_nodes` | none (optionally a thin `is_fingerprint_listed` helper) |
| Service install (Linux/Windows) | `install_node`, `install.ps1` task | add `--dir`; announce endpoint |
| Binary fetch/verify | `install.sh`/`install.ps1` | signing; call `enroll` |

## 4. Exact gaps (minimum missing pieces)

1. **Listen vs. advertised address** are one field; `0.0.0.0` is rejected (§2A).
2. **Service has no `--dir`; roots are never installed** (§2A, §2C) — the node cannot
   verify a consensus, so it cannot serve real handshakes.
3. **No network profile** (dir URL, Admin-DA submit URL, trust roots, roots fingerprint).
4. **Credential model lacks expiry, single-use, request/role/endpoint binding** (§2B).
5. **Operator binary lacks the submit client** (gated behind `authority-live`).
6. **Token is an argv value**; new path must read it from stdin/file/TTY only.
7. **No request/review/approve/reject state** and no reviewer commands.
8. **No endpoint-duplicate check; no admission-time diversity check.**
9. **No membership helper/command** for ACTIVE; local state file for pre-consensus states.
10. **Legacy hint** at `node_install.rs:452`; dead `node.toml` `dir_url`.
11. **Release:** no published release, no artifact signing, no macOS binary/unit.
12. **`install.sh` puts `ZERO_KEY_PASSPHRASE` in argv** (`env ZERO_KEY_PASSPHRASE=… zero …`,
    line 165), visible via `/proc/<pid>/cmdline` during install.

## 5. Design decisions

**D1. One token system, extended — not replaced.** `RelayAdmissionEntry` gains
`#[serde(default)]` optional fields: `expires_at`, `redeemed_at`, `request_id`,
`approved_role`, `approved_endpoint`. Old roster files parse unchanged and behave as today
(no expiry, not single-use). The "access code" is the existing 256-bit token wrapped in a
small envelope (`request_id`, `expires_at`, token) so the client can pre-check request match
and expiry; **the Admin DA is authoritative**. New `check_submission(&descriptor, token, now)`:
constant-time token match; not revoked; not expired; not redeemed; `fingerprint`, first role
and advertised endpoint equal the approved request. Any failure → the same plain `403`.
On the first `200`, the entry is marked `redeemed_at`; `is_active` stays "not revoked", so
admission persists. **Consequence:** key rotation or IP change requires a new request and
new code (fingerprint or endpoint changes); stated, not hidden.
Roster writes from the server and the CLI must become atomic (temp file + rename, lock).

**D2. Request = signed descriptor + metadata; no secrets.** `enrollment-request.json`:
`request_id` (BLAKE2b-256 of the canonical rest), `created_at`, `role`, `announce_endpoint`,
`contact`, optional `provider`/`region`/`notes`, and the dual-signed `RelayDescriptor`
(public keys only). Proof of possession comes from the descriptor signature already
produced by `build_self_descriptor`. The reviewer trusts only descriptor-derived fields;
metadata is informational. Private keys, `node.toml`, and the passphrase are never read into
the request.

**D3. Two addresses.** `--bind` (local listen, may be `0.0.0.0`) and `--announce` (public
IPv4:port, must pass `validate_announce_addr`). The descriptor endpoint and the reviewer's
probe use `--announce`. STUN may *propose* the announce address; the operator confirms — never
silently adopted.

**D4. Preparation before request (step 4).** `enroll init` installs the network profile
(roots + `--dir`), writes the unit with `--dir`, starts the service, and prints a local
preflight. The node is then probe-able (`RETRY` needs no consensus). True external
reachability can only be measured from outside, so it is the **reviewer's** check (step 6),
not the operator's.

**D5. Network profile.** A package-shipped `network-profile.toml`: `name`, HTTPS `dir_url`,
`admin_da_submit_url`, roots, `roots_fingerprint`. `enroll init` prints the roots fingerprint
and requires `--roots-fingerprint <hex>` (public, obtained from the Admin out of band) before
writing `dirauth_roots.toml`. A compromised package therefore cannot silently substitute the
authority set.

**D6. Reviewer checks (step 6), report-only until approved.** Requested role; IP/port
(`validate_announce_addr`); reachability (`is_reachable`, IPv4, UDP); descriptor signature and
fingerprint; duplicates (fingerprint in roster/accepted state; endpoint in current consensus
and in other pending requests — new small logic); `same_subnet` against every current
consensus relay; existing admission requirements (roster state, descriptor validity). The
diversity result is **advisory by default** because the current testnet places Mix1/Mix2/Exit
in one /16 by design (CLAUDE.md); enforcement is an Open question. Rules 4/5/country are
reported "not evaluable" unless the consensus carries `network_attribution`.

**D7. Separation of duties.** `approve`/`reject` (Developer) write a request state file;
`issue` (Admin) refuses unless the request is `APPROVED`. In v1 the split is an
operational/OS-permission boundary, **not** cryptographic; signed approvals are an Open
question, not assumed.

**D8. ACTIVE (step 14).** `status` performs a verified consensus fetch and reports `ACTIVE`
only if the local fingerprint is in the verified `NodeList`, is not in `revocations`, and the
local service is running. It never reads Admin-DA state as "active".

**D9. Wrapper rules.** `zero-node` (npm) only selects and execs the platform binary
(esbuild-style per-platform `optionalDependencies`), with **no `postinstall`**, no automatic
service start, npm provenance, and an explicit `sudo` prompt (no `sudo npx`). The access code
reaches the binary only via TTY/stdin. `install.sh`/`install.ps1` remain the no-Node.js path
and call the same `zero node enroll`.

**D10. Release binary features.** Operators must **not** need `authority-live` (it ships the
Admin DA and Trust Anchor; CLAUDE.md forbids combining it with `dev-fixtures`). The relay-side
`POST /submit` client (~20 lines, same wire) moves to an ungated module; the authority stack
and reviewer commands stay behind `authority-live` on authority hosts. This corrects rev 2's
"build the release with `authority-live`".

**D11. Platforms.** Linux (systemd) and Windows (Scheduled Task, `wintun.dll`) only. **No
macOS claim**: there is no macOS release asset and no launchd unit; the guide's "macOS 13+"
line must be corrected or backed by real artifacts first.

## 6. Proposed CLI

Operator (default build, ungated):
`zero node enroll init --role <guard|mix|exit> --announce <ip:port> [--bind <addr>] --network <profile> --roots-fingerprint <hex>` ·
`zero node enroll activate (--access-code-stdin | --access-code-file <path>)` ·
`zero node enroll status`.
Reviewer/Admin (`authority-live`):
`zero relay-admission request import <file>` · `request list` · `request show <id>` ·
`request review <id>` · `request approve <id> --reviewer <name>` ·
`request reject <id> --reason <text>` · `issue <id> --ttl <dur>`.
Existing `admit`/`revoke`/`list` stay; `issue` calls the same roster code.
The code is never accepted as an argv value. `submit-descriptor --token` is legacy and
should gain the same stdin/file forms.

## 7. State machine

Operator-local (`enrollment_state.json`, no secrets) and reviewer-side request file:

```
IDENTITY_CREATED → NODE_PREPARED → REQUEST_CREATED        (operator, init)
   → PENDING_REVIEW                                        (reviewer imports)
   → APPROVED | REJECTED(reason, terminal)                 (Developer)
   → CODE_ISSUED(expires_at) → CODE_EXPIRED (re-issue only)(Admin)
   → CODE_REDEEMED = AUTHORITY_ACCEPTED (HTTP 200)         (activate)
   → WAITING_FOR_CONSENSUS → ACTIVE                        (status: verified consensus only)
failures: AUTHORITY_REJECTED (403/429), REVOKED, SUPERSEDED (re-enrollment)
```
`REJECTED`/`APPROVED`/`CODE_ISSUED` reach the operator out of band in v1 (the code arriving
is the signal); only `WAITING_FOR_CONSENSUS`/`ACTIVE` are derived from the network.

## 8. Security risks

- **Cleartext bearer token** to the Admin DA (raw HTTP). Mitigated by D1 binding
  (token useless for any other descriptor, one-time, short-lived) but TLS/reverse proxy
  (ADR 0034) is still recommended.
- **Secrets in history/argv/logs/packages:** D9/§6 (stdin/TTY only); fix `install.sh` :165;
  no credential tokens in logs (CLAUDE.md).
- **Trust-root substitution** via package compromise: D5 fingerprint confirmation.
- **Roster race/corruption** with server + CLI writers: atomic writes.
- **Reachability ≠ identity** and IPv4-only (ADR 0040): a hijacked address can answer RETRY;
  descriptor signature + roster binding carry identity.
- **Weak operator identity** until ADR 0029/0031: contact is not an identity; per-operator
  caps are not enforced.
- **Endpoint spoofing** at request time: the reviewer probes the *announced* endpoint and the
  approval binds `approved_endpoint`; a later change fails `check_submission`.
- **No liveness eviction** of accepted relays (ADR 0032 unimplemented).
- **No private key leaves the host:** the request contains the public, signed descriptor only.

## 9. Files that would change (not changed by this ADR)

`src/main.rs` (subcommands) · `src/ops/node_install.rs` (announce, `--dir`, hint :452, dead
`dir_url`) · `src/identity/relay_publish.rs` (endpoint from announce; ungated submit client) ·
`src/dirauth/relay_admission.rs` (fields, `check_submission`, redeem, atomic save) ·
`src/dirauth/dev_pg5_service.rs` (pass descriptor to check; redeem on 200) ·
`src/dirauth/mod.rs` (gating) · new `src/ops/enrollment.rs` and
`src/dirauth/enrollment_review.rs` · `src/path/directory.rs` (optional listed-fingerprint
helper) · `install.sh`, `install.ps1`, `.github/workflows/release.yml` (build, signing) ·
new `packaging/npm/` · `document/NODE_INSTALLATION_AND_MIX_CONFIGURATION.md`, `info/TASKS.md` ·
new tests under `tests/`.

## 10. To verify before implementation (not assumed)

- Relay behavior when started with **no** roots/consensus (RETRY confirmed; full handshake
  fails closed — confirm the service does not exit).
- Windows path for `--dir`/announce and Scheduled Task arguments.
- Whether `verify_consensus_raw` at tip 0 in a one-shot `status` needs any extra state.

## 11. Open questions for the maintainer

1. Diversity: advisory (recommended for the current testnet) or enforcing?
2. Approvals: OS-permission separation (v1) or signed approvals?
3. Request hand-off: file (v1) or a future Admin-DA pending-queue endpoint (needs its own ADR)?
4. Which network profile ships first (testnet only)?
5. Is per-endpoint uniqueness required, or fingerprint uniqueness only?

## 12. Implementation status (working tree, not committed)

Implemented in Rust, reusing the existing identity, descriptor, admission and consensus code:

| Design item | Where |
|---|---|
| D3 listen vs. advertised address; `--announce`; wildcard bind refused without it | `ops/node_install.rs` (`InstallOptions`, `install_node_with`, `resolve_announce_addr`, `validate_listen_addr`); `identity/relay_publish.rs` (`build_self_descriptor_for`) |
| Service unit `--dir`; dead `node.toml` `dir_url` now written and documented; legacy hint replaced | `ops/node_install.rs` (`generate_systemd_unit_with`, `print_install_summary_with`) |
| D5 network profile, roots-fingerprint confirmation, atomic no-overwrite root install | `ops/enrollment.rs` (`NetworkProfile`, `roots_fingerprint`, `install_network_profile`); `zero node enroll fingerprint` (network operator publishes the value) |
| D2 request artifact (signed public descriptor + metadata; no secrets), operator state | `ops/enrollment.rs` (`EnrollmentRequest`, `LocalState`) |
| Steps 1-5 | `zero node enroll init` |
| Steps 6-7 | `dirauth/enrollment_review.rs`; `zero relay-admission request import\|list\|show\|review\|approve\|reject` (`authority-live`) |
| D1 one credential, extended | `dirauth/relay_admission.rs`: optional `expires_at`, `redeemed_at`, `request_id`, `approved_role`, `approved_endpoint`; `issue`, `check_submission`, `redeem`/`unredeem`; atomic 0600 `save`; claim/release in `dirauth/dev_pg5_service.rs` |
| Step 8 | `zero relay-admission issue <id> --ttl <dur> [--code-file <path>]` |
| Steps 9-12 | `zero node enroll activate` (stdin / 0600 file / no-echo prompt; secrets on argv refused); ungated submit client `relay_publish::submit_descriptor` (https, or loopback http only; the raw cleartext `submit_descriptor_over_http` is compiled out of the operator binary) |
| Steps 13-14, D8 | `zero node enroll status` -> `DirectoryClient::fetch_nodes`; `classify_status` |
| D10 operator binary | authority code absent from a default-feature build (verified with `strings`); `relay_admission` is now compiled only with `dev-fixtures`/`authority-live` |
| `install.sh` | runs the installer as root with `HOME` set to the service home (an unprivileged run could not write the systemd unit); passphrase only via the environment; `--announce`; optional `--network/--roots-fingerprint/--contact` drive `enroll init` |

**Deviations from the text above.** `--network` takes a profile *file path*, not a name.
`request approve` requires a stored, non-failing review (not just a fresh local check). The
`fingerprint` subcommand was added because the network operator otherwise has no way to
compute the value operators must confirm. `install.sh` no longer drops to the `zero` user for
the install step.

**Not done / remaining:** `install.ps1` enrollment integration; publishing the npm wrapper (section 14); a published,
signed release; endpoint-level duplicate detection covers open requests and the consensus only;
macOS remains unsupported. (The two items previously listed here - cleartext transport to the
Admin DA and the missing cross-process roster lock - are addressed in section 13.)

## 13. Hardening pass (transport, concurrency, status)

**Transport boundary (Admin DA).** ADR 0034 deliberately keeps the Admin DA on plain HTTP
(in-process TLS was rejected) and states the bearer token is only safe on loopback or behind an
operator-provided TLS-terminating reverse proxy; `run_admin_da_process` refuses a non-loopback
bind without relay admission. That boundary is unchanged and remains the only place plain HTTP
exists. The gap was the *client*: enrollment posted the access code with a raw TCP client to any
address. Minimum change, reusing the project's existing rule (AUTH-05, `url_validation`): the
submission URL must be `https://` (hostnames and DNS allowed, rustls via the same `reqwest`
stack the directory client uses) or `http://` to loopback only; credentials, queries, fragments,
other paths and redirects are refused. Enforced when a network profile is validated (so `init`
refuses a bad profile before writing anything), in `activate`, and in the legacy
`zero node submit-descriptor`. Verified: an `https://` endpoint that is not a trusted TLS server
receives no cleartext code (`access_code_never_reaches_an_untrusted_https_endpoint_in_cleartext`).
Not verified here: a successful handshake against a real TLS-terminating proxy (no such proxy
exists in the sandbox; the code path is the directory client's existing `reqwest`/rustls stack).
Deployment rule: publish the Admin DA only through a TLS reverse proxy that forwards to a
loopback `submission_bind`; enrollment never opens a listener and never exposes the Admin DA.

**Roster concurrency.** Atomic replace prevents torn files, not lost updates: overlapping
load-modify-save cycles start from one snapshot and the last rename wins. Measured before the
fix: 24 concurrent `relay-admission admit` processes kept only 4-9 entries (15-20 lost, 3/3
runs). Fix: one `flock`-based exclusive lock (`enrollment::lock_exclusive`, `libc` already a
dependency; exclusive-create lock file elsewhere) taken inside
`RelayAdmissionRoster::update`, which every writer now uses - the Admin DA claim/release,
`admit`, `revoke`, `issue` - plus a records lock for approve/reject/review/import/issue. Lock
order is always records lock, then roster lock. After the fix the same test keeps all entries
3/3; further tests cover writers racing a redemption and approve racing reject.

**Cold-start status.** Consensus problems are now typed (`ConsensusUnavailable`): trust roots
or URL missing, directory unreachable, nothing published yet (HTTP 404/503), other directory
error, and a served document that failed verification. An accepted node whose directory has
published nothing yet reports `WAITING_FOR_CONSENSUS`; every other failure reports
`UNVERIFIABLE` with the specific cause and exit code 3; a node that was ACTIVE is never
declared removed from an empty directory. ACTIVE remains reachable only through a
signature-verified consensus that lists the fingerprint.

**Reachability.** `review` probes exactly the announced endpoint with the ADR 0040 liveness
probe. It proves that something answers the V3 handshake at that address; it does not prove
identity (any process there can answer), and the output says so. Identity rests on the
descriptor's signature, the roster binding and the verified consensus.

**Installer and release binary.** `install.sh` does not start the service when no `--network`
profile was given (the node refuses to run without DirAuth trust roots and would crash-loop);
it prints how to enroll instead. The raw cleartext `relay_publish::submit_descriptor_over_http`
is compiled only for tests, `dev-fixtures` and `authority-live`; the operator release binary
submits through `relay_publish::submit_descriptor` (https, or loopback http). The operator
release contains `zero node enroll` and none of the roster, review or Admin DA code.

## 14. npm wrapper (implemented, unpublished)

`packaging/npm/` holds the launcher (`@zero-protocol/node`), an esbuild-style set of platform
packages (`-linux-x64`, `-linux-arm64`) and `scripts/build-packages.mjs`, following D9: no
lifecycle scripts, no `sudo`, no network access, no argument logging, and the access code only
via inherited stdin/TTY. Beyond D9, the launcher pins the SHA-256 of each platform binary and
refuses to run one that is unpinned or different (fail closed), and the builder verifies each
release tarball against `SHA256SUMS.txt`, allow-lists archive members and checks the ELF CPU.
**Name deviation:** `zero-node` is already registered on npm by an unrelated 2022 package, so
scoped names are used; the `@zero-protocol` organisation must be claimed before publishing.
Linux only (D11). Tests: `node --test packaging/npm/test/*.test.mjs` (19, including the real
operator binary run through the launcher and a check that `--access-code <value>` is refused
without echoing the value), run in CI as `npm-launcher`. `.github/workflows/publish-npm.yml` is a
manual (`workflow_dispatch`) build-then-publish workflow: the build job is secret-free and
dry-run by default, the publish job needs the `npm-publish` Environment approval and publishes
with provenance, platform packages first. It has not been run. **Not done:** claiming the npm
organisation, running the workflow, a signed release, Windows.

## Related ADRs
Builds on ADR 0034 (extended, not replaced). ADR 0040 (reachability probe reused).
ADR 0029/0031/0032/0033 unimplemented; this design does not depend on them.
