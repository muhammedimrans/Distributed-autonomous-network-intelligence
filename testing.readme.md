# Zero Protocol — V3 Test Environment: Testing Guide

Authoritative, repo-verified guide to building, testing, and exercising the current
V3 test environment end-to-end: Authority → Directory/Consensus → Guard/Mix1/Mix2/Exit
→ V3 client (TUN + SOCKS5).

**Status of this document:** every command that touches *this repository* (build,
test, `grep`, source line references) was run or read directly against the checked-out
tree while writing this guide. Every command that touches *live infrastructure*
(Authority VM, relay SSH/systemd, a specific completed test run's pass/fail numbers)
is marked as such — go to the relevant host to execute it; this document does not
assert a live result it did not itself observe.

---

## 0. How to read this document

| Marker | Meaning |
|---|---|
| `[REPO-VERIFIED]` | Confirmed directly from source/config in this checkout. |
| `[LIVE-RECORDED]` | A result recorded from a prior live test run in this environment. Treat as a reference point, not a guarantee for your run. |
| `[OPERATOR-SUPPLIED]` | A value (IP, VM name, binary hash) that belongs to live infrastructure outside this repository — not something `grep`/`cargo` can confirm. Verify it live before trusting it. |
| ⚠️ **TEMPORARY TEST OVERRIDE** | See [Section 14](#14-temporary-test-override--read-this-before-anything-else). |

---

## 1. Environment / Repository Checks

Run from the repository root.

### `pwd`
- **Verifies:** you are in the right checkout.
- **Expected:** `/home/zero/DANI` (or wherever this clone lives).

### `git status --short`
- **Verifies:** working-tree cleanliness before you start.
- `[REPO-VERIFIED]` at time of writing, this tree has local, uncommitted changes:
  ```
   M CLAUDE.md
   M src/daemon.rs
   M src/path_selection.rs
   M tests/phase5_path_selection_tests.rs
  ```
  If your tree differs, that's expected — this is a live development checkout, not a tagged release.

### `git branch --show-current`
- **Expected:** `main` `[REPO-VERIFIED]`.

### `git log -1 --oneline`
- `[REPO-VERIFIED]` at time of writing: `ecfff6f docs: add Authority node automation runbook`.

### `rustc --version` / `cargo --version`
- **Verifies:** your toolchain can build this crate (edition 2021, per `Cargo.toml`).

### `uname -a`
- **Verifies:** platform, for interpreting any OS-specific failure (this environment is Linux/WSL2).

### `git remote -v`
- **Verifies:** where `origin` points.
- `[REPO-VERIFIED]`: this repo's remote is
  `origin git@github.com:muhammedimrans/Distributed-autonomous-network-intelligence.git`
  — an SSH URL authenticated by an SSH key (`~/.ssh/config` pins `IdentityFile
  ~/.ssh/github_zero` for `github.com`), **not** an HTTPS URL with an embedded
  token, so it is safe to print as-is here.
- **If your remote is an HTTPS URL with an embedded credential** (`https://<token>@github.com/...`),
  do **not** run `git remote -v` and paste the result anywhere. Instead:
  ```
  git remote get-url origin | sed -E 's#(https://)[^@]+@#\1<redacted>@#'
  ```
  This prints the host/path with the credential masked.

---

## 2. Source / V3 Reference Checks

These greps are how every repo-specific fact in this document was confirmed — use
them the same way to re-verify anything after a future code change, and prefer
`rg` if it's installed (falls back to `grep -R` identically for these patterns;
`[REPO-VERIFIED]` both work here since none of these patterns rely on `rg`-only
features).

```bash
grep -Rni "ZERO_REQUIRE_V3" src .
grep -Rni "ZERO_V3_TEST_ALLOW_SAME_SUBNET" src .
grep -Rni "TcpFlowAffinity" src .
grep -Rni "MAX_TCP_FLOW_AFFINITY_ENTRIES" src .
grep -Rni "tcp_flow_key" src .
grep -Rni "require_v3" src .
grep -Rni "sphinx" src .
grep -Rni "path_selection" src .
```

Useful follow-ups confirmed while writing this guide (exact locations, so you don't
have to re-derive them — but re-run the greps above if the code has moved on):

- `ZERO_REQUIRE_V3` is read once, in `src/config.rs` (`Config::from_env`-style
  loader): only `"1"` or `"true"` (case-insensitive) sets `cfg.require_v3 = true`;
  any other value, including unset, leaves the existing/default value untouched.
- `ZERO_V3_TEST_ALLOW_SAME_SUBNET` — the literal constant is
  `path_selection.rs`'s `DiversityValidator::V3_TEST_ALLOW_SAME_SUBNET_ENV = "ZERO_V3_TEST_ALLOW_SAME_SUBNET"`,
  checked by `same_subnet_test_override_enabled()`, which requires the value to be
  **exactly** `"1"` (not `"true"`).
- `TcpFlowAffinity`, `MAX_TCP_FLOW_AFFINITY_ENTRIES`, `tcp_flow_key` all live in
  `src/daemon.rs`, just above `MultiCircuit`'s definition and near the top of the
  file (search for `TCP flow → circuit affinity`).

Once you know the exact range, inspect it directly rather than re-searching:

```bash
grep -n "struct TcpFlowAffinity" -A 5 src/daemon.rs   # find the current line number first
sed -n '<that-line>,+80p' src/daemon.rs
```

Do this same "grep for the anchor, then `sed -n`" pattern for `path_selection.rs`'s
`DiversityValidator`/`check_diversity` rather than trusting a hardcoded line range —
this file is actively changing in the current working tree.

---

## 3. Format / Build

Run from the repository root.

```bash
cargo fmt --check
```
- **Verifies:** formatting matches `rustfmt` defaults for the whole workspace.
- **Note:** `cargo fmt --check` with no path checks the whole crate; to check one
  file only, `cargo fmt --check -- src/daemon.rs`.

```bash
cargo build --release --bin zero
```
- **Verifies:** the client/relay/node binary compiles.
- `[REPO-VERIFIED]`: `Cargo.toml` defines **three** `[[bin]]` targets —
  `zero` (`src/main.rs`), `sign_descriptor_vector`, and
  `gen_consensus_verify_vectors` (the latter needs `--features dev-fixtures`) —
  plus one `[lib]` target, `zero_protocol` (`src/lib.rs`). **There is no binary
  named `daemon`** — `daemon` is a *subcommand* of the `zero` binary
  (`zero daemon ...`), not a binary of its own. Any command below referencing
  `target/release/daemon` is wrong; the correct path is `target/release/zero`.

```bash
sha256sum target/release/zero
```
- **Verifies:** the exact binary you built, for comparison against a known-good hash.
- `[LIVE-RECORDED]` current known-good client binary hash, produced by this exact
  build command against this exact source tree (see [Section 31](#31-current-known-good-test-run)):
  ```
  44f2304356a0115911046870c8b52e72ff9ad26a7d3a2f8f012ac12a83d24816
  ```

```bash
ls -lh target/release/
```
- **Verifies:** the binary exists and its rough size/mtime, as a sanity check that the build actually ran.

---

## 4. Test Commands

`[REPO-VERIFIED]` — this is the part where the request as originally phrased
(`cargo test --lib daemon::tests`, `cargo test --lib forwarder`) does not match
this repository's structure, corrected below.

**Why `--lib` doesn't reach these tests:** `src/main.rs` declares `mod daemon;`,
`mod forwarder;`, `mod socks5;`, `mod tun_stack;`, `mod node_loop;`, `mod circuit;`
(private module declarations — no `pub`). `src/lib.rs` does **not** declare any of
these (confirm with `grep -n '^pub mod ' src/lib.rs` — `daemon` and `forwarder`
are absent from that list). Some modules genuinely exist in *both* trees
(`path_selection`, `onion_fwd`, `onion_bwd`, `sphinx`, `wire_cell`, `handshake_*`,
`hs_v3`, …) and are reachable via `--lib`; `daemon`/`forwarder`/`socks5`/`tun_stack`
are **bin-only** and only compiled — and therefore only test-discoverable — under
`--bin zero`.

There is also no module literally named `daemon::tests` — `daemon.rs`'s test
modules are named for what they cover, e.g. `tcp_flow_affinity_tests`,
`nat_punch_scope_tests`, `f036_stopgap_tests` (confirm with
`grep -n '^mod ' src/daemon.rs` or `grep -n '#\[cfg(test)\]' -A1 src/daemon.rs`).

**Verified working commands** (all run successfully against this tree while writing this guide):

```bash
# TCP flow affinity regression tests (Section 25's subject)
cargo test --release --bin zero tcp_flow_affinity_tests

# Every test in daemon.rs (all its #[cfg(test)] modules)
cargo test --release --bin zero daemon::

# Every V3-prefixed unit test across the whole bin (handshake, hs_v3,
# socks5's V3 bridge, forwarder's V3 TCP bridge, transport obfuscation)
cargo test --release --bin zero v3_

# Exit-side V3 TCP flow table — confirms Exit CID-scoping behavior
cargo test --release --bin zero forwarder::

# The entire bin test suite
cargo test --release --bin zero
```

`[LIVE-RECORDED]` result of the last full run of `cargo test --release --bin zero`
(no filter) against this tree, including the TCP flow affinity work in
Sections 25/29-C:

```
test result: ok. 854 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

Do **not** assume this number stays 854 — re-run it; treat only the "0 failed" shape as the thing to reproduce.

**Additional relevant integration test target**, found by inspecting `tests/`:

```bash
cargo test --release --test phase5_path_selection_tests
```
- **Verifies:** path selection / diversity behavior (`tests/phase5_path_selection_tests.rs`), separate from the `--bin zero` unit tests above — this is a standalone integration test binary.
- `[LIVE-RECORDED]` known pre-existing, unrelated failures in this file as of this
  tree's current (uncommitted) state: `test_sublinear_stake_curve` and
  `test_guard_manager_mutual_diversity_generation` — both stake-curve-math and
  guard-diversity-generation assertions, **unrelated to circuit selection or TCP
  flow affinity**. `git status --short` (Section 1) shows `path_selection.rs` and
  this test file were already modified in the working tree independent of the
  daemon.rs/TCP-affinity work — do not assume every future failure here is new;
  check `git diff -- src/path_selection.rs tests/phase5_path_selection_tests.rs`
  first to see if it's this same pre-existing state.
- 11 of the 13 tests in this file passed at time of writing.

---

## 5. Authority Connection

`[OPERATOR-SUPPLIED]` — these values come from the current test environment, not
from this repository; verify them live rather than assuming they never change.

```bash
gcloud compute ssh zero-authority-test \
  --zone europe-west4-a \
  --project project-636a6b92-7c69-4ba0-b34
```
- **Where:** your workstation (needs `gcloud` authenticated against the right GCP account).
- **Verifies:** you can reach the Authority VM at all.
- **Environment reference:** VM `zero-authority-test`, zone `europe-west4-a`, project `project-636a6b92-7c69-4ba0-b34`, public IP `34.32.233.124`, internal IP `10.164.0.2`.

Once connected:

```bash
tmux ls
tmux attach -t zero-authority
```
- **Verifies:** whether the Authority's components (Admin-DA, TA1, TA2, Merger) are running in a known tmux session, and lets you inspect their live output without restarting anything.
- If `tmux attach` reports no such session, do **not** start one yourself as a troubleshooting step — that changes live state. Note it and report it.

```bash
ps -ef | grep -i zero
pgrep -af zero
```
- **Verifies:** which `zero`-related processes are actually running, independent of tmux session naming.
- **Do not kill anything** found here — these are read-only inspection commands.

---

## 6. Authority Port Checks

`[OPERATOR-SUPPLIED]` port mapping for this environment:

| Port | Component |
|---|---|
| 8091 | Admin-DA submission |
| 8092 | Vote export |
| 8093 | Measurement export |
| 8094 | TA1 partial signing |
| 8095 | TA2 partial signing |
| 8096 | Merger published consensus |

```bash
ss -lntp | grep -E '8091|8092|8093|8094|8095|8096'
```
- **Where:** on `zero-authority-test`.
- **Verifies:** which of the six expected ports are actually bound and listening, and by which process.
- **Failure interpretation:** a missing port means that component isn't running or isn't bound where expected — cross-reference against `tmux ls`/`pgrep -af zero` (Section 5) before assuming it crashed.

```bash
curl -s http://127.0.0.1:8091/
curl -s http://127.0.0.1:8096/
```
- **Where:** on `zero-authority-test` (these are loopback-bound, per the port table above — do not expect them reachable from outside the VM).
- **Verifies:** whether the Admin-DA submission and Merger-published-consensus endpoints respond at all.
- This repository's own `metrics.rs`/`node_monitor.rs` module documents a `/metrics`
  Prometheus-format endpoint pattern for relay/node monitoring (`[metrics] listening
  on http://{addr}/metrics`), but that is a **different** subsystem (node health
  metrics) from the Authority's Admin-DA/Merger ports above — do not assume 8091/8096
  serve Prometheus text. **Record the actual response (or its absence/connection-refused)
  rather than assuming a JSON or HTML shape** — this document does not claim a specific
  body for these two endpoints because it was not independently confirmed against the
  live Authority while writing this guide.

---

## 7. Directory / Consensus Checks

```bash
curl -k https://dir.0protocol.net/api/v1/consensus
curl -ks https://dir.0protocol.net/api/v1/consensus | jq
```
- **Where:** anywhere with network access to the directory endpoint (client machine is fine).
- **Verifies:** the published consensus document is reachable and is valid JSON.

`[REPO-VERIFIED]` consensus document schema — `ConsensusDocument` in
`src/dirauth/consensus.rs`:

```rust
pub struct ConsensusDocument {
    pub doc_type: String,
    pub schema: u32,
    pub protocol_versions: Vec<String>,
    pub min_client_version: String,
    pub period: u64,
    pub valid_from: String,
    pub valid_until: String,
    pub prev_hash: String,
    pub params: BTreeMap<String, u64>,
    pub relays: Vec<RelayListing>,
    pub families: Vec<Vec<String>>,
    pub bandwidth_weights: BTreeMap<String, u64>,
    pub shared_random: String,
    pub revocations: Vec<String>,
    pub network_attribution: Vec<RelayNetworkInfo>,   // optional, default empty
    pub merkle_knowledge_root: Option<String>,        // optional
    pub signatures: Vec<SignatureEntry>,
}
```

and `RelayListing` (`src/dirauth/vote.rs`):

```rust
pub struct RelayListing {
    pub fingerprint: String,
    pub roles: Vec<String>,
    pub identity: Vec<IdentityKey>,
    pub onion_keys: OnionKeys,      // { x25519: String, ml_kem_768: String }
    pub endpoints: Vec<Endpoint>,
    pub capabilities: Vec<String>,
    pub exit_policy: ExitPolicy,
    pub bandwidth: Bandwidth,
    pub family: Vec<String>,
    pub contact: String,
    pub stake: Stake,
    pub version: String,
    pub published: String,
}
```

Verified `jq` extraction commands, matching the schema above exactly (no invented paths):

```bash
# Protocol version(s) this consensus declares
curl -ks https://dir.0protocol.net/api/v1/consensus | jq '.protocol_versions'

# Minimum client version required
curl -ks https://dir.0protocol.net/api/v1/consensus | jq '.min_client_version'

# Current consensus period
curl -ks https://dir.0protocol.net/api/v1/consensus | jq '.period'

# valid_from / valid_until window
curl -ks https://dir.0protocol.net/api/v1/consensus | jq '{valid_from, valid_until}'

# Relay count
curl -ks https://dir.0protocol.net/api/v1/consensus | jq '.relays | length'

# Relay roles (per relay)
curl -ks https://dir.0protocol.net/api/v1/consensus | jq '.relays[] | {fingerprint, roles}'

# Revocation state
curl -ks https://dir.0protocol.net/api/v1/consensus | jq '.revocations'

# Trust/signature evidence (who signed, with what algorithm)
curl -ks https://dir.0protocol.net/api/v1/consensus | jq '.signatures[] | {alg, key_id}'
```

**V3 capability is not a literal string in `capabilities`.** `[REPO-VERIFIED]`:
`RemoteNode::is_v3_capable()` (`src/directory.rs`) checks whether the relay's
`ml_kem_768` field is a *valid, correctly-shaped ML-KEM-768 hex key*
(`ml_kem_768_hex_is_valid(...)`), not a flag in the `capabilities` list. To check
V3 eligibility per relay from the raw consensus JSON:

```bash
curl -ks https://dir.0protocol.net/api/v1/consensus | \
  jq '.relays[] | {fingerprint, roles, ml_kem_768: .onion_keys.ml_kem_768}'
```
A relay is V3-eligible only if `ml_kem_768` is present and correctly formed (1184
bytes hex-encoded, per the doc comment on `OnionKeys::ml_kem_768` in
`src/descriptor.rs`) — this document does not reproduce the validator's exact
length/format check inline; read `ml_kem_768_hex_is_valid` in `src/directory.rs`
if you need to replicate it outside the client.

The live daemon log itself already reports the trust-anchor verification result in
one line (see Section 16) — that `trust_k=N` value is a **client-side verification
parameter** (minimum distinct trust anchors required), computed by
`src/directory.rs`'s consensus-verification code, not a field present in the raw
consensus JSON — don't `jq` for `.trust_k`, it isn't there.

---

## 8. Relay SSH Connections

`[OPERATOR-SUPPLIED]` addresses for this environment:

```bash
ssh root@89.167.84.13      # Guard
ssh root@204.168.177.167   # Mix1
ssh root@204.168.174.147   # Mix2
ssh root@204.168.195.49    # Exit
```

`[REPO-VERIFIED]`: this workstation's `~/.ssh/config` already pins
`IdentityFile ~/.ssh/zero_nodes` and `User root` for exactly these four host IPs,
so the bare `ssh root@<ip>` form above resolves correctly without extra flags.

**Do not** pass a password on the command line, embed one in a script, or use
`sshpass` — none of that is needed here since key-based auth is already configured.

---

## 9. Relay Service Status

`[OPERATOR-SUPPLIED]` service names for this environment: `zero-guard.service`
(Guard), `zero-mix.service` (Mix1 and Mix2 — both run the same `mix` role service
name), and `zero-exit.service` (Exit).

`[REPO-VERIFIED]` these names match this repository's own naming convention:
`src/node_install.rs`'s `write_systemd_unit`/`enable_systemd_unit` generate/enable
`format!("zero-{}.service", role.as_str())`, where `NodeRole::as_str()` returns
exactly `"guard"`, `"mix"`, or `"exit"` (`src/node_install.rs`). **No static
`.service` unit files exist in this repository** — units are generated at install
time by that code, not checked in — so the names above are consistent-with, not
literally sourced from, a file in this tree.

```bash
# Guard
systemctl status zero-guard.service
systemctl is-active zero-guard.service
systemctl is-enabled zero-guard.service
systemctl show zero-guard.service -p NRestarts

# Mix (Mix1 and Mix2 — same service name, different hosts)
systemctl status zero-mix.service
systemctl is-active zero-mix.service
systemctl is-enabled zero-mix.service
systemctl show zero-mix.service -p NRestarts

# Exit
systemctl status zero-exit.service
systemctl is-active zero-exit.service
systemctl is-enabled zero-exit.service
systemctl show zero-exit.service -p NRestarts
```
- **Where:** on the respective relay host, via SSH (Section 8).
- **Verifies:** the service is loaded, currently running, set to start on boot, and its restart count (a high/climbing `NRestarts` indicates a crash loop, not a healthy process — see Section 12 for distinguishing this from a one-off restart).
- **Do not** `systemctl restart`/`stop`/`start` anything as part of this check.

---

## 10. Relay Systemd Configuration

```bash
systemctl cat zero-guard.service
systemctl cat zero-mix.service
systemctl cat zero-exit.service
```
- **Where:** on the respective relay host.
- **Verifies:** the exact unit file content — `ExecStart`, working directory, environment — currently in effect (may differ from whatever is checked into any deploy script if it was hand-edited on the box).

**Specifically verify `--dir` is present:**

```bash
systemctl cat zero-guard.service | grep -- '--dir'
systemctl cat zero-mix.service   | grep -- '--dir'
systemctl cat zero-exit.service  | grep -- '--dir'
```
- **Expected (known-good):** each line includes `--dir https://dir.0protocol.net`.

**Why this specific check matters**, `[REPO-VERIFIED]`: `src/main.rs` parses `--dir`
by scanning args for `"--dir"` and falling back to `directory::DEFAULT_DIRECTORY_URL`
if it's absent:

```rust
.find(|w| w[0] == "--dir")
...
.unwrap_or(directory::DEFAULT_DIRECTORY_URL)
```

and `src/directory.rs` defines:

```rust
pub const DEFAULT_DIRECTORY_URL: &str = "http://127.0.0.1:8080";
```

If a relay's systemd unit is missing `--dir`, that relay silently falls back to a
loopback URL that has nothing listening on it in this environment — it never
reaches the real Authority-published consensus, so it never learns the real relay
set or trust roots. This is the verified historical root cause behind the "relay
receives packets but does not process CREATE" symptom in
[Section 29-B](#b-relay-receives-packets-but-does-not-process-create).

**Do not edit the unit file as part of this check.**

---

## 11. Relay UDP Listening

`[OPERATOR-SUPPLIED]` port assignments, matching `zero node <bind_addr> [level]`'s
role-based bind convention in this environment:

```bash
ss -lunp | grep 9001   # Guard
ss -lunp | grep 9002   # Mix1
ss -lunp | grep 9003   # Mix2
ss -lunp | grep 9004   # Exit
```
- **Where:** on the respective relay host.
- **Verifies:** the relay process actually has its V3 UDP port bound.

```bash
ss -lunp
```
- Full listener list, useful if the expected port isn't showing up filtered and you need to see what *is* bound.

---

## 12. Relay Logs

```bash
journalctl -u zero-guard.service --since "30 min ago" --no-pager
journalctl -u zero-mix.service   --since "30 min ago" --no-pager
journalctl -u zero-exit.service  --since "30 min ago" --no-pager
```
- **Where:** on the respective relay host.
- **Verifies:** recent activity/errors for that service.

```bash
journalctl -u <service> --since "1 hour ago" --no-pager | grep -Ei "error|warn|fail|panic"
```
- **Verifies:** a filtered view for anything that looks like trouble.
- **Do not treat every match as fatal.** This codebase's own diversity-bypass
  warning (Section 14) deliberately prints a line containing `WARNING` on every
  packet/path-selection decision it affects — that is expected, loud-by-design
  output for the temporary test override, not a failure. Likewise a transient
  `V3 EXTEND timeout for hop N — retry sleep 300ms` (client-side, see Section 16)
  is a retry message, not necessarily a final failure — check whether the
  subsequent attempt succeeded before concluding anything is actually broken.

**Distinguishing states, based on this environment's actual log vocabulary**
(confirmed against a real client-side run — relay-side wording should be read
directly off the relay's own log, not assumed identical):

- **Healthy consensus fetch:** a line resembling `[directory] ✓ consensus verified & accepted: period=<N> valid_until=<timestamp> trust_k=<N> (ML-DSA-65 + Ed25519 dual-verified against >= k distinct trust anchors)`.
- **Circuit/forwarding activity:** repeated `[health] circuit[<N>] V3 return liveness timestamp updated` lines during an active session — this is expected, frequent, and not itself evidence of a problem.
- **Startup/restart loop:** a `NRestarts` value (Section 9) that keeps climbing between checks, or repeated `Killing stale daemon (PID ...)` / `Force-killing stale daemon` lines in quick succession.
- **Actual fatal failure (client-side):** an explicit `FAILED` on the *final* attempt of a circuit build (not a mid-sequence retry that a later `attempt N OK` line resolves), or `[daemon→v3] V3 return peel/open FAILED`.

---

## 13. Relay Binary Fingerprint

```bash
systemctl show <service> -p ExecStart
```
- **Where:** on the respective relay host.
- **Verifies:** the exact executable path and arguments systemd is actually configured to run — **do this before** assuming a binary path for the `sha256sum` check below, since this repository does not hardcode a relay deployment path (no checked-in unit files, per Section 9).

```bash
sha256sum /usr/local/bin/<verified-binary-path>
```
- Substitute `<verified-binary-path>` with whatever `ExecStart` actually reported — do not assume `/usr/local/bin/zero` without confirming it.
- `[OPERATOR-SUPPLIED]` current expected relay binary hash for this environment:
  ```
  bbd0dd493a6ec30d6549f85bb6a84da9b15a3bdbbc1c3e2ec9fa1b53ecd619e2
  ```
  This value was supplied for this environment, not independently reproduced by a
  build in this session — treat a mismatch as significant, but verify against the
  relay's own release/build record before assuming the deployed binary is wrong.

---

## 14. Temporary Test Override — Read This Before Anything Else

> ⚠️ **This section documents a TEMPORARY, TEST-ONLY behavior. It is not a
> permanent architecture change, and must not be described as one.**

```bash
export ZERO_REQUIRE_V3=1
export ZERO_V3_TEST_ALLOW_SAME_SUBNET=1
```

```bash
env | grep '^ZERO_'
```
- **Verifies:** both variables (and any other `ZERO_*` overrides) are actually set in your current shell before you connect — a very common source of "why is this behaving like the old path" confusion is a forgotten `export`.

### Node-rule switches (1 = relax, 0 = enforce)

The client binary must be built with the test-only feature, otherwise these
variables are ignored:

```bash
cargo build --release --bin zero --features testnet-unsafe-diversity
```

| Variable | Relaxes |
|---|---|
| `ZERO_V3_TEST_ALLOW_SAME_SUBNET` | same IPv4 /16 / IPv6 /32 (Rule 3) |
| `ZERO_V3_TEST_ALLOW_SAME_AS` | same AS number (Rule 4) |
| `ZERO_V3_TEST_ALLOW_SAME_PROVIDER` | same hosting provider (Rule 5) |
| `ZERO_V3_TEST_ALLOW_SAME_COUNTRY` | guard and exit in the same country |
| `ZERO_V3_TEST_RELAX_NODE_RULES` | all four at once |

```bash
# All node-placement rules off for this Hetzner testnet:
export ZERO_V3_TEST_RELAX_NODE_RULES=1
# ...but keep, say, the country rule on:
export ZERO_V3_TEST_ALLOW_SAME_COUNTRY=0
# Back to full enforcement:
unset ZERO_V3_TEST_RELAX_NODE_RULES ZERO_V3_TEST_ALLOW_SAME_SUBNET \
      ZERO_V3_TEST_ALLOW_SAME_AS ZERO_V3_TEST_ALLOW_SAME_PROVIDER ZERO_V3_TEST_ALLOW_SAME_COUNTRY
```

Only the client reads them (relays and authorities never do). Fingerprint
uniqueness and operator-family exclusion cannot be relaxed.

The AS / provider / country rules only bite when the consensus carries
`network_attribution`, which the Admin DAs publish from a local dataset set
with `network_attribution_dataset = "/path/to/attribution.csv"` in the Admin
DA config (format and converter: `src/dirauth/attribution.rs`,
`scripts/build_attribution_dataset.py`). Each Admin DA logs
`network_attribution: N network(s) loaded` (or `no dataset configured`) at
startup. With a dataset on this testnet, Mix1/Mix2/Exit in one hosting network
need `ZERO_V3_TEST_ALLOW_SAME_AS=1` and `ZERO_V3_TEST_ALLOW_SAME_PROVIDER=1`
(or `ZERO_V3_TEST_RELAX_NODE_RULES=1`) as well as the subnet switch. Each bypass prints
a `[security] ERROR: <VARIABLE> — bypassing the <rule> ...` line. See ADR 0035
(update of 2026-09-26) and `path_selection::DiversityTestOverride`.

### `ZERO_REQUIRE_V3=1`

`[REPO-VERIFIED]` (`src/config.rs`): forces `require_v3 = true`. This makes the
client build circuits exclusively through the real V3 onion data plane — no
fallback to the legacy/classical path. This is intentional for this test: it is
specifically exercising pure V3, not a mixed or fallback mode.

### `ZERO_V3_TEST_ALLOW_SAME_SUBNET=1`

`[REPO-VERIFIED]` (`src/path_selection.rs`, `DiversityValidator`): this is a
**narrow, explicit, opt-in bypass of exactly one diversity rule** — the IPv4 `/16`
/ IPv6 `/32` same-subnet isolation check — and nothing else.

**Why it exists in this environment:** normal V3 path selection requires every hop
in a circuit to be in a distinct IPv4 `/16` (or IPv6 `/32`). This environment's
current relay topology does not satisfy that:

| Relay | Address | `/16` |
|---|---|---|
| Guard | 89.167.84.13 | 89.167.0.0/16 |
| Mix1 | 204.168.177.167 | 204.168.0.0/16 |
| Mix2 | 204.168.174.147 | 204.168.0.0/16 |
| Exit | 204.168.195.49 | 204.168.0.0/16 |

Mix1, Mix2, and Exit share `204.168.0.0/16` — without the override, the diversity
validator **correctly and deterministically rejects** any 4-hop path using all
three, which is why the error in
[Section 29-A](#a-no-candidate-nodes-available-for-role-mix2) can occur on this
topology without it.

**What it does NOT change** (`[REPO-VERIFIED]`, per the constant's own doc
comment in `path_selection.rs`): fingerprint uniqueness, operator-family
exclusion, AS-number isolation, hosting-provider isolation, guard-exit
country/AS separation, V3 capability filtering, revocation checking, online
status, protocol-version/trust verification, and role-pool requirements are all
**still fully enforced**. Only the one same-subnet check is skipped.

**It is loud by design.** Every time it takes effect, it prints:
```
[diversity] WARNING: ZERO_V3_TEST_ALLOW_SAME_SUBNET=1 — bypassing IPv4/16 same-subnet rule for '<addr>' vs hop N '<addr>' (TESTING ONLY, not for production — see V3_TEST_ALLOW_SAME_SUBNET_ENV doc comment)
```
This is expected, per-decision output for as long as the override is active — not
a sign of a new problem each time it appears in a log.

**Client-side only:** `[REPO-VERIFIED]` — the constant and the check it bypasses
live entirely in client-side path-selection code. Nothing in Authority, relay, or
consensus-generation code reads this variable.

**This is not for production**, and it must be removed (along with its dedicated
tests in `tests/phase5_path_selection_tests.rs`) once Mix2 and Exit are re-homed to
genuinely distinct `/16` networks — at that point it becomes dead code, per
`CLAUDE.md`'s own instruction, not something to leave "just in case."

### 14-B. Circuit lifecycle switches (ADR 0038)

These are ordinary runtime settings, not diversity-rule bypasses, and they
work in every build. Set them on the **client** daemon.

| Variable | Values | Effect |
|---|---|---|
| `ZERO_V3_REKEY_INTERVAL_S` | integer ≥ 10 | Shortens the epoch rekey interval (consensus `rekey_interval_s`, default 600 s) so a rollover can be watched quickly. It can only shorten: a value ≥ the consensus value, < 10, or not a number is ignored. |
| `ZERO_LINK_PADDING` | `1` / `0` | Client↔guard link padding (default **on**, config `link_padding`). On: every idle 20 ms slot each V3 circuit sends one PADDING cell (≈50 cells/s ≈ 0.5 Mbit/s per circuit), and the guard answers with backward padding when its return direction was idle. `0` turns both off. The client log states the choice at connect (`[v3] link padding: on …` / `OFF …`). Check it on a guard with `curl -s 127.0.0.1:<monitor-port>/metrics \| grep zero_link_padding_cells_total` — it climbs ~50/s per idle client when on and stays flat when off. |
| `ZERO_LOOP_CELLS` | `1` / `0` | L3 loop cells (default **on** at L3, config `loop_cells`). Each V3 circuit sends loop cells to its exit at the consensus `loop_rate_l3` (4/min) with random spacing; the exit echoes them. A loop not back in 10 s is logged as lost; 3 lost in a row rebuilds the circuit. `0` turns them off. The client log states the choice (`[v3] loop cells: on …` / `OFF …`) and prints `first loop returned from the exit` once loops work. |
| `ZERO_V3_LOOP_RATE_PER_MIN` | 1–60 | Raises (never lowers) the loop rate so loops can be watched quickly, e.g. `60`. |
| ~~`ZERO_RELAY_ACCEPT_CLASSICAL`~~ | — | **Removed in P3-10** along with the `relay_accept_classical` config key. The relay has no classical plane left to accept or refuse: the classical handshakes, cells, Sphinx and the exit's `ZERO_PROXY` direct-TCP listener are deleted from the source, not switched off. A relay now logs `V3-only relay (classical plane removed)` at startup and there is nothing to set. |
| `ZERO_V3_CIRCUIT_LIFETIME_S` | integer ≥ 20 | Shortens the circuit lifetime (consensus `circuit_max_lifetime_s`, default 3600 s). At the lifetime (minus up to 10 % jitter) the client builds a fresh circuit, switches to it, and sends DESTROY on the old one; the log shows `reached its lifetime — rotating` then `rebuilt successfully`. Shorten-only, like the rekey switch. |

Each rollover prints `[v3] rekey: epoch N` in the client log. To watch one on
the testnet:
```bash
export ZERO_V3_REKEY_INTERVAL_S=10
# start the client (§15), browse for >10 s, then:
grep "\[v3\] rekey" ~/.zero/daemon.log   # or wherever the daemon logs
```
Circuits are also torn down on the wire (DESTROY) on disconnect, on
rotation and when a relay drops a session; each relay's
`zero_circuits_active` gauge on `--monitor-port` counts its live V3 sessions.

Traffic must keep flowing across the rollover; the automated proof is
`cargo test --features dev-fixtures,payments_bprime --test pg5_v3_real_traffic_test test_real_traffic_survives_epoch_rekey`
(needs `scripts/setup_test_ip_aliases.sh add lo`, root).

---

## 15. Start V3 Client

```bash
sudo --preserve-env=HOME ./target/release/zero daemon --connect 3
```
- **Where:** the client machine, repository root, with `ZERO_REQUIRE_V3` and
  `ZERO_V3_TEST_ALLOW_SAME_SUBNET` already exported in the current shell (Section 14).
  `sudo --preserve-env=HOME` is required so the daemon (running as root, needed for
  TUN device creation) still resolves config/state under your real `$HOME`
  (`~/.zero_protocol/`), not root's.
- **Do not invent additional flags.** `[REPO-VERIFIED]` the daemon subcommand's
  full usage, from `zero --help`:
  ```
  sudo zero daemon                     ← start background daemon
  zero daemon --status                 ← show status
  zero daemon --connect 2              ← connect at L2
  zero daemon --disconnect             ← disconnect
  ```
  `--connect 3` connects at privacy level L3 (the level this whole test environment targets).

**Expected known-good state**, printed to stdout on success:
```
✓ Connected at L3
```

If it hangs or prints something else, do not immediately re-run it in a second
shell — check `zero daemon --status` (below) first, since a stale daemon from a
previous run can still be holding state.

```bash
sudo ./target/release/zero daemon --status
```
- **Verifies:** current connection state as the daemon itself reports it (this
  reads `/var/run/zero/status.json`, which the daemon writes).
- `[LIVE-RECORDED]` known-good shape of that file while connected:
  ```json
  {
    "state": "connected",
    "level": 3,
    "level_name": "L3 (Selective Mixnet)",
    "circuit": "Client → <guard> → <mix1> → <mix2> → <exit> [r0]",
    "interface": "zp0",
    "bytes_sent": 0,
    "bytes_recv": 0,
    "connected_at": <unix-timestamp>,
    "version": "0.1.0-alpha.1"
  }
  ```
  `bytes_sent`/`bytes_recv` being `0` at this point is expected — those counters
  reflect the daemon's own accounting, not raw interface traffic (see Section 17
  for the interface-level counters, which *do* move).

---

## 16. Circuit Verification

The daemon prints its build progress to whatever terminal/log file is capturing
its stdout (a `sudo ... | tee /path/to/log.log` pattern, if you want a persistent
copy — this document does not assume a specific log path since the daemon itself
doesn't write one by default; `/var/run/zero/status.json` is the only file path
it writes unprompted).

```bash
grep -Ei "circuit|v3|extend|return|vpn|socks|tun|error|fail" <your-captured-log>
```

What to look for, in the order it should appear, `[LIVE-RECORDED]` exact wording
from a real run:

1. **Directory accepted:**
   `[directory] ✓ consensus verified & accepted: period=<N> valid_until=<ts> trust_k=<N> (ML-DSA-65 + Ed25519 dual-verified against >= k distinct trust anchors)`
2. **Per-hop circuit construction**, one block per circuit index:
   `[TIMING][circuit<N>] +0ms build start use_tls=<bool> needs_stun=true`
   ... `[TIMING][circuit<N>] +<ms>ms attempt 1 OK (<ms>ms)` (or a `FAILED` + retry — see below).
3. **4 hops per circuit:** `[daemon] ✓ Circuit[<N>] built (4 hops)`, once per circuit.
4. **3 active circuits:** `[daemon] Multipath: 3 circuits active (L3 requested 3)`.
5. **VPN connected:** `[daemon] VPN connected at L3 (3 circuits)`, followed by
   `✓ Connected at L3` on stdout (Section 15).
6. **Return-liveness** (ongoing, once connected): repeated
   `[health] circuit[<N>] V3 return liveness timestamp updated` lines — this is
   the client's own circuit health monitor confirming backward traffic is still
   arriving, and continues for the life of the connection.

**Transient `EXTEND` timeouts do not automatically mean failure.** `[LIVE-RECORDED]`,
verified this session: the message format is
`V3 EXTEND timeout for hop <N> — retry sleep 300ms`, produced when the 5-second
deadline for an EXTEND↔EXTENDED round-trip to hop `N` (1=Guard via CREATE,
2=Mix1, 3=Mix2, 4=Exit — 1-indexed, `daemon.rs`'s EXTEND loop error format is
`"V3 EXTEND timeout for hop {}", i + 1`) elapses on one attempt. In a real
recorded run, one circuit (which one varies run to run) failed attempt 1 at hop 4
this way, then succeeded on attempt 2 roughly 1.2 seconds later — all before any
application traffic was tested. **Only conclude failure if the final attempt for a
circuit fails with no further retry**, or if `[daemon] Multipath: N circuits
active` reports fewer than requested.

---

## 17. TUN Interface

```bash
ip addr show zp0
```
- **Verifies:** the TUN device exists and has the expected client-tunnel address.
- `[REPO-VERIFIED]` the client's TUN IP is a fixed constant, `CLIENT_TUN_IP =
  10.7.0.2` (`src/tun.rs`/`src/tun_windows.rs`), with IPv6 `fd00::2/64`
  (`ip_pkt::CLIENT_TUN_IPV6`).
- `[LIVE-RECORDED]` known-good output shape:
  ```
  12: zp0: <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> mtu 1420 ...
      inet 10.7.0.2 peer 10.7.0.1/24 scope global zp0
      inet6 fd00::2/64 scope global
  ```

```bash
ip link show zp0
```
- Same interface, link-layer view only — useful if you just need up/down state without the address detail.

```bash
ip -s link show zp0
```
- **Verifies:** RX/TX packet and byte counters on the interface itself — useful
  cross-check against `zero daemon --status`'s `bytes_sent`/`bytes_recv` (Section
  15), which track a different (daemon-internal) counter and can legitimately
  read `0` even while real packets are moving across `zp0`.

If `zp0` does not exist at all, the client is not connected — re-check Section 15/16 before anything else.

---

## 18. Route Verification

```bash
ip route
```
- **Verifies:** the full tunnel routes (`0.0.0.0/1` and `128.0.0.0/1` → `zp0`, the
  split-default-route trick) and the bypass routes for the four relay IPs (so the
  relay connections themselves don't loop back through the tunnel) are installed.

```bash
ip route get 142.250.205.14
```
- **Verifies:** an arbitrary internet destination resolves through the tunnel.
- `[LIVE-RECORDED]` known-good pattern:
  ```
  142.250.205.14 dev zp0 src 10.7.0.2
  ```
  The source IP shown (`10.7.0.2`) matches `CLIENT_TUN_IP` (Section 17) and should
  be stable across runs on this environment, but this document does not assert it
  as an invariant beyond that — if your route shows a *different* device (e.g.
  `eth0`) instead of `zp0`, the client is not actually tunneling this traffic;
  re-check Sections 15–17.

---

## 19. Ping Test

```bash
ping -c 8 google.com
```
- **Where:** client machine, while connected (Section 15).
- **Verifies:** basic ICMP connectivity through the tunnel.
- `[LIVE-RECORDED]` result from a recorded successful run:
  ```
  8 packets transmitted, 8 received, 0% packet loss
  ```
  This is the *recorded* result of one specific successful run in this
  environment — not a guarantee for every run or every environment (latency,
  loss, and intermediate network conditions are not controlled by this
  repository).

---

## 20. TUN HTTP Test

```bash
curl -sS -o /dev/null \
  -w 'HTTP_CODE:%{http_code} TIME:%{time_total}s\n' \
  https://example.com/
```
- **Where:** client machine, while connected, **not** through the SOCKS5 proxy (no `--socks5-hostname`/`--proxy` flag) — this exercises the TUN capture path specifically.
- **Expected success condition:** `HTTP_CODE:200`.

---

## 21. TUN HTTPS / TLS Test

```bash
curl -vk --http1.1 https://example.com/
```
- **Where:** client machine, while connected, direct (no SOCKS proxy flag).
- **Verifies, reading the `-v` output:**
  - A `TLSv1.3 (IN), TLS handshake, ...` sequence completing through `Finished`.
  - `SSL connection using TLSv1.3 / ...`.
  - An actual `HTTP/1.1 200 OK` response line with body content.

**Historical failure symptom on this environment**, `[LIVE-RECORDED]`, verified
this session:
```
* TLSv1.3 (IN), TLS alert, bad record mac (532):
* OpenSSL SSL_read: OpenSSL/3.0.13: error:0A0003FC:SSL routines::sslv3 alert bad record mac, errno 0
```
This was root-caused, in this same testing effort, to a client-side circuit
*selection* defect, not an onion-crypto/AEAD defect (see
[Section 29-C](#c-tls-bad-record-mac) and [Section 25](#25-tcp-flow-affinity-verification)
for the mechanism and the fix). Client binary hash
`44f2304356a0115911046870c8b52e72ff9ad26a7d3a2f8f012ac12a83d24816` (Section 31)
includes the fix. A live re-run against that binary in this exact conversation's
tool session was not independently completed end-to-end before this document was
written — **re-run this test and record the result** rather than assuming success
from the fix's existence alone.

---

## 22. SOCKS Listener Discovery

`[REPO-VERIFIED]` — do not guess this port; it's a fixed constant:
`src/socks5.rs`: `pub const SOCKS5_PORT: u16 = 1080;`, bound to `127.0.0.1:1080`.
Confirmed independently by the daemon's own startup log line,
`[daemon] SOCKS5 proxy started on 127.0.0.1:1080 -> <exit-proxy-addr>`.

```bash
ss -lntp | grep 1080
```
- **Verifies:** the SOCKS5 listener is actually bound on `127.0.0.1:1080` while the client is connected.
- (Full `ss -lntp` with no filter also works if you want to see everything else bound too.)

---

## 23. SOCKS HTTP Test

```bash
curl -v --proxy socks5h://127.0.0.1:1080 \
  http://example.com/
```
- **Where:** client machine, while connected. `socks5h://` (not `socks5://`) so DNS resolution happens through the proxy, matching this codebase's documented, disclosed behavior (see Section 25/29 note on client-side hostname resolution for the V3 SOCKS bridge).
- **Expected success:** `HTTP/1.1 200 OK` (or `HTTP/2 200`, depending on negotiated protocol) with real body content.

---

## 24. SOCKS HTTPS Test

```bash
curl -vk --proxy socks5h://127.0.0.1:1080 \
  https://example.com/
```
- **Verifies:** the same TLS handshake success criteria as Section 21, but routed through the SOCKS5 listener instead of TUN.
- **Expected success:** TLS 1.3 handshake completes, followed by `HTTP/1.1 200 OK`.

**Historical failure symptom on this environment**, `[LIVE-RECORDED]`: unlike the
TUN path's `bad record mac`, the SOCKS path's failure mode observed this session
was a **hang** — `SOCKS5 request granted`, TLS ClientHello sent, then nothing, until
the client's own `--max-time`/timeout gave up (~15s in the recorded reproduction).
Both symptoms were traced to the same root cause; see Section 29-C.

---

## 25. TCP Flow Affinity Verification

```bash
grep -Rni "TcpFlowAffinity" src/
grep -Rni "MAX_TCP_FLOW_AFFINITY_ENTRIES" src/
grep -Rni "tcp_flow_key" src/
```

`[REPO-VERIFIED]` implementation behavior, read directly from `src/daemon.rs`
(do not modify this code — this section is inspection-only):

- **New TCP flow:** the first packet of a TCP 5-tuple (keyed on
  `(src_ip, src_port, dst_ip, dst_port)`) draws its circuit from the pre-existing
  `MultiCircuit::next()` round-robin, exactly as before this fix — new-flow load
  balancing across the active circuits is unchanged.
- **Subsequent packets:** every later packet of the same 5-tuple — ACKs, TLS
  ClientHello/data, HTTP request bytes, retransmissions — reuses that recorded
  circuit index instead of independently re-rolling the round-robin.
- **FIN/RST:** clears the flow's affinity entry immediately after resolving that
  packet's own (still-pinned) circuit, so the teardown segment itself still
  reaches the same circuit/CID the rest of the flow used, and the next connection
  to reuse that 5-tuple gets a fresh, independent assignment.
- **Non-TCP traffic (ICMP/UDP):** entirely unaffected — `tcp_flow_key` returns
  `None` for anything that isn't a well-formed TCP segment, and the caller falls
  back to the original, unmodified per-packet round-robin for those.
- **At capacity (`MAX_TCP_FLOW_AFFINITY_ENTRIES = 4096`):** a never-before-seen
  5-tuple is **refused outright** (the packet is not sent; the outbound task
  `continue`s past it with an `obs::event_discard(DiscardReason::Malformed)`
  bump) rather than falling back to an unpinned, one-off round-robin call — the
  latter was an earlier, since-corrected version of this fix, and was itself a
  reintroduction of the same per-packet-inconsistency bug this whole mechanism
  exists to remove. Refusing means a flow is *never* observed on more than one
  circuit: it is either fully pinned for its entire lifetime, or never admitted
  at all.
- **Existing pinned flows are immune to capacity pressure from other, unrelated
  new flows** — an already-pinned flow's lookup returns before the capacity check
  is ever reached.

Regression tests covering every point above live in
`daemon::tcp_flow_affinity_tests` (Section 4) — read them alongside the
implementation for the exact synthetic-packet construction used (they build real
IPv4 TCP segments via `ip_pkt::build_tcp_segment`, the same builder `forwarder.rs`
and `socks5.rs` use in production, rather than hand-rolled bytes).

**Exit-side behavior is deliberately untouched.** `forwarder.rs`'s TCP flow table
remains scoped by `(5-tuple, CID)` — this fix only changes which circuit/CID a
client-side packet is *sent under* in the first place, so it reaches the exit
under a consistent CID for the flow's whole lifetime; it does not relax the
exit's own lookup.

---

## 26. Network / Socket Diagnostics

General-purpose, safe, read-only commands — use as needed while working through the sections above:

```bash
ss -s              # socket summary
ss -lunp           # all listening UDP sockets + owning process
ss -lntp           # all listening TCP sockets + owning process
ip addr            # all interfaces and addresses
ip route            # full routing table
ip route get <destination>
ping -c <count> <host>
curl -v <URL>
curl -vk <URL>       # -k: skip TLS cert verification (this environment's example.com test certs commonly fail local trust-store verification — see Section 21's real output, "unable to get local issuer certificate (20), continuing anyway")
```

**Packet capture:** this document does not include a `tcpdump` invocation. Nothing
in this repository or its existing test procedures documents a verified
interface/filter combination for capturing V3 traffic, and inventing one (a
specific BPF filter, a specific capture point) would violate this guide's own
"do not invent" constraint. If you need a packet capture, derive the filter from
the actual interface/port you're inspecting (Sections 11, 17, 22) at the time, and
record exactly what you used.

---

## 27. Log Filtering

```bash
grep -Ei "error|fail|panic|timeout|reset|disconnect"
grep -Ei "circuit|extend|v3"
grep -Ei "return|liveness"
grep -Ei "socks|tun|vpn"
```

Use these as **first-pass narrowing**, not as a replacement for reading the full
log when something looks wrong — several of this environment's normal, expected
messages contain words like `timeout` (the retry-then-succeed EXTEND pattern,
Section 16) or `WARNING` (the diversity override, Section 14) that a naive
"any match = problem" read would misclassify. When a filtered grep surfaces
something ambiguous, re-run without the filter around that timestamp/line number
and read it in context.

---

## 28. Disconnect / Cleanup

`[REPO-VERIFIED]` verified disconnect command (this is the actual mechanism this
session used successfully — not Ctrl+C, which was not verified as the disconnect
path and is not documented here):

```bash
sudo --preserve-env=HOME ./target/release/zero daemon --disconnect
```
- **Expected output:** `✓ Disconnected`.

**Confirm cleanup** afterward:

```bash
ip addr show zp0    # expect: "Device \"zp0\" does not exist."
ip route             # expect: no zp0 routes, no bypass routes for the relay IPs
ss -lntp | grep 1080 # expect: no output — SOCKS5 listener stopped
```

`[LIVE-RECORDED]`: a clean disconnect also stops `tun_stack`, the DNS bridge, and
removes the full-tunnel routes, logged as `[route] Full tunnel routes removed`,
`[tun_stack] stopped`, `[daemon] VPN disconnected`. A benign, expected line during
TUN teardown on this platform: `[tun read] fatal: Bad address (os error 14)` /
`[tun read] exited after <N> reads` — this is the read loop's own exit-on-teardown
message, not a new failure, immediately followed by `[tun] Destroyed zp0`.

---

## 29. Failure Troubleshooting

Only issues verified from this environment's actual testing history are listed here.

### A. "no candidate nodes available for role 'mix2'"

`[REPO-VERIFIED]` exact source of this message:
`path_selection.rs`'s `PathSelectionError::EmptyPool { role }` formats as
`"no candidate nodes available for role '{role}'"`. This was traced, in this
environment, to the V3 `/16` diversity constraint described in
[Section 14](#14-temporary-test-override--read-this-before-anything-else) — with
Mix1/Mix2/Exit sharing `204.168.0.0/16`, an unmodified diversity check can
legitimately exhaust the eligible pool for a middle-hop role once the already-used
subnet is excluded. `ZERO_V3_TEST_ALLOW_SAME_SUBNET=1` is the verified,
test-only mitigation — see Section 14 for exactly what it does and does not bypass.

### B. Relay receives packets but does not process CREATE

Verified historical case, this environment: the relay's `DirectoryClient` was not
fetching the real directory because its systemd unit's `ExecStart` did not include
`--dir https://dir.0protocol.net`, so it fell back to
`directory::DEFAULT_DIRECTORY_URL = "http://127.0.0.1:8080"` (Section 10) — a
loopback address with nothing real behind it in this environment. A relay in this
state never learns the real consensus/trust roots, and will not correctly process
CREATE cells from a client using the real path. **Check with the exact command in
Section 10** before assuming anything else is wrong.

### C. TLS "bad record mac"

Verified root cause, from this same testing effort (full detail in Sections 16, 25):
`daemon.rs`'s outbound task previously round-robined **every individual outbound
packet** across the active V3 circuits (`MultiCircuit::next()` called per-packet,
not per-flow), while `forwarder.rs`'s exit-side TCP flow table is — correctly, and
by design — scoped by `(TCP 5-tuple, V3 CID)`. A single TCP connection's packets
could therefore be sealed under different CIDs across the same flow's lifetime; a
non-SYN packet arriving under a CID that doesn't own the matching flow falls
through the exit's branch logic with no trailing `else` and is silently dropped —
no RST, no log line. The real destination server then receives a gapped byte
stream and legitimately emits its own `bad_record_mac` TLS alert, which is exactly
what curl reported. **This was not an AEAD/onion-crypto defect** — the fix (TCP
flow affinity, Section 25) only changes which already-built circuit a packet is
sealed under; it does not touch cryptography, the wire format, or the exit's
CID-scoping, which was correct all along and remains unchanged.

### D. DHT reports 0 peers

`[LIVE-RECORDED]`, verified this session: a connect attempt logs
`[bootstrap] DHT-first bootstrap: 0 peers` and
`[daemon] DHT: 0 peers — falling back to directory`. **This is a separate,
unresolved diagnostic item — do not state that DHT=0 is the cause of any V3 path
selection failure.** `[REPO-VERIFIED]`: current V3 path selection
(`select_path_require_v3`, `src/directory.rs`) draws its candidate node list from
the authenticated `DirectoryClient`/consensus-fetched relay descriptors, not from
DHT peer discovery — a live run in this environment successfully built and used
V3 circuits with 0 DHT peers throughout, falling back to the directory exactly as
designed. Treat DHT=0 as its own, independent thing to investigate — not as
evidence toward or against any circuit-building or application-traffic failure.

### E. EXTEND timeout/retry

See [Section 16](#16-circuit-verification) for the full detail. In short: a single
`V3 EXTEND timeout for hop N — retry sleep 300ms` line is a **transient, per-attempt**
message — this codebase automatically retries a failed circuit-build attempt
(observed this session: attempt 1 failing at ~6s, attempt 2 succeeding ~1.2s
later). Only treat it as an actual failure if the circuit's *final* attempt fails
with no further retry logged, or if `[daemon] Multipath: N circuits active`
reports fewer circuits than were requested.

---

## 30. V2 / Sphinx Section

**Do not delete, move, or recommend deleting any V2/Sphinx file or code as part of
this document or any testing pass it describes.**

```bash
grep -Rni "sphinx" src .
grep -Rni "require_v3" src .
grep -Rni "ZERO_REQUIRE_V3" src .
```

**Superseded by P3-10 (2026-09-27).** When this section was written, setting
`ZERO_REQUIRE_V3=1` *bypassed* the legacy/classical plane rather than removing
it, and the audit it calls for was still outstanding. That audit ran as
migration items P3-2 through P3-11: the classical plane is now **deleted**, not
bypassed. `src/legacy/sphinx.rs`, the classical handshakes
(`MSG_HANDSHAKE`/`_WITH_CID`/`_PQ`/`_PQ_AUTH`), `MSG_CELL`/`MSG_RELAY`/
`MSG_SPHINX`/`MSG_SPHINX_REPLY`, `packet::Cell`/`RelayCell`/`RelayPayload`,
`crypto::SessionKeys` and the onion/session helpers around it, the classical
circuit builders, the `tun_stack` direct-to-exit TCP path, the SOCKS5
`ZERO_PROXY` fallback and the relay's classical dispatch are all gone from the
source.

`ZERO_REQUIRE_V3` is consequently no longer a switch: `ZeroConfig::load()`
forces `require_v3 = true` after reading the file and the environment, because
there is no second plane to fall back to. Setting `ZERO_REQUIRE_V3=0` parses
and is then ignored. Leave `ZERO_REQUIRE_V3=1` in the test scripts — it is
accurate and harmless — but understand it as documentation of intent, not as
the thing selecting the V3 path.

Two naming notes survive the cleanup, because they are only names: `daemon.rs`
still calls one of its channels `sphinx_pkt_tx` and its round-robin index
`sphinx_idx`, and the outbound task they belong to now carries V3 traffic
exclusively. Likewise `ip_pkt::build_tcp_segment` is shared infrastructure, not
classical code. Trace actual usage, never filename or variable-name proximity.

---

## 31. Current Known-Good Test Run

`[LIVE-RECORDED]` reference values for this environment. Values below marked with
an inline note were not independently re-witnessed end-to-end in this exact
writing session — re-run and update this section after any future full pass.

| Item | Value |
|---|---|
| Client binary SHA-256 | `44f2304356a0115911046870c8b52e72ff9ad26a7d3a2f8f012ac12a83d24816` — `[REPO-VERIFIED]`, this is the actual output of `sha256sum target/release/zero` after `cargo build --release --bin zero` against this tree's current state, including the TCP flow affinity fix. |
| Relay binary SHA-256 | `bbd0dd493a6ec30d6549f85bb6a84da9b15a3bdbbc1c3e2ec9fa1b53ecd619e2` — `[OPERATOR-SUPPLIED]`, verify live per Section 13. |
| Directory | `https://dir.0protocol.net/api/v1/consensus` |
| V3 mode | `ZERO_REQUIRE_V3=1` |
| Temporary test override | `ZERO_V3_TEST_ALLOW_SAME_SUBNET=1` — see Section 14 |
| Path | Client → Guard (89.167.84.13) → Mix1 (204.168.177.167) → Mix2 (204.168.174.147) → Exit (204.168.195.49) |
| L3 connect | `✓ Connected at L3` |
| Circuits | 3 active |
| Hops per circuit | 4 |
| Tunnel interface | `zp0` |
| Ping | 8/8, 0% loss — `[LIVE-RECORDED]` |
| TUN HTTP | `HTTP_CODE:200` — `[LIVE-RECORDED]` (plain HTTP, port 80) |
| TUN HTTPS | TLS 1.3 + 200 — recorded as the target/fixed state after the TCP flow affinity correction; **re-verify live before relying on this row**. Still the one row with no automated backing (see below). |
| SOCKS HTTP | HTTP 200 — recorded live, and now also proven in CI by `pg5_v3_real_traffic_test::test_real_forward_and_return_traffic_three_runs` against real Guard/Mix1/Mix2/Exit processes |
| SOCKS HTTPS | TLS 1.3 + 200 — recorded as the target/fixed state live, and now proven in CI by `pg5_v3_real_traffic_test::test_real_https_roundtrip_through_the_circuit`: a genuine TLS 1.3 handshake and HTTP exchange to a genuine HTTPS origin, with the SOCKS5 tunnel as the TLS session's transport. Negotiated version is asserted, not assumed. |

### 31.1 What P1-8 closed, and what it did not (2026-09-30)

Two of the three "re-verify live" rows above now have automated, real-process
evidence that runs on every multiprocess suite, so they no longer rest on a
single recollected Hetzner session:

- **SOCKS HTTPS** — `test_real_https_roundtrip_through_the_circuit`. A one-cell
  plain-HTTP GET says very little about a data plane. A TLS handshake is several
  bidirectional flights with records larger than one payload, so it exercises
  fragmentation, ordering and the return path; a data plane that mangles any of
  them cannot complete the handshake at all.
- **CLAUDE.md's proof test, off the wire** —
  `test_real_wire_capture_two_consecutive_links_differ`. An `AF_PACKET` reader on
  `lo` captures client→Guard and Guard→Mix1 while real traffic flows, and
  compares the captured payload bytes. The in-process twin in `onion_fwd` proves
  the cell *builder* onion-encrypts; only a capture can prove the running guard
  re-encrypts before forwarding rather than passing bytes through. First
  recorded run: 6 cells per link, aggregate 99.6441 % of payload positions
  differing, worst single cell pair 99.4531 %, no identical pairs.

**Still open, and why:**

- **TUN HTTPS** has no automated backing. The client daemon does create a real
  `zp0` TUN with full-tunnel routes, but in a single network namespace the test
  target must be a local `/32` alias, and a local route always beats the tunnel
  route — so a client-side connect reaches it directly and never enters `zp0`.
  Proving the TUN data path needs separate network namespaces for client and
  exit, which is infrastructure work in its own right, not a variation on this
  test.
- **The live Hetzner run itself** cannot be re-witnessed from a sandboxed CI or
  container: outbound access is limited to an allowlisting egress proxy, and the
  testnet relay addresses are not reachable from one (measured, not assumed).
  That row needs an operator on a machine with real egress.

**What a fully green run proves:** the V3 data path — Guard through Exit, real
onion encryption, real TCP flow affinity — works end-to-end under this test's
specific conditions.

**What it does NOT prove:** that the current relay topology satisfies the normal
V3 `/16` diversity rule. It doesn't — that's exactly why
`ZERO_V3_TEST_ALLOW_SAME_SUBNET=1` is enabled (Section 14). A green run under the
override is not evidence the same path would build without it.

---

## 32. Pre-V2-Cleanup Checklist

Complete every item before any V2/Sphinx deletion is proposed or performed.

- [ ] `cargo fmt --check`
- [ ] `cargo build --release --bin zero`
- [ ] `cargo test --release --bin zero` — relevant unit tests pass
- [ ] `cargo test --release --bin zero v3_` — V3 tests pass
- [ ] `cargo test --release --bin zero forwarder::` — forwarder tests pass
- [ ] Current known-good client functionality still works (Sections 15-24)
- [ ] Directory/consensus fetch works (Section 7)
- [ ] All relays use `--dir https://dir.0protocol.net` (Section 10)
- [ ] Relay binaries have expected SHA (Section 13)
- [ ] L3 circuit builds (Section 16)
- [ ] 4-hop path builds (Section 16)
- [ ] 3 active circuits confirmed (Section 16)
- [ ] `zp0` exists (Section 17)
- [ ] Route goes through `zp0` (Section 18)
- [ ] Ping succeeds (Section 19)
- [ ] TUN HTTP succeeds (Section 20)
- [ ] TUN HTTPS succeeds (Section 21)
- [ ] SOCKS HTTP succeeds (Section 23)
- [ ] SOCKS HTTPS succeeds (Section 24)
- [ ] No TLS `bad record mac` (Section 21/29-C)
- [ ] TCP flow affinity tests pass (Section 25)
- [ ] V2/Sphinx dependency audit complete (Section 30 — not performed by this document)
- [ ] Shared V3/V2 dependencies identified (Section 30)
- [ ] No V3 dependency will be accidentally removed
- [ ] Temporary subnet override clearly identified (Section 14) and its removal tracked separately from any V2 cleanup
- [ ] No deployment performed as part of this checklist's verification

---

## 33. Repository-Specific Values Verified

Confirmed directly from this repository/checkout while writing this guide, as
opposed to values supplied by the task/environment description:

- **Binary name and layout** — `Cargo.toml`: bin `zero` (`src/main.rs`), lib
  `zero_protocol` (`src/lib.rs`); no binary named `daemon` exists. Corrected every
  `target/release/daemon` reference to `target/release/zero` (subcommand `daemon`).
- **`daemon`/`forwarder`/`socks5`/`tun_stack` module scope** — declared only in
  `src/main.rs` (private `mod`), absent from `src/lib.rs`'s `pub mod` list —
  corrected `cargo test --lib daemon::tests`/`--lib forwarder` to the verified
  working form, `cargo test --release --bin zero <filter>`.
- **`daemon.rs` test module names** — `tcp_flow_affinity_tests`,
  `nat_punch_scope_tests`, `f036_stopgap_tests` (no module literally named `tests`).
- **SOCKS5 port** — `1080`, `src/socks5.rs`'s `SOCKS5_PORT` constant, cross-confirmed against the daemon's own startup log line.
- **`ZERO_REQUIRE_V3`** — exact env var name and `"1"`/`"true"` (case-insensitive) parsing, `src/config.rs`.
- **`ZERO_V3_TEST_ALLOW_SAME_SUBNET`** — exact env var name and exact `"1"`-only parsing, `src/path_selection.rs`'s `DiversityValidator`.
- **Consensus JSON schema and all `jq` paths** — `src/dirauth/consensus.rs` (`ConsensusDocument`), `src/dirauth/vote.rs` (`RelayListing`, `SignatureEntry`), `src/descriptor.rs` (`OnionKeys`).
- **V3-capability determination** — `RemoteNode::is_v3_capable()` in `src/directory.rs` checks `onion_keys.ml_kem_768` validity, not a `capabilities` string — corrected the naive `jq '.relays[].capabilities'` assumption.
- **`--dir` flag parsing and its `http://127.0.0.1:8080` fallback** — `src/main.rs` (parsing), `src/directory.rs`'s `DEFAULT_DIRECTORY_URL` (fallback value) — the exact, verified root cause cited in Section 29-B.
- **Systemd unit naming convention** (`zero-<role>.service`) — `src/node_install.rs`'s `generate_systemd_unit`/`write_systemd_unit`/`enable_systemd_unit` and `NodeRole::as_str()`; confirmed no static `.service` files exist anywhere in this repository.
- **`zero daemon` subcommand usage text** (`--status`, `--connect <level>`, `--disconnect`) — `src/main.rs`'s own printed usage block.
- **Disconnect command** — `sudo --preserve-env=HOME ./target/release/zero daemon --disconnect`, matching the verified CLI usage text (not Ctrl+C, which was not the mechanism used/verified).
- **TCP flow affinity implementation behavior** (pinning, FIN/RST cleanup, capacity-refusal, non-TCP exclusion) — `src/daemon.rs`'s `TcpFlowAffinity`/`tcp_flow_key`/`MAX_TCP_FLOW_AFFINITY_ENTRIES`, and their regression tests.
- **`"no candidate nodes available for role '{role}'"` error text** — `src/path_selection.rs`'s `PathSelectionError::EmptyPool` `Display` impl.
- **Full test suite pass count** (`854 passed; 0 failed`) — a fresh `cargo test --release --bin zero` run against this exact tree.
- **`tests/phase5_path_selection_tests.rs`'s 2 pre-existing, unrelated failures** — a fresh `cargo test --release --test phase5_path_selection_tests` run, cross-checked against `git status --short`/`git diff --stat` to confirm those files were already modified independent of the TCP-affinity work.
- **`git remote -v`'s safety to display** — confirmed the actual remote URL is SSH-key-authenticated (`git@github.com:...`), not an HTTPS URL with an embedded token.

Supplied by the task/environment description, **not** independently derivable from
this repository, and documented as such (`[OPERATOR-SUPPLIED]`) rather than
presented as repo-verified: Authority VM name/zone/project/IPs, Authority
component port assignments (8091-8096), relay IP addresses and UDP ports,
relay service names' *specific host bindings* (the naming *pattern* is
repo-verified; that Guard/Mix1/Mix2/Exit are the specific hosts running it is
not), the relay binary's expected SHA-256, and the full end-to-end "recorded"
pass/fail state of TUN HTTPS / SOCKS HTTP / SOCKS HTTPS in Section 31 (flagged
inline for re-verification).
