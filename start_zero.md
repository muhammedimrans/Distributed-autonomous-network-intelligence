# Zero Protocol — Operator Runbook (`start_zero.md`)

Generated from the actual repository source at commit `2e9088c` (branch `main`, plus one
uncommitted change to `src/directory.rs` — an observability `println!` already deployed to
Guard) and from a live read-only audit of the four deployed nodes on 2026-09-12. Every command
below either exists verbatim in this repository or is a standard OS/systemd command; nothing
is invented. Where information could not be verified from source or from a safe read-only
check, it is explicitly marked **[UNVERIFIED — operator-provided]**.

Status: Zero Protocol is **pre-alpha (v0.1.0-alpha.1)**. See `README.md` §13 for known
limitations.

---

## START HERE (operator quick start)

```bash
# 1. Enter the repository
cd ~/DANI

# 2. Check git state
git status
git log -1 --oneline

# 3. Build (debug is fine for inspection; use --release for anything deployed)
cargo build --release

# 4. Inspect the CLI (there is no --help; unknown/no args print basic usage)
./target/release/zero
./target/release/zero node          # prints "Usage: ..." for missing sub-args where applicable

# 5. Connect to Guard (see Phase 5 for the other three)
ssh -i ~/.ssh/zero_nodes root@89.167.84.13

# 6. Check the service (read-only)
systemctl status zero-guard.service --no-pager
systemctl show zero-guard.service -p ActiveState,SubState,NRestarts,MainPID

# 7. Inspect logs (read-only)
journalctl -u zero-guard.service --no-pager -n 50

# 8. Validate directory connectivity (read-only)
curl -sS -D - https://dir.0protocol.net/api/v1/consensus -o /dev/null

# 9. Validate trust roots (read-only, on the node)
sha256sum ~/.zero_protocol/dirauth_roots.toml
grep '^k' ~/.zero_protocol/dirauth_roots.toml

# 10. Validate DHT/gossip (read-only)
journalctl -u zero-guard.service --since "10 minutes ago" --no-pager | grep -E '\[dht\]|\[gossip\]'

# 11. Validate consensus was actually cryptographically verified (not just curl)
journalctl -u zero-guard.service --no-pager | grep '\[directory\] ✓ consensus verified'

# 12. Compare all four nodes — repeat 6/7/9/10/11 against Mix1 (204.168.177.167),
#     Mix2 (204.168.174.147), Exit (204.168.195.49), each with its own unit name
#     (zero-mix.service on Mix1/Mix2, zero-exit.service on Exit).
```

The rest of this document is the detailed reference behind each of those steps.

---

## Table of Contents

1. Repository Overview
2. Complete CLI Inventory
3. Build / Development Commands
4. Live Node Topology
5. SSH / Access Commands
6. Node Installation
7. Directory / Authority Integration (runtime behavior)
8. Trust Roots
9. Node Public Identities (current deployment)
10. systemd Operations
11. Node Health Validation Checklist
12. Live Consensus Validation
13. DHT / Gossip / Network Validation
14. Functional / Feature Testing Classification
15. Command Catalog
16. Troubleshooting (Known Issues)
17. Exact Current Deployment State
18. Authority Operations
19. HTTPS / Caddy (Directory Front End)
20. Security Rules
21. Clean Rebuild / Redeployment
22. Rollback
23. Command Index

---

## 1. Repository Overview

```
~/DANI                     — repo root, git branch `main`
Cargo.toml                 — package "zero_protocol" v0.1.0-alpha.1, edition 2021
  [[bin]] name = "zero"          path = src/main.rs           ← the operator binary
  [[bin]] name = "sign_descriptor_vector"   path = tools/sign_descriptor_vector.rs
  [[bin]] name = "gen_consensus_verify_vectors" (requires --features dev-fixtures)
  [lib]  name = "zero_protocol"  path = src/lib.rs
src/                        — ~100 modules (see §2)
tests/                      — ~140 integration test files
scripts/                    — check_privacy_log_fields.sh (CI gate), update_claude_md.sh, v3_inventory.py
tools/                      — Python/Rust test-vector generators (gen-*.py, sign_descriptor_vector.rs)
deploy/                     — backup-verify.sh, key-rotation.sh, release-publish.sh
deploy_nodes.sh             — the actual script used to roll a new binary to all 4 live Hetzner nodes
testnet/                    — Docker Compose LOCAL test network (separate from the live deployment — see §3)
document/                   — long-form ops docs, incl. AUTHORITATIVE_NODE_INSTALLATION_AND_OPERATIONS.md
zero_features/              — per-feature engineering docs, incl. NODE_ROLES.md, AUTHORITY_AND_CONSENSUS.md,
                               GCP_AUTHORITY_NODE_INSTALLATION_RUNBOOK.md, NODE_INSTALLATION_OPERATIONS_GUIDE.md
CLAUDE.md                   — operating rules / cryptographic invariants (read this first if changing code)
.github/workflows/ci.yml    — the authoritative build/lint/test matrix (see §3)
```

No Dockerfile/CI runs against the *live* 4-node deployment — `testnet/` is a fully separate,
local-only 8-process Docker topology (3 authorities + guard/relay/mix/exit/sink/client) used for
development, not connected to `dir.0protocol.net` or the live Hetzner boxes in any way.

---

## 2. Complete CLI Inventory

**Executable name:** `zero` (built from `src/main.rs`). **There is no `clap`/`--help` framework** —
argument parsing in `main()` is manual (`args.windows(2).find(...)`), and an unrecognized or
missing top-level command falls through to `print_usage()` (`main.rs:1875`), which only shows a
short subset of commands. Individual subcommands print their own `Usage: ...` line to stderr when
required arguments are missing — that is the closest thing to per-command help. `cargo run -- <cmd> --help` does **not** work as a discovery mechanism here; this table is compiled directly from `main.rs`'s `match args.get(1)` dispatch instead.

### Node lifecycle

| Command | Purpose |
|---|---|
| `zero node install --type <guard\|mix\|exit> --bind <ip:port>` | Generate identity, write `node.toml`, write+enable systemd unit + timers, build self-descriptor. See §6. |
| `zero node install upgrade ...` *(checked before generic `node` arm)* | See `node upgrade` row below — `node upgrade` is actually a distinct top-level dispatch, not a sub-flag of install. |
| `zero node upgrade [--check] [--rollback]` | Create a rollback point, then upgrade via configured release channel or `ZERO_UPGRADE_URL`. `--check` reports rollback availability only. `--rollback` restores the last rollback point. |
| `zero node register` | Offline check only — verifies `node.toml` + admission config exist and are valid. No network calls. |
| `zero node submit-descriptor --admin-da <url>` | *(requires `--features dev-fixtures`)* Submit this node's `descriptor.json` to a PG-5 dev Admin DA's `/submit` endpoint. |
| `zero node <bind_addr> [level] [--type <role>] [--dir <url>] [--monitor-port <port>]` | Run a standalone relay node. **This is what every live systemd unit actually runs** (not `node install`, which is a one-time setup step — see the distinction below). |

**`zero node install` vs. `zero node ...`**: `install` is a one-shot setup command — it generates
keys, writes config/systemd files, and exits. `zero node <addr> ...` (no `install`/`upgrade`/
`register`/`submit-descriptor` second argument) is the long-running relay process itself, the one
every `ExecStart=` line in the live systemd units invokes. Running `install` again on a node
that already has a `node.toml` would generate a **new identity** — see the Security Rules in §20.

### Client / demo

| Command | Purpose |
|---|---|
| `zero client [level]` | Send one test message through the network. |
| `zero demo [level]` | All-in-one local demo: spins up local nodes + client in one process. |
| `zero sphinx [level]` | Legacy Sphinx packet-format self-test + local network demo. |
| `zero transport` | Pluggable-transport self-test (raw / obfs4-lite / tls-cover). |
| `sudo zero vpn [level] [--no-local-nodes]` | Full VPN mode (TUN + SOCKS5), requires root. |
| `sudo zero daemon [level] [--no-local-nodes]` | Start the persistent background daemon. |
| `zero daemon --status` | Print daemon connection status via IPC. |
| `zero daemon --connect <level>` | Tell the running daemon to connect. |
| `zero daemon --disconnect` | Tell the running daemon to disconnect. |

Levels: `1`/`l1` (Direct, 2 hops), `2`/`l2` (MultiHop, 3 hops, default), `3`/`l3` (SelectiveMix, 4
hops + mixing + cover traffic). A retired `L4FullMix` string is explicitly rejected.

### Authority (dev/test only — requires `--features dev-fixtures`)

| Command | Purpose |
|---|---|
| `zero admin-da keygen --out <path> --key-id <id> [--index N]` | Generate Admin DA key material. |
| `zero admin-da start --config <path>` | Run the Admin DA process (intake/measurement/vote). |
| `zero trust-anchor keygen --out <path> --key-id <id> [--index N]` | Generate a Trust Anchor key. |
| `zero trust-anchor run-once --config <path>` | One-shot aggregate+sign+publish. |
| `zero trust-anchor start --config <path> [--interval-secs N]` | Continuous aggregate+sign+publish loop. |
| `zero trust-anchor partial-sign --config <path>` | Serve `GET /partial` (independent partial signer, e.g. TA1 or TA2). |
| `zero trust-anchor merge-once --config <path> [--period N]` | One-shot: fetch partials, combine, publish. |
| `zero trust-anchor merge-start --config <path> [--interval-secs N]` | Continuous merge+publish loop — **this is the process that serves `GET /api/v1/consensus`**. |
| `zero dev-consensus-service --bind <addr> [--relay <path>]...` | *(dev-fixtures)* Minimal standalone consensus server for local testing. |

Every one of these is explicitly gated behind the `dev-fixtures` Cargo feature and is **not**
production directory-authority code — see `zero_features/AUTHORITY_AND_CONSENSUS.md` and §18
below. What actually serves `https://dir.0protocol.net/api/v1/consensus` in this deployment is,
per that same source, a `trust-anchor merge-start`-shaped process on the Authority VM — see §18.

### Hidden services

| Command | Purpose |
|---|---|
| `zero service start <domain.zero> <local-port>` | Start a hidden service (via daemon IPC). |
| `zero service stop <domain.zero>` | Stop a hidden service. |
| `zero service list` | List running hidden services. |

### DNS (`.zero` namespace)

| Command | Purpose |
|---|---|
| `zero dns register <domain> <type> <value> [--ttl secs]` | Register a `.zero` DNS record (A/AAAA/CNAME/TXT/MX/SRV). |
| `zero dns lookup <domain> [--type T]` | Look up a `.zero` record. |
| `zero dns remove <domain> <type>` | Remove a record (tombstone). |

### Directory

| Command | Purpose |
|---|---|
| `zero directory status` | Print local bootstrap-cache stats (no network call). |
| `zero directory publish` | Tell the running daemon to publish this node via `DirectoryPublish` IPC. |
| `zero directory lookup guards\|mixes\|exits\|directory` | Ephemeral DHT client bootstrap + role lookup. |

### Reputation / Accounting

| Command | Purpose |
|---|---|
| `zero reputation status` / `top [role]` / `reset` | Local reputation store inspection/reset. |
| `zero accounting status` / `usage` / `earnings` / `top` / `export` | Local bandwidth-contribution accounting (no blockchain/settlement). |

### Admission control

| Command | Purpose |
|---|---|
| `zero admission add [token]` | Add an admission token (generates one if omitted). |
| `zero admission remove <token>` | Remove a token. |
| `zero admission list` | List configured tokens + enabled state. |

### Operations / health

| Command | Purpose |
|---|---|
| `zero doctor` | 17 local health checks (see §11, §16 — includes the "Network Validation" check that produced the Guard `zero-doctor.service` FAIL discussed in §16). Exit code 1 if any check fails. |
| `zero metrics` | Print local operational metrics snapshot. |
| `zero metrics serve [--port N]` | Start a Prometheus-style metrics HTTP server (default port 9091). |
| `zero monitor [--port N]` | Start the node-monitor Prometheus server (default port 9090). |
| `zero network validate` | Live, offline-safe network/config checks (exit 1 on failure). |
| `zero network metrics` | Alpha-release metrics collection. |
| `zero network status` | Print network status summary. |
| `zero ops validate` | R18 operational assessment (multi-area evidence report). |
| `zero validate alpha` | R17 live validation: TCP probes to the 4 seed nodes hardcoded in `alpha_validation.rs` (see §16 for a caveat about this hardcoded list) + local subsystem readiness. |

### Backup / recovery

| Command | Purpose |
|---|---|
| `zero backup [--output path] [--encrypt]` | Archive `node.toml`, `dns_signing.key`, `reputation.db`, `accounting.db`, `hs_vanguards.json`, `admission.toml`, `hs/*.key` into one JSON file. `--encrypt` uses `ZERO_BACKUP_PASSWORD` (Argon2id + XChaCha20-Poly1305). |
| `zero restore <backup-file.json> [--encrypted]` | Restore from an archive (reads `ZERO_BACKUP_PASSWORD` if encrypted). |
| `zero recover <backup-file.json>` | Restore + a 5-step validation report (Restore → Identity → Keys → Config → Services). |

### Release management

| Command | Purpose |
|---|---|
| `zero release keygen` | Generate + persist an Ed25519 release-signing key. |
| `zero release sign [--version X.Y.Z]` | Build + write `release.json` + `release.sig` in the current directory. |
| `zero release verify` | Verify `release.json`/`release.sig` in the current directory. |
| `zero release configure [--url U] [--pubkey HEX]` | Save release URL / trusted signing pubkey to `release.toml`. |
| `zero release check` | Check the configured channel for a newer version. |
| `zero release channel <stable\|beta\|dev>` | Set the release channel. |
| `zero release status` | Print a full release-status report. |

`release.json`/`release.sig` already exist at the repo root (`Aug 22 11:26`) — from a prior `zero release sign` run, not something this session created.

---

## 3. Build / Development Commands

### Prerequisites (from `README.md` §10)

- Rust 2021 edition, stable toolchain (no `rust-toolchain.toml` pins a version — CI floats to
  whatever "stable" is at run time; confirmed no such file exists in this repo).
- Linux: kernel TUN/TAP support (only needed for `zero vpn`; not needed for `zero node`).
- Windows: `wintun.dll` in PATH or working directory (present at repo root for local Windows dev).

### DEVELOPMENT / TEST-ONLY

```bash
cd ~/DANI
cargo build                                   # debug build
cargo check --lib                             # fast type-check, library crate
cargo check --bin zero                        # fast type-check, binary crate
cargo check --lib --features dev-fixtures     # same, with dev-fixtures compiled in
cargo check --bin zero --features dev-fixtures

cargo test --lib                              # library-crate tests (directory, dirauth, etc.)
cargo test --bin zero                         # binary-crate tests (node_loop, daemon, socks5, ...)
cargo test --lib --features dev-fixtures      # PG-5 dev-fixture-gated tests
cargo test --lib --features payments_bprime   # B' prototype live-wire tests
cargo test <substring>                        # run tests whose name contains <substring>
cargo test --lib directory::                  # run only the directory:: module's tests
cargo test -- --ignored                       # run #[ignore]-marked tests, if any exist in a given file

cargo fmt --check                             # CI's exact formatting gate
cargo fmt                                     # apply formatting
cargo clippy --lib -- -D warnings             # CI's exact lib lint gate (clean, per ci.yml comment)
cargo clippy --bin zero                       # CI's exact bin lint gate (NOT -D warnings — see ci.yml comment: ~100+ pre-existing dead_code warnings for subsystems not yet wired into daemon.rs/node_loop.rs)
```

There is no `cargo doc`-generation step configured in CI; `cargo doc --open` works generically
but is not part of this repository's own validation flow.

### DEPLOYMENT / PRODUCTION-LIKE

```bash
cargo build --release                         # target/release/zero  (what actually ships to nodes)
cargo build --release --features dev-fixtures # only for a dev/test Authority process, NEVER for a Guard/Mix/Exit node
ls -lh target/release/zero
sha256sum target/release/zero                 # compare against the value you intend to deploy — see §17
file target/release/zero                      # inspect binary type (ELF 64-bit, etc.)
git status                                    # confirm what commit this exact binary was built from
git log -1 --oneline
```

**`--features dev-fixtures` must never be built into a production Guard/Mix/Exit binary** — it
exists solely to enable the PG-5 dev/test Authority harness and `ZERO_DEV_DIRAUTH=1`, and
`Cargo.toml`'s own comment states this is enforced structurally (`default = []` never includes
it) precisely so this mistake requires an explicit, visible flag to make.

### Reproducing the currently-deployed Guard binary

The uncommitted change in this working tree (`src/directory.rs` — the `[directory] ✓ consensus
verified & accepted` log line) is exactly what's running on Guard right now. To reproduce it:

```bash
cd ~/DANI
git status                       # confirm the same one-line diff to src/directory.rs is present
cargo build --release
sha256sum target/release/zero    # expect 9cea9a5f91f7729cbea78b6212e8b1b04bddadf960a00f8413b4bbd36a88516e
```

To reproduce the binary Mix1/Mix2/Exit are still running (the pre-observability-log build),
`git stash` the `src/directory.rs` change first, or check out the parent commit `2e9088c` clean.

### CI — what actually gates a merge (`.github/workflows/ci.yml`)

Triggers only on push to `main` when `src/**`, `Cargo.toml`/`Cargo.lock`, `tests/**`, `tools/**`,
`examples/**`, or the workflow itself changes. No `pull_request` trigger exists. Jobs: `fmt`,
`clippy` (lib strict, bin non-strict), `build` (4-way `cargo check` matrix), `test-linux` (3
feature combinations), `test-windows`, `privacy-log-scan` (runs `scripts/check_privacy_log_fields.sh`
— fails if production code under `src/` logs a forbidden identifier per CLAUDE.md), `cargo-audit`,
`cargo-deny`, and a `release-artifact` job that builds `--release`, computes SHA256, writes
`BUILD_INFO.txt`, and uploads as a 90-day GitHub Actions artifact — **never auto-deployed to any
node.** Getting a binary onto a live node is always a manual step (`deploy_nodes.sh` or the
manual procedure in §21).

---

## 4. Live Node Topology

```
Client / entry
     |
     v
   Guard   (89.167.84.13:9001, zero-guard.service)  <- sees client real IP, by design
     |
     v
   Mix1    (204.168.177.167:9002, zero-mix.service)
     |
     v
   Mix2    (204.168.174.147:9003, zero-mix.service)
     |
     v
   Exit    (204.168.195.49:9004, zero-exit.service)  <- sees destination + plaintext, never client identity
     |
     v
 destination
```

Separately, the Authority side (dev/test PG-5 harness, per `zero_features/AUTHORITY_AND_CONSENSUS.md`
and `zero_features/GCP_AUTHORITY_NODE_INSTALLATION_RUNBOOK.md`):

```
Authority VM (zero-authority-test, 34.32.233.124, zone europe-west4-a)  [UNVERIFIED — operator-provided; this task did not SSH to the Authority]
     |
     +-- Admin DA        (intake, measurement, vote production)
     +-- TA1              (independent partial signer)
     +-- TA2              (independent partial signer)
     +-- Merger            (fetches TA1+TA2 partials, combines at k=2, publishes)
     +-- Caddy / HTTPS  -->  https://dir.0protocol.net  (public, TLS via Let's Encrypt)
```

`dir.0protocol.net/api/v1/consensus` is the one authority-facing endpoint every Guard/Mix/Exit/
client actually calls (`GET`, per `src/directory.rs::fetch_nodes()`). Everything else in the
Authority box (Admin DA `:8091`, internal vote/partial/measurement ports) is not something a
relay node ever talks to directly.

---

## 5. SSH / Access Commands

From `~/.ssh/config` (verified present on this machine — do not print its content verbatim if it
ever contains more than host/user/identity-file lines; here it only does):

```
Host 89.167.84.13 204.168.174.147 204.168.177.167 204.168.195.49
    IdentityFile ~/.ssh/zero_nodes
    User root
    StrictHostKeyChecking no
```

**No SSH aliases exist for these hosts** — connect by IP, not by name (`ssh guard` will not work;
there is no such `Host guard` entry).

```bash
# Guard
ssh -i ~/.ssh/zero_nodes root@89.167.84.13

# Mix1
ssh -i ~/.ssh/zero_nodes root@204.168.177.167

# Mix2
ssh -i ~/.ssh/zero_nodes root@204.168.174.147

# Exit
ssh -i ~/.ssh/zero_nodes root@204.168.195.49
```

(The `Host` block above already applies `IdentityFile`/`User` automatically for these 4 IPs, so
`ssh root@<ip>` alone also works without `-i`; the explicit `-i` form above is shown for clarity
and works regardless of local SSH-config state.)

### Authority access **[UNVERIFIED — operator-provided, not independently confirmed in this task]**

This task's scope explicitly excluded SSH to the Authority (`34.32.233.124`). The following is
provided by the operator and has not been independently verified here:

- Cloud Console access: GCP project, VM `zero-authority-test`, zone `europe-west4-a`.
- A `tmux` session named `zero-authority` is expected to hold the 4 authority processes.
- To attach: `tmux attach -t zero-authority`
- To detach safely (leaves the session running): `Ctrl-b` then `d`
- To reattach later: `tmux attach -t zero-authority` again
- Do **not** run `tmux kill-session` unless you intend to stop all 4 authority processes.

### Inspecting SSH configuration without exposing key material

```bash
cat ~/.ssh/config                       # safe — contains no key material, only host/user/identity-file path
ls -la ~/.ssh/zero_nodes                # confirm the private key file exists; do NOT cat it
ssh-keygen -lf ~/.ssh/zero_nodes.pub    # safe — fingerprints only, if a .pub file exists
```

Never `cat ~/.ssh/zero_nodes` (the private key itself) or paste its contents anywhere.

---

## 6. Node Installation

Source: `src/node_install.rs`. Config directory resolution: `dirs_next::home_dir()` +
`.zero_protocol` — i.e. whatever `$HOME` is for the process that runs it (see §16's HOME-path
issue for why this matters).

### Install flow (`zero node install --type <role> --bind <ip:port>`)

1. Validate the bind address.
2. Generate identity: Ed25519 + ML-DSA-65 + X25519 + ML-KEM-768 keypairs (`generate_identity`).
3. Build `NodeConfig` — `identity`, `admission_token: None`, `dir_url: "https://dir.zero.network"`
   (a hardcoded default — see §7 for why this field is not actually consulted at runtime),
   `log_level: "info"`.
4. Write `~/.zero_protocol/node.toml` (mode not forced to `600` by this code path — the live
   nodes show `600` from a later step, likely a manual/deploy-time chmod, not this function).
5. Generate + write the systemd unit `/etc/systemd/system/zero-<role>.service` (Linux) — see the
   exact template below.
6. `systemctl daemon-reload && systemctl enable zero-<role>.service` (best-effort).
7. Write + enable three **timer** units: `zero-backup.timer` (daily), `zero-doctor.timer`
   (hourly), `zero-metrics.timer` (every 15 min) — each driving a oneshot `zero backup` /
   `zero doctor` / `zero metrics` invocation. These are exactly the `zero-backup.service`,
   `zero-doctor.service`, `zero-metrics.service` units seen as `inactive dead` (until their timer
   fires) or `failed` (Guard's `zero-doctor.service`, see §16) in the live audit.
8. Build + write this relay's dual-signed self-descriptor (`~/.zero_protocol/descriptor.json`) —
   best-effort, does not fail the install if it errors.
9. Print an install summary (role, bind, public-key snippets, config path, systemd status).

### The exact systemd unit template `install_node` generates (`node_install.rs:295-315`)

```ini
[Unit]
Description=Zero Protocol <role> node
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=<path-to-zero> node <bind_addr> --type <role>
Restart=on-failure
RestartSec=5s
RestartLimitIntervalSec=60s
StartLimitBurst=5
TimeoutStopSec=30
KillMode=mixed
User=zero
MemoryMax=512M
LimitNOFILE=65536
EnvironmentFile=-/etc/zero_protocol/env

[Install]
WantedBy=multi-user.target
```

This template has **no `--dir` flag** — it must be added manually after install if the node
should talk to a real HTTP(S) directory rather than the compiled-in default (see §7, §16). It
also contains a real, source-confirmed bug: `RestartLimitIntervalSec` is not a valid systemd
directive (the correct key is `StartLimitIntervalSec`, and it belongs in `[Unit]`, not
`[Service]`) — systemd silently ignores it, logging the cosmetic warning seen on every live node
(`Unknown key name 'RestartLimitIntervalSec' in section 'Service', ignoring.`). See §16.

### `zero node install` vs. `zero node ...` (again, concretely)

```bash
# One-time setup (generates keys, writes node.toml + systemd unit, then EXITS):
zero node install --type guard --bind 89.167.84.13:9001

# The actual long-running relay process (what ExecStart= in the unit above runs):
zero node 89.167.84.13:9001 --type guard --dir https://dir.0protocol.net
```

### Configuration / state locations (all four live nodes, confirmed by audit)

| Item | Path | Perms (live) |
|---|---|---|
| Identity + config | `~/.zero_protocol/node.toml` | `600 zero:zero` |
| Trust roots | `~/.zero_protocol/dirauth_roots.toml` | `600 zero:zero` |
| DNS signing key | `~/.zero_protocol/dns_signing.key` | — |
| Self-descriptor | `~/.zero_protocol/descriptor.json` | — |
| Bootstrap cache | `~/.zero_protocol/bootstrap.cache` | — |
| Replay window (per bind port) | `~/.zero_protocol/replay_window_<port>.bin` | — |
| Reputation store | `~/.zero_protocol/reputation.db` | — |
| Accounting store | `~/.zero_protocol/accounting.db` | — |
| systemd unit | `/etc/systemd/system/zero-<role>.service` | root-owned, standard |

On all four live nodes, the systemd `User=zero` directive's effective `$HOME` resolves to `/root`
(confirmed via `getent passwd zero` and the live process's own `/proc/<pid>/environ`) — so
`~/.zero_protocol` above means `/root/.zero_protocol` in this specific deployment, not
`/home/zero/.zero_protocol`. See §16 for the historical bug where this resolved incorrectly.

---

## 7. Directory / Authority Integration (runtime behavior)

**This section states the actual runtime behavior, verified from source — not node.toml.**

### `DirectoryClient` (`src/directory.rs`)

- `DirectoryClient::new(base_url)` panics if `base_url` fails `url_validation::validate_directory_url`
  (must be `https://` except for loopback/private-network exceptions used in tests).
- `fetch_nodes()` (`directory.rs:448`): `GET {base_url}/api/v1/consensus` → on HTTP success, calls
  `crate::dirauth::verify_consensus_raw(body, trusted, current_period, prev_hash, now_unix)`.
  Only on `Ok(doc)` does it print the observability line (see §12) and update the in-memory
  consensus tip/freshness state.
- **Trust roots are loaded once per `DirectoryClient` construction**, via `load_trusted_authorities()`
  (`directory.rs:169`), which calls `TrustedAuthoritySet::load()` (`dirauth/trust.rs:106`) — reads
  `~/.zero_protocol/dirauth_roots.toml`. **Fails closed**: if missing/unparseable/empty, and the
  binary was NOT built with `--features dev-fixtures`, it `panic!`s with
  `"DirAuth trust roots required — {e}"`. With `dev-fixtures` compiled in AND `ZERO_DEV_DIRAUTH=1`
  set, it falls back to `TrustedAuthoritySet::dev_fixture()` instead — **never on a production
  build**, and never happening on any of the four live nodes (confirmed: no `dev-fixtures` build,
  no such env var, no dev-fixture warning in any live journal).

### `--dir` vs. `node.toml`'s `dir_url` — **verified, not guessed**

`src/main.rs:124-129`:
```rust
let dir_url = args
    .windows(2)
    .find(|w| w[0] == "--dir")
    .map(|w| w[1].as_str())
    .unwrap_or(directory::DEFAULT_DIRECTORY_URL)   // "http://127.0.0.1:8080"
    .to_string();
```
**The running process only ever reads the `--dir` CLI argument.** `node.toml`'s `dir_url` field
is written at install time (hardcoded to `"https://dir.zero.network"` by `install_node`, never
updated afterward) and is **not read by the `zero node ...` runtime path at all** — it exists in
the config struct but nothing in `node_loop.rs`/`main.rs`'s node dispatch consults it. This is
exactly why, in the current live deployment, `node.toml`'s `dir_url` says
`https://dir.zero.network` on all four nodes while Guard's actual, effective directory is
`https://dir.0protocol.net` (from its `--dir` flag) and Mix1/Mix2/Exit's actual, effective
directory is the compiled-in default `http://127.0.0.1:8080` (because their `ExecStart=` has no
`--dir` flag at all). See §17 for the current per-node table.

### ML-DSA-65 / Ed25519 / k-of-n / validity window / clock skew

From `src/dirauth/verify.rs` and `src/dirauth/trust.rs`:

- Every consensus document must carry **both** an ML-DSA-65 and an Ed25519 signature per
  authority (`TrustedAuthority { key_id, ml_dsa65_pk_hex, ed25519_pk_hex, revoked }`) — "dual
  sign," never either alone.
- `k` (threshold) and the authority roster both come from `TrustedAuthoritySet` — currently `k=2`
  with exactly 2 non-revoked authorities on every live node (see §8).
- `verify_consensus_raw` rejects if fewer than `k` distinct, non-revoked, trusted authorities
  produced valid dual signatures over the same document.
- Validity window: `MAX_CLOCK_SKEW_SECS = 300` (`dirauth/trust.rs:29`) — a document whose
  `valid_until` (+300s tolerance) has already passed is rejected with `ValidityWindow`, regardless
  of whether every signature is otherwise perfect. This is exactly what blocked Guard earlier in
  this deployment's timeline (see §16) until the Authority published a fresh document.
- **AUTH-05**: referenced throughout this repository's docs as the invariant name for "never
  accept a consensus without going through this full fail-closed dual-signature + threshold +
  validity-window check." No file in this task touched anything related to it.

### HTTPS requirement

`url_validation::validate_directory_url` requires `https://` for any non-loopback/non-private
directory URL — `http://dir.0protocol.net` would be rejected before any network call is made.
`http://127.0.0.1:8080` (the compiled-in default) is allowed specifically because it is loopback.

---

## 8. Trust Roots

File: `~/.zero_protocol/dirauth_roots.toml` (on the *service account's* effective `$HOME` — see
§6). Loaded by `TrustedAuthoritySet::load()` (`dirauth/trust.rs:106`), fails closed if missing.

### Schema (`dirauth/trust.rs:58-88`)

```toml
k = 2

[[authorities]]
key_id = "trust-anchor-01"
ml_dsa65_pk_hex = "<hex ML-DSA-65 verifying key, 1952 bytes>"
ed25519_pk_hex  = "<hex Ed25519 verifying key, 32 bytes>"
revoked = false

[[authorities]]
key_id = "trust-anchor-02"
ml_dsa65_pk_hex = "<hex ML-DSA-65 verifying key, 1952 bytes>"
ed25519_pk_hex  = "<hex Ed25519 verifying key, 32 bytes>"
revoked = false
```

Every field in this file is a **public** key or public metadata by design — there is no secret
material in a correctly-populated `dirauth_roots.toml`. `k` is the signature threshold; an
authority with `revoked = true` is excluded from `n()` (the live count) and from
`get(key_id)` lookups.

### Current confirmed state (all four live nodes, identical)

- `k = 2`
- 2 authorities: `trust-anchor-01`, `trust-anchor-02`, both `revoked = false`
- SHA256 (identical across Guard/Mix1/Mix2/Exit, confirmed by live audit):
  `961c7c89df47ea474b59694a808bcba38ca2bc13a2e4aa2708cbca705d0428f`
  (matches the value you gave as "expected," modulo what appears to be one extra trailing
  character in that pasted value — the actual SHA256 digest is 64 hex characters, shown above.)

### Known public trust-anchor keys **[UNVERIFIED — operator-provided]**

The following were supplied as known-public values. This task's live audit confirmed `key_id`,
`revoked`, `k`, and the whole-file SHA256 on each node, but did **not** print or independently
diff the raw `ml_dsa65_pk_hex`/`ed25519_pk_hex` field contents against these values (a deliberate
choice during the audit to minimize what was extracted from a live system). Treat these as
operator-supplied reference values, not independently re-verified in this document:

```
TA1  Ed25519: da1c12b2b856fa030a54023f545c2a0c5aaca3622ade895579754d67e9164530
TA2  Ed25519: 1082124d2e1111c176a8f1194a49a5ed3233b4d99a2e0305af23875d7fe22a02
Authority Admin  Ed25519: 83792d406298ba3e049bfd5dd4fbbc1c525e0fa9849acd504a8404074a120e76
```

(Note: standard Ed25519 public keys are 32 bytes / 64 hex characters; the TA1 and Admin values
above are 66 hex characters as given — if you need to feed these into code, re-derive/re-copy
them from the authoritative source file rather than this document.)

### Safe verification commands (read-only, run on the node — requires root/SSH)

```bash
stat -c '%a %U:%G' ~/.zero_protocol/dirauth_roots.toml   # expect 600 zero:zero
sha256sum ~/.zero_protocol/dirauth_roots.toml
grep -E '^k *=' ~/.zero_protocol/dirauth_roots.toml
grep -E '^key_id' ~/.zero_protocol/dirauth_roots.toml
grep -E '^revoked' ~/.zero_protocol/dirauth_roots.toml
```

Never `cat` the full file into a shared channel unless you have first confirmed (as above) that
only `key_id`/`ml_dsa65_pk_hex`/`ed25519_pk_hex`/`revoked`/`k` fields are present — these are
public by schema, but treat any unexpected extra field in this file as suspicious before sharing.

---

## 9. Node Public Identities (current deployment)

**PUBLIC IDENTITY INFORMATION ONLY** — first 16 hex characters of each public key, as confirmed
by the live read-only audit. `signing_sk`, `ml_dsa65_sk`, `x25519_sk`, `ml_kem_768_sk`, and
`admission_token` are never printed anywhere in this document.

| Node | Ed25519 (signing_pk) | ML-DSA-65 | X25519 | ML-KEM-768 | created_at |
|---|---|---|---|---|---|
| Guard | `2776ab7955291ac2…` | `0b6fefecd20893b7…` | `86a93229ad625071…` | `23253c4b36b621c7…` | 1789201774 |
| Mix1 | `2aa263b9e0916c81…` | `c4202c02ccd9d837…` | `be2c035ce7786a69…` | `2b2bb6d888760b88…` | 1789205948 |
| Mix2 | `54922037713dd625…` | `e43f191773e9fce9…` | `a4392dffb5d4c796…` | `5f529b6bcb50a2d0…` | 1789206781 |
| Exit | `10eddfa7f7250dd3…` | `fa06e3837d2eb440…` | `7bd26648ea4c7c6a…` | `1cfa7421682901c9…` | 1789206986 |

`created_at` is stable per node (unchanged across the restarts observed during this task's
audits) — no evidence of identity regeneration on any of the four nodes.

**Caveat**: `src/alpha_validation.rs`'s hardcoded `SEED_NODES` constant lists a *different* set of
public keys for these same four IP:port pairs (e.g. Guard as
`6a8a42684dbdfac048f4690dff1e68901fac3611895515316f568692c864c17a`). That table does not match
the identities above — it is stale reference data left over from an earlier generation of this
deployment, not a security problem (all values are public keys), but not reliable for identity
verification either. See §16.

---

## 10. systemd Operations

All commands below are **read-only** unless explicitly marked otherwise.

```bash
# READ-ONLY
systemctl status  zero-guard.service --no-pager -l
systemctl is-enabled zero-guard.service
systemctl is-active  zero-guard.service
systemctl cat     zero-guard.service          # shows the unit file as loaded, incl. ExecStart
systemctl show    zero-guard.service -p ActiveState,SubState,LoadState,Result,NRestarts,MainPID,ExecMainStartTimestamp,User
journalctl -u     zero-guard.service --no-pager -n 100
journalctl -u     zero-guard.service --since "15 minutes ago" --no-pager
journalctl -u     zero-guard.service -p err --since "24 hours ago" --no-pager
ss -tulnp | grep ':9001'                      # confirm the bound port

# MUTATING — confirm intent before running any of these on a live node
systemctl daemon-reload                       # required after editing any unit file
systemctl enable  zero-guard.service           # survive reboot
systemctl disable zero-guard.service
systemctl start   zero-guard.service
systemctl stop    zero-guard.service
systemctl restart zero-guard.service
systemctl reload  zero-guard.service           # not defined for these units (no ExecReload=) — use restart
```

Substitute `zero-mix.service` for Mix1/Mix2 and `zero-exit.service` for Exit. Mix1 and Mix2 use
the **same unit name** (`zero-mix.service`) — they are only distinguished by which host you are
SSHed into, not by unit name.

Three **timer**-driven oneshot units also exist on every node (`zero-backup.service`,
`zero-doctor.service`, `zero-metrics.service`, each with a matching `.timer`) — these run
periodically, not continuously; `inactive dead` between runs is normal. See §16 for Guard's
`zero-doctor.service` `failed` state.

---

## 11. Node Health Validation Checklist

Run against each of the four nodes. All steps are read-only.

```
[ ] 1.  systemctl is-active zero-<role>.service            → active
[ ] 2.  grep role= in ~/.zero_protocol/node.toml            → matches expected role
[ ] 3.  ss -tulnp | grep :<expected-port>                    → bound
[ ] 4.  sha256sum $(readlink -f /proc/<MainPID>/exe)         → matches intended build (see §17)
[ ] 5.  ls ~/.zero_protocol/node.toml                        → present, 600, correct owner
[ ] 6.  ls ~/.zero_protocol/dirauth_roots.toml               → present, 600, correct owner
[ ] 7.  grep '^k' ~/.zero_protocol/dirauth_roots.toml        → k=2
[ ] 8.  systemctl cat zero-<role>.service | grep ExecStart   → --dir points at the intended directory
[ ] 9.  curl -sS -o /dev/null -D - https://dir.0protocol.net/api/v1/consensus  → HTTP 200
[ ] 10. journalctl -u zero-<role>.service | grep -i registered  → "✓ Registered with directory"
[ ] 11. journalctl -u zero-<role>.service | grep '\[directory\] ✓ consensus verified'  → present (Guard only, currently)
[ ] 12. journalctl -u zero-<role>.service --since "10m ago" | grep '\[gossip\]\|\[dht\]'  → active
[ ] 13. journalctl -u zero-<role>.service | grep -i panic     → none in recent history
[ ] 14. systemctl show zero-<role>.service -p NRestarts       → 0, or explainable
```

---

## 12. Live Consensus Validation

### Safe curl-level checks

```bash
curl -sS -D - https://dir.0protocol.net/ -o /dev/null
curl -sS -D - https://dir.0protocol.net/api/v1/consensus -o /tmp/consensus_body.json
head -c 400 /tmp/consensus_body.json
echo | openssl s_client -connect dir.0protocol.net:443 -servername dir.0protocol.net 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates -ext subjectAltName
```

Expect: `HTTP/2 200`, `content-type: application/json`, a Let's Encrypt cert with
`CN = dir.0protocol.net` and matching SAN, and a JSON body containing `doc_type`, `schema`,
`protocol_versions`, `period`, `valid_from`, `valid_until`, `params`, and per-authority signatures.

### Why curl success is NOT proof of verification

Distinguish these explicitly — they are genuinely different levels of evidence:

| Level | What it proves | How to check |
|---|---|---|
| A. curl success | Network path + TLS + HTTP layer work | `curl` above |
| B. Node fetched consensus | The relay process itself made the `GET /api/v1/consensus` call | journal: absence of proof either way unless (D)/(E)/(F)/(H) succeed — fetch failures are currently swallowed silently (`node_loop.rs:955-958`, `Err(_) => default()`, no log) |
| C. Node parsed consensus | `verify_consensus_raw`'s JSON parse succeeded | same log line as (H) below — parse failure is folded into the same `Err` path |
| D. Validity window checked | `valid_until` (+300s skew) checked against current time | same |
| E. ML-DSA-65 verified | dual-signature check, ML-DSA half | same |
| F. Ed25519 verified | dual-signature check, Ed25519 half | same |
| G. k=2 satisfied | ≥2 distinct trusted, non-revoked authorities signed | same |
| H. Consensus accepted | All of C–G passed; `verify_consensus_raw` returned `Ok(doc)` | **the exact log line below** |

### The one log line that proves B through H all happened

```
[directory] ✓ consensus verified & accepted: period=<N> valid_until=<RFC3339> trust_k=2 (ML-DSA-65 + Ed25519 dual-verified against >= k distinct trust anchors)
```

Source: `src/directory.rs:487-490`, printed only immediately after
`verify_consensus_raw(...).map_err(...)?` returns `Ok(doc)` — i.e. it is structurally unreachable
by any path except a real, successful dual-signature, threshold, and validity-window check.

```bash
journalctl -u zero-guard.service --no-pager | grep '\[directory\] ✓ consensus verified'
```

As of this task's last check, Guard produced this line at `2026-09-12 12:56:55 UTC` with
`period=497004 valid_until=2026-09-12T15:00:00Z`. **A document's `valid_until` is only good for
that stated window** — re-check for a fresh occurrence of this line if validating at a later
time; the absence of a *recent* one does not necessarily mean failure (Guard fetches every 60s
and the Authority publishes new periods over time), but it does mean you have not yet re-proven
acceptance for the current period.

---

## 13. DHT / Gossip / Network Validation

Confirmed from source and live logs: **DHT/gossip and the HTTP directory client
(`DirectoryClient`) are separate subsystems.** A node can have healthy DHT/gossip while its HTTP
directory fetch is misconfigured or failing (exactly Mix1/Mix2/Exit's current state — see §17).

```bash
journalctl -u zero-<role>.service --since "10 minutes ago" --no-pager | grep '\[gossip\]'
journalctl -u zero-<role>.service --since "1 hour ago" --no-pager | grep '\[dht\]'
```

Expect lines like:
```
[gossip] Gossiped 2 peers to 2 nodes
[dht] bootstrap → <ip:port>                 (once per known peer, on startup/re-bootstrap)
[dht] replicate: 3/3 peers acked            (periodic, healthy)
[dht] routing table small (0); re-bootstrapping   (transient, right after (re)start — not itself a failure)
[node_ads] NodeAd published: role=<role> addr=<ip:port>
```

`dht::MIN_NODES = 3` (`src/dht.rs:36`) is the threshold `zero doctor`'s "Peer Discovery" check
uses to decide pass/warn.

---

## 14. Functional / Feature Testing Classification

Read from source; classified by whether it is safe to run against the live 4-node network as it
exists today. **Do not run anything marked DESTRUCTIVE / STATE-CHANGING or NOT READY against the
live nodes.**

| Feature | Command | Classification | Notes |
|---|---|---|---|
| Local build/test | `cargo test --lib`, `cargo build` | SAFE LOCAL TEST | Runs entirely on your workstation, no network to live nodes. |
| Doctor health check | `zero doctor` | SAFE LOCAL TEST (if run locally) / read-only if run on a node via SSH | Reads local files + does a loopback bind test only; no mutation. Already runs hourly via `zero-doctor.timer` on every node. |
| Metrics snapshot | `zero metrics` | SAFE LOCAL TEST | Reads local stores only. |
| Metrics server | `zero metrics serve --port 9091` | SAFE LOCAL TEST, but binds a port — don't run on a live node without checking 9091 is free | Starts an HTTP server; not itself destructive but occupies a port. |
| Directory status | `zero directory status` | SAFE LOCAL TEST | Reads bootstrap cache only, no network call. |
| Directory lookup | `zero directory lookup guards\|mixes\|exits\|directory` | SAFE LIVE TEST | Spins up an ephemeral DHT client and queries the real network — read-only from the network's perspective (a lookup, not a registration). |
| curl to `dir.0protocol.net` | see §12 | SAFE LIVE TEST | Read-only HTTP GET. |
| `zero validate alpha` | `zero validate alpha` | SAFE LIVE TEST | TCP-connects to the 4 real seed IPs (`alpha_validation.rs::SEED_NODES`); read-only connect probes. Caveat: embedded pubkeys are stale (§9, §16) — treat only the connectivity result as reliable. |
| `zero network validate` | `zero network validate` | SAFE LIVE TEST | "Live validation — makes actual TCP connections," per its own doc comment; read-only connects. |
| `zero ops validate` | `zero ops validate` | SAFE LOCAL TEST / PARTIAL | Its own status enum includes `Partial` explicitly for "requires WAN deployment or a running client daemon" — some sub-checks are local-only by design. |
| `zero client [level]` | `zero client 2` | **NOT READY against the live 4 nodes as currently configured** | This dials the compiled-in default directory (`http://127.0.0.1:8080`) unless you pass `--dir https://dir.0protocol.net`; even then, it would attempt to actually build a real circuit through Guard→Mix1→Mix2→Exit, which is a **STATE-CHANGING** action on production relays (consumes their capacity, creates circuit state) — treat as lab/test-network only unless you have explicit authorization to exercise the live path. |
| `zero demo [level]` / `zero sphinx [level]` | — | TEST-ONLY (local) | Spawns its own local nodes on `127.0.0.1:9001-9004` in-process; does not touch the live Hetzner nodes at all (different addresses). |
| `sudo zero vpn` / `sudo zero daemon` | — | DESTRUCTIVE / STATE-CHANGING (if pointed at live nodes) + requires root/TUN | Builds real circuits and can route real traffic; only ever do this against the live 4-node topology with explicit authorization, and never as a routine health check. |
| `zero admin-da` / `zero trust-anchor` subcommands | — | REQUIRES AUTHORITY + TEST-ONLY | Gated behind `dev-fixtures`; only meaningful on the Authority VM, never on Guard/Mix/Exit. |
| `zero node submit-descriptor` | — | REQUIRES AUTHORITY + TEST-ONLY | Talks only to the dev/test Admin DA; not part of the current live directory flow at `dir.0protocol.net` (see §7 caveat: `merge-start`, not Admin DA, serves the actual consensus endpoint the relays fetch from). |
| `zero backup` / `zero restore` / `zero recover` | — | STATE-CHANGING (writes files) but low-risk and reversible | Safe to run on a live node to take a backup; `restore`/`recover` overwrite `node.toml` etc. — only run intentionally, see §22. |
| `zero release sign/verify/configure` | — | SAFE LOCAL TEST (in a scratch directory) | Operates on `release.json`/`release.sig` in the *current working directory* — do not run `zero release sign` inside a live node's working directory unless you mean to replace its release manifest. |
| `zero node install` | — | DESTRUCTIVE — generates a **new identity** | Never run against an already-installed node unless you intend to replace its identity; see §20. |
| `zero dns register/remove` | — | STATE-CHANGING (via daemon IPC) | Requires a running daemon; publishes signed DHT records — treat as a real, visible network write. |
| Fuzz targets (`fuzz/`) | `cargo fuzz run <target>` (if `cargo-fuzz` installed) | SAFE LOCAL TEST | Entirely local; not evaluated further in this pass (fuzz targets not enumerated here — see `fuzz/README.md`). |
| Test vector generators (`tools/gen-*.py`, `tools/gen_consensus_verify_vectors.rs`) | — | SAFE LOCAL TEST | Generate/verify fixed test vectors under `spec/vectors/`; no network. |
| Docker `testnet/` | `cd testnet && ./up.sh` | SAFE LOCAL TEST | Fully separate local topology (3 authorities + guard/relay/mix/exit/sink/client in containers); does not touch the live deployment or `dir.0protocol.net`. |

---

## 15. Command Catalog

**1. Basic access** — `cd ~/DANI`, `git status`, `git log -1 --oneline`, `git branch --show-current`

**2. Build** — `cargo build`, `cargo build --release`, `cargo check --lib`, `cargo check --bin zero`

**3. Run locally** — `zero demo 2`, `zero sphinx 3`, `zero transport`

**4. Install** — `zero node install --type guard|mix|exit --bind <addr>`

**5. Start/stop** — `systemctl start|stop|restart zero-<role>.service`

**6. Logs** — `journalctl -u zero-<role>.service [-n N] [--since ...] [-p err|warning]`

**7. Networking** — `ss -tulnp`, `ss -tulnp | grep :<port>`

**8. Directory** — `zero directory status|publish|lookup`, `curl https://dir.0protocol.net/...`

**9. Consensus** — `journalctl ... | grep '\[directory\] ✓ consensus verified'`

**10. Trust** — `sha256sum ~/.zero_protocol/dirauth_roots.toml`, `grep '^k' ...`

**11. Identity** — `stat -c '%a %U:%G' ~/.zero_protocol/node.toml`, public-key snippets per §9

**12. DHT** — `journalctl ... | grep '\[dht\]'`

**13. Gossip** — `journalctl ... | grep '\[gossip\]'`

**14. Node health** — `zero doctor`, checklist in §11

**15. Cryptographic validation** — `cargo test --lib dirauth::`, `cargo test --lib consensus_fetch`

**16. Integration tests** — `cargo test --bin zero`, `cargo test --lib --features dev-fixtures`

**17. Live-node tests** — `zero validate alpha`, `zero network validate`, `zero directory lookup`

**18. Troubleshooting** — see §16

**19. Recovery** — `zero recover <backup.json>`

**20. Backup/restore** — `zero backup [--encrypt]`, `zero restore <file> [--encrypted]`

**21. Upgrade** — `zero node upgrade [--check]`, or manual procedure in §21

**22. Rollback** — `zero node upgrade --rollback`, or manual procedure in §22

---

## 16. Troubleshooting (Known Issues)

Historical issues are labeled **(RESOLVED)**; anything not so labeled reflects the state at the
time of this document's last live audit.

### `zero` has no real top-level `--help`

**Symptom**: `zero --help` does not print a structured help page — it prints the same short
6-line summary as running `zero` with no arguments at all.
**Cause**: `main.rs` uses manual `args.get(1)` matching, not a CLI framework; `--help` isn't a
recognized top-level token, so it falls to the same `_ => print_usage()` arm as any other
unmatched input.
**Validation**: read `main.rs`'s `match` block directly (§2 of this document is the closest thing
to complete `--help` output for the CLI as a whole).
**Fix**: none needed for the top-level case — this is how the CLI is built; use this document's
§2 for full command discovery. **Note**: `zero node --help`/`zero node install --help`
specifically *do* now work (see the next entry) — this general top-level gap remains for every
other subcommand (`zero client --help`, `zero daemon --help`, etc., all still fall through to the
generic usage text rather than a per-command help page).

### `node install` vs `node` confusion

**Symptom**: operator runs `zero node install ...` expecting the relay to start.
**Cause**: `install` only writes identity/config/systemd files and exits; the relay itself is
`zero node <addr> --type <role> [--dir <url>]`, normally launched by systemd, not by hand.
**Fix**: see §6.

### Default directory is `http://127.0.0.1:8080`, not any real directory

**Symptom**: a node with no `--dir` flag has continuously failing heartbeats
("`[heartbeat] still failing (N consecutive); directory may be offline or this node is in
standalone mode`").
**Cause**: `main.rs:128` defaults `dir_url` to `directory::DEFAULT_DIRECTORY_URL` = `http://127.0.0.1:8080` when no `--dir` is on the command line.
**Validation**: `systemctl cat zero-<role>.service | grep ExecStart` — no `--dir` present.
**Current state**: true for Mix1, Mix2, and Exit right now (§17) — by design, per the phased
rollout ("Guard first, others one at a time"), not a defect.
**Fix**: add `--dir https://dir.0protocol.net` to the unit's `ExecStart=`, `daemon-reload`,
`restart`. (Not yet done for Mix1/Mix2/Exit as of this document.)

### `node.toml`'s `dir_url` is stale/unused **(confirmed, not historical — currently true)**

**Symptom**: `node.toml` says `dir_url = "https://dir.zero.network"` on every node, which is
neither the real directory (`dir.0protocol.net`) nor what the process actually uses.
**Cause**: `install_node()` hardcodes this string at install time; the runtime node path never
reads it (§7).
**Validation**: compare `grep dir_url ~/.zero_protocol/node.toml` against
`systemctl cat ... | grep ExecStart`.
**Fix**: none required for correctness (the field is inert), but do not use it as a source of
truth for "what directory is this node using" — always check the live `ExecStart=`.

### Missing trust roots → fail-closed panic **(RESOLVED path exists, but re-triggerable)**

**Symptom**: `thread 'main' (<pid>) panicked at src/directory.rs:188:13` (or `:172:13` in an
older build) with message `DirAuth trust roots required — ...`.
**Cause**: `~/.zero_protocol/dirauth_roots.toml` missing/unparseable/empty and not built with
`dev-fixtures` + `ZERO_DEV_DIRAUTH=1`.
**Validation**: `journalctl -u zero-<role>.service | grep -i 'trust roots'`.
**Fix**: install a real `dirauth_roots.toml` at the correct path (§8). This is intentional
fail-closed behavior (F-019), not a bug to "fix" by relaxing it.

### Historical double-nested trust-root path **(RESOLVED)**

**Symptom** (Guard, `2026-09-12 08:47–08:48 UTC`): repeated panics with error text
`...missing or unusable at /root/.zero_protocol/.zero_protocol/dirauth_roots.toml` — note the
doubled `.zero_protocol/.zero_protocol`.
**Cause**: some earlier remediation step resolved the config directory twice (root cause not in
current source — the present `roots_config_path()`/`config_dir()` implementations correctly
join `home_dir()` with a single `.zero_protocol` segment).
**Validation**: matches the timestamped backup directory found on Guard,
`/root/zero-fix-backups-20260912-084847/`, confirming a fix was applied at 08:48.
**Current state**: resolved — zero panics on any of the four nodes since their respective last
(non-panic) starts; path resolves correctly to a single `.zero_protocol` segment everywhere.
**Fix (already applied)**: none needed now; if it recurs, check whatever wrapper/install script
constructed the path, not `node_install.rs`/`dirauth/trust.rs` (both are single-segment).

### `.zero_protocol` / `HOME` resolution

**Symptom (potential)**: a systemd unit's `User=zero` resolves `$HOME` to something other than
where `dirauth_roots.toml`/`node.toml` actually live, causing silent fallback to defaults or a
fail-closed panic.
**Cause**: `dirs_next::home_dir()` reads the OS's notion of the current user's home directory —
for a systemd service with `User=zero`, this is whatever `getent passwd zero` reports, which on
these four hosts is `/root` (confirmed) — an intentional-looking but unusual passwd entry, not a
bug in this codebase.
**Validation**: `getent passwd zero`, and compare against `tr '\0' '\n' < /proc/<MainPID>/environ
| grep ^HOME=`.
**Current state**: consistent (`/root`) across all four nodes — no active mismatch.

### Expired consensus `valid_until` **(RESOLVED on Guard as of the last check; time-sensitive)**

**Symptom**: `verify_consensus_raw` rejects every fetch with `ValidityWindow`; the
`[directory] ✓ consensus verified & accepted` line never appears; failures are invisible because
`node_loop.rs:955-958` swallows the `Err` silently (no log at all on this path — a real
observability gap, left as-is per this task's scope).
**Cause**: the Authority's published document's `valid_until` had passed real time by ~16.5
hours at one point during this deployment's timeline.
**Validation**: `curl .../api/v1/consensus | grep valid_until`, compare to `date -u`.
**Fix**: none possible node-side (this is fail-closed working as intended) — the Authority must
publish a fresh document. Guard's periodic 60s fetch picked up a fresh document automatically
once the Authority resumed publishing; Mix1/Mix2/Exit cannot benefit from this at all until they
also receive a `--dir` flag (see above).
**Do not**: relax `MAX_CLOCK_SKEW_SECS`, disable the check, or otherwise make an expired
document acceptable — that would defeat AUTH-05's entire purpose.

### Registration endpoint vs. consensus endpoint

**Observation**: the live logs show `✓ Registered with directory (https://dir.0protocol.net)` at
startup — this is a *different* code path (`node_loop.rs:1192`, a registration/announce call)
from the consensus-fetch path in §12. A successful registration message is **not** proof of
consensus verification; only the `[directory] ✓ consensus verified & accepted` line is.

### systemd cosmetic warning

**Symptom**: every unit logs `Unknown key name 'RestartLimitIntervalSec' in section 'Service',
ignoring.` on every start.
**Cause**: `generate_systemd_unit()` (`node_install.rs:305`) emits `RestartLimitIntervalSec=60s`
in `[Service]` — not a real systemd directive (the correct key is `StartLimitIntervalSec`, and it
belongs in `[Unit]`). systemd ignores the unrecognized key; it does not affect `Restart=`/
`RestartSec=`/`StartLimitBurst=`, which are all valid and functioning.
**Fix (not yet applied anywhere)**: would require editing `node_install.rs`'s template and
regenerating every unit — out of scope for a read-only/no-restart task; harmless to leave as-is.

### `zero-doctor.service` discrepancy on Guard (currently observed, not historical)

**Symptom**: `systemctl status zero-doctor.service` on Guard shows `failed`, with
`[FAIL] ✗ Network Validation — 0/4 bootstrap peers healthy`, even though the live `zero-guard`
process's own gossip/DHT logs from the same time window show healthy peer activity.
**Cause, confirmed from source** (`src/node_ops.rs:378-416`, doctor check #17): the doctor's
"Network Validation" check reads `bootstrap::PeerHealthTracker::load()` — a separate, on-disk,
runtime-recorded history — not the live daemon's in-memory gossip/DHT state. A `zero doctor`
invocation is a **separate, oneshot process** with its own view of `~/.zero_protocol/`'s files;
it does not query the running `zero-guard` process at all. If the tracker file is stale, empty,
or was written under different conditions than the currently-running process's actual peers, the
two views diverge.
**Validation**: compare `journalctl -u zero-doctor.service` (the oneshot check's own output)
against `journalctl -u zero-guard.service --since <same window> | grep gossip`.
**Fix**: not attempted in this task (read-only scope) — if pursued, start by inspecting/clearing
`~/.zero_protocol/` peer-health-tracker state on Guard, not by changing `run_doctor()`'s logic.

### DHT/gossip operating independently of the HTTP directory client **(confirmed by source, not a bug)**

See §13 — this is by design (`gossip.rs`/`dht.rs` are unrelated modules to `directory.rs`), and
explains why Mix1/Mix2/Exit show healthy DHT/gossip despite having no working HTTP directory
client.

### Stale hardcoded seed/key table in `alpha_validation.rs`

**Symptom**: `zero validate alpha`'s embedded `SEED_NODES` public keys do not match the live
nodes' actual current identities (§9).
**Cause**: `alpha_validation.rs::SEED_NODES` is a compiled-in constant from an earlier deployment
generation, never updated when node identities were regenerated.
**Validation**: compare the hex in `src/alpha_validation.rs:9-25` against §9's table.
**Fix**: not attempted (source-code change, out of scope for this document); when using
`zero validate alpha`, trust only its TCP-reachability result, not any pubkey-match claim it
might make.

---

## 17. Exact Current Deployment State

| Node | IP | Role | Port | systemd | Binary SHA256 | Trust-root SHA256 | Trust k | Directory runtime URL | Identity present | DHT status | Consensus status |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Guard | 89.167.84.13 | guard | 9001 | zero-guard.service (active) | `9cea9a5f91f7729cbea78b6212e8b1b04bddadf960a00f8413b4bbd36a88516e` | `961c7c89df47ea474b59694a808bcba38ca2bc13a2e4aa2708cbca705d0428f` | 2 | `https://dir.0protocol.net` (via `--dir`) | yes | healthy | **verified & accepted** (last confirmed `period=497004`) |
| Mix1 | 204.168.177.167 | mix | 9002 | zero-mix.service (active) | `480259c16c143ab2405a72f0380e915916bc07c38b1bbf9f83859e808d683b3e` | same | 2 | `http://127.0.0.1:8080` (default, no `--dir`) | yes | healthy | not attempted against real directory |
| Mix2 | 204.168.174.147 | mix | 9003 | zero-mix.service (active) | `480259c16c143ab2405a72f0380e915916bc07c38b1bbf9f83859e808d683b3e` | same | 2 | `http://127.0.0.1:8080` (default) | yes | healthy | not attempted against real directory |
| Exit | 204.168.195.49 | exit | 9004 | zero-exit.service (active) | `480259c16c143ab2405a72f0380e915916bc07c38b1bbf9f83859e808d683b3e` | same | 2 | `http://127.0.0.1:8080` (default) | yes | healthy | not attempted against real directory |

**Guard's different binary hash is intentional**: it contains the one-line observability logging
change to `src/directory.rs` (the `[directory] ✓ consensus verified & accepted` line), built and
deployed as an explicitly-scoped, Guard-only change. Mix1/Mix2/Exit remain on the previously
validated release build (`480259c1...`) — the same binary Guard itself ran before this change —
by design, pending their own turn in the phased rollout.

This table reflects a live audit taken during this task; binary hashes, systemd state, and
consensus status can all change afterward — re-run the checks in §11/§12 rather than treating
this table as current indefinitely.

---

## 18. Authority Operations

**[Most of this section is UNVERIFIED — operator-provided]**. This task's scope explicitly
excluded SSH access to `34.32.233.124`; nothing below was independently confirmed by live
inspection. The port layout and process roles ARE confirmed against
`zero_features/GCP_AUTHORITY_NODE_INSTALLATION_RUNBOOK.md`, which is checked-in repository
documentation (not this task's own discovery).

### Layout per `GCP_AUTHORITY_NODE_INSTALLATION_RUNBOOK.md`

```
GCP VM (tag: zero-authority)
  ├── Admin DA           zero admin-da start --config ...
  │     submission_bind         = 0.0.0.0:8091   ← reachable from Hetzner (relay submit-descriptor)
  │     vote_export_bind        = 127.0.0.1:8092 ← local only
  │     measurement_export_bind = 127.0.0.1:8093 ← local only
  ├── TA1                zero trust-anchor partial-sign --config ta1.toml
  │     partial_signing_bind    = 127.0.0.1:8094 ← local only (merger fetches this)
  ├── TA2                zero trust-anchor partial-sign --config ta2.toml
  │     partial_signing_bind    = 127.0.0.1:8095 ← local only (merger fetches this)
  └── Merger             zero trust-anchor merge-start --config ...
        partial_endpoints  = [http://127.0.0.1:8094/partial, http://127.0.0.1:8095/partial]
        publication_bind   = 0.0.0.0:8096   ← reachable from Hetzner + clients; this is what Caddy fronts
```

Per this task's user-supplied process map: `0 Admin`, `1 TA1`, `2 TA2`, `3 Merger` inside a tmux
session named `zero-authority`, VM `zero-authority-test`, zone `europe-west4-a`.
**Not independently verified in this task.**

### Which ports should stay private vs. public

- **Private (localhost-only, no firewall rule needed if colocated)**: `8092` (Admin DA vote
  export), `8093` (Admin DA measurement export), `8094` (TA1 partial), `8095` (TA2 partial).
- **Public, but scoped**: `8091` (Admin DA submission — should be firewalled to Hetzner relay
  IPs only, per the runbook's own `gcloud compute firewall-rules create` example), `8096`
  (Merger publication — the one port genuinely needed by the outside world, and the one Caddy
  should front with TLS at `443` rather than exposing `8096` itself — see §19).

### Safe read-only Authority commands (if/when you do have access)

```bash
ps aux | grep zero                      # confirm 4 processes, not restarted unexpectedly
ss -tlnp | grep -E ':809[1-6]'          # confirm expected ports, nothing unexpected
tmux attach -t zero-authority            # view the 4 panes; Ctrl-b d to detach safely
curl -sS localhost:8096/api/v1/consensus | head -c 300   # local publication check
curl -sS https://dir.0protocol.net/api/v1/consensus | head -c 300   # public path check
journalctl -u <authority-unit-name-if-systemd-managed> --no-pager -n 50   # if managed by systemd rather than tmux
```

**Do not** curl `8091`–`8095` from outside the Authority VM even if reachable — they are not
meant to be public, and probing them from an external IP may itself look like the kind of
traffic the firewall rules in the runbook are designed to keep out.

---

## 19. HTTPS / Caddy (Directory Front End)

```
https://dir.0protocol.net
        |
        v
     Caddy               (TLS termination, Let's Encrypt — confirmed live: CN=dir.0protocol.net,
        |                  issuer=Let's Encrypt "YE2", valid Sep 12–Dec 11 2026)
        v
   127.0.0.1:8096         (Merger's publication_bind, per §18 — reverse-proxied, not exposed directly)
        v
     Merger
```

Confirmed live via TLS handshake + cert inspection (§12): DNS resolves, TLS 1.x/HTTP2 succeeds,
certificate SAN matches, HTTP 200 + `application/json` on both `/` and `/api/v1/consensus`.

### Safe validation commands

```bash
dig +short dir.0protocol.net
curl -sSI https://dir.0protocol.net/
openssl s_client -connect dir.0protocol.net:443 -servername dir.0protocol.net </dev/null 2>/dev/null | openssl x509 -noout -dates -subject -ext subjectAltName
curl -sS https://dir.0protocol.net/api/v1/consensus | python3 -m json.tool | head -30
```

### Planned hardening — **[LABELED PLANNED, NOT CONFIRMED DONE]**

The GCP runbook already recommends `publication_bind = 127.0.0.1:8096` with Caddy handling the
public `443`↔`8096` proxy, and firewalling `8096` itself away from direct external exposure once
Caddy is confirmed to be the sole path in. Whether the `8096` GCP firewall rule described in
§18/§19 of the runbook has actually been removed (leaving only `443` and `8091` open) was **not
verified in this task** (no Authority-side access) — treat this as a planned/recommended state
from the checked-in documentation, not a confirmed current fact, until someone with Authority
access confirms the live firewall rule set.

---

## 20. Security Rules

**NEVER:**

- Expose private keys, seeds, `signing_sk`/`ml_dsa65_sk`/`x25519_sk`/`ml_kem_768_sk`, or
  admission tokens in logs, chat, commits, or this document.
- Commit secrets of any kind to this repository.
- Disable AUTH-05 (the fail-closed dual-signature + threshold + validity-window consensus check).
- Use `ZERO_DEV_DIRAUTH=1` (or a `dev-fixtures` build) for validating a real/production node —
  it is explicitly test-only and bypasses real trust-root loading.
- Reduce `trust_k` below 2 on any live `dirauth_roots.toml`.
- Modify `dirauth_roots.toml` casually — it is the fail-closed trust anchor; every node must
  agree on its content (confirmed identical SHA256 across all four nodes today).
- Regenerate a node's identity (re-running `zero node install` on an already-installed node)
  unless you specifically intend to replace that node's long-term identity — this is
  indistinguishable, from the network's perspective, from that relay disappearing and a new one
  appearing.
- Open Admin DA/TA/Merger's internal ports (`8092`–`8095`) publicly — only `8091` and `8096`
  (via Caddy on `443`) are meant to cross the network boundary.
- Accept an expired consensus (do not patch around a `ValidityWindow` rejection — fix the
  Authority's publication instead).
- Bypass TLS validation anywhere in the directory-fetch path.
- Blindly upgrade dependencies, especially crypto-sensitive ones (`ml-kem`, `kem`, `ed25519-dalek`,
  `x25519-dalek`, `curve25519-dalek`, `blake2`, `chacha20`/`chacha20poly1305`, `argon2`, `sha2`,
  `hmac`) — `ci.yml`'s own `cargo-audit` job comments call these out explicitly for coordinated
  review, not a routine `cargo update`.
- Blindly overwrite `node.toml`/`dirauth_roots.toml`/systemd units without a backup first (§22).

**Safe handling:**

- `node.toml`: back it up (`zero backup`) before any edit; never diff/print it in full outside a
  controlled channel (it contains secret key material alongside public fields).
- `dirauth_roots.toml`: safe to `sha256sum`/`stat`/grep individual public fields (§8); avoid
  dumping the full file unnecessarily even though it is schema-public.
- systemd units: `systemctl cat` before editing to see current state; keep a timestamped backup
  copy (`cp unit unit.bak.$(date +%Y%m%d)`) before any change; always `daemon-reload` after
  editing.
- Backups (`zero backup [--encrypt]`): prefer `--encrypt` with `ZERO_BACKUP_PASSWORD` set for
  anything leaving the node; an unset password produces a loud warning and an effectively
  unprotected archive.
- Binary hashes: always `sha256sum` a new binary immediately after `scp`/build, before deploying,
  and compare against what you intended to ship (§17).

---

## 21. Clean Rebuild / Redeployment

### REINSTALLING A NODE (generates a new identity — high-impact)

```bash
# 1. Backup first (always)
zero backup --output ~/pre-reinstall-backup.json --encrypt   # on the node, as the service user

# 2. Stop the service
systemctl stop zero-<role>.service

# 3. (Optional) move aside, don't delete, the old config
mv ~/.zero_protocol ~/.zero_protocol.old.$(date +%Y%m%d)

# 4. Reinstall — THIS GENERATES A NEW IDENTITY
zero node install --type <guard|mix|exit> --bind <ip:port>

# 5. Re-enable + start
systemctl daemon-reload
systemctl enable zero-<role>.service
systemctl start  zero-<role>.service

# 6. Re-add --dir if this node needs the real directory (install's template has none — see §6)
systemctl edit --full zero-<role>.service   # add --dir https://dir.0protocol.net to ExecStart
systemctl daemon-reload
systemctl restart zero-<role>.service
```

### UPGRADING A BINARY WITHOUT REGENERATING IDENTITY (low-impact, what `deploy_nodes.sh` does)

```bash
# On your workstation
cd ~/DANI
cargo build --release
sha256sum target/release/zero

# Per node (this is exactly deploy_nodes.sh's own logic, one node at a time):
scp -i ~/.ssh/zero_nodes target/release/zero root@<ip>:/tmp/zero_new
ssh -i ~/.ssh/zero_nodes root@<ip> '
  set -e
  systemctl stop zero-<role>.service
  cp /usr/local/bin/zero /usr/local/bin/zero.bak.$(date +%Y%m%d_%H%M%S)
  cp /tmp/zero_new /usr/local/bin/zero
  chmod +x /usr/local/bin/zero
  rm -f /tmp/zero_new
  systemctl start zero-<role>.service
  sleep 3
  systemctl is-active zero-<role>.service
  ss -ulnp | grep :<port>
  journalctl -u zero-<role>.service -n 15 --no-pager
'
```

`node.toml`, `dirauth_roots.toml`, and the identity keys are untouched by this procedure — only
the binary changes. `deploy_nodes.sh` itself does exactly this, in order `exit → mix2 → mix1 →
guard`, with a manual "looks healthy? [y/N]" confirmation prompt between each node — use it
directly for a full-fleet roll if you want that built-in pause between nodes, or the manual
per-node form above for a single node.

---

## 22. Rollback

**Never assume a backup exists — check first.**

```bash
# Check for a binary backup
ls -la /usr/local/bin/zero.bak.* 2>/dev/null || echo "no binary backup found"

# Check for a systemd unit backup
ls -la /etc/systemd/system/zero-<role>.service.bak.* 2>/dev/null || echo "no unit backup found"

# Check the built-in rollback mechanism (created by `zero node upgrade`, not deploy_nodes.sh)
ls -la /usr/local/bin/zero.rollback 2>/dev/null || echo "no .rollback sibling found"
```

### Manual binary rollback (if a `.bak.*` exists — matches `deploy_nodes.sh`'s own convention)

```bash
systemctl stop zero-<role>.service
sha256sum /usr/local/bin/zero.bak.<timestamp>          # confirm this is the version you want back
cp /usr/local/bin/zero.bak.<timestamp> /usr/local/bin/zero
chmod +x /usr/local/bin/zero
systemctl daemon-reload
systemctl start zero-<role>.service
sleep 3
systemctl is-active zero-<role>.service
journalctl -u zero-<role>.service -n 20 --no-pager
```

### Manual systemd unit rollback

```bash
cp /etc/systemd/system/zero-<role>.service.bak.<timestamp> /etc/systemd/system/zero-<role>.service
systemctl daemon-reload
systemctl restart zero-<role>.service
systemctl cat zero-<role>.service | grep ExecStart   # confirm it now matches the backed-up version
```

### Built-in rollback command (`zero node upgrade --rollback`)

```bash
zero node upgrade --check       # reports whether a .rollback sibling exists
zero node upgrade --rollback    # restores it, if present — then restart the service yourself
systemctl restart zero-<role>.service
```

This restores whatever `create_rollback_point()` (`node_ops.rs:559`) saved during the *previous*
`zero node upgrade` run — it is a different mechanism from `deploy_nodes.sh`'s manual
`.bak.<timestamp>` copies, and the two are not interchangeable; check which one actually exists
before assuming rollback is available (see the `ls` checks above).

---

## 23. Command Index

| Command | Purpose | Scope | Risk |
|---|---|---|---|
| `zero accounting export\|status\|top\|usage\|earnings` | Local bandwidth-accounting inspection | Local | None |
| `zero admin-da keygen\|start` | Dev/test Authority Admin-DA process | Authority, dev-fixtures | Test-only |
| `zero admission add\|remove\|list` | Manage admission tokens | Local (writes config) | Low |
| `zero backup [--encrypt]` | Archive identity/config | Local (writes file) | Low |
| `zero client [level]` | Send test traffic through the network | Network (builds real circuit) | Medium-High on live nodes |
| `zero daemon [level]` / `--status` / `--connect` / `--disconnect` | Persistent client daemon control | Local + network | Medium-High if pointed at live nodes |
| `zero demo [level]` | All-in-one local demo | Local only (`127.0.0.1`) | None to live deployment |
| `zero directory lookup\|publish\|status` | Directory/DHT inspection | Network (lookup: read-only) | Low |
| `zero dns register\|lookup\|remove` | `.zero` DNS record management | Network (writes DHT records) | Medium |
| `zero doctor` | 17-point local health check | Local | None |
| `zero metrics [serve]` | Operational metrics | Local (serve: opens a port) | None / Low |
| `zero monitor [--port]` | Prometheus metrics server | Local (opens a port) | Low |
| `zero network validate\|metrics\|status` | Live network checks | Network (read-only connects) | Low |
| `zero node <addr> [level] --type <role> [--dir <url>]` | Run a relay node | Network | High (this IS the production process) |
| `zero node install --type <role> --bind <addr>` | Generate identity + config + systemd unit | Local (writes files, generates new identity) | High if run on an existing node |
| `zero node register` | Offline admission/identity check | Local | None |
| `zero node submit-descriptor --admin-da <url>` | Submit descriptor to dev Admin DA | Network, dev-fixtures | Test-only |
| `zero node upgrade [--check\|--rollback]` | Upgrade/rollback the binary | Local (replaces binary) | Medium-High |
| `zero ops validate` | R18 operational assessment | Local + partial network | Low |
| `zero recover <file>` | Restore + validate | Local (overwrites config) | Medium |
| `zero release channel\|check\|configure\|keygen\|sign\|status\|verify` | Release signing/channel management | Local (writes files in CWD) | Low, except in a live node's CWD |
| `zero reputation status\|top\|reset` | Local reputation store | Local (`reset` deletes the file) | Low (`reset` irreversible for local history) |
| `zero restore <file> [--encrypted]` | Restore from backup | Local (overwrites config) | Medium |
| `zero service start\|stop\|list` | Hidden service management | Network (via daemon IPC) | Medium |
| `zero sphinx [level]` | Legacy packet-format self-test + local demo | Local only | None |
| `zero transport` | Transport self-test | Local | None |
| `zero trust-anchor keygen\|run-once\|start\|partial-sign\|merge-once\|merge-start` | Dev/test Trust-Anchor processes | Authority, dev-fixtures | Test-only |
| `zero validate alpha` | Live TCP-probe validation of the 4 seed nodes | Network (read-only connects) | Low |
| `zero vpn [level]` | Full VPN mode (requires root/TUN) | Network + system (TUN device) | High |

---

## 24. LOCAL / OFFLINE FEATURE VALIDATION

Performed entirely on the development workstation (not any of the four live nodes). **No
connection was made to Guard/Mix1/Mix2/Exit, no live service was touched, no firewall/DNS/
Authority/trust-root change was made, and no production identity was generated.** All commands
below were actually executed (not merely read from source) unless explicitly marked otherwise;
output is quoted, not assumed.

### 24.1 Build validation

| Command | Result | Notes |
|---|---|---|
| `cargo build --release` | **PASS** | Builds clean (314 pre-existing warnings, 0 errors — same warning class CI's own `clippy --bin zero` comment documents as accepted dead-code debt, not new). |
| `cargo fmt --check` | **PASS** | Exit 0, no diff. |
| `cargo clippy --lib -- -D warnings` | **PASS** | Exit 0 — matches CI's own gate exactly. |
| `cargo test --lib` (default features) | **PASS** — 620/620 | 0 failed, 0 ignored. |
| `cargo test --lib --features dev-fixtures` | **PASS with a caveat** — 767/770 parallel, **770/770 single-threaded** (`-- --test-threads=1`, confirmed by re-run) | The 3 parallel-only failures (`dirauth::dev_pg5_service::tests::test_n5_full_operation_end_to_end`, two `directory::consensus_hash_singleton_tests::*`) are test-isolation/shared-global-state races, not product defects — `directory.rs` itself documents `live_consensus_tip()` as an intentional **process-wide singleton**, and Rust's default parallel test runner shares one process across all tests. Confirmed FLAKY, not FAIL, by the deterministic single-threaded re-run. |
| `cargo test --lib --features payments_bprime` | **PASS** — 781/781 | Includes B′ live-wire tests (real UDP sockets, not mocks, per README §7). |
| `cargo test --bin zero` | **PASS** — 823/823 | Binary-crate tests: `node_loop`, `daemon`, `socks5`, `node_install::bprime_identity_tests`, etc. |
| Feature-combination scope | Only the 3 combinations `Cargo.toml`/`ci.yml` actually support were tested (default, `dev-fixtures`, `payments_bprime`) — no untested/unsupported combination (e.g. both non-default features together) was invented. |

### 24.2 CLI validation

| Command | Offline? | Result |
|---|---|---|
| `zero` (no args) | yes | Prints the 10-line usage summary (`print_usage()`), exit 0. |
| `zero --help` | yes | **Identical output to no-args** — `--help` is not a recognized token anywhere in `main.rs`'s dispatch; it simply falls to the same `_ => print_usage()` arm. |
| `zero node --help` | yes | **FIXED** (was: panicked, `src/node_loop.rs:841:29`, exit 101 — `args.get(2)` was taken as a literal bind address with no help special-case). Now prints usage and exits 0. See §16's updated troubleshooting entry. |
| `zero node install --help` | yes (now) | **FIXED** (was: silently fell through to `install_node(Guard, "0.0.0.0:9001")` with real defaults — a hazard, not executed during the original audit). Now prints usage and exits 0, confirmed by direct execution — no install is performed. |
| `zero doctor` | yes | Executed. 17 checks, 2×FAIL (Keys, Network Validation — both correctly reflect this workstation having no `node.toml` and no bootstrap history), rest PASS/WARN as expected for a fresh workstation. Exit 1 (correct — `doctor_passed()` is false). |
| `zero metrics` | yes | Executed. Reads local `reputation.db`/`accounting.db`/`hs/` — reported 3 pre-existing local hidden-service keys, 0 circuits, PQ routing available. |
| `zero directory status` | yes (no network — confirmed by source: reads `bootstrap.cache` only) | Executed. 0 cached entries (fresh workstation). |
| `zero reputation status` | yes | Executed. 0 entries. |
| `zero accounting status` | yes | Executed. All-zero snapshot, correct field set. |
| `zero admission list` | yes | Executed. `enabled: false`, 0 tokens. |
| `zero release status` | yes | Executed. Channel `stable`, signing key configured, upgrade URL not set → upgrades correctly reported BLOCKED. |
| `zero transport` | yes (self-test, no sockets to real peers) | Executed. `✓ All transports PASSED` (raw, obfs4-lite, tls-cover). |
| `zero directory lookup` / `zero network validate` / `zero validate alpha` | **NOT RUN in Stage 1** | All three make real outbound TCP/DHT connections per their own source doc comments (`network_validation.rs`: "makes actual TCP connections"; `alpha_validation.rs` dials the 4 live seed IPs) — explicitly reserved for Stage 2, per this stage's "do not connect to the live topology yet" rule. |

### 24.3 Cryptographic feature validation

All exercised via the real `cargo test` runs in §24.1 (not re-summarized test-by-test here to
avoid duplication) plus the standalone self-test below. No private key/seed material is printed
by any of these.

| Feature | Test evidence | Command |
|---|---|---|
| Ed25519 sign/verify | `key_protect::tests::*`, `zero_dns::tests::record_sign_verify_ok`, `node_install::bprime_identity_tests::*` | `cargo test --lib` |
| ML-DSA-65 | `key_protect::tests::ml_dsa65_signing_key_storage_roundtrip`, `dirauth::verify::tests::all_vector_cases` | `cargo test --lib` |
| X25519 / ML-KEM-768 hybrid | `key_protect::tests::argon2id_roundtrip_x25519_key_pair`; hybrid handshake covered by `tests/handshake_*` files (part of `cargo test --bin zero`) | `cargo test --bin zero` |
| Dual-sign (ML-DSA-65 + Ed25519) consensus verification | `dirauth::verify::tests::*`, `dirauth::vote::tests::vote_dual_sign_verify_roundtrip` | `cargo test --lib` |
| Transcript/handshake binding | `tests/runtime2_transcript_binding_tests.rs` (part of `cargo test --bin zero`'s 823) | `cargo test --bin zero` |
| Replay protection | `replay::tests::window_evicts_oldest_when_full` + `tests/replay_hardening_tests.rs` | both test runs |
| Wire cell encode/decode + MAC | `wire_cell::tests::*` (14 tests, incl. `validate_rejects_bad_header_mac`, `validate_rejects_replay`, `validate_rejects_wrong_key`) | `cargo test --lib` |
| Key-at-rest protection (Argon2id + XChaCha20-Poly1305) | `key_protect::tests::*` (9 tests, incl. tampered-ciphertext and wrong-passphrase rejection) | `cargo test --lib` |
| Known-answer/deterministic vectors | `tests/kx_kat_tests.rs`, `tests/scalarmult_kat_tests.rs`, `spec/vectors/*.json` consumed by `tests/phase*_tests.rs` | `cargo test --bin zero` |
| Transport self-test (obfuscation layer) | Direct CLI execution, §24.2 | `zero transport` |

### 24.4 Identity / trust validation

| Check | Evidence | Fail-closed confirmed? |
|---|---|---|
| Identity generation (real dual-sign, not a stub) | `node_install::bprime_identity_tests::load_identity_roundtrips_real_generated_identity` — asserts real `MLDSA65_PK_LEN`-sized key | yes (test asserts real key length, not a placeholder) |
| Identity loading / (de)serialization | Same test module; `load_identity_missing_file_returns_none` | yes — missing file → `None`, not a panic or fabricated identity |
| Sign/verify roundtrip | `guard_signs_with_real_relay_identity_and_verifies` | yes |
| Cross-identity rejection | `signature_from_one_guard_identity_does_not_verify_against_another` — asserts a signature from Guard A does **not** verify against Guard B's key | **yes, confirmed FAIL CLOSED** |
| Trust-roots parsing | `dirauth::trust::tests::fixture_has_five_authorities_k3` (fixture-only, `n=5, k=3`) | n/a (fixture, not live k=2) |
| k-of-n threshold enforcement | `dirauth::verify::tests::all_vector_cases`, `dirauth::verify::tests::forged_authority_keys_rejected_even_under_trusted_key_id` | **yes** |
| Revoked authority handling | Covered by `dirauth::trust::TrustedAuthoritySet::n()`/`get()` filtering `revoked` authorities out, exercised via the vector-based verify tests | yes |
| Invalid signature rejection | `dirauth::verify::tests::forged_authority_keys_rejected_even_under_trusted_key_id` | **yes** |
| Malformed consensus rejection | `consensus_fetch::tests::full_document_tampered_body_rejected_by_verify` | **yes** |
| Expired consensus (`valid_until` passed) rejection | `dirauth::verify::verify_consensus_raw`'s `ValidityWindow` path — exercised in principle by the vector suite; this exact edge was also independently confirmed **live** in the prior session (Guard rejected a real stale document for ~32 minutes before the Authority republished) | **yes, confirmed both by unit test and live behavior** |
| Not-yet-valid (`valid_from` in the future) rejection | Same `ValidityWindow` check path (symmetric bound) | yes (by code inspection of `verify.rs`'s window check; not separately isolated as its own named test in this pass) |

### 24.5 Consensus / directory offline tests

Executed as part of §24.1's `cargo test --lib` run (9 tests in `consensus_fetch::` + 34 in
`dirauth::`, all passing):

- Schema/parsing: `consensus_fetch::tests::full_document_calls_verify_consensus_raw`
- Unchanged/cache-hit path: `unchanged_accepted_when_held_matches_req_pair`, `unchanged_rejected_without_held_verified_document`, `silence_is_not_unchanged`
- Tampered body: `full_document_tampered_body_rejected_by_verify`
- Full vector suite (schema, protocol version, k-of-n, revocation, duplicate-voter): `dirauth::verify::tests::all_vector_cases`, `dirauth::consensus::tests::vector_duplicate_voter_dropped`, `vector_identity_disagreement_omit`, `vector_lower_median_even_split`, `vector_unanimous_5`
- Ingest-time signature checks: `dirauth::intake::tests::ingest_rejects_unsigned_descriptor`, `ingest_rejects_tampered_descriptor`

**No connection to `dir.0protocol.net` was made for this section** — all of the above run against
in-repo fixtures/vectors (`spec/vectors/consensus_verify.json`, etc.), per this stage's rule.

### 24.6 Network protocol local tests

All from the existing `cargo test --bin zero` / `--lib` runs (§24.1) — not re-executed
individually, cited here by name for traceability:

| Area | Representative tests |
|---|---|
| Wire framing / cell validation | `wire_cell::tests::*` (14 tests) |
| DHT | `release4_dht_tests.rs`, `dht_v3_capability_advertisement_tests.rs` |
| Gossip / peer discovery | `guard::tests::load_or_construct_set_*` (guard-set persistence/rotation logic) |
| Circuit creation/teardown | `tests/adr0028_extend_fail_closed_tests.rs`, `tests/release10b_*`/`release11_*` (rendezvous/intro circuits) |
| Onion/layered encryption | `tests/phase8_mtu_exit_hs_tests.rs`, `onion_bwd`/`onion_fwd` module tests (part of the 823-test `--bin zero` run) |
| Mix processing | `tests/runtime5_relay_mixing_and_backward_replay_tests.rs` |
| Replay protection | `replay::tests::*`, `tests/replay_hardening_tests.rs` |
| Malformed packet / auth failure handling | `tests/handshake_auth_tests.rs`, `tests/handshake_auth_fixes.rs` |
| TCP-bypass regression (SOCKS5/TUN must not skip onion layers) | `tests/tcp_v3_bypass_remediation_tests.rs` |

### 24.7 L1 / L2 / L3 — actual project meaning (source-verified, with a discovered inconsistency)

**This required reconciling three different descriptions inside the source itself — they do not
all agree, and that disagreement is reported here rather than silently resolved:**

1. `privacy.rs`'s file-header ASCII table: L1 = "Client → Exit" (implies 1 hop); L2 = "Client →
   Guard → Relay → Exit" (3 hops); L3 = "Client → Guard → Mix → Mix → Exit" (4 hops, two literal
   Mix nodes).
2. The `PrivacyLevel` enum's own per-variant doc comments: L1 = "2 hops: Guard -> Exit"; L2 =
   "3 hops: Guard -> Mix -> Exit" (calls the middle hop "Mix," not "Relay"); L3 = "4 hops:
   Guard -> Mix 1 -> Mix 2 -> Exit".
3. The actual, executable `hop_roles()` function (`privacy.rs:98-103`), confirmed by its own
   passing tests (`l2[1] == HopRole::Relay`, `l3[2] == HopRole::Mix`, `!l2.contains(&HopRole::Mix)`):
   L1 = `[Exit]` (1 hop); L2 = `[Entry, Relay, Exit]` (3 hops, middle position typed **Relay**,
   explicitly not Mix); L3 = `[Entry, Relay, Mix, Exit]` (4 hops: Entry, **Relay**, **Mix**, Exit
   — one Relay hop *and* one Mix hop, not two Mix hops).

**However**, `hop_roles()`/`HopRole` is called nowhere in the actual live circuit-building code
(`daemon.rs`, `path_selection.rs`) — confirmed by `grep -rn "hop_roles(" src/ tests/`, which only
turns up its own definition and its own tests. The code that actually selects real hops for a
live circuit is `path_selection::PathProfile`, whose `hop_count()` (verified in source) is
authoritative for what actually gets built:

| Layer | `PathProfile::hop_count()` | Stake-threshold role lookup (`path_selection.rs:314-316`) |
|---|---|---|
| L1 (`L1LowLatency`) | 2 | n/a |
| L2 (`L2Standard`) | 3 | `"guard"` → guard threshold, `"exit"` → exit threshold, anything else → **mix** threshold |
| L3 (`L3HighPrivacy`) | 4 | same three-way lookup — there is no fourth, distinct "relay" stake category anywhere in `consensus_params`/`path_selection` |

This matches the **live deployment's actual role vocabulary** exactly (`guard`, `mix`, `exit` —
confirmed by all four live systemd unit/service names; no "relay" role exists anywhere in the
live topology). **Conclusion: `HopRole::Relay` and the "Relay" wording in `privacy.rs`'s doc
comments/table are vestigial/descriptive labels not reflected in the real path-selection or the
live deployment** — for the live 4-node topology, "L2's middle hop" and "L3's non-guard,
non-exit hops" are simply mix-role nodes, full stop. Table below reflects the *live-relevant*
ground truth (`path_selection.rs` + the live topology), not the inconsistent doc comments.

| Layer | Actual meaning (live-relevant) | Responsible code | Node(s) in live topology | Port(s) | Protocol | Test locally? | Test live? | Prerequisites |
|---|---|---|---|---|---|---|---|---|
| L1 | Direct encrypted, 2 hops, no mixing | `path_selection::PathProfile::L1LowLatency`, `privacy::PrivacyLevel::L1Direct` | Guard + Exit only (skips Mix1/Mix2) | 9001, 9004 | Zero wire cells over the node's own transport (raw/obfs4-lite/tls-cover per level) | Yes — `zero demo 1` (local, `127.0.0.1`) | Yes — `zero client 1 --dir https://dir.0protocol.net` (Stage 2) | Directory reachable, ≥2 eligible relays |
| L2 | 3 hops, onion routing, no mixing (default) | `PathProfile::L2Standard`, `PrivacyLevel::L2MultiHop` | Guard, one Mix-typed intermediate, Exit | 9001, 9002 or 9003, 9004 | Same wire format, obfs4-lite-style transport per README | Yes — `zero demo 2` | Yes — Stage 2 | Same |
| L3 | 4 hops, Poisson mixing (≤50ms) + cover traffic (40ms interval) | `PathProfile::L3HighPrivacy`, `PrivacyLevel::L3SelectiveMix` | Guard, Mix1, Mix2, Exit (the full live topology) | 9001, 9002, 9003, 9004 | TLS 1.3-mimicry transport, multipath (3 circuits) | Yes — `zero demo 3` / `zero sphinx 3` | Yes — Stage 2, this is the topology §4 of this document describes | Same, plus mixing/cover-traffic timing budget |

Traffic flow client→L1→L2→L3 is not a progression through stacked "layers" in the OSI sense —
**L1/L2/L3 are three mutually-exclusive privacy *levels*, chosen once per circuit**, each with
its own fixed hop count and hop-role sequence; a single client session runs at one level at a
time (selectable via `zero client <level>`/`zero daemon --connect <level>`), not all three in
sequence.

### 24.8 DNS / TCP / UDP / ICMP — actual implementation status

| Traffic type | Implemented by Zero Protocol? | Where | Test coverage | Local testable? | Requires live Exit? |
|---|---|---|---|---|---|
| `.zero` DNS (custom namespace over DHT) | **Yes, real** | `zero_dns.rs` — signed records, DHT-backed, `register`/`lookup`/`remove` | `zero_dns::tests::*` (7 tests, all passing) — sign/verify, tamper rejection, tombstones | Yes — parsing/signing tested with no network | For actual DHT publish/lookup, yes |
| Real-world DNS resolution (regular domains) | **Yes, but via DNS-over-HTTPS, not through the Zero circuit itself** | `zero doctor`'s "DNS" check confirms 3 hardcoded HTTPS DoH resolver URLs (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`) — this is the **client's own** resolution method, separate from `.zero` | Confirmed by `zero doctor` output (§24.2) | Yes (URL-validity check only) | Not applicable to this specific mechanism |
| TCP through Zero (Exit egress) | **Yes, real** | `forwarder.rs::forward_packet`/`forward_packet_v3` call real `tokio::net::TcpStream::connect(dst_sock)` at the exit hop | Exercised over loopback in `forwarder.rs`'s own test module (e.g. `let stream = TcpStream::connect(dst).await.unwrap();`) and the TCP-bypass remediation tests | Yes, over loopback | Yes, for a real external TCP destination |
| UDP through Zero (Exit egress) | **Yes, real** | Same file, `StdUdpSocket::bind`/`tokio::net::UdpSocket::bind` + forward | Same test module | Yes, over loopback | Yes, for a real external UDP destination |
| ICMP through Zero | **Partially — real code, but scoped to an internal circuit-health probe only** | `ip_pkt.rs::is_icmp_echo_request`/`build_icmp_echo_request`/`build_icmp_echo_reply`, consumed at the exit hop in `node_loop.rs` (two call sites, ~2434 and ~3467) | `is_icmp_echo_request`'s own doc comment states explicitly: this loop-cell probe "is never forwarded to the real internet" — the exit **answers any ICMP echo request locally** (`build_icmp_echo_reply`) rather than relaying it to the real destination and returning the real reply | Yes (packet construction is pure/local) | **No real end-to-end ICMP-to-a-real-host exists in this codebase** — do not claim general "ping through Zero" works; only the internal fixed-address health-check loop and the exit's blanket "answer any echo request myself" behavior are real |

This directly answers the task's caution: ICMP is **not** claimed to work merely because the
host OS supports it — it is real, specific, source-confirmed code, but its actual behavior (exit
answers locally, never relays to the real destination) is narrower than "ICMP support" would
usually imply, and is reported precisely as such.

### 24.9 Structured local test-suite results

| Feature | Test | Command | Result | Evidence |
|---|---|---|---|---|
| Build (release) | full workspace build | `cargo build --release` | PASS | `Finished \`release\` profile [optimized]` |
| Formatting | repo-wide fmt check | `cargo fmt --check` | PASS | exit 0 |
| Lint (lib) | clippy strict | `cargo clippy --lib -- -D warnings` | PASS | exit 0 |
| Lib tests (default) | full suite | `cargo test --lib` | PASS | `620 passed; 0 failed` |
| Lib tests (dev-fixtures, parallel) | full suite | `cargo test --lib --features dev-fixtures` | FLAKY (3 order-dependent) | `767 passed; 3 failed` |
| Lib tests (dev-fixtures, serial) | full suite | `cargo test --lib --features dev-fixtures -- --test-threads=1` | PASS | `770 passed; 0 failed` (206.20s) |
| Lib tests (payments_bprime) | full suite | `cargo test --lib --features payments_bprime` | PASS | `781 passed; 0 failed` |
| Bin tests | full suite | `cargo test --bin zero` | PASS | `823 passed; 0 failed` |
| CLI: no-op usage | `zero`, `zero --help` | direct execution | PASS (as designed) | identical usage text both times |
| CLI: node help | `zero node --help`, `zero node install --help` | direct execution | **PASS (fixed)** | previously panicked (exit 101, `src/node_loop.rs:841:29`) / silently defaulted to a real install; both now print usage, exit 0 |
| CLI: doctor | `zero doctor` | direct execution | PASS (correctly reports a fresh workstation as not-yet-configured) | 2 FAIL / 8 WARN / 7 PASS, exit 1 |
| CLI: transport self-test | `zero transport` | direct execution | PASS | `✓ All transports PASSED` |
| CLI: metrics/status commands | `zero metrics`, `directory status`, `reputation status`, `accounting status`, `admission list`, `release status` | direct execution | PASS | all returned correct all-zero/fresh-state output, no crash, no network call |

### 24.10 Panic / error scan

- **Real, reproducible panic found and fixed**: `zero node --help` (see §24.2/§24.9) — a genuine
  CLI robustness defect, not a security issue (crashed on bad input rather than misbehaving).
  Fixed in a follow-up to this task (see §16's updated troubleshooting entry) — 19-line additive
  change to `src/main.rs`, verified against the full test suite with no regressions.
- **Flaky (not failing) tests identified**: the 3 `--features dev-fixtures` parallel-only
  failures — confirmed test-isolation artifacts of a documented process-wide singleton
  (`live_consensus_tip()`), not product defects. Recommend (not performed in this task, which is
  read-only/no-code-change per scope) adding `#[serial]`-style isolation to those 3 tests or
  resetting the singleton between them.
- **No `#[ignore]`-marked tests exist** (`grep -rn '#\[ignore\]' src/ tests/` found only a comment
  referencing the concept, no actual ignored test).
- **No `todo!()`/`unimplemented!()` macros exist anywhere in `src/`.**
- **Documented-but-dormant features** (not test failures — architectural status, per README §8/§13):
  ZDIL telemetry (implemented, unit-tested, never called from a live path), B′ payments (compiles
  and passes its own live-wire tests under `--features payments_bprime`, but
  `PRODUCTION_SETTLEMENT_ENABLED = false` and the feature is non-default), the PG-5 Admin
  DA/Trust Anchor harness (real and tested, but explicitly dev/test-only per its own source
  comments and `zero_features/AUTHORITY_AND_CONSENSUS.md`).
- No production code was modified to make any test pass — all 4 test-suite invocations above
  reflect the repository exactly as found (plus the one pre-existing uncommitted
  `src/directory.rs` line from the prior session).

### New troubleshooting entry for §16

**`zero node --help` panicked instead of printing usage — RESOLVED**
- **Symptom (historical)**: `thread 'main' panicked at src/node_loop.rs:841:29: Failed to bind --help: invalid socket address`, exit code 101.
- **Cause**: `main.rs`'s `node` dispatch arm took `args.get(2)` as a literal bind address with no
  special-case for `--help`/`-h`; `node_loop::run_node_*` then tried to parse/bind `"--help"` as a
  `SocketAddr` and panicked on failure instead of returning a graceful error. The `node install`
  arm had the same gap, but silently — with `--help` matching neither `--type` nor `--bind`, it
  would fall back to their defaults (`guard`, `0.0.0.0:9001`) and perform a **real install**
  rather than panicking.
- **Fix (applied)**: `src/main.rs` — added a `Some("node") if matches!(args.get(2)..., Some("--help") | Some("-h"))`
  arm (before the generic `node` arm) and an equivalent `args[3..].iter().any(|a| a == "--help" || a == "-h")`
  early-return at the top of the `node install` arm, both calling a new `print_node_usage()`
  function. Purely additive, 19 lines, no existing behavior changed.
- **Validation**: `zero node --help`, `zero node -h`, and `zero node install --help` all now print
  usage and exit 0 (confirmed by direct execution). A normal `zero node 127.0.0.1:19999 --type mix`
  invocation (no `--help`) still starts the relay exactly as before (confirmed by direct
  execution). `cargo test --lib` (620/620) and `cargo test --bin zero` (823/823) both still pass
  with no regressions; `cargo fmt --check` and `cargo clippy --lib -- -D warnings` both clean.
- **Rollback/safety note**: uncommitted change to `src/main.rs` only (alongside the pre-existing
  uncommitted `src/directory.rs` observability line) — `git diff -- src/main.rs` to review,
  `git checkout -- src/main.rs` to revert if ever needed. Not deployed to any live node.

---

## 25. PRE-LIVE VALIDATION CHECKLIST

Every item below passed in Stage 1 (this task). Re-confirm any item whose evidence is more than
a few hours old before proceeding to live L1/L2/L3 testing (Stage 2).

```
[x] cargo build --release succeeds, 0 errors
[x] cargo fmt --check clean
[x] cargo clippy --lib -- -D warnings clean
[x] cargo test --lib passes (620/620, default features)
[x] cargo test --lib --features dev-fixtures passes deterministically (770/770 single-threaded)
[x] cargo test --lib --features payments_bprime passes (781/781)
[x] cargo test --bin zero passes (823/823)
[x] No #[ignore]d tests hiding known-broken functionality
[x] No todo!()/unimplemented!() in src/
[x] Identity generation/signing verified fail-closed via real tests (cross-identity rejection confirmed)
[x] Trust-root k-of-n threshold enforcement verified via real tests
[x] Forged/tampered signature rejection verified via real tests
[x] Tampered/malformed consensus document rejection verified via real tests
[x] Expired consensus (ValidityWindow) rejection verified (unit test + prior live observation)
[x] Wire-cell MAC/replay/version/circuit-ID validation verified via real tests
[x] Replay-window eviction behavior verified via real tests
[x] TCP/UDP exit-forwarding code paths verified via real tests (loopback)
[x] ICMP behavior precisely characterized (internal loop-check + local echo-reply only — not general ping-through-Zero) — no overclaiming
[x] L1/L2/L3 hop counts and role sequencing confirmed from the code path actually used for live circuit building (path_selection.rs), with the doc-comment inconsistency explicitly flagged rather than papered over
[x] zero doctor / zero metrics / zero directory status / zero reputation / zero accounting / zero admission / zero release status all run cleanly, offline, with correct fresh-state output
[x] zero transport self-test passes
[x] zero node --help / zero node install --help fixed (src/main.rs, additive, 620/620 + 823/823 tests still pass, fmt+clippy clean)
[ ] Live Guard/Mix1/Mix2/Exit re-audited immediately before Stage 2 (systemd active, NRestarts, binary hash, consensus-verified log recency) — NOT part of Stage 1, do before Stage 2 execution
[ ] Explicit operator go-ahead obtained before running any STATE-CHANGING or NETWORK-GENERATING command from Stage 2's plan
```

---

## 26. Authority-Side `prev_hash` Chain Fix (implemented locally — NOT deployed to any live node)

### Root cause (confirmed during live Stage 2 investigation, before this fix)

Guard's HTTP consensus fetch verified successfully exactly once (right after gaining a `--dir`
flag), then silently failed every subsequent 60-second fetch for 3+ hours, despite the Authority
actively publishing fresh, valid documents the entire time. Root cause, traced to source:
`src/dirauth/dev_pg5_process.rs::run_trust_anchor_round()` (the function TA1/TA2's `partial-sign`
processes call every round) hardcoded `prev_hash: String::new()` on every single call — it never
carried the previous round's real chain hash forward. `src/dirauth/verify.rs`'s Step 5 (`prev_hash`
continuity check) is, and remains, correctly implemented and untouched — the disconnect was
entirely on the Authority-generation side, which never populated the field the verifier correctly
requires once a client holds any prior state.

### OLD BEHAVIOR (before this fix)

- Every `run_trust_anchor_round()` call — genesis or not — set `prev_hash = ""`.
- A verifying client's SECOND-and-later fetch (once it holds a tip from its own first successful
  fetch) always computed a non-empty `expected = "b2:<hex>"` and rejected every subsequent document
  with `PrevHashMismatch` — permanently, until that client process restarted.
- This failure was completely silent: `node_loop.rs`'s periodic fetch loop swallows `Err` with no
  log line at all.
- A TA process (single-key or partial-signing) that restarted, or that received two requests for
  the same period, had no way to reconstruct or correctly reproduce chain state.

### NEW LOCAL BEHAVIOR (implemented, tested, NOT yet deployed)

- `ConsensusDocument::chain_hash_bytes()` / `chain_hash_string()` (`src/dirauth/consensus.rs`) are
  the single, shared source of truth for the chain hash: `canonical_bytes()` → BLAKE2b-256 → hex →
  `"b2:<hex>"`. `directory.rs`'s client-side tip computation now calls `chain_hash_bytes()`
  directly instead of re-implementing the same BLAKE2b sequence inline — behavior is byte-for-byte
  identical, confirmed by the full `directory::` test suite still passing unchanged.
- `run_trust_anchor_round()` takes a new `previous: Option<&ConsensusDocument>` parameter. Genesis
  (`None`) still produces `prev_hash = ""`, exactly matching `verify_consensus_raw`'s own
  bootstrapping exception. A real previous document produces `prev_hash =
  previous.chain_hash_string()`.
- A new `ChainState` type (`previous`/`current` pair, not just a single "last document") tracks
  chain continuity for both the single-key continuous process (`run_trust_anchor_process`) and each
  independent partial-signing process (`run_trust_anchor_partial_signing_process` /
  `handle_partial_conn`, via an `Arc<Mutex<ChainState>>`). It only advances the chain on genuine
  forward period progress — a resubmission/retry for the SAME period reproduces byte-identical
  output instead of self-referencing its own just-produced document (a real bug caught during this
  implementation by the existing `test_partial_signing_process_restart_same_identity` test, which
  failed until this distinction was added — see below).
- State is updated ONLY after a round has fully aggregated, independently re-derivation-validated,
  and signed successfully — a failed round leaves the previously-held chain state untouched.
- Restart continuity: a new `reconstruct_from_url: Option<String>` config field
  (`TrustAnchorConfig`, `#[serde(default)]` — fully backward compatible) lets a freshly-started
  process fetch whatever is currently published at that URL and chain from it, instead of
  defaulting to an empty-`prev_hash` genesis that every already-bootstrapped client would reject.
  Fetch failure (URL unset, unreachable, unparseable) falls back to genesis behavior — logged, never
  fatal, matching this module's existing "never panic on a transient outage" pattern.

### Exact commands run for validation

```bash
cargo fmt --check                                   # clean
cargo clippy --lib -- -D warnings                   # clean (CI's exact gate)
cargo clippy --bin zero                              # clean, CI's exact non-strict gate — 1 new
                                                      # "never used" warning for chain_hash_string
                                                      # under default features only (expected: its
                                                      # only non-test caller is the dev-fixtures-only
                                                      # Authority code — same pre-existing dead-code
                                                      # category ci.yml's own comment already
                                                      # documents and tolerates for this exact step)
cargo test --lib                                     # 624/624 (+4 new chain-hash unit tests)
cargo test --lib --features payments_bprime          # 785/785 (+4)
cargo test --bin zero                                # 827/827 (+4)
cargo test --lib --features dev-fixtures             # 773 passed, 5 failed
cargo test --lib --features dev-fixtures -- --test-threads=1   # same: 773 passed, 5 failed
```

The 5 `directory::consensus_hash_singleton_tests::*` failures are **pre-existing and confirmed
unrelated to this fix** — reproduced identically (`git stash` to the pre-fix tree, same 5 tests,
same failure messages, single-threaded) before any of this work began. Root cause is a real-time-
dependent edge case in one test (`conflicting_documents_still_trigger_equivocation`, which uses the
actual current wall-clock period rather than a synthetic one) that cascades into `PoisonError`s on
the other four via a shared test-only `Mutex` — unrelated to `prev_hash`/chain-continuity work and
out of this task's scope.

### New tests (`src/dirauth/consensus.rs`, `src/dirauth/dev_pg5_process.rs`)

| Test | Proves |
|---|---|
| `chain_hash_tests::chain_hash_is_deterministic` | Same document → same hash, every time |
| `chain_hash_tests::chain_hash_string_matches_bytes_hex_with_prefix` | `"b2:"` + 64 hex chars, exactly |
| `chain_hash_tests::chain_hash_differs_for_different_documents` | Different content → different hash |
| `chain_hash_tests::chain_hash_ignores_signatures` | Hash covers `canonical_bytes()` only, as designed |
| `test_three_round_chain_is_produced_and_accepted_by_real_verifier` | 3 sequential rounds, each fed through the REAL `verify_consensus_raw` — all 3 ACCEPT |
| `test_wrong_prev_hash_is_rejected_not_silently_accepted` | A validly-signed document is still rejected (`PrevHashMismatch`) if the verifying client's held chain doesn't match |
| `test_ta1_ta2_independently_compute_identical_prev_hash` | Two independently-keyed TAs, same previous document → byte-identical `prev_hash` and unsigned content (satisfies the merge byte-equality gate) |
| `test_restart_reconstructs_chain_from_published_endpoint` | A "restarted" process with zero in-memory state reconstructs the real previous document via `reconstruct_from_url` and correctly chains its next round from it |
| `test_partial_signing_process_restart_same_identity` (pre-existing) | Still passes — this test caught a real self-reference bug in this fix's first draft (fixed via `ChainState`'s previous/current distinction) |

### Concrete example (from a real passing test run)

```
Round 1:  period=497009  prev_hash=""
Round 2:  period=497010  prev_hash="b2:c760548fe463c470ada54363ac771b4041df32ea9cc6a8d8c02f1fd710773f88"
Round 3:  period=497011  prev_hash="b2:78eff12a10214d13fb8d76caf83d73f1f81a2e27b4da4edea56fd2ffba3973c7"
```
All three verified `Ok(...)` against the real, unmodified `verify_consensus_raw`, with the
verifying side's held `(current_period, prev_hash)` advancing exactly the way `directory.rs`
advances it after each real successful fetch. A fourth check (round 2's document verified against
a deliberately wrong 32-byte hash) confirmed `Err(PrevHashMismatch)` — the check still correctly
rejects a real mismatch; nothing was weakened.

### Rollback

Nothing was committed — `git diff --stat` shows the three touched files
(`src/dirauth/consensus.rs`, `src/dirauth/dev_pg5_process.rs`, `src/directory.rs`). To discard
entirely: `git checkout -- src/dirauth/consensus.rs src/dirauth/dev_pg5_process.rs src/directory.rs`
(note: `src/directory.rs` also carries the earlier, separately-approved observability-log line from
this session's first task — that line is NOT part of this fix and would need re-adding if this
specific rollback command is used verbatim; `git diff` the file first if that distinction matters).
No live node, Authority process, trust root, or identity was touched — there is nothing to roll
back outside this local working tree.

### What is explicitly NOT done yet

- Not deployed to the Authority VM (never contacted this session).
- Not deployed to any of the four live relay nodes.
- No live process restarted.
- Not committed, not pushed.
- `run_trust_anchor_once` (the `run-once` CLI arm) intentionally still passes `None` always — by
  its own doc comment it is a single bootstrap-and-serve-forever operation, not part of a repeating
  publish cycle, so chain continuity across separate `run-once` invocations was judged out of scope
  for this fix (see the design review's own scoping note).

---

*Generated 2026-09-12 from repository commit `2e9088c` (plus the uncommitted `src/directory.rs`
observability-log change already deployed to Guard) and a live, read-only audit of
89.167.84.13 / 204.168.177.167 / 204.168.174.147 / 204.168.195.49. Re-verify time-sensitive
facts (consensus `valid_until`, systemd `NRestarts`, binary hashes) before relying on them.
Sections 24-25 added after a Stage 1 local/offline feature validation pass — no live node was
contacted or modified while producing them. Section 26 added after implementing and locally
testing the Authority-side `prev_hash` chain fix — also produced with no live node or Authority
contact, and not committed/pushed.*

---

## 27. Authenticated Relay Descriptor Publication (ADR 0034)

**Status: implemented, tested locally, committed. NOT yet deployed to the live Authority VM or
any of the four live relay nodes** — this session had no live network access. See "What is
explicitly NOT done yet" below.

### Problem this closes

`consensus.relays[]`/`families[]`/`bandwidth_weights` were empty in the live network because the
only implementation of relay → DirAuth descriptor intake (`POST /submit`, `dirauth/dev_pg5_service.rs`)
was compiled exclusively under `--features dev-fixtures` — a flag whose own doc comment says "must
never be a default feature" — and had no authorization step beyond a relay's self-signed
proof-of-possession (which is not Sybil resistance: anyone can generate unlimited identities and
self-sign a descriptor for each). Full architectural analysis, alternatives considered, and the
selected design: **ADR 0034**
(`document/decisions/0034-authenticated-relay-descriptor-publication.md`) — read that first; this
section is the operator-facing companion.

### Architecture (one sentence)

The existing, already-correct descriptor/intake/vote/aggregate/sign pipeline is unchanged; two
things were added: (1) a new Cargo feature, `authority-live`, that compiles the Admin-DA/Trust-Anchor
process stack and the relay `submit-descriptor` client into a build **without** `dev-fixtures`'
fixture-key shortcuts, and (2) a new fail-closed relay-admission allowlist
(`dirauth::relay_admission::RelayAdmissionRoster`) gating `POST /submit` with a per-relay bearer
token, checked before the existing signature/freshness/rate-limit pipeline ever runs.

```
Guard/Mix1/Mix2/Exit (built --features authority-live)
  zero node submit-descriptor --admin-da <url> --token <admission-token>
       │
       ▼
POST /submit → RelayAdmissionRoster::check(fingerprint, token)  [NEW — ADR 0034]
       │ (403 on failure, BEFORE any of the below runs)
       ▼
DevAdminDaState::submit_descriptor  [UNCHANGED: rate-limit → dual-sig verify → freshness]
       ▼
produce_vote()  [UNCHANGED]  →  Trust Anchor fetches over GET /vote  →  aggregate()  [UNCHANGED, ADR 0005]
       ▼
ConsensusDocument, threshold-signed  [UNCHANGED]  →  GET /api/v1/consensus  [UNCHANGED]
       ▼
DirectoryClient::verify_consensus_raw  [UNCHANGED]  — clients, Guards, Mixes, Exits
```

### Building

```bash
# Authority (Admin DA + Trust Anchor processes):
cargo build --release --bin zero --features authority-live

# Relay (Guard/Mix1/Mix2/Exit) — needs the same feature to get a working
# `zero node submit-descriptor`:
cargo build --release --bin zero --features authority-live
```

`--features dev-fixtures` still works exactly as before (dev/test harness, fixture keys available)
— `authority-live` is the new, separate, production-capable gate. **Never combine the two in a
deployed binary** — `dev-fixtures` also compiles every fixture/test-only shortcut on top of the
same module tree.

### Provisioning a new Admin DA (operator steps)

```bash
# 1. Real (OsRng) key material — NEVER --index on a production build; --index requires
#    dev-fixtures and authority-live-only builds will refuse it (ProcessError::FixtureUnavailable).
zero admin-da keygen --out /opt/zero/authority/keys/admin-da-01.key.toml --key-id admin-da-01
zero trust-anchor keygen --out /opt/zero/authority/keys/trust-anchor-01.key.toml --key-id trust-anchor-01

# 2. Admin DA config (TOML) — new fields vs. the pre-ADR-0034 shape:
#      require_relay_admission = true
#      relay_admission_path    = "/opt/zero/authority/relay_admission.toml"
#    submission_bind MAY be non-loopback ONLY when require_relay_admission = true — the process
#    refuses to start otherwise (ProcessError::InsecureBinding, fail-closed by design).

# 3. Admit a relay BEFORE it can submit anything — this is the actual Sybil-resistance boundary:
zero relay-admission admit --fingerprint b2:<relay-fingerprint> --label "guard-01" \
    --roster /opt/zero/authority/relay_admission.toml
# prints a one-time token — hand it to that relay's operator out of band. It is never
# recoverable from the roster file afterward (only its hash is stored).

zero relay-admission list   --roster /opt/zero/authority/relay_admission.toml
zero relay-admission revoke --fingerprint b2:<relay-fingerprint> --roster /opt/zero/authority/relay_admission.toml

# 4. Start the Admin DA:
zero admin-da start --config /opt/zero/authority/config/admin-da.toml
```

### Relay side (operator steps)

```bash
zero node install --type guard --bind <ip:port>          # unchanged — same NodeIdentity as always
zero node submit-descriptor --admin-da http://<admin-da-host>:8091/submit --token <admission-token>
```

The admission token is the ONLY new input a relay operator needs; everything else (identity,
descriptor construction, dual-signing) is unchanged from before this ADR.

### Security model (summary — full detail in ADR 0034)

- **Proof-of-possession** (unchanged): dual ML-DSA-65 + Ed25519 signature, `RelayDescriptor::verify()`.
- **Authorization** (new): the fingerprint must have a live, non-revoked entry in the Admin DA's
  `relay_admission.toml`, and the request must present the matching bearer token
  (`Authorization: Bearer <token>`, constant-time hash comparison, `subtle::ConstantTimeEq`).
  Tokens are stored **hashed** (BLAKE2b-256), never in plaintext.
- **Fail-closed everywhere new**: a missing/corrupt roster is treated as "admit nothing," never
  "admission disabled." A non-loopback `submission_bind` with admission disabled refuses to start.
- **Freshness/replay/rate-limit** (unchanged): `DevAdminDaState::submit_descriptor`'s existing
  strict-monotonic `published` check and per-fingerprint/global rate limits, run *after* the new
  admission check.
- **Backward compatible**: every existing config that predates this ADR (`require_relay_admission`
  defaults to `false`) behaves exactly as before — this only changes behavior for a *new*,
  non-loopback deployment, which is the exact case this ADR exists to secure.

### Testing

```bash
# Unit tests (roster load/save, fail-closed, token binding, revocation):
cargo test --lib --features dev-fixtures dirauth::relay_admission:: -- --test-threads=1

# Contract + admission-enforcement + 3-round chain test, run WITHOUT dev-fixtures:
cargo test --test authority_live_relay_admission_test --features authority-live
```

The second command is the load-bearing one: it builds a relay descriptor with the actual node-side
code (`node_install::generate_identity` + `relay_publish::build_self_descriptor`), submits it over
real HTTP with a real admission token to a real `run_admin_da_process`-started Admin DA, carries it
through unmodified vote/aggregate/sign machinery, and verifies the result with the actual,
unmodified `verify_consensus_raw` — three times, with `prev_hash` chained across all three rounds —
using **zero** `dev-fixtures`-only shortcuts (every identity is `OsRng`-generated via
`DevKeyMaterial::generate(.., None)`). It also proves: submission is rejected (403) with no token,
wrong token, an unknown fingerprint, a revoked entry, and that admission-disabled configs keep
working unchanged; and that `run_admin_da_process` refuses a non-loopback bind without admission
enabled, and accepts one when admission is enabled. 9/9 pass.

Full regression (all pre-existing suites, run during this work, all still pass):

```bash
cargo fmt --check                                              # clean
cargo test --lib                                                # 637/637
cargo test --bin zero                                            # 840/840
cargo test --lib --features payments_bprime                     # 798/798
cargo test --lib --features dev-fixtures -- --test-threads=1    # 791/791
cargo check --tests --features dev-fixtures                      # compiles clean (see note below)
```

**Note (unrelated pre-existing issues fixed incidentally):** `cargo check --tests --features
dev-fixtures` did NOT compile on this branch before this work — `TrustAnchorConfig` was missing a
`reconstruct_from_url: None` field in ~15 struct literals across `dev_pg5_process.rs` and 7 test
files (a pre-existing gap from whenever that field was added, unrelated to descriptor publication,
confirmed via `git stash` against unmodified `main`). Fixed mechanically alongside this ADR's own
`AdminDaConfig` field additions so the full test suite is compilable again.

**Note (pre-existing clippy debt, NOT fixed, out of scope):** `cargo clippy --all-targets
--all-features -- -D warnings` fails with 74 errors — confirmed via `git stash` to be **byte-for-byte
identical** on unmodified `main` before this work (mutex-held-across-await in `directory.rs` tests,
clippy pedantic findings in `payments_bprime`/`bprime_bridge` test files). `cargo clippy
--all-targets --features "dev-fixtures authority-live" -- -D warnings` similarly surfaces ~56-61
pre-existing style findings in `dev_admin_da.rs`/`dev_trust_anchor.rs`/`dev_pg5_process.rs`/
`dev_pg5_service.rs`/`dev_measure.rs` (loop-as-while-let, redundant closures, unused-mut, doc-comment
formatting) that are present identically under `--features dev-fixtures --all-targets` alone on
unmodified `main` (61 pre-existing errors there too). None of the new code this ADR adds
(`relay_admission.rs`, `tests/authority_live_relay_admission_test.rs`) appears in either list —
verified by grep. Fixing ~70 unrelated pre-existing lint findings across unrelated subsystems was
judged out of scope for this task (smallest safe scope) and is reported here rather than silently
worked around.

**Optional tools unavailable in this environment** (per the task's own instruction not to fail on
this): `cargo llvm-cov`, `cargo deny`, `cargo machete`, `cargo miri`, `cargo fuzz` are all not
installed here. No new dependency was added by this work (only already-used crates: `subtle`,
`blake2`, `rand`, `dirs_next`, `toml`, `hex`), so `cargo deny`/`cargo machete` are unlikely to have
new findings, but this is unverified.

### Migration / rollout

1. Deploy the Authority VM with a binary built `--features authority-live` (not `dev-fixtures`).
2. Generate real (non-`--index`) Admin DA / Trust Anchor keys.
3. Provision `dirauth_roots.toml` (unchanged mechanism) and a new `relay_admission.toml`.
4. `zero relay-admission admit` exactly one relay (e.g. Guard) — validate its descriptor reaches
   `GET /vote` and then a real `ConsensusDocument`.
5. `zero node submit-descriptor --token <token>` from that one relay — confirm `consensus.relays`
   is non-empty and contains it.
6. Admit the remaining relays (Mix1, Mix2, Exit) one at a time, validating the relay set after each.
7. Validate L1 (Guard-only), then L2, then L3 path selection against the now-populated consensus.

**Rollback at every stage**: stop the `authority-live` process, restart the previous `dev-fixtures`
binary against the same `state_dir`/`dirauth_roots.toml` — the durable admin/vote state format is
unchanged by this ADR, so no data migration is required in either direction. Revoking a relay
(`zero relay-admission revoke`) takes effect on its very next submission attempt (the roster is
re-read fresh every request, no restart needed) but does not retroactively remove an
already-voted-in descriptor from a consensus already produced — that remains the existing
`revocations[]` mechanism's job, unaffected by this ADR.

### Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `admin-da requires a build with --features dev-fixtures or --features authority-live` | Binary built without either feature | Rebuild with `--features authority-live` |
| `node submit-descriptor requires a build with --features dev-fixtures or --features authority-live` | Relay binary missing the feature | Rebuild relay binary with `--features authority-live` |
| `403 admission denied: ...` on submit | No/wrong token, unknown fingerprint, or revoked entry | `zero relay-admission list` to check the roster; re-`admit` if needed |
| `insecure binding refused: submission_bind '0.0.0.0:...' is not loopback and require_relay_admission is false` | Attempted the old GCP-runbook pattern of exposing `/submit` with no admission | Set `require_relay_admission = true` and provision `relay_admission_path` |
| `fixture key material unavailable: --index fixture-derived key material requires --features dev-fixtures` | Ran `admin-da keygen --index N` on an `authority-live`-only build | Drop `--index` — real deployments always use `OsRng` (no index) |

### What is explicitly NOT done yet

- Not deployed to the Authority VM (never contacted this session).
- Not deployed to any of the four live relay nodes.
- No live process restarted; no live `dev-fixtures` build swapped for `authority-live`.
- The existing `zero_features/GCP_AUTHORITY_NODE_INSTALLATION_RUNBOOK.md` still documents the
  pre-ADR-0034 `--features dev-fixtures`, `submission_bind = "0.0.0.0:8091"`, no-admission
  deployment as its worked example — it needs a follow-up pass to switch to `authority-live` +
  `require_relay_admission` before being used again for a real deployment. This section and ADR
  0034 are the authoritative source until that runbook is updated.
- The much larger, still-Proposed KYC-linked operator-identity ADR series (0029-0033) is unrelated
  and unimplemented — this ADR's allowlist is a deliberately narrower, immediately-usable admission
  mechanism that does not block or preempt that separate initiative.

---

*Section 27 added 2026-09-13 after implementing, testing (9/9 new tests plus full existing-suite
regression), and committing ADR 0034 (authenticated relay descriptor publication). No live
Authority VM or relay node was contacted or modified while producing this section.*
## 28. CURRENT LIVE-NODE PRE-STAGE-2 AUDIT

**Timestamp**: 2026-09-13, ~07:03–07:07 UTC. Read-only. No node modified, no service touched, no
circuit created, no traffic generated. Authority VM (34.32.233.124) was **not** contacted, per
instruction. SSH used the existing `~/.ssh/config` block (`root@<ip>`, key `~/.ssh/zero_nodes`) —
no aliases, no username guessing.

### Premise check — do not skip this

This task stated *"The Authority-side prev_hash chain fix has been deployed and validated
successfully."* That is **not consistent with this repository's own record**: §26's heading reads
*"implemented locally — NOT deployed to any live node"*, and its closing note says the Authority
was "never contacted this session." Since the Authority VM is off-limits for this audit, this
could not be independently re-checked here — flagging the contradiction rather than silently
trusting either source. Treat "fix is live on the Authority" as **unconfirmed**, not true, until
someone checks the Authority directly.

### Host / service / binary (all four nodes)

| Check | Guard | Mix1 | Mix2 | Exit |
|---|---|---|---|---|
| Hostname | Guard-node | mixnode1 | mixnode2 | exitnode |
| OS | Ubuntu 24.04.4 LTS | Ubuntu 24.04.4 LTS | Ubuntu 24.04.4 LTS | Ubuntu 24.04.4 LTS |
| Kernel | 6.8.0-139-generic | 6.8.0-124-generic | 6.8.0-124-generic | 6.8.0-124-generic |
| Uptime | 22h | 80d 17h | 80d 17h | 80d 17h |
| Load (1m) | 0.00 | 0.00 | 0.00 | 1.86–1.95 (elevated; 3 sessions incl. this audit — not a Zero-process issue) |
| Mem / Disk | 449Mi/3.7Gi, 8.5G/38G | 540Mi/3.7Gi, 7.7G/38G | 548Mi/3.7Gi, 7.8G/38G | 530Mi/3.7Gi, 7.8G/38G |
| Service | zero-guard.service | zero-mix.service | zero-mix.service | zero-exit.service |
| enabled/active | yes/active | yes/active | yes/active | yes/active |
| Since (uptime of process) | 2026-09-12 12:24:54Z (~18h) | 2026-09-12 09:41:44Z (~21h) | 2026-09-12 09:53:18Z (~21h) | 2026-09-12 09:56:45Z (~21h) |
| NRestarts | 0 | 0 | 0 | 0 |
| Binary SHA256 | `9cea9a5f91f7729cbea78b6212e8b1b04bddadf960a00f8413b4bbd36a88516e` — matches expected | `480259c16c143ab2405a72f0380e915916bc07c38b1bbf9f83859e808d683b3e` — matches expected | same — matches expected | same — matches expected |
| Role / bind | guard / 89.167.84.13:9001 ✓ | mix / 204.168.177.167:9002 ✓ | mix / 204.168.174.147:9003 ✓ | exit / 204.168.195.49:9004 ✓ |

Guard's distinct hash is the same intentional, previously-documented difference from §17 (its
own observability-log line); Mix1/Mix2/Exit remain byte-identical to each other.

### Identity (public only — no secret material read or printed)

All four nodes' `node.toml` `[identity]` public keys match the expected fingerprints exactly
(Ed25519 / ML-DSA-65 / X25519 / ML-KEM-768 prefixes all verified character-for-character), and
`created_at` is unchanged from prior deployment — no identity was regenerated. Key files
(`node_*.key`, `node_*_mlkem.key`, `node_*_x25519.key`, `node.toml`, `dirauth_roots.toml`) are all
mode `0600`, owned `zero:zero`.

### Trust roots

Identical on all four nodes: `k = 2`, exactly 2 `[[authorities]]` entries (`trust-anchor-01`,
`trust-anchor-02`), both `revoked = false`. Actual SHA256 on disk (all 4 nodes, byte-identical):
`961c7c89df47ea474b59694a808bcba38ca2bc13a2e4aa2708cbca705d0428f6`. Note: this is one hex
character longer than the value recorded in both this task's brief and §17's table
(`...705d0428f` — 63 chars, not a valid SHA256 length); the file content and hash are identical
across all 4 nodes and match every prior audit's leading 63 characters, so this looks like a
copy/paste truncation that has been carried forward between audits, not a live discrepancy.
Recommend fixing the recorded value to the 64-char form above.

### Runtime directory configuration (ExecStart, not node.toml — node.toml's `dir_url` field is
confirmed present but ineffective on all 4 nodes, exactly as this task warned it might be)

| Node | Actual ExecStart | Runtime directory URL |
|---|---|---|
| Guard | `.../zero node 89.167.84.13:9001 --type guard --dir https://dir.0protocol.net` | **https://dir.0protocol.net** (confirmed by ExecStart and by its own `✓ Registered with directory` log line) |
| Mix1 | `.../zero node 204.168.177.167:9002 --type mix` | **none — no `--dir` flag** |
| Mix2 | `.../zero node 204.168.174.147:9003 --type mix` | **none — no `--dir` flag** |
| Exit | `.../zero node 204.168.195.49:9004 --type exit` | **none — no `--dir` flag** |

→ **DIRECTORY INTEGRATION = NOT ENABLED** for Mix1, Mix2, Exit. Per this task's own instruction,
this is not treated as a node failure — it reads as an intentional, not-yet-rolled-out state — but
it is a hard prerequisite gap for any circuit leg that needs those three nodes' descriptors served
via the real directory.

### HTTPS connectivity (from all four nodes)

All four reached `https://dir.0protocol.net/` and `/api/v1/consensus` with TLS 1.3, a valid
Let's Encrypt cert (`CN=dir.0protocol.net`, SAN matches), HTTP/2 200 on both paths, and a
well-formed JSON consensus body.

### Consensus — the important part

The document every node fetched just now: `period=497023`, `valid_from=2026-09-13T07:00:00Z`,
`valid_until=2026-09-13T10:00:00Z` (current at audit time), `prev_hash` present, two
`ml-dsa-65` signatures (`trust-anchor-01`, `trust-anchor-02`) both present.

**Two concrete problems, not just log-reading gaps:**

1. **`"relays":[]` — the published consensus has zero relay entries.** Also `"families":[]`,
   `"bandwidth_weights":{}`. Even a client with perfect connectivity to every node in this audit
   cannot select a Guard/Mix/Exit path from this document, because it lists none. This is
   independent of everything else below and is the single largest live-circuit blocker found.
2. **No evidence in Guard's own journal of ongoing per-period consensus acceptance.** Searched
   6 hours of `journalctl -u zero-guard.service` for `consensus|verify_consensus_raw|
   ValidityWindow|PrevHashMismatch|PeriodJump|Equivocation|ML-DSA|Ed25519|trust_k|accepted|
   rejected|valid_until` on all four nodes — **zero matches on all four**. The only
   directory-related line anywhere in Guard's history is the one-time
   `✓ Registered with directory (https://dir.0protocol.net)` at process start, 18h ago. Guard has
   been up long enough to have crossed roughly six 3-hour period boundaries
   (~497017→497023) without restart, so if the fix were actively re-verifying each new period,
   *some* log evidence in a 6-hour window would be the expected signal — none was found. This
   does **not** prove the fix is broken (it may simply not log routine successes under these
   keywords), but per this task's own instruction not to accept an old success as sufficient,
   **consecutive period refresh (N → N+1 → N+2) is NOT PROVEN** from available evidence.
   Recommend tailing Guard's log across the next real boundary (10:00:00Z today) before trusting
   this silently.

Mix1/Mix2/Exit have no `--dir`, so their consensus status is correctly **not applicable** rather
than failing.

### DHT / Gossip

Gossip is healthy on all four (steady "Gossiped 2 peers to 2 nodes" every ~30s, no errors).
DHT differs by node: **Mix1, Mix2, Exit all show `replicate: 3/3 peers acked`** — healthy.
**Guard shows `replicate: 0/0 peers acked` on every cycle**, plus a recurring
`[dht] routing table small (0); re-bootstrapping` roughly every 15 minutes. Guard is not
successfully joining the DHT mesh the other three have formed with each other. Root cause not
diagnosed (read-only audit); worth investigating before live traffic, independent of the
directory/consensus issue.

### Panics / errors (2h window, all four)

None. No `panic`, `fatal`, or unexpected restarts anywhere. The only recurring "error-shaped" line
is `[heartbeat] still failing (NNNN consecutive); directory may be offline or this node is in
standalone mode` on Mix1/Mix2/Exit — expected and consistent with those three having no `--dir`,
not a crash or regression.

### Minor / informational

- Guard has an extra loopback-only listener `127.0.0.1:9777` (`node-agent`) not present on the
  other three — looks like a host-level monitoring agent, not Zero-related, not exposed
  externally. Not flagged as a problem, just noted as asymmetric.
- All four expose a secondary TCP listener on `<port>+1000` (10001–10004) alongside the primary
  UDP port — consistent across all nodes, looks like the binary's own internal/control channel,
  not an anomaly.

### Final Matrix

| Check | Guard | Mix1 | Mix2 | Exit |
|---|---|---|---|---|
| SSH | PASS | PASS | PASS | PASS |
| Host healthy | PASS | PASS | PASS | PASS |
| Service active | PASS | PASS | PASS | PASS |
| Enabled | PASS | PASS | PASS | PASS |
| NRestarts | PASS (0) | PASS (0) | PASS (0) | PASS (0) |
| Binary SHA | PASS | PASS | PASS | PASS |
| Correct role | PASS | PASS | PASS | PASS |
| Correct bind | PASS | PASS | PASS | PASS |
| Identity persistent | PASS | PASS | PASS | PASS |
| Trust roots | PASS* | PASS* | PASS* | PASS* |
| trust_k=2 | PASS | PASS | PASS | PASS |
| Runtime directory URL | PASS (`--dir` set, in use) | NOT CONFIGURED | NOT CONFIGURED | NOT CONFIGURED |
| HTTPS reachable | PASS | PASS | PASS | PASS |
| Current consensus accepted | FAIL (relays empty) | NOT CONFIGURED | NOT CONFIGURED | NOT CONFIGURED |
| Consecutive refresh proven | NOT VERIFIED | NOT CONFIGURED | NOT CONFIGURED | NOT CONFIGURED |
| DHT healthy | FAIL (0/0 acked) | PASS (3/3) | PASS (3/3) | PASS (3/3) |
| Gossip healthy | PASS | PASS | PASS | PASS |
| Recent panic | PASS (none) | PASS (none) | PASS (none) | PASS (none) |
| L1 readiness | BLOCKED | — | — | BLOCKED |
| L2 readiness | BLOCKED | BLOCKED | — | BLOCKED |
| L3 readiness | BLOCKED | BLOCKED | BLOCKED | BLOCKED |

*PASS with a one-character documentation-length caveat noted above, not a live discrepancy.

### Critical Final Decision

- **L1 READY = NO** (Guard→Exit blocked by empty consensus relay list + Guard's unhealthy DHT
  replication + unproven consensus refresh)
- **L2 READY = NO** (all L1 blockers, plus Mix1 has no directory integration)
- **L3 READY = NO** (all L2 blockers, plus Mix2 has no directory integration)
- **OVERALL LIVE TEST READINESS = NO-GO**

**Exact blockers, in priority order:**
1. The live consensus document currently served by `dir.0protocol.net` lists **zero relays**.
   No client can path-select through this document regardless of individual node health. This is
   an Authority/directory-side data problem, not something visible from the relay nodes.
2. The claim that the Authority-side `prev_hash` fix is "deployed and validated" could not be
   confirmed — it contradicts this repo's own §26 record, the Authority VM was out of scope for
   this audit, and Guard's own logs show no evidence of ongoing per-period consensus
   acceptance during its current 18h uptime.
3. Mix1, Mix2, and Exit have no `--dir` configured at all — by design/not-yet-rolled-out, per this
   task's own framing, but still a hard blocker for L2/L3 (and Exit's absence affects L1 too).
4. Guard's DHT is not replicating (0/0 acked, repeated re-bootstraps) while the other three nodes
   have formed a healthy 3/3 mesh with each other — asymmetry worth root-causing before Guard is
   trusted as a mesh member.

**Per-node consensus status:**
- **Guard**: directory-connected, receives a validly-signed but relay-less consensus; ongoing
  per-period re-acceptance not evidenced in logs.
- **Mix1**: not configured to use the directory at all (no `--dir`).
- **Mix2**: not configured to use the directory at all (no `--dir`).
- **Exit**: not configured to use the directory at all (no `--dir`).

**Does any node need `--dir` before live circuit testing?** Yes — Mix1, Mix2, and Exit all do, if
directory-driven path selection is the intended mechanism for Stage 2. (Not changed here, per
instruction — read-only audit only.)

*Generated 2026-09-13 by a read-only SSH audit of 89.167.84.13 / 204.168.177.167 /
204.168.174.147 / 204.168.195.49 (Authority VM 34.32.233.124 excluded per instruction). No file,
service, identity, trust root, or binary was modified on any node. Not committed, not pushed.*

---

## 29. `bc7ae76` ("authority-live") Relay Readiness Audit + Deployment Plan (read-only, not executed)

**Timestamp**: 2026-09-13, ~10:00–10:12 UTC, ~3h after §28. Read-only. Nothing on any of the four
relay nodes was modified, restarted, or redeployed. Authority VM not contacted. `git fetch` was
run against `origin` (downloads objects, does not touch the working tree or move any local
branch) so `bc7ae76` could be inspected with `git show`; local `HEAD` stayed at `0034e3c`
throughout, working tree unchanged apart from this file.

### Premise resolution: "bclae76"

`bclae76` is not valid hex (contains `l`) and does not resolve in this repo (`git rev-parse`,
`git tag`, `git branch -a`, `git log --all` all came back empty). `git fetch` showed
`origin/main` at `bc7ae76c96c02ed059531f2fb5c53cd64c925016` — one commit ahead of local `HEAD`:

```
bc7ae76 Implement authenticated relay descriptor publication (ADR 0034)
```

Treating `bclae76` as a typo for `bc7ae76` (`l`↔`7`) is the only match that exists anywhere
reachable from this repo, and its content matches the task's own description (authenticated
relay admission, dual-signature verification retained, roster CLI) closely enough to be a strong
match. Proceeding on that assumption for the rest of this audit — but note it could not be
proven, only inferred, since the Authority VM itself was off-limits.

`bc7ae76` = local `HEAD` (`0034e3c`, the `prev_hash` chain fix from §26/§28) **plus** the new
`authority-live` Cargo feature, gated `submit-descriptor --admin-da <url> --token <token>`, and a
new `zero relay-admission <admit|revoke|list>` CLI for the Admin DA operator. Confirmed by reading
`Cargo.toml`, `src/main.rs`, and the new `src/dirauth/relay_admission.rs` at that commit via
`git show bc7ae76:<path>` (no checkout).

### Are the four live relay binaries built with `authority-live`? No — confirmed, not assumed

`strings /usr/local/bin/zero | grep -iE "authority-live|submit-descriptor|relay-admission|dev-fixtures"`
on all four nodes shows only the **old** (pre-`bc7ae76`) message text:

- `"node submit-descriptor requires a build with --features dev-fixtures"` (singular — the
  `bc7ae76` build's string is `"...dev-fixtures or --features authority-live"`)
- Usage string is `"zero node submit-descriptor --admin-da <http://host:port/submit>"` — **no**
  `[--token <admission-token>]` suffix, which `bc7ae76` adds.
- No `relay-admission` string present at all on any of the four binaries.

This is conclusive, not inferred: **none of the four live relay binaries (Guard, Mix1, Mix2,
Exit) were built with `authority-live`.** Binary SHA256 values are unchanged from §28
(`9cea9a5f...` on Guard, `480259c1...` shared by Mix1/Mix2/Exit) — no redeploy has happened
between §28 and this audit.

### Public fingerprints (full, not truncated — from each node's own `descriptor.json`)

| Node | Fingerprint (`b2:` + BLAKE2b-256 of its ML-DSA-65 public key) |
|---|---|
| Guard | `b2:653c1bc591cd7a15567d1c091af25d7d3b827869716ad516c389aa09cf93bfd2` |
| Mix1 | `b2:27209efdbd2b0858a3c3a34df2a2324f6e1ab89507bd4053c7a3e01ecbbf525a` |
| Mix2 | `b2:48caa08e7cb96a8e8e6773052385ead7fd925c299c36812ec64b4b7e885f9c61` |
| Exit | `b2:fa9dddca2fe9fb011dcd1eb8b23919cbe4c503d252f4c7c4cef4ae14cf7c488e` |

These are the exact values an operator would run
`zero relay-admission admit --fingerprint <this> --label <node>` with, on the Authority, to admit
each node. Whether the Authority's roster (`~/.zero_protocol/relay_admission.toml`, on the
Admin DA host) already contains entries for these could **not** be checked — that file lives on
the Authority side, which is out of scope for this audit.

### Consensus check — important finding, not just "still relay-less"

§28 found `"relays":[]`. Three hours later the same endpoint now reports **`relay_count = 1`** —
progress on its face, but the one entry is **not any of these four nodes**:

```
fingerprint: b2:930ae7d5c43bd2badff1bc52ee06c75acc30dbf555cd74c6b4d400118012abf3
roles:       ["guard"]
endpoint:    203.0.113.200:9001  (raw-udp)
stake:       {amount: "", locked_until: "", proof: ""}   (empty — not a real staked relay)
```

`203.0.113.200` is an RFC 5737 documentation/test-only address — it cannot be a real relay. This
fingerprint matches none of the four fingerprints above. The published consensus (period 497026,
valid 2026-09-13T10:00–13:00Z, properly dual-signed) currently contains **one placeholder/test
descriptor and none of the real relay nodes.** Likely leftover fixture data from the Authority
side's own ADR-0034 submission testing mentioned in this task's premise ("authorized descriptor
submission tested successfully") — but that is inference; the Authority side could not be
inspected to confirm. Whoever owns the Authority should be told this test entry is currently
live in production consensus and should be cleared before real relays are admitted, so the relay
count doesn't silently read as "1 of 4, in progress" when it is actually "0 of 4."

Consensus period has advanced from 497023 (§28, 07:00 UTC) to 497026 (10:00 UTC) — 3 periods over
3 hours, confirming the directory is actively cutting new periods on schedule. This is newer than
the old pre-fix period (497004, recorded in §17) by a wide margin — the directory itself is
clearly alive and moving forward. Whether **Guard's own process** verified and internally
accepted this specific newer period is still unproven from its logs: the same 6-hour
consensus-keyword journal search from §28 (`consensus|verified|accepted|PrevHashMismatch|
ValidityWindow|PeriodJump|Equivocation|ML-DSA|Ed25519|trust_k`) again returned **zero matches** on
Guard. One new data point since §28: Guard logged a single heartbeat failure —
`Sep 13 07:57:59 [heartbeat] HTTP error: error sending request for url
(.../api/v1/nodes/heartbeat)` — a one-off, not recurring in the searched window, but evidence
Guard's directory connectivity is not perfectly steady either.

### DHT — Guard's asymmetry from §28 has resolved on its own

§28 flagged Guard stuck at `replicate: 0/0 peers acked` with repeated `routing table small (0);
re-bootstrapping` every ~15 min, while Mix1/Mix2/Exit all showed healthy `3/3`. As of this audit,
**Guard now shows `replicate: 2/2 peers acked`** with no re-bootstrap messages in the last hour —
self-healed, without a restart (`ActiveEnterTimestamp` unchanged since Sep 12 12:24:54Z). Mix1 and
Exit now show `4/4` acked, Mix2 shows `3/3` — peer-count churn is normal DHT behavior, not a
concern on its own.

### Deployment plan (commands only — nothing below was executed)

**Step 0 — build once, off any live node**, in an isolated worktree so the current checkout
(local `HEAD` `0034e3c`, with the uncommitted `start_zero.md` edit) is never touched:

```bash
cd ~/DANI
git worktree add /tmp/zero-authority-live bc7ae76
cd /tmp/zero-authority-live
cargo build --release --features authority-live
sha256sum target/release/zero          # record this — it will differ from every currently-deployed hash
file target/release/zero               # confirm ELF x86_64, matches node architecture
```

**Per-node sequence** (same shape as the existing `deploy_nodes.sh`, but that script's hardcoded
order — exit→mix2→mix1→guard, gated only by a "looks healthy? y/n" prompt — is the **opposite**
of the order Phase 13 requires and has no consensus-content gate. Do not run it as-is for this
rollout; use the per-node commands below, gated on real verification, **Guard first**):

```bash
IP=89.167.84.13   ; SVC=zero-guard.service   # repeat per node, in the order below
```

1. **Backup current binary + snapshot identity/trust-root hashes** (so step 6 can prove nothing
   else moved):
   ```bash
   ssh root@$IP "cp /usr/local/bin/zero /usr/local/bin/zero.bak.\$(date +%s); \
     sha256sum /root/.zero_protocol/node.toml /root/.zero_protocol/dirauth_roots.toml"
   ```
2. **Stage the new binary**:
   ```bash
   scp -i ~/.ssh/zero_nodes /tmp/zero-authority-live/target/release/zero root@$IP:/tmp/zero_new
   ```
3. **Stop, replace, start** (stop-then-copy — overwriting a running binary fails "Text file
   busy" on Linux, per `deploy_nodes.sh`'s own comment):
   ```bash
   ssh root@$IP "systemctl stop $SVC && cp /tmp/zero_new /usr/local/bin/zero && \
     chmod +x /usr/local/bin/zero && rm -f /tmp/zero_new && systemctl start $SVC"
   ```
4. **ExecStart change — Guard only needs none** (`--dir https://dir.0protocol.net` already
   present). **Mix1/Mix2/Exit need `--dir` added** before step 3's restart, e.g. for Mix1:
   ```bash
   ssh root@204.168.177.167 \
     "sed -i 's#^ExecStart=.*#ExecStart=/usr/local/bin/zero node 204.168.177.167:9002 --type mix --dir https://dir.0protocol.net#' \
      /etc/systemd/system/zero-mix.service && systemctl daemon-reload"
   ```
   (same pattern for Mix2 / Exit, substituting IP/port/service).
5. **Verify identity and trust roots are byte-identical to step 1's snapshot** (binary swap must
   never touch `~/.zero_protocol/`):
   ```bash
   ssh root@$IP "sha256sum /root/.zero_protocol/node.toml /root/.zero_protocol/dirauth_roots.toml"
   ```
6. **Verify service**:
   ```bash
   ssh root@$IP "systemctl is-active $SVC; systemctl show $SVC -p NRestarts,MainPID; \
     sha256sum /usr/local/bin/zero; journalctl -u $SVC -n 30 --no-pager"
   ```
7. **Submit descriptor** — needs a token from the Authority operator first
   (`zero relay-admission admit --fingerprint <node's fingerprint from the table above> --label <node>`,
   run on the Admin DA host — outside this audit's reach):
   ```bash
   ssh root@$IP '/usr/local/bin/zero node submit-descriptor --admin-da <admin-da-url> --token <TOKEN>'
   ```
   `<admin-da-url>` is unknown from this audit (Authority VM was not contacted) — the operator
   must supply the Admin DA's actual `POST /submit` address.
8. **Verify the descriptor appears in the next published consensus, with the real endpoint (not
   the `203.0.113.200` placeholder)**:
   ```bash
   curl -s https://dir.0protocol.net/api/v1/consensus | python3 -c \
     "import json,sys; d=json.load(sys.stdin); print([(r['fingerprint'], r['endpoints']) for r in d['relays']])"
   ```
9. **Verify the node itself accepts that consensus** — tail its journal across the next period
   boundary (periods roll hourly, confirmed above) and look for the acceptance markers from §28's
   Phase 10/11 search; per this task's own instruction, do not accept an old success as sufficient
   — watch it happen live, don't just check once.

Repeat steps 1–9 for **Mix1, then Mix2, then Exit**, only after the previous node's descriptor is
confirmed present in a live consensus fetch and that node's own logs show it accepting a
consensus that includes itself and every node admitted before it — matching Phase 13's required
chain (Guard → Guard-in-consensus → Guard accepts → Mix1 → … → Exit).

### Final Matrix

| Check | Guard | Mix1 | Mix2 | Exit |
|---|---|---|---|---|
| Service active | PASS | PASS | PASS | PASS |
| NRestarts | PASS (0) | PASS (0) | PASS (0) | PASS (0) |
| Binary SHA | `9cea9a5f...` (unchanged) | `480259c1...` (unchanged) | `480259c1...` (unchanged) | `480259c1...` (unchanged) |
| authority-live supported | **NO** | **NO** | **NO** | **NO** |
| Role | guard ✓ | mix ✓ | mix ✓ | exit ✓ |
| Bind | 89.167.84.13:9001 ✓ | 204.168.177.167:9002 ✓ | 204.168.174.147:9003 ✓ | 204.168.195.49:9004 ✓ |
| Identity unchanged | PASS | PASS | PASS | PASS |
| Trust roots | PASS | PASS | PASS | PASS |
| trust_k=2 | PASS | PASS | PASS | PASS |
| Runtime directory URL | `--dir` set, in use | NOT CONFIGURED | NOT CONFIGURED | NOT CONFIGURED |
| Current consensus accepted | FAIL (consensus has 1 relay; it isn't Guard) | NOT CONFIGURED | NOT CONFIGURED | NOT CONFIGURED |
| DHT | PASS (2/2, self-healed since §28) | PASS (4/4) | PASS (3/3) | PASS (4/4) |
| Gossip | PASS | PASS | PASS | PASS |

### CURRENT NODE DEPLOYMENT STATUS

All four nodes are healthy, unmodified, and running the same pre-`authority-live` binary as §28
(no redeploy occurred in the last 3 hours). Guard remains the only one with directory integration
wired up, and the live consensus it fetches now has exactly one relay — a placeholder/test entry
at an RFC-5737 address, not Guard and not any of the other three. None of the four nodes can run
the new authenticated `submit-descriptor --token` flow yet because none of their binaries were
built with `authority-live` or `dev-fixtures`.

**GUARD READY FOR AUTHORITY-LIVE DEPLOYMENT: NO** — binary lacks the feature; must be first in
sequence once rebuilt.
**MIX1 READY: NO** — binary lacks the feature; also lacks `--dir`; must wait for Guard to succeed
first per Phase 13's required order.
**MIX2 READY: NO** — same as Mix1, must wait for Mix1.
**EXIT READY: NO** — same, must wait for Mix2.

**EXACT NEXT ACTION**: Build `zero` from commit `bc7ae76` with `--features authority-live` in an
isolated worktree (Step 0 above); separately, have the Authority operator (a) confirm/clear the
placeholder relay currently occupying the live consensus, and (b) run
`zero relay-admission admit --fingerprint b2:653c1bc591cd7a15567d1c091af25d7d3b827869716ad516c389aa09cf93bfd2 --label guard-01`
to produce Guard's admission token. Only then deploy to **Guard alone** (Steps 1–9 above), verify
its real descriptor replaces/joins the consensus and Guard accepts that consensus across a live
period rollover, and only then proceed to Mix1.

*Generated 2026-09-13 ~10:12 UTC. Read-only: no node was modified, restarted, or redeployed;
`git fetch` was the only repository-state change (remote-tracking ref only, working tree and
local `HEAD` untouched). Not committed, not pushed.*

---

## 30. `bc7ae76` Build + Local Validation (no node touched)

**Timestamp**: 2026-09-13 ~10:15–10:45 UTC. Built and tested in an isolated worktree
(`git worktree add /tmp/zero-authority-live bc7ae76`) — `~/DANI`'s own working tree and local
`HEAD` (`0034e3c`) were never touched beyond this file. No SSH to any node or the Authority. No
descriptor submitted, no admission token created, nothing deployed or restarted.

**Build**: `cargo build --release --features authority-live` — succeeded, 300 warnings / 0
errors, ~2 min. `target/release/zero` SHA256:
`62caea57cf028610abadfc20b63bec91bf909a9ae30675de0a81807ef4d2a005` (ELF 64-bit x86-64 PIE,
dynamically linked). This differs from every currently-deployed hash, as expected — it's a new
build.

**fmt / check**: `cargo fmt --check` clean. `cargo check --lib` and `--bin zero`, both
`--features authority-live`, clean.

**Tests**:
| Suite | Result |
|---|---|
| `cargo test --lib` | 637 passed, 0 failed |
| `cargo test --bin zero` | 840 passed, 0 failed |
| `cargo test --lib --features payments_bprime` | 798 passed, 0 failed |
| `cargo test --lib --features dev-fixtures -- --test-threads=1` | 786 passed, **5 failed** — see below |
| `cargo test --test authority_live_relay_admission_test --features authority-live` | **9 passed, 0 failed** |

**The 5 `dev-fixtures` failures, root-caused, not ignored**: all 5 are in
`directory::consensus_hash_singleton_tests`, a module untouched by `bc7ae76` (not in its diff at
all). `load_trusted_authorities()` (src/directory.rs) tries the **real**
`TrustedAuthoritySet::load()` first and only falls back to `dev_fixture()` (via
`ZERO_DEV_DIRAUTH=1`) if that load fails. This WSL machine already has a real, unrelated
`/home/zero/.zero_protocol/dirauth_roots.toml` left over from earlier local dev work, so the real
load *succeeds*, the dev-fixture fallback is never reached, and the tests' fixture-signed
documents verify against the wrong trust roots (`InsufficientThreshold { valid: 0, k: 2 }`), which
poisons a shared test-only `Mutex` and cascades into the other 4. Confirmed by re-running the same
5 tests with `HOME` pointed at an empty directory (keeping `RUSTUP_HOME`/`CARGO_HOME` real so
cargo still worked): **5/5 pass**. This is a test-hermeticity gap (the suite assumes no real
roots file exists in the runner's home directory), not a code defect, not a `bc7ae76` regression,
and not a weakening — F-019's fail-closed preference for real roots over test keys is working
exactly as designed.

**CLI verification** (no submission, no real token):
```
$ ./target/release/zero node submit-descriptor --help
Usage: zero node submit-descriptor --admin-da <http://host:port/submit> [--token <admission-token>]
$ ./target/release/zero relay-admission --help
Usage: zero relay-admission <admit|revoke|list> ...
```
Both confirm the new ADR-0034 surface is present and correctly feature-gated (exit code 1 on
`--help` is expected — this codebase's manual arg parser treats any unrecognized flag as "missing
required argument" and prints usage, not a crash).

**Security properties — confirmed via `tests/authority_live_relay_admission_test.rs` (9/9) plus
the already-green lib/bin suites**:

| Property | Where verified |
|---|---|
| Valid token accepted | `contract_end_to_end_and_multi_round_chain_verified` |
| Missing token rejected | `submission_rejected_without_token_when_admission_required` (HTTP 403) |
| Wrong token rejected | `submission_rejected_with_wrong_token` (HTTP 403) |
| Unknown fingerprint rejected | `submission_rejected_for_unknown_fingerprint` |
| Revoked fingerprint rejected | `submission_rejected_for_revoked_relay` |
| Admission-disabled back-compat | `submission_succeeds_without_token_when_admission_disabled` |
| Fail-closed config (no roster path + admission required) | `refuses_to_start_when_admission_required_but_no_roster_path` |
| Non-loopback bind protection | `refuses_non_loopback_bind_when_admission_disabled` / `starts_with_non_loopback_bind_when_admission_enabled` |
| `prev_hash` chain enforcement across rounds | `contract_end_to_end_and_multi_round_chain_verified` (`doc3.prev_hash == doc2.chain_hash_string()`), plus §26/§28's existing chain-fix tests |
| Descriptor signature / ML-DSA-65 / Ed25519 / stale / replay | Untouched by `bc7ae76` (not in its diff); already covered and green in `cargo test --lib`/`--bin zero` (e.g. `wire_cell::tests::validate_rejects_replay`, `key_protect`/`descriptor`/`replay` module tests) |

Nothing was weakened — `bc7ae76` adds an authorization layer in front of the unchanged intake
pipeline; it does not modify `verify.rs`, `descriptor.rs`'s signature checks, or the replay
window.

**Node compatibility (inspection only, no node touched)**: `node_loop.rs:877` logs
`"✓ Using installed identity from node.toml"` on every normal start — identity is loaded if
present, never regenerated. Deployment can safely replace only `/usr/local/bin/zero` (and, for
Mix1/Mix2/Exit, add `--dir` to the systemd `ExecStart`); `~/.zero_protocol/node.toml` and
`dirauth_roots.toml` are untouched by either change, matching §29's plan.

**Live consensus (public HTTPS only, re-checked)**: period `497026`, valid
`2026-09-13T10:00–13:00Z`, 4 signatures (both trust anchors, both algorithms) — still exactly
**1 relay**, still the placeholder at `203.0.113.200` (`b2:930ae7d5...`), still not any of the
four real nodes. Unchanged since §29.

**LIVE NODE DEPLOYMENT: NOT EXECUTED.** The built, tested binary sits at
`/tmp/zero-authority-live/target/release/zero` (SHA256 above) — the isolated worktree was left in
place rather than torn down, so §29's deployment plan can use this exact validated artifact
without rebuilding.

**NEXT SAFE ACTION**: same as §29 — have the Authority operator clear the placeholder relay and
issue Guard's admission token, then deploy this validated binary to **Guard alone** first.

*Generated 2026-09-13 ~10:45 UTC. Build and test only — no SSH to any node or the Authority, no
descriptor submitted, no token created, nothing deployed or restarted. Not committed, not
pushed.*

---

## 31. Fix: Relay Revocation Reconciliation in Active Consensus (implemented, tested, committed)

**Status: committed and pushed to `origin/main`. NOT yet deployed to the Authority VM or any of
the four live relay nodes** — this task's scope was code fix + tests + push only. See "Exact
deployment/rollout implication" below for what happens next.

### Root cause

§29/§30 found the live consensus contained exactly one relay: a placeholder/test descriptor at
`203.0.113.200` — already `revoked: true` in `relay_admission.toml` — that had never left the
published consensus. `RelayAdmissionRoster::check` (ADR 0034) only ever ran once, at submission
time, inside `handle_submit_conn`. Once a descriptor was accepted into
`DevAdminDaState.accepted` (an in-memory, restart-persisted map), `produce_vote` read straight
from it with **no re-check against the roster**. A relay revoked after acceptance had no code
path that ever removed it or excluded it from a vote — it kept flowing into every subsequent
vote → `aggregate` → Trust-Anchor signature → published consensus, forever, with no way to stop
it short of hand-editing the Admin DA's durable state file (explicitly forbidden by this task).

### Chosen design

Filter at the publication boundary; never touch durable accepted history.

- **`RelayAdmissionRoster::is_active(fingerprint) -> bool`** (new, `src/dirauth/relay_admission.rs`)
  — the token-independent counterpart to `check`: true iff an entry exists and is not revoked.
  Reconciliation isn't a submission, so there is no bearer token to present.
- **`DevAdminDaState::produce_vote`** (`src/dirauth/dev_admin_da.rs`) gains one new parameter,
  `active_fingerprints: Option<&HashSet<String>>`. `None` (every pre-existing call site)
  preserves prior behavior exactly. `Some(set)` includes only accepted listings whose fingerprint
  is in `set`. This module still has **zero** dependency on `RelayAdmissionRoster` or the
  `relay_admission` module — kept as a deliberately separate concern, per this task's explicit
  preference.
- **`resolve_active_fingerprints`** (new, `src/dirauth/dev_pg5_process.rs`) is the single place
  that turns an `Option<PathBuf>` admission requirement into that fingerprint set — loading the
  roster fresh from disk every call (never cached, same reasoning `check` already used), and
  **failing closed to an empty set** (excluding every relay) if the roster is missing, empty, or
  corrupt. Two call sites use it: the `/vote` HTTP handler (`handle_vote_export_conn` — the exact
  endpoint every `run_trust_anchor_round` fetches an Admin DA's vote from) and `probe_and_record`
  (so a revoked relay's endpoint isn't even network-probed).

### Why this design

- It is the smallest change that closes the gap at its actual root: every downstream stage
  (aggregate, Trust-Anchor signing, Merger, published consensus) only ever sees what a vote
  contains, so filtering once at vote construction is sufficient — no parallel fix needed at any
  later stage.
- It never mutates or deletes `DevAdminDaState.accepted` — satisfies "preserve accepted durable
  state," "no manual state-file editing required," and "no deleting historical state" all at
  once, for free, by construction rather than by added exception-handling.
- Keeping `RelayAdmissionRoster` unknown to `dev_admin_da.rs` (a plain `HashSet<String>` crosses
  the boundary, never the roster type) means the admission concept can change independently of
  vote production, and `produce_vote`'s existing, already-tested determinism/signing logic needed
  zero changes beyond the new filter — reviewed the actual source before choosing this over the
  alternative of teaching `DevAdminDaState` about rosters directly.
- Fail-closed-to-empty on an unreadable roster (rather than "last known good" caching, or falling
  back to unfiltered) was chosen because a cached or bypassed roster could silently republish a
  relay that was revoked specifically because it's compromised — the whole point of revocation.

### Revocation semantics (precise)

- **Admission authorizes submission** — an admitted, non-revoked fingerprint with a matching
  bearer token may successfully `POST /submit` (unchanged, ADR 0034).
- **Revocation prevents future submission** — checked fresh on every request (unchanged, ADR
  0034); confirmed still true even for a fingerprint that was previously *accepted* before being
  revoked (new test: `revoked_relay_cannot_submit_newer_descriptor`).
- **Revocation also removes the relay from the ACTIVE publication set** at the defined
  reconciliation point (every `/vote` fetch) — this is the new behavior this fix adds. Effective
  on the very next vote a Trust Anchor fetches; no Admin DA restart required.
- **Durable accepted-descriptor history is NOT deleted.** `accepted_count()` is unchanged by a
  revocation (confirmed by every new test) — un-revoking (re-`admit`, since there is no separate
  `un-revoke` command) makes the relay eligible again on the very next vote, no relay-side
  resubmission needed.
- **`ConsensusDocument.revocations[]` (the wire-spec'd announcement array) is NOT populated by
  this fix.** A revoked relay simply stops appearing in `relays[]`; it is not positively announced
  as revoked on the wire. This is a real, separate, still-open gap (a client that already
  cached/pinned the relay gets silent absence, not an explicit signal) — documented accurately in
  ADR 0034's addendum rather than left implied-but-unimplemented.

### Validation

| Check | Result |
|---|---|
| `cargo fmt --check` | PASS |
| `cargo check --lib` / `--bin zero` (default) | PASS |
| `cargo check --lib` / `--bin zero --features authority-live` | PASS |
| `cargo test --lib` | 641 passed, 0 failed (+4 vs. §30's 637 — the new `is_active` unit tests) |
| `cargo test --bin zero` | 844 passed, 0 failed (+4 vs. §30's 840) |
| `cargo test --lib --features payments_bprime` | 802 passed, 0 failed (+4 vs. §30's 798) |
| `cargo test --lib --features dev-fixtures -- --test-threads=1` | 790 passed, **5 failed** — the SAME pre-existing, already-root-caused `consensus_hash_singleton_tests` contaminated-HOME failures from §30 (this module is untouched by this fix). Re-run with `HOME` pointed at an empty directory (`RUSTUP_HOME`/`CARGO_HOME` kept real): **795 passed, 0 failed.** |
| `cargo test --test authority_live_relay_admission_test --features authority-live` | **14 passed, 0 failed** — the 9 pre-existing tests plus 5 new revocation-reconciliation tests (below) |

New regression tests, all in `tests/authority_live_relay_admission_test.rs`, all via the real
`run_admin_da_process`/`run_trust_anchor_round` pipeline (no direct `DevAdminDaState`/
`RelayAdmissionRoster` internals):

- `revoked_relay_excluded_from_next_consensus_after_previously_accepted` — **the most important
  one**: submit → accept → revoke → `produce_vote` (via a real round) → revoked relay absent from
  the published consensus; durable `accepted_count()` unchanged.
- `two_relays_only_unrevoked_remains_in_next_consensus` — reproduces the exact real scenario: a
  Guard-like relay admitted and a placeholder-like relay admitted-then-revoked; only the Guard-like
  one appears in the next consensus.
- `revoked_relay_cannot_submit_newer_descriptor` — same identity, strictly later `published`,
  original token — still `403` after revocation.
- `missing_roster_at_vote_time_fails_closed_and_excludes_everyone` — roster deleted after a
  legitimate accept; next vote has zero relays, not an unfiltered one; durable history survives.
- `admin_da_restart_preserves_revocation_exclusion` — revoke, `abort()` the process, start a fresh
  one against the same key/state_dir/roster; accepted history restores from disk (existing
  behavior) but the revoked relay stays excluded — reconciliation isn't an in-memory artifact a
  restart could reset.

### Security review (before commit)

No authentication weakening, no admission bypass, no trust-root changes, no private-key changes,
no token exposure (`is_active`/`resolve_active_fingerprints` never touch token material, only
public fingerprints), no replay/staleness weakening (`submit_descriptor`'s freshness check is
untouched code, and the new resubmission test proves both checks still compose correctly), no
`prev_hash` weakening (`consensus.rs`/`directory.rs`/`verify.rs` are not in this diff at all — the
3-round contract test still passes unchanged), no fail-open path (every new branch defaults to
excluding a relay on any doubt). `git diff` reviewed file by file — see the commit for the exact
diff; every production-code change is additive except the mechanical `produce_vote`/
`probe_and_record`/`start_vote_export_server` call-site signature updates (~30 call sites across
`dev_admin_da.rs`, `dev_pg5_process.rs`, `dev_pg5_service.rs`, `dev_trust_anchor.rs` — all just
adding a trailing `None`/`&None` to preserve exact prior behavior).

### Binaries built after the fix (not deployed)

| Build | SHA256 |
|---|---|
| `cargo build --release` (default features) | `0aa807f11457002b22277e9435d36a5b259e865cd106a8f13ff5d890ae4ada53` |
| `cargo build --release --features authority-live` | `f8d6bba15faa562abc4fc86ef811710d92332a544de361b0e0aa2ff79b49dfb1` |

### Exact deployment/rollout implication

This changes what "the fix" means for §28/§29's deployment plan: the `authority-live` binary
Guard needs is now the one built from the commit this section documents (SHA256 above), not the
one built from `bc7ae76` alone — `bc7ae76` had the revocation gap this section closes. Nothing
else in §28's plan changes: still Guard-first, still requires the Authority operator to (a) clear
or leave-revoked the placeholder relay (this fix means "leave it revoked" now actually works —
the next consensus after the Authority itself runs this fix will drop it on its own, no manual
consensus edit needed) and (b) issue Guard's admission token via
`zero relay-admission admit --fingerprint b2:653c1bc591cd7a15567d1c091af25d7d3b827869716ad516c389aa09cf93bfd2 --label guard-01`.
**The Authority VM must run this fix (or a build containing it) before Guard's descriptor is
submitted** — otherwise Guard's own future revocation (if ever needed) would silently reproduce
the exact bug this section fixes.

*Generated 2026-09-13. Code fix implemented, tested, and pushed to `origin/main` from this WSL
environment. No SSH to any node or the Authority. No live node, Authority process, trust root, or
identity was touched. Nothing was deployed.*
