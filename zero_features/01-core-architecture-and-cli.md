# Core Architecture, Binary Layout, and CLI Surface

## What It Is

Zero Protocol V3 ships as a single Rust binary, `zero` (`src/main.rs`, `Cargo.toml` `[[bin]] name = "zero"`), that can run as any protocol role depending on the subcommand it's invoked with: a standalone relay (Guard/Mix/Exit), a persistent client daemon with a TUN-based VPN interface, a directory-authority process (Admin DA or Trust Anchor, dev/test only), or a one-shot operational tool (install, backup, doctor, metrics, release signing). Two supporting binaries also exist: `sign_descriptor_vector` and `gen_consensus_verify_vectors` (the latter requires `--features dev-fixtures`).

The crate is split into a **library** (`src/lib.rs`) and the **binary's own additional modules** (`src/main.rs`). Everything reusable/testable via `cargo test --lib` lives in `lib.rs`'s module list; the actual network relay loop (`node_loop`), the client daemon (`daemon`, `ipc`), OS-level networking (`tun`, `tun_stack`, `tun_windows`, `socks5`, `nat`, `stun`), and local test infrastructure (`client`, `deep_tests`, `level_tests`, `gossip`, `mix_local`, `ip_pkt`, `forwarder`, `vpn`) are declared only in `main.rs` and are therefore only reachable by `cargo test --bin zero`, not `cargo test --lib`.

## Why Zero Protocol Uses It

A single binary with role-selecting subcommands keeps operator deployment simple (one artifact to distribute, sign, and upgrade — see `release_manager.rs`/`release_signing.rs`) while still separating concerns internally: the library crate holds protocol logic that benefits from unit testing in isolation, while the binary crate holds the OS-integration and long-running-process code that inherently needs a real socket/TUN/filesystem environment.

## Why It Matters for Privacy

Architecture on its own doesn't provide an anonymity property, but two structural choices do feed directly into the privacy model documented elsewhere in `zero_features/`:
- **Relay identity keys are generated once at `zero node install` time and never regenerated per-connection** (see `02-node-installation-and-identity.md`), which is what makes consensus-sourced key verification (rather than trust-on-first-use of a wire-supplied key) possible.
- **The CLI keeps dev/test-only authority tooling (`admin-da`, `trust-anchor`, `dev-consensus-service`, `node submit-descriptor`) behind the `dev-fixtures` Cargo feature**, so a production build cannot accidentally expose a fixture-keyed, non-production consensus path. `zero admin-da`/`trust-anchor`/`node submit-descriptor`/`dev-consensus-service` print an explicit refusal ("requires a build with `--features dev-fixtures` — never available in a production build") when the feature isn't compiled in (`src/main.rs:248-255,385-392,643-650`).

## Advantages

- One binary, one signed release artifact, one upgrade pipeline for every role.
- Compile-time separation of dev/test-only authority tooling from the default build via Cargo features, not just a runtime flag — see `SECURITY_MODEL.md` for why this matters more than a runtime check.
- Persistent per-role state is rooted at one place, `~/.zero_protocol/` (via `dirs_next::home_dir()`), for every command (`node.toml`, `bootstrap.cache`, `reputation.db`, `accounting.db`, `admission.toml`, `dns_signing.key`, gossip peer store).

## Where It Is Used

All roles: Client, Guard, Mix, Exit, Admin DA, Trust Anchor, and the dev consensus service all start from the same `zero` binary's `main()` dispatch (`src/main.rs`).

## When It Is Used

CLI dispatch happens once, at process start, before any network I/O.

## CLI Surface (verbatim command inventory)

| Command | What it does | Entry point | Gate |
|---|---|---|---|
| `zero node install --type guard\|mix\|exit --bind <addr>` | Generates identity, writes `node.toml`, systemd units, self-descriptor | `node_install::install_node`, `src/main.rs:153-179` | none |
| `zero node upgrade [--rollback\|--check]` | Rollback point / channel-based binary upgrade | `src/main.rs:149-150,1543` | none |
| `zero node register` | Offline validity check of `node.toml` + admission config; no network calls | `node_install::register_node_offline_check`, `src/main.rs:181-189` | none |
| `zero node submit-descriptor --admin-da <url>` | POSTs `~/.zero_protocol/descriptor.json` to a dev Admin DA `/submit` endpoint | `src/main.rs:201-256` | `dev-fixtures` |
| `zero node <addr> [level] [--type T] [--monitor-port N]` | Runs one standalone relay node process | `node_loop::run_node_with_directory`, `src/main.rs:258-277` | none |
| `zero dev-consensus-service --bind <addr> [--relay <path>]*` | Dev HTTP service serving relay-descriptor-derived consensus | `dev_consensus_service::run`, `src/main.rs:279-309` | `dev-fixtures` |
| `zero admin-da keygen \| start` | Dev/test Admin DA key generation / process | `src/main.rs:311-393` | `dev-fixtures` |
| `zero trust-anchor keygen\|run-once\|start\|partial-sign\|merge-once\|merge-start` | Dev/test PG-5 consensus generation | `src/main.rs:395-651` | `dev-fixtures` |
| `zero client [level]` | Sends a test message via the directory | `src/main.rs:653-656` | none |
| `zero demo [level]` | Resets local directory, spins up local nodes, runs a client demo | `src/main.rs:658-662` | none |
| `zero transport` | Pluggable-transport self-test | `src/main.rs:664-677` | none |
| `zero sphinx [level]` | Sphinx + transport self-test with local nodes | `src/main.rs:679-701` | none |
| `zero vpn [level] [--no-local-nodes]` | Full VPN mode with a TUN device | `vpn::run_vpn`, `src/main.rs:703-710` | none |
| `zero daemon [level] [--no-local-nodes]` | Starts the persistent client daemon | `daemon::run_daemon`, `src/main.rs:712-746` | none |
| `zero daemon --status \| --connect <level> \| --disconnect` | IPC query/control of a running daemon | `src/main.rs:716-747` | none |
| `zero dns register\|lookup\|remove` | Signed `.zero` DNS record operations via daemon IPC | `src/main.rs:748-753,1666-1873` | none |
| `zero service start\|stop\|list` | Hidden-service management via daemon IPC | `src/main.rs:756-836` | none |
| `zero directory status\|publish\|lookup <role>` | Directory/DHT operations | `src/main.rs:839-852,1268-1369` | none |
| `zero reputation status\|top\|reset` | Local reputation store CLI | `src/main.rs:855-868,1371-1424` | none |
| `zero accounting status\|usage\|earnings\|top\|export` | Local (non-B′) accounting CLI | `src/main.rs:871-885,1426-1462` | none |
| `zero admission add\|remove\|list` | Admission-token allowlist management | `src/main.rs:888-932` | none |
| `zero doctor` | Production health check, exits 1 on failure | `src/main.rs:935-941` | none |
| `zero metrics [serve --port N]` | One-shot metrics snapshot or Prometheus-style server | `src/main.rs:944-961` | none |
| `zero backup [--output <path>] [--encrypt]` | Archive identity/config files, optional password encryption | `src/main.rs:964-991` | none |
| `zero restore <file> [--encrypted]` | Restore an archive | `src/main.rs:994-1021` | none |
| `zero recover <file>` | Restore + validation report | `src/main.rs:1024-1038` | none |
| `zero release keygen\|sign\|configure\|verify\|check\|channel\|status` | Release signing/verification/update pipeline | `src/main.rs:1041-1188` | none |
| `zero network validate\|metrics\|status` | Live network validation / alpha metrics | `src/main.rs:1191-1213` | none |
| `zero monitor [--port N]` | Prometheus metrics TCP server | `node_monitor::start_monitor`, `src/main.rs:1217-1228` | none |
| `zero ops validate` | R18 operational readiness assessment | `src/main.rs:1230-1246` | none |
| `zero validate alpha` | R17 live network validation readiness | `src/main.rs:1249-1261` | none |

Only two `#[cfg(feature)]` families gate CLI branches: `dev-fixtures` (the authority/dev-consensus commands above) and `payments_bprime` (not a direct CLI branch — gated at the `mod` level in `lib.rs`/`main.rs`, consumed internally by `daemon.rs`/`node_loop.rs`; see `BPRIME_PAYMENTS.md`).

## Module Inventory

**`src/lib.rs`** (library crate) declares: `accounting`, `admission`, `alpha_validation`, `bootstrap`, `bootstrap_registry`, `bridge`, `bwd_reassembly`, `cert`, `config`, `consensus_fetch`, `consensus_index`, `consensus_params`, `crypto`, `descriptor`, `dev_consensus_service` (`#[cfg(feature="dev-fixtures")]`), `dht`, `dirauth`, `directory`, `guard`, `handshake_codec`, `handshake_engine`, `handshake_runtime`, `hidden_service`, `hs_circuit`, `hs_client`, `hs_listener`, `hs_v3`, `hs_vanguard`, `identity`, `intro_circuit`, `intro_point`, `kdf`, `key_protect`, `metrics`, `mtu`, `network_status`, `network_validation`, `node_ads`, `node_install`, `node_monitor`, `node_ops`, `obs`, `onion_bwd`, `onion_fwd`, `operational_monitor`, `packet`, `path_selection`, `payments_bprime` (`#[cfg(feature="payments_bprime")]`), `pq_kdf`, `privacy`, `quic_transport`, `relay_publish`, `release_manager`, `release_signing`, `rendezvous`, `rendezvous_circuit`, `replay`, `reputation`, `sphinx`, `tls_transport`, `traffic_shaping`, `transcript`, `transport`, `transport_selector`, `wire_cell`, `bprime_bridge` (`#[cfg(feature="payments_bprime")]`), `url_validation`, `zdil`, `zero_dns`.

**`src/main.rs`** (binary crate) additionally declares: `client`, `daemon`, `deep_tests`, `forwarder`, `gossip`, `ip_pkt`, `ipc`, `level_tests`, `mix_local`, `morphing`, `nat`, `node_loop`, `socks5`, `stun`, `tun`, `tun_stack`, `tun_windows` (`#[cfg(target_os="windows")]`), `vpn`. These handle the relay packet loop, IPC, local test infrastructure, and OS-level networking — none of them are reachable through `cargo test --lib`.

`bridge`, `transport_selector`, and `quic_transport` are declared in `lib.rs` but **not** re-declared in `main.rs`.

## Cargo Features and Dependencies

`Cargo.toml` `[features]` (verbatim):
```
default = []
dev-fixtures = []
payments_bprime = []
```
Neither feature is enabled by default. `dev-fixtures` gates `TrustedAuthoritySet::dev_fixture`, the `admin-da`/`trust-anchor`/`node submit-descriptor`/`dev-consensus-service` CLI commands, and `ZERO_DEV_DIRAUTH=1` env-var opt-in. `payments_bprime` gates the entire `payments_bprime`/`bprime_bridge` module tree — the B′ payment prototype (see `BPRIME_PAYMENTS.md`).

Major cryptographic dependencies: `ml-kem = "=0.3.0-pre"` (pinned, with `kem = "=0.3.0-pre.0"` pinned alongside it to prevent an incompatible transitive resolve), `ml-dsa = "0.1.1"` (zeroize feature), `ed25519-dalek = "2"`, `x25519-dalek = "2"`, `curve25519-dalek = "4"`, `chacha20 = "0.10"`, `chacha20poly1305 = "0.11"`, `adiantum = "0.2.0"` + `aes = "0.9.2"`, `argon2 = "0.5"`, `blake2 = "0.10"`, `sha2 = "0.10"`, `hmac = "0.12"`, `subtle = "2"`, `zeroize = "1"`. Networking: `tokio = "1"` (full), `tokio-rustls = "0.26"` + `rustls = "0.23"` (ring), `reqwest = "0.12"`, `tun2 = "2"` (non-Windows), `wintun = "0.4"` (Windows). See `03-post-quantum-cryptography.md` for how each crypto dependency is used.

## Node Installation and Identity

`zero node install` generates and protects a relay's long-term identity. This is significant enough to have its own document — see `02-node-installation-and-identity.md`.

## Operational Commands (brief)

- **`admission.rs`** — `AdmissionConfig{allowed_tokens, enabled}` persisted to `admission.toml`; gates `NodeAd` announcements when `enabled=true` (disabled by default, so all nodes pass by default).
- **`bootstrap.rs`** / **`bootstrap_registry.rs`** — decentralized bootstrap: `bootstrap.cache` (<24h) → `directory.zero` DHT lookup → hardcoded seeds, plus a separate `bootstrap.toml` primary/fallback registry with consecutive-failure health tracking.
- **`release_manager.rs`/`release_signing.rs`** — channel-based (stable/beta/dev) update system; `release_signing.rs` defines the Ed25519-signed manifest wire format (`release.json`/`release.sig`); `release_manager.rs` wraps it with download → verify → rollback → install.
- **`node_ops.rs`** — doctor/upgrade/backup/restore/recovery/metrics-snapshot logic, all rooted at `~/.zero_protocol`.
- **`node_ads.rs`** — `NodeAd`, a self-certified DHT announcement under reserved domains (`guards.zero`, `mixes.zero`, `exits.zero`, etc.).
- **`node_monitor.rs`/`metrics.rs`** — Prometheus-style text-exposition metrics servers (ports 9090/9091 by default).
- **`operational_monitor.rs`** — "R18 public alpha operations": validates the network works continuously under real multi-node traffic.
- **`obs.rs`** — the forbidden-telemetry boundary module: every counter function takes no arguments (no peer address, circuit ID, or packet-derived value), by construction, so relay code cannot log anything hop-correlatable. See `SECURITY_MODEL.md`.
- **`reputation.rs`** — per-node trust scores persisted locally; `rep_weight()` feeds path-selection weighting (see `14-guard-selection-and-path-diversity.md`).

## Persistence / Backup / Recovery CLI

- `zero backup [--output <path>] [--encrypt]` archives `node.toml`, `dns_signing.key`, `reputation.db`, `accounting.db`, `hs_vanguards.json`, `admission.toml`, and every `hs/*.key` hidden-service identity key into one JSON file (`node_ops.rs:630-675`), optionally password-encrypted from `ZERO_BACKUP_PASSWORD`.
- `zero restore <file> [--encrypted]` reverses this.
- `zero recover <file>` restores, then validates the recovered `node.toml` parses correctly and reports role/bind_addr, exiting 1 on failure.

## Production Status

Core architecture and the general-purpose CLI commands (install/backup/restore/doctor/release/metrics/admission/reputation/accounting) are **production-implemented**. The `dev-fixtures`-gated commands (`admin-da`, `trust-anchor`, `dev-consensus-service`, `node submit-descriptor`) are explicitly **DEV/TEST only** — see `AUTHORITY_AND_CONSENSUS.md`.

## Known Limitations / Gaps

- There is no in-repo network channel by which a relay's self-signed descriptor reaches a *production* directory authority — `relay_publish.rs:10-23` states this outright. The only submission path (`zero node submit-descriptor`) talks to the `dev-fixtures`-gated dev Admin DA.
- `bridge`, `transport_selector`, and `quic_transport` exist in the library crate but have no corresponding entry point wired into the binary's CLI in the files reviewed.

## Related ADRs / Documentation

- `document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md` — overall architecture reference.
- `document/migration/INVENTORY.md`, `V3_COMPLETE_MIGRATION_AUDIT.md` — module-by-module migration status.
