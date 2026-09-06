# Zero Protocol

**Status: pre-alpha v0.1.0-alpha.1 — NOT ready for production use.**

> **This README was rewritten to match the current V3 implementation.** An earlier
> version of this document described a prior architecture generation (a Sphinx-packet
> design in `sphinx.rs`/`pq_sphinx.rs`, a monolithic `node.rs`, `mixnet.rs`, `relay.rs`,
> `router.rs`). `pq_sphinx.rs`, `node.rs`, `mixnet.rs`, `relay.rs`, and `router.rs` no
> longer exist in this repository. **`sphinx.rs` does still exist, however, and remains
> load-bearing** — it is called directly from the live relay and client paths
> (`node_loop.rs`, `daemon.rs`, `client.rs`, `hs_relay.rs`, `forwarder.rs`), not merely
> retained as a legacy self-test. Everything below reflects the code as it stands today.
> For full engineering-level detail behind every claim here, see
> **[`zero_features/README.md`](./zero_features/README.md)**.

---

## 1. What Zero Protocol Is

Zero Protocol V3 is a post-quantum, multi-hop anonymity network implemented in Rust. A client builds a circuit through Guard, Mix, and Exit relays using a hybrid X25519 + ML-KEM-768 handshake per hop, routes traffic through per-hop Adiantum/ChaCha20 onion encryption layers, and sources all relay identity from a dual-signed (ML-DSA-65 + Ed25519) consensus document rather than trusting any peer directly. It ships as one binary (`zero`) that runs every role — Client, Guard, Mix, Exit, and (for development/testing) the directory-authority processes.

It also includes: a decentralized `.zero` DNS namespace over a Kademlia DHT, a hidden-service protocol with guard-discovery mitigations (vanguards), three configurable privacy levels with traffic shaping and cover traffic, pluggable link-layer transports for censorship resistance, and a non-revenue-bearing Guard-payment prototype (B′). See §3-§9 below for the current, verified status of each.

## 2. Current Architecture at a Glance

### Node Roles

| Role | Position | What it sees | Long-term identity | Status |
|---|---|---|---|---|
| Client | — | Own traffic, the path it built | No | Production |
| Guard | Hop 1 | Client's real IP (by design) | Yes | Production |
| Mix | Intermediate | Onion-encrypted cells only | Yes | Production |
| Exit | Last hop | Destination + plaintext (never client identity, by design) | Yes | Production |
| Admin DA | Authority | Submitted relay descriptors | Dev fixture | **DEV/TEST only** |
| Trust Anchor | Authority | Aggregated candidate consensus | Dev fixture | **DEV/TEST only** |

Full detail: [`zero_features/NODE_ROLES.md`](./zero_features/NODE_ROLES.md).

**Correction (2026-09-02)**: this section previously stated that relay-mediated circuit extension was not implemented. That was wrong — verified against current source, `EXTEND`/`EXTENDED` dispatch is implemented (commit `cd3ffaf`): the client dials only its Guard directly, and each relay resolves and dials the next hop itself from its own verified consensus, confirmed by a live 16/16-check re-run of the real multi-process test suite `tests/adr0028_extend_fail_closed_tests.rs`. A separate, narrower gap was found in the same re-verification: at privacy level L3, the NAT hole-punching step used to send UDP packets from the client's own socket directly to every hop, not just the Guard. **This has since been fixed**: the punch target list is now scoped to the Guard only, verified by real-socket tests and a real 4-hop multi-process L3 traffic test. See [`zero_features/06-circuit-construction-and-extend.md`](./zero_features/06-circuit-construction-and-extend.md) and [`zero_features/SECURITY_MODEL.md`](./zero_features/SECURITY_MODEL.md).

### Privacy Levels

| Level | Hops | Mixing | Cover traffic | Transport | Circuits |
|---|---|---|---|---|---|
| L1Direct | 2 (Guard→Exit) | off | off | Raw UDP | 1 |
| L2MultiHop | 3 | off | off | Obfs4-lite-style | 1 |
| L3SelectiveMix | 4 | Poisson, ≤50ms | 40ms interval | TLS 1.3 mimicry | 3 (multipath) |

Even the fastest profile (L1) is never a single hop — the architecture explicitly rejects 1-hop paths. A legacy `L4FullMix` profile was retired; the string/numeric spelling to select it is rejected by a dedicated test. Full detail: [`zero_features/15-privacy-levels-and-traffic-shaping.md`](./zero_features/15-privacy-levels-and-traffic-shaping.md).

### Cryptography

| Primitive | Algorithm | Purpose |
|---|---|---|
| Post-quantum KEM | ML-KEM-768 (FIPS 203) | Handshake key exchange |
| Post-quantum signature | ML-DSA-65 (FIPS 204) | Identity/descriptor/consensus signing (dual with Ed25519) |
| Classical KEX | X25519 | Handshake key exchange (hybrid with ML-KEM-768) |
| Classical signature | Ed25519 | Identity/descriptor/consensus signing (dual with ML-DSA-65) |
| Forward onion layer | Adiantum (XChaCha12 + AES-256) | Wide-block per-hop forward encryption |
| Backward onion layer | ChaCha20 (intermediate) + XChaCha20-Poly1305 (Exit boundary) | Return-traffic layering + integrity |
| Key derivation | HKDF (HMAC-SHA-512) | Handshake key schedule |
| Transcript/identity hashing | BLAKE2b | Transcript binding, fingerprints, MACs |
| Key-at-rest protection | Argon2id + XChaCha20-Poly1305 (Unix) / DPAPI (Windows) | Identity key encryption at rest |

Every V3 handshake is a hybrid post-quantum + classical exchange, unconditionally — there is no classical-only fallback path. Full detail: [`zero_features/03-post-quantum-cryptography.md`](./zero_features/03-post-quantum-cryptography.md), [`zero_features/04-v3-handshake-protocol.md`](./zero_features/04-v3-handshake-protocol.md).

### Wire Format (frozen)

| Constant | Value |
|---|---|
| Protocol version byte | `0x30` |
| Cell payload | 1280 B |
| Transport header | 16 B |
| Routing header | 24 B |
| Cell total | 1320 B |
| Inner MTU | 1220 B |

19 registered wire packet types, covering handshake (`CREATE`/`CREATED`, `EXTEND`/`EXTENDED`), data (`Data`, `Keepalive`, `Padding`, `Loop`), circuit lifecycle (`Destroy`, `KeyUpdate`), consensus (`ConsensusReq`/`ConsensusResp`), hidden services (`Intro`, `Rendezvous`), and the B′ payment prototype (`BPrimeIncrementClose`/`Ack`). Full detail: [`zero_features/05-wire-protocol-and-cells.md`](./zero_features/05-wire-protocol-and-cells.md).

## 3. Traffic Flow

Application traffic enters via a TUN device (whole-system capture) or a SOCKS5 proxy (`127.0.0.1:1080`), both of which converge on the same real onion-routed pipeline — there is no separate, weaker path for either. See the full stage-by-stage trace with an ASCII sequence diagram: [`zero_features/TRAFFIC_LIFECYCLE.md`](./zero_features/TRAFFIC_LIFECYCLE.md).

## 4. Directory, Consensus, and Authority

Relays publish dual-signed descriptors; clients fetch and verify a dual-signed consensus document before building any circuit — relay keys always come from that verified consensus, never from a handshake message. The consensus itself is produced today by a **dev/test-only** two-role harness ("PG-5": Admin DA + Trust Anchor), gated behind the `dev-fixtures` Cargo feature and explicitly not the production authority system. Production authority headcount, key custody, and rate-limit policy remain governance decisions, not settled by any code in this repository.

Full detail: [`zero_features/AUTHORITY_AND_CONSENSUS.md`](./zero_features/AUTHORITY_AND_CONSENSUS.md), [`zero_features/11-directory-and-relay-descriptors.md`](./zero_features/11-directory-and-relay-descriptors.md).

## 5. Payments (B′) and Accounting

Three distinct, non-overlapping systems exist under the "payments/economics" umbrella:

1. **B′ (PAY-001 Rev 2)** — a Guard-bound micropayment credit-increment prototype. **`PRODUCTION_SETTLEMENT_ENABLED = false`** is a compile-time constant; the entire feature is behind the non-default `payments_bprime` Cargo feature and disabled by default even when compiled in. No code anywhere in this repository can move real money.
2. **Local accounting/reputation** (`accounting.rs`, `reputation.rs`) — production-implemented local bandwidth-contribution and trust tracking, with no blockchain, token, or staking, and no settlement mechanism.
3. **Retired** — an earlier revenue-split/bilateral-receipt scheme (`economics.rs`, `proof_of_relay.rs`) and a separate anonymous-credential admission scheme (ADR 0015, code since deleted) have both been superseded, primarily by B′ and the V3 handshake's own identity authentication respectively.

Full detail, including the exact production-safety gates: [`zero_features/PAYMENTS.md`](./zero_features/PAYMENTS.md), [`zero_features/BPRIME_PAYMENTS.md`](./zero_features/BPRIME_PAYMENTS.md).

## 6. Persistence and Recovery

Identity, reputation, accounting, admission config, and hidden-service keys can all be archived in one step (`zero backup`), optionally password-encrypted, and restored with post-restore validation (`zero recover`). Full detail: [`zero_features/27-persistence-backup-and-recovery.md`](./zero_features/27-persistence-backup-and-recovery.md).

## 7. Testing and Validation Status

This codebase has extensive automated test coverage, including live-wire tests that drive real UDP sockets against the actual production dispatch code (not mocks) for the B′ payment protocol, and a real multi-process testnet validation history for V3 circuit building. Coverage is notably weaker in a few specific, documented places — most importantly, the ZDIL telemetry subsystem's aggregation/signing/canary-rollback layers have zero unit tests, and CLAUDE.md's own mandated onion-routing proof (">99% of bytes differ across two consecutive links of one circuit") has no test implementing that exact methodology, though the underlying cryptographic properties are verified by other means.

Every claim of "tested" anywhere in [`zero_features/`](./zero_features/) names the specific test function(s) it's based on — this documentation set does not assert test coverage without citing it. See [`zero_features/DOCUMENTATION_AUDIT.md`](./zero_features/DOCUMENTATION_AUDIT.md) for the full audit trail.

## 8. Production vs. DEV/TEST Status Summary

| Status | Scope |
|---|---|
| **Production implemented** | Core protocol: crypto, handshake, wire format, onion routing, mixing, replay protection, directory/descriptors, guard/path selection, privacy levels, transport adaptation, NAT/MTU, TUN/SOCKS5 ingress, DNS/`.zero`, hidden services, vanguards, local accounting/reputation, persistence, release signing, admission control, operational monitoring |
| **DEV/TEST only** | The entire PG-5 directory-authority harness (`dev-fixtures` feature) |
| **DEV/TEST prototype, disabled by default** | B′ payments (`payments_bprime` feature) |
| **Implemented but not wired into any live path** | ZDIL telemetry/bounded-tuning subsystem |
| **Implemented and dispatched** | Relay-mediated EXTEND/EXTENDED (client dials only the Guard, including the L3 NAT-punch step) |

Full detail and the complete feature-by-feature breakdown: [`zero_features/README.md`](./zero_features/README.md).

## 9. Feature Documentation

**[`zero_features/`](./zero_features/)** is the canonical, engineering-level documentation for every implemented feature — what it is, why it exists, where it sits in the traffic lifecycle, what cryptography it uses, what tests prove it works, and its exact production status. Start at **[`zero_features/README.md`](./zero_features/README.md)**.

---

## 10. Build Instructions

### Prerequisites

- Rust 2021 edition (stable toolchain)
- Linux: kernel TUN/TAP support (for VPN mode; not needed for relay-only `zero node`)
- Windows: `wintun.dll` in PATH or working directory

### Build

```bash
cargo build --release
# Linux/macOS binary: target/release/zero
# Windows binary:     target/release/zero.exe
```

Optional Cargo features:
- `--features dev-fixtures` — enables the dev/test PG-5 directory-authority harness (`admin-da`, `trust-anchor`, `dev-consensus-service`, `node submit-descriptor` CLI subcommands). Never enable this for a production build.
- `--features payments_bprime` — compiles in the B′ payment prototype. Disabled by default; still runtime-disabled (`BPrimeConfig::enabled = false`) unless further configured.

### Run Tests

```bash
cargo test --lib                                    # library-crate tests
cargo test --bin zero                                # binary-crate tests (node_loop, daemon, socks5, etc.)
cargo test --features payments_bprime --bin zero     # includes B' live-wire tests
```

## 11. Running the Client

### Daemon Mode (requires root / TUN access)

```bash
sudo zero daemon                      # start daemon with local test nodes
sudo zero daemon --no-local-nodes     # start daemon using external relay nodes only
zero daemon --status                  # print connection status
zero daemon --connect 2               # connect at L2 (multi-hop)
zero daemon --connect 3               # connect at L3 (selective mix, default)
zero daemon --disconnect              # disconnect
```

### Demo Mode (no root, no TUN required)

```bash
zero demo 2       # local in-process demo at L2
zero demo 3       # local in-process demo at L3
zero sphinx 3     # legacy packet-format self-test + network demo
```

### Client Endpoints Once Connected

| Service | Address |
|---|---|
| SOCKS5 proxy | `127.0.0.1:1080` |
| DoH DNS proxy | `127.0.0.1:5354` |
| TUN interface | `zp0` (Linux/macOS) / wintun adapter (Windows) |

### Environment Variables

| Variable | Purpose |
|---|---|
| `ZERO_KEY_PASSPHRASE` | Unix: Argon2id passphrase for identity key protection at rest. **If unset, keys are stored in plaintext with a warning** — set this for any real deployment. |
| `ZERO_BACKUP_PASSWORD` | Backup archive encryption password |
| `ZERO_BPRIME_DEV_TEST` | The only way a live daemon process can enable the B′ prototype (requires `--features payments_bprime` too) |
| `ZERO_DEV_DIRAUTH` | Opt-in dev-fixture trust roots for the client (requires `--features dev-fixtures`) |

## 12. CLI Reference

All subcommands are dispatched from `src/main.rs`. Full descriptions and source citations: [`zero_features/01-core-architecture-and-cli.md`](./zero_features/01-core-architecture-and-cli.md).

| Category | Commands |
|---|---|
| Node lifecycle | `node install`, `node upgrade`, `node register`, `node submit-descriptor` (dev-fixtures), `node <addr>` |
| Client | `daemon`, `vpn`, `demo`, `client`, `sphinx`, `transport` |
| Authority (dev-fixtures only) | `admin-da keygen\|start`, `trust-anchor keygen\|run-once\|start\|partial-sign\|merge-once\|merge-start`, `dev-consensus-service` |
| Hidden services | `service start\|stop\|list` |
| DNS | `dns register\|lookup\|remove` |
| Directory | `directory status\|publish\|lookup` |
| Reputation / Accounting | `reputation status\|top\|reset`, `accounting status\|usage\|earnings\|top\|export` |
| Admission | `admission add\|remove\|list` |
| Operations | `doctor`, `metrics [serve]`, `monitor`, `ops validate`, `network validate\|metrics\|status`, `validate alpha` |
| Backup/Recovery | `backup`, `restore`, `recover` |
| Release | `release keygen\|sign\|configure\|verify\|check\|channel\|status` |

## 13. Known Limitations

This section states, plainly, what does not yet work as the architecture intends:

1. **Fixed (2026-09-02): a narrower gap at privacy level L3 where NAT hole-punching exposed the client's real IP to every hop.** Relay-mediated EXTEND/EXTENDED dispatch itself is implemented and correctly isolates the client's IP to the Guard on the handshake path. `daemon.rs::build_one_circuit_v3`'s NAT-punch step used to send UDP packets from the client's own socket directly to every hop in the path (not just the Guard); this has been fixed so the punch target list is the Guard only, verified by real-socket tests and a real 4-hop multi-process L3 traffic test. See [`zero_features/06-circuit-construction-and-extend.md`](./zero_features/06-circuit-construction-and-extend.md).
2. **No production directory-authority deployment path exists.** The PG-5 harness is dev/test-only; there is no in-repo network channel from a relay's descriptor to a production authority.
3. **ZDIL is dormant.** Implemented and unit-tested for its data/privacy layers, but not called from any live code path, and its one designed integration point (the consensus document's Merkle knowledge root) is never populated.
4. **B′ is a non-revenue-bearing prototype.** All ten of its design parameters remain undecided production values; no settlement integration exists.
5. Two unreconciled hidden-service address formats exist in the source (`hidden_service.rs`'s live Ed25519-only scheme vs. an unused, standalone dual-key scheme in `hs_v3.rs`) — see [`zero_features/21-hidden-services.md`](./zero_features/21-hidden-services.md).
6. A documented discrepancy exists between two migration documents on whether `accounting.rs` or `economics.rs`/`proof_of_relay.rs` is the "active" bandwidth-tracking system — ADR 0017's more recent status update (retiring the latter two, keeping `accounting.rs` active) is authoritative; see [`zero_features/DOCUMENTATION_AUDIT.md`](./zero_features/DOCUMENTATION_AUDIT.md).

For the full, per-feature limitations list, see each document under [`zero_features/`](./zero_features/).

## 14. Historical Development Notes

This repository has gone through multiple architecture generations. An earlier iteration (referred to in prior development history as the "Sphinx v1/v2" design, using a fixed 1600-byte Sphinx packet format in `sphinx.rs`/`pq_sphinx.rs`, a monolithic `node.rs`, and separate `mixnet.rs`/`relay.rs`/`router.rs` modules) was followed by the current V3 design described throughout this document (`wire_cell.rs`'s 1320-byte cells, `handshake_engine.rs`'s hybrid handshake, `node_loop.rs`'s relay loop). `pq_sphinx.rs`, `node.rs`, `mixnet.rs`, `relay.rs`, and `router.rs` do not exist in the current source tree. **`sphinx.rs` does, however, and should not be assumed retired** — it is still called from the live relay and client paths (`node_loop.rs`, `daemon.rs`, `client.rs`, `hs_relay.rs`, `forwarder.rs`). Historical release notes, security-finding closure logs, and the earlier test-file inventory from that generation are not reproduced here for the files that are gone, since they describe code that no longer exists in this form — consult git history if that historical detail is needed. The ADRs under `document/decisions/` remain the authoritative, append-only record of *why* specific decisions were made across both generations and are preserved unchanged.

---

*Zero Protocol is pre-alpha software (v0.1.0-alpha.1). Do not use for production or high-stakes scenarios.*
*For detailed, source-cited engineering documentation, see [`zero_features/README.md`](./zero_features/README.md).*
