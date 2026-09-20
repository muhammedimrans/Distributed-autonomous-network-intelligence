# PRD — Zero Protocol

Inferred from source code, `README.md`, `document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md`,
`spec/`, and the 34 ADRs in `document/decisions/`. Derived at commit `6b715ef`.

---

## 1. What this system is

Zero Protocol V3 is a **post-quantum, multi-hop anonymity network implemented in Rust**,
shipped as a single binary (`zero`) that runs every network role.

From `README.md` §1 (verbatim):

> Zero Protocol V3 is a post-quantum, multi-hop anonymity network implemented in Rust.
> A client builds a circuit through Guard, Mix, and Exit relays using a hybrid
> X25519 + ML-KEM-768 handshake per hop, routes traffic through per-hop
> Adiantum/ChaCha20 onion encryption layers, and sources all relay identity from a
> dual-signed (ML-DSA-65 + Ed25519) consensus document rather than trusting any peer
> directly.

Package identity: `zero_protocol` v`0.1.0-alpha.1`, Rust edition 2021 (`Cargo.toml:1-4`).
Binary target: `zero` (`Cargo.toml:6-8`).

## 2. The problem it solves

Conventional anonymity networks face two pressures this system is built to answer:

1. **Harvest-now-decrypt-later.** Classical X25519-only circuit handshakes are
   recorded today and broken later by a cryptanalytically-relevant quantum computer.
   Zero Protocol derives every circuit's session keys from a **hybrid** X25519 +
   ML-KEM-768 exchange (`src/handshake_engine.rs`, `src/crypto.rs` `pq_encapsulate`/
   `pq_decapsulate`), so recorded traffic is not retroactively decryptable by breaking
   the classical half alone.

2. **Trusting peers for identity.** Reading a relay's public key off the wire and then
   verifying against that same key verifies nothing. All relay identity is sourced from
   a **dual-signed consensus document** (ML-DSA-65 + Ed25519, k-of-n threshold) verified
   client-side in `src/dirauth/verify.rs` (`verify_consensus_raw`,
   `count_dual_valid_authorities`). `CLAUDE.md` § "Relay key handling" makes this
   normative.

## 3. Who it is for

| User | What they run | Evidence |
|---|---|---|
| End user seeking network anonymity | `zero daemon` / `zero vpn` (TUN + SOCKS5) | `src/daemon.rs`, `src/socks5.rs`, `src/tun.rs` |
| Relay operator | `zero node` as Guard / Mix / Exit | `src/node_loop.rs`, `zero node install` (`src/main.rs`) |
| Directory-authority operator | Admin DA, Trust Anchor, merger processes | `src/dirauth/`, `authority-live` feature (`Cargo.toml:35-44`) |
| Hidden-service publisher | `.zero` namespace + onion-style services | `src/hidden_service.rs`, `src/hs_*` (11 modules) |

## 4. Capability surface

Per `README.md` §1 and confirmed against source:

- Multi-hop circuits at three privacy levels (`src/privacy.rs`, ADR 0002 in `version2/adr/`)
- Post-quantum hybrid handshake per hop (`src/handshake_engine.rs`)
- Per-hop onion encryption: Adiantum (XChaCha12 + AES-256) forward, ChaCha20 +
  XChaCha20-Poly1305 backward (`src/onion_fwd.rs`, `src/onion_bwd.rs`)
- Dual-signed consensus / directory authority stack (`src/dirauth/`, ADRs 0005–0011, 0029–0034)
- Decentralised `.zero` DNS over a Kademlia DHT (`src/dht.rs` 1,050 LoC, `src/zero_dns.rs` 1,607 LoC)
- Hidden services with vanguard guard-discovery mitigation (`src/hs_vanguard.rs`)
- Pluggable link transports for censorship resistance (`src/transport.rs`, `src/tls_transport.rs`, `src/quic_transport.rs`)
- Guard-payment prototype "B′" — **non-revenue-bearing** (`src/payments_bprime/`, ADR 0027)

## 5. Frozen design constants

From `CLAUDE.md` § "Wire constants — frozen, do not change". These are not tunables;
`CLAUDE.md` states "Anything computing a size other than these is a bug, not a variation."

| Constant | Value |
|---|---|
| Cell payload | 1280 B |
| Transport header | 16 B |
| Routing header | 24 B |
| Cell total | 1320 B |
| Max on wire (IPv6) | 1368 B |
| Inner MTU | 1220 B |
| Protocol version byte | `0x30` |

Enforced in code at `src/wire_cell.rs` (`PROTOCOL_VERSION`, `CELL_TOTAL_LEN`).

---

## 6. NON-GOALS

Each item below is derived from something the repository explicitly removed, rejected,
gated off, or deferred — not from inference.

### 6.1 Production readiness — explicitly not claimed

`README.md:3` states verbatim: **"Status: pre-alpha v0.1.0-alpha.1 — NOT ready for
production use."** `Cargo.toml:3` version is `0.1.0-alpha.1`. This pack does not treat
any component as production-grade regardless of individual module maturity.

### 6.2 Revenue-bearing payments — explicitly not authorised

`Cargo.toml:28-34` states the `payments_bprime` feature is a
"Non-revenue-bearing prototype only" and that "production payment/settlement
implementation is **NOT AUTHORIZED**, and this feature's absence from `default` is part
of how that is enforced at build time, not just at runtime." The feature is off by
default (`Cargo.toml:24`, `default = []`).

### 6.3 Per-packet Sphinx mixnet — deferred to a future major version

`document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md:1298` lists
"Per-packet Sphinx mixnet | New data plane" under **v4**, not V3. Line 968 of the same
document states genuine mixnet properties "are a v4 change, not a parameter".
Decision D-04 (line 35) removed per-packet KEM from the data plane entirely:
"KEM belongs in circuit setup only."

### 6.4 Dev-fixture authorities in production

`Cargo.toml:25-27` marks `dev-fixtures` as a feature that "Must NEVER be a default
feature — F-019". It gates `TrustedAuthoritySet::dev_fixture` and the `ZERO_DEV_DIRAUTH=1`
opt-in. `Cargo.toml:41-43` further states `authority-live` "must never be combined with
`dev-fixtures` in a deployed binary". `README.md` §2 marks Admin DA and Trust Anchor
roles as **"DEV/TEST only"**.

### 6.5 Identifying data in logs, metrics, or telemetry

`CLAUDE.md` § "Forbidden in logs, metrics, and telemetry" bans: client IPs in any form
including hashed or truncated, destination addresses or ports, payload bytes, circuit
IDs, session keys, per-packet timestamps, credential tokens, and per-circuit byte counts.
This is CI-enforced by `scripts/check_privacy_log_fields.sh` (the "Privacy Log Field
Scan" job). `CLAUDE.md` states adding one "is a build failure, not a review comment."

### 6.6 Long-lived dual code paths

`CLAUDE.md` rule 5: "Delete the path you replaced. No long-lived dual paths. A fast path
that skips a security property is the defect class that produced TCP-bypasses-Sphinx."
Note this is currently a goal the repository does not fully meet — see
[TASKS.md](./TASKS.md) and [MEMORY.md](./MEMORY.md).

### 6.7 Removed / retired components

| Component | Evidence |
|---|---|
| `pq_sphinx.rs` (PQ-Sphinx v2 packet prototype) | Absent from `src/`; `README.md` names it among files that "no longer exist" |
| `node.rs`, `mixnet.rs`, `relay.rs`, `router.rs` (monolithic V2 layout) | Absent from `src/`; named in `README.md` as removed |
| Dead legacy support modules | Removed in commit `b2860aa` (2026-08-20), "refactor(cleanup): remove dead legacy support modules" |
| Strix security scan in CI | Removed in commit `ff14ab9` (2026-09-06), "Remove Strix security scan from CI" |
| Legacy payment primitives | Retirement recorded in commit `257cc7d` (2026-08-27) |
| `curve25519-dalek`, `rustls-pemfile` direct dependencies | Removed in commit `6b715ef` (2026-09-20) as unused; `rustls-pemfile` additionally carried RUSTSEC-2025-0134 |

### 6.8 Same-subnet relay paths — rejected by policy, temporarily overridden for testing

`CLAUDE.md` § "TEMPORARY V3 TEST OVERRIDE" documents that the live testnet's relays share
a `/16`, which `DiversityValidator`'s mandatory IPv4 `/16` isolation rule (ADR 0013 §2)
"correctly and deterministically rejects... This is intentional, working security policy,
not a bug." The `ZERO_V3_TEST_ALLOW_SAME_SUBNET=1` override exists only to unblock
testing and is marked **"NOT for production"**, to be deleted once relays are re-homed.

---

## 7. Success criteria the repository sets for itself

`CLAUDE.md` § "Test that proves the protocol works" defines the single acceptance test:

> Capture two consecutive links of one circuit. Payload bytes MUST differ in >99% of
> positions. If they match, onion routing is not implemented, regardless of what else passes.

**Status: UNKNOWN — needs human input.** No test asserting this >99% byte-difference
property was identified by name during derivation. Whether it exists under a different
name in the 128 `tests/*.rs` files was not exhaustively verified. See
[TEST_PLAN.md](./TEST_PLAN.md).
