# Zero Protocol Features

This directory is the canonical, feature-by-feature technical documentation for everything actually implemented in Zero Protocol V3. Every document here is derived from the current repository source, tests, ADRs, and configuration — not from an idealized or historical description of the architecture. Where the implementation falls short of, or diverges from, its own design documents, that gap is stated explicitly rather than smoothed over.

**Start here if you're new**: read `TRAFFIC_LIFECYCLE.md` for the end-to-end picture, then `NODE_ROLES.md` for who's who, then `PRIVACY_ARCHITECTURE.md` for how the pieces combine into a privacy model. The numbered documents below go deep on any one mechanism.

## Protocol Overview

Zero Protocol V3 is a post-quantum, multi-hop anonymity network: clients build circuits through Guard/Mix/Exit relays using a hybrid X25519+ML-KEM-768 handshake, route traffic through Adiantum/ChaCha20 onion layers, and source all relay identity from a dual-signed (ML-DSA-65+Ed25519), authority-produced consensus document rather than trusting peers directly. It ships as one binary (`zero`) that can run any role. See `01-core-architecture-and-cli.md`.

## Cross-Cutting Documents (read these first)

| Document | What it covers |
|---|---|
| [`TRAFFIC_LIFECYCLE.md`](./TRAFFIC_LIFECYCLE.md) | Application traffic from ingress to teardown, stage by stage, with a full ASCII sequence diagram |
| [`PRIVACY_ARCHITECTURE.md`](./PRIVACY_ARCHITECTURE.md) | How every privacy mechanism combines; what each hop/authority actually knows; what's NOT guaranteed |
| [`NODE_ROLES.md`](./NODE_ROLES.md) | Every implemented role (Client, Guard, Mix, Exit, Admin DA, Trust Anchor) — responsibilities, trust level, state, startup/shutdown |
| [`NODE_INSTALLATION_OPERATIONS_GUIDE.md`](./NODE_INSTALLATION_OPERATIONS_GUIDE.md) | Operator runbook: installing and running Guard/Mix/Exit relays and (dev/test only) Admin DA/Trust Anchor authorities, on Linux and Windows, from a compiled binary |
| [`SECURITY_MODEL.md`](./SECURITY_MODEL.md) | Trust boundaries, tested attacker scenarios, implemented vs. partial vs. governance-gated protections |
| [`PAYMENTS.md`](./PAYMENTS.md) | The full payments landscape — B′, local accounting, and what's retired — with the production-settlement gate stated plainly |
| [`BPRIME_PAYMENTS.md`](./BPRIME_PAYMENTS.md) | Complete B′ (PAY-001 Rev 2) reference, P1-P10 |
| [`AUTHORITY_AND_CONSENSUS.md`](./AUTHORITY_AND_CONSENSUS.md) | The PG-5 dev/test directory-authority system, in full, with governance-gap disclosure |
| [`DOCUMENTATION_AUDIT.md`](./DOCUMENTATION_AUDIT.md) | This documentation's own audit trail — what was checked, what discrepancies were found and how they were resolved |
| [`FINAL_V3_AUDIT_AND_CLOSURE.md`](./FINAL_V3_AUDIT_AND_CLOSURE.md) | The final repository-wide security/privacy closure audit — test matrix, component status, and the closure verdict |

## Feature Documents by Category

### Core Architecture
- [`01-core-architecture-and-cli.md`](./01-core-architecture-and-cli.md) — binary layout, module split, full CLI surface, Cargo features
- [`02-node-installation-and-identity.md`](./02-node-installation-and-identity.md) — `zero node install`, long-term identity, at-rest key protection

### Cryptography and Handshake
- [`03-post-quantum-cryptography.md`](./03-post-quantum-cryptography.md) — ML-KEM-768, ML-DSA-65, hybrid design rationale
- [`04-v3-handshake-protocol.md`](./04-v3-handshake-protocol.md) — CREATE/CREATED, transcript binding, session-key derivation, downgrade resistance

### Wire Protocol, Routing, and Mixing
- [`05-wire-protocol-and-cells.md`](./05-wire-protocol-and-cells.md) — the frozen 1320-byte cell, full packet-type registry
- [`06-circuit-construction-and-extend.md`](./06-circuit-construction-and-extend.md) — EXTEND/EXTENDED relay-mediated dispatch (implemented); documents the L3 NAT-punch IP-exposure gap **found and fixed**
- [`07-onion-routing-and-layered-encryption.md`](./07-onion-routing-and-layered-encryption.md) — per-hop Adiantum/ChaCha20 layering
- [`08-mixing-and-relay-forwarding.md`](./08-mixing-and-relay-forwarding.md) — Poisson-batching mix queue
- [`09-replay-protection.md`](./09-replay-protection.md) — three purpose-built anti-replay structures
- [`10-return-traffic-and-reply-path.md`](./10-return-traffic-and-reply-path.md) — backward onion path + classical `MSG_SPHINX_REPLY`

### Directory, Consensus, and Authority
- [`11-directory-and-relay-descriptors.md`](./11-directory-and-relay-descriptors.md)
- [`12-consensus-fetch-and-distribution.md`](./12-consensus-fetch-and-distribution.md)
- [`13-authoritative-nodes-and-pg5.md`](./13-authoritative-nodes-and-pg5.md)

### Privacy, Path Selection, and Transport
- [`14-guard-selection-and-path-diversity.md`](./14-guard-selection-and-path-diversity.md)
- [`15-privacy-levels-and-traffic-shaping.md`](./15-privacy-levels-and-traffic-shaping.md) — L1/L2/L3, mixing, cover traffic, TLS-mimicry morphing
- [`16-transport-adaptation-and-bridges.md`](./16-transport-adaptation-and-bridges.md) — RawUDP/Obfs/TLS1.3/QUIC transports, bridges
- [`17-nat-stun-and-mtu-handling.md`](./17-nat-stun-and-mtu-handling.md)

### Application Ingress
- [`18-application-ingress-and-tun.md`](./18-application-ingress-and-tun.md)
- [`19-socks5-and-tcp-udp-bridging.md`](./19-socks5-and-tcp-udp-bridging.md)
- [`20-dns-and-zero-domains.md`](./20-dns-and-zero-domains.md)

### Hidden Services
- [`21-hidden-services.md`](./21-hidden-services.md) — **documents two unreconciled addressing schemes**
- [`22-vanguards.md`](./22-vanguards.md) — guard-discovery-attack mitigation for hidden services

### Payments
- [`23-bprime-payments-protocol.md`](./23-bprime-payments-protocol.md)
- [`24-bprime-accounting-and-redemption.md`](./24-bprime-accounting-and-redemption.md)
- [`25-local-accounting-and-reputation.md`](./25-local-accounting-and-reputation.md) — non-B′, non-settlement

### Developer/Operational Features
- [`26-zdil-knowledge-and-telemetry.md`](./26-zdil-knowledge-and-telemetry.md) — **implemented but NOT wired into any live path**
- [`27-persistence-backup-and-recovery.md`](./27-persistence-backup-and-recovery.md)
- [`28-release-signing-and-upgrades.md`](./28-release-signing-and-upgrades.md)
- [`29-admission-control.md`](./29-admission-control.md)
- [`30-operational-monitoring-and-metrics.md`](./30-operational-monitoring-and-metrics.md)

## Production vs. DEV/TEST Status, At a Glance

| Status | Features |
|---|---|
| **Production implemented** | Core architecture/CLI, node identity, PQ crypto, V3 handshake, wire protocol, onion routing, mixing, replay protection, return-traffic path, relay descriptors, guard/path selection, privacy levels, transport adaptation, NAT/MTU handling, TUN/SOCKS5 ingress, DNS/.zero, hidden services, vanguards, local accounting/reputation, persistence/backup, release signing, admission control, operational monitoring |
| **DEV/TEST only, `dev-fixtures`-gated** | Admin DA, Trust Anchor, dev-consensus-service, descriptor-submission CLI (the entire PG-5 authority harness) |
| **DEV/TEST prototype, `payments_bprime`-gated, disabled by default** | B′ payments (all of P1-P10) |
| **Implemented, tested, but NOT integrated into any live path** | ZDIL (telemetry/bounded-tuning subsystem) |
| **Retired (code deleted)** | ADR 0015 anonymous-credential scheme |
| **Retired (code present, superseded)** | `economics.rs`, `proof_of_relay.rs` |
| **Implemented and dispatched** | Relay-mediated EXTEND/EXTENDED (client dials only the Guard; each relay dials the next hop itself) — see the L3 NAT-punch caveat below |
| **Designed, not implemented** | ADR 0011 probation/first-seen, ADR 0006 Part B transparency log, ADR 0023 Merkle-knowledge-root wiring |

## The Most Important Caveat in This Documentation Set

**Correction (2026-09-02): an earlier version of this section was wrong.** It stated that relay-mediated circuit extension was not implemented and that every hop of a circuit saw the client's real IP. That claim was based on ADR 0028's own "not yet implemented" framing at the ADR's own commit, without checking whether a later commit implemented it — one did, the same day (commit `cd3ffaf`). Relay-mediated `EXTEND`/`EXTENDED` dispatch **is implemented**: the client dials only its Guard directly (`daemon.rs::build_one_circuit_v3`, `daemon.rs:4727-4995`), and each relay resolves the next hop from its own verified consensus and dials it itself (`node_loop.rs:1935-2230`). This is confirmed by a live re-run of the real 16-check, real-multi-process test suite `tests/adr0028_extend_fail_closed_tests.rs` (16/16 passing, 58.73s).

**The real caveat that replaced it, since fixed**: at privacy level L3, `build_one_circuit_v3`'s NAT hole-punching step used to send raw UDP packets from the client's own socket directly to *every* hop in the path — Guard, Mix1, Mix2, and Exit alike — not just the Guard. As of 2026-09-02 this is fixed: `daemon::nat_punch_targets_v3` scopes the punch target list to the Guard's address only, verified by real-socket unit tests (`daemon::nat_punch_scope_tests`) and a real 4-hop multi-process L3 test with live traffic (`tests/l3_nat_punch_real_traffic_test.rs`). Full before/after detail in `06-circuit-construction-and-extend.md`, `PRIVACY_ARCHITECTURE.md`, `SECURITY_MODEL.md`, and `NODE_ROLES.md`.

## Test and Validation Status

Every numbered document's "Tests and Validation" section names the specific test functions that back its claims — this documentation set does not assert "tested" without naming what. Coverage is strong for cryptography, wire protocol, replay, B′ accounting/redemption, and PG-5 aggregation; notably weaker for ZDIL's aggregation/sync/canary/signing layers (zero unit tests found in those specific files) and for the CLAUDE.md-mandated ">99% byte difference across consecutive links" onion-routing proof (no test implements this exact methodology, though the underlying properties are tested by other means).

## How to Use This Documentation

Every claim in every document is expected to trace back to a specific `file.rs:line` reference, a named test, or a specific ADR — this is deliberate. If you're auditing a specific security or privacy property, start with `SECURITY_MODEL.md` or `PRIVACY_ARCHITECTURE.md`, then follow the references into the relevant numbered document, then into the cited source file. If you find a claim here that no longer matches the code, that's a documentation bug — file it the same way you would a code bug, and check `DOCUMENTATION_AUDIT.md` for the audit methodology used to produce this set.
