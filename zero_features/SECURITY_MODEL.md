# Security Model

This document catalogs Zero Protocol V3's trust boundaries and states, for each, what's implemented, partially implemented, or still governance/future work.

## Trust Boundaries

### Client ↔ Network

The client trusts only the consensus document (verified via `TrustedAuthoritySet`, `~/.zero_protocol/dirauth_roots.toml`) as the source of relay identity. It never trusts a key presented directly by a peer during a handshake (`04-v3-handshake-protocol.md`). **Implemented.**

### Authentication Boundary (per-hop handshake)

Every hop's session keys are authenticated via the V3 handshake's transcript binding, with no downgrade path (`04-v3-handshake-protocol.md`). **Implemented**, fully fail-closed.

### Cryptographic Boundary (onion layers)

Each relay can decrypt only its own onion layer; the Exit's backward-path AEAD (`e2e` key) is the actual return-traffic integrity boundary, not the intermediate hops' malleable ChaCha20 layers (`07-onion-routing-and-layered-encryption.md`). **Implemented.**

### Node Boundary (hop isolation)

**Implemented, on both the handshake path and the NAT-punch path.** Relay-mediated `EXTEND`/`EXTENDED` dispatch is implemented (commit `cd3ffaf`, `daemon.rs:4727-4995`, `node_loop.rs:1935-2230`): the client dials only its Guard, and each relay resolves and dials the next hop itself from its own verified consensus. This is confirmed by a live re-run of `tests/adr0028_extend_fail_closed_tests.rs` (16/16 checks passing, real multi-process topology, 58.73s). A separate, narrower gap was found in the same re-verification: at privacy level L3, `daemon.rs::build_one_circuit_v3`'s NAT-punch call previously sent UDP packets from the client's own socket directly to every hop in the path, not just the Guard, exposing the client's real IP at the transport layer even though those packets were dropped unprocessed by the receiving relay. This has since been **fixed** (2026-09-02): the punch target list is now computed by `daemon::nat_punch_targets_v3`, which returns the Guard's address only, verified by real-socket unit tests (`daemon::nat_punch_scope_tests`) and a real 4-hop multi-process L3 test with live traffic (`tests/l3_nat_punch_real_traffic_test.rs`). See `06-circuit-construction-and-extend.md`, `PRIVACY_ARCHITECTURE.md`.

### Replay Boundary

Three purpose-built replay-prevention structures cover every sequence-numbered cell category (forward, backward-data, backward-EXTENDED); MAC verification always precedes replay-window consultation (`09-replay-protection.md`). **Implemented.**

### Circuit Boundary

Circuit IDs are drawn from a CSPRNG and must be unique per link; per-hop routing-table indirection means no relay needs full-path knowledge (`05`, `10`). **Implemented.**

### Consensus Boundary

Descriptors require dual (ML-DSA-65 + Ed25519) AND-logic signatures; the consensus document itself requires threshold-signed agreement from a Trust Anchor pool that independently re-derives the aggregation before signing (`11`, `13`, `AUTHORITY_AND_CONSENSUS.md`). **Implemented for the dev/test PG-5 harness; the production authority system's headcount, key custody, and rate-limit policy remain governance-gated** — not decided by any code in this repository.

### Payment Boundary (B′)

Bilateral signature verification, per-Guard credential unlinkability, idempotent retry, nullifier-based duplicate rejection at two independent layers, crash-safe redemption (`23`, `24`). **Implemented as a DEV/TEST, non-revenue-bearing prototype.** `PRODUCTION_SETTLEMENT_ENABLED = false` is a compile-time constant; see `PAYMENTS.md`.

### Failure Boundary

CLAUDE.md's rule "any failure is teardown plus zeroize" is upheld structurally across the handshake (`HandshakeError`'s doc comment), replay rejection (silent discard), and B′ acceptance (typed rejection statuses, never silent double-credit). **Implemented**, with one narrow exception noted below (key-at-rest plaintext fallback).

## Attacker Scenarios Supported by Tests

- **Active MITM presenting a substitute relay key during handshake**: fails `AuthTagMismatch` (`test_v3_handshake_transcript_mismatch_fails`, `test_client_rejects_bad_auth_tag`).
- **Low-order-point / degenerate X25519 input**: rejected (`test_relay_rejects_low_order_point`).
- **Replayed cell (same sequence number)**: rejected without corrupting reassembly state (`bounded_seq_no_anchor_distant_values_both_accepted`, `validate_rejects_replay`, and the B′-specific `r1_transport_replay_absorbed_close_still_completes_once`).
- **Malicious authority tampering with an aggregated consensus candidate**: caught by the Trust Anchor's independent re-derivation (`test_15_byte_mismatch_rejected_malicious_tampering`).
- **Forged signature under a legitimate `key_id`**: rejected (`forged_authority_keys_rejected_even_under_trusted_key_id`).
- **Tampered published consensus document**: rejected client-side (`test_32_tampered_published_document_rejected_by_client`).
- **Guard/Exit secretly under common control (family/subnet/AS/country collusion)**: path construction fails closed (`14-guard-selection-and-path-diversity.md`'s full test list).
- **B′ duplicate-nullifier resend (double-spend attempt)**: rejected without double credit (`n10_duplicate_nullifier_rejected_without_double_credit`, `test_double_spend_detected`, `test_cross_guard_redemption_impossible`).
- **B′ Guard restart used to bypass credential re-announcement**: fails closed, does not silently accept stale trust (`r3_guard_restart_does_not_silently_accept_stale_trust`).
- **Crash at any point during redemption**: every documented crash point has a tested, correct recovery path (`24-bprime-accounting-and-redemption.md`'s crash-test list).

## Implemented Protections

Post-quantum hybrid handshake, dual-signature identity/descriptors/consensus, onion routing with per-hop replay windows, guard persistence + 5-point path diversity, structural forbidden-telemetry enforcement (`obs.rs`), B′ bilateral-signature/nullifier/crash-safe accounting, Trust-Anchor independent re-derivation, equivocation detection (ADR 0006 "Part A"), relay-mediated EXTEND/EXTENDED hop isolation including the L3 NAT-punch path (`06`).

## Partially Implemented Protections

- **ADR 0009 bandwidth measurement** — schema implemented; `aggregate()` doesn't require a probe actually occurred.
- **ADR 0026 ZDIL threat-model defenses** — statistical/cryptographic defenses implemented and tested; network-level admission-gating and multi-observer cross-verification named in the ADR have no corresponding code (`26`).
- **Hidden-service vanguard selection** — implemented and wired (`22-vanguards.md`), but fails open (falls back to an ordinary Mix hop, not a hard error) when the L2/L3 candidate pool is too small, rather than fail-closed. Found during the 2026-09 final closure audit; not fixed in this pass (narrow, optional-feature scope — see `PRIVACY_ARCHITECTURE.md`).

## Governance Requirements (not decided by code)

- Production PG-5 authority headcount, key custody, rate-limit policy (`13`, `AUTHORITY_AND_CONSENSUS.md`).
- B′ production numeric parameters (P1-P10 thresholds), role-share economics (P5) (`24`).
- Whether/how `CAP_BPRIME` capability negotiation becomes mandatory (`23`).

## Future Work (explicitly out of current scope, per the ADRs themselves)

- ADR 0006 "Part B" — a public append-only transparency log for equivocation evidence (explicitly deferred to F-020).
- ADR 0011 probation/first-seen relay exclusion — design-only, no implementation.
- ADR 0023's Merkle-knowledge-root wiring into the consensus document (currently always `None`).

## One Narrow Fail-Open Exception

Identity key-at-rest protection (`02-node-installation-and-identity.md`) falls back to **plaintext storage with a visible warning** if `ZERO_KEY_PASSPHRASE` (Unix) is unset — the one place in this security model where the default behavior on missing configuration is a visible-but-permissive fallback rather than a hard stop. The same pattern applies to backup-archive encryption (`27-persistence-backup-and-recovery.md`) with `ZERO_BACKUP_PASSWORD`.

## Related Documents

`PRIVACY_ARCHITECTURE.md`, `NODE_ROLES.md`, `AUTHORITY_AND_CONSENSUS.md`, `PAYMENTS.md`, and every numbered feature document's own "Failure Behavior" and "Known Limitations" sections.
