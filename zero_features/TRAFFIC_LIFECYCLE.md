# Traffic Lifecycle

This document traces one piece of application traffic from the moment it's generated to the moment a response is delivered back, citing the exact mechanism at each stage. It complements the per-feature documents under `zero_features/` — read this for the end-to-end picture, read the numbered docs for depth on any one stage.

**A note on accuracy before the diagram**: this lifecycle describes what the code actually does today, including a significant, explicitly-documented gap — relay-mediated `EXTEND` dispatch is not implemented (see `06-circuit-construction-and-extend.md`), so the client dials every hop directly rather than each hop being reached only by the previous hop relaying the handshake. This diagram reflects that reality, not the aspirational design.

---

## Stage-by-Stage Trace

### 1. Application generates traffic

An application on the client machine sends normal IP traffic (or makes a request through the SOCKS5 proxy).

- **Node**: Client.
- **Mechanism**: OS routing to the TUN device `zp0` (`18-application-ingress-and-tun.md`), or a SOCKS5 CONNECT to `127.0.0.1:1080` (`19-socks5-and-tcp-udp-bridging.md`).
- **State created**: none yet.
- **State consumed**: none yet.

### 2. Client ingress capture / SOCKS5 synthesis

- **Node**: Client.
- **Message/data**: raw IP packet (TUN) or synthesized SYN via `ip_pkt::build_tcp_segment` with a port in `[55000,58999)` (SOCKS5).
- **Cryptographic operation**: none yet — still plaintext.
- **Privacy protection**: TUN's `is_ip_packet` filter drops non-IP frames; SOCKS5's synthetic-port allocation keeps its flows disjoint from real TUN traffic.
- **State created**: `V3SocksFlowTable` entry (SOCKS5 only).
- **Failure conditions**: malformed/non-IP packet dropped; SOCKS5 port exhaustion refuses the new flow.

### 3. Circuit selection (Guard set + path diversity)

- **Node**: Client.
- **Mechanism**: `guard.rs`'s persistent guard set (Primary/Warm) supplies hop 1; `path_selection.rs`'s 5-point diversity check and Guard–Exit country/AS isolation check select the remaining hops for the chosen `PrivacyLevel`.
- **Cryptographic operation**: none — this stage consumes already-verified consensus data.
- **Privacy protection**: guard persistence (bounded entry-point exposure over time), 5-point diversity (no two hops secretly related), fail-closed on an under-diverse pool.
- **State consumed**: the verified consensus document (`11-directory-and-relay-descriptors.md`), the persisted guard set.
- **Failure conditions**: `EmptyPool`/`DiversityExhaustion`/`GuardExitCountryCollusion`/`ClientAsnCollusion` — hard failure, no relaxed fallback.

### 4. Guard connection (hop 1 handshake)

- **Node**: Client → Guard.
- **Message/data**: `CREATE` (0x01) → `CREATED` (0x81).
- **Cryptographic operation**: X25519 + ML-KEM-768 hybrid key exchange, transcript binding (`TH`), `V3SessionKeys` derivation (`03`, `04`).
- **Privacy protection**: relay key sourced only from the verified consensus, never the wire; downgrade-resistant (no fallback suite exists).
- **State created**: `V3RelaySession` at the Guard for this `cid`; ephemeral keys at the client.
- **Failure conditions**: `AuthTagMismatch` (any parameter mismatch, malformed cell) — fails closed, no response, ephemeral key material zeroized.

### 5. Hop extension (as currently implemented: direct dial, not relayed)

- **Node**: Client → Mix(es) → Exit, each dialed directly by the client's own socket.
- **Message/data**: `CREATE`/`CREATED` again, per hop — **not** `EXTEND`/`EXTENDED` (the wire types exist but relay-mediated dispatch doesn't; see `06-circuit-construction-and-extend.md`).
- **Cryptographic operation**: identical per-hop handshake as stage 4, repeated for each hop.
- **Privacy protection**: **currently incomplete** — every hop sees the client's real IP today, not just the Guard. This is the single most significant documented gap in the current implementation.
- **State created**: a `V3RelaySession` at every hop.
- **Failure conditions**: same as stage 4, per hop; a failure at any hop fails the whole circuit build (no partial-circuit fallback under `require_v3`).

### 6. Mix routing

- **Node**: any intermediate hop.
- **Message/data**: `Data` (0x03) cells.
- **Cryptographic operation**: one Adiantum onion-layer peel per hop (forward), `V3SessionKeys.fwd`.
- **Privacy protection**: hop isolation (can't recover the Exit's payload); at L3, Poisson-delay mixing + shuffle before forwarding (`08-mixing-and-relay-forwarding.md`).
- **State consumed**: the hop's `V3RelaySession`, its replay window.
- **Failure conditions**: replay-window rejection (silent discard), bad header MAC (silent discard).

### 7. Exit interaction

- **Node**: Exit.
- **Message/data**: fully onion-peeled plaintext IP packet.
- **Cryptographic operation**: `recover_exit_payload`/`verify_payload` (redundancy-header check).
- **Privacy protection**: `ExitPolicy` blocks SSRF/BitTorrent/SMTP/low-port destinations before any real connection is made; the Exit never learns the client's identity (by design — subject to the stage-5 caveat above).
- **State created**: `V3TcpFlow` (CID-scoped, bounded by `MAX_V3_TCP_FLOWS`), or a real UDP socket for UDP flows.
- **Failure conditions**: policy-blocked destination → connection refused, real RST sent back through V3; connect timeout → real RST.

### 8. Forward application traffic (steady state)

- **Node**: Client → Guard → Mix(es) → Exit, repeating per packet.
- **Message/data**: `Data` cells, one onion layer peeled per hop.
- **Cryptographic operation**: Adiantum peel per hop (`07-onion-routing-and-layered-encryption.md`).
- **Privacy protection**: uniform cell size (`05-wire-protocol-and-cells.md`), rate-ladder padding (`15-privacy-levels-and-traffic-shaping.md`), mixing at L3 (`08`).
- **State consumed/updated**: replay windows advance; `bwd_sequence` counters track backward-direction state per circuit.

### 9. Return application traffic

- **Node**: Exit → Mix(es) → Guard → Client.
- **Message/data**: `Data` cells (backward), sealed by the Exit with an `e2e` XChaCha20-Poly1305 AEAD, malleable ChaCha20 XOR at intermediate hops (`10-return-traffic-and-reply-path.md`).
- **Cryptographic operation**: `exit_seal` → `apply_relay_backward_layer` (per hop) → `client_peel_and_open_return_cell`.
- **Privacy protection**: integrity boundary at the Exit's AEAD; per-hop `cid` rewriting means no relay needs full-path knowledge to route the reply.
- **State consumed**: `BackwardReassembler` if the response spans multiple segments (bounded: ≤8 segments, 5s timeout).
- **Failure conditions**: tampered AEAD ciphertext fails to open — no plaintext ever produced from tampered data.

### 10. Client dispatch: SOCKS5 vs. TUN

- **Node**: Client.
- **Mechanism**: `V3SocksFlowTable::try_deliver_backward_packet` checks the destination port against the reserved synthetic range; if not a match, falls through to real TUN injection (`19-socks5-and-tcp-udp-bridging.md`).
- **Privacy protection**: no cross-contamination between the two ingress paths.

### 11. Replay protection (throughout stages 4-9)

- Every cell at every hop passes `verify_header_mac` (before) and a replay-window check (after) — `09-replay-protection.md`. Structural ordering is tested and enforced.

### 12. Authentication checks (throughout stages 4-9)

- Per-hop `header_mac` (transport authentication, `05`); per-hop handshake `auth_tag` (session establishment, `04`); B′ bilateral signature check if payments are active (`23`).

### 13. Privacy transformations (throughout)

- Onion layering (`07`), mixing/cover traffic at L3 (`08`, `15`), transport-layer obfuscation/TLS-mimicry (`16`).

### 14. Teardown

- **Node**: Client (initiates), propagates to relays.
- **Message/data**: `Destroy` (0x05).
- **State consumed**: `V3RelaySession`s at every hop are dropped; ephemeral/session keys zeroized (per `V3SessionKeys`'s `ZeroizeOnDrop`, `03-post-quantum-cryptography.md`).

### 15. Failure paths

- Handshake failure at any hop: fail closed, teardown, zeroize, no distinguishable response (`04`).
- Replay/MAC failure: silent discard, no response (`09`).
- Exit-policy violation: connection refused, real RST (`07`, exit-hardening ADR 0016).
- Guard/path unreachable: `require_v3` skips the rebuild cycle rather than downgrading (`04`); otherwise health-monitor-triggered rebuild (see stage 16).

### 16. Recovery / rebuild paths

- **Node**: Client's health monitor.
- **Mechanism**: on detecting a failed circuit, triggers a rebuild — a fresh guard-set-consistent path selection and fresh per-hop handshakes. If B′ payments are active, `ClientBridge::on_circuit_rebuilt` re-derives (deterministically, same value) the per-Guard credential and marks it unconfirmed so the next CLOSE on the new circuit re-announces it (`23-bprime-payments-protocol.md`).
- **State created**: new `V3RelaySession`s; old ones torn down.

### 17. Payment / B′ interactions (only if `payments_bprime` compiled in and `BPrimeConfig.enabled`)

- **Node**: Client ↔ Guard (only — B′ is a Guard-bound mechanism; Mix/Exit are not parties to it).
- **Message/data**: `BPRIME_INCREMENT_CLOSE` (0x10) / `BPRIME_INCREMENT_ACK` (0x11), riding the same authenticated hop-0 session forward Data cells use.
- **Trigger**: the client's P2 hybrid time-or-byte threshold firing on the forward-cell stream to that Guard (see stage 8).
- **Privacy protection**: per-Guard-derived credential (never one session-wide credential across a client's simultaneous circuits — relevant at L3's 3-circuit model).
- **Failure conditions**: see `23-bprime-payments-protocol.md`'s full status-code table — every rejection is explicit and typed, never a silent drop for a structurally complete message.

---

## ASCII Sequence Diagram

```
Application         Client              Guard          Mix-1/Mix-2         Exit           Destination
     |                 |                   |                 |                |                 |
     | IP traffic      |                   |                 |                |                 |
     |---------------->|                   |                 |                |                 |
     |                 | guard-set + path  |                 |                |                 |
     |                 | diversity select  |                 |                |                 |
     |                 |                   |                 |                |                 |
     |                 |---- CREATE ------>|                 |                |                 |
     |                 |<--- CREATED ------|                 |                |                 |
     |                 |                   |                 |                |                 |
     |                 |---- CREATE (direct dial, see gap note) ------------->|                 |
     |                 |<--- CREATED --------------------------------------- |                 |
     |                 |                   |                 |                |                 |
     |                 |---- CREATE (direct dial) ----------------------------------------->|   |
     |                 |<--- CREATED ----------------------------------------------------------|
     |                 |                   |                 |                |                 |
     |                 |== Data (onion-layered, one peel per hop) ==========>|                 |
     |                 |                   | [mix delay+shuffle at L3]        |                 |
     |                 |                   |                 |                | ExitPolicy check|
     |                 |                   |                 |                |---------------->|
     |                 |                   |                 |                |<----------------|
     |                 |<= Data (backward, ChaCha20 XOR per hop, e2e AEAD at Exit) ============|
     |                 | try_deliver_backward_packet()        |                |                 |
     |                 | (SOCKS5 synthetic port? or real TUN) |                |                 |
     |<----------------|                   |                 |                |                 |
     |                 |                   |                 |                |                 |
     |                 |== (if B' enabled) BPRIME_INCREMENT_CLOSE ==========>|                 |
     |                 |<= BPRIME_INCREMENT_ACK =============================|                 |
     |                 |                   |                 |                |                 |
     |                 |---- Destroy ----->|---- Destroy --->|---- Destroy -->|                 |
     |                 |   (teardown, zeroize all V3SessionKeys)              |                 |
```
