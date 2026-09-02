# Hidden Services

## What It Is

A mechanism letting a service be reachable via a `.zero` address without revealing its network location — modeled on the introduction-point/rendezvous-point pattern: a service publishes introduction points via the DHT, a client contacts an introduction point to request a meeting, and both sides connect through a separately-chosen rendezvous point neither party's real address is exposed to.

**Important accuracy note**: two distinct, unreconciled addressing schemes exist in the codebase. `hidden_service.rs`'s own scheme (`HsIdentity::onion_address`) derives a 20-hex-character address from a 10-byte BLAKE2b digest of an Ed25519 key alone. A separate `hs_v3.rs` module defines a 67-byte, base32-encoded `HsAddressV3` combining an ML-DSA-65 pubkey hash *and* an Ed25519 pubkey with a checksum — but this type is standalone, with no call site wiring it into `hidden_service.rs`, `hs_listener.rs`, or `hs_client.rs`. Additionally, the ADR describing this address format (0016) states the checksum uses "BLAKE2b-16," while the actual code uses SHA-256 — a documented discrepancy between the ADR text and the shipped implementation. Readers should treat `hidden_service.rs`'s Ed25519-only scheme as the one actually driving live hidden-service addresses today.

## Why Zero Protocol Uses It

Hidden services let a server operator publish a reachable identity without exposing the server's real IP address, and let a client reach that server without either party learning the other's location — the introduction/rendezvous split exists specifically so that neither the introduction point nor the rendezvous point alone can link client and service.

## Why It Matters for Privacy

Without an introduction/rendezvous split, a client connecting "directly" to a hidden service (even through onion-routed hops) would require the service to accept an inbound connection at some point identifiable as "the service's circuit" — the split ensures the point of first contact (introduction) and the point of actual data exchange (rendezvous) are different relays, chosen independently by each side, so no single relay ever sees both parties' full circuits.

## Advantages

- **Vanguards** (see `22-vanguards.md`) additionally fix the second and third hops of a service's intro/rendezvous circuits for days-to-weeks, specifically to prevent a guard-discovery attack via repeated circuit-correlation observation.
- Rate limiting at multiple points (introduction registration, `RENDEZVOUS_ESTABLISH` requests, per-source-circuit request pacing) bounds resource exhaustion attacks against the intro/rendezvous infrastructure itself.
- A replay window on INTRODUCE2 nonces (65,536 entries, FIFO) prevents a captured introduction request from being replayed to re-trigger service-side processing.

## Where It Is Used

Service (publishes descriptor, listens via `hs_listener.rs`), Client (`hs_client.rs`), any relay acting as an introduction point or rendezvous point (`hs_relay.rs`, `intro_point.rs`, `rendezvous.rs`).

## When It Is Used

Descriptor publication: when a service starts (`zero service start`). Introduction/rendezvous: at connection time, for every new client connection to the service.

## Protocol Flow

```
Service                Intro Point (IP)        Rendezvous Point (RP)         Client
  |                          |                         |                       |
  |-- IntroduceRegister ---->|                         |                       |
  |   (published via DHT descriptor)                   |                       |
  |                          |                         |                       |
  |                          |                         |<-- RENDEZVOUS_ESTABLISH
  |                          |                         |--- RENDEZVOUS_JOINED ->|
  |                          |<------ Introduce1 -------------------------------|
  |<------ Introduce2 -------|         (with rendezvous cookie)
  |
  |-------------------------------- Rendezvous1 -------->|  (over service's own circuit to RP)
  |                          |                         |--- Rendezvous2 ------->|
  |                          |                         |   RP splices the two circuits
  |<================= bidirectional application data, relayed through RP ===============>|
```

## Traffic Lifecycle

Control-plane for the introduction/rendezvous handshake itself; data-plane (indistinguishable from ordinary onion-routed traffic) once the rendezvous circuit is spliced.

## Cryptography

INTRODUCE2 payload: X25519 ECDH between a client ephemeral key and the service's static DH key, BLAKE2b-256 KDF, XChaCha20-Poly1305 AEAD; includes a ±300-second timestamp window check and the 65,536-entry nonce replay window. RENDEZVOUS1/2 session keys (`k_cs`/`k_sc`, client→service and service→client) are derived via BLAKE2b-256 from two X25519 DH outputs plus the rendezvous cookie.

## Security Properties

- **Location hiding** for the service (never exposes its real address to the client or, ideally, to any single relay).
- **Rendezvous single-use**: a cookie can only be joined once — a second `join()` attempt is rejected ("already consumed").
- **Bounded resource use**: intro registration and rendezvous-establish requests are both rate-limited per source; stale table entries are swept.

## Failure Behavior

- Expired/stale introduction registry entries (>2 hours) are swept.
- Rate-limit violations are rejected, not queued or degraded.
- A tampered or replayed INTRODUCE2 fails the AEAD open or the nonce-window check — no plaintext, no processing.

## Performance / Cost Considerations

No numerical latency data present; the introduction/rendezvous handshake inherently adds round trips beyond a direct onion-routed connection, which is the expected cost of the location-hiding property.

## Configuration

`MIN_INTRO_POINTS = 1`, `INTRO_RATE_PER_MIN = 5` / `INTRO_RATE_WINDOW_SECS = 60`, `RENDEZVOUS_ESTABLISH_RATE = 3` / `RENDEZVOUS_ESTABLISH_WINDOW_SECS = 60`, `RENDEZVOUS_TABLE_MAX = 1024`, `RENDEZVOUS_WAIT_SECS = 60`, `INTRODUCE2_NONCE_WINDOW = 65536`.

## Production Status

**Production implemented and compiled into the live binary** — 10 of the 11 hidden-service-related modules are declared unconditionally (no feature gate) in both `lib.rs` and `main.rs`. One exception: `hs_relay.rs` (the relay-side dispatcher that actually processes INTRODUCE1/RENDEZVOUS1/etc. on a relay) is declared in `main.rs` only, not `lib.rs` — meaning the live daemon binary compiles and ships it, but the library crate's public surface does not expose it.

## Tests and Validation

- `hidden_service.rs`: `identity_onion_address_ends_with_zero`, `derive_session_keys_symmetric`, `rendezvous1_auth_tag_verifiable`, `a1_replay_rejected`, `a1_fifo_eviction_oldest_first`.
- `hs_client.rs`: `build_introduce2_roundtrip_with_handle`, `verify_rendezvous2_derives_matching_keys`, `bad_auth_tag_rejected`.
- `intro_point.rs`: `rate_limit_rejects_excess`, `auth_tag_is_deterministic`, `two_services_independent`.
- `rendezvous.rs`: `cookie_single_use`, `table_full_rejects`, `rate_limit_rejects_excess`.
- `hs_circuit.rs`: `build_hs_circuit_fails_gracefully_on_unreachable_hop`.

## Source Code

`src/hidden_service.rs`, `src/hs_v3.rs` (standalone address-format module, not wired into the live path), `src/hs_circuit.rs`, `src/hs_client.rs`, `src/hs_listener.rs`, `src/hs_relay.rs`, `src/intro_circuit.rs`, `src/intro_point.rs`, `src/rendezvous.rs`, `src/rendezvous_circuit.rs`.

## Related ADRs / Documentation

`document/decisions/0016-phase-8-mtu-exit-hardening-and-hidden-services.md` (hidden-services portion).

## Known Limitations / Gaps

- **Two unreconciled addressing schemes**: `hidden_service.rs`'s live Ed25519-only address format vs. `hs_v3.rs`'s standalone, unused ML-DSA-65+Ed25519 dual-key `HsAddressV3` format. A future reader implementing or auditing address generation should verify which scheme is actually in effect at the time of reading, since this is exactly the kind of discrepancy that can silently drift.
- ADR 0016's stated checksum algorithm ("BLAKE2b-16") for `HsAddressV3` does not match the shipped code (SHA-256) — noted as a documentation/implementation mismatch in the unused module, not a live-path security issue given that module isn't wired in.
- `hs_circuit.rs` currently uses the unauthenticated 0x30 handshake message for hop building; the authenticated/cert-verified 0x31 path is explicitly deferred per its own doc comment.
