# Transport Adaptation and Bridges

## What It Is

The link-layer transport abstraction (`src/transport.rs`, `TransportId`: `RawUdp`, `Obfs`, `Tls13`, `Quic`), the automatic transport-selection/fallback logic (`src/transport_selector.rs`), the real TLS 1.3 transport implementation (`src/tls_transport.rs`), and the bridge/unlisted-relay distribution mechanism (`src/bridge.rs`) that lets a client reach the network when direct connections are blocked.

## Why Zero Protocol Uses It

Raw UDP to a well-known relay address is trivially blockable by a censor that can identify Zero Protocol traffic by port/protocol signature. Layering the same fixed-size cells inside different link-level transports — and having unlisted "bridge" relays whose addresses aren't in the public consensus — gives a client options when direct connections are blocked.

## Why It Matters for Privacy

This is a **censorship-resistance** mechanism more than a traditional privacy-within-the-network mechanism, but it matters for privacy indirectly: a client who can't reach the network at all has no anonymity protection whatsoever. TLS-mimicry and bridge distribution both aim to prevent a network-level observer from even identifying that Zero Protocol is in use, which is a prerequisite for many of this document set's other protections to matter at all.

## Advantages

- Four transport tiers, tried in a fixed fallback order (`RawUdp → Quic → Tls13`), each with real implementations rather than being purely theoretical: `Obfs` uses XChaCha20-keystreamed framing with a Shannon-entropy self-check (verified ≥7.95 bits/byte); `Tls13` is real `rustls`/`tokio-rustls` with TOFU certificate pinning and active-prober defense (serves a decoy HTTP 200 page if a probe doesn't send the expected cell-length-prefixed stream).
- Per-node transport-choice caching (`~/.zero/transport_state.json`) avoids re-probing every tier on every reconnect to a relay that's already known to work over a specific transport.
- Bridge descriptors are dual-signed offline by directory authorities and partitioned via HMAC-SHA-256 deterministic slicing, limiting how much of the full bridge pool a single leaked invitation token can expose.

## Where It Is Used

Client (selects/falls back between transports; discovers and connects to bridges when direct access is blocked).

## When It Is Used

At every connection attempt to a relay — transport selection happens before any V3 handshake traffic flows.

## Protocol Flow

```
TransportSelector::connect_with_asn(node)
        |
        v
cached last-working transport for this node? --yes--> try it first
        |no
        v
probe FALLBACK_ORDER = [RawUdp, Quic, Tls13]
   (2 attempts per tier, jittered exponential backoff: base 150ms, max 2000ms)
        |
   all direct tiers fail?
        |
       yes
        v
fall back to bridge transports (unlisted relays, out-of-band distributed addresses)
```

## Traffic Lifecycle

Link-layer/transport-layer — this wraps the same 1320-byte `WireCell`s (`05-wire-protocol-and-cells.md`) in different per-hop-link encapsulations; it never alters cell geometry end-to-end. ADR 0012 mandates `RAW_UDP` specifically for hops 2-4 to avoid TCP-over-TCP nested-congestion collapse — transport diversity is primarily a hop-1 (client-to-Guard) concern.

## Cryptography

`Obfs` transport: XChaCha20 keystream, key derived via HKDF-SHA512. `Tls13`: real TLS 1.3 via `rustls`, TLS 1.2 signatures explicitly rejected. Bridge descriptors: dual ML-DSA-65 + Ed25519 signed, RFC 8785 canonical JSON, with expiry checking.

## Security Properties

- **Traffic obfuscation** at multiple tiers, with a measurable entropy floor for the `Obfs` transport.
- **Active-probing resistance** for the TLS transport (decoy response to a non-cell-shaped connection).
- **Bridge-pool partition limiting**, bounding how much of the bridge fleet one leaked token can expose.

## Failure Behavior

If all direct transport tiers and all available bridges fail, the client cannot reach the network — this is an honest limitation, not silently masked. ADR 0012 documents further limitations explicitly: transport obfuscation does not defeat long-term flow watermarking or traffic correlation across a full circuit, nor sophisticated ML-based website fingerprinting without active cover traffic, nor SNI/IP-ownership mismatch filtering by a sophisticated censor, nor eventual bridge-fleet attrition by an adversary systematically harvesting invitation tokens.

## Performance / Cost Considerations

Exponential backoff between probe attempts (150ms base, 2000ms max) adds latency only during transport discovery/fallback, not during steady-state operation once a working transport is cached.

## Configuration

None described as user-tunable beyond which transports are compiled in; `bridge.rs`'s bridge descriptors are distributed out-of-band (invitation-token-based), not via the public consensus.

## Production Status

**Production implemented**, with explicitly documented, non-trivial limitations (see Failure Behavior) rather than a claim of complete censorship resistance.

## Tests and Validation

- `transport.rs` — Shannon-entropy self-check test for the `Obfs` transport (≥7.95 bits/byte across multiple frames).
- `bridge.rs` — descriptor round-trip and tamper-detection test.

## Source Code

`src/transport.rs`, `src/transport_selector.rs`, `src/tls_transport.rs`, `src/quic_transport.rs`, `src/bridge.rs`.

## Related ADRs / Documentation

`document/decisions/0012-phase-4-transport-adaptation-and-bridges.md`.

## Known Limitations / Gaps

ADR 0012's own stated limitations (quoted above under Failure Behavior) should be treated as authoritative — this feature reduces but does not eliminate traffic-analysis or censorship risk. `transport.rs` additionally contains a legacy/self-test-only `TransportType` (`Raw`/`Obfs4Lite`/`TlsCover`/`HttpCover`) wrap/unwrap helper set marked `#[doc(hidden)]`, explicitly never called from daemon/client runtime code — only from `self_test()`/test code; don't confuse this with the live `TransportId`-based transports above.
