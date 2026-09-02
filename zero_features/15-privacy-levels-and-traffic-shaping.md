# Privacy Levels and Traffic Shaping

## What It Is

`PrivacyLevel` (`src/privacy.rs`) — exactly three variants, `L1Direct`, `L2MultiHop`, `L3SelectiveMix` — that together drive circuit hop count, mixing behavior, cover traffic, and rate/timing shaping. This document covers both the level model itself and the concrete shaping mechanisms (`src/traffic_shaping.rs`, `src/morphing.rs`) that L3 in particular activates.

## Why Zero Protocol Uses It

Not every use case needs, or can afford the latency cost of, maximum anonymity. Zero Protocol offers a small, fixed set of profiles rather than a continuum of tunable parameters, because — per ADR 0014 — an attacker who can distinguish clients by their chosen parameters gains a fingerprinting vector; collapsing to 3 canonical profiles (replacing a legacy ad-hoc 4-tier model with an insecure 1-hop mode) removes both the insecure option and excess parameter-space fingerprinting surface.

## Why It Matters for Privacy

**Important accuracy note**: `L1Direct`'s own doc comment says "2 hops: Guard → Exit" while the module's summary table says "Client → Exit" — these are inconsistent as written in the source, but the more concrete evidence (`hop_roles()` returning `[Exit]`, a single role, and `PathProfile::required_hops()` returning 2) confirms L1 is a 2-hop Guard→Exit path, not a 1-hop direct connection — ADR 0014 explicitly states "Architecture v3 explicitly rejects 1-hop paths because a single relay seeing both client IP and destination is indefensible in a community network." Even L1, the fastest profile, is never a single hop.

Mixing, cover traffic, and rate-ladder padding exist because circuit-length alone doesn't defeat timing-correlation or traffic-fingerprinting attacks — an observer who can watch both ends of even a well-onion-routed circuit can potentially correlate flows by *when* and *how much* data moves, independent of encryption. These mechanisms (mixing at L3, morphing's TLS-mimicry, and rate-ladder padding at all levels) target exactly that residual signal.

## Advantages

- Three fixed profiles, not a slider — removes a fingerprinting dimension an attacker could otherwise use to narrow down which clients use unusual settings.
- L3's cover traffic and loop cells are opt-in (only active where a user has explicitly chosen maximum privacy), so the latency/bandwidth cost of the strongest protections isn't imposed on users who don't need them.
- Morphing's TLS 1.3 mimicry uses real CDN hostnames from an SNI pool and realistic record-size distributions, aiming to eliminate the *absence* of realistic TLS framing as a DPI fingerprint, not just add generic noise.

## Where It Is Used

Client — privacy level is a client-side circuit-building decision; a relay doesn't independently choose it.

## When It Is Used

Chosen at connect time (`zero vpn/daemon [level]`), applied for the lifetime of that session's circuits.

## Level Summary

| Level | Hops (`hop_roles`) | Mixing | Cover traffic | Rate ladder step | Circuits (parallel) | Transport |
|---|---|---|---|---|---|---|
| L1Direct | 2 (Guard→Exit) | off | off | Step1_200 | 1 | Raw |
| L2MultiHop | 3 (Entry,Relay,Exit) | off | off | Step1_200 | 1 | Obfs4Lite |
| L3SelectiveMix | 4 (Entry,Relay,Mix,Exit) | on, max 50ms delay | on, 40ms interval | Step1_200 | 3 | TlsCover |

(L4 existed historically and was removed — a test, `l4_cannot_be_selected`, confirms no string/numeric spelling can select it any more.)

## Traffic Shaping Mechanisms

- **Rate ladder** (`traffic_shaping.rs`): 4 fixed steps (50/200/800/3200 cells/s); all three privacy levels currently use Step1_200 ("wire indistinguishability" — same rate regardless of level). A minimum 60-second hold before switching steps prevents rapid rate-based fingerprinting.
- **Poisson/exponential delay** (`traffic_shaping.rs::PoissonDelay`): hand-rolled inverse-CDF exponential sampler, used both for mix delay and the loop-cell scheduler — memoryless by construction.
- **Cover/loop cells**: `ChaffGenerator` builds random-filled dummy cells (`RELAY_COVER=0x07`) and loop cells with embedded return tags (`RELAY_LOOP=0x06`); both are dropped silently at the Exit. Active only at L3.
- **Slot scheduling priority**: real data > due loop cell > dummy padding — cover traffic never delays real traffic.
- **Morphing** (`morphing.rs`): wraps outbound cells in fake TLS 1.3 records (ClientHello/ServerHello/EncryptedExtensions/KeyUpdate) with realistic record-size distributions and SNI drawn from a pool of real CDN hostnames, specifically to make the absence of realistic TLS framing not itself a DPI signal.

## Cryptography

None of the shaping mechanisms are cryptographic in themselves; morphing's fake TLS records use real TLS 1.3 message structure but not a real TLS session (it's a framing mimicry layer, not actual encryption on top of the underlying cell encryption — see `07-onion-routing-and-layered-encryption.md`/`16-transport-adaptation-and-bridges.md` for the actual link-layer encryption).

## Security Properties

- **Timing-correlation resistance** at L3 (memoryless delay).
- **Rate-based fingerprinting resistance** across all levels (uniform Step1_200, 60s minimum hold).
- **DPI/protocol-fingerprinting resistance** via morphing's TLS-mimicry framing.
- **No mixing/cover-traffic protection** at L1/L2 by design — these levels trade timing/traffic-analysis resistance for lower latency.

## Failure Behavior

An attempted rate-step transition before the 60-second hold expires fails (`Err`), not a silent early transition — tested (`test_rate_step_hold_time_enforcement`).

## Performance / Cost Considerations

L3's mixing adds up to 50ms of delay per cell (mean 20ms); its cover traffic adds constant-rate padding overhead. L1/L2 impose neither cost. No numerical bandwidth-overhead figures for morphing/padding are present in the repository.

## Configuration

Chosen via the `level` argument to `zero vpn`/`zero daemon`/`zero client`/etc. No finer-grained tuning is exposed — this is intentional per ADR 0014's fingerprinting-surface argument above.

## Production Status

**Production implemented.**

## Tests and Validation

- `privacy.rs::l4_cannot_be_selected`, `hop_roles_ordering`.
- `traffic_shaping.rs::test_rate_step_hold_time_enforcement`, `test_link_shaper_slot_priorities`.

## Source Code

`src/privacy.rs`, `src/traffic_shaping.rs`, `src/morphing.rs`.

## Related ADRs / Documentation

`document/decisions/0014-phase-6-privacy-profiles-and-traffic-shaping.md`.

## Known Limitations / Gaps

- The module doc-table and the `L1Direct` variant's own doc comment disagree on hop-count phrasing (though the actual enforced behavior, confirmed by `hop_roles()`/`required_hops()`, is unambiguous: 2 hops). This is a documentation inconsistency inside the source itself, not a behavioral gap — noted here so a reader isn't misled by the conflicting comment.
