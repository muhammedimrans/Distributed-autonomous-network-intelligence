# Vanguards

## What It Is

Pre-selected, long-lived relay nodes a hidden service always uses as the second and third hops of its introduction and rendezvous circuits, implemented in `src/hs_vanguard.rs` (`HsVanguardManager`) — this is the implementation actually wired into `hs_listener.rs`, `intro_circuit.rs`, and `rendezvous_circuit.rs`'s circuit-request building. A second, separate, in-memory-only implementation (`hs_v3.rs`'s `VanguardManager`) also exists but is not the one driving live circuit construction.

## Why Zero Protocol Uses It

If a hidden service picked a fresh random second/third hop for every intro/rendezvous circuit, an attacker running enough relays could, over many observed circuits, statistically infer the service's actual entry Guard by correlation — the classic guard-discovery attack against hidden services. Fixing those hops for an extended period removes the "many independent draws" an attacker needs for that correlation.

## Why It Matters for Privacy

Per the module's own doc comment: "By fixing the second and third hops for days-to-weeks at a time, an attacker who cannot observe all network traffic cannot learn the service's guard node from a single circuit-correlation observation." This directly protects the *service's* location — the same kind of property `06-circuit-construction-and-extend.md` documents as not yet fully realized for ordinary client circuits (the EXTEND-dispatch gap) — vanguards are a targeted, already-implemented mitigation specifically for the hidden-service case.

## Advantages

- Two independently-sized, independently-rotating layers (L2: 4 nodes, 1-3 day rotation; L3: 8 nodes, 1-7 day rotation) — L2 and L3 are guaranteed never to share a node.
- Individual-node replacement (`replace_failed`) swaps out a single failed vanguard without disturbing the rest of that layer's anonymity set — a full-layer reshuffle on any single failure would itself leak timing information.
- Minimum-reputation eligibility gate (`VANGUARD_MIN_REP_SCORE = 25.0`) and blacklist exclusion prevent low-trust or known-bad nodes from ever being selected as a vanguard.

## Where It Is Used

Hidden service (selects and persists its own vanguard set), used for both introduction circuits and rendezvous circuits it builds.

## When It Is Used

Vanguard pool population: at service startup (or when the persisted set is empty/depleted). Rotation: periodically, per-node, as each entry's individual expiry is reached. Selection: at every intro/rendezvous circuit build, the service's current L2/L3 vanguards are used as fixed hops.

## Protocol Flow

```
Service -> Guard -> L2 Vanguard -> L3 Vanguard -> Intro/Rendezvous Point
           (ordinary,     (fixed 1-3 days)  (fixed 1-7 days)   (fresh per use)
            per-circuit
            selection)
```

```
ensure_populated(): fills L2 (target 4) and L3 (target 8) up to size
                     WITHOUT touching non-expired entries,
                     guaranteeing L2 and L3 never share a node
        |
        v
rotate_expired(): replaces ONLY individually-expired entries,
                   preserving the rest of the anonymity set
        |
        v
replace_failed(): swaps a single named failed node, touching nothing else
```

## Traffic Lifecycle

Control-plane — vanguard selection determines which relays a service's HS circuits are built through; it doesn't touch application data itself.

## Cryptography

None specific to this feature — vanguards are a *selection policy*, not a cryptographic mechanism; the circuits built through them use the same handshake/onion-layer cryptography documented in `04` and `07`.

## Security Properties

- **Guard-discovery resistance for hidden services** via long-lived, individually-rotated L2/L3 hops.
- **Reputation-gated and blacklist-excluded selection**.
- **Non-overlapping layers** (L2 and L3 never share a node, tested).
- **Individual-replacement isolation** (a single failure doesn't force a full-layer reshuffle, tested).

## Failure Behavior

A failed vanguard is replaced individually (`replace_failed`), not by reshuffling the whole layer; an expired vanguard is replaced only at its own expiry (`rotate_expired`), not on a fixed global schedule that would resynchronize all entries' rotation times (and thereby leak information via that synchronization).

## Performance / Cost Considerations

No numerical data present; the tradeoff is inherent — long-lived fixed hops reduce guard-discovery risk at the cost of losing the (smaller) benefit fresh-per-circuit hop selection would give against a *different* attack (a compromised vanguard being used for longer).

## Configuration

`VANGUARD_L2_COUNT = 4`, `VANGUARD_L3_COUNT = 8`, L2 rotation 1-3 days, L3 rotation 1-7 days, `VANGUARD_MIN_REP_SCORE = 25.0`. Persisted at `~/.zero_protocol/hs_vanguards.json`.

## Production Status

**Production implemented** (the `hs_vanguard.rs` implementation — see the note above about the separate, unused `hs_v3.rs::VanguardManager`).

## Tests and Validation

`hs_vanguard.rs`: `ensure_populated_fills_sets`, `no_duplicates_across_layers`, `blacklisted_nodes_excluded`, `pick_l3_excludes_l2_address`, `replace_failed_individual_node_only`, `rotation_replaces_only_expired`.

## Source Code

`src/hs_vanguard.rs` (`HsVanguardManager`, live path), `src/hs_v3.rs` (`VanguardManager`, standalone/unused), `src/hs_listener.rs`, `src/intro_circuit.rs`, `src/rendezvous_circuit.rs` (call sites building 4-hop circuits when vanguard specs are supplied).

## Related ADRs / Documentation

`document/decisions/0016-phase-8-mtu-exit-hardening-and-hidden-services.md`.

## Known Limitations / Gaps

Two parallel vanguard implementations exist (`hs_vanguard.rs`, live; `hs_v3.rs::VanguardManager`, unused, in-memory-only). A reader should confirm which one a given code path uses before relying on any specific behavioral claim about vanguards, and should not assume `hs_v3.rs`'s implementation reflects live behavior.

**Fail-open on a small candidate pool (found during the 2026-09 final closure audit).** In `daemon.rs`'s intro-circuit construction, if `vanguard_mgr.pick_l2()`/`pick_l3()` return `None` (the vanguard set isn't yet populated, or no eligible candidate exists — e.g. at cold start or in a small testnet), the circuit build silently falls back to an ordinary Mix hop instead of failing closed, with no warning logged or surfaced. This narrows the guard-discovery-attack mitigation vanguards exist for, specifically under that condition; it does not affect the core Guard-only client-IP-isolation property, which is independent of vanguards. Not fixed in this pass — see `SECURITY_MODEL.md`'s "Partially Implemented Protections".
