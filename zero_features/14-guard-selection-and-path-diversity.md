# Guard Selection and Path Diversity

## What It Is

The persistent guard-set model (`src/guard.rs`) and the per-circuit path-selection diversity checks (`src/path_selection.rs`) that together decide which relays a client actually uses, and ensure no single circuit is built from relays that are secretly related (same operator, same network, same country).

## Why Zero Protocol Uses It

Guard selection: repeatedly picking a fresh random Guard for every circuit would let a hostile network position (or a malicious relay pool) eventually observe most of a client's circuits from the entry side, deanonymizing them statistically over time — the classic reason Tor introduced persistent guards. Path diversity: even with a good Guard, if the Mix and Exit happen to be run by the same operator (or the same hosting provider, or the same country), that operator effectively sees the whole path.

## Why It Matters for Privacy

A client that reuses the same small guard set (rather than a fresh Guard every time) is *less* likely to eventually pick a hostile Guard across many circuits — this is a probability argument, not a certainty, but it materially reduces a hostile network operator's chance of ever observing a specific client's entry point. Path diversity rules prevent the entry, middle, and exit of one circuit from being secretly the same trust domain, which would collapse the multi-hop property to effectively one hop for that circuit.

## Advantages

- Two-tier guard set (`GUARD_SET_SIZE=4`: 2 Primary + 2 Warm standbys) means a Primary guard going offline doesn't force an immediate cold pick from the full relay pool — a Warm standby is already diversity-checked and ready.
- **Strict fail-closed diversity**: per ADR 0013, "If a client cannot construct a path meeting 100% of the diversity and guard constraints from the current validated consensus, path construction must fail immediately. No fallback, heuristic relaxation, or degraded security mode is permitted." — codified and tested (`construct_set_fails_closed_when_undiverse`, `EmptyPool` errors).
- Permanent exclusion for `Revoked`/`RemovedFromConsensus` guards — a guard that's provably bad can never be re-selected, not just temporarily avoided.

## Where It Is Used

Client only — guard/path selection is a purely client-side decision; relays don't select their own peers this way.

## When It Is Used

Guard set construction: once, at first connect (or after full guard-set exhaustion). Guard rotation: periodically, on probe/health-check cycles or triggered events. Path/diversity checks: at every circuit build.

## Protocol Flow

```
construct_set(candidate_pool)
        |
        v
DiversityValidator::check_diversity() for each candidate against already-picked members:
   1. fingerprint uniqueness
   2. family mutual exclusion
   3. subnet collision (IPv4 /16, IPv6 /32)
   4. AS-number collision
   5. hosting-provider collision
        |
   pool exhausted before filling GUARD_SET_SIZE (4)?
        |
       yes --> None (fail closed, no relaxation)
        |
        no
        v
first GUARD_SET_PRIMARY_COUNT (2) marked Primary, rest Warm
        |
        v
(per circuit) check_guard_exit_isolation(): Guard/Exit must not share country;
              neither may share the client's own AS number
```

## Traffic Lifecycle

Control-plane — this decides *which* relays a circuit is built from, before any handshake or data traffic occurs on that circuit.

## Cryptography

None directly — this is a selection/policy layer operating on already-verified consensus data (relay fingerprints, `network_attribution`, `family` lists).

## Security Properties

- **Guard persistence** reduces statistical entry-point exposure over many circuits (a probabilistic property, not a guarantee against a single powerful adversary running many relays).
- **5-point path diversity** (fingerprint, family, subnet, AS, hosting-provider) plus a separate Guard–Exit country/AS collusion check.
- **Fail-closed, no relaxation**: an under-diverse candidate pool halts path construction rather than silently accepting a weaker path.
- **Permanent exclusion** for confirmed-bad guards (`Revoked`, `RemovedFromConsensus`), persisted across restarts.

## Failure Behavior

`PathSelectionError` variants: `EmptyPool`, `DiversityExhaustion`, `GuardExitCountryCollusion`, `ClientAsnCollusion`, `InsufficientHops`, `InvalidGuardSet` — every one of these is a **hard failure of path construction**, not a fallback to a less-diverse path.

## Performance / Cost Considerations

No numerical data present. The two-tier (Primary/Warm) structure is specifically designed to avoid the cost of a full diversity-checked re-selection on every single Guard failure.

## Configuration

`GUARD_SET_SIZE = 4`, `GUARD_SET_PRIMARY_COUNT = 2` (`guard.rs:85-86`), `GUARD_REPUTATION_FLOOR = 25.0`, `GUARD_UNREACHABLE_SECS = 3*3600` (`guard.rs:537,540`) — compile-time constants, not runtime-configurable.

## Production Status

**Production implemented, with a correction (ADR 0035):** the guard-set module's own doc comment states only 2 of ADR 0013's 5 diversity rules (fingerprint/family and subnet) are enforced *within the persistent guard set itself*; AS/hosting-provider checks are noted as dependent on missing geoip/AS data for that specific context (tracked as F-034). That framing implies the remaining 2 rules (AS, hosting-provider) *are* live at general path selection (`path_selection.rs`) just not duplicated in guard-set construction — **this is not the case.** No mechanism anywhere in this codebase populates `network_attribution` with real data: `src/dirauth/dev_pg5_process.rs:4438` and `src/dirauth/vote.rs:215` hardcode `network_attribution: vec![]` in vote construction, and ADR 0010 §3's specified DirAuth-side lookup mechanism was never implemented. Per ADR 0035, AS/hosting-provider diversity (Rules 4/5) is structurally vacuous everywhere in this codebase today, not only inside guard-set construction — subnet isolation (Rule 3) is the sole diversity rule that currently enforces anything against real consensus data.

## Tests and Validation

- `guard.rs::construct_set_fails_closed_when_undiverse`, `construct_set_never_selects_a_permanently_excluded_fingerprint`, `refill_never_reselects_a_permanently_excluded_fingerprint`.
- `deep_tests.rs::directory_tests`: `offline_node_excluded_from_path`, `blacklisted_node_excluded_from_path`, `family_exhausted_pool_fails_closed`, `subnet_collision_fails_closed`, `same_fingerprint_different_address_fails_closed`, `guard_exit_same_as_excludes_at_select_path_level`, `guard_exit_same_country_excludes_at_select_path_level`.

## Source Code

`src/guard.rs` (persistent guard set, rotation), `src/path_selection.rs` (`DiversityValidator`, `PathSelectionError`, `SublinearWeightCalculator`), `src/deep_tests.rs` (`directory_tests` module — tests `crate::directory::select_path`, a related but distinct function from `path_selection::PathSelector::select_path`).

## Related ADRs / Documentation

`document/decisions/0013-phase-5-path-selection-and-diversity.md`.

## Known Limitations / Gaps

- AS-number/hosting-provider diversity checks within the *guard set itself* (as opposed to general path selection) are noted as dependent on geoip/AS data availability (tracked as F-034 in the module's own doc comment) — not a silent gap, but a stated dependency.
- **Correction (ADR 0035):** this dependency is not scoped to the guard set specifically — no `network_attribution` population mechanism exists anywhere in this codebase (see "Production Status" above), so AS/hosting-provider diversity (Rules 4/5) is vacuous at general path selection too, not just inside guard-set construction.
