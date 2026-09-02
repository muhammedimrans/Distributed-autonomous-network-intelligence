# ZDIL: Zero Distributed Intelligence Layer

## What It Is

ZDIL ("Zero Distributed Intelligence Layer") is a privacy-preserving network-telemetry and bounded auto-tuning subsystem (`src/zdil/`), governed by ADRs 0019–0026. Per its own module doc: "Subsystem for privacy-preserving network telemetry, BFT knowledge aggregation, bounded parameter tuning, and automated canary rollbacks." It is best understood as network-health telemetry with classical-statistics-based bounded auto-tuning, **not** a general machine-learning system — it only ever adjusts two parameters (transport ranking per ASN, and the Poisson mixing delay), computed via trimmed mean/median, never a trained model.

**Critical accuracy note, load-bearing for this entire document**: ZDIL is real, tested, ADR-approved code — but as of this review, **it is not wired into any live runtime path.** `src/main.rs` carries its own comment explaining why the module is declared at all: it exists only so that pre-written, currently-dead function signatures in `traffic_shaping.rs` (`PoissonDelay::sample_with_zdil_params`/`sample_with_bounded_lambda`) type-check; declaring the module "adds no new call site and wires nothing into any runtime path." Grep-confirmed: zero external call sites instantiate any of ZDIL's core types (`ZdilParameterManager`, `CanaryRolloutController`, `TelemetryPrivacyPipeline`, `MultiTierMemoryStore`, `KnowledgeStateSynchronizer`, `DirAuthKnowledgeAggregator`) anywhere outside `src/zdil/` itself. Additionally, the consensus document's `merkle_knowledge_root` field — which ZDIL's sync path requires to be `Some` — is set to `None` at every single consensus-construction call site found in the codebase, so even the one integration point that exists (`KnowledgeStateSynchronizer::synchronize_from_verified_consensus`) would always fail with `MissingMerkleRootInConsensus` against any consensus document this codebase actually produces.

## Why Zero Protocol Uses It (as designed)

ADR 0019's stated problem: "How can a decentralized mixnet learn from operational network conditions ... without creating an attack vector that compromises anonymity, security, or state determinism? ... How can we formally isolate immutable protocol invariants from mutable learned knowledge?" The answer designed is an additive, narrowly-bounded learning layer, not a general adaptive system.

## Why It Matters for Privacy (as designed)

Raw observations never leave a node — only a signed, already-privacy-filtered `KnowledgeDelta` crosses the node→authority boundary. The privacy filter applies **all four** of local differential privacy (Laplace-noise addition on success-rate statistics, ε=0.5), coarse 15-minute time bucketing, coarse ASN-level spatial grouping, and a k-anonymity threshold (minimum 50 samples per ASN bucket before inclusion). A dedicated test (`test_forbidden_data_rejection_and_stripping`) proves that raw IP, port, circuit ID, stream ID, SNI/domain, and payload are all stripped and zeroized before any aggregation logic runs — directly enforcing CLAUDE.md's forbidden-telemetry list at the data-ingestion boundary, as designed.

## Advantages (as designed)

- Bounded, not general-purpose: only 2 parameters can ever be auto-adjusted, both hard-clamped (Poisson delay to [25ms, 75ms]).
- A canary rollout mechanism (10% traffic fraction, 900-second evaluation window, minimum 30 observations) with automatic rollback on regression (circuit-success drop, cell-drop-ratio increase, handshake-latency regression, replay surge) and crash-safe recovery (an in-flight evaluation interrupted by a restart is force-marked rolled-back, never left ambiguous).
- Trimmed-mean aggregation (20% trim) resists a minority of outlier/malicious reporters skewing the result.

## Where It Is Used

**Nowhere, currently** — see the critical accuracy note above. As designed: Client (privacy-filters and signs local observations), DirAuth (aggregates and publishes), all nodes (consume bounded parameters).

## When It Is Used

Not applicable in the live system today. As designed: continuously (observation), periodically (aggregation/publication, tied to consensus periods).

## Protocol Flow (as designed, not currently reachable)

```
Local Observation
        |
        v
Privacy Filter (DP noise + time/ASN bucketing + k-anonymity threshold)
        |
        v
Knowledge Delta (ML-DSA-65 signed, RFC 8785 JCS canonical, one per node per epoch)
        |
        v
DirAuth: aggregate_admitted_deltas() [requires >=5 deltas, else reuse previous epoch]
   trimmed-mean transport ranking; median Poisson delay, clamped [25,75]ms
        |
        v
Merkle root over aggregated state
        |
        v
[DESIGNED, NOT REACHABLE: this would need to be embedded in the consensus document's
 merkle_knowledge_root field, which every consensus-construction call site in this
 codebase currently sets to None]
        |
        v
Node: KnowledgeStateSynchronizer::synchronize_from_verified_consensus()
        |
        v
Bounded Parameters (transport ranking, Poisson lambda) -- ONLY reachable if the above succeeded
```

## Traffic Lifecycle

Not applicable — this subsystem does not currently participate in any live traffic path.

## Cryptography

ML-DSA-65 signing of knowledge deltas (post-quantum, consistent with `03-post-quantum-cryptography.md`), RFC 8785 JCS canonicalization (the same library, `serde_json_canonicalizer`, used for consensus documents), Blake2b-256 domain-separated Merkle tree construction.

## Security Properties (as designed)

- Local differential privacy (Laplace mechanism, tested empirically for mean≈0/variance≈2·scale²).
- k-anonymity thresholding (tested: 30-sample ASN excluded, 60-sample ASN included, at threshold 50).
- One-delta-per-node-per-epoch anti-replay (`DeltaReplayTracker`).
- Bounded parameter adaptation (compile-time clamps, `BoundedPoissonLambda`).
- Canary anti-flapping cooldown (3 epochs) and crash-safe rollback recovery.

## Not Implemented (ADR 0026 threat model)

ADR 0026 names six threat vectors with stated defenses; two of those stated defenses have **no corresponding code** in `src/zdil/`: "Relay Admission Gating (only active descriptors)" beyond a generic, unpopulated registry trait, and "Multi-Observer Cross-Verification (>30 nodes)" — no such cross-verification logic exists anywhere in `aggregation.rs`/`canary.rs`. The statistical/cryptographic defenses (trimmed mean, quorum, replay tracking, DP, compile-time clamps) are implemented; the network-level admission/observer-count defenses named in the ADR are not.

## Failure Behavior

Well-defined for the pieces that are implemented (e.g., `synchronize_from_verified_consensus` correctly errors `MissingMerkleRootInConsensus` rather than proceeding with absent data) — but since no live call site ever reaches this code, "failure behavior" here describes unit-test-level correctness, not observed production behavior.

## Performance / Cost Considerations

Not applicable to a currently-unreachable subsystem; no numerical data present regardless.

## Configuration

`pub mod zdil;` in `lib.rs` is **not** feature-gated (unlike `payments_bprime`) — it compiles in by default, but (per the above) has no live effect.

## Production Status

**Implemented, ADR-approved, unit-tested for its data/privacy layers — but not integrated into any live runtime path.** This should not be described as an active feature of the running protocol. It is dormant, tested infrastructure.

## Tests and Validation

Strong coverage for data/privacy layers: `types.rs` canonical-serialization tests, `privacy_filter.rs`'s `test_forbidden_data_rejection_and_stripping`/`test_k_anonymity_threshold_enforcement`/`test_laplace_distribution_properties`, `ring_buffer.rs`'s TTL/zeroization tests, `memory.rs`'s Tier-2 persistence/rollback/corruption-recovery tests.

**Gap**: `delta.rs`, `aggregation.rs`, `sync.rs`, `params.rs`, and `canary.rs` — the most security-critical logic (ML-DSA-65 signing/verification, Merkle aggregation, canary rollback decision gates, bounded-parameter validation) — contain **zero `#[test]` functions**, confirmed by direct grep.

## Source Code

`src/zdil/mod.rs`, `types.rs`, `ring_buffer.rs`, `privacy_filter.rs`, `memory.rs`, `delta.rs`, `aggregation.rs`, `sync.rs`, `params.rs`, `canary.rs`.

## Related ADRs / Documentation

`document/decisions/0019` through `0026` (ZDIL architecture, privacy-preserving telemetry, local memory, knowledge-delta schema, DirAuth aggregation, bounded parameter adaptation, canary rollout, threat model). `document/migration/ZDIL_PHASE1_IMPLEMENTATION_PLAN.md`.

## Known Limitations / Gaps

- **Not wired into any live code path** — the single most important fact about this feature (see the critical accuracy note at the top of this document).
- The consensus document's `merkle_knowledge_root` field is never populated by any code in this repository, which would block the one designed integration point even if it were otherwise wired up.
- No test coverage exists for the aggregation, synchronization, delta-signing, or canary-rollback logic — only the data/privacy-filtering layers are tested.
- ADR 0025's stated canary rollback thresholds (Δsuccess ≥ −1.5%, drop ≤2.0%, latency ≤1.25×) do not match the actual constants shipped in `canary.rs` (3.0%, 2.5%, 1.35×) — a documented discrepancy between the ADR text and the implementation.
