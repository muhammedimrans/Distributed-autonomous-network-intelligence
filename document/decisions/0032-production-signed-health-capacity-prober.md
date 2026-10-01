# 0032 — Production-Grade Signed Health/Capacity Prober

**Date:** 2026-09-06
**Status:** Accepted — D-A6 / ADR 0049 (2026-10-01). Lowest priority of the five; `dev_measure.rs` stays dev-only and must not be promoted to fill this gap.
**Affects:** a new, production-grade prober component, architecturally graduating `dirauth/dev_measure.rs`'s pattern (dual ML-DSA-65+Ed25519 signed, periodic, `MeasurementRecord`-shaped) — a new module, e.g. `dirauth/prober.rs`; does not modify `dev_measure.rs` itself, which remains explicitly dev-only (`#![cfg(feature = "dev-fixtures")]`) and is not repurposed, only used as an architectural precedent
**Spec sections:** `zero_features/OPERATOR_AND_NODE_ADMISSION_ARCHITECTURE.md` §3.10, §12, §22 item 4; `zero_features/OPERATOR_ADMISSION_GOVERNANCE_POLICY.md` §12; ADR 0030 (consumes this ADR's output for probation-transition health criteria)
**Does not affect:** `ConsensusVote`/`ConsensusDocument`'s schema — `MeasurementRecord`-shaped artifacts remain, per `dev_measure.rs`'s own explicit and deliberate design, outside the consensus wire format (see §7); the V3 handshake, wire-cell geometry, or any frozen wire constant; CLAUDE.md's forbidden-telemetry list (this ADR is written specifically to avoid violating it — see §8)

---

## Context

`OPERATOR_AND_NODE_ADMISSION_ARCHITECTURE.md` §3.10/§12 confirm `dev_measure.rs`'s `probe_capacity_dev_test_only` is the **only** signed, periodic, consensus-vote-feeding measurement primitive in this codebase today — and it is explicitly disclaimed, in its own doc comment, as a TCP-echo round-trip ("typically loopback or a LAN"), never the real V3 wire protocol, and "not, and must never become, a basis for slashing." It is gated by a module-level `#![cfg(feature = "dev-fixtures")]` attribute (`dev_measure.rs:42`) — the entire module does not compile into a production binary. This ADR does not treat that implementation as production-ready, per the task's explicit instruction; it defines a **new**, separate, production-grade component that reuses `dev_measure.rs`'s *architectural pattern* (signing discipline, periodicity, freshness bound) without inheriting its dev-only scope or its loopback-only measurement method.

## Decision

### 1. Independent prober — role and operation

**Admin DA-operated**, architecturally separated from any single relay's control (governance policy §12's core design principle: the entity being measured must never also be the entity measuring). This is not a new authority role — it is new *functionality* within the existing Admin DA role, mirroring how `dev_measure.rs`'s pattern already assumes Admin DA as the measuring party. No new roster, no new key-custody class beyond what Admin DA already has.

### 2. Synthetic test-client traffic

Secondary measurement source (governance policy §12/§5 D5): synthetic test-client processes, operated by the same probing infrastructure as the primary prober (not by the node's own operator, and never real, anonymous end-user traffic — probationary nodes must never carry real user circuits, per ADR 0030 §4). These test clients exercise the real V3 wire protocol end-to-end (handshake, `EXTEND`/`EXTENDED`, onion forwarding) against the candidate node in its role position, unlike `dev_measure.rs`'s TCP-echo, closing the exact gap the architecture document flagged.

### 3. Signed measurements — identity and freshness

`MeasurementRecord` (graduated from `dev_measure.rs`'s existing shape, `dev_measure.rs:104-116`): dual ML-DSA-65 + Ed25519 signed by the prober's own key (an Admin DA-held key, not the measured node's key — this is what makes falsification by the measured node structurally impossible, §9). Freshness bound: reuses `dev_measure.rs`'s `DEV_TEST_ONLY_MEASUREMENT_MAX_AGE_SECS` pattern (`dev_measure.rs:61`), renamed for production (e.g. `MEASUREMENT_MAX_AGE_SECS`), same 3600-second-class discipline — a measurement older than this bound is treated as absent, not stale-but-usable, when the probation-transition check (ADR 0030 §8) evaluates it.

**Measurement identity:** each record is scoped to `(prober_key_id, target_fingerprint, period, probe_type)` — `probe_type` distinguishes reachability/uptime, capacity, and protocol-compliance probes (§5), since these are structurally different checks with different pass/fail semantics, not a single undifferentiated "health" number.

### 4. Replay protection

Each `MeasurementRecord` is bound to its issuing `period` (same period-granularity as every other DirAuth-attested fact in this codebase) plus a probe-local nonce — a captured, previously-valid measurement cannot be resubmitted in a later period to falsely extend an earlier good result's apparent freshness. This mirrors ADR 0029 §6's replay-nonce discipline, applied here to measurement artifacts rather than delegation certificates.

### 5. What is measured, and how it maps to ADR 0030 §8's criteria

| Probe type | Method | Feeds |
|---|---|---|
| Reachability/uptime | Real V3-protocol connection attempt (not TCP-echo) at each scheduled interval; pass/fail per attempt | ≥95% uptime threshold (ADR 0030 §8) |
| Capacity | Synthetic test-client circuit through the candidate node, measuring actual sustained throughput over the real wire protocol | ≥1 Mbps floor (ADR 0030 §8) |
| Protocol compliance | Synthetic test-client sends adversarial/malformed traffic patterns (matching this codebase's own existing adversarial-test culture — e.g. the shape of `tests/*_adversarial_*` suites already in this repo) and records whether the candidate node handles them per spec (rejects cleanly, fails closed, does not crash/hang/misbehave) | Zero confirmed protocol-compliance violations, hard fail-closed (ADR 0030 §8) |

### 6. Probe interval and minimum successful checks

**Probe interval:** governance-tunable, default matching the shortest role-specific probation duration's need to accumulate ≥3 independent, non-clustered checks well within 7 days (e.g. every 24 hours, non-binding implementation detail — the *minimum count* is the binding requirement, not the exact cadence). **Minimum successful checks:** ≥3 independent passing probes per probe type, non-clustered (ADR 0030 §8), reused unmodified from governance policy §12's already-decided value — this ADR does not re-derive that number, only defines how probes satisfying it are produced.

### 7. Measurement aggregation and Trust Anchor consumption — deliberately outside consensus schema

**`MeasurementRecord` itself is deliberately NOT added to `ConsensusVote` or `ConsensusDocument`** — reusing `dev_measure.rs`'s own explicit design choice (its module doc, lines 32-40, states this outright for the dev version, and this ADR preserves the same separation for the production version, for the same reason: raw per-probe measurement data is operationally-scoped, high-frequency, and behaviorally detailed in a way that does not belong in a publicly-broadcast, permanently-retained consensus document). Instead:

- Raw `MeasurementRecord`s travel over an **authority control-plane channel** — an additive, dev-pattern-derived endpoint on the Admin DA process (mirroring `dev_measure.rs`'s existing `GET /measurements?period=N` shape, graduated to production, still not a consensus wire message).
- The Trust Anchor's policy closure (ADR 0031) — when evaluating a probationary fingerprint's admission (ADR 0030 §5's probation→admitted transition) — queries this control-plane channel directly (not via consensus) to evaluate ADR 0030 §8's criteria, and produces only a **derived, coarse, already-decided result** (the `membership_state` transition itself, ADR 0030's consensus-visible field) as the consensus-visible output. **No raw measurement data — no latency numbers, no per-probe timestamps, no throughput time series — ever becomes part of `ConsensusDocument`.** Only the final categorical fact (admitted / still-probationary / rejected) does, via the field ADR 0030 already defines.

### 8. Operational telemetry vs. network telemetry — explicit boundary

CLAUDE.md's forbidden-telemetry list (client IPs, destination addresses/ports, payload bytes, circuit IDs, session keys, per-packet timestamps, credential tokens, per-circuit byte counts) governs *logs, metrics, and telemetry* about **real user traffic**. This prober's synthetic test-client traffic is not real user traffic — it is authority-generated, authority-consumed, operational measurement data about a *candidate node's* behavior, not about any client. Nonetheless, this ADR requires the same discipline apply defensively: `MeasurementRecord`s and the control-plane channel exposing them MUST NOT carry any field shaped like the forbidden list (no per-packet timestamps beyond the coarse period-level freshness bound in §3; no payload-content logging beyond pass/fail; no data that could be mistaken for or repurposed as real-traffic telemetry). This boundary is enforced the same way the existing `privacy-log-scan` CI job enforces the general rule (`scripts/check_privacy_log_fields.sh`, regex `\b(from|peer|dest|dst|cid|circuit_id|upstream|downstream)=\{`, scoped to `src/`) — this ADR's implementation must pass that same scan unmodified, not require a carve-out.

### 9. Operator inability to falsify its own measurements

Directly follows from §1/§3: the prober's signing key belongs to Admin DA, never to the measured node or its operator. The measured node cannot produce a valid `MeasurementRecord` about itself — it has no access to the prober's private key, and the synthetic test-client traffic (§2) originates from and is verified by the same Admin DA-controlled infrastructure, not from anything the operator runs. Operator-generated self-test traffic (option C in the original evaluation) is explicitly **not** a `MeasurementRecord` producer at all under this design — it is, at most, informational data the operator may present during a manual-review appeal (governance policy §22), never a substitute for a signed prober measurement.

### 10. Compromised prober handling

If a specific prober instance (or its signing key) is suspected compromised: its key is revoked using the **same roster-revocation pattern** already established for `TrustedAuthority`/`OperatorID` (`revoked: bool` on the prober's roster-equivalent entry) — measurements signed by a revoked prober key are rejected by the Trust Anchor's consumption step (§7) going forward, and any already-consumed measurements from the compromise window are subject to the same re-evaluation discipline this codebase already applies to any authority-key-compromise scenario (architecture §14/threat #11 — "same threat PG-5 already has to solve for relay admission generally"). This ADR does not invent a new compromise-response process; it reuses the existing one, applied to a new key class.

### 11. Prober key rotation

Same discipline as any other authority-held key in this codebase — rotatable via the existing roster `revoked`-then-reissued pattern, no new mechanism. Rotation does not retroactively invalidate previously-consumed, already-decided `membership_state` transitions (those are final, consensus-visible facts once published) — it only affects which key can sign *future* measurements.

### 12. Measurement retention

Raw `MeasurementRecord`s are retained on the authority control-plane side only, for an operationally-scoped window sufficient to support the appeals process (governance policy §22's 30-day SLA) and audit needs — **not indefinitely, and not as part of the permanently-retained consensus-document history** (§7 — only the derived `membership_state` fact is permanently retained, via the existing consensus-document retention this codebase already has). Exact retention duration is an implementation detail for whoever builds this component, bounded below by "at least long enough to support one appeals cycle" and bounded above by ordinary data-minimization discipline (governance policy §19's spirit, applied to operational rather than KYC data).

### 13. What belongs where — summary

| Concern | Lives in |
|---|---|
| Raw per-probe `MeasurementRecord`s | Authority control plane (Admin DA-local, this ADR) |
| Aggregate pass/fail decision for one probationary fingerprint | Authority control plane, computed by the Trust Anchor at policy-closure evaluation time (this ADR + ADR 0031) |
| Final admitted/probation/rejected fact | Consensus (`membership_state`, ADR 0030) |
| Operator-facing dashboards of a node's own measured performance | Monitoring (existing `node_monitor.rs`/`metrics.rs` tier, unmodified, unrelated to this ADR's authority-side measurements) |
| Probation policy thresholds themselves (the numbers) | Probation policy (ADR 0030 §7/§8, governance policy §12) — this ADR only produces the raw signal those thresholds are evaluated against |

### 14. Test-vector requirements

1. Valid signed measurement — construct, sign (dual ML-DSA-65+Ed25519, prober key), verify, round-trip for each of the three probe types (§5).
2. Forged measurement — a `MeasurementRecord` whose signature does not verify against any known prober key — rejected by the Trust Anchor's consumption step.
3. Stale measurement — a correctly-signed record older than `MEASUREMENT_MAX_AGE_SECS` — treated as absent, not usable toward the ≥3-check minimum (§3/§6).
4. Replayed measurement — an exact resubmission of a previously-consumed `(prober_key_id, target_fingerprint, period, probe_type, nonce)` tuple — rejected (§4).
5. Incorrect prober identity — a syntactically valid measurement signed by a key not present in the prober roster (or present but `revoked: true`, §10) — rejected.
6. Insufficient measurements — fewer than 3 independent, non-clustered passing probes for a given probe type at the probation-transition evaluation point — transition does not occur (feeds ADR 0030 test #5).
7. Conflicting measurements — two valid, differently-signed measurements for the same `(target_fingerprint, period, probe_type)` reporting different pass/fail outcomes (e.g. two independent probers disagreeing) — confirm the aggregation rule (§6/§13) resolves deterministically (e.g. majority-of-available-probers, or the most recent within the freshness window — exact tie-break is an implementation detail this test vector must pin down before code lands).
8. Unreachable node — a candidate node that fails every reachability probe during its entire probation window — confirm it never accumulates the ≥95% uptime signal and is never admitted (soft-fail path, ADR 0030 §9, until the 30-day ceiling routes it to manual review).
9. Malicious node attempting to influence its own health score — a candidate node that attempts to respond differently to traffic it can distinguish as "from the known prober infrastructure" versus ordinary traffic (a detection-evasion attempt) — this test vector specifies the requirement that synthetic test-client traffic (§2) be indistinguishable, from the measured node's perspective, from the real V3 wire protocol traffic it will eventually serve, precisely to close this evasion path; the concrete test constructs a node that behaves correctly only for a fixed, guessable prober source and confirms the measurement infrastructure's traffic pattern does not give the node anything reliable to key that behavior on.

## Alternatives rejected

| Option | Why not |
|---|---|
| Treat `dev_measure.rs` as production-ready by simply lifting its `#![cfg(feature = "dev-fixtures")]` gate | Explicitly forbidden by this task's own instruction; the underlying TCP-echo method is not the real V3 wire protocol and was never claimed to be production-grade even in its own doc comments |
| Add raw `MeasurementRecord`s directly to `ConsensusDocument` | Turns a high-frequency, operationally-detailed data stream into permanently-retained, publicly-broadcast consensus state — disproportionate, and risks drifting toward the kind of per-node behavioral telemetry CLAUDE.md's forbidden-telemetry list exists to prevent, even though the list's literal text targets client traffic, not node-health data (§8's defensive posture) |
| Let the measured node's own operator submit self-measured results as the sole input | Directly reintroduces the "operator measures itself" trust collapse governance policy §12/§5 exists to prevent |
| Single, undifferentiated "health score" instead of three distinct probe types | Loses the ability to apply CLAUDE.md's fail-closed discipline specifically to protocol-compliance violations (a single confirmed violation must hard-fail, independent of an otherwise-good uptime/capacity score) — ADR 0030 §8/§9 requires this distinction |

## Consequences

- **Before Accept:** Status remains Proposed; no production prober module lands until Accepted; `dev_measure.rs` remains unchanged, dev-only.
- **After Accept:** a new module (e.g. `dirauth/prober.rs`) gains the production `MeasurementRecord` type, signing/verification, and the control-plane query endpoint ADR 0031's policy closure consumes; test vectors per §14 land in `spec/vectors/` before the corresponding code, per CLAUDE.md rule 3.
- **Explicit non-blocking note, per architecture §14:** this ADR's production *deployment* cannot reach real users before PG-5 itself does (PG-5 is 100% dev/test-only today — no production relay-submission endpoint exists, `run_pg5_round` is `#[cfg(test)]`-gated). This ADR can and should be drafted, and even implemented and tested, in parallel with ADR 0029/0030/0031's work — its production go-live is gated on an external, separately-tracked PG-5-production-maturity dependency, not on this ADR's own completeness.

## Related ADRs

- **ADR 0030** (probationary/quarantine consensus) — consumes this ADR's derived pass/fail signal to drive `membership_state` transitions; this ADR does not itself write to `membership_state`.
- **ADR 0031** (N-node cap enforcement) — the Trust Anchor's policy closure is the consumer of this ADR's control-plane query endpoint; the two concerns (cap vs. health) are evaluated independently by that same closure, per ADR 0031 §Related ADRs.
- **ADR 0029** (operator identity/delegation certificate) — independent; this ADR measures nodes, not operators, and does not consume operator identity data at all.
- **ADR 0033** (public operator identifier) — independent; no interaction.

## Open for reviewers

1. Exact tie-break rule for conflicting measurements (§test-vector 7, §6/§13) — draft leaves this open pending a decision on whether multi-prober deployments are in scope for the initial production rollout, or whether a single-prober-per-Admin-DA model is sufficient at launch (matching the "don't over-engineer v1" principle governance policy §7/§8 already applied elsewhere).
2. Exact retention duration for raw `MeasurementRecord`s (§12) — draft recommends 45 days (30-day appeal SLA + a small buffer), open for reviewer confirmation; this is an operational parameter, not itself requiring a new ADR to change later.
