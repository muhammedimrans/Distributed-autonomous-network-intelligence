# 0031 — Operator N-Node Cap and Admission Policy Enforcement

**Date:** 2026-09-06
**Status:** Accepted — D-A6 / ADR 0049 (2026-10-01). Build immediately after ADRs 0029/0033; first real implementation of the already-wired trust-anchor policy closure.
**Affects:** the concrete implementation of the trust-anchor `policy: impl Fn(&ConsensusDocument) -> Result<(), String>` closure (`dev_trust_anchor.rs:245`, invoked at `:353`, step 19 of `validate_candidate`'s 21-step sequence) — a new policy implementation, not a change to `validate_candidate`'s signature, its place in the sequence, or any step before/after it; consumes ADR 0029's `OperatorID` roster/`DelegationCertificate` types and ADR 0030's `membership_state` field; does not add any new consensus-schema field itself
**Spec sections:** `zero_features/OPERATOR_AND_NODE_ADMISSION_ARCHITECTURE.md` §3.5, §8, §16; `zero_features/OPERATOR_ADMISSION_GOVERNANCE_POLICY.md` §6, §17, §18; ADR 0029 (identity/certificate — this ADR's data source); ADR 0030 (membership schema — this ADR's decision surface)
**Does not affect:** `validate_candidate`'s function signature or its byte-compare re-derivation/validity-window steps (unchanged, this ADR only supplies a concrete `policy` argument where today only a no-op `accept_policy` exists in tests); `RelayListing`; any frozen wire constant; IP address, MAC address, or hardware/machine fingerprinting (explicitly not used, per governance policy §6/§8 and the task's own instruction)

---

## Context

`OPERATOR_AND_NODE_ADMISSION_ARCHITECTURE.md` §3.5 confirms the trust-anchor policy closure is a real, already-wired extension point — `validate_candidate(raw, admin_roster, held, now_unix, policy)` invokes `policy(&rederived)` at step 19 of 21, *after* the load-bearing byte-compare re-derivation and validity-window checks, *before* `sign()`. Today it is exercised only by a no-op `accept_policy` in tests (`dev_trust_anchor.rs:467-469`). This ADR defines the first real policy implementation: enforcement of `N = 5` nodes per operator (governance policy §6/§26).

## Decision

### 1. Source of truth for the operator count

The count is **not** a separately-maintained counter — it is computed fresh, each policy-closure invocation, from the same already-aggregated `ConsensusDocument` the closure receives (`&rederived`, the parameter `policy` is called with), by cross-referencing:

- ADR 0029's operator roster (which delegation certificates are currently accepted, keyed by `operator_id`),
- ADR 0030's `membership_state` sibling field (which fingerprints are `Probation` or `Admitted` for a given operator's delegated nodes, versus `Revoked`).

This mirrors the codebase's existing discipline that policy decisions are pure functions of already-verified consensus state, never separately-cached authority-side bookkeeping that could drift from what's actually published.

### 2. Counting rule

```
count(operator_id) = |{ fingerprint : fingerprint has a currently-accepted
                         DelegationCertificate for operator_id
                         AND membership_state(fingerprint) ∈ {Probation, Admitted, Suspended} }|
```

**Admitted and probationary nodes both count** — a fingerprint in either state consumes one of the operator's `N` slots. **Suspended nodes count** — suspension is temporary and reversible (ADR 0030 §9); excluding a suspended node from the count would let repeated suspend/reinstate cycling transiently exceed `N`. **Revoked nodes do not count** — the slot frees the moment `membership_state(fingerprint) = Revoked`, giving the operator a clean, immediate replacement path without needing a cap exception.

**Rejection:** the policy closure returns `Err("operator cap exceeded")` (or an equivalently specific message — exact string is an implementation detail, not fixed by this ADR) when accepting a new/continuing delegation for `operator_id` would make `count(operator_id) > N`, where `N` is read from `ConsensusDocument.params["operator_node_cap"]` (a new `PARAM_DEFAULTS` entry, default 5 — same `params: BTreeMap<String, u64>` bag `probation_period_days` already uses).

**Exceptions:** a governance-maintained allowlist of `(operator_id, raised_N)` pairs (governance policy §6) — implementation detail: this allowlist is Admin DA/Trust Anchor-side configuration (mirroring how `TrustedAuthoritySet` itself is configuration, not a consensus field), consulted by the policy closure exactly as it consults the roster in §1. The allowlist itself is not part of `ConsensusDocument` — only its *effect* (a given operator's fingerprints being admitted above the default `N`) is publicly observable, auditable via the mechanism ADR 0033 defines.

### 3. Node replacement — cap-neutral, sequencing

Per ADR 0029 §7 and governance policy §17: revoke-then-add, never add-then-revoke. The policy closure enforces this directly — a submission that would push `count(operator_id)` above `N` **at any single evaluated period** is rejected, full stop, regardless of whether the operator's intent was "replace" versus "grow." There is no grace window to hold `N+1` slots simultaneously during a swap. This is not a special case in the policy logic; it falls directly out of §2's counting rule applied uniformly.

### 4. Node-replacement rate limit — ≤ 2 per 30 rolling days

A **separate** check from the cap itself: the policy closure additionally tracks, per `operator_id`, the count of `Revoked`-then-new-`DelegationCertificate` sequences (a "replacement event," distinct from a first-time delegation) within the trailing 30 days (measured in consensus periods, `* 24` conversion as elsewhere). A third replacement within the window is not cap-rejected (it may well keep `count(operator_id) <= N`) but is flagged for the manual-review path (governance policy §13/§22), same mechanism as ADR 0030's probation-ceiling flag — **not** a hard reject, since legitimate hardware failure happens and the task's own instruction is that this is a soft limit.

### 5. Concurrency / race conditions

**Multiple Admin DA submissions for the same operator, same period:** Admin DA's intake (ADR 0029 §4) already rejects an exact-replay of a `(operator_id, node_fingerprint, nonce)` tuple. Two *distinct* new delegation certificates from the same operator, submitted to the same Admin DA in the same period, are both individually ingested (intake does not itself enforce the cap — §6 below explains why) and both appear as candidates in that period's vote. The cap is enforced once, deterministically, at the Trust Anchor's policy-closure step, operating on the single already-aggregated `ConsensusDocument` — not at intake, and not per-Admin-DA. This is the mechanism that prevents the race: **there is exactly one canonical count evaluation per period, computed after aggregation, not N independent evaluations that could disagree.**

**Multiple Admin DAs, differing views:** if two Admin DA instances (in a multi-Admin-DA deployment) each independently ingest a different subset of an operator's over-limit submissions, both subsets still flow into the *same* vote-aggregation and the *same* single `aggregate()` call before the policy closure ever runs — aggregation is unaffected by how many distinct submissions arrived at how many distinct Admin DAs; the cap check still operates on one final `ConsensusDocument`.

**Multiple Trust Anchor votes (k-of-n):** every Trust Anchor independently re-derives `&rederived` and independently evaluates the identical, deterministic policy function against it (§1) — because the counting rule (§2) is a pure function of already-published, already-agreed consensus state (not of any Trust-Anchor-local mutable counter), every honest Trust Anchor computes the *same* count and reaches the *same* accept/reject decision. This is what makes the enforcement "hard" in the sense governance policy §6 requires: disagreement between honest Trust Anchors on whether the cap was exceeded is structurally impossible, because there is no non-deterministic input to the count.

**Concurrent Nth/(N+1)th submission in the exact same period:** both candidates appear in that period's `relays[]` vote-input set; the aggregated document reflects the DirAuth voting/aggregation ordering already defined by ADR 0005/existing `aggregate()` logic (this ADR introduces no new ordering rule) — whichever fingerprint the existing, unmodified aggregation and vote-inclusion rules settle on as the "6th" is the one the policy closure rejects; the other 5 (or the pre-existing admitted set, if any) proceed. This ADR does not need to define new tie-breaking logic — it inherits whatever deterministic ordering `aggregate()` already produces, since the count (§2) is evaluated *after* that ordering is already fixed by the existing pipeline.

### 6. Why the cap is not enforced at intake

Intake (ADR 0029 §4) is deliberately kept minimal and single-purpose, mirroring `intake::ingest_relay_descriptor`'s existing shape — it checks signature validity, revocation status, and freshness, nothing else. Enforcing the cap at intake would require intake to maintain its own view of "how many nodes does this operator currently have," which could disagree with what the Trust Anchor later determines from the actual aggregated consensus — reintroducing exactly the race/disagreement class §5 exists to close. The cap is enforced exactly once, at the one point in the pipeline where a single, canonical, already-agreed-upon view of the network exists: the policy closure, operating on `&rederived`.

### 7. Identity-rotation / duplicate-node bypass resistance

**Operator key rotation cannot reset the count** — because §2's counting rule keys on `operator_id` (retained across recovery, per ADR 0029 §7), not on the operator's *current* public key. A recovery event changes which key can sign *new* delegation certificates; it does not change which `operator_id` those certificates are attributed to, so the count carries forward unchanged across a rotation.

**`NodeIdentity` rotation cannot reset the count** — a "replacement" is, by definition in §3, a revoke-then-add sequence that keeps `count(operator_id)` unchanged (net zero), not a way to acquire an additional slot. Generating a fresh `NodeIdentity` and submitting it under a *still-valid, non-revoked* prior `NodeIdentity`'s delegation (i.e., attempting to hold both simultaneously) is exactly the "at any single evaluated period" violation §3 rejects.

**Fresh delegation cannot bypass the cap** — a brand-new `DelegationCertificate`, correctly signed, for a brand-new `NodeIdentity`, under an `operator_id` already at `count = N`, is rejected by §2's rule regardless of how fresh or well-formed the certificate is. Freshness/correctness (ADR 0029's concerns) and cap-eligibility (this ADR's concern) are independent, both-required gates — passing one does not substitute for the other.

**Duplicate delegation certificates** (the same `operator_id`+`node_fingerprint` pair submitted more than once) are already rejected at intake by ADR 0029 §6's replay-nonce tracking, before ever reaching this ADR's counting logic — this ADR does not need to re-detect exact duplicates, only genuinely-distinct additional delegations that would exceed `N`.

**No IP/MAC/hardware fingerprinting is used anywhere in this enforcement**, per governance policy §6/§8's explicit rejection of those mechanisms — the cap binds purely to the cryptographically-verified `operator_id`, which is the only signal this ADR consumes.

### 8. Organization-class operators

`OperatorClass::Organization` (ADR 0029 §1) is consulted only by the exception-allowlist path (§2) — the counting rule and race-condition handling in §2-§7 apply identically regardless of class. There is no separate "organization counting mode"; class only determines *eligibility to request* a raised `N`, not how that raised `N` (once granted) is subsequently enforced.

### 9. Failure behavior when state is inconsistent

If the policy closure's inputs are internally inconsistent in a way its own logic cannot resolve (e.g., a `membership_state` entry referencing a fingerprint with no corresponding accepted `DelegationCertificate` in the roster — which should be structurally impossible given ADR 0030 §5's transition rules, but is checked defensively rather than assumed) the closure returns `Err(...)`, **never** `Ok(())` — fail-closed, matching CLAUDE.md's "any failure is teardown... never let a cryptographic failure produce [an unclear/ambiguous outcome]" posture applied to policy evaluation: an inconsistency is treated as "cannot confirm this admission is within policy," which defaults to rejection, not silent admission. This never panics and never produces an unbounded allocation from network-sourced input (both hot-path rules already binding on all packet-handling/parsing code, applied here to policy evaluation as well, since a malformed/adversarial vote set is exactly the kind of network-influenced input this rule exists to guard).

### 10. Test-vector requirements

1. Exactly 5 allowed — an operator with 0 existing delegations submits 5 valid, distinct delegation certificates across successive periods; all 5 reach `Admitted` (after probation, per ADR 0030); confirm `count(operator_id) = 5` at that point.
2. Sixth node rejected — the same operator's 6th valid, distinct delegation certificate is rejected by the policy closure at the first period where `count` would exceed 5.
3. Duplicate submission rejected — the exact same `DelegationCertificate` (same nonce) submitted twice is rejected at intake (ADR 0029 §6), before this ADR's counting logic ever evaluates it — confirm it does not consume a slot twice.
4. Concurrent sixth/seventh node rejected — two distinct new delegation certificates for the same operator (already at `count = 5`) submitted within the same period: confirm both are rejected, not just one, and confirm the rejection is deterministic (re-running the same aggregated document through the policy closure on a second, independent Trust Anchor instance produces the identical result).
5. Revoked node handling — an operator at `count = 5` has one fingerprint revoked; confirm `count` immediately drops to 4 at the next period, and a new, valid delegation certificate is then accepted.
6. Suspended node handling — an operator at `count = 5` has one fingerprint suspended (not revoked); confirm `count` remains 5 (suspended nodes count), and a new delegation certificate is rejected until the suspension clears or the node is separately revoked.
7. Replacement rate limit — an operator performs 2 replace-cycles within 30 days without triggering review; a 3rd within the same window is flagged for manual review (not hard-rejected) — confirm the flag fires and confirm it does not, by itself, block the 3rd replacement's cap-neutrality evaluation (§3's check and §4's rate-limit flag are independent).
8. Operator key rotation cannot reset the count — an operator at `count = 5` completes a key-recovery rotation (ADR 0029 §7); confirm `count(operator_id)` is unchanged immediately after rotation, and a new delegation certificate is still rejected.
9. `NodeIdentity` rotation cannot reset the count — an operator attempts to submit a new `NodeIdentity`'s delegation certificate while the `NodeIdentity` it's meant to "replace" is still non-revoked; confirm rejection (this is the add-before-revoke ordering violation, §3).
10. Fresh delegation cannot bypass the cap — a syntactically perfect, correctly-signed, non-replayed, non-expired delegation certificate for an operator already at `count = N` (with no applicable exception) is rejected solely on cap grounds — confirm the rejection reason is distinguishable from a signature/freshness failure (useful for the appeals process, governance policy §22, to tell an operator which criterion failed).

## Alternatives rejected

| Option | Why not |
|---|---|
| Enforce the cap at Admin DA intake, per-submission | Reintroduces exactly the multi-Admin-DA/race-condition disagreement class §5 exists to close — intake has no canonical, agreed-upon view of the full network at ingest time, only the Trust Anchor's post-aggregation view does |
| Separately-maintained, authority-side mutable counter (not derived from `ConsensusDocument`) | Can drift from what's actually published, and is not independently re-derivable by every Trust Anchor the way a pure function of `&rederived` is — breaks the "every Trust Anchor computes the identical answer" property §5 relies on |
| IP-address-based per-operator grouping as a cap proxy | Explicitly rejected by governance policy §6/§8 and the task's own instruction; also unusable given this codebase's own `deploy_nodes.sh` already targets remote VPS infrastructure with no stable per-operator IP relationship |
| MAC/hardware fingerprinting | Explicitly rejected, same basis; meaningless across cloud VPS instances and a privacy/security liability with no real anti-Sybil benefit against a determined operator renting N separate VPSes |
| Hard cap silently forgiving suspended nodes (excluding them from the count) | Enables suspend/reinstate cycling to transiently exceed `N` — governance policy §6 explicitly requires suspended nodes to count |
| A single global counter shared across all operators (network-wide node limit) | Conflates two different governance decisions — "no maximum-operator/network-size limit" (governance policy §26) is intentional; only the *per-operator* count is capped |

## Consequences

- **Before Accept:** Status remains Proposed; `accept_policy`'s no-op remains the only `policy` implementation in tests until Accepted.
- **After Accept:** a new, real policy-closure implementation lands, consuming ADR 0029's roster/certificate types and ADR 0030's `membership_state` field; `PARAM_DEFAULTS` gains `operator_node_cap` (default 5); test vectors per §10 land in `spec/vectors/` before the corresponding code, per CLAUDE.md rule 3.
- `validate_candidate`'s existing 21-step sequence, byte-compare re-derivation, and validity-window checks are entirely unmodified — this ADR only supplies the previously-no-op step 19 with real content.

## Related ADRs

- **ADR 0029** (operator identity/delegation certificate) — this ADR's data source (roster, certificate acceptance state).
- **ADR 0030** (probationary/quarantine consensus) — this ADR's decision surface (`membership_state` transitions this policy closure gates).
- **ADR 0032** (production prober) — independent; the health signals ADR 0032 produces feed ADR 0030's transition criteria, not this ADR's cap logic directly (a node can fail the cap check regardless of its health, and vice versa — the two gates are orthogonal).
- **ADR 0033** (public operator identifier) — the count this ADR computes internally is what ADR 0033's public disclosure mechanism must allow an external observer to *independently re-derive* — these two ADRs must agree on exactly what "currently delegated" means; this ADR's §2 counting rule is the authoritative definition ADR 0033's auditability claim depends on.

## Open for reviewers

1. Exact `PARAM_DEFAULTS` key name (`operator_node_cap` as drafted) — no objection expected, flagged only per this project's existing per-default sign-off convention.
2. Whether the replacement-rate-limit flag (§4) should itself be a `membership_state`-adjacent consensus-visible fact (auditable by anyone) or remain purely Admin DA-local operational signal feeding the manual-review queue — draft recommends the latter (operational, not consensus-visible), since it is a review trigger, not a network-membership fact; open for reviewer confirmation.
