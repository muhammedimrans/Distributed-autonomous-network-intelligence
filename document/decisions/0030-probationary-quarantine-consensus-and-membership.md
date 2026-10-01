# 0030 — Probationary/Quarantine Consensus and Membership

**Date:** 2026-09-06
**Status:** Accepted in principle — D-A6 / ADR 0049 (2026-10-01). Design accepted; **implementation deferred** until a stated relay-count threshold exists (probation has no bite on a four-relay testnet and real cost). Supersedes ADR 0011.
**Affects:** new `membership_state` sibling field on `ConsensusVoteContent`/`ConsensusDocument`, alongside `network_attribution`/`families`/`revocations`/(ADR 0011's) `first_seen_period`; new `probation_period_days_guard`/`probation_period_days_mix`/`probation_period_days_exit` entries in `PARAM_DEFAULTS` (`params: BTreeMap<String, u64>`, already exists on `ConsensusDocument`, `consensus.rs:104`); a second, partitioned `aggregate()` call producing a separate probationary `ConsensusDocument`, served at a distinct `--dir` endpoint; a new `.filter()` stage in `directory.rs`/`path_selection.rs` consuming `membership_state`. Does not modify `aggregate()`'s own signature or internal logic (partitioning happens upstream, in vote construction) and does not modify ADR 0011's `first_seen_period` schema or aggregation rule, which this ADR reuses unchanged.
**Spec sections:** `zero_features/OPERATOR_AND_NODE_ADMISSION_ARCHITECTURE.md` §3.4, §3.12, §11, §12, §15; `zero_features/OPERATOR_ADMISSION_GOVERNANCE_POLICY.md` §10, §11, §12, §14, §15, §26; ADR 0011 (foundation, extended not replaced); ADR 0005 (aggregation precedent — k-of-n threshold, not median-based)
**Does not affect:** the frozen wire constants table; any cell/transport/routing header format; `RelayDescriptorContent`/`RelayListing`'s existing field set (no new relay-declared field, same discipline ADR 0010/0011 already established); `revocations[]`'s existing write-once carry-forward mechanics (a `revoked` value of `membership_state` is descriptive of that existing state, not a second revocation mechanism); B′/`GuardId`

---

## Context

`OPERATOR_ADMISSION_ARCHITECTURE.md` §3.4 confirms ADR 0011 (probation/first-seen) is Accepted but **zero lines of it exist in `src/`** (re-confirmed by fresh grep for `first_seen_period`/`probation_period_days` for this task). ADR 0011 designed exactly one binary-exclusion signal — a relay is either past its probation window or not — consumed as a hard `.filter()`, never a weight. This ADR does not redo that work. It **extends** it: the governance decisions this system requires (five states — enrolled/probation/admitted/suspended/revoked, role-specific durations, and a genuinely separate probationary network a node cannot serve real users from) are a richer state machine than ADR 0011's single boolean window, and this ADR is that extension.

## Decision

### 1. Reused unchanged from ADR 0011

- `first_seen_period: u64` sibling field, DirAuth-local write-once earliest-observed-period state, k-th-order-statistic aggregation (§3 of ADR 0011 — explicitly **not** `lower_median()`, for the adversarial-resistance reason ADR 0011 already states and this ADR does not re-litigate).
- The hard requirement that every DirAuth vote emit `first_seen_period` for every fingerprint in `relays[]` (ADR 0011 §4).
- The principle that a monotonic numeric probation-adjacent fact is consumed as an exclusion filter, never inside `apply_rep_filter()`'s multiplicative chain (ADR 0011 §5 — the `.max(1.0)` floor that would silently neutralize it).

### 2. New — `membership_state` sibling field

```rust
pub enum MembershipState {
    Enrolled,   // delegation certificate accepted by Admin DA, not yet in any consensus document
    Probation,  // fingerprint in the probationary ConsensusDocument only
    Admitted,   // fingerprint in the MAIN ConsensusDocument, serves real traffic
    Suspended,  // temporarily excluded from relays[] without touching revocations[]; reversible
    Revoked,    // fingerprint in revocations[] — write-once, not reversible via this mechanism
}
```

Sibling array, `families`/`network_attribution`/`first_seen_period`-shaped: `membership: Vec<(String, MembershipState)>` (fingerprint → state), present on `ConsensusVoteContent`/`ConsensusDocument`, `#[serde(default)]` for backward compatibility with pre-existing vector fixtures — matching `network_attribution`'s exact precedent (`consensus.rs:110-116`). **Never** a `RelayListing` field — same discipline ADR 0010 established and ADR 0011 followed: identity/state-adjacent facts are DirAuth-computed sibling arrays, not relay-self-declared fields on the frozen listing struct.

`Enrolled` is the only state that never appears in *either* consensus document — it exists purely as Admin DA-local bookkeeping between "certificate accepted" and "first probationary aggregate() round." Every other state is consensus-visible in exactly one of the two documents (Probation → probationary only; Admitted/Suspended → main only; Revoked → `revocations[]`, both documents consult the same array).

### 3. Aggregation semantics

`membership_state` is a **categorical fact per fingerprint**, not a numeric one — it uses ADR 0010's k-subset-agreement pattern (`consensus.rs:394-438`: per-fingerprint tuple agreement requiring `count >= k`, not unanimity, not a numeric order statistic), **not** ADR 0011's k-th-order-statistic (that rule is specific to monotonic numeric facts under adversarial minority pressure — `MembershipState` is a discrete enum, not a number, so the k-th-order-statistic's justification does not apply, and this ADR explicitly does not misapply it, per ADR 0011's own warning against conflating the two justifications). **Failing to reach k-of-n agreement on `membership_state` for a fingerprint is axis-only omission** — same as ADR 0010's `network_attribution` — it never removes the relay from `relays[]`/the probationary set outright; it means that period's `membership_state` entry is simply absent for that fingerprint, and the previous period's last-known state (carried forward by the policy closure, ADR 0031) governs until agreement is re-reached.

### 4. Second, probationary consensus document

Produced by calling the existing, **unmodified** `aggregate()` function a second time against a partitioned vote-input set — confirmed today that `aggregate()` needs zero code changes for this (`OPERATOR_AND_NODE_ADMISSION_ARCHITECTURE.md` §11: "the partitioning decision happens in vote construction, upstream of the function"). Partitioning rule: a fingerprint whose `membership_state` (this period, or carried-forward) is `Probation` is included in the probationary document's vote-input set and excluded from the main document's; `Admitted`/`Suspended` fingerprints go the other way; `Revoked` fingerprints are excluded from both (same as today).

Served at a **distinct `--dir` endpoint**. `main.rs:124-129` resolves `--dir` once at process start and is not live-swappable today — a node transitioning probation→admitted requires a restart or an explicit reload mechanism (itself out of this ADR's scope, noted as a real but manageable operational constraint, matching the architecture document's own §3.12 finding).

**What the probationary document may serve:** synthetic/self-generated test traffic and the operator's own traffic only (governance policy §11/architecture §11) — **never real third-party user circuits.** The probationary document is never advertised to ordinary clients as a usable Guard/Mix/Exit; this is enforced by clients never fetching the probationary `--dir` endpoint during ordinary path selection (§6 below), not by anything in the wire protocol itself.

### 5. Transition criteria

| Transition | Trigger |
|---|---|
| enrolled → probation | Delegation certificate accepted by Admin DA (ADR 0029 §4); fingerprint included in the *next* probationary `aggregate()` round's vote-input set |
| probation → admitted | `probation_period_days` (role-specific, see §7) elapsed **and** all §7 health criteria pass, evaluated by the Trust Anchor's policy closure (ADR 0031) at the next main-document `aggregate()` round |
| probation → suspended | Not a defined transition — suspension applies only to already-`admitted` relays (see §9); a probationary relay that fails health criteria stays in `probation` (soft fail) or is ejected back to requiring a fresh delegation certificate (hard fail) — never enters `suspended` directly |
| admitted → suspended | Reputation blacklist crossing, or a confirmed post-admission protocol-compliance violation, evaluated automatically by the policy closure at the next round |
| suspended → admitted | The condition that caused suspension clears, evaluated at the next round — naturally reversible, no new field required (§9) |
| any → revoked | Existing `revocations[]` mechanism, write-once, not reversible via this mechanism (§10) |

### 6. Client/relay consumption

Clients and relays fetch the **main** consensus document by default, exactly as today — the probationary document is a separate, opt-in fetch that only Admin DA's own prober infrastructure (ADR 0032) and, if the operator chooses, the operator's own test tooling ever request. `path_selection.rs`'s existing `.filter(|n| n.online && !n.revoked)` (all 8 call sites) gains one additional clause when consuming the main document: `&& membership_state(n) != Suspended` (a relay absent from `relays[]` entirely, as today, needs no additional filter — absence already excludes it).

### 7. Probation duration — role-specific, governance-set

`probation_period_days_guard = 7`, `probation_period_days_mix = 7`, `probation_period_days_exit = 14` (governance policy §11/§26) — three `PARAM_DEFAULTS` entries, `params`-bag-shaped exactly as ADR 0011 already scoped `probation_period_days` (singular, undifferentiated) to be; this ADR replaces that single value with the three role-specific ones. Consumption follows ADR 0011 §5's exact day→period conversion discipline (`* 24`, since one consensus period is one hour, `dirauth/consensus.rs::validity_window()`'s `period.saturating_mul(3600)`) — unit conversion happens at the call site, not baked into the param.

**Hard floor: 24 hours**, below which no governance parameter change may set any of the three durations — an engineering guardrail, not itself a governance-tunable value, preventing a future parameter change from gutting the mechanism.

**Ceiling: 30 days.** A fingerprint still in `Probation` after 30 days (from its `first_seen_period`-derived start) is not ejected automatically — it is flagged for the mandatory manual-review path (governance policy §11/§13), a state the policy closure (ADR 0031) surfaces but does not itself resolve.

### 8. Health requirements consumed from `Probation` at the transition check

Reused from governance policy §12, defined in full by ADR 0032 (this ADR only states which signals the transition check consumes, not how they're produced):

- ≥ 3 independent passing health-check probes, non-clustered.
- ≥ 95% uptime/reachability over the probation window.
- ≥ 1 Mbps sustained measured capacity (initial floor, governance-revisable).
- Zero confirmed protocol-compliance violations (hard fail-closed — a single confirmed violation ends that probation attempt, §9).
- `reputation.rs` blacklist flag not set (existing, real, wired mechanism, `SCORE_BLACKLIST`).
- ≤ 2 unexplained restarts auto-passes; 3–5 routes to manual review; > 5 hard-fails.

### 9. Rejection, suspension, admission, revocation behavior

- **Hard fail during probation** (confirmed protocol-compliance violation, or reputation blacklist): terminates that probation attempt immediately. The operator must revoke the `NodeIdentity`'s descriptor and submit a *new* `DelegationCertificate` for a *new* `NodeIdentity` (ADR 0029 §7) — not silently retry the same fingerprint.
- **Soft fail** (a metric below threshold but no hard-fail condition, e.g. uptime at 92% instead of 95%): does not eject or reset the clock. The same fingerprint continues accruing probation data in subsequent periods until it clears the bar or hits the 30-day ceiling (§7).
- **Admission:** the Trust Anchor's policy closure returning `Ok(())` when all §8 criteria pass at or after the applicable §7 duration — not a separate credential-issuance step. The relay's presence in the *next* signed main `ConsensusDocument`'s vote-input set **is** the admission, exactly as for ordinary relay listing today.
- **Suspension:** automatic, via the policy closure excluding an already-`admitted` fingerprint from the next round's `relays[]` without touching `revocations[]` — no new field, a policy decision, naturally reversible.
- **Revocation:** the existing, unmodified `revocations[]` mechanism (`consensus.rs:484-495`, write-once carry-forward, `f031_revocation_wiring_tests`). `membership_state = Revoked` for that fingerprint is descriptive of this existing fact, not a second, competing revocation mechanism.

### 10. Stale/expired probation state — fail-closed

If a DirAuth's `membership_state` report for a probationary fingerprint is missing, malformed, or fails ADR 0010-style k-subset agreement for a given period, the fingerprint's state is **not** advanced — the previous period's last-known state (or `Probation` by default, if no prior state exists) carries forward, and the fingerprint remains excluded from the main document (fail-closed: absence of confirming data never advances a relay toward `Admitted`, only ever holds it at or below its current state). This mirrors ADR 0011's own sanity-bound discipline (a malformed/out-of-range report for one voter is discarded for that voter, never propagated) and CLAUDE.md's "never downgrade silently — any failure is teardown plus zeroize / fail closed" posture, applied here as "never advance silently."

### 11. Test-vector requirements

1. Probation enters correctly — a fresh `enrolled` fingerprint (valid delegation certificate accepted) appears in the *next* probationary `aggregate()` round's `membership_state` as `Probation`, and does **not** appear in the main document's `relays[]` for that same period.
2. Probation cannot enter the main network early — a fingerprint at day 3 of a 7-day Guard/Mix probation, with all health criteria passing, is still excluded from the main document at the day-3 round.
3. 7-day Guard/Mix admission — a fingerprint meeting all §8 criteria at exactly day 7 (168 hourly periods) transitions to `Admitted` at the next main-document round.
4. 14-day Exit admission — same, for a `role = "exit"` fingerprint, at day 14, confirming the role-specific duration is honored and a Guard/Mix-duration check would wrongly admit it early (negative test).
5. Insufficient health checks — fewer than 3 independent passing probes at day 7 — admission must not occur; fingerprint remains in `Probation`.
6. Uptime < 95% — soft-fail case: fingerprint remains in `Probation` past day 7, does not reset its `first_seen_period`-derived clock, and is not ejected.
7. Capacity < 1 Mbps — same soft-fail shape as #6.
8. Protocol violation — a single confirmed compliance violation during probation is a hard fail: the fingerprint is ejected (operator must submit a fresh delegation certificate for a new `NodeIdentity`, verified jointly with ADR 0029's replacement test), not merely held in `Probation`.
9. Stale probation state — a period where fewer than k DirAuths report `membership_state` for a probationary fingerprint: confirm the fingerprint's state does not advance (fail-closed, §10).
10. Suspension — an `Admitted` fingerprint crossing the reputation blacklist threshold is excluded from the *next* round's `relays[]` without appearing in `revocations[]`.
11. Admission — full end-to-end: enrolled → probation → (7 or 14 days + passing health) → admitted, fingerprint present in the main document, confirmed via an independent test-client fetch and re-verification of both consensus documents.
12. Revocation — a `Revoked` fingerprint is excluded from both the probationary and main documents' `relays[]` in every subsequent period, matching existing `f031_revocation_wiring_tests` coverage extended to the probationary document.

## Alternatives rejected

| Option | Why not |
|---|---|
| Single boolean `is_probationary` flag (ADR 0011's original scope, unextended) | Cannot express `suspended` (reversible) vs. `revoked` (not reversible) vs. `enrolled` (not yet consensus-visible at all) — governance policy §14/§15 requires all five states |
| Reuse `lower_median()` for `membership_state` aggregation | `MembershipState` is categorical, not numeric — no order statistic applies; ADR 0010's k-subset-agreement pattern is the correct precedent, not ADR 0011's |
| Put `membership_state` directly on `RelayListing` | Violates the established discipline (ADR 0010 §2 explicitly rejected this placement for `network_attribution`; ADR 0011 followed suit for `first_seen_period`) — sibling arrays keep the frozen core schema untouched |
| One shared consensus document with a per-relay visibility flag instead of two documents | Would require every client to parse and filter probationary-only relays out of the same document they already trust for real path selection — strictly worse: a client bug or downgrade attack could accidentally include a probationary relay in real path selection. Two physically separate documents at separate endpoints make that class of bug structurally impossible, not just policy-forbidden |
| No probation ceiling (indefinite) | Creates unbounded limbo state with no forcing function toward either admission or rejection — governance policy explicitly requires a concrete ceiling (30 days) |

## Consequences

- **Before Accept:** Status remains Proposed; no `membership_state` field, no second `aggregate()` call site, no `PARAM_DEFAULTS` entries land until Accepted.
- **After Accept:** `ConsensusVoteContent`/`ConsensusDocument` gain `membership_state: Vec<(String, MembershipState)>` (`#[serde(default)]`); `PARAM_DEFAULTS` gains three role-specific probation-duration entries plus the 24-hour floor/30-day ceiling as code constants (not governance-tunable); `directory.rs`/`path_selection.rs` gain the `Suspended` exclusion clause; a new probationary publication path is added alongside, never replacing, the existing main-consensus path; test vectors per §11 land in `spec/vectors/` before the corresponding code, per CLAUDE.md rule 3.
- ADR 0011's own Consequences section remains fully valid and unmodified — this ADR is additive to it.

## Related ADRs

- **ADR 0011** (probation/first-seen) — foundation, extended not replaced; `first_seen_period`'s schema/aggregation/consumption rules are reused verbatim.
- **ADR 0010** (network attribution) — precedent reused for `membership_state`'s aggregation rule (k-subset agreement, categorical fact).
- **ADR 0029** (operator identity/delegation certificate) — `enrolled` state is defined by ADR 0029's intake acceptance; node-replacement/revocation-cascade events feed this ADR's state transitions.
- **ADR 0031** (N-node cap enforcement) — the Trust Anchor policy closure that evaluates §5/§9's transitions is ADR 0031's subject; this ADR defines the schema and states the closure operates over, ADR 0031 defines the closure's logic.
- **ADR 0032** (production prober) — produces the health signals §8 consumes; this ADR does not define how those signals are measured, only which ones the transition check requires.
- **ADR 0033** (public operator identifier) — independent field, no direct schema interaction with `membership_state`.

## Open for reviewers

1. `membership_state` as `#[serde(default)]`, matching `network_attribution`'s exact precedent — draft recommends yes, no objection expected.
2. The three role-specific `PARAM_DEFAULTS` entries (7/7/14 days) — not themselves a new design choice (values come from the already-resolved governance policy), flagged only because every `PARAM_DEFAULTS` entry's default is worth a reviewer's explicit sign-off per this project's existing convention (matching ADR 0011's own closing note).
3. Whether `Enrolled` needs to be consensus-visible at all, even in the probationary document, versus remaining purely Admin DA-local bookkeeping as drafted — draft recommends keeping it local-only (a fingerprint with no confirmed candidate delegation should not appear in any published document), open for reviewer confirmation.
