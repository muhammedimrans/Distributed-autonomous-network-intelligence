# 0033 — Public Operator Identifier / Consensus Visibility

**Date:** 2026-09-06
**Status:** Accepted — D-A6 / ADR 0049 (2026-10-01). Build first, with ADR 0029. Adds a consensus sibling field: needs a test vector before implementation.
**Affects:** new `operator_reference` sibling field on `ConsensusVoteContent`/`ConsensusDocument`, `families`/`network_attribution`/`first_seen_period`/`membership_state`-shaped (fingerprint → opaque operator reference); does not modify `RelayListing`; does not modify `OperatorID`'s definition (ADR 0029 owns that), only defines its consensus-visible projection
**Spec sections:** `zero_features/OPERATOR_AND_NODE_ADMISSION_ARCHITECTURE.md` §5, §7, §17-§19; `zero_features/OPERATOR_ADMISSION_GOVERNANCE_POLICY.md` §19, §20; ADR 0029 (source of the `OperatorID` this field references); ADR 0031 (the cap-auditability property this field exists to serve)
**Does not affect:** `RelayListing`'s existing field set; any frozen wire constant; raw KYC data, legal name, address, or ID numbers (none of these have any path to this field — see §5); B′/`GuardId` (explicitly no interaction, see §6)

---

## Context

Governance policy §20 already decided *that* an operator reference is published, for independent cap auditability — "any observer can independently verify 'this operator currently has ≤N delegated nodes' without trusting Admin DA's bookkeeping." This ADR resolves *how*: the exact form, placement, and linkability analysis of that published reference, since — unlike the governance-level decision — the wire/consensus placement is itself a schema decision requiring `spec/`-level rigor and, per CLAUDE.md rule 2, an ADR.

## Decision

### 1. Is `OperatorID` public? In what form?

**Yes, in opaque form only.** The published value is `operator_id: String` — the same bare, locally-generated, KYC-blind identifier already defined by ADR 0029 §1 (an opaque roster key, not a name, not a document reference, not derived from any PII). No additional derivation, hashing, or transformation is needed or added — `operator_id` is already, by ADR 0029's own construction, an opaque string with no structural path back to a real-world identity. This ADR does not mint a second identifier; it defines where the *existing* one becomes visible.

### 2. Exact placement — new sibling field, not `RelayListing`

```rust
// sibling to network_attribution / families / revocations / first_seen_period / membership_state
pub operator_reference: Vec<(String, String)>  // (fingerprint, operator_id)
```

On `ConsensusVoteContent`/`ConsensusDocument`, `#[serde(default)]` for backward compatibility, matching `network_attribution`'s exact precedent (`consensus.rs:110-116`). **Never a `RelayListing` field** — this ADR follows the same discipline ADR 0010 established and ADR 0011/0030 both followed: an identity/attribution-adjacent fact is a DirAuth-computed (here, DirAuth-*attested*, since the fact itself — "this fingerprint has an accepted delegation from this `operator_id`" — is recorded by Admin DA at intake, ADR 0029 §4, and merely carried forward/aggregated by the wider DirAuth set) sibling array, keeping the frozen `RelayListing` schema untouched.

**Aggregation semantics:** categorical fact per fingerprint (which `operator_id`, if any, currently delegates it) — uses ADR 0010's k-subset-agreement pattern (`consensus.rs:394-438`), same as ADR 0030's `membership_state` (ADR 0030 §3) and for the identical reason (a discrete reference value, not a number an order statistic applies to). Failing to reach k-of-n agreement is axis-only omission — the fingerprint remains in `relays[]` regardless; only its `operator_reference` entry is absent for that period, exactly matching `network_attribution`'s existing `na_vector_disagreement_below_quorum` precedent.

### 3. Who sees it

| Party | Sees `operator_reference`? | Purpose |
|---|---|---|
| The operator (of the referenced node) | Yes — trivially, it's their own `operator_id` | Self-verification that their delegation is correctly recorded |
| Authority (Admin DA / Trust Anchor) | Yes — already has it via ADR 0029's roster and this field's own vote-construction/aggregation | Cap enforcement (ADR 0031), auditability |
| Public clients | Yes — same consensus fetch path as every other sibling array (`network_attribution`, `revocations`, etc.), no new fetch mechanism | Independent cap verification (§4), not required for ordinary path selection |
| Guard / Mix / Exit relays | Yes — same consensus fetch, but **not consumed by path selection** (§5) — visible because it's part of the document they already fetch, not because it's operationally relevant to routing decisions |

No party sees anything beyond the opaque `operator_id` value through this field — not the operator's public key directly (that remains roster-side, ADR 0029 §1, though a sufficiently motivated observer could already correlate `operator_id` to a public key via the roster's own separate visibility, which is unrelated to this ADR's scope), and certainly nothing KYC-derived.

### 4. Independent auditability — the property this field must deliver

Any client, given only the published main and probationary `ConsensusDocument`s, can compute, for any `operator_id`: `count = |{fingerprint : operator_reference contains (fingerprint, operator_id) AND membership_state(fingerprint) ∈ {Probation, Admitted, Suspended}}|` — **the identical formula ADR 0031 §2 defines for the Trust Anchor's own internal enforcement.** This is the concrete, testable meaning of "independent auditability": a client does not have to trust that Admin DA/Trust Anchor correctly enforced `N`; it can re-derive the count itself from published data and flag a disagreement (which, given ADR 0031's deterministic policy closure, should never occur for an honestly-operated Trust Anchor set — a persistent disagreement would itself be evidence of authority misbehavior, exactly the kind of fact this codebase's "everything independently re-derivable" philosophy is designed to surface).

### 5. Not consumed by path selection

`operator_reference` is visible but **operationally inert** to `path_selection.rs` — it is not consulted by the existing 5-point diversity check, the Guard-Exit isolation check, or `apply_rep_filter()`'s weighting chain. Two distinct relays sharing the same `operator_id` are **not** automatically excluded from appearing together in a client's path by this field alone (that would be a new diversity rule, out of this ADR's scope — if desired, it is a separate, future governance/architecture decision, not silently introduced here). This ADR's field exists solely for the cap-auditability property (§4); conflating it with path-diversity policy would be scope creep this ADR explicitly declines.

### 6. Linkability analysis — does this create unnecessary linkability?

**Evaluated directly, per this task's own instruction to check rather than assume.** `operator_reference` links a **relay fingerprint** to an **opaque operator identifier** — both already-existing-or-defined-opaque values (the fingerprint is already fully public today; `operator_id` is opaque by ADR 0029's construction). What it newly reveals is: *which relays share the same operator.* This is a real, deliberate transparency choice (governance policy §20), not an accidental leak — the same fact (fleet-membership grouping) that `family: Vec<String>` on `RelayListing` **already publicly reveals today**, for a different but structurally identical reason (family-declared mutual-exclusion in path selection, `path_selection.rs:180-196`). `operator_reference` is, in this specific sense, not a new *class* of public fact — it is the same class of fact (which relays are operationally related) computed by a different, cryptographically-verified mechanism (delegation certificates) instead of the existing, self-declared `family` list.

**What it does not reveal, and must never be extended to reveal:** any KYC-derived data (§7 of this ADR is the hard boundary), and — critically — no B′/`GuardId` linkage (§6 header item, expanded next). This ADR is scoped strictly to the fingerprint↔`operator_id` relationship; it introduces no new field anywhere in `payments_bprime/*`.

**Conclusion: this field does not create unnecessary linkability** beyond what governance policy §20 deliberately chose to expose, and it does not create a new *class* of leak relative to the existing, already-public `family` mechanism — but it is stated here explicitly, per this task's instruction, rather than assumed.

### 7. Hard boundary — `OperatorID` must never carry PII

`operator_id` (and therefore `operator_reference`) **must never contain, encode, or be derivable into** legal name, address, government ID number, or any other KYC-linked data. This is not merely a policy statement — it is structurally true by ADR 0029 §1's type definition (`operator_id: String`, an opaque roster key with no defined relationship to any PII field, which does not exist anywhere in that struct or this one). `public OperatorID != real-world identity` holds because there is no function, anywhere in this ADR or ADR 0029, that takes KYC data as input and produces `operator_id` as output in a way visible to, or reversible by, anyone outside the KYC provider / Operator Verification Authority boundary (governance policy §4).

### 8. Interaction with B′ — explicitly none

Confirmed and restated from governance policy §19/D7 and ADR 0029 §10: no field in this ADR, in `operator_reference`, or anywhere in the consensus schema this ADR touches has any relationship to `GuardId` (`payments_bprime/guard_binding.rs:27-30`). `GuardId` remains derived solely from the node's own relay identity keypair. Publishing `operator_reference` does **not** create a path from a public consensus fact to a payment-bearing identity, because `GuardId` itself is never referenced by, or derivable from, `operator_id` — the two namespaces (Zero consensus operator/node identity, B′ payment Guard identity) remain, by construction, disjoint.

### 9. Test-vector requirements

1. Opaque identifier — construct an `operator_reference` entry and confirm, by direct field inspection, that it contains only `(fingerprint: String, operator_id: String)` — no additional embedded structure, no encoding that could carry extra bytes.
2. No PII — a fuzz/property test asserting no `operator_id` value accepted by the ADR 0029 roster (arbitrary valid strings, per that ADR's type) can be round-tripped through any KYC-data-shaped decoder without failure — i.e., confirm `operator_id` is treated as an fully opaque string everywhere in this ADR's code paths, never parsed for embedded structure.
3. Stable identifier behavior — the same `operator_id` appears in `operator_reference` for every fingerprint currently delegated by that operator, across multiple consensus periods, with no unexplained value drift for an operator who has not undergone key recovery (ADR 0029 §7).
4. Key rotation behavior — after an operator's key-recovery rotation (ADR 0029 §7), confirm `operator_reference`'s `operator_id` values for that operator's existing delegated fingerprints are **unchanged** (rotation changes the signing key, not the `operator_id`) — this is the field-level proof that ADR 0031's cap-count continuity (ADR 0031 test #8) is externally observable, not just internally enforced.
5. Operator revocation behavior — after an `OperatorID` is revoked (ADR 0029 §7/§8 cascade), confirm every affected fingerprint's `membership_state` becomes `Revoked` (ADR 0030) in the same or next period, and confirm `operator_reference` entries for those fingerprints either persist (as a historical fact — "this now-revoked relay was delegated by this now-revoked operator") or are removed, per whichever choice is pinned down under Open for reviewers item 1 below — this test vector must be finalized once that choice is made, before implementation.
6. Public consensus does not reveal KYC identity — an end-to-end test that starts from a real KYC-adjacent fixture (a synthetic Verified Operator Record with fake-but-realistic name/address/ID fields, for test purposes only) and confirms that no byte of the resulting published `ConsensusDocument` (across all its fields, not just `operator_reference`) contains, encodes, or is derivable into any of those fixture PII values — a scripted, grep-and-decode-based check, following this project's own existing `scripts/check_privacy_log_fields.sh` precedent, extended to cover consensus-document output rather than only log lines.

## Alternatives rejected

| Option | Why not |
|---|---|
| Do not publish any operator reference at all | Forces every client to trust Admin DA/Trust Anchor's own bookkeeping for cap compliance, contradicting this codebase's "everything independently re-derivable" philosophy already applied to every other trust-relevant fact (revocations, network attribution, probation) |
| Publish the operator's raw public key instead of `operator_id` | Redundant — the roster (ADR 0029 §1) already associates `operator_id` with the public key for anyone who needs that mapping (Admin DA/Trust Anchor); publishing the raw key in every `operator_reference` entry adds bytes with no additional auditability benefit, since `operator_id` alone is already sufficient to compute the count in §4 |
| Place `operator_reference` directly on `RelayListing` | Violates the established sibling-array discipline (ADR 0010 §2, ADR 0011, ADR 0030 §2) — keeps the frozen core schema stable across every extension |
| Use a per-relay hash of `operator_id` instead of the raw opaque string (extra indirection "for privacy") | Adds complexity with no privacy benefit — `operator_id` is already opaque and non-PII-derivable (§7); hashing an already-opaque value does not reduce linkability, it only makes the already-intended cross-referencing (§4's whole point) harder for legitimate auditors while providing zero additional protection against any real adversary (who could simply also hash the same public roster values) |

## Consequences

- **Before Accept:** Status remains Proposed; no `operator_reference` field lands until Accepted.
- **After Accept:** `ConsensusVoteContent`/`ConsensusDocument` gain `operator_reference: Vec<(String, String)>` (`#[serde(default)]`); test vectors per §9 land in `spec/vectors/` before the corresponding code, per CLAUDE.md rule 3.
- Directly enables ADR 0031's auditability claim (§4 of this ADR) to be independently checkable by any client, not just asserted by the authority.

## Related ADRs

- **ADR 0029** (operator identity/delegation certificate) — source of the `operator_id` value this ADR projects into consensus; this ADR does not redefine `OperatorID` itself.
- **ADR 0030** (probationary/quarantine consensus) — `operator_reference`'s aggregation pattern directly mirrors `membership_state`'s (same k-subset-agreement rule); the two fields are evaluated together (§4) to compute a per-operator count.
- **ADR 0031** (N-node cap enforcement) — this ADR's entire purpose is making ADR 0031's internal counting rule (§2 of that ADR) independently re-derivable by any external observer; the two ADRs' counting formulas must, and do, match exactly (§4).
- **ADR 0032** (production prober) — independent; no interaction.

## Open for reviewers

1. Whether a revoked operator's `operator_reference` entries (for its now-revoked delegated fingerprints) should be **retained** in subsequent consensus documents as a historical fact, or **removed** once the corresponding fingerprint is itself in `revocations[]` — draft has no strong recommendation; retention is more consistent with this codebase's general "revocations are write-once, carry-forward, auditable history" philosophy (`consensus.rs:484-495`), while removal reduces long-term document size. Flagged as genuinely open, not a placeholder — must be resolved before test-vector #5 (§9) can be finalized.
2. Whether `operator_reference` should additionally carry the `role` value already present on `DelegationCertificateContent` (ADR 0029 §4), to let an external auditor compute role-specific sub-counts even though role-specific caps are not enforced in v1 (ADR 0031, governance policy §7) — draft recommends **not** including it in v1 (matching the "don't over-engineer v1" principle applied everywhere else in this system), deferring to a schema amendment if/when role-specific caps are ever adopted.
