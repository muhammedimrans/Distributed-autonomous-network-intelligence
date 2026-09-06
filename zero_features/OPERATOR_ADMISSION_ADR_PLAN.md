# Zero Protocol — Operator / Node Admission: Required ADRs

**Status:** **All five ADRs drafted (2026-09-06), status Proposed.** None is Accepted. No source code, consensus schema, or wire format has changed. This document identifies which decisions in `OPERATOR_ADMISSION_GOVERNANCE_POLICY.md` require a formal ADR under CLAUDE.md rule 2 ("No `spec/` change without an ADR") before implementation may begin, tracks their drafting status, and records the cross-ADR consistency audit performed once all five existed together.

Per CLAUDE.md rule 3 ("test vectors before implementation") and this project's own established practice (every prior schema-affecting ADR in `document/decisions/` — 0005, 0009, 0010, 0011, 0022, 0023, 0027, 0028 — landed test vectors alongside or before code), each ADR below embeds its test-vector requirements as a numbered section within the ADR itself, matching ADR 0027 §18's exact precedent (a numbered list of concrete test scenarios) rather than a separate companion-file convention this repository does not otherwise use.

**The first implementation phase must not begin until ADR-A, ADR-B, and ADR-C are all Accepted** (formal review/sign-off, not performed by this drafting task). ADR-D and ADR-E can be drafted and implemented in parallel but are not blocking Phase 1 in the same way — see Priority column. **Drafting is complete for all five; acceptance is a separate, subsequent step this task does not perform.**

---

## ADR Requirement Table

| ADR | Filename | Topic | Why Required | Depends On | Priority | Drafting Status |
|---|---|---|---|---|---|---|
| **ADR-A** | `document/decisions/0029-operator-identity-and-node-delegation-certificate.md` | Operator identity roster & delegation-certificate schema | Introduces a new artifact type (`OperatorID` roster entry, `DelegationCertificate`) that a `spec/`-level ADR must define before Admin DA can ingest it — mirrors `intake::ingest_relay_descriptor`'s pattern but for a genuinely new signed artifact, not covered by any existing ADR | None — this is the foundational identity primitive everything else references | **P0 — blocking** | **Drafted, Proposed** |
| **ADR-B** | `document/decisions/0030-probationary-quarantine-consensus-and-membership.md` | Probationary/quarantine consensus schema extension | Generalizes ADR 0011's designed-but-never-implemented `first_seen_period` + a new `membership_state` sibling field (enrolled/probation/admitted/suspended/revoked) + role-specific probation-duration params. This is a `ConsensusVoteContent`/`ConsensusDocument` schema change — the exact class of change CLAUDE.md rule 2 exists for | ADR-A (membership state references the operator/node identity ADR-A defines) | **P0 — blocking** | **Drafted, Proposed** |
| **ADR-C** | `document/decisions/0031-operator-node-cap-and-admission-policy-enforcement.md` | Operator-to-node cap enforcement policy | Defines the trust-anchor policy-closure logic: exact counting rule (governance policy §6 — admitted+probationary count, revoked excluded, suspended counts), the exception-allowlist mechanism, race-condition handling, and cascading revocation propagation from `OperatorID` to every delegated `NodeIdentity`. Touches the policy-closure contract's expected behavior — needs a citable ADR, not just code | ADR-A, ADR-B (needs both the identity schema and the membership-state schema to reference) | **P0 — blocking** | **Drafted, Proposed** |
| **ADR-D** | `document/decisions/0032-production-signed-health-capacity-prober.md` | Production-grade signed health/capacity prober | Graduates `dev_measure.rs`'s architecture (signed, periodic, vote-feeding, currently `#![cfg(feature = "dev-fixtures")]`-gated and explicitly disclaimed as non-production) into something that probes the real V3 wire protocol. `MeasurementRecord`-shaped artifacts stay outside `ConsensusVote`/`ConsensusDocument`, per existing design, reused unmodified | ADR-B (probation health criteria must reference the membership-state schema this prober feeds) | **P1 — parallel-safe, but cannot ship before PG-5's own production maturity (external dependency, architecture §14)** | **Drafted, Proposed** |
| **ADR-E** | `document/decisions/0033-public-operator-identifier-and-consensus-visibility.md` | Public operator identifier & auditability disclosure | Defines exactly what part of `OperatorID` is published, and where (a new `operator_reference` sibling field, never `RelayListing`) — governance policy §20 decides *that* it's published as an opaque key; this ADR decides the precise wire/consensus placement and performs the linkability analysis the task required | ADR-A, ADR-B | **P1 — parallel-safe with ADR-D** | **Drafted, Proposed** |

**Not requiring an ADR:** governance-parameter-only changes (§6's `N`, §11's duration values) — these ride the existing `params: BTreeMap<String, u64>` bag exactly as `probation_period_days` was already scoped to, and per governance policy §27, ship as ordinary parameter updates once the schema that reads them (ADR-B) exists. The KYC/enrollment service's own internal API design is likewise not an ADR — it is an external system outside this Rust crate's `spec/` scope; only the boundary it crosses into Admin DA (ADR-A's delegation certificate) is a `spec/` concern.

---

## Per-ADR detail — superseded by the drafted ADRs

The scope notes originally planned here (this section, pre-drafting) have been superseded by the actual drafted ADRs, which contain the full Context/Decision/Alternatives-rejected/Consequences/Related-ADRs/Test-vector-requirements text. See the five files linked in the table above. The relationship-to-ADR-0011 question originally left open for ADR-B's author (amend-in-place vs. new-ADR-citing-0011) was resolved during drafting: **ADR 0030 is filed as a new, higher-numbered ADR that explicitly cites and reuses ADR 0011's schema/aggregation rule unchanged (ADR 0030 §1), rather than amending ADR 0011 in place** — this preserves ADR 0011's own historical record intact while making the extension's scope (five states, not one boolean) unambiguous in a document of its own.

---

## Cross-ADR Consistency Audit

Performed after all five ADRs existed together, per this task's explicit instruction. Checked: ADR-A (operator identity) → ADR-C (N-node cap) → ADR-B (probation) → ADR-D (health measurement) → ADR-E (public identifier), verifying they form one coherent system.

| Check | Result | Evidence |
|---|---|---|
| No circular dependency | **Pass** | Dependency order is strictly linear: ADR 0029 (A) depends on nothing new; ADR 0030 (B) depends on ADR 0029; ADR 0031 (C) depends on ADR 0029 + ADR 0030; ADR 0032 (D) depends on ADR 0030 (consumed by, not depended on); ADR 0033 (E) depends on ADR 0029 + ADR 0030. No ADR's "Related ADRs" section names a dependency that itself (directly or transitively) depends back on it. |
| No contradictory fields | **Pass** | Each new consensus-visible sibling field has exactly one owning ADR: `membership_state` is defined once, in ADR 0030 §2 (not redefined or shadowed in ADR 0031/0032/0033); `operator_reference` is defined once, in ADR 0033 §2 (ADR 0029 explicitly disclaims owning any consensus field, ADR 0029 §9: "not itself a consensus document field"). `first_seen_period` is reused verbatim from ADR 0011 by ADR 0030, never redefined. |
| No conflicting revocation semantics | **Pass** | `revocations[]`'s existing write-once carry-forward mechanism (`consensus.rs:484-495`) is reused unmodified by every ADR that touches revocation (0029 §7-8, 0030 §9, 0031 §7). Exactly one new addition exists — the `OperatorID`→cascade-to-delegated-nodes propagation — owned solely by ADR 0029 §8, referenced (not redefined) by ADR 0030/0031. No ADR proposes a second, competing revocation pathway. |
| No inconsistent identity definitions | **Pass** | `OperatorID` is defined exactly once (ADR 0029 §1); every other ADR (0030, 0031, 0033) references that definition by name and does not restate or vary its fields. `NodeIdentity` is confirmed unchanged by all five ADRs (each states this explicitly in its "Does not affect" header line). `OperatorIdentity != NodeIdentity` is stated verbatim in ADR 0029 §3, and no other ADR contradicts it. |
| No privacy leak | **Pass** | Every ADR that touches consensus visibility (0030 §10/§19-equivalent, 0033 §5-§8) independently confirms no PII/KYC-data path exists in its own new fields, and ADR 0033 §6-§7 performs the linkability analysis this task explicitly required rather than assuming governance policy §20's disclosure decision was risk-free. `GuardId`/B′ is confirmed untouched by name in ADR 0029 §10 and ADR 0033 §8 — checked independently in both places, consistently. |
| No duplicate credential concept | **Pass** | `DelegationCertificate` (ADR 0029) is the only signed operator-to-node artifact defined across all five ADRs; `MeasurementRecord` (ADR 0032) is a structurally distinct artifact (prober-to-node-health, not operator-to-node-identity) with no field overlap or naming collision. Neither ADR reuses or repurposes `admission.rs`'s existing token concept. |
| No duplicate `OperatorID` | **Pass** | `OperatorID` is defined once (ADR 0029 §1); ADR 0033's `operator_reference` field carries `operator_id: String` **by reference**, not a second definition of the type. |
| No competing probation fields | **Pass** | `membership_state` (ADR 0030) is the single source of truth for enrolled/probation/admitted/suspended/revoked state; ADR 0031's cap-counting rule (§2) and ADR 0032's health-measurement consumption (§7/§13) both *read* this one field rather than maintaining independent probation-state tracking of their own. |
| No conflicting authority role | **Pass** | Admin DA and Trust Anchor's existing roles, key-custody model, and the unmodified 21-step `validate_candidate` sequence are reused identically across ADR 0029 (intake), ADR 0031 (policy closure at step 19), and ADR 0032 (Admin DA-operated prober) — no ADR introduces a competing or overlapping authority role; the Operator Verification Authority (governance policy §24) is consistently kept outside DirAuth's trust computation in every ADR that mentions it (0029 §7). |

**Conclusion: the five ADRs are internally consistent.** No conflict was found requiring the drafting to stop and be re-scoped.

## Frozen-Architecture Protection — explicit verification

Checked against every item this task named:

- **V3 handshake, `EXTEND`/`EXTENDED`, onion routing, traffic encryption, wire-cell geometry:** not touched by any of the five ADRs — each ADR's header explicitly states this in its "Does not affect" line, and none defines a new packet type, cell field, or handshake message.
- **Existing `NodeIdentity`:** unchanged — ADR 0029 §3 states this as a hard, binding constraint (`node_install::generate_identity` reused as-is).
- **Existing `GuardId` behavior:** unchanged — confirmed independently in ADR 0029 §10 and ADR 0033 §8; no ADR adds an `OperatorID`-to-`GuardId` binding.
- **B′:** unchanged — `PRODUCTION_SETTLEMENT_ENABLED` remains an untouched, compile-time `false` constant; no ADR modifies any file under `payments_bprime/`.
- **`revocations[]` semantics:** unchanged — reused verbatim by every ADR that touches revocation (see Cross-ADR audit above); the only addition is the new, additive operator-to-node cascade (ADR 0029 §8), which populates the *existing* array via the *existing* mechanism, never a new array or a new propagation path.
- **Current privacy levels:** not touched — no ADR modifies `PrivacyLevel`/traffic-shaping logic.

**Required consensus-schema changes, identified explicitly (none silent):**

| Field | Owning ADR | Exact placement | Compatibility | Migration |
|---|---|---|---|---|
| `membership_state: Vec<(String, MembershipState)>` | ADR 0030 §2 | Sibling field on `ConsensusVoteContent`/`ConsensusDocument` | `#[serde(default)]`, matching `network_attribution`'s precedent — old documents without this field parse unchanged | None required — additive, absent-by-default on documents predating acceptance |
| `operator_reference: Vec<(String, String)>` | ADR 0033 §2 | Sibling field, same struct | `#[serde(default)]`, same precedent | None required — additive |
| `operator_node_cap`, `probation_period_days_guard`/`_mix`/`_exit` | ADR 0031 §2, ADR 0030 §7 | New entries in the existing `params: BTreeMap<String, u64>` bag | No schema change at all — `params` already exists and already accepts new keys without a wire-format change | None required |

No other consensus-schema change is proposed by any of the five ADRs. `RelayListing`, `RelayDescriptorContent`, and every frozen wire constant remain byte-for-byte as they are today.

---

## Summary

**All five ADRs are now drafted, Status: Proposed.** Three (0029/A, 0030/B, 0031/C) are hard blockers for Phase 1 of `OPERATOR_AND_NODE_ADMISSION_ARCHITECTURE.md`'s Implementation Phases (§25) and must be formally Accepted (a review/sign-off step this drafting task does not itself perform) before any implementation code lands. Two (0032/D, 0033/E) can be drafted and even implemented in parallel but are not required to be Accepted before Phase 1-3 work starts, for the reasons stated in their Priority cells above. The cross-ADR consistency audit and frozen-architecture protection check above found no conflicts, no circular dependencies, and no silent schema changes — every proposed consensus-schema change is named explicitly, with its exact field, compatibility behavior, and migration behavior stated in the table above.
