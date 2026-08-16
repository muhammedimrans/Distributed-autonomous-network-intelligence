# Zero Protocol V2 — Architecture Review Findings

**Review type:** Independent architecture review, pre-Engineering Design
**Scope:** All 30 Version 2 documents, reviewed as one architecture
**Date:** 2026-07-28
**Reviewer:** Independent Principal Protocol Reviewer

---

## Classification

| Class | Definition |
|---|---|
| **Critical** | Engineering Design cannot proceed, or the architecture asserts something unsupportable |
| **Major** | A contradiction, gap, or ambiguity that will produce incompatible implementations or a false claim |
| **Minor** | A defect that degrades clarity or maintainability without blocking work |
| **Editorial** | Presentation or consistency issue with no technical consequence |
| **Informational** | Observation requiring no action |

Identifiers are `AR-<class>-<nn>` and are permanent.

**Totals:** 7 Critical · 12 Major · 5 Minor · 3 Editorial · 2 Informational

---

## Critical

### AR-C-01 — Packet construction is undecided, so §6 cannot be designed

**Evidence.** ADR-005 states the bespoke-versus-adopted question is "deliberately open" and assigns the
burden of proof to retention. Specification §6 carries `[Pending Decision: ADR-005]` and states it
"MUST NOT be read as endorsing either."

**Impact.** §6 is the packet architecture — the layer every other layer depends on. Engineering cannot
produce a wire format, a key schedule, or a test vector set without knowing whether it is specifying a
construction or integrating one. If Engineering picks, Engineering has made the architectural decision
the ADR process exists to prevent. If Engineering waits, Phase 3 cannot begin for the packet layer,
which blocks §5, §7, §12, and §13 transitively.

**Recommendation.** Complete the ADR-005 evaluation and issue an amending ADR before Phase 3 opens.
This is a decision, not a verification; it is not blocked by any finding and can be made now.

**Priority.** Immediate. Highest-value single action available.

---

### AR-C-02 — Congestion control is mandated out of existence with no replacement

**Evidence.** INV-ROUTE-02 and Specification §7.2 forbid relays from retaining any predecessor-successor
association. ADR-006 §Risks acknowledges "congestion control without circuit state is unresolved… no
mechanism is currently proposed." Specification §17.2 lists it as a known gap. Specification §7
(Circuit Architecture) contains no flow-control or congestion section at all.

**Impact.** This is the most serious gap in the architecture. A network carrying interactive traffic
requires congestion response; the architecture removes the conventional basis for it and specifies
nothing in its place. Engineering will be forced to invent one, and a congestion mechanism is
unavoidably architectural — it determines observable timing behaviour and therefore interacts directly
with INV-COVER-01 (traffic-independent emission) and INV-COVER-02 (non-periodic emission). Any scheme
Engineering invents risks silently violating both.

**Recommendation.** A dedicated ADR is required before Phase 3. The interaction with the emission
schedule must be resolved architecturally, because a congestion signal that modulates emission is a
direct violation of the cover-traffic invariants.

**Priority.** Immediate.

---

### AR-C-03 — "Activity context" is defined circularly; isolation is unimplementable

**Evidence.** Glossary: *"Activity context — A grouping of a user's traffic that MUST be carried on a
path separate from other groupings."* This defines the unit by the requirement placed on it, not by
what determines the grouping. Specification §11.3 requires isolation "by destination context" without
defining context. ADR-014 §Future Work lists granularity as undetermined and notes "the isolation
pattern itself carries information."

**Impact.** INV-EXIT-02 is unverifiable — there is no way to test whether contexts are correctly
separated when "context" is undefined. Two independent implementations will choose different
granularities (per-destination-address, per-registered-domain, per-application, per-tab) and produce
materially different privacy properties while both claiming conformance. Granularity is architectural
because it determines both the privacy gained and the path count required, which feeds back into
ADR-010's diversity constraints at current network scale.

**Recommendation.** Define the isolation unit normatively in an amending ADR. Until then §11.3 should
be marked `[Pending Decision]` rather than presented as a requirement.

**Priority.** Immediate.

---

### AR-C-04 — Reply-block exhaustion behaviour is unspecified

**Evidence.** Specification §7.4 states exhaustion "stalls the return direction, which is a failure
mode with no analogue in a stateful design" — a description, not a requirement. ADR-006 identifies
supply management as "the principal risk" and "the most likely source of user-visible failure in
Version 2." No document specifies what an implementation MUST do when supply is exhausted.

**Impact.** The options — stall silently, signal upstream, drop, degrade — have different observable
consequences and therefore different security properties. A signal is a new wire-visible event and
potentially a side channel (supply correlates with expected return volume, which §7.4 itself flags).
Engineering choosing among these is choosing architecture. Implementations will diverge on a path that
is exercised constantly.

**Recommendation.** Specify exhaustion behaviour normatively, including whether any signal is emitted
and how it is concealed if so.

**Priority.** Immediate.

---

### AR-C-05 — Three Critical findings bypass the ADR layer entirely

**Evidence.** Mechanical trace of all 86 findings: `ZP-C-12`, `ZP-C-68`, and `ZP-C-69` have no
governing ADR. The Traceability document routes them to "Engineering Design." Five High findings
(`ZP-H-13`, `ZP-H-77`, `ZP-H-78`, `ZP-H-83`, `ZP-H-85`) are likewise unrouted.

**Impact.** The required chain is Finding → ADR → Architecture → Invariant. These break it at the first
link. `ZP-C-12` is the most serious instance: it is the named ratification blocker for ADR-001, the
foundational decision on which §3, §5, and INV-WIRE-03 rest — yet it has no ADR of its own, so there is
no recorded decision about what to do if the finding is confirmed. The architecture assumes the
favourable outcome without documenting the unfavourable branch.

`ZP-C-68` and `ZP-C-69` (fail-closed behaviour, address-family leakage) are covered by INV-IMPL-01 and
INV-LEVEL-03, so they reach an invariant — but via no decision. Their classification as "Engineering
Design" is defensible for the mechanism and indefensible for the requirement: whether the system fails
closed is architectural.

**Recommendation.** Issue an ADR covering client leak containment (`ZP-C-68`, `ZP-C-69`, `ZP-M-70`).
For `ZP-C-12`, record the contingency: what the architecture becomes if the finding is confirmed.

**Priority.** Immediate.

---

### AR-C-06 — 64% of invariants are unverifiable; the architecture is a hypothesis

**Evidence.** ARCHITECTURE_INVARIANTS §12: 25 of 39 invariants are `Pending Ratification`, blocked on
eight findings (`ZP-C-07`, `ZP-C-12`, `ZP-C-15`, `ZP-C-28`, `ZP-C-36`, `ZP-H-26`, `ZP-M-04`,
`ZP-M-66`). No ADR is `Accepted`. No specification section is `Ratified`.

**Impact.** The documentation is candid about this and the marking discipline is applied consistently —
that is not in dispute. The consequence is: an architecture in which the majority of enforceable
properties cannot yet be enforced is not an architecture that Engineering Design can be written
against. Any Phase 3 work touching a Pending Ratification section is speculative and may be discarded.

Note also that these eight findings are all *verification* tasks against existing code, not research.
They are individually small. Their unresolved state is a scheduling artefact, not a technical
obstacle — which makes the current position harder to justify, not easier.

**Recommendation.** Execute all eight verifications as a single work item before any Phase 3 activity.
This is estimated at days, not weeks, and unblocks the majority of the architecture.

**Priority.** Immediate — and this is the cheapest item on the list.

---

### AR-C-07 — Rate ladder parameters are the observable, and they are undefined

**Evidence.** Specification §12.3 requires "a small discrete set of emission rates" with "a minimum
dwell time" and rate-limited transitions. No rung count, no spacing, no dwell duration, no transition
policy is specified anywhere. ADR-013 §Future Work: "rung count, spacing, dwell times, and transition
policy are all unset, and a poor choice produces either a new fingerprint or unusable throughput."

**Impact.** These parameters *are* the wire image for timing. INV-COVER-03 requires that rung occupancy
not disclose protection level; that property cannot be verified against unspecified rungs. A ladder
with too few rungs is unusable; too many approximates a continuous rate and defeats the mechanism. This
is not tuning — the parameter set determines whether §12 delivers its property at all, which makes it
architectural under the document set's own criterion (§README.md §5: "a statement belongs here if
changing it would change what the protocol *is*").

**Recommendation.** Specify the ladder structure normatively — rung count and the rule relating rungs
to each other — even if exact rates are deferred to measurement.

**Priority.** Immediate.

---

## Major

### AR-J-01 — Specification §15 and §16 duplicate the invariant catalogue with no cross-reference

**Evidence.** §15 lists 15 numbered "Security Invariants"; §16 lists 18 constraints `C1`–`C18`. Neither
contains a single `INV-*` identifier. Mechanical check confirms zero cross-references. Overlaps are
direct: §16 `C4` restates INV-AUTH-01; `C9` restates INV-ROUTE-02; `C11` restates INV-WIRE-01; `C10`
restates INV-PKT-03.

**Impact.** Three parallel expressions of the same requirements with three identifier schemes. They
will diverge — this is the same defect class the architecture itself identifies in ADR-014 as the root
cause of Version 1's egress policy divergence, reproduced in its own documentation. A reader amending
one will not know to amend the others, and a conformance claim against §16 does not establish
conformance against `INV-*`.

**Recommendation.** Make §15 and §16 reference-only tables citing `INV-*` identifiers, with the
catalogue as the single source. Delete restated text.

**Priority.** High.

---

### AR-J-02 — L1 contradicts two invariants

**Evidence.** Specification §5.3 permits "post-entry path" variation, visible to the entry node,
applying "only at L1." Specification §4.2 states that at L1 the entry node observes both the client
address and the destination.

Against INV-WIRE-02: *"Actual path length MUST NOT be inferable from any packet."* At L1 the entry node
infers it — the invariant is stated absolutely with no L1 exception.

Against INV-ROUTE-02: *"A relay MUST NOT retain state associating traffic received from one peer with
traffic sent to another."* At L1 the entry node forwards to the destination and must associate return
traffic with the originating client. That is precisely the forbidden association.

**Impact.** L1 as specified cannot satisfy the invariants as written. Either the invariants require
scoping exceptions, or L1 requires redefinition. An implementer following the invariants literally
cannot implement L1; one following §4.2 violates two invariants.

**Recommendation.** Resolve explicitly. If L1 is exempt, the invariants must say so and the exemption
must be justified in ADR-001 or ADR-002.

**Priority.** High.

---

### AR-J-03 — Specification and Security Model make conflicting normative claims about L3

**Evidence.** Specification §4.2 (L3): *"**Guarantees:** everything L2 guarantees, plus resistance to
correlation by A-TWO."* Security Model §2 classifies traffic-analysis resistance as **Conditional** and
endpoint anonymity as **Conditional**, and §15 concludes: *"Zero Protocol Version 2 provides
confidentiality and per-hop unlinkability, and does not provide anonymity."*

**Impact.** Two normative documents state different things about the flagship property. The
Specification's conditions are present but appear under a separate "Does NOT guarantee" heading and do
not qualify the word "Guarantees." A reader — including a downstream implementer or a journalist —
reading §4.2 alone will conclude the property is delivered. This is the exact failure mode the document
set identifies as Version 1's central defect.

**Recommendation.** §4.2 should not use "Guarantees" unqualified. Use the Security Model's
classification vocabulary (Guaranteed / Conditional / Partial / Not provided) in both documents.

**Priority.** High.

---

### AR-J-04 — INV-ROUTE-02's scope is undefined; exits and entries necessarily hold state

**Evidence.** INV-ROUTE-02 constrains "a relay." The Glossary defines *relay* as "an intermediate node."
Exits are excluded by that definition — but §11.4 requires exits to maintain per-client resource
allocation and flow tables, which are exactly predecessor-successor associations. Mechanical check
confirms INV-ROUTE-02 contains no mention of exits.

**Impact.** The statelessness invariant is silent on the two roles that demonstrably require state.
An implementer cannot determine whether exit flow tables violate it. If they do, exits are
unimplementable; if they do not, the invariant needs an explicit scope statement and a rationale for
why exit-held state is acceptable when relay-held state is not.

**Recommendation.** State the scope explicitly and justify the asymmetry.

**Priority.** High.

---

### AR-J-05 — INV-LEVEL-02 asserts a property the Threat Model concedes cannot hold

**Evidence.** INV-LEVEL-02: *"Software on the client device MUST NOT be able to change level."*
Threat Model A-LOCAL residual: *"Same-privilege isolation on general-purpose operating systems is weak.
A-LOCAL with the user's privileges can read client state, and the architecture does not claim
otherwise."*

**Impact.** An invariant is by the document set's own definition a property whose violation makes an
implementation non-conforming. This one is unachievable on the stated platforms against the stated
adversary. Either the invariant must be weakened to what is achievable (e.g. no protocol mechanism
permits programmatic change; OS-level protection is out of scope), or A-LOCAL must be reclassified.
As written it is an unmeetable requirement, which devalues the invariant catalogue generally.

**Recommendation.** Restate as a protocol-scope requirement with the OS limitation acknowledged inline.

**Priority.** High.

---

### AR-J-06 — T9 is load-bearing and unfalsifiable

**Evidence.** Threat Model T9 ("the network has sufficient independently operated nodes") is marked
"currently false" and identified as gating every anonymity property. Security Model §7 makes anonymity
conditional on it. No document defines *sufficient*: no node count, no operator count, no
jurisdictional diversity measure, no method of evaluation.

**Impact.** The single most consequential precondition in the architecture cannot be tested, claimed
met, or planned toward. Specification §2.6 requires implementations to "surface the current network
scale to users so that users can assess whether the conditions for the stated guarantees are met" —
users cannot assess against an undefined threshold, and neither can the project. This also makes the
Security Model's central conclusion permanently unrevisable.

**Recommendation.** Define a threshold, or an explicit method for deriving one, in an amending ADR.
An approximate, justified figure is far more useful than none.

**Priority.** High.

---

### AR-J-07 — Two Critical hidden-service findings reach no invariant

**Evidence.** Mechanical trace: `ZP-C-54` (address truncation) and `ZP-C-55` (descriptor protection
derived from public data) appear in ADR-011 and in Specification §10, but in no invariant. 36 findings
overall have no invariant.

**Impact.** The invariant catalogue is the enforceable layer; requirements outside it have no
verification method and no conformance test. The two most severe hidden-service defects are therefore
architecturally acknowledged and not enforceable. Given that §10.8 already concedes the subsystem
cannot deliver its purpose at current scale, the absence of enforcement compounds a subsystem already
identified as the weakest for the highest-risk users.

**Recommendation.** Add invariants for address-to-key uniqueness and descriptor confidentiality against
the storing node, each with a verification method.

**Priority.** High.

---

### AR-J-08 — Five architectural domains have no governing decision

**Evidence.** No ADR exists for: **recovery** (§7.8 states requirements with no decision behind them);
**operator model** (admission, removal, accountability); **governance** (how authorities are selected —
ADR-009 requires jurisdictional independence but specifies no process); **deployment**; **identity
lifecycle** (establishment, revocation, re-keying, distinct from ADR-005's key rotation).

**Impact.** ADR-009's central security property — authority independence — rests on a governance
process that does not exist as a decision. The Security Model classifies authenticity as Conditional on
T4/T5, both "currently false," with no documented path to making them true. Operator model and
deployment gaps mean ZP-M-86, the binding constraint on the entire system per the Security Model, has
no decision addressing it.

**Recommendation.** At minimum, a governance ADR covering authority selection and an identity-lifecycle
ADR. Recovery may be folded into an amended ADR-006.

**Priority.** High.

---

### AR-J-09 — Goals use RFC 2119 language inconsistently

**Evidence.** Specification §1.3: G1, G2, G3 use SHOULD; G4, G5, G6 use MUST. §0.1 states normative
keywords are to be interpreted per RFC 2119 wherever capitalised.

**Impact.** As written, routing unlinkability (G1), traffic-analysis resistance (G2), and post-quantum
confidentiality (G3) are optional, while path integrity (G4) is mandatory. That is not the intended
relationship and contradicts the rest of the document, which treats G1–G3 as central. Goals should not
carry normative force at all — requirements belong in the numbered sections — or should carry it
uniformly.

**Recommendation.** Remove RFC 2119 keywords from §1.3 and express goals descriptively.

**Priority.** Medium-High.

---

### AR-J-10 — "Surface" is used normatively and never defined

**Evidence.** Specification §9.4: clients "MUST surface the reduced protection." §7.8: "MUST surface
that condition." §2.6: "MUST surface the current network scale." INV-TRUST-05 and INV-LEVEL-03 depend
on the term. It appears in no glossary entry.

**Impact.** A normative requirement with an undefined verb. Implementations will range from a log line
to a blocking modal, all claiming conformance. Because the requirement exists specifically to prevent
silent degradation, an implementation satisfying it with a debug log defeats its purpose while
conforming to its text.

**Recommendation.** Define "surface" in the Glossary with a minimum bar (user-visible, requiring
acknowledgement, not dismissible by default).

**Priority.** Medium-High.

---

### AR-J-11 — Delay class count is unspecified but determines a stated residual risk

**Evidence.** Specification §5.3: the number of delay classes "MUST be the minimum the level structure
requires." ADR-004: "Two classes is the working assumption," listed under Future Work as unvalidated.
Threat Model R7 identifies delay-class inference by a path node as a residual risk "bounded by class
count."

**Impact.** "The minimum the level structure requires" is not a specification — it is a constraint whose
value depends on the level structure, which permits either two (L1/L2 ≈ 0, L3/L4 high) or more.
Engineering choosing the count is choosing the magnitude of an acknowledged residual risk.

**Recommendation.** State the count normatively.

**Priority.** Medium-High.

---

### AR-J-12 — Interaction between emission rate and per-hop delay is unspecified

**Evidence.** §12.3 requires a rate ladder; §5.4 requires memoryless per-hop delay with a bound "far
enough into the tail" that memorylessness is undisturbed. ADR-004 requires nodes to reject out-of-range
delays and to bound queue memory. No document addresses what happens when a client at a high rung emits
into a path applying large delays.

**Impact.** Queue occupancy at a mix is a function of arrival rate × delay, both of which the
architecture governs separately and neither of which is bounded jointly. A node's queue memory bound
(ADR-004) may be exceeded by conforming traffic. Engineering will have to define admission behaviour —
architectural, because dropping conforming traffic is observable and rejecting it is a signal.

**Recommendation.** Specify the joint constraint, or specify node behaviour when the bound is reached.

**Priority.** Medium-High.

---

## Minor

### AR-N-01 — "Circuit" and "path" are used interchangeably against the Glossary's own guidance

**Evidence.** Glossary marks *path* preferred and notes "circuit" carried a stateful implication in
Version 1 that "MUST NOT" apply in Version 2. The Specification uses "circuit" 38 times and "path" 52
times; §7 is titled "Circuit Architecture"; the state machine uses both.

**Impact.** The deprecated term is used in a section heading of the authoritative document, undermining
the deprecation and reintroducing the stateful connotation the Glossary warns against.

**Recommendation.** Normalise to *path*, or drop the preference.

**Priority.** Medium.

---

### AR-N-02 — Forbidden transition F11 cites a finding that does not support it

**Evidence.** State machine F11 ("Node load → altered delay or processing observable in traffic") cites
`ZP-H-03`, which concerns sender-chosen versus node-chosen delay, not load-adaptive behaviour.

**Impact.** Weak traceability link; F11 is a correct requirement derived from ADR-004's reasoning rather
than from the finding.

**Recommendation.** Cite ADR-004 §Why This Decision Was Chosen, or record a new finding.

**Priority.** Low.

---

### AR-N-03 — Reserved extension points carry no invariant

**Evidence.** §17.1 requires that routing information "MUST reserve capacity" and that maximum path
length "MUST exceed" operating length. Neither appears in the invariant catalogue.

**Impact.** Normative requirements with no verification method; likely to be optimised away by
Engineering as unused capacity.

**Recommendation.** Promote both to invariants.

**Priority.** Low.

---

### AR-N-04 — ADR-002's product framing conflicts with ADR-013's throughput model

**Evidence.** ADR-002 describes L1 as "Full speed. Works with video and calls." ADR-013 caps throughput
at the occupied rung; ADR-001 accepts that L1 "inherits the full packet geometry and sending schedule
and is consequently slower and more bandwidth-hungry."

**Impact.** An earlier ADR's user-facing text asserts a capability a later ADR removes. Specification
§4.2 correctly omits the claim, so the defect is confined to the ADR set — but ADRs are permanent
records and this one is now misleading.

**Recommendation.** Amend ADR-002's L1 description, noting the supersession.

**Priority.** Low.

---

### AR-N-05 — Section-level status markers are too coarse for §4

**Evidence.** §4 carries three statuses in one header line: Provisional for the structure, Pending
Ratification (`ZP-C-28`) for L3, Pending Ratification (`ZP-H-49`) for L4.

**Impact.** A reader cannot determine at a glance which parts of §4 are usable. The marker discipline
is otherwise applied cleanly.

**Recommendation.** Move markers to subsection level where a section is heterogeneous.

**Priority.** Low.

---

## Editorial

### AR-E-01 — Specification §2 restates the Threat Model with divergent detail
The Specification declares §2 "subordinate" to `THREAT_MODEL.md`, then restates adversary classes with
a different level of detail. Two expressions of the same content will diverge. Recommend §2 become a
pointer with the class table only.

### AR-E-02 — README's Provisional definition conflicts with §16's binding force
`README.md` §2 states Provisional material is "For planning. Not for implementation." Specification §16
states its constraints are "Binding on Phase 3 and Phase 5," and 14 invariants are Provisional. The
status vocabulary does not distinguish "not yet ratified" from "not yet binding."

### AR-E-03 — Traceability document is generated but carries no regeneration marker
`ARCHITECTURE_DECISION_TRACEABILITY.md` states it is "generated from the source documents" but has no
provenance stamp or regeneration instruction. It will silently go stale.

---

## Informational

### AR-I-01 — Marking discipline is applied consistently
Mechanical check found zero dangling `ADR-*`, `INV-*`, or `ZP-*` references across all 30 documents, and
every specification section except front matter and history carries a status marker. This is noted
because the defects above are substantive rather than clerical.

### AR-I-02 — The eight blocking findings are verification tasks, not research
All eight are code-inspection or measurement questions against an existing implementation. Their
unresolved state is a sequencing choice rather than a technical obstacle, which materially affects the
readiness assessment in `ARCHITECTURE_READINESS.md`.

---

## Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-28 | Independent Principal Protocol Reviewer | Initial review findings. |
