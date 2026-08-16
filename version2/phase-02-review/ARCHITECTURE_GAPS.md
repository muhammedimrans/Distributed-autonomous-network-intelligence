# Zero Protocol V2 — Architecture Gaps

**Review type:** Independent architecture review
**Purpose:** Every architectural question Engineering Design would be forced to answer
**Date:** 2026-07-28

---

## 1. Basis

`version2/README.md` establishes that Engineering Design answers *how*, and that architectural
questions are resolved through the ADR process. A gap exists wherever Engineering cannot proceed
without making a decision that changes **what the protocol is** — the document set's own criterion for
architectural significance (`adr/README.md` §1).

This document enumerates those points. Each is stated as the question Engineering would face, with the
consequence of leaving it to Engineering.

---

## 2. Blocking gaps — Engineering cannot proceed

### G-01 — Which packet construction?

**Question.** Is the packet construction specified by this project or adopted from an existing
reviewed source?

**Status.** Open by design. ADR-005 assigns the burden of proof to retention and defers the evaluation
to Phase 2, which has not performed it.

**If Engineering decides.** Engineering selects the protocol's core cryptographic construction —
unambiguously architectural, and the decision the ADR process exists to capture. It also determines
whether Phase 3 writes a specification or an integration profile, which are different documents.

**Blocks.** Specification §6 entirely; §5, §7, §12, §13 transitively.
**Finding.** AR-C-01.

---

### G-02 — How is congestion controlled without relay state?

**Question.** What mechanism responds to congestion, given that INV-ROUTE-02 forbids the per-circuit
state on which conventional mechanisms depend?

**Status.** Unspecified. ADR-006 records it as unresolved with "no mechanism currently proposed."
Specification §7 has no flow-control section.

**If Engineering decides.** Any congestion mechanism modulates sending behaviour, which is directly
constrained by INV-COVER-01 (rate independent of real traffic) and INV-COVER-02 (non-periodic
emission). Engineering could satisfy congestion control and silently violate both — the resulting
system would appear to work while failing its central privacy property.

**Blocks.** Specification §7; interacts with §12.
**Finding.** AR-C-02.

---

### G-03 — What is an activity context?

**Question.** What determines the isolation unit — destination address, registered domain, application,
user-visible context, or something else?

**Status.** Circularly defined. ADR-014 lists granularity as undetermined and notes the isolation
pattern may itself be identifying.

**If Engineering decides.** Granularity determines both the privacy delivered and the number of
concurrent paths required, which feeds back into ADR-010's diversity constraints — constraints already
flagged as possibly unsatisfiable at current scale. Two conforming implementations would deliver
materially different privacy.

**Blocks.** Specification §11.3; INV-EXIT-02 verification.
**Finding.** AR-C-03.

---

### G-04 — What happens when reply blocks are exhausted?

**Question.** Stall, signal, drop, or degrade?

**Status.** Described as a consequence, never specified as a requirement.

**If Engineering decides.** A signal is a new wire-visible event; §7.4 itself notes that supply
correlates with expected return volume, so any signalling is a candidate side channel. Silent stalling
is a usability failure that will be diagnosed as a network fault.

**Blocks.** Specification §7.4.
**Finding.** AR-C-04.

---

### G-05 — What is the rate ladder?

**Question.** How many rungs, in what ratio, with what dwell time and transition policy?

**Status.** Unspecified. ADR-013 records all four parameters as unset.

**If Engineering decides.** These parameters constitute the timing wire image. INV-COVER-03 cannot be
verified against an unspecified ladder, and a poor structure produces either a new fingerprint or
unusable throughput — both architectural outcomes.

**Blocks.** Specification §12.3; INV-COVER-03 verification.
**Finding.** AR-C-07.

---

## 3. Significant gaps — Engineering can proceed but will make architectural choices

### G-06 — How many delay classes?

Specification §5.3 says "the minimum the level structure requires," which is a constraint, not a value.
ADR-004 treats two as an unvalidated assumption. The count bounds residual risk R7 (delay-class
inference by a path node). **Finding:** AR-J-11.

### G-07 — What bounds mix queue occupancy?

Emission rate and per-hop delay are each bounded separately, never jointly. Queue occupancy is their
product. Node behaviour when a bound is reached — drop, reject, or defer — is unspecified, and each
option is observable. **Finding:** AR-J-12.

### G-08 — What does "surface" require?

Used normatively in five places to prevent silent degradation. An implementation satisfying it with a
log line conforms textually and defeats the purpose. **Finding:** AR-J-10.

### G-09 — Does exit and entry state violate INV-ROUTE-02?

The invariant names only relays; exits demonstrably require flow state and L1 entries require return
association. Engineering must decide whether this is permitted. **Finding:** AR-J-04, AR-J-02.

### G-10 — What is "sufficient scale"?

T9 gates every anonymity property with no threshold and no derivation method. Engineering cannot
implement §2.6's requirement to surface scale "so that users can assess whether the conditions are
met." **Finding:** AR-J-06.

### G-11 — What are the epoch and key rotation periods?

Specification §13.4 requires that epoch length and rotation period be chosen together and states the
trade-off, but neither is specified. These determine replay exposure, forward-secrecy window, and
detection memory. Arguably a parameter; treated here as significant because §13.4 explicitly forbids
choosing them independently, which is a coupling Engineering must be told about — and is.

### G-12 — What is the maximum supported path length?

INV-WIRE-02 requires padding to a maximum exceeding operating length; ADR-003 suggests a range without
selecting. The value determines per-packet overhead for every user.

---

## 4. Domain gaps — no governing decision exists

Domains for which the review found no ADR, and which the prompt's checklist identifies as candidates.

| Domain | Status | Consequence |
|---|---|---|
| **Recovery** | §7.8 states requirements with no ADR behind them | Requirements without recorded reasoning; cannot be evaluated or amended through the process |
| **Operator model** | None | Admission, removal, and accountability undefined; ZP-M-86 has no decision addressing it |
| **Governance** | None | ADR-009's central property (authority independence) rests on a non-existent process; T4/T5 have no path to becoming true |
| **Deployment** | None | Cutover readiness criteria (ADR-015 Future Work) undefined |
| **Identity lifecycle** | Partial (ADR-005, ADR-009 cover key rotation) | Identity establishment, revocation, and re-keying not decided |

**Finding:** AR-J-08.

Domains explicitly checked and found **adequately covered**: trust (ADR-009), routing (ADR-003/004/005),
replay (ADR-012), versioning (ADR-015), cover traffic (ADR-013), transport (ADR-008), directory
(ADR-009), hidden services (ADR-011), exit isolation (ADR-014).

---

## 5. Gaps the architecture declares but does not close

Recorded in Specification §17.2 as known gaps. Listing them here confirms they are deliberate, not
overlooked — but three of them block work rather than merely deferring it.

| Declared gap | Blocking? |
|---|---|
| Congestion control without relay state | **Yes** — G-02 |
| Entry point distribution | No — blocks a claim, not a design |
| Website fingerprinting defence | No — explicitly not claimed |
| Naming model | No — hidden services deferred |
| Incentive layer | No — retain/remove undecided, no dependency |

---

## 6. Summary

| Category | Count |
|---|---:|
| Blocking gaps | **5** |
| Significant gaps | **7** |
| Domain gaps (no ADR) | **5** |
| Declared gaps that block | **1** (counted in blocking) |

**Engineering Design cannot begin on Specification §6, §7, §11.3, or §12.3.** Those four sections
account for the packet layer, the circuit layer, exit isolation, and the emission schedule — which is
to say, the majority of the protocol's substance.

---

## Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-28 | Independent Principal Protocol Reviewer | Initial gap analysis. |
