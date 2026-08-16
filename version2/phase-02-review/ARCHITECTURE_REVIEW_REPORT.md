# Zero Protocol V2 — Architecture Review Report

**Review type:** Independent formal architecture review, pre-Engineering Design
**Scope:** All 30 Version 2 documents, reviewed as a single architecture
**Reviewer:** Independent Principal Protocol Reviewer
**Date:** 2026-07-28
**Recommendation:** **NOT READY**

---

## 1. Terms of reference

This review determines whether Zero Protocol Version 2's architecture is sufficiently complete,
internally consistent, and technically sound to proceed into Engineering Design, on the assumption that
it will become a public protocol specification.

The review produced no changes to any Version 2 document. It produces seven artefacts:

| Document | Contents |
|---|---|
| `ARCHITECTURE_REVIEW_REPORT.md` | This document — scope, method, answers to the seven review questions |
| `ARCHITECTURE_FINDINGS.md` | 29 classified findings with evidence, impact, recommendation, priority |
| `ARCHITECTURE_CONSISTENCY_REPORT.md` | Reference integrity, terminology, duplication, contradictions |
| `ARCHITECTURE_GAPS.md` | Every architectural question Engineering would be forced to answer |
| `TRACEABILITY_VALIDATION.md` | Independent trace of all 86 findings through the required chain |
| `ARCHITECTURE_RISKS.md` | 12 risks arising from the architecture's own decisions and assumptions |
| `ARCHITECTURE_READINESS.md` | Scoring, exit criteria, and the readiness recommendation |

---

## 2. Method

Documents were reviewed together, never in isolation. Two techniques were combined.

**Mechanical validation.** All 30 documents were parsed to check reference integrity, status-marker
coverage, identifier collisions, requirement duplication, and normative-keyword distribution. All 86
findings were traced independently through the Finding → ADR → Architecture → Invariant chain, without
relying on the project's own traceability document — which was itself regenerated and compared.

**Cross-document reading.** Contradictions were identified by reading paired documents that make claims
about the same subject: the Specification against the Invariants; the Specification against the Security
Model; the Invariants against the Threat Model; each ADR against the sections it governs.

---

## 3. Answers to the review questions

### 3.1 Is the architecture internally consistent?

**Partially.** Reference integrity is clean — zero dangling references across 30 documents. The decision
graph is acyclic. Document-type boundaries are maintained without exception.

Five contradictions were found, two of them normative:

- **L1 violates two invariants.** INV-WIRE-02 forbids path length being inferable from any packet;
  INV-ROUTE-02 forbids relays retaining predecessor-successor associations. At L1 the entry node does
  both, and neither invariant carries an exception. **There is no correct implementation of the
  architecture as written.** (AR-J-02)
- **The Specification and Security Model disagree about L3.** §4.2 states L3 "Guarantees … resistance
  to correlation"; the Security Model classifies that property as Conditional and concludes the system
  "does not provide anonymity." (AR-J-03)

Additionally, three parallel expressions of overlapping requirements exist — Specification §15, §16, and
the invariant catalogue — with no cross-references and seven confirmed overlaps. This reproduces in
documentation the exact defect the architecture prohibits in code (INV-IMPL-03) and identifies as
Version 1's root cause of policy divergence. (AR-J-01)

### 3.2 Can Engineering Design be written without inventing architecture?

**No.** Five blocking gaps require Engineering to make decisions that change what the protocol is:

| Gap | Consequence if Engineering decides |
|---|---|
| Packet construction undecided (ADR-005) | Engineering selects the core cryptographic construction |
| Congestion control absent | Any mechanism modulates sending behaviour, in direct tension with INV-COVER-01 |
| Activity context circularly defined | Two conforming implementations deliver different privacy |
| Reply-block exhaustion unspecified | Signalling is a candidate side channel; silence is a usability failure |
| Rate ladder structure unspecified | These parameters *are* the timing wire image |

Seven further significant gaps and five domains without any governing decision are catalogued in
`ARCHITECTURE_GAPS.md`.

### 3.3 Does every decision trace Finding → ADR → Architecture → Invariant?

**No. 58% complete.**

- Finding → ADR: 70 / 86. **Three Critical findings bypass the decision layer** (`ZP-C-12`, `ZP-C-68`,
  `ZP-C-69`).
- Finding → Invariant: 50 / 86. **Two Critical findings reach no enforceable property** (`ZP-C-54`,
  `ZP-C-55`, both hidden-service).
- Reverse direction: **complete.** All 39 invariants name an ADR, a finding, and a verification method.

`ZP-C-12` is the most serious break: it is the named ratification blocker for ADR-001, the foundational
decision, yet no ADR records what the architecture becomes if the finding is confirmed. The favourable
outcome is assumed without documenting the alternative.

### 3.4 Does every security property have a threat model, assumptions, constraints, failure conditions, and residual risks?

**Yes, and this is the strongest part of the document set.** Every property in the Security Model is
classified, conditioned, and bounded. The Threat Model records nine trust assumptions and fourteen
residual risks, and marks three assumptions (T4, T5, T9) as currently false.

One defect: **INV-LEVEL-02 asserts a property the Threat Model concedes cannot hold.** The invariant
requires that client-device software be unable to change protection level; A-LOCAL's residual states
same-privilege isolation is weak and "the architecture does not claim otherwise." An unmeetable
invariant devalues the catalogue. (AR-J-05)

### 3.5 Are any guarantees stronger than the evidence?

**One material overstatement.** Specification §4.2 uses "**Guarantees:**" for L3's correlation
resistance. The conditions appear under a separate heading and do not qualify the word. A reader
consulting §4.2 alone — including a downstream implementer or journalist — will conclude the property is
delivered when the Security Model classifies it as Conditional and unachieved. (AR-J-03)

Two claims are notable for being *appropriately* bounded and are recorded here to show the standard the
rest of the document falls short of: censorship resistance is classified "Not provided" despite
substantial mechanism, and anonymity is classified as not currently achieved. Both are unusual and
correct.

**One unfalsifiable precondition.** T9 ("sufficient scale") gates every anonymity property and has no
threshold, no derivation method, and therefore no state in which it can be declared met. (AR-J-06)

### 3.6 Are any architectural decisions missing?

**Five domains have no governing decision:** recovery, operator model, governance, deployment, identity
lifecycle.

Governance is the consequential one. ADR-009 correctly reasons that threshold signing among
non-independent authorities is worse than an honest single authority — then requires independence with
no process for selecting, admitting, removing, or auditing authorities. The Security Model classifies
authenticity as Conditional on assumptions that are currently false, with no documented path to making
them true. (AR-J-08, R-07)

Domains checked and found adequately covered: trust, routing, replay, versioning, cover traffic,
transport, directory, hidden services, exit isolation.

### 3.7 Can independent engineers produce compatible implementations?

**No.** Beyond the blocking gaps, four terms carry normative force without definition:

| Term | Used in | Consequence |
|---|---|---|
| *activity context* | §11.3, INV-EXIT-02 | Circular definition; granularity determines privacy delivered |
| *surface* | §2.6, §7.8, §9.4, two invariants | An implementation satisfying it with a log line conforms textually and defeats the purpose |
| *sufficient scale* | T9, §2.6 | Cannot be implemented or evaluated |
| *minimum the level structure requires* | §5.3 (delay classes) | A constraint, not a value; bounds an acknowledged residual risk |

Terminology is also inconsistent: the Glossary deprecates *circuit* in favour of *path* and warns
against its stateful connotation, yet Specification §7 is titled "Circuit Architecture" and the term
appears 38 times.

---

## 4. Findings summary

| Class | Count | Most significant |
|---|---:|---|
| **Critical** | 7 | Packet construction undecided; congestion control absent; activity context undefined |
| **Major** | 12 | L1 contradicts two invariants; §15/§16 duplication; L3 guarantee overstated |
| **Minor** | 5 | Deprecated terminology in a section heading |
| **Editorial** | 3 | Specification §2 restates the Threat Model |
| **Informational** | 2 | Marking discipline consistent; the eight blockers are verification, not research |

Full detail in `ARCHITECTURE_FINDINGS.md`.

---

## 5. Scoring

| Dimension | Score |
|---|---:|
| Architecture completeness | 5 / 10 |
| Consistency | 6 / 10 |
| Security | 6 / 10 |
| Traceability | 6 / 10 |
| Implementability | **3 / 10** |
| Documentation quality | 8 / 10 |
| Reviewability | 8 / 10 |
| Maintainability | 6 / 10 |
| **Overall readiness** | **4 / 10** |

---

## 6. Recommendation

# NOT READY

Engineering Design **MUST NOT** begin on Specification §6 (packet), §7 (circuit), §11.3 (isolation), or
§12.3 (emission schedule).

**Four independent grounds, each sufficient:**

1. An architectural decision is deliberately unmade (ADR-005, packet construction).
2. Four blocking gaps would force Engineering to invent architecture.
3. 64% of invariants cannot be enforced; no ADR is Accepted; no section is Ratified.
4. Two normative contradictions admit no correct implementation.

**The distance to readiness is short.** Eight verification tasks against existing code, five decisions
requiring no new information, four corrections, and two new ADRs. None is research. Exit criteria are
enumerated in `ARCHITECTURE_READINESS.md` §4.

---

## 7. Reviewer's note on scope

The review was conducted mechanically wherever possible so that its conclusions can be reproduced
independently. Every count in this report — 86 findings, 39 invariants, 30 documents, 58% chain
completeness, zero dangling references — is derived from parsing the source documents and can be
re-derived by any party.

Two limitations should be recorded. First, this review assesses the architecture against its own stated
goals and against general protocol-engineering practice; it does not constitute cryptographic review of
any construction, which the document set correctly identifies as outstanding work. Second, the review
cannot assess whether the eight blocking findings will resolve favourably — only that the architecture
currently assumes they will, and documents no alternative.

---

## Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-28 | Independent Principal Protocol Reviewer | Initial architecture review. Recommendation: NOT READY. |
