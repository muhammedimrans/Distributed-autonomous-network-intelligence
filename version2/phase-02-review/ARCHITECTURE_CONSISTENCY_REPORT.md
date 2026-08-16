# Zero Protocol V2 — Architecture Consistency Report

**Review type:** Independent architecture review
**Method:** Mechanical validation across all 30 documents, plus manual cross-document reading
**Date:** 2026-07-28

---

## 1. Method

All 30 Version 2 documents were parsed and cross-checked programmatically for reference integrity,
status-marker coverage, identifier collision, and requirement duplication. Semantic contradictions were
identified by manual reading of paired documents that make claims about the same subject.

Consistency was assessed against the document set's own rules, principally `version2/adr/README.md` §5
(document-type boundaries), `ZERO_PROTOCOL_V2_ARCHITECTURE_SPECIFICATION.md` §0.3 (precedence), and
`FINDING_STATUS_GUIDE.md` (status semantics).

---

## 2. Reference integrity — PASS

| Check | Result |
|---|---|
| Dangling `ADR-nnn` references | **0** |
| Dangling `INV-CAT-nn` references | **0** |
| Dangling `ZP-x-nn` finding references | **0** |
| Specification sections lacking a status marker | **0** (excluding front matter and history) |
| Invariant identifier collisions | **0** |
| ADR identifier collisions | **0** |
| Finding identifier gaps in the register | **0** (contiguous 01–86) |

Forward references to planned ADRs (`ADR-016` … `ADR-020`) are declared in `ADR_INDEX.md` §5 and are
therefore intentional rather than dangling.

**Assessment.** Reference integrity is sound. No clerical defects were found.

---

## 3. Terminology consistency — PARTIAL

### 3.1 Deprecated term in active use

`ARCHITECTURE_GLOSSARY.md` marks *path* as preferred over *circuit* and states that the Version 1
connotation of relay-held state "MUST NOT" apply in Version 2. Usage counts in the Specification:
*circuit* 38, *path* 52. Section 7 is titled "Circuit Architecture."

The deprecated term appears in a section heading of the authoritative document. See **AR-N-01**.

### 3.2 Circular definition

*Activity context* is defined as "a grouping of a user's traffic that MUST be carried on a path separate
from other groupings" — the definition states the requirement placed on the unit, not what constitutes
it. The term is load-bearing for §11.3 and INV-EXIT-02. See **AR-C-03**.

### 3.3 Undefined normative verb

*Surface* carries normative force in §2.6, §7.8, §9.4, INV-TRUST-05, and INV-LEVEL-03, and is defined
nowhere. See **AR-J-10**.

### 3.4 Undefined threshold

*Sufficient scale* (T9) gates every anonymity property and has no definition or derivation method. See
**AR-J-06**.

**Assessment.** Four terminology defects, one of which (3.2) blocks implementation.

---

## 4. Requirement duplication — FAIL

Three parallel expressions of overlapping requirements exist, under three identifier schemes, with no
cross-references between them.

| Location | Form | Count | Cross-references `INV-*`? |
|---|---|---:|---|
| Specification §15 | Unnumbered prose table | 15 | **No** |
| Specification §16 | `C1`–`C18` | 18 | **No** |
| `ARCHITECTURE_INVARIANTS.md` | `INV-CAT-nn` | 39 | — |

Confirmed direct overlaps: §16 `C4` ≡ INV-AUTH-01; `C9` ≡ INV-ROUTE-02; `C10` ≡ INV-PKT-03;
`C11` ≡ INV-WIRE-01; `C13` ≡ INV-LEVEL-02; `C14` ≡ INV-TRUST-04; `C18` ≡ INV-IMPL-04.

**Assessment.** This is the same defect class the architecture identifies elsewhere as a root cause —
ADR-014 attributes Version 1's egress policy divergence to duplicated implementation, and INV-IMPL-03
forbids duplicated security checks in code. The documentation reproduces the pattern it prohibits. See
**AR-J-01**.

---

## 5. Contradictions — FAIL

### 5.1 L1 against two invariants

| Statement | Source | Conflict |
|---|---|---|
| "Actual path length MUST NOT be inferable from any packet" | INV-WIRE-02 | At L1 the entry node infers it (§4.2, §5.3) |
| "A relay MUST NOT retain state associating traffic received from one peer with traffic sent to another" | INV-ROUTE-02 | At L1 the entry must associate return traffic with the client |

Neither invariant carries an L1 exception. See **AR-J-02**.

### 5.2 L3 guarantee stated two ways

| Document | Claim |
|---|---|
| Specification §4.2 | "**Guarantees:** … resistance to correlation by A-TWO" |
| `SECURITY_MODEL.md` §2 | Traffic-analysis resistance: **Conditional** |
| `SECURITY_MODEL.md` §15 | "does not provide anonymity" |

See **AR-J-03**.

### 5.3 Invariant asserting a conceded impossibility

INV-LEVEL-02 requires that client-device software be unable to change protection level.
`THREAT_MODEL.md` A-LOCAL concedes that same-privilege isolation is weak and that the architecture "does
not claim otherwise." See **AR-J-05**.

### 5.4 Statelessness scope silent on roles that require state

INV-ROUTE-02 constrains "a relay"; the Glossary defines *relay* as intermediate-only; §11.4 requires
exits to hold per-client flow state. The invariant does not address whether this is permitted. See
**AR-J-04**.

### 5.5 ADR-002 versus ADR-013 on L1 throughput

ADR-002 asserts L1 is "full speed"; ADR-013 and ADR-001 subject all levels to the shared rate ladder and
accept that L1 becomes slower. See **AR-N-04**.

**Assessment.** Five contradictions, two of which (5.1, 5.2) affect normative requirements.

---

## 6. Normative language — PARTIAL

| Check | Result |
|---|---|
| RFC 2119 / 8174 invoked correctly | Yes (§0.1) |
| Keyword usage in numbered requirement sections | Consistent |
| Keyword usage in §1.3 Goals | **Inconsistent** — G1–G3 SHOULD, G4–G6 MUST |
| Normative keywords in explanatory prose | Not observed |
| Undefined verbs carrying normative force | **1** — *surface* |

Goals expressed with SHOULD render routing unlinkability, traffic-analysis resistance, and post-quantum
confidentiality optional, contradicting their treatment elsewhere. See **AR-J-09**, **AR-J-10**.

Keyword density (Specification): MUST 297, MUST NOT 99, SHOULD 11, MAY 11. The low SHOULD/MAY count is
consistent with the document set's stated philosophy of admitting few options, and is not itself a
defect.

---

## 7. Status marker consistency — PARTIAL

| Check | Result |
|---|---|
| Every specification section carries a status | **Yes** |
| Every invariant carries a status | **Yes** (39/39) |
| Status vocabulary used identically across documents | **Yes** |
| Status granularity adequate | **No** — §4 carries three statuses in one header (**AR-N-05**) |
| "Provisional" semantics consistent | **No** — README §2 says not for implementation; §16 says binding on Phase 3/5 (**AR-E-02**) |

---

## 8. Document boundary compliance — PASS

Checked against `adr/README.md` §5 (ADRs contain no implementation detail; the Specification contains no
construction detail).

| Prohibited content | Occurrences |
|---|---|
| Source code | 0 |
| Pseudocode | 0 |
| File or module names | 0 |
| Library or crate names | 0 |
| Byte layouts or field offsets | 0 |
| Function signatures | 0 |

**Assessment.** Boundary discipline is maintained throughout. This is the strongest area of the
document set.

---

## 9. Circular reasoning — PASS with one observation

No circular dependency was found among ADRs: the dependency graph in `ADR_INDEX.md` §2 is acyclic.

One near-circularity is worth recording. ADR-007 (handshake authentication) states its value is
contingent on ADR-009 (directory trust); ADR-009 states its enforcement depends on nodes authenticating
correctly. This is a mutual-reinforcement relationship rather than a logical circle — neither is
sufficient alone, and both documents state this explicitly. It is correctly handled, but it means
neither decision can be validated in isolation, and Phase 3 must treat them as a unit.

---

## 10. Summary

| Area | Result |
|---|---|
| Reference integrity | **PASS** |
| Document boundary compliance | **PASS** |
| Circular reasoning | **PASS** |
| Terminology consistency | **PARTIAL** — 4 defects, 1 blocking |
| Normative language | **PARTIAL** — goals inconsistent, 1 undefined verb |
| Status markers | **PARTIAL** — granularity and semantics |
| Requirement duplication | **FAIL** — 3 parallel schemes, 7 confirmed overlaps |
| Contradictions | **FAIL** — 5, of which 2 are normative |

**Consistency score: 6 / 10.** The clerical layer is clean and the boundary discipline is
uncharacteristically good. The failures are semantic: duplicated requirement sets that will diverge, and
five contradictions that an implementer will encounter directly.

---

## Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-28 | Independent Principal Protocol Reviewer | Initial consistency report. |
