# Zero Protocol V2 — Architecture Readiness Assessment

**Review type:** Independent architecture review
**Question:** May Engineering Design begin?
**Date:** 2026-07-28

---

## 1. Recommendation

# NOT READY

Engineering Design **MUST NOT** begin on Specification §6, §7, §11.3, or §12.3.

Engineering Design **MAY** begin, at risk, on §9, §10, §14, and the non-blocking portions of §4 and
§8, on the understanding that any work touching a Pending Ratification section may be discarded.

---

## 2. Evidence for the recommendation

The recommendation rests on four independent grounds, each sufficient on its own.

### 2.1 An architectural decision is deliberately unmade

ADR-005 leaves the packet construction question open and assigns the burden of proof to retention. The
Specification correctly marks §6 `[Pending Decision]`. §6 is the layer on which §5, §7, §12, and §13
depend.

An architecture that has not decided its core construction is not ready for design, by definition. This
is not a criticism of leaving it open — the ADR's reasoning for deferring is sound — but the deferral
has not been resolved, and Phase 2 was where it was scheduled to be resolved.

### 2.2 Four blocking gaps require Engineering to invent architecture

`ARCHITECTURE_GAPS.md` §2 identifies five blocking gaps. Four of them (congestion control, activity
context, reply-block exhaustion, rate ladder structure) would force Engineering to make decisions that
change what the protocol is.

`version2/README.md` states that Engineering Design answers *how*, not *what*. Beginning now guarantees
that rule is broken, and broken in the four places where it matters most — the emission schedule, the
circuit layer, the isolation model, and the packet layer.

### 2.3 64% of enforceable properties cannot yet be enforced

25 of 39 invariants are Pending Ratification, blocked on eight findings. No ADR is Accepted. No
specification section is Ratified.

The project's own process rule — no implementation until architecture is approved — has no satisfied
precondition anywhere in the document set.

### 2.4 Two normative contradictions would propagate into implementation

L1 as specified violates INV-WIRE-02 and INV-ROUTE-02 (`ARCHITECTURE_CONSISTENCY_REPORT.md` §5.1). An
implementer following the invariants cannot build L1; one following §4.2 violates two invariants. There
is no correct implementation of the architecture as written.

---

## 3. What the recommendation is not

This is not a judgement that the architecture is poorly constructed. The review found:

- zero dangling references across 30 documents;
- complete reverse traceability — every invariant justified, with a verification method;
- document-boundary discipline maintained without exception;
- an acyclic decision graph;
- consistent and honest status marking, including of the project's own unmet preconditions.

The document set is more rigorous than most protocol specifications at an equivalent stage. That is
precisely why the gaps matter: the framework is capable of holding the answers, and the answers are
absent.

The distance to readiness is also short. Of the eleven items in §4 below, eight are verification tasks
against existing code and three are decisions that require no new information. None is research.

---

## 4. Exit criteria

The recommendation changes to **READY WITH MINOR CHANGES** when all of the following hold.

### 4.1 Verification — eight findings must leave `Needs Testing`

| Finding | Question | Blocks |
|---|---|---|
| `ZP-C-12` | Does primary-datapath traffic traverse the mixnet? | ADR-001; §3, §5 |
| `ZP-C-07` | Are return packets re-randomised per hop? | ADR-006; §6.5, §7 |
| `ZP-M-04` | Does routing authentication cover the filler region? | ADR-003/005; §6 |
| `ZP-C-28` | Is cover traffic substituting or additive? | ADR-013; §12 |
| `ZP-C-15` | Does a handshake downgrade path exist? | ADR-007; §5.6 |
| `ZP-C-36` | Is mimicry framing applied over datagrams? | ADR-008; §8 |
| `ZP-H-26` | Per-circuit replay memory versus node limits? | ADR-012; §13 |
| `ZP-M-66` | Is flow attribute allocation uniformly random? | ADR-014; §11 |

These unblock 25 invariants and nine specification sections.

### 4.2 Decisions — five must be made

| # | Decision | Finding |
|---|---|---|
| D1 | Packet construction: bespoke or adopted | AR-C-01 |
| D2 | Congestion control mechanism, evaluated against INV-COVER-01 | AR-C-02 |
| D3 | Activity context definition | AR-C-03 |
| D4 | Reply-block exhaustion behaviour | AR-C-04 |
| D5 | Rate ladder structure | AR-C-07 |

### 4.3 Corrections — four must be applied

| # | Correction | Finding |
|---|---|---|
| X1 | Resolve the L1 / INV-WIRE-02 / INV-ROUTE-02 contradiction | AR-J-02 |
| X2 | Align §4.2's "Guarantees" with the Security Model's classification | AR-J-03 |
| X3 | Collapse §15 and §16 to references against `INV-*` | AR-J-01 |
| X4 | Scope INV-ROUTE-02 explicitly with respect to entries and exits | AR-J-04 |

### 4.4 New decisions — two required for completeness

| # | ADR | Finding |
|---|---|---|
| N1 | Client leak containment (`ZP-C-68`, `ZP-C-69`, `ZP-M-70`) | AR-C-05 |
| N2 | Governance: authority selection, admission, removal | AR-J-08, R-07 |

---

## 5. Scoring

Scored against what a public protocol specification must achieve before design begins.

| Dimension | Score | Basis |
|---|---:|---|
| **Architecture completeness** | **5 / 10** | Five blocking gaps; five domains without decisions; one core decision unmade |
| **Consistency** | **6 / 10** | Reference integrity and boundary discipline clean; five contradictions, two normative; three duplicated requirement schemes |
| **Security** | **6 / 10** | Threat model thorough and honest; two Critical findings unenforced; three High risks unaddressed; one invariant asserts a conceded impossibility |
| **Traceability** | **6 / 10** | Reverse direction exemplary; forward direction 58%; three Critical findings bypass the decision layer |
| **Implementability** | **3 / 10** | Four sections cannot be designed; two normative contradictions admit no correct implementation; four undefined terms carry normative force |
| **Documentation quality** | **8 / 10** | Clear, disciplined, honest about limitations; normative language misused in goals; deprecated terminology in a section heading |
| **Reviewability** | **8 / 10** | Structure enabled this review to be mechanical; provenance and status marking consistent; volume approaching the limit of available capacity |
| **Maintainability** | **6 / 10** | Amendment procedure defined; duplicated requirements and un-stamped generated documents will drift |
| **Overall readiness** | **4 / 10** | **NOT READY** |

---

## 6. Comparison to the standard claimed

The document set states it should read like WireGuard, Tor, TLS, QUIC, or Noise. Assessed against that
claim:

| Attribute | Comparable set | Zero Protocol V2 |
|---|---|---|
| Normative rigour | Present | **Present** |
| Complete specification of the core construction | Present | **Absent** (§6 undecided) |
| Congestion and flow behaviour specified | Present | **Absent** |
| Every requirement testable | Largely present | **58%** |
| Explicit statement of unmet preconditions | Usually absent | **Present** — exceeds the comparison set |
| Formal analysis | Present in all five | Absent; recorded as future work |
| Independent implementations | Present in all five | Not yet possible |

The set exceeds its comparators in candour about its own limitations and falls short on the
completeness that would let a second party implement it. Both observations follow from the same cause:
the architecture accurately documents that it is unfinished.

---

## 7. Conditional path to READY FOR ENGINEERING DESIGN

**NOT READY** → **READY WITH MINOR CHANGES**: complete §4.1 (8 verifications), §4.2 (5 decisions),
§4.3 (4 corrections).

**READY WITH MINOR CHANGES** → **READY FOR ENGINEERING DESIGN**: complete §4.4 (2 new ADRs), ratify all
15 ADRs, and promote all 39 invariants to Ratified.

Neither transition requires research. Both require the project to complete work it has already
scoped.

---

## Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-28 | Independent Principal Protocol Reviewer | Initial readiness assessment: NOT READY. |
