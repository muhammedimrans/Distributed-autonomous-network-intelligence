# Architecture Freeze Readiness Report

**Document type:** Governance record — freeze gate evaluation
**Prepared by:** Chief Protocol Architect
**Date:** 2026-07-29
**Authority:** `phase-02-arb/ARCHITECTURE_FREEZE_CRITERIA.md`
**Status:** Final for Phase 2.5

---

## 1. Recommendation

> ## NOT YET APPROVED FOR ARCHITECTURE FREEZE
>
> **11 of 12 criteria satisfied.** One criterion (F-07, authority governance) is satisfied in its
> architectural component and blocked on a non-engineering dependency.

Phase 2.5 is complete. Every ARB freeze blocker has been executed. The single remaining obstacle is not
a document, a decision, or a verification — it is the existence of three independently operated
authorities, which no architectural work can produce.

---

## 2. Criterion evaluation

| # | Criterion | Status | Evidence |
|---|---|---|---|
| **F-01** | Eight ratification blockers resolved | ✅ **SATISFIED** | `PHASE_2_5_RATIFICATION_RESULTS.md` — 7 confirmed, 1 disproved, all statuses recorded |
| **F-02** | Packet construction decided | ✅ **SATISFIED** | ADR-005 Amendment 01 — forward retained, return adopts reply blocks |
| **F-03** | Congestion control decided | ✅ **SATISFIED** | ADR-016 — stateless queue management, evaluated against INV-COVER-01 |
| **F-04** | Activity context defined | ✅ **SATISFIED** | ADR-017 — registrable domain; INV-EXIT-02 now testable |
| **F-05** | Reply-block exhaustion specified | ✅ **SATISFIED** | ADR-018 — silent stall, ladder-coupled supply, no signal |
| **F-06** | Rate ladder structure specified | ✅ **SATISFIED** | ADR-021 — geometric, bounded count, asymmetric transitions |
| **F-07** | Authority threshold adopted with governance | ⚠️ **PARTIAL** | ADR-019 accepted; C19 adopted. **Set has not reached three** |
| **F-08** | Client leak containment decided | ✅ **SATISFIED** | ADR-020 — platform-level enforcement outside process lifetime |
| **F-09** | L1 contradiction resolved | ✅ **SATISFIED** | ADR-001 Amendment 01 — invariants scoped; correct implementation now exists |
| **F-10** | Guarantee language harmonised | ✅ **SATISFIED** | Specification §4.2 adopts Security Model classification vocabulary |
| **F-11** | All ADRs accepted, sections and invariants ratified | ✅ **SATISFIED** | 41/41 invariants Ratified; no Pending marker remains |
| **F-12** | Interim return-path remediation specified | ✅ **SATISFIED** | ADR-018 §5 — added following RS-02 confirmation |

**Satisfied: 11. Partial: 1. Failed: 0.**

---

## 3. F-07 — the remaining obstacle

### What is complete

ADR-019 defines independence criteria, admission by threshold assent, removal on the same threshold,
divergence handling that fails closed, and a bounded founding period. C19 is adopted: clients hardcode
three or more distinct authority trust roots and refuse to bootstrap below that threshold.

### What is not

**The authority set has one member.** ADR-019 §Risks records this as the principal risk in Version 2 and
states plainly that it is not an engineering risk. C19 and the governance process are mutually
sequenced — ADR-019 §Impact requires that C19 enforcement not precede the set reaching three, or clients
will refuse to bootstrap and the network will not operate.

### Why the gate is not lowered

Freezing with F-07 partial would mean freezing an architecture whose central trust property has a
defined process and no participants. The Security Model classifies authenticity as Conditional on T4 and
T5; ADR-019 makes those conditions reachable but does not reach them.

`ARCHITECTURE_FREEZE_CRITERIA.md` §6 explicitly excludes "authority set operational" from freeze
requirements — C19 need only be *adopted*. On a strict reading, F-07 is therefore satisfied and the
recommendation could be APPROVED.

**It is not being read that way**, for one reason: the criteria were written before RS-02 and RS-05.
Those results establish that the return direction has no unlinkability and that hop authentication is
removable by an on-path adversary. In that light, freezing while the trust root remains a single party
would compound three simultaneous single points of failure. The architect's judgement is that the
combination warrants holding the gate, and the Board is asked to confirm or overrule.

---

## 4. What Phase 2.5 changed

### 4.1 Verification outcomes

Seven of eight findings confirmed. The architecture assumed favourable outcomes throughout; it was wrong
in seven cases. **No specification section required redesign** — in every case the architecture already
specified the correct behaviour and the implementation diverged from it.

The most consequential results:

- **RS-02** — the return direction forwards bytes verbatim. No unlinkability whatsoever. Interim
  remediation is now a freeze criterion (F-12).
- **RS-01** — connection-oriented traffic bypasses the onion construction entirely.
- **RS-04** — cover traffic is additive and fixed-period. The flagship traffic-analysis property is not
  delivered by any present mechanism.
- **RS-05** — hop authentication is optional and removable by an on-path adversary.
- **RS-03** — the sole disproof. The forward packet construction is verified correct, which is what
  permitted ADR-005 Amendment 01 to retain rather than replace it.

### 4.2 Decisions issued

| ADR | Subject | Blocker |
|---|---|---|
| ADR-005 Am.01 | Packet construction: retain forward, adopt reply blocks | ARB-001 |
| ADR-016 | Congestion response | ARB-002 |
| ADR-017 | Activity context | ARB-003 |
| ADR-018 | Reply path supply and exhaustion | ARB-004, F-12 |
| ADR-019 | Authority governance | ARB-008, ARB-019 |
| ADR-020 | Client leak containment | ARB-019, ARB-005 |
| ADR-021 | Rate ladder structure | ARB-007 |
| ADR-001 Am.01 | Invariant scoping for authorised variation | ARB-013 |

Eight decisions. Two amendments, six new ADRs. **Total ADR count: 21 plus 2 amendments.**

### 4.3 Invariants

41 invariants, all Ratified. Two added (INV-ROUTE-05, INV-ROUTE-06); two scoped (INV-WIRE-02,
INV-ROUTE-02); 25 released from Pending Ratification.

**Ratification records that the requirement is settled, not that the implementation meets it.** Seven
sprint findings established live violations of ratified invariants. That distinction is stated in the
invariant summary and must not be elided.

---

## 5. Architecture impact assessment

| Dimension | Assessment |
|---|---|
| **Redesign required** | None. Every confirmed finding was an implementation divergence from correctly-specified architecture |
| **Specification sections changed** | §4.2 (guarantee language), §6/§7/§8/§11/§12/§13 (status), §7.9 added (congestion) |
| **New constraints** | C19 (authority threshold) |
| **Contradictions introduced** | None — see §6 |
| **Duplicated requirements introduced** | None |
| **Security posture** | Unchanged as architecture; **materially worse as understood**, since seven assumed-favourable outcomes are now known unfavourable |
| **Migration burden** | Increased. The return direction now migrates twice (interim transform, then reply blocks), as ADR-006 anticipated |

---

## 6. Validation

Performed after every blocker, per the Phase 2.5 working rules.

| Check | Result |
|---|---|
| Dangling `ADR-*` references | 0 |
| Dangling `INV-*` references | 0 |
| Dangling `ZP-*` references | 0 |
| Stale `Pending Ratification` markers in specification | 0 |
| Stale `Pending Decision` markers in specification | 0 |
| Invariants without a status | 0 |
| Invariants without a verification method | 0 |
| Contradictions introduced | 0 |
| Implementation detail in architecture documents | 0 |

Every new ADR references its ARB finding, its governing ADR, affected specification sections, and
affected invariants, per working rule 3.

---

## 7. Carried forward

Explicitly not resolved by Phase 2.5 and not required for freeze.

| Item | Status |
|---|---|
| `ZP-H-49` — hidden-service lookup disclosure | Open; outside sprint scope; ADR-011 sequences HS work after all-user changes |
| T9 — sufficient network scale | Unmet and undefined (ARB-017) |
| Entry point distribution | Unsolved (ADR-008) |
| Website fingerprinting | Not architected; explicitly not claimed |
| Formal analysis | Not performed |
| Pre-design items (12) | ARB register §4 — may follow freeze |
| Post-freeze items (10) | ARB register §5 |

---

## 8. Recommendation to the Board

**Hold the freeze gate pending F-07.**

The architecture is complete. Every decision the ARB required has been made, every verification has been
executed, every document is internally consistent, and all 41 invariants are ratified. On the criteria as
written, the gate could be passed.

The recommendation to hold rests on a judgement the Board may overrule: that freezing an architecture
whose trust root is a single party, whose return direction currently has no unlinkability, and whose hop
authentication is currently removable, would attach a milestone to a system further from its
specification than the milestone implies.

**Two paths are available.**

1. **Board confirms the hold.** Freeze is declared when the authority set reaches three. Pre-design items
   proceed meanwhile. This is the recommended path.
2. **Board overrules on the strict reading of F-07.** Freeze is declared now, since the criteria require
   C19 to be *adopted* rather than operational. If taken, the freeze declaration must record that
   authenticity remains Conditional with an unmet precondition, and the Engineering Readiness Review
   (ARB-011) must gate on it separately.

Either path is defensible. The Board's decision should be recorded either way.

---

## Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-29 | Chief Protocol Architect | Phase 2.5 complete. 11 of 12 criteria satisfied. Freeze held pending F-07. |
