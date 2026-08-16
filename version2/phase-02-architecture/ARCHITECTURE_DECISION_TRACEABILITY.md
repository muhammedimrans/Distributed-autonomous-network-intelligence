# Zero Protocol Version 2 — Architecture Decision Traceability

**Document type:** Traceability matrix  
**Status:** **Provisional**  
**Version:** 0.1  
**Date:** 2026-07-28

---

## 1. Purpose

This document establishes complete traceability across the Version 2 chain:

```
Finding  ──►  ADR  ──►  Architecture  ──►  Invariant
(problem)   (decision)  (specification)   (enforceable property)
```

It exists so that three questions can be answered mechanically:

- **Why does the architecture say this?** — trace a specification section back to its ADR and finding.
- **Where was this problem resolved?** — trace a finding forward to the decision and the section.
- **What breaks if this decision changes?** — trace an ADR to its dependent sections and invariants.

Generated from the source documents. Regenerated whenever any of them changes.

---

## 2. Specification section → decisions → findings

| § | Section | Governing ADRs | Status | Findings referenced |
|---|---|---|---|---|
| §1 | Introduction | ADR-015 | [Provisional] | ZP-M-86 |
| §2 | Threat Model | ADR-007, ADR-009, ADR-010, ADR-013 | [Provisional] | ZP-M-86 |
| §3 | Protocol Overview | ADR-001, ADR-002, ADR-006, ADR-014 | [Pending Ratification: `ZP-C-12`] | ZP-C-12 |
| §4 | Privacy Model | ADR-002, ADR-011, ADR-013, ADR-014 | [Provisional] for the level structure; [Pending Ratification: `ZP-C-28`] for L3's stated | ZP-C-28, ZP-H-32, ZP-H-49, ZP-M-73 |
| §5 | Wire Architecture | ADR-001, ADR-004, ADR-005, ADR-007 | [Pending Ratification: `ZP-C-12`] | ZP-C-12 |
| §6 | Packet Architecture | ADR-003, ADR-005, ADR-012 | [Pending Ratification: `ZP-M-04`] · [Pending Decision: ADR-005] | ZP-C-01, ZP-C-07, ZP-H-02, ZP-H-08, ZP-M-04 |
| §7 | Circuit Architecture | ADR-004, ADR-006, ADR-010 | [Pending Ratification: `ZP-C-07`] | ZP-C-07, ZP-H-09 |
| §8 | Transport Architecture | ADR-007, ADR-008 | [Pending Ratification: `ZP-C-36`] | ZP-C-36, ZP-C-37, ZP-M-40 |
| §9 | Directory Architecture | ADR-005, ADR-009, ADR-010 | [Provisional] | ZP-C-22, ZP-C-42, ZP-C-61, ZP-H-45 |
| §10 | Hidden Service Architecture | ADR-007, ADR-009, ADR-011 | [Pending Ratification: `ZP-H-49`] | ZP-C-54, ZP-C-55, ZP-H-11, ZP-H-49, ZP-H-50, ZP-H-57, ZP-M-59, ZP-M-60 |
| §11 | Exit Architecture | ADR-010, ADR-014 | [Pending Ratification: `ZP-M-66`] | ZP-C-67, ZP-H-64, ZP-H-65, ZP-M-52, ZP-M-66 |
| §12 | Cover Traffic | ADR-001, ADR-004, ADR-013 | [Pending Ratification: `ZP-C-28`] | ZP-C-28, ZP-H-29, ZP-H-30, ZP-H-31 |
| §13 | Replay Protection | ADR-005, ADR-012 | [Pending Ratification: `ZP-H-26`] | ZP-H-25, ZP-H-26 |
| §14 | Migration Principles | ADR-015 | [Provisional] | — |
| §15 | Security Invariants | — | Mixed — see `ARCHITECTURE_INVARIANTS.md` for per-invariant status. | — |
| §16 | Architecture Constraints | — | Binding on Phase 3 and Phase 5. | ZP-M-23 |
| §17 | Future Extensions | — | [Provisional] — informative, non-normative except where stated. | ZP-H-34, ZP-M-33, ZP-M-51, ZP-M-62 |
| §18 | Document history | — | — | — |

---

## 3. ADR → architecture sections → invariants

| ADR | Title | Realised in | Invariants |
|---|---|---|---|
| ADR-001 | Unified Wire Image | §3, §5, §12 | INV-COVER-03, INV-LEVEL-01, INV-PKT-01, INV-WIRE-01, INV-WIRE-03 |
| ADR-002 | Privacy Level Architecture (L1–L4) | §3, §4 | INV-IMPL-01, INV-LEVEL-01, INV-LEVEL-02, INV-LEVEL-03 |
| ADR-003 | Packet Geometry | §6 | INV-PKT-02, INV-PKT-03, INV-PKT-04, INV-ROUTE-03, INV-ROUTE-04, INV-WIRE-01, INV-WIRE-02 |
| ADR-004 | Sender-Controlled Delay | §5, §7, §12 | INV-ROUTE-01 |
| ADR-005 | Sphinx Packet Construction | §5, §6, §9, §13 | INV-IMPL-04, INV-PKT-01, INV-ROUTE-03, INV-ROUTE-04, INV-TIME-01, INV-TIME-03 |
| ADR-006 | Return Path Architecture | §3, §7 | INV-ROUTE-02 |
| ADR-007 | Handshake Architecture | §2, §5, §8, §10 | INV-AUTH-01, INV-AUTH-02, INV-AUTH-03, INV-AUTH-04, INV-AUTH-05, INV-IMPL-02, INV-IMPL-03 |
| ADR-008 | Transport Architecture | §8 | INV-AUTH-04, INV-AUTH-05, INV-AUTH-06, INV-WIRE-04 |
| ADR-009 | Directory Trust Model | §2, §9, §10 | INV-AUTH-02, INV-AUTH-06, INV-TIME-03, INV-TRUST-01, INV-TRUST-02, INV-TRUST-03 |
| ADR-010 | Path Selection | §2, §7, §9, §11 | INV-TRUST-04, INV-TRUST-05 |
| ADR-011 | Hidden Service Architecture | §4, §10 | — |
| ADR-012 | Replay Protection | §6, §13 | INV-TIME-01, INV-TIME-02 |
| ADR-013 | Cover Traffic | §2, §4, §12 | INV-COVER-01, INV-COVER-02, INV-COVER-03, INV-LEVEL-01, INV-PKT-04 |
| ADR-014 | Exit Policy | §3, §4, §11 | INV-EXIT-01, INV-EXIT-02, INV-EXIT-03, INV-IMPL-01, INV-IMPL-03, INV-LEVEL-03 |
| ADR-015 | Migration Philosophy | §1, §14 | — |

---

## 4. Finding → ADR → architecture → invariant

Complete forward trace for all 86 findings. A finding with no ADR is resolved in Engineering Design
or by process, and remains tracked in the Verified Findings Register.

| Finding | ADR(s) | Architecture | Invariant(s) |
|---|---|---|---|
| ZP-C-01 | ADR-001, ADR-003, ADR-005, ADR-006, ADR-015 | §6 | INV-WIRE-01, INV-WIRE-02, INV-PKT-02, INV-ROUTE-04 |
| ZP-H-02 | ADR-003, ADR-005 | §6 | INV-WIRE-01, INV-PKT-03 |
| ZP-H-03 | ADR-004, ADR-006, ADR-015 | — | INV-ROUTE-01 |
| ZP-M-04 | ADR-003, ADR-005 | §6 | INV-WIRE-01, INV-WIRE-02, INV-PKT-01, INV-PKT-02, INV-PKT-03, INV-ROUTE-03, INV-ROUTE-04 |
| ZP-M-05 | ADR-003, ADR-004, ADR-005, ADR-006 | — | INV-WIRE-02 |
| ZP-L-06 | ADR-003, ADR-005 | — | — |
| ZP-C-07 | ADR-004, ADR-006, ADR-015 | §6, §7 | INV-ROUTE-02 |
| ZP-H-08 | ADR-006 | §6 | — |
| ZP-H-09 | ADR-006, ADR-012 | §7 | INV-ROUTE-02 |
| ZP-M-10 | ADR-006 | — | INV-ROUTE-02 |
| ZP-H-11 | ADR-001, ADR-002, ADR-006, ADR-011 | §10 | INV-WIRE-03, INV-LEVEL-01 |
| ZP-C-12 | — | §3, §5 | INV-WIRE-03, INV-LEVEL-01 |
| ZP-H-13 | — | — | — |
| ZP-C-14 | ADR-007, ADR-009, ADR-015 | — | INV-AUTH-01, INV-AUTH-02, INV-IMPL-03 |
| ZP-C-15 | ADR-007 | — | INV-AUTH-01, INV-AUTH-02, INV-AUTH-03, INV-AUTH-04 |
| ZP-H-16 | ADR-007 | — | INV-AUTH-03 |
| ZP-H-17 | ADR-007 | — | INV-AUTH-04 |
| ZP-C-18 | ADR-007 | — | INV-IMPL-02 |
| ZP-M-19 | ADR-007 | — | INV-AUTH-03 |
| ZP-M-20 | ADR-005, ADR-007 | — | — |
| ZP-M-21 | ADR-005, ADR-007 | — | — |
| ZP-C-22 | ADR-001, ADR-005, ADR-012, ADR-015 | §9 | INV-WIRE-03, INV-PKT-01, INV-TIME-03 |
| ZP-M-23 | ADR-005, ADR-007 | §16 | INV-TIME-03, INV-IMPL-04 |
| ZP-M-24 | ADR-011 | — | — |
| ZP-H-25 | ADR-005, ADR-012, ADR-015 | §13 | INV-TIME-01 |
| ZP-H-26 | ADR-012 | §13 | INV-TIME-01, INV-TIME-02 |
| ZP-L-27 | ADR-012 | — | — |
| ZP-C-28 | ADR-003, ADR-004, ADR-013 | §4, §12 | INV-PKT-04, INV-COVER-01, INV-COVER-02, INV-COVER-03 |
| ZP-H-29 | ADR-001, ADR-013 | §12 | INV-WIRE-03, INV-COVER-02, INV-LEVEL-01 |
| ZP-H-30 | ADR-001, ADR-002, ADR-013 | §12 | INV-WIRE-03, INV-COVER-03, INV-LEVEL-01 |
| ZP-H-31 | ADR-013 | §12 | INV-PKT-04 |
| ZP-H-32 | ADR-002, ADR-004, ADR-010, ADR-012, ADR-013 | §4 | INV-ROUTE-01 |
| ZP-M-33 | ADR-013 | §17 | — |
| ZP-H-34 | ADR-008, ADR-013 | §17 | — |
| ZP-C-35 | ADR-008 | — | INV-WIRE-04 |
| ZP-C-36 | ADR-001, ADR-008 | §8 | INV-WIRE-03, INV-WIRE-04, INV-AUTH-05 |
| ZP-C-37 | ADR-007, ADR-008 | §8 | INV-AUTH-05 |
| ZP-H-38 | ADR-008, ADR-009 | — | INV-AUTH-06 |
| ZP-M-39 | ADR-001, ADR-008 | — | INV-WIRE-03 |
| ZP-M-40 | ADR-008 | §8 | — |
| ZP-M-41 | ADR-001, ADR-008 | — | INV-WIRE-03, INV-WIRE-04 |
| ZP-C-42 | ADR-007, ADR-009, ADR-010 | §9 | INV-TRUST-01 |
| ZP-C-43 | ADR-007, ADR-009, ADR-010 | — | INV-AUTH-06, INV-TRUST-01, INV-TRUST-02 |
| ZP-C-44 | ADR-009, ADR-010, ADR-011 | — | INV-TRUST-03 |
| ZP-H-45 | ADR-009 | §9 | — |
| ZP-H-46 | ADR-009 | — | INV-TRUST-03 |
| ZP-M-47 | ADR-009, ADR-012 | — | INV-TRUST-02, INV-TRUST-03 |
| ZP-M-48 | ADR-008, ADR-009 | — | — |
| ZP-H-49 | ADR-011 | §4, §10 | — |
| ZP-H-50 | ADR-011 | §10 | — |
| ZP-M-51 | — | §17 | — |
| ZP-M-52 | ADR-014 | §11 | INV-EXIT-02 |
| ZP-L-53 | — | — | — |
| ZP-C-54 | ADR-002, ADR-011, ADR-015 | §10 | — |
| ZP-C-55 | ADR-002, ADR-011 | §10 | — |
| ZP-H-56 | ADR-007, ADR-011 | — | INV-AUTH-02 |
| ZP-H-57 | ADR-011 | §10 | — |
| ZP-M-58 | ADR-007, ADR-011 | — | — |
| ZP-M-59 | ADR-011 | §10 | — |
| ZP-M-60 | ADR-011 | §10 | — |
| ZP-C-61 | ADR-009, ADR-010, ADR-014 | §9 | INV-TRUST-04, INV-TRUST-05 |
| ZP-M-62 | ADR-010 | §17 | — |
| ZP-M-63 | — | — | — |
| ZP-H-64 | ADR-014 | §11 | INV-EXIT-01, INV-IMPL-03 |
| ZP-H-65 | ADR-014 | §11 | INV-EXIT-03 |
| ZP-M-66 | ADR-014 | §11 | INV-EXIT-01, INV-EXIT-02, INV-EXIT-03 |
| ZP-C-67 | ADR-002, ADR-014 | §11 | INV-EXIT-02, INV-LEVEL-03 |
| ZP-C-68 | — | — | INV-LEVEL-03, INV-IMPL-01 |
| ZP-C-69 | — | — | INV-LEVEL-03, INV-IMPL-01 |
| ZP-M-70 | — | — | INV-LEVEL-03, INV-IMPL-01 |
| ZP-M-71 | ADR-003 | — | — |
| ZP-M-72 | ADR-001, ADR-003, ADR-013 | — | — |
| ZP-M-73 | ADR-002 | §4 | INV-LEVEL-02 |
| ZP-L-74 | ADR-014 | — | — |
| ZP-M-75 | ADR-001, ADR-008, ADR-013 | — | INV-WIRE-03, INV-COVER-02 |
| ZP-L-76 | ADR-008 | — | — |
| ZP-H-77 | — | — | INV-IMPL-02 |
| ZP-H-78 | — | — | — |
| ZP-M-79 | — | — | — |
| ZP-M-80 | — | — | — |
| ZP-M-81 | — | — | — |
| ZP-M-82 | — | — | — |
| ZP-H-83 | — | — | — |
| ZP-L-84 | ADR-015 | — | — |
| ZP-H-85 | — | — | — |
| ZP-M-86 | ADR-001, ADR-002, ADR-009, ADR-010, ADR-011, ADR-013, ADR-014, ADR-015 | §1, §2 | INV-TRUST-05 |

---

## 5. Findings without an architectural decision

16 of 86 findings have no governing ADR. These are **not gaps in traceability**: their
resolution is an engineering or process matter rather than an architectural choice. Each remains
tracked in the Verified Findings Register and each is assigned to a later phase.

| Finding | Resolution route |
|---|---|
| ZP-C-12 | Engineering Design or process |
| ZP-H-13 | Engineering Design — component selection |
| ZP-M-51 | Future ADR — naming model |
| ZP-L-53 | Engineering Design — encoding consistency |
| ZP-M-63 | Follows the incentive layer decision |
| ZP-C-68 | Engineering Design or process |
| ZP-C-69 | Engineering Design or process |
| ZP-M-70 | Engineering Design or process |
| ZP-H-77 | Engineering Design — implementation discipline |
| ZP-H-78 | Engineering Design — test strategy |
| ZP-M-79 | Engineering Design — implementation discipline |
| ZP-M-80 | Engineering Design — implementation discipline |
| ZP-M-81 | Engineering Design — module decomposition |
| ZP-M-82 | Engineering Design — supply chain |
| ZP-H-83 | Engineering Design — test strategy |
| ZP-H-85 | Engineering Design — release integrity |

---

## 6. Ratification dependency chain

The eight findings below block 25 of 39 invariants. Resolving them unblocks the majority of the
architecture, and they are therefore the highest-value work available in Phase 2.

| Blocking finding | Blocks ADR | Blocks invariants | Question to settle |
|---|---|---|---|
| `ZP-C-07` | ADR-006 | 1 | Are return packets re-encrypted per hop? |
| `ZP-C-12` | ADR-001 | 2 | Does traffic on the primary datapath traverse the mixnet? |
| `ZP-C-15` | ADR-007 | 4 | Does a fallback to the unauthenticated handshake exist? |
| `ZP-C-28` | ADR-013 | 4 | Is cover traffic additive or substituting? |
| `ZP-C-36` | ADR-008 | 2 | Is mimicry framing applied over the datagram transport? |
| `ZP-H-26` | ADR-012 | 2 | What is per-circuit replay memory relative to node limits? |
| `ZP-M-04` | ADR-003 | 7 | Does routing authentication cover the filler region? |
| `ZP-M-66` | ADR-014 | 3 | Is flow attribute allocation uniformly random? |

---

## 7. Coverage summary

- Findings in the Register: **86**
- Findings with a governing ADR: **70**
- Findings routed to Engineering Design or process: **16**
- Architecture Decision Records: **15** (all Draft)
- Specification sections: **18**
- Invariants: **39** — 14 Provisional, 25 Pending Ratification

Every finding in the Register appears in §4. Every ADR appears in §3. Every specification section
appears in §2. No element of the chain is unaccounted for.

---

## 8. Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-07-28 | Chief Protocol Architect | Initial traceability matrix, generated from source documents. |
