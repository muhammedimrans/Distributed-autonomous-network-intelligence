# ADR Index

**Directory:** `version2/adr/`  
**Register version:** 1.0  
**Last updated:** 2026-07-28

Generated from the ADR files themselves. When an ADR changes status, version, or its finding
references, this index is regenerated in the same change.

---

## 1. Summary

- **Total ADRs:** 21, plus 2 amendments
- **Draft:** 15
- **Findings referenced across all ADRs:** 70 of 86

**All ADRs are `Accepted` as of Phase 2.5 (2026-07-29).** The eight findings blocking ratification were
resolved by the Ratification Sprint (`phase-02.5-ratification/PHASE_2_5_RATIFICATION_RESULTS.md`):
seven confirmed, one disproved. Six new ADRs and two amendments were issued to close the ARB freeze
blockers.

---

## 2. Index

| ADR | Title | Status | Ver | Depends on | Depended on by |
|---|---|---|---|---|---|
| [ADR-001](ADR-001-unified-wire-image.md) | Unified Wire Image | Draft | 0.1 | ADR-003, ADR-004 | ADR-002, ADR-003, ADR-008, ADR-011, ADR-013 |
| [ADR-002](ADR-002-privacy-level-architecture.md) | Privacy Level Architecture (L1–L4) | Draft | 0.1 | ADR-001, ADR-004 | ADR-014 |
| [ADR-003](ADR-003-packet-geometry.md) | Packet Geometry | Draft | 0.1 | ADR-001 | ADR-001, ADR-004, ADR-005, ADR-006, ADR-013 |
| [ADR-004](ADR-004-sender-controlled-delay.md) | Sender-Controlled Delay | Draft | 0.1 | ADR-003 | ADR-001, ADR-002, ADR-005, ADR-006, ADR-013 |
| [ADR-005](ADR-005-sphinx-packet-construction.md) | Sphinx Packet Construction | Draft | 0.1 | ADR-003, ADR-004 | ADR-006, ADR-012 |
| [ADR-006](ADR-006-return-path-architecture.md) | Return Path Architecture | Draft | 0.1 | ADR-003, ADR-004, ADR-005 | ADR-012 |
| [ADR-007](ADR-007-handshake-architecture.md) | Handshake Architecture | Draft | 0.1 | ADR-009 | ADR-008, ADR-011 |
| [ADR-008](ADR-008-transport-architecture.md) | Transport Architecture | Draft | 0.1 | ADR-001, ADR-007, ADR-009 | — |
| [ADR-009](ADR-009-directory-trust-model.md) | Directory Trust Model | Draft | 0.1 | ADR-015 | ADR-007, ADR-008, ADR-010, ADR-011 |
| [ADR-010](ADR-010-path-selection.md) | Path Selection | Draft | 0.1 | ADR-009 | ADR-011, ADR-014 |
| [ADR-011](ADR-011-hidden-service-architecture.md) | Hidden Service Architecture | Draft | 0.1 | ADR-001, ADR-007, ADR-009, ADR-010 | — |
| [ADR-012](ADR-012-replay-protection.md) | Replay Protection | Draft | 0.1 | ADR-005, ADR-006 | — |
| [ADR-013](ADR-013-cover-traffic.md) | Cover Traffic | Draft | 0.1 | ADR-001, ADR-003, ADR-004 | — |
| [ADR-014](ADR-014-exit-policy.md) | Exit Policy | Draft | 0.1 | ADR-002, ADR-010 | — |
| [ADR-015](ADR-015-migration-philosophy.md) | Migration Philosophy | Draft | 0.1 | — | ADR-009 |
| [ADR-016](ADR-016-congestion-response.md) | Congestion Response | Accepted | 1.0 | ADR-004, ADR-006, ADR-010, ADR-013, ADR-021 | — |
| [ADR-017](ADR-017-activity-context.md) | Activity Context | Accepted | 1.0 | ADR-010, ADR-014 | — |
| [ADR-018](ADR-018-reply-path-supply.md) | Reply Path Supply and Exhaustion | Accepted | 1.0 | ADR-006, ADR-021 | — |
| [ADR-019](ADR-019-authority-governance.md) | Authority Governance | Accepted | 1.0 | ADR-009 | ADR-020 |
| [ADR-020](ADR-020-client-leak-containment.md) | Client Leak Containment | Accepted | 1.0 | ADR-002 | — |
| [ADR-021](ADR-021-rate-ladder-structure.md) | Rate Ladder Structure | Accepted | 1.0 | ADR-001, ADR-003, ADR-013 | ADR-016, ADR-018 |
| [ADR-001 Am.01](ADR-001-AMENDMENT-01-invariant-scoping.md) | Invariant Scoping for Authorised Variation | Accepted | 1.0 | ADR-001 | — |
| [ADR-005 Am.01](ADR-005-AMENDMENT-01-packet-construction.md) | Packet Construction Decision | Accepted | 1.0 | ADR-005, ADR-003 | ADR-006, ADR-018 |


---

## 3. Findings coverage by ADR

Findings each ADR references, whether resolved, substantially addressed, or noted as a constraint.
A finding may appear against several ADRs; see the individual records for the precise relationship.

| ADR | Findings referenced | Count |
|---|---|---:|
| ADR-001 | ZP-C-01, ZP-C-22, ZP-C-36, ZP-H-11, ZP-H-29, ZP-H-30, ZP-M-39, ZP-M-41, ZP-M-72, ZP-M-75, ZP-M-86 | 11 |
| ADR-002 | ZP-C-54, ZP-C-55, ZP-C-67, ZP-H-11, ZP-H-30, ZP-H-32, ZP-M-73, ZP-M-86 | 8 |
| ADR-003 | ZP-C-01, ZP-C-28, ZP-H-02, ZP-L-06, ZP-M-04, ZP-M-05, ZP-M-71, ZP-M-72 | 8 |
| ADR-004 | ZP-C-07, ZP-C-28, ZP-H-03, ZP-H-32, ZP-M-05 | 5 |
| ADR-005 | ZP-C-01, ZP-C-22, ZP-H-02, ZP-H-25, ZP-L-06, ZP-M-04, ZP-M-05, ZP-M-20, ZP-M-21, ZP-M-23 | 10 |
| ADR-006 | ZP-C-01, ZP-C-07, ZP-H-03, ZP-H-08, ZP-H-09, ZP-H-11, ZP-M-05, ZP-M-10 | 8 |
| ADR-007 | ZP-C-14, ZP-C-15, ZP-C-18, ZP-C-37, ZP-C-42, ZP-C-43, ZP-H-16, ZP-H-17, ZP-H-56, ZP-M-19, ZP-M-20, ZP-M-21, ZP-M-23, ZP-M-58 | 14 |
| ADR-008 | ZP-C-35, ZP-C-36, ZP-C-37, ZP-H-34, ZP-H-38, ZP-L-76, ZP-M-39, ZP-M-40, ZP-M-41, ZP-M-48, ZP-M-75 | 11 |
| ADR-009 | ZP-C-14, ZP-C-42, ZP-C-43, ZP-C-44, ZP-C-61, ZP-H-38, ZP-H-45, ZP-H-46, ZP-M-47, ZP-M-48, ZP-M-86 | 11 |
| ADR-010 | ZP-C-42, ZP-C-43, ZP-C-44, ZP-C-61, ZP-H-32, ZP-M-62, ZP-M-86 | 7 |
| ADR-011 | ZP-C-44, ZP-C-54, ZP-C-55, ZP-H-11, ZP-H-49, ZP-H-50, ZP-H-56, ZP-H-57, ZP-M-24, ZP-M-58, ZP-M-59, ZP-M-60, ZP-M-86 | 13 |
| ADR-012 | ZP-C-22, ZP-H-09, ZP-H-25, ZP-H-26, ZP-H-32, ZP-L-27, ZP-M-47 | 7 |
| ADR-013 | ZP-C-28, ZP-H-29, ZP-H-30, ZP-H-31, ZP-H-32, ZP-H-34, ZP-M-33, ZP-M-72, ZP-M-75, ZP-M-86 | 10 |
| ADR-014 | ZP-C-61, ZP-C-67, ZP-H-64, ZP-H-65, ZP-L-74, ZP-M-52, ZP-M-66, ZP-M-86 | 8 |
| ADR-015 | ZP-C-01, ZP-C-07, ZP-C-14, ZP-C-22, ZP-C-54, ZP-H-03, ZP-H-25, ZP-L-84, ZP-M-86 | 9 |

---

## 4. Findings not yet referenced by any ADR

16 of 86 findings are not referenced by any current ADR. These are **not omissions**:
they are findings whose resolution is an engineering or process matter rather than an architectural
decision, and they remain tracked in the Verified Findings Register.

| Finding | Why no ADR |
|---|---|
| ZP-C-12 | Engineering Design or process; tracked in the Register. |
| ZP-H-13 | Component selection for the userspace transport stack — Engineering Design. |
| ZP-M-51 | Naming model (squatting, renewal, recovery) warrants its own ADR; not yet drafted. |
| ZP-L-53 | Encoding consistency — Engineering Design. |
| ZP-M-63 | Follows the ZP-M-62 decision. |
| ZP-C-68 | Leak prevention is a correctness requirement, not an architectural choice — Engineering Design. |
| ZP-C-69 | As ZP-C-68. |
| ZP-M-70 | As ZP-C-68. |
| ZP-H-77 | Implementation discipline — Engineering Design. |
| ZP-H-78 | Test strategy — Engineering Design. |
| ZP-M-79 | Implementation discipline — Engineering Design. |
| ZP-M-80 | Implementation discipline — Engineering Design. |
| ZP-M-81 | Module decomposition — Engineering Design. |
| ZP-M-82 | Supply chain — Engineering Design. |
| ZP-H-83 | Test strategy — Engineering Design. |
| ZP-H-85 | Release integrity — Engineering Design. |

---

## 5. Planned ADRs

Architectural questions identified but not yet drafted.

| Proposed | Subject | Driver |
|---|---|---|
| ADR-016 | Traffic fingerprinting defence | `ZP-H-34`, `ZP-M-33` — a distinct adversary from ADR-013's correlator |
| ADR-017 | Naming model | `ZP-M-51` — squatting, renewal, and recovery are unresolved model questions |
| ADR-018 | Incentive layer: retain or remove | `ZP-M-62`, `ZP-M-63` — the audit recommends considering removal |
| ADR-019 | Congestion control without circuit state | Created by ADR-006; currently an open problem |
| ADR-020 | Entry-point distribution | Created by ADR-008; the binding constraint on censorship resistance |

---

## 6. Ratification blockers

Findings that must leave `Needs Testing` before the dependent ADR can be ratified.

| ADR | Blocking finding | Question to settle |
|---|---|---|
| ADR-006 | `ZP-C-07` | Are return packets re-encrypted per hop? Determines urgency and migration shape. |
| ADR-003 | `ZP-M-04` | Does header authentication cover the routing-block filler? |
| ADR-013 | `ZP-C-28` | Is cover traffic additive or substituting? |
| ADR-007 | `ZP-C-15` | Does a fallback from the authenticated to the unauthenticated handshake exist? |
| ADR-008 | `ZP-C-36` | Is mimicry framing applied over the datagram transport? |
| ADR-011 | `ZP-H-49` | Are service lookups issued from the client address or over a circuit? |
| ADR-012 | `ZP-H-26` | What is per-circuit detection memory relative to the node memory limit? |
| ADR-014 | `ZP-M-66` | Is flow attribute allocation uniformly random across a shared pool? |
| ADR-001 | `ZP-C-12` | Does traffic on the primary datapath traverse the mixnet? |

---

## 7. Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-28 | Principal Security Architect | Initial index. ADR-001 through ADR-015 registered in Draft. |
