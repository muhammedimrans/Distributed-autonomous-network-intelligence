# Architecture Freeze Report v1.0

**Document type:** Authoritative architecture baseline declaration
**Architecture version:** **Zero Protocol V1.0**
**Date:** 2026-07-30
**Prepared by:** Architecture Secretary
**Authority:** Architecture Review Board — final decisions **E-01** and **E-02**
**Status:** **FINAL**

---

## 1. Declaration

> ## ARCHITECTURE FROZEN AT V1.0
>
> **All 12 freeze criteria are satisfied or withdrawn.**
> **No unresolved architectural conflict remains.**
> **Engineering implementation is authorised to proceed.**

The Version 2 architecture is closed to change except through the superseding-ADR process. This document
is the authoritative baseline for Zero Protocol V1.0.

---

## 2. Summary of finalized ARB decisions

### 2.1 E-01 — Stateless Relay Architecture and Interactive Reply Path

The Board **unanimously** preserved the stateless relay architecture.

- The protocol SHALL NOT introduce relay linkage state. Relays MUST NOT maintain predecessor→successor
  mappings or any equivalent traffic-linkage state.
- Operational state that cannot associate incoming with outgoing traffic remains permitted: replay
  caches, replay tags, sequence windows, metrics, rate counters.
- The temporary relay-state remediation formerly required by ADR-018 §5 is **permanently rejected**. No
  temporary implementation based on relay linkage state will exist.
- The protocol proceeds directly to a stateless reply path. For the interactive transport class it
  adopts a **session-scoped duplex reply-header architecture**: reverse routing information travels
  inside the packet, and relays process reverse packets using the same stateless model as forward
  packets.
- Interactive traffic preserves **Tor-class anonymity expectations**.
- The protocol explicitly documents that **low-latency interactive transport cannot achieve full mixnet
  unlinkability**, because latency requirements fundamentally permit timing correlation. This is a
  property of low-latency anonymous transport, not a weakness of the reply-path design.
- Asynchronous messaging, if introduced, may define its own ADR without modifying the interactive
  transport architecture.

**Recorded in:** ADR-018 Amendment 01.

### 2.2 E-02 — Congestion Estimation and Traffic-Shaping Ladder

Congestion estimation and ladder transitions are **formally separated** into three components.

- Clients continuously estimate congestion from internal signals — packet loss, delay trends, and other
  defined indicators.
- Estimation SHALL NOT immediately trigger ladder transitions; it updates an internal estimate only.
- Transitions are evaluated only during **traffic-independent decision epochs**, which SHALL NOT be
  synchronised by any global clock and SHALL preserve indistinguishable client behaviour.
- Adjacent-rung transitions, hysteresis, and minimum dwell remain mandatory.
- Emergency descent MAY exist only for severe sustained congestion threatening protocol usability, and
  MUST remain rare, bounded, and free of predictable transition behaviour.

**Normative separation:** congestion estimator → decision logic → ladder transition mechanism.

**Recorded in:** ADR-016 Amendment 01, ADR-021 Amendment 01.

---

## 3. Confirmation that E-01 and E-02 are resolved

| ID | Raised | Resolved | Amendments | Documents updated |
|---|---|---|---|---|
| **E-01** | Phase 3 — EDS-002, EDS-003, EDS-008 | 2026-07-30 | ADR-018 Am.01 | Specification §6.5; INV-ROUTE-02, INV-ROUTE-06; Security Model §6.1, §10; Threat Model A-TWO; EDS-002, EDS-003, EDS-008 |
| **E-02** | Phase 3 — EDS-004 | 2026-07-30 | ADR-016 Am.01, ADR-021 Am.01 | Specification §5.4, §7.9, §12.3; INV-COVER-04 (new); Threat Model A-DOS, R15; EDS-004, EDS-006 |

**Escalation sections remaining in any Engineering Design Specification: 0.**

---

## 4. Confirmation that no unresolved architectural conflict remains

| Check | Result |
|---|---|
| Open ARB escalations | **0** |
| ADRs in `Draft` status | **0** |
| Specification sections marked `Pending Ratification` | **0** |
| Specification sections marked `Pending Decision` | **0** |
| Invariants not `Ratified` | **0** of 43 |
| EDS with unresolved blockers | **0** of 9 |
| Blocked edges in the dependency graph | **0** |
| Dangling ADR / invariant / finding references | **0** |

---

## 5. Freeze criteria — final evaluation

| # | Criterion | Status |
|---|---|---|
| F-01 | Eight ratification blockers resolved | ✅ Satisfied — Phase 2.5, 7 confirmed / 1 disproved |
| F-02 | Packet construction decided | ✅ Satisfied — ADR-005 Am.01 |
| F-03 | Congestion control decided | ✅ Satisfied — ADR-016 + Am.01 |
| F-04 | Activity context defined | ✅ Satisfied — ADR-017 |
| F-05 | Reply-path exhaustion specified | ✅ Satisfied — ADR-018 + Am.01 |
| F-06 | Rate ladder structure specified | ✅ Satisfied — ADR-021 + Am.01 |
| F-07 | Authority threshold adopted with governance | ✅ Satisfied — C19 adopted; ADR-019 accepted |
| F-08 | Client leak containment decided | ✅ Satisfied — ADR-020 |
| F-09 | L1 contradiction resolved | ✅ Satisfied — ADR-001 Am.01 |
| F-10 | Guarantee language harmonised | ✅ Satisfied |
| F-11 | All ADRs accepted; sections and invariants ratified | ✅ Satisfied — 43/43 |
| F-12 | Interim return-path remediation specified | ⊘ **WITHDRAWN** — the interim posture was permanently rejected by E-01; no criterion remains to satisfy |

**11 satisfied, 1 withdrawn, 0 outstanding.**

**Note on F-07.** The criterion requires constraint C19 to be *adopted*, not operational. C19 is adopted
and ADR-019 establishes the governance process. The existence of three independent authorities is a
**deployment precondition**, recorded in §8, and is expressly excluded from freeze requirements by
`ARCHITECTURE_FREEZE_CRITERIA.md` §6.

---

## 6. Updated implementation readiness

| EDS | Subsystem | Status |
|---|---|---|
| EDS-001 | Packet Construction | ✅ Ready |
| EDS-002 | Circuit Lifecycle | ✅ Ready |
| EDS-003 | Reply Path (Duplex Reply Header) | ✅ Ready |
| EDS-004 | Congestion Behaviour | ✅ Ready |
| EDS-005 | Authority System | ✅ Ready to build · deployment contingent |
| EDS-006 | Traffic Shaping | ✅ Ready |
| EDS-007 | Client Behaviour | ✅ Ready |
| EDS-008 | Relay Behaviour | ✅ Ready |
| EDS-009 | Exit Behaviour | ✅ Ready |

**Nine of nine ratified.** 132 normative requirements, 108 compliance tests, 10 regression anchors.

## 7. Updated engineering readiness

| Metric | Phase 3 initial | V1.0 baseline |
|---|---|---|
| Subsystems ready | 5 of 9 | **9 of 9** |
| ARB escalations open | 2 | **0** |
| Blocked dependency edges | 2 | **0** |
| Normative requirements | 126 | 132 |
| Compliance tests | 105 | 108 |
| Invariants ratified | 41 | **43** |
| Return-direction migrations | 2 | **1** |

## 8. Updated dependency status

| Dependency | Type | Status |
|---|---|---|
| ARB decision on E-01 | Architectural | **Discharged** |
| ARB decision on E-02 | Architectural | **Discharged** |
| Ladder parameters | Empirical | Open — determined during implementation |
| Context / diversity interaction | Empirical | Open — determined during implementation |
| Registrable-domain rule set | External data | Open — distribution mechanism undecided |
| **Three independent authorities** | **Governance** | **Open — blocks deployment, not implementation** |

**All architectural dependencies are discharged.** The remaining items are empirical or governance
matters that do not gate the architecture.

---

## 9. Final implementation sequence

| Order | Subsystem | Rationale |
|---|---|---|
| 1 | EDS-007 containment | Highest user-facing value; addresses the failure that exposes a real address. No dependencies |
| 2 | EDS-001 size invariance | Corrects `ZP-C-01`; forward construction already verified correct (RS-03) |
| 3 | EDS-005 against a synthetic authority set | First node of the critical path; isolates the governance dependency |
| 4 | EDS-008 relay side | Corrects `ZP-H-26` and `ZP-C-15`; removes reverse-route tables outright |
| 5 | EDS-006 traffic shaping | Replaces the confirmed additive-cover defect; parameter measurement in parallel |
| 6 | EDS-002 circuit lifecycle | Depends on 2 and 3 |
| 7 | EDS-004 congestion | Estimator, decision logic, transition mechanism; unblocked by E-02 |
| 8 | EDS-009 exit corrections and isolation | Depends on 6 |
| 9 | EDS-003 duplex reply header | Highest complexity; remediates the most severe confirmed defect; single-stage |

**Critical path:** EDS-005 → EDS-001 → EDS-002 → EDS-003 → EDS-009.

---

## 10. Definition of Architecture Complete

Zero Protocol's architecture is **Complete** when all of the following hold. All hold as of this
document.

1. Every architectural decision is recorded in an ADR with `Accepted` status.
2. Every ADR amendment is recorded separately, with historical content preserved.
3. Every specification section is `Ratified`, with no pending markers.
4. Every invariant is `Ratified` and carries a verification method.
5. Every finding is dispositioned in the Verified Findings Register.
6. Every ARB escalation is resolved and applied across all affected documents.
7. Every engineering requirement traces to an invariant, ADR decision item, or specification section.
8. No document contradicts another.
9. Every security property is classified, conditioned, and bounded, with unmet conditions stated.

**Architecture Complete does not mean the system is complete.** It means the architecture is stable
enough that engineering will not be invalidated by it. Deferred items, research topics, and the network
scale precondition remain open and are carried forward in §11.

---

## 11. Carried forward

Explicitly not resolved by this freeze and not required for it.

| Item | Status |
|---|---|
| Network scale precondition (T9) | Unmet and undefined — gates every anonymity claim |
| Three independent authorities (T4, T5) | Unmet — gates deployment |
| `ZP-H-49` hidden-service lookup disclosure | Open — HS work sequenced after all-user changes |
| Entry point distribution | Unsolved — gates any censorship-resistance claim |
| Website fingerprinting | Not architected; explicitly not claimed |
| Formal analysis of handshake and construction | Not performed |
| Ten regression anchors | Currently failing — the acceptance bar for implementation |
| ARB pre-design and post-freeze items | 12 and 10 respectively |

**The confirmed implementation defects remain live.** Freezing the architecture does not remediate them;
it authorises the work that will.

---

## 12. Authorization

> **Engineering implementation is authorised to proceed** across all nine subsystems, in the sequence of
> §9, against the specifications of Phase 3 and the invariants of the V1.0 baseline.
>
> **Deployment is not authorised** until the governance dependency of §8 is discharged.
>
> The architecture is frozen. Change requires a superseding ADR, ARB ratification, and a specification
> version increment.

**Architecture version:** Zero Protocol **V1.0**
**Baseline established:** 2026-07-30
**Supersedes:** all prior provisional and draft architecture status

---

## Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-30 | Architecture Secretary | Architecture frozen at V1.0 following final ARB decisions E-01 and E-02. |
