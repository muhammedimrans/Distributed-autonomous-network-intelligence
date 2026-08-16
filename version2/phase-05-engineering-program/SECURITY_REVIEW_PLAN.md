# Security Review Plan

**Version:** 1.0 · **Date:** 2026-07-30

---

## 1. Principle

**No engineer issues a security verdict on code they implemented.** Where the team cannot supply this
separation internally, an external reviewer is mandatory for the five critical-path subsystems
(EDS-001, EDS-002, EDS-003, EDS-005, EDS-009).

Reviews are gates, not advice. A subsystem without a signed verdict does not pass its phase.

---

## 2. Review types

| # | Review | Scope | Applies to |
|---|---|---|---|
| **SR-1** | **Memory safety** | Bounds, lifetimes, resource limits, panic-freedom on network paths | EDS-001, 007, 008 |
| **SR-2** | **Cryptography** | Key derivation, transcript binding, constant-time comparison, key lifetime and destruction | EDS-001, 003, 005 |
| **SR-3** | **Network** | Parsing, framing, resource bounds, amplification, spoofing resistance | EDS-005, 007, 008, 009 |
| **SR-4** | **Protocol compliance** | Behaviour matches the EDS as written | All nine |
| **SR-5** | **Threat model validation** | Named adversaries are actually defeated | All nine |
| **SR-6** | **Architecture conformance** | No invariant violated; no architectural decision made locally | All nine |
| **SR-7** | **Side channel** | Timing, memory access, error distinguishability | EDS-001, 003, 006, 008 |
| **SR-8** | **Performance** | Cost asymmetry between attacker and defender | EDS-005, 008, 009 |

## 3. Per-subsystem requirements

| EDS | Required reviews | External reviewer |
|---|---|---|
| EDS-001 Packet | SR-1, SR-2, SR-4, SR-5, SR-6, SR-7 | **Required** |
| EDS-002 Circuit | SR-4, SR-5, SR-6 | **Required** |
| EDS-003 Reply Path | SR-2, SR-3, SR-4, SR-5, SR-6, SR-7 | **Required — full review** |
| EDS-004 Congestion | SR-4, SR-5, SR-6 | Recommended |
| EDS-005 Authority | SR-2, SR-3, SR-4, SR-5, SR-6, SR-8 | **Required** |
| EDS-006 Shaping | SR-4, SR-5, SR-6, SR-7 | Recommended |
| EDS-007 Client | SR-1, SR-3, SR-5, SR-6 | Recommended |
| EDS-008 Relay | SR-1, SR-2, SR-3, SR-4, SR-6, SR-7, SR-8 | Recommended |
| EDS-009 Exit | SR-3, SR-4, SR-5, SR-6 | **Required** |

EDS-003 carries the most severe confirmed defect and a construction adopted from an external
specification — it receives the fullest review in the programme.

## 4. Review checklists

### SR-2 Cryptography
- [ ] Key derivation binds the complete transcript, length-delimited
- [ ] No alternative or fallback construction exists
- [ ] All secret comparisons constant-time
- [ ] Key material zeroised on destruction; no reallocation copies remain
- [ ] Epoch grace period respected; previous-epoch material destroyed
- [ ] No secret-dependent branching or indexing
- [ ] No key material pinned other than identity keys

### SR-4 Protocol compliance
- [ ] Every EDS requirement implemented as written
- [ ] Every named compliance test passes
- [ ] No behaviour present that the EDS does not specify
- [ ] No fallback, downgrade, or degraded mode
- [ ] Failure paths produce no distinguishable response

### SR-5 Threat model validation
- [ ] Each adversary named in the EDS §9 is defeated as claimed
- [ ] Residual exposures match the Threat Model — no new residual introduced
- [ ] No adversary-invokable path to reduced protection
- [ ] Adversarial harness cases for this subsystem pass

### SR-6 Architecture conformance
- [ ] Every invariant listed in the EDS is asserted by an executing test
- [ ] No architectural decision was made during implementation
- [ ] No architecture document was modified
- [ ] Any ambiguity encountered was escalated, not resolved locally

### SR-7 Side channel
- [ ] Rejection timing invariant across failure classes
- [ ] No timing dependence on secret data or on position within a search
- [ ] Error responses indistinguishable from an unrelated host
- [ ] Statistical tests for timing invariants executed with recorded confidence bounds

## 5. Verdicts

| Verdict | Meaning |
|---|---|
| **Pass** | No finding. Phase gate may proceed |
| **Pass with observations** | Non-blocking items recorded and tracked |
| **Fail** | Blocking findings. Subsystem does not pass its gate |
| **Escalate** | Review found an architectural ambiguity — routed to ARB, gate held |

Verdicts are recorded per subsystem per phase and retained as the evidence trail for the external audit
the architecture identifies as outstanding.

## 6. External audit

`ARCHITECTURE_FREEZE_REPORT_V1.0.md` §11 records that formal analysis of the handshake and construction
has not been performed. The programme does not close this — it is research-tier work — but Phase 5.9
produces the artefacts an external audit requires: conformance reports, invariant assertion coverage,
adversarial results, and signed review verdicts.

Engaging the external reviewer is a **W0 long-lead item**; a reviewer approached at Phase 5.9 will not be
available at Phase 5.9.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-30 | Security Reviewer | Initial plan. |
