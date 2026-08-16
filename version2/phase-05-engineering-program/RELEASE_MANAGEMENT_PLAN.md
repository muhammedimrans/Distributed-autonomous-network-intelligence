# Release Management Plan

**Version:** 1.0 · **Date:** 2026-07-30

---

## 1. Release stages

| Stage | Audience | Network | Governance dependency |
|---|---|---|---|
| **Alpha** | Engineering only | Synthetic, isolated | Not required |
| **Internal Beta** | Project team | Synthetic three-authority set | Not required |
| **Closed Beta** | Invited external users | **Real network** | **Required** |
| **Open Beta** | Public, self-selecting | Real network | Required |
| **Release Candidate** | Public | Real network | Required |
| **Production** | Public | Real network | Required |

**Closed Beta and every stage beyond require three independent authorities.** A conforming client
refuses to bootstrap below that threshold (C19), so this is enforced by the software, not by policy.

---

## 2. Alpha

**Goals.** Prove subsystem conformance in isolation. Exercise the datapath end to end on a synthetic
network.

**Exit criteria.**
- All 132 requirements implemented
- 108/108 compliance tests passing
- 10/10 regression anchors passing
- Fuzzing clean across all parsers
- Eight security review types signed for their applicable subsystems
- Benchmarks within gates

**Known risks.** Synthetic authority set may mask governance-driven failure modes. No real-network
behaviour observed.

**Required coverage.** 43/43 invariants asserted. Adversarial harness passing.

**Claims permitted.** None externally. Alpha is not distributed.

---

## 3. Internal Beta

**Goals.** Operate continuously on a synthetic network. Surface integration and operational defects that
short test runs miss.

**Exit criteria.**
- Sustained operation without conformance regression
- Fault-injection results acceptable
- Operator documentation complete and accurate
- Incident and disclosure process in place
- Reproducible builds verified
- Release signing under a **real trust root** — not the placeholder key

**Known risks.** Synthetic network does not exercise jurisdictional diversity, real adversaries, or
real traffic distributions.

**Claims permitted.** Internal only.

---

## 4. Closed Beta

**Goals.** First real users on a real network under known conditions.

**Entry criteria.**
- Internal Beta exit satisfied
- **Three independent authorities operating** in distinct jurisdictions, per ADR-019
- Network scale and operator diversity surfaced in the client
- User-facing claims reviewed for accuracy against the Security Model

**Exit criteria.**
- No Critical or High defect open
- Conformance maintained under real traffic
- Users able to assess their own risk from surfaced conditions

**Known risks.** **Network scale remains insufficient for anonymity** (T9). This must be stated to
participants explicitly — the Security Model classifies anonymity as Conditional and currently
unachieved, and Closed Beta does not change that.

**Claims permitted.** Confidentiality and per-hop unlinkability. **Not anonymity.**

---

## 5. Open Beta

**Goals.** Grow the user population, which is itself a security property.

**Entry criteria.** Closed Beta exit; capacity to support public users; scale reporting operational.

**Exit criteria.** Sustained conformance at population; defect rate acceptable; no unresolved Critical
finding.

**Known risks.** Population growth may outpace relay capacity. Larger population attracts adversary
attention the network has not previously faced.

**Claims permitted.** As Closed Beta, plus scale-conditional statements where the condition is stated.

---

## 6. Release Candidate

**Goals.** Production-shaped release under observation.

**Entry criteria.** Open Beta exit; external security review complete; no Critical or High defect open;
full benchmark suite within gates.

**Exit criteria.** Stable through a defined observation period with no Critical regression.

**Known risks.** First release where users may reasonably rely on the system for real risk.

---

## 7. Production

**Entry criteria.**
- Release Candidate exit satisfied
- **Network scale sufficient for the anonymity claims being made**, or claims adjusted to what scale
  supports
- Independent external audit complete
- Disclosure process exercised at least once

**Claims permitted.** Only those the Security Model supports at the achieved scale, with conditions
stated. **No claim may exceed the evidence.**

---

## 8. Claim discipline

The programme's most consequential release rule.

| Stage | May claim |
|---|---|
| Alpha / Internal Beta | Nothing externally |
| Closed / Open Beta | Confidentiality; per-hop unlinkability; conditional statements with the condition stated |
| RC / Production | As above, plus anonymity **only if T9 is met** and only with the condition stated |

Version 1's central documentation failure was claiming properties that held only under unstated
conditions. Release communications are reviewed against the Security Model's classification table before
publication. A claim that does not appear there is not made.

---

## 9. Versioning and rollback

- Single protocol version identifier; hard version floor enforced; **no negotiation** (ADR-015).
- Breaking changes bundle into coordinated transitions.
- Release artefacts are reproducible and signed under a real trust root.
- Rollback is a client-side artefact rollback only. **The protocol does not roll back** — a version floor
  cannot be lowered without reintroducing the downgrade surface the architecture exists to remove.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-30 | Release Manager | Initial plan. |
