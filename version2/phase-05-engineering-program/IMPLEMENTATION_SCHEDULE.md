# Implementation Schedule

**Version:** 1.0 · **Date:** 2026-07-30

---

## 1. On the absence of dates

This schedule expresses **sequence and relative size**, not calendar dates.

The programme has no established velocity data and no confirmed team size. A dated schedule built on
neither would be precise and wrong, and would then be used for commitments it cannot support. Dates are
added once two sprints of actual throughput exist (§6).

Sizing uses relative points (1 = smallest meaningful unit). Total programme: **71 points** across nine
subsystems, plus environment and verification work.

---

## 2. Wave sequence

| Wave | Phase | Content | Points | Parallelism |
|---|---|---|---:|---|
| **W0** | 5.1 | Environment + containment | 8 | Environment and containment in parallel |
| **W1** | 5.2 | Packet layer | 3 | Single stream |
| **W2** | 5.3 | Relay layer | 8 | Single stream |
| **W3** | 5.4 | Authority + circuit | 13 | EDS-005 and EDS-002 partly parallel |
| **W4** | 5.5 | Traffic shaping + congestion | 13 | EDS-006 then EDS-004; parameter measurement in parallel |
| **W5** | 5.6 | Reply path | 13 | Single stream — highest complexity |
| **W6** | 5.7 | Exit layer | 8 | Single stream |
| **W7** | 5.8 | Integration | 5 | Single stream |
| **W8** | 5.9 | Verification | — | Cross-cutting |
| **W9** | 5.10 | Beta readiness | — | Gated on governance |

---

## 3. Critical path

```
EDS-005 ──► EDS-001 ──► EDS-002 ──► EDS-003 ──► EDS-009
 (8 pts)     (3 pts)     (5 pts)     (13 pts)    (8 pts)     = 37 points
```

**Total programme 71 points; critical path 37.** Roughly half the work is off the critical path and can
proceed in parallel given capacity.

**The critical path's first node carries the governance dependency.** EDS-005 can be *built* against a
synthetic authority set — the dependency blocks deployment, not construction, so it does not lengthen
the build path.

**The critical path's largest node is EDS-003** at 13 points, scheduled last because it depends on the
most. Any slip in W1–W4 propagates directly into it.

---

## 4. Ordering rationale

The sequence follows `ARCHITECTURE_FREEZE_REPORT_V1.0.md` §9, which orders by value and risk rather than
by dependency alone.

| Position | Item | Why here |
|---|---|---|
| 1 | Client containment | Only item that reduces concrete user harm immediately and independently. Zero dependencies. Deployable on its own |
| 2 | Packet size invariance | Smallest work item on the critical path; unblocks the packet-level anchor; construction already verified |
| 3 | Authority system | First critical-path node; build early so the governance dependency is the sole remaining obstacle |
| 4 | Relay corrections | Removes confirmed replay and handshake defects; independent of shaping |
| 5 | Traffic shaping | Replaces the confirmed additive-cover defect; parameter measurement is long-lead and starts here |
| 6 | Circuit lifecycle | Depends on packet and authority |
| 7 | Congestion | Depends on ladder |
| 8 | Exit layer | Depends on paths |
| 9 | Reply path | Hardest work, most dependencies, most severe defect |

**Deliberate deviation from pure dependency order:** containment is scheduled first despite being off the
critical path. Its independence makes this free, and the harm it addresses is live.

---

## 5. Long-lead items

Items whose duration is set by measurement or external parties rather than by implementation. **Start
these at W0 regardless of when their subsystem is scheduled.**

| Item | Blocks | Owner |
|---|---|---|
| Ladder parameter measurement | Phase 5.5 exit | Performance Engineer |
| Context/diversity interaction study | Phase 5.7 exit | Compliance Engineer |
| External security reviewer engagement | Phase 5.9 | Programme |
| **Authority operator recruitment** | Deployment, all beta beyond internal | **Governance — not engineering** |
| Registrable-domain rule set distribution decision | Phase 5.7 | Engineering |

---

## 6. Introducing dates

Dates are added when both hold:

1. Two consecutive waves have completed, giving observed points-per-unit-time.
2. Team composition is fixed.

Until then the schedule is a sequence. A projected completion date issued before this point is a guess
presented as a plan.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-30 | Chief Systems Engineer | Initial schedule. Sequence only; no dates. |
