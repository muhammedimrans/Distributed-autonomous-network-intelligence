# Engineering Dependency Graph (Build Order)

**Version:** 1.0 · **Date:** 2026-07-30

This graph expresses **build-order** dependencies between Epics. It is derived from, and must remain
consistent with, `phase-03-engineering/ENGINEERING_DEPENDENCY_GRAPH.md` (subsystem dependencies).
Where they differ, the Phase 3 graph governs and this one is corrected.

---

## 1. Graph

```
                          ┌──────────────────────────┐
                          │ EPIC-01 Environment      │
                          └────────────┬─────────────┘
                     ┌─────────────────┼─────────────────┐
                     ▼                 ▼                 ▼
        ┌────────────────────┐  ┌─────────────┐  ┌──────────────────┐
        │ EPIC-08 Containment│  │ EPIC-02     │  │ EPIC-06 Authority│
        │ (subset, 5.1)      │  │ Packet      │  │ (synthetic set)  │
        └────────────────────┘  └──────┬──────┘  └────────┬─────────┘
             independent               │                  │
                                       ▼                  │
                              ┌─────────────────┐         │
                              │ EPIC-09 Relay   │         │
                              └────────┬────────┘         │
                                       │                  │
                                       └────────┬─────────┘
                                                ▼
                                     ┌────────────────────┐
                                     │ EPIC-03 Circuit    │
                                     └─────────┬──────────┘
                              ┌────────────────┼────────────────┐
                              ▼                ▼                ▼
                   ┌──────────────────┐ ┌─────────────┐ ┌──────────────┐
                   │ EPIC-07 Shaping  │ │ EPIC-10 Exit│ │ EPIC-08      │
                   └────────┬─────────┘ └──────┬──────┘ │ (remainder)  │
                            │                  │        └──────────────┘
                   ┌────────┴────────┐         │
                   ▼                 ▼         │
        ┌──────────────────┐ ┌─────────────┐   │
        │ EPIC-05 Congest. │ │ EPIC-04     │◄──┘
        └──────────────────┘ │ Reply Path  │
                             └──────┬──────┘
                                    ▼
                        ┌───────────────────────┐
                        │ EPIC-11 Integration   │
                        └───────────┬───────────┘
                                    ▼
                        ┌───────────────────────┐
                        │ EPIC-12 Release       │
                        └───────────────────────┘
```

## 2. Edges

| From | To | Reason | Hardness |
|---|---|---|---|
| EPIC-01 | all | Test and CI apparatus required to verify anything | Hard |
| EPIC-01 | EPIC-08 (subset) | Platform matrix required | Hard |
| EPIC-02 | EPIC-09 | Relay processes packets | Hard |
| EPIC-06 | EPIC-03 | Selection requires verified membership | Hard |
| EPIC-06 | EPIC-09 | Relay requires epoch key material | Hard |
| EPIC-02 | EPIC-03 | Paths carry packets | Hard |
| EPIC-03 | EPIC-07 | Shaping operates over established paths | Hard |
| EPIC-03 | EPIC-10 | Isolation requires available paths | Hard |
| EPIC-07 | EPIC-05 | Congestion descends the ladder | Hard |
| EPIC-07 | EPIC-04 | Reply supply rate is rung-determined | Hard |
| EPIC-03 | EPIC-04 | Reply headers are path-scoped | Hard |
| EPIC-08 (remainder) | EPIC-10 | Context definition drives isolation | Hard |
| EPIC-09 | EPIC-05 | Relay queue behaviour | Soft — relay side independent |
| all | EPIC-11 | Integration requires subsystems | Hard |
| EPIC-11 | EPIC-12 | Release requires conformance | Hard |

**No blocked edges.** Both Phase 3 escalations (E-01, E-02) were resolved by the ARB before this
programme opened.

## 3. Independent work

Startable at W0 with no predecessor:

- EPIC-01 (all features)
- EPIC-08 containment subset (F-08-01 … F-08-03)
- Ladder parameter measurement (long-lead, feeds EPIC-07)
- Context/diversity study (long-lead, feeds EPIC-10)
- External security reviewer engagement (long-lead, feeds EPIC-11)

## 4. Critical path

```
EPIC-06 (8) ─► EPIC-02 (3) ─► EPIC-03 (5) ─► EPIC-04 (13) ─► EPIC-10 (8) ─► EPIC-11 ─► EPIC-12
```

**37 of 71 points.** EPIC-04 is over one-third of the path and sits at its end — slip anywhere upstream
lands on the largest, hardest node.

## 5. Governance dependency

EPIC-06 is buildable and testable against a synthetic authority set. The requirement for three
independent authorities blocks **deployment**, and therefore EPIC-12 beyond internal releases. It does
not lengthen the build path, and no engineering action discharges it.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-30 | Chief Systems Engineer | Initial build-order graph. |
