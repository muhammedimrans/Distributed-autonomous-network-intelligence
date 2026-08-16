# Engineering Dependency Graph

**Document type:** Phase 3 sequencing
**Version:** 1.0 · **Date:** 2026-07-30
**Baseline:** Zero Protocol V1.0 architecture (post final ARB decisions E-01, E-02)

---

## 1. Dependency graph

```
                        ┌─────────────────────────┐
                        │ EDS-005 Authority System│  ◄── governance dependency (F-07)
                        └────────────┬────────────┘
                                     │ verified membership, epoch key material
                     ┌───────────────┼───────────────┐
                     ▼               ▼               ▼
        ┌────────────────────┐  ┌─────────┐  ┌──────────────┐
        │ EDS-001 Packet     │  │ EDS-007 │  │ EDS-008      │
        │ Construction       │  │ Client  │  │ Relay        │
        └─────┬──────────────┘  └────┬────┘  └──────┬───────┘
              │                      │              │
              │  ┌───────────────────┘              │
              ▼  ▼                                  ▼
        ┌────────────────────┐            ┌──────────────────┐
        │ EDS-002 Circuit    │            │ EDS-004          │
        │ Lifecycle          │            │ Congestion       │
        └─────┬──────────────┘            └────────┬─────────┘
              │                                    │ rung descent
              ▼                                    ▼
        ┌────────────────────┐            ┌──────────────────┐
        │ EDS-003 Reply Path │◄───────────┤ EDS-006 Traffic  │
        └────────────────────┘  supply    │ Shaping          │
              │                  rate     └──────────────────┘
              ▼
        ┌────────────────────┐
        │ EDS-009 Exit       │
        └────────────────────┘
```

## 2. Edges

| From | To | Nature | Strength |
|---|---|---|---|
| EDS-005 | EDS-001 | Epoch key material | Hard — no packets without epochs |
| EDS-005 | EDS-002 | Verified membership, selection weights | Hard — no selection without membership |
| EDS-005 | EDS-007 | Trust roots, bootstrap gate | Hard |
| EDS-005 | EDS-008 | Epoch material, membership attestation | Hard |
| EDS-001 | EDS-002 | Packet construction for established paths | Hard |
| EDS-001 | EDS-008 | Per-packet processing rules | Hard |
| EDS-002 | EDS-003 | Path key material for reply blocks | Hard |
| EDS-002 | EDS-009 | Path availability for isolation | Hard |
| EDS-006 | EDS-003 | Supply rate determined by rung | Hard (INV-ROUTE-06) |
| EDS-006 | EDS-004 | Rung is the sole congestion response | Hard (ADR-016) |
| EDS-004 | EDS-006 | Congestion estimate, read at decision epochs | Hard — resolved by E-02 |
| EDS-007 | EDS-002 | Level policy, context demand | Hard |
| EDS-007 | EDS-009 | Context definition drives isolation | Hard |
| EDS-008 | EDS-004 | Queue behaviour | Soft — relay side independent |

## 3. Critical path

```
EDS-005 ──► EDS-001 ──► EDS-002 ──► EDS-003 ──► EDS-009
(authority)  (packet)   (circuit)   (reply)     (exit)
```

**Five subsystems, sequentially dependent.** EDS-006 and EDS-004 branch off EDS-002 and may proceed in
parallel once packet construction is stable. EDS-007 and EDS-008 depend on EDS-005 but not on each
other.

**The critical path's first node is the one with a non-engineering dependency.** EDS-005 is fully
specified but cannot deploy until three independent authorities exist (F-07). It can, however, be built
and tested against a synthetic set, so it does not block engineering — only deployment.

## 4. Parallelisation

| Wave | Subsystems | Precondition |
|---|---|---|
| **1** | EDS-005, EDS-001 | None. EDS-001's forward path is already verified correct (RS-03) |
| **2** | EDS-002, EDS-008 | Wave 1 stable |
| **3** | EDS-006, EDS-007 | EDS-002 stable |
| **4** | EDS-003, EDS-009 | EDS-006 stable (supply rate), EDS-002 stable (paths) |
| **5** | EDS-004 client side (estimator, decision logic) | EDS-006 stable. **Unblocked by E-02** |

## 5. Blocked edges

**None.** Both previously blocked edges were resolved by final ARB decisions.

| Former blocker | Resolution |
|---|---|
| EDS-004 → EDS-006 (**E-02**) | Congestion estimation and ladder transition formally separated. The estimate is read at traffic-independent decision epochs; no direct edge from observation to transition exists (ADR-016 Am.01, ADR-021 Am.01) |
| Interim return transform (**E-01**) | Interim relay-state remediation **permanently rejected**. The return direction proceeds directly to the session-scoped duplex reply header, eliminating the two-stage migration entirely (ADR-018 Am.01) |

## 6. Sequencing change from E-01

The return direction now migrates **once**, not twice. EDS-003 no longer depends on an interim step, so
it may proceed as soon as EDS-002 and EDS-006 are stable.

---

## Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-07-29 | Chief Systems Engineer | Initial. Two blocked edges. |
| 1.0 | 2026-07-30 | Architecture Secretary | E-01 and E-02 resolved. No blocked edges remain. |
