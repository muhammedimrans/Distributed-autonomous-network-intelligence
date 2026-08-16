# ADR-0025: Canary Rollout and Automatic Rollback

**Status:** Approved  
**Date:** 2026-08-16  
**Deciders:** Zero Protocol Core Architecture Team  
**Consulted:** Zero Protocol Security & Privacy Working Group  

---

## 1. Context
When a new consensus Merkle Knowledge State is published, deploying parameters network-wide simultaneously could expose the entire mixnet to sudden performance degradation if the parameters prove suboptimal in specific network environments.

---

## 2. Problem
How do nodes safely stage newly learned parameters and automatically revert if real-world network health degrades?

---

## 3. Decision
We implement a **Canary Staging Pipeline** with an **Automated Health Evaluation & Rollback Controller**.

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                              CANARY ROLLOUT & EVALUATION STATE MACHINE                 │
└────────────────────────────────────────────────────────────────────────────────────────┘

 1. CONSENSUS KNOWLEDGE STATE ARRIVAL (Epoch P)
    │  • Node validates DirAuth Merkle Root (H_K).
    │  • Snapshot is saved to Tier 2 local memory (`Epoch_P`).
    ▼
 2. CANARY EVALUATION PHASE (First 15 Minutes of Epoch)
    │  • Node applies parameters to 10% of outgoing probes / test circuits.
    │  • 90% of traffic continues on baseline parameters (`Epoch_{P-1}`).
    ▼
 3. HEALTH METRICS MEASUREMENT (Evaluation Window)
    │  • Circuit Establishment Success Rate ($\Delta \text{Success} \ge -1.5\%$).
    │  • WireCell Drop Ratio ($\text{DropRate} \le 2.0\%$).
    │  • Handshake Latency Regression ($p95 \text{ Latency} \le 1.25 \times \text{Baseline}$).
    ▼
 4. DECISION GATE:
    ├───────────────────────────────────────────┬───────────────────────────────────────────┐
    ▼                                           ▼                                           ▼
 [ALL METRICS PASS]                      [ANY METRIC FAILS]                     [CONSENSUS REJECTED]
    │                                           │                                           │
    ▼                                           ▼                                           ▼
 5. FULL PROMOTION                       6. AUTOMATIC ROLLBACK                  7. SAFE FALLBACK
    • Apply parameters to 100% of              • Revert parameters to                 • Revert to hardcoded
      circuits for remainder of epoch.           `Epoch_{P-1}` snapshot immediately.   V3 compile defaults.
    • Mark `Epoch_P` as ACTIVE.                • Log telemetry anomaly alert.         • Lock adaptation.
```

### 3.1 Health Evaluation Metrics & Thresholds

| Metric | Measurement Method | Failure Condition (Rollback Trigger) |
| :--- | :--- | :--- |
| **Circuit Build Success** | Percentage of successful 4-hop circuit creations | Drop $> 3.0\%$ compared to baseline |
| **WireCell Drop Ratio** | Dropped cells / Total received cells | Ratio $> 2.5\%$ over 5-minute window |
| **Transport Handshake Time**| $p95$ handshake completion latency | Increase $> 35\%$ compared to baseline |
| **Replay Window Violations**| Replay filter rejection counter surge | Surge $> 5\times$ normal background rate |

### 3.2 Rollback Mechanics
1. **Zero-Latency In-Memory Swap:** Active parameters are held behind an atomic pointer (`ArcSwap<ActiveParameters>`). A rollback is executed via a single atomic pointer swap to the previous snapshot without restarting services or interrupting live connections.
2. **24-Hour State Cache:** Tier 2 local storage retains the previous 24 validated epoch states, allowing multi-epoch rollbacks if systemic degradation is detected across several periods.

---

## 4. Alternatives Considered
- **Immediate 100% Parameter Cutover:** Rejected. Exposes all active circuits to immediate failure if an adverse parameter combination is aggregated.
- **Manual Operator Rollback:** Rejected. Human reaction times (hours) are far too slow to mitigate automated network degradation.

---

## 5. Security & Privacy Implications
- **Security:** Prevents network-wide denial-of-service from bad parameter recommendations.
- **Privacy:** Canary probing utilizes standard synthetic loop and cover circuits adhering to 1320-byte geometry, indistinguishable from user traffic.

---

## 6. Failure Modes
- If both current and previous snapshots fail validation metrics, the node falls back immediately to hardcoded Tier 3 constants.

---

## 7. Test Requirements
1. Rollback simulation test: Artificially inject simulated 10% packet drop into the canary window and assert that parameters revert within 30 seconds.
2. Atomic pointer swap benchmark asserting zero lock contention during parameter transition.

---

## 8. Explicit Non-Goals
- Per-user or per-client customized parameter rollouts.
