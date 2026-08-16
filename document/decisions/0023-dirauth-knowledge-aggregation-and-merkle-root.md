# ADR-0023: DirAuth Knowledge Aggregation and Merkle Root

**Status:** Approved  
**Date:** 2026-08-16  
**Deciders:** Zero Protocol Core Architecture Team  
**Consulted:** Zero Protocol Security & Privacy Working Group  

---

## 1. Context
During each hourly consensus voting period (ADR 0005 / Architecture §2.3), Directory Authorities collect valid Knowledge Deltas from across the active relay fleet. These deltas must be combined into a single, deterministic **Merkle Knowledge State** signed within the consensus document.

---

## 2. Problem
How do Directory Authorities aggregate hundreds of potentially noisy or adversarial node deltas into a single canonical knowledge state without allowing a colluding minority to skew parameters or introduce nondeterminism?

---

## 3. Decision
We integrate knowledge aggregation directly into the existing DirAuth `aggregate()` consensus pipeline using **Robust Trimmed Statistics** and **Merkle Radix Tree State Commitment**.

### 3.1 Aggregation Algorithm (Pure Function)
Given the set of valid, admitted Knowledge Deltas for period $P$:

1. **Transport Preference Scoring (per ASN):**
   - For each transport type $T \in \{\text{RawUdp}, \text{Quic}, \text{Tls13}\}$ and ASN $A$:
   - Collect all reported DP success rates $S = \{s_1, s_2, \dots, s_n\}$.
   - Apply a **20% Symmetric Trimmed Mean**: discard the bottom 20% and top 20% of values, then average the remaining 60%.
   - Sort transports for ASN $A$ by descending trimmed score:
     $$\text{Ranking}(A) = [T_{(1)}, T_{(2)}, T_{(3)}]$$
2. **Poisson Mixing Parameter Optimization ($\lambda_{\mathrm{consensus}}$):**
   - Collect all recommended mean delays $D = \{d_1, d_2, \dots, d_m\}$.
   - Compute the **Median** value: $d_{\mathrm{med}} = \mathrm{Median}(D)$.
   - Clamp the final recommendation to safety boundaries:
     $$\lambda_{\mathrm{consensus}}^{-1} = \mathrm{Clamp}(d_{\mathrm{med}}, 25\text{ ms}, 75\text{ ms})$$

### 3.2 Canonical Merkle Tree & Consensus Embedding
The aggregated state is compiled into a deterministic JSON canonical structure and hashed into a Blake3 / SHA3-256 Merkle tree:

```
                      ┌──────────────────────────────────────┐
                      │    Merkle Knowledge Root (H_K)       │
                      └──────────────────┬───────────────────┘
                                         │
                 ┌───────────────────────┴───────────────────────┐
                 ▼                                               ▼
    ┌──────────────────────────┐                   ┌──────────────────────────┐
    │ Leaf 0: Transport Scores │                   │ Leaf 1: Poisson Params   │
    │ ASN 13335 -> [TLS, QUIC] │                   │ Lambda_inv = 42 ms       │
    └──────────────────────────┘                   └──────────────────────────┘
```

The resulting 32-byte `merkle_knowledge_root` is included as a mandatory field in the hourly V3 Consensus Document body signed by the DirAuth quorum ($\ge \frac{2}{3}N + 1$ signatures).

---

## 4. Alternatives Considered
- **Separate Knowledge Consensus Layer:** Rejected. Running a secondary consensus network alongside DirAuth adds operational complexity and creates split-brain vulnerabilities.
- **Unweighted Arithmetic Mean:** Rejected. Highly vulnerable to outlier poisoning attacks where a single adversary submits extreme values.

---

## 5. Security & Privacy Implications
- **Security:** The 20% trimmed mean combined with median aggregation guarantees Byzantine fault tolerance against up to 20% malicious nodes submitting deceptive telemetry.
- **Privacy:** Consensus artifacts only contain coarse ASN-level transport rankings and network-wide scalar Poisson parameters.

---

## 6. Failure Modes
- If fewer than $k=5$ valid deltas are received during an epoch, the DirAuths preserve the previous epoch's knowledge state (`previous_merkle_root`).

---

## 7. Test Requirements
1. Determinism test: Multiple DirAuth instances processing the exact same set of deltas must produce identical byte-for-byte Merkle roots.
2. Poisoning resistance test: Inject 15% extreme outlier deltas and assert that the aggregated consensus parameter remains within 2% of the honest median.

---

## 8. Explicit Non-Goals
- Real-time continuous voting between hourly epochs.
