# ADR-0019: ZDIL Architecture and Trust Boundary

**Status:** Approved  
**Date:** 2026-08-16  
**Deciders:** Zero Protocol Core Architecture Team  
**Consulted:** Zero Protocol Security & Privacy Working Group  

---

## 1. Context
Zero Protocol V3 is a post-quantum onion-routing mixnet whose cryptographic algorithms (Adiantum, ML-KEM-768, ML-DSA-65), wire cell geometry (1320-byte fixed cells, 1220-byte MTU), routing topology (4 physical nodes: Guard $\to$ Mix 1 $\to$ Mix 2 $\to$ Exit), and Directory Authority BFT consensus are permanently **FROZEN**.

However, real-world network operations face variable ISP-level censorship, cross-ASN UDP throttling, and shifting congestion dynamics. Static protocol parameters either lead to degraded availability or require manual hard-fork releases. 

The **Zero Distributed Intelligence Layer (ZDIL) Phase 1** is introduced as an additive, bounded learning subsystem that allows nodes to collectively optimize non-critical operational parameters without introducing a blockchain, token economics, or unbounded model execution.

---

## 2. Problem
1. How can a decentralized mixnet learn from operational network conditions (e.g., transport failures, queue buildup) without creating an attack vector that compromises anonymity, security, or state determinism?
2. How can we formally isolate immutable protocol invariants from mutable learned knowledge?

---

## 3. Decision
We establish the **Zero Distributed Intelligence Layer (ZDIL) Phase 1** governed by the following architectural trust boundaries:

```
                    ZERO PROTOCOL V3
                           │
              ┌────────────┴────────────┐
              │                         │
       Immutable Core             ZDIL Intelligence
              │                         │
     Wire / Crypto / Routing      Local Observation
     Consensus / Firewall              ↓
              │                  Privacy Filter (DP + Bucketing)
              │                         ↓
              │                  Local Learning (Micro-models)
              │                         ↓
              │                  Knowledge Delta (Signed)
              │                         ↓
              │                  DirAuth Consensus (Trimmed BFT)
              │                         ↓
              │                  Merkle Knowledge Tree
              │                         ↓
              │               Replicated Node Memory (RocksDB/SQLite)
              │                         │
              └─────────────┬───────────┘
                            │
                    Bounded Parameters
                    (Canary + Auto-Rollback)
                            │
                    Network Optimization
```

### 3.1 Strict Trust Boundary & Hard Invariants
1. **Additive Layer Only:** ZDIL is strictly additive. The failure, shutdown, or corruption of ZDIL components falls back to deterministic V3 defaults.
2. **Immutable Protocol Invariants (Tier 3 Memory):**
   - 1320-byte WireCell geometry (`CELL_TOTAL_LEN = 1320`).
   - Adiantum SPRP stream payload decryption and ML-KEM-768/ML-DSA-65 cryptographic suites.
   - 4-node physical routing chain (`Guard -> Mix 1 -> Mix 2 -> Exit`).
   - 1220-byte MTU and TCP MSS clamping (1180 bytes).
   - Safe Exit Firewall policies (blocking ports 25, 465, 587, internal RFC 1918 addresses).
3. **Bounded Autonomous Scope for Phase 1:**
   - **Transport Ladder Preference:** Dynamic ranking of RAW UDP vs. QUIC vs. TLS 1.3 Cover per ASN.
   - **Poisson Mixing Delay Lambda:** Dynamic adjustment of mean hold delay strictly bounded within $\lambda^{-1} \in [25\text{ ms}, 75\text{ ms}]$.
4. **No External Heavy Dependencies:** No blockchain, no smart contracts, no token economy, no centralized coordinator, and no new hardware requirements.

---

## 4. Alternatives Considered
- **Decentralized Blockchain with Smart Contracts:** Rejected. Introduces public transaction timing analysis vectors, massive compute/gas overhead, and state bloat.
- **Unconstrained Reinforcement Learning on Nodes:** Rejected. Vulnerable to catastrophic reward hacking, unpredictable state divergence, and poisoning attacks.
- **Static Manual Parameter Governance:** Rejected. Fails to respond to active ISP censorship and regional packet throttling.

---

## 5. Security & Privacy Implications
- **Security:** Model inference occurs strictly inside deterministic parameter clamps in Rust. If an adversary compromises the learning weights, the parameters remain capped within verified safe ranges.
- **Privacy:** User traffic, client IPs, destination IPs, and circuit IDs are strictly isolated from ZDIL ingestion via local memory barriers.

---

## 6. Failure Modes & Operational Behavior
- **Consensus Failure / Split:** If DirAuths cannot reach quorum on a knowledge snapshot, nodes freeze existing parameters and default to V3 genesis values.
- **Data Corruption:** Corrupted local knowledge databases trigger an immediate reset to the active DirAuth Merkle snapshot.

---

## 7. Test Requirements
1. Unit tests proving that ZDIL parameter outputs cannot exceed hardcoded minimum and maximum clamps.
2. Failure injection test: Disable ZDIL memory backend and verify seamless fallback to V3 defaults.

---

## 8. Explicit Non-Goals
- Real-time packet-by-packet route steering or machine consciousness/sentience.
- Automatic modification of cryptographic algorithms, cell layouts, or consensus voting logic.
