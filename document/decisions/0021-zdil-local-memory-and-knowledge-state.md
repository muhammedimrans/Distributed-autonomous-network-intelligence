# ADR-0021: ZDIL Local Memory and Knowledge State

**Status:** Approved  
**Date:** 2026-08-16  
**Deciders:** Zero Protocol Core Architecture Team  
**Consulted:** Zero Protocol Security & Privacy Working Group  

---

## 1. Context
To maintain separation between real-time packet processing, ephemeral statistical buffers, and persistent network heuristics, Zero Protocol requires a formal multi-tiered memory architecture.

---

## 2. Problem
Nodes require fast in-memory execution for wire-speed cell relaying while maintaining a resilient, tamper-evident local cache for learned network parameters across restarts without risking data leaks.

---

## 3. Decision
We implement a **3-Tier Memory Hierarchy** backed by an embedded key-value store (RocksDB or SQLite embedded in WAL mode).

```
┌─────────────────────────────────────────────────────────────────────────────────────────┐
│ TIER 1: SHORT-TERM NODE MEMORY (Transient & Ephemeral)                                  │
│ • Storage: In-memory fixed-size Ring Buffer / Atomic counters in RAM.                   │
│ • Retention: 5 to 60 seconds TTL. Hard-purged every cycle.                              │
│ • Contents: Unprocessed link jitter, sliding replay bitmasks, batch fill counters.     │
│ • Guarantee: STRICTLY ZERO DISK PERSISTENCE. Erased on crash/shutdown.                  │
└────────────────────────────────────────┬────────────────────────────────────────────────┘
                                         │ Privacy Filter (ADR-0020)
                                         ▼
┌─────────────────────────────────────────────────────────────────────────────────────────┐
│ TIER 2: DISTRIBUTED LONG-TERM KNOWLEDGE (Replicated & Epoched)                          │
│ • Storage: Embedded Key-Value Store (`~/.zero/zdil_knowledge.db`).                      │
│ • Retention: 24 hourly consensus epochs (24-hour sliding history for rollbacks).        │
│ • Contents: Canonical Merkle Knowledge Trees, ASN transport preference matrices,       │
│   aggregated Poisson queue latency histograms, canary validation scores.                │
│ • Guarantee: Authenticated by DirAuth BFT multi-signatures before disk commit.          │
└────────────────────────────────────────┬────────────────────────────────────────────────┘
                                         │ Formal Code Isolation (Compile-Time Invariants)
                                         ▼
┌─────────────────────────────────────────────────────────────────────────────────────────┐
│ TIER 3: IMMUTABLE PROTOCOL KNOWLEDGE (Compiled Constants)                               │
│ • Storage: Native Rust Binary Code Segment / Static Constant Tables.                    │
│ • Contents: Cryptographic suites (ML-KEM-768, ML-DSA-65, Adiantum), 1320B wire cells,   │
│   4-node routing topology, MTU constants, DirAuth public key anchors.                   │
│ • Guarantee: ABSOLUTELY IMMUTABLE. Cannot be written to or modified at runtime.         │
└─────────────────────────────────────────────────────────────────────────────────────────┘
```

### 3.1 Tier 2 Database Schema & Key Structure
Tier 2 knowledge is partitioned into structured keyspaces:
- `zdil/epoch/{epoch_id}/merkle_root` $\to$ 32-byte Blake3 root hash.
- `zdil/epoch/{epoch_id}/payload` $\to$ Canonical JCS JSON payload.
- `zdil/active_epoch` $\to$ Currently active epoch ID.
- `zdil/canary/state` $\to$ Current canary rollout state and validation metrics.

---

## 4. Alternatives Considered
- **Plain JSON Files on Disk:** Rejected. Lacks atomic transaction guarantees, susceptible to corruption on unexpected power loss.
- **External Database Service (PostgreSQL/Redis):** Rejected. Violates the requirement that no additional dedicated server software is required for Phase 1.

---

## 5. Security & Privacy Implications
- **Security:** Local Tier 2 state is strictly read-only with respect to network execution until validated against the consensus Merkle root.
- **Privacy:** Memory zeroization is enforced on Tier 1 ring buffers using Rust's `zeroize` crate to prevent memory dumps from revealing transient network states.

---

## 6. Failure Modes
- If the local database becomes corrupted, the node purges `zdil_knowledge.db` and downloads the active Merkle snapshot directly from the DirAuth consensus body.

---

## 7. Test Requirements
1. Memory lifecycle tests asserting that Tier 1 ring buffers drop and zeroize entries older than 60 seconds.
2. Crash recovery tests verifying that corrupted local databases safely rebuild from consensus.

---

## 8. Explicit Non-Goals
- Storage of user identities, session logs, or payment credentials in Tier 2.
