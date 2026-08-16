# Zero Distributed Intelligence Layer (ZDIL) Phase 1: Implementation Roadmap

**Status:** Approved Specification & Implementation Blueprint  
**Subsystem:** ZDIL Phase 1 (Additive Intelligence Subsystem on Frozen Zero Protocol V3 Core)  
**Target Repository:** `zero_protocol`  

---

## 1. Executive Summary & Architectural Invariant
The Zero Protocol V3 Cryptographic, Wire, Routing, Consensus, MTU, and Safe Exit core is **PERMANENTLY FROZEN**. 

ZDIL Phase 1 is an additive, modular subsystem that introduces privacy-preserving network telemetry, BFT knowledge aggregation, bounded parameter tuning, and automated canary rollbacks.

```
                    ZERO PROTOCOL V3 CORE (FROZEN)
                                  │
                  ┌───────────────┴───────────────┐
                  │                               │
         Immutable Core Invariants           ZDIL Phase 1 Subsystem
         • 1320B WireCell Geometry           • Local Privacy-Preserving Telemetry
         • Adiantum SPRP & ML-KEM/DSA        • Embedded Key-Value Memory Store
         • 4-Node Routing Topology           • JCS RFC 8785 Knowledge Deltas
         • 1220B MTU / 1180B MSS Clamp       • DirAuth 20% Trimmed Consensus Aggregation
         • Safe Exit Firewall Policies       • Merkle Radix Tree State Commitment
                  │                          • Bounded Parameter Adaptation
                  │                          • Canary Rollout & Auto-Rollback Engine
                  │                               │
                  └───────────────┬───────────────┘
                                  ▼
                     Bounded Adaptive Execution
```

---

## 2. Phase-by-Phase Implementation Breakdown

```
Phase 1A: Data Model & Schema
   │
   ▼
Phase 1B: Local Multi-Tier Memory (Tier 1 RAM + Tier 2 RocksDB/SQLite)
   │
   ▼
Phase 1C: Privacy Filter & Differential Privacy Engine
   │
   ▼
Phase 1D: Knowledge Delta Generation & ML-DSA-65 Signing
   │
   ▼
Phase 1E: Merkle Knowledge Radix Tree State
   │
   ▼
Phase 1F: DirAuth Consensus Aggregation & Trimmed Statistics
   │
   ▼
Phase 1G: Parameter Recommendation Engine & Clamping Bounds
   │
   ▼
Phase 1H: Canary Rollout Controller & Auto-Rollback State Machine
   │
   ▼
Phase 1I: Integration Testing, Adversarial Simulations & Verification
```

---

### Phase 1A — Data Model & Schemas
- **Target Files / Modules:** `src/zdil/mod.rs`, `src/zdil/types.rs`
- **Dependencies:** `serde`, `serde_json`, `serde_json_canonicalizer`, `chrono`
- **Scope:**
  - Define `KnowledgeDelta`, `TransportObservation`, `PoissonObservation`, `MerkleKnowledgeState`, and `CanaryStatus` types.
  - Implement JCS (RFC 8785) deterministic serialization.
- **Acceptance Criteria:**
  - 100% round-trip serialization determinism across platforms.
  - Strict compile-time range clamps on numeric parameters.
- **Security & Privacy Tests:**
  - Schema fuzzing tests to verify immediate rejection of unmapped fields or out-of-range floats.
  - Data structure audits asserting zero fields for IP, port, circuit ID, or stream metadata.
- **Rollback Criteria:** If serialization non-determinism is detected, abort integration and freeze types.

---

### Phase 1B — Local Multi-Tier Memory Store
- **Target Files / Modules:** `src/zdil/memory.rs`, `src/zdil/ring_buffer.rs`
- **Dependencies:** `zeroize`, `tokio`
- **Scope:**
  - Tier 1: Fixed-capacity in-memory Ring Buffer for transient operational counters with a 60-second TTL and automatic zeroization.
  - Tier 2: Embedded Key-Value persistence (`~/.zero/zdil_knowledge.db` via embedded storage) storing 24-epoch history.
- **Acceptance Criteria:**
  - Zero disk writes for raw packet events or Tier 1 observations.
  - Corrupted local database triggers automatic clean rebuild from consensus.
- **Security & Privacy Tests:**
  - Memory dump analysis confirming Tier 1 entries are erased after 60 seconds.
- **Rollback Criteria:** Fallback to in-memory non-persisted fallback if local database engine fails to initialize.

---

### Phase 1C — Privacy Filter & Differential Privacy Engine
- **Target Files / Modules:** `src/zdil/privacy_filter.rs`, `src/zdil/dp_noise.rs`
- **Dependencies:** `rand`, `rand_distr`
- **Scope:**
  - 15-minute temporal epoch bucketing ($\lfloor t / 900 \rfloor \times 900$).
  - Offline IP-to-ASN mapping with immediate IP zeroization.
  - Laplace noise generator ($\epsilon = 0.5$) for observation counts.
  - $k$-Anonymity thresholding ($k \ge 50$ connections per ASN).
- **Acceptance Criteria:**
  - Individual packet timestamps and source/destination IPs are destroyed at the filter boundary.
- **Security & Privacy Tests:**
  - Statistical chi-square tests verifying Laplace noise distribution properties.
  - Memory inspection confirming no IP address survives beyond the filter function.
- **Rollback Criteria:** If noise generator fails entropy checks, bypass delta emission for the current window.

---

### Phase 1D — Knowledge Delta Generation & Signing
- **Target Files / Modules:** `src/zdil/delta.rs`
- **Dependencies:** `src/crypto.rs`, `ml-dsa`
- **Scope:**
  - Local micro-heuristic aggregation across 15-minute windows.
  - Generation of canonical `KnowledgeDelta` struct.
  - Cryptographic signature generation using node's ML-DSA-65 identity key.
- **Acceptance Criteria:**
  - Emits exactly one signed delta per hourly epoch per node.
- **Security & Privacy Tests:**
  - Signature verification test ensuring unadmitted nodes cannot produce valid deltas.
- **Rollback Criteria:** If delta generation encounters NaN or out-of-range floats, drop the delta silently.

---

### Phase 1E — Merkle Knowledge Radix Tree
- **Target Files / Modules:** `src/zdil/merkle.rs`
- **Dependencies:** `sha2`, `hex`, `serde_json_canonicalizer`
- **Scope:**
  - Deterministic Blake3 / SHA3-256 Merkle tree calculation over ordered knowledge leaves.
  - Generation of 32-byte `merkle_knowledge_root` for consensus embedding.
- **Acceptance Criteria:**
  - Identical leaf sets produce byte-for-byte identical root hashes across all platforms.
- **Security & Privacy Tests:**
  - Merkle inclusion proof verification tests.
- **Rollback Criteria:** If leaf ordering non-determinism occurs, halt aggregation and emit previous root.

---

### Phase 1F — DirAuth Consensus Integration
- **Target Files / Modules:** `src/dirauth/consensus.rs`, `src/dirauth/vote.rs`, `src/zdil/aggregate.rs`
- **Dependencies:** Existing DirAuth BFT consensus pipeline
- **Scope:**
  - Extend DirAuth `Aggregate()` to ingest valid Knowledge Deltas.
  - Implement 20% symmetric trimmed mean for ASN transport scores.
  - Implement median calculation for Poisson mixing recommendations.
  - Embed `merkle_knowledge_root` in the hourly signed consensus document.
- **Acceptance Criteria:**
  - DirAuth consensus quorum ($\ge \frac{2}{3}N + 1$) signs the knowledge root.
- **Security & Privacy Tests:**
  - 20% Byzantine fault simulation: Inject 20% malicious outlier deltas, assert consensus values match honest median.
- **Rollback Criteria:** If fewer than 5 valid deltas are received, DirAuths re-sign the previous epoch's root.

---

### Phase 1G — Parameter Recommendation Engine & Clamping
- **Target Files / Modules:** `src/zdil/params.rs`, `src/transport_selector.rs`, `src/traffic_shaping.rs`
- **Dependencies:** None (internal strongly typed structs)
- **Scope:**
  - Hardcoded parameter bounds enforcer:
    - $\lambda^{-1} \in [25\text{ ms}, 75\text{ ms}]$
    - Transports $\in \{\text{RawUdp}, \text{Quic}, \text{Tls13}\}$
  - Integration with `src/transport_selector.rs` to dynamically re-order fallback tiers based on ASN.
  - Integration with `src/traffic_shaping.rs` to adjust Poisson delay generator lambda.
- **Acceptance Criteria:**
  - Wire cell geometry and cryptographic algorithms remain 100% untouched.
- **Security & Privacy Tests:**
  - Bounds penetration test: Attempt to feed $\lambda = 0$ or $\lambda = 500$, verify automatic clamping to $25\text{ ms}$ and $75\text{ ms}$.
- **Rollback Criteria:** Deserialization errors immediately fall back to default V3 constants.

---

### Phase 1H — Canary Rollout Controller & Auto-Rollback
- **Target Files / Modules:** `src/zdil/canary.rs`, `src/zdil/rollback.rs`
- **Dependencies:** `tokio`, `arc-swap`
- **Scope:**
  - 15-minute canary window evaluating 10% test traffic.
  - Circuit build success ($\Delta \ge -1.5\%$) and cell drop ratio ($\le 2.0\%$) evaluation.
  - Zero-latency in-memory atomic pointer swap (`ArcSwap<ActiveParameters>`).
  - Automated 1-step rollback to $\text{Epoch}_{P-1}$ upon metric regression.
- **Acceptance Criteria:**
  - Rollback triggers and completes within 30 seconds of threshold breach without dropping active circuits.
- **Security & Privacy Tests:**
  - Chaos test: Artificially inject 5% synthetic drop rate into canary window, verify autonomous rollback to previous epoch.
- **Rollback Criteria:** If rollback fails, trigger emergency fallback to static Tier 3 constants.

---

### Phase 1I — Integration Testing & Adversarial Simulations
- **Target Files / Modules:** `tests/zdil_e2e_tests.rs`, `tests/zdil_adversarial_tests.rs`
- **Scope:**
  - Full end-to-end simulation across 4-node cluster (`zero-guard`, `zero-mix1`, `zero-mix2`, `zero-exit`).
  - Sybil flood resistance test (1,000 unadmitted nodes attempting delta submission).
  - High-traffic throughput benchmarks verifying zero regression in wire cell relay speed.
- **Acceptance Criteria:**
  - All unit, integration, and adversarial test vectors pass with 100% reproducibility.

---

## 3. Phase 1 Build Readiness Assessment

### 3.1 Prerequisites Already Satisfied
- ✅ **Cryptographic Primitives:** Post-quantum ML-DSA-65 and ML-KEM-768 are fully operational in `src/crypto.rs`.
- ✅ **Canonical Serialization:** JSON Canonicalization Scheme (RFC 8785) is integrated via `serde_json_canonicalizer` (ADR 0003).
- ✅ **DirAuth BFT Pipeline:** Deterministic consensus aggregation is implemented in `src/dirauth/consensus.rs`.
- ✅ **Transport Selector & Fallback:** Sequential probing state machine exists in `src/transport_selector.rs`.
- ✅ **Traffic Shaping Engine:** Poisson delay generator exists in `src/traffic_shaping.rs`.

### 3.2 Prerequisites to Add
- 🔲 Dedicated `src/zdil/` module directory structure.
- 🔲 Local Differential Privacy Laplace distribution sampler (`rand_distr` is already in `Cargo.toml`).
- 🔲 Merkle tree calculation module (`src/zdil/merkle.rs`).
- 🔲 Atomic parameter wrapper (`ArcSwap` or `Arc<RwLock<ActiveParams>>`).

### 3.3 Modules to Reuse Without Modification (FROZEN)
- `src/wire_cell.rs` — 1320B WireCell layout.
- `src/onion_fwd.rs` & `src/onion_bwd.rs` — Adiantum onion peeling.
- `src/guard.rs`, `src/mix_local.rs`, `src/exit_policy.rs` — 4-node routing topology.
- `src/mtu.rs` — 1220B MTU and 1180B MSS clamping.

### 3.4 Modules to Add
- `src/zdil/mod.rs` — Subsystem entry point.
- `src/zdil/types.rs` — Canonical delta, observation, and Merkle types.
- `src/zdil/privacy_filter.rs` — Temporal bucketing, ASN mapping, DP noise injection.
- `src/zdil/merkle.rs` — Deterministic Merkle tree hashing.
- `src/zdil/canary.rs` — Canary validation and auto-rollback state machine.
- `src/zdil/params.rs` — Strongly typed bounded parameter enforcers.

### 3.5 First Coding Task (When Implementation Begins)
1. Create `src/zdil/types.rs` defining the canonical RFC 8785 `KnowledgeDelta` and `MerkleKnowledgeState` structures with unit test vectors.

### 3.6 Primary Implementation Risks & Mitigation Strategies
1. **Risk:** Telemetry noise injection causing erratic transport hopping.  
   *Mitigation:* Apply conservative clamping and require consensus confirmation over full 60-minute epochs before promoting transport rankings.
2. **Risk:** DirAuth voting non-determinism during floating-point calculations.  
   *Mitigation:* Use integer-scaled fixed-point arithmetic (e.g. basis points $0..10000$) for all statistical trimming and aggregation.
