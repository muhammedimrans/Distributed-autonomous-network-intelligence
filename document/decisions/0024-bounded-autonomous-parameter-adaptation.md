# ADR-0024: Bounded Autonomous Parameter Adaptation

**Status:** Approved  
**Date:** 2026-08-16  
**Deciders:** Zero Protocol Core Architecture Team  
**Consulted:** Zero Protocol Security & Privacy Working Group  

---

## 1. Context
Autonomous network optimization must never compromise the fundamental cryptographic, architectural, or routing guarantees of Zero Protocol V3.

---

## 2. Problem
If an automated system or machine learning model has unrestricted control over configuration, model drift, edge-case bugs, or adversarial feedback loops could cause network instability, cryptographic weakening, or routing collapse.

---

## 3. Decision
We establish **Hard Boundary Parameter Clamping** enforced in deterministic Rust code. Any parameter proposed by ZDIL that falls outside compile-time safety bounds is clamped or rejected prior to execution.

### 3.1 Parameter Governance Matrix (Phase 1)

| Parameter Name | Target Subsystem | Allowed Range / States | Default / Fallback | Adaptation Frequency |
| :--- | :--- | :--- | :--- | :--- |
| **`transport_asn_ranking`** | Transport Selector (`src/transport_selector.rs`) | Permutation of `[RawUdp, Quic, Tls13]` | `[RawUdp, Quic, Tls13]` | Hourly Epoch |
| **`poisson_mean_delay_ms`** | Traffic Shaping (`src/traffic_shaping.rs`) | Integer $\in [25\text{ ms}, 75\text{ ms}]$ | $40\text{ ms}$ | Hourly Epoch |
| **`max_probe_attempts`** | Transport Prober | Integer $\in [1, 3]$ | $2$ attempts | Hourly Epoch |
| **`rate_ladder_step_hold_s`**| Rate Ladder | Integer $\in [30\text{ s}, 120\text{ s}]$ | $60\text{ s}$ | Hourly Epoch |

### 3.2 Explicitly Forbidden Adaptations (Hard Compile-Time Invariants)

```rust
// The following protocol parameters are HARD-CODED and CANNOT be modified by ZDIL:
pub const CELL_TOTAL_LEN: usize = 1320;        // WireCell fixed length
pub const MAX_HOPS: usize = 4;                 // Guard -> Mix 1 -> Mix 2 -> Exit
pub const PROTOCOL_MTU: usize = 1220;          // Userspace TUN MTU
pub const TCP_MSS_CLAMP: u16 = 1180;           // Safe MSS limit
pub const LINK_PAD_RATES: [u64; 4] = [50, 200, 800, 3200]; // Canonical rate steps
```

### 3.3 Execution Boundary Enforcement
1. **Rust Type Clamping:** All parameter ingestors consume strongly typed wrapper structs that enforce range assertions upon instantiation:
   ```rust
   pub struct BoundedPoissonLambda(u64);
   impl BoundedPoissonLambda {
       pub const MIN_MS: u64 = 25;
       pub const MAX_MS: u64 = 75;
       
       pub fn new(val: u64) -> Self {
           Self(val.clamp(Self::MIN_MS, Self::MAX_MS))
       }
   }
   ```
2. **Deterministic Fallback:** In the event of schema deserialization failure or invalid consensus state, the node falls back immediately to hardcoded defaults without halting the relay engine.

---

## 4. Alternatives Considered
- **Unbounded Neural Network Weights:** Rejected. Poses severe safety hazards, impossible to formally verify worst-case latency or throughput behaviors.
- **Dynamic Routing Topology Changes (e.g. 2-hop to 6-hop):** Rejected. Breaks the frozen V3 security guarantees and circuit construction state machines.

---

## 5. Security & Privacy Implications
- **Security:** Guarantees that even if all Directory Authorities were simultaneously compromised, an attacker could not force mixing delays to zero (which would disable timing defenses) or expand delays to infinity (causing a denial-of-service).
- **Privacy:** Hard minimum bounds on Poisson delay ($\ge 25\text{ ms}$) ensure that traffic analysis defenses remain mathematically active at all times.

---

## 6. Failure Modes
- If an out-of-bounds parameter is received, a warning log is generated, the clamped value is applied, and an operational metric (`zdil_parameter_clamped_total`) is incremented.

---

## 7. Test Requirements
1. Unit tests attempting to instantiate parameters with values $[0, 24, 76, 10000]$ verifying that values are clamped strictly to $[25, 75]$.
2. Fuzzing tests on configuration parsers.

---

## 8. Explicit Non-Goals
- Real-time neural inference inside the packet forwarding loop.
