# ADR 0014: Phase 6 Privacy Profiles, Link-Level Shaping, and Traffic Defense Architecture

## Status
Accepted

## Context & Architecture Alignment (§0.3 D-06 / Architecture §12)

Zero Protocol v3.0 architecture strictly mandates **three canonical privacy profiles (L1, L2, L3)**:
1. **L1 — Fast (2 hops)**: `Guard → Exit` (Low latency, VoIP / Streaming)
2. **L2 — Standard (3 hops, Default)**: `Guard → Mix → Exit` (General Web / Browsing)
3. **L3 — Maximum (4 hops)**: `Guard → Mix 1 → Mix 2 → Exit` (Maximum Onion Protection + Loops & Active Traffic-Analysis Defenses)

> **Key Architectural Invariant (§12.1 & D-06)**:
> Earlier legacy drafts (v2.x) contained an insecure 1-hop mode and an ad-hoc 4-tier model (L1-Direct 1-hop, L2 3-hop, L3 3-hop mix, L4 4-hop mix). Architecture v3 explicitly rejects 1-hop paths because a single relay seeing both client IP and destination is indefensible in a community network.
> 
> Furthermore, §12.1 establishes the **Link-Level Constant-Rate Shaping principle**: all three profiles (L1, L2, L3) share identical link-level padding at the same rate ladder on the client↔guard link. Inside the link-level padding slots, L3 productively dispatches synthetic loop cells (`RELAY_LOOP = 0x06`) and dummy cells (`RELAY_COVER = 0x07`) without leaking additional volume.

---

## 1. Multi-Level Privacy Profiles (§12.2)

```
┌───────┬──────────────┬──────┬──────────────────────────────────────────┬───────────────────┬──────────────┬──────────────┬────────────────┐
│ Level │ Profile Name │ Hops │ Path Topology                            │ Link-Level Rate   │ Mixing Delay │ Cover Chaff  │ Loop Traffic   │
├───────┼──────────────┼──────┼──────────────────────────────────────────┼───────────────────┼──────────────┼──────────────┼────────────────┤
│  L1   │ L1Fast       │  2   │ Client → Guard → Exit                    │ Constant ladder   │ None (0 ms)  │ In padding   │ Disabled       │
│  L2   │ L2Standard   │  3   │ Client → Guard → Mix → Exit (Default)    │ Constant ladder   │ None (0 ms)  │ In padding   │ Disabled       │
│  L3   │ L3Maximum    │  4   │ Client → Guard → Mix 1 → Mix 2 → Exit    │ Constant ladder   │ Optional     │ In padding   │ Active (Loops) │
└───────┴──────────────┴──────┴──────────────────────────────────────────┴───────────────────┴──────────────┴──────────────┴────────────────┘
```

### Hop Presets & Consensus Bounds
- **L1 (`l1-2hop`)**: 2 hops. Fast path. Guard and Exit.
- **L2 (`l2-3hop`, Default)**: 3 hops. Standard path. Guard, Mix, Exit.
- **L3 (`l3-4hop`)**: 4 hops. High security path. Guard, Mix 1, Mix 2, Exit.

---

## 2. Link Padding & Rate Ladder (§12.3)

Padding is applied to the **link** (client ↔ guard), not per circuit.
Because Circuit Identifiers (CIDs) are visible to an on-link observer, per-circuit constant-rate streams would make each circuit distinct. Aggregate link-level shaping presents a single aggregate stream hiding circuit start, stop, and idle events.

### 2.1 Normative Link Padding Rules
1. Each shaped link MUST transmit at a constant cell rate from the versioned rate ladder while active.
2. Every slot MUST carry a real user cell if queued; otherwise a `PADDING` (`RELAY_COVER = 0x07`) cell.
3. `PADDING` cells MUST be wire-identical to data cells (1320 bytes fixed size, same Sphinx encryption path, valid sequence numbers).
4. Rate changes occur only at discrete ladder steps and at most once per 60 seconds.
5. Additive cover (real + dummy) is prohibited — all cover occupies pre-allocated rate slots.

### 2.2 Rate Ladder Steps

| Step | Cells / sec | Nominal Throughput | Idle Bandwidth Cost |
| :---: | :---: | :---: | :---: |
| **0** | 50 cells/s | 0.5 Mbit/s | ~8 MB/h (Mobile / Metered) |
| **1** | 200 cells/s | 2.0 Mbit/s | ~33 MB/h (Default Standard) |
| **2** | 800 cells/s | 8.0 Mbit/s | ~130 MB/h (High Bandwidth) |
| **3** | 3200 cells/s | 32.0 Mbit/s | ~520 MB/h (Ultra Performance) |

---

## 3. Active Traffic Defenses: Loops & Mix Delay (§12.4, §12.5)

### 3.1 Loop Cells (`RELAY_LOOP = 0x06`) in L3
In L3 mode, the client dispatches authenticated loop cells that traverse the full 4-hop path to the exit, which turns them around back to the client.
- **Emission Rate**: `loop_rate_l3` (default 4/min, range 0–60/min) with memoryless exponential inter-arrival timing.
- **Zero Added Cost**: Occupies pre-existing link padding slots instead of transmitting idle dummies.
- **Defenses Provided**:
  1. Detects active packet dropping and flow delay tampering.
  2. Detects cryptographic tagging attacks via client-side loop authentication failure.
  3. Provides bidirectional realism during idle periods.

### 3.2 Optional Mix Delay (§12.5)
Mix delay defaults to **0 ms** (`mix_delay_max_ms = 0`). If enabled, delay $\Delta t \sim \text{Exponential}(\lambda)$, bounded by $L = \text{mix\_delay\_max\_ms}$ ($0 \le L \le 500\text{ ms}$).

---

## 4. Implementation Plan & Dead Code Elimination

### Step 1: Core Mathematical Engine & Link Shaper (`src/traffic_shaping.rs`)
- **What We Are Trying to Do**: Implement link-level constant-rate shaping and timing regulation.
- **What We Are Achieving**: Deterministic rate ladder stepping, slot-based packet scheduling, exponential loop interval generator, and dummy cell generation.
- **What We Are Building**:
  - `RateLadder`: Steps 0–3 rate regulator (50, 200, 800, 3200 cells/s).
  - `LinkShaper`: Slot-based leaky token regulator pacing transmission to the guard.
  - `LoopScheduler`: Memoryless exponential timing generator for L3 loop cells.
  - `ChaffGenerator`: Builder for synthetic 1320-byte dummy cells (`RELAY_COVER`).
- **Dead Code & Migration**: Deprecate ad-hoc unshaped sleep calls.

### Step 2: Policy Modernization & 3-Profile Unification (`src/privacy.rs`)
- **What We Are Trying to Do**: Unify `PrivacyLevel` to canonical 3 profiles (L1 2-hop, L2 3-hop, L3 4-hop) matching Architecture §12.
- **What We Are Achieving**: Total elimination of obsolete legacy 1-hop / 4-tier models and synchronization with `PathProfile`.
- **What We Are Building**:
  - Canonical `PrivacyLevel`: `L1Fast` (2 hops), `L2Standard` (3 hops, default), `L3Maximum` (4 hops).
  - `PrivacyProfileConfig`: Rate ladder step, loop enablement, and mix delay bounds.
- **Dead Code & Migration**: Remove legacy `L4FullMix` and 1-hop `L1Direct` definitions.

### Step 3: Client & Daemon Pipeline Integration (`src/client.rs` & `src/daemon.rs`)
- **What We Are Trying to Do**: Connect the link shaper and loop scheduler to the client outbound transmission loop.
- **What We Are Achieving**: Seamless transmission where real packets, loop cells, and dummy padding occupy uniform slots on the wire.
- **What We Are Building**:
  - Outbound link slot transmitter in `client.rs`.
  - Exit turnaround handler for `RELAY_LOOP` and drop handler for `RELAY_COVER` in `daemon.rs`.
- **Dead Code & Migration**: Remove raw unpaced write paths.

### Step 4: Verification, JSON Test Vectors & Migration Inventory
- **What We Are Trying to Do**: Rigorously verify all shaping, ladder steps, and profile behaviors.
- **What We Are Achieving**: 100% deterministic test coverage across all 3 profiles.
- **What We Are Building**:
  - `tests/phase6_traffic_shaping_tests.rs`: Comprehensive test suite.
  - `tests/phase6_traffic_shaping_vectors.json`: Deterministic test vectors.
  - `PHASE_6_MIGRATION_AND_DEAD_CODE.md`: Migration log.
