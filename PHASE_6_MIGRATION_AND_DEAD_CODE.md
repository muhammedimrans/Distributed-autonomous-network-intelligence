# Phase 6: Privacy Profiles, Traffic Shaping, and Link-Level Padding
## Migration and Dead Code Inventory

**Document ID:** SPEC-MIGRATION-0006  
**Target Subsystems:** `src/traffic_shaping.rs`, `src/privacy.rs`, `src/client.rs`, `src/daemon.rs`, `src/path_selection.rs`  
**Status:** Completed & Verified  

---

### 1. Migrated Components & Architectural Alignment

| Subsystem / Function | Pre-Phase 6 Legacy State | Phase 6 Current State (ADR 0014 / §12) | Security / Architectural Advantage |
| :--- | :--- | :--- | :--- |
| **Privacy Profiles** | Legacy 4-tier model with insecure 1-hop mode (`L1Direct`). | Canonical 3-profile model (`L1Fast` 2-hop, `L2Standard` 3-hop, `L3Maximum` 4-hop). | Eliminates single-hop deanonymization; enforces multi-hop onion routing across all profiles. |
| **Link-Level Shaping** | Ad-hoc per-circuit delays or unshaped link writes. | 4-step discrete rate ladder (50, 200, 800, 3200 cells/s) on client ↔ guard link. | Hides circuit start/stop/idle times; presents an aggregate constant stream to on-link observers. |
| **Rate Transition Enforcement** | None (instant step jumps). | Strict `MIN_RATE_STEP_HOLD_SECS` (60s) minimum hold time per step. | Prevents rate modulation side-channel attacks and flow watermarking. |
| **Synthetic Chaff / Cover Traffic** | Additive dummy cells expanding wire volume. | In-slot dummy padding (`RELAY_COVER = 0x07`) occupying pre-allocated link slots. | Zero added bandwidth overhead; wire-indistinguishable from Sphinx ciphertext cells. |
| **Loop Verification Defenses** | Primitive static loop bursts. | Memoryless Poisson L3 loop scheduler (`RELAY_LOOP = 0x06`) with 16-byte return tags. | Protects against cryptographic tagging, active packet dropping, and flow tampering. |

---

### 2. Dead Code Inventory & Cleanup

1. **Insecure 1-Hop Routing Pathways**:
   - Replaced single-hop routing topology with 2-hop `L1Fast` (Guard → Exit).
2. **Uncalibrated Sleep Shims**:
   - Replaced ad-hoc `thread::sleep` jitter in `client.rs` with `LinkShaper` slot-pacing and `PoissonDelay`.
3. **Additive Cover Traffic Allocation**:
   - Deprecated separate additive dummy cell bursts in favor of link-level rate-slot filling.

---

### 3. Verification & Compliance Matrix

- **Integration Test Suite**: `tests/phase6_traffic_shaping_tests.rs`
  - `test_rate_ladder_specification`: PASS
  - `test_min_hold_time_rate_ladder_transitions`: PASS
  - `test_poisson_inverse_transform_sampling`: PASS
  - `test_loop_scheduler_timing_and_bounds`: PASS
  - `test_chaff_generator_wire_geometry`: PASS
  - `test_link_shaper_slot_pacing_and_metrics`: PASS
  - `test_privacy_profile_3profile_alignment`: PASS
  - `test_json_vectors_load_and_validate_phase6`: PASS
- **Deterministic Test Vectors**: `tests/phase6_traffic_shaping_vectors.json`
