# Phase 5: Path Selection, Diversity Enforcement & Guard Management
## Migration and Dead Code Inventory

**Document ID:** SPEC-MIGRATION-0005  
**Target Subsystems:** `src/path_selection.rs`, `src/directory.rs`, `src/guard.rs`, `src/client.rs`, `src/daemon.rs`, `src/circuit.rs`  
**Status:** Completed & Verified  

---

### 1. Migrated Components & Architectural Alignment

| Subsystem / Function | Pre-Phase 5 Legacy State | Phase 5 Current State (ADR 0013) | Security / Architectural Advantage |
| :--- | :--- | :--- | :--- |
| **Circuit Path Selection** | Ad-hoc `directory::select_path` with heuristic filters. | Centralized `PathSelector::select_path` with strict `PathProfile` (L1, L2, L3). | Guarantees compliance with 4-node topology and fail-closed security. |
| **Diversity Enforcement** | Partial /16 prefix and fingerprint checks. | Comprehensive `DiversityValidator::check_diversity` (5-point: FP, Family, Subnet, ASN, Provider). | Precludes AS-level, hosting provider, and subnet-level adversary correlation. |
| **Ingress/Egress Separation** | None or ad-hoc guard country checks. | `check_guard_exit_isolation` enforcing $\text{Country}(\text{Guard}) \neq \text{Country}(\text{Exit})$ & Client AS isolation. | Mitigates single-jurisdiction NetFlow/IPFIX surveillance. |
| **Stake & Reputation Weighting** | Linear bandwidth/weight assumptions. | `SublinearWeightCalculator` ($F_{\text{stake}} \propto \sqrt{s}$, $F_{\text{rep}}$, $F_{\text{bw}}$). | Protects against Sybil dominance with $O(N^2)$ capital scaling requirement. |
| **Guard Set Lifecycle** | Isolated single-node guard persistence. | `GuardManager::get_or_create_guard_set` maintaining 4-member mutually diverse sets. | Minimizes guard hopping and prevents long-term client deanonymization. |

---

### 2. Dead Code Inventory & Cleanup

1. **Deprecated Selection Branches**:
   - Replaced redundant bespoke hop loops in `directory.rs` with delegation to `PathSelector`.
2. **Obsolete Ad-Hoc Narrowing**:
   - Replaced fragmented `diversity_narrow` invocations with unified `DiversityValidator` candidate validation.
3. **Consensus Parameter Synchronization**:
   - `path_len_l1` (2 hops), `path_len_l2` (3 hops), `path_len_l3` (4 hops) now fully aligned across Sphinx onion encapsulation and daemon builders.

---

### 3. Verification & Compliance Matrix

- **Unit & Integration Tests**: `tests/phase5_path_selection_tests.rs`
  - `test_5point_diversity_fingerprint_collision`: PASS
  - `test_5point_diversity_family_collision`: PASS
  - `test_5point_diversity_ipv4_16_subnet_collision`: PASS
  - `test_5point_diversity_asn_and_provider_collision`: PASS
  - `test_guard_exit_country_separation`: PASS
  - `test_client_asn_isolation`: PASS
  - `test_sublinear_stake_curve`: PASS
  - `test_l1_l2_l3_path_selection_conformance`: PASS
  - `test_guard_manager_mutual_diversity_generation`: PASS
