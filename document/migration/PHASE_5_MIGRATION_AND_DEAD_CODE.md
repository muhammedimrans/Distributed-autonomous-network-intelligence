# Phase 5 Migration & Dead Code Elimination Inventory

## Scope & Objective
Phase 5 introduces the formal Zero Protocol v3.0 path selection engine (`src/path_selection.rs`), which enforces the mandatory 5-point diversity constraints (§4.1), sublinear stake weighting (§4.2), multi-hop profile selection (L1 2-hop, L2 3-hop, L3 4-hop), and persistent guard management (§4.3).

This document tracks legacy path selection routines, heuristic relay selectors, and ad-hoc circuit builders to be safely transitioned, wrapped, and purged.

---

## 1. Inventory of Legacy Path Selection & Circuit Building Artifacts

| Location | Legacy Function / Struct | v2 / Legacy Behavior | v3 Replacement in Phase 5 | Disposition |
| :--- | :--- | :--- | :--- | :--- |
| `src/circuit.rs` | `select_path_legacy()` / `build_circuit_hops()` | Simple random or bandwidth-only relay pick without ASN/prefix checks | `path_selection::PathSelector::select_path()` | Deprecate & Replace |
| `src/client.rs` | `pick_guard_relay()` | Single ad-hoc guard selection without persistent rotation state | `path_selection::GuardManager::get_active_guard()` | Deprecate & Replace |
| `src/client.rs` | `pick_exit_relay()` | Exit selection based only on port flags without Guard-Exit AS diversity | `path_selection::PathSelector::select_exit_for_target()` | Deprecate & Replace |
| `src/daemon.rs` | Inline relay pick loop | Direct indexing into DHT / directory list | `path_selection::DiversityValidator` | Replace with fail-closed engine |
| `src/node_loop.rs` | `choose_next_hop()` | Ad-hoc hop selection | `path_selection::PathSelector` | Deprecate & Refactor |

---

## 2. Mandatory Diversity Rules to Enforce

1. **Fingerprint**: $\text{fp}_i \neq \text{fp}_j$.
2. **Family**: Mutual family exclusion ($\text{family}_i \cap \text{family}_j = \emptyset$).
3. **Subnet**:
   - IPv4: No shared `/16` (`ip[0..2]`).
   - IPv6: No shared `/32` (`ip[0..4]`).
4. **Autonomous System (AS)**: No shared ASN across any two hops in the same circuit.
5. **Hosting Provider**: No shared hosting provider string across any two hops in the same circuit.
6. **Guard-Exit Separation**: Guard and Exit cannot be in the same country or same client AS.
7. **Strict Fail-Closed**: No relaxed fallbacks if constraints cannot be satisfied.

---

## 3. Migration Checklist

- [x] Create ADR 0013 (`document/decisions/0013-phase-5-path-selection-and-diversity.md`).
- [x] Create Migration & Dead Code Inventory (`document/migration/PHASE_5_MIGRATION_AND_DEAD_CODE.md`).
- [x] Implement `src/path_selection.rs` with `DiversityValidator`, `SublinearWeightCalculator`, `PathSelector`, and `PathProfile`.
- [x] Export `pub mod path_selection;` in `src/lib.rs`.
- [x] Create integration test suite `tests/phase5_path_selection_tests.rs` (testing `/16`, `/32`, ASN, family, and guard rotation vectors).
- [ ] Wire `path_selection` into `src/client.rs`, `src/circuit.rs`, and `src/daemon.rs`.
- [ ] Run verification tests and linting.
- [ ] Update inventory and mark deprecated legacy code for removal.
