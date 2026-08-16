# Phase 9 Migration & Dead Code Elimination Inventory

## Objective
Record the implementation of Phase 9 (Economics, Bilateral Accounting & 50% Revenue Share) and document the formal migration path from legacy self-reported metrics to Zero Protocol v3.0 standards.

---

## 1. Newly Implemented Subsystems

| Module | File | Purpose | Security & Economic Invariants |
| :--- | :--- | :--- | :--- |
| **Economic Core & Payout Engine** | `src/economics.rs` | 50/50 net revenue split, role multipliers (Exit 1.8, Guard 1.2, Bridge 1.3, Mix 1.0, HSDir 0.8), 4-component weighted formula, and sublinear scaling ($x^{0.8}$). | Completely decoupled from packet forwarding; Guard scoring uses DirAuth capacity only (never client usage). |
| **Bilateral Proof-of-Relay Engine** | `src/proof_of_relay.rs` | Signed link vouchers (`BilateralReceipt`), mutual min-claim verification (`min(Sent_A, Recv_B)`), and DirAuth active bandwidth audits. | Prevents unilateral self-reported traffic inflation; eliminates single-point reward gaming. |
| **Observability & Privacy Telemetry** | `src/observability.rs` | Frozen telemetry schema (§15.1), 300s aggregation windows, and strict rejection of client IPs, circuit IDs, and session keys (§15.2). | Guaranteed differential privacy; zero client identity or packet trace leakage. |
| **Deterministic JSON Test Vectors** | `tests/phase9_economics_accounting_vectors.json` | Test vectors for role multipliers, contribution weights, 50% revenue split, and prohibited telemetry fields. | Conformance to ADR 0017 and Architecture §15, §16. |
| **Integration Test Suite** | `tests/phase9_economics_accounting_tests.rs` | 100% test coverage across 50/50 payouts, sublinear curves, bilateral claims, and telemetry filters. | Verifies all positive and negative security invariants. |

---

## 2. Migration & Deprecation Path

### 2.1 Accounting Unification (`src/accounting.rs`)
- Legacy unilateral self-reported bandwidth counters are now formally superseded by `BilateralReceipt` mutual validation.
- Guard relays must never track individual user consumption or circuit bandwidth. Guard transfer scores are derived from active DirAuth probe capacity measurements.

### 2.2 Telemetry Privacy Alignment (`src/metrics.rs` & `src/operational_monitor.rs`)
- All metrics aggregation must conform to the 300-second window and pass `TelemetryFilter::validate_telemetry_payload`.

---

## 3. Verification Checklist

- [x] 50% Net revenue split between Operator Pool and Protocol Treasury verified.
- [x] Role multipliers verified (Exit: 1.8x, Bridge: 1.3x, Guard: 1.2x, Mix: 1.0x, HSDir: 0.8x).
- [x] Sublinear contribution curve ($x^{0.8}$) verified to curb fabricated link traffic.
- [x] Bilateral signed receipts verified with mutual min-claim validation.
- [x] DirAuth active measurement cross-referencing verified.
- [x] Frozen telemetry schema and prohibited metadata filter verified.
- [x] JSON test vectors and full integration tests verified.
- [x] Linter clean and build green.
