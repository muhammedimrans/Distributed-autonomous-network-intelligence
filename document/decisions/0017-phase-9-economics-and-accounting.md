# ADR 0017: Phase 9 Economic Layer, Bilateral Accounting & 50% Revenue Share

## Status
Accepted

## Context & Threat Model (§15, §16 / Architecture v3.0)

Zero Protocol v3.0 establishes a sustainable community network economy with strict privacy and structural boundaries:

1. **The Economic Hard Boundary (§16.1)**:
   > *The economic layer MUST NEVER participate in packet forwarding.*
   - No handshake, circuit build, cell forwarding, padding, or hidden service operation may require real-time settlement, blockchain interaction, or token issuer availability.
   - If every economic component or treasury goes offline, the network continues forwarding traffic uninterrupted; only payout accounting pauses.

2. **The Metadata & Deanonymization Tension (§15.2, §15.3, §16.7)**:
   - Bandwidth rewards require accounting, but per-circuit or per-user accounting at the Guard hop directly deanonymizes clients.
   - **Guard Privacy Invariant**: Guards compute transfer verification strictly from **DirAuth-measured active capacity**, NEVER from observed bytes relayed.
   - Prohibited telemetry: Client IPs, destination ports, payload data, circuit IDs, per-packet timestamps, or joinable cross-relay tokens must NEVER be logged or exported.

3. **Proof-of-Relay & Anti-Gaming (§16.4)**:
   - Self-reported bandwidth is a faucet where colluding relays manufacture traffic.
   - **Bilateral Signed Receipts**: Relays exchange cryptographically signed receipts (`BilateralReceipt`) per epoch confirming cells transferred across link hops. A relay's verified claim is the *minimum* of its count and its neighbour's counter-signed receipt.
   - **Active DirAuth Probing**: Directory Authorities build probe circuits indistinguishable from user traffic to measure real throughput and latency.
   - **Sublinear Contribution Payout**: Payout scales as $\text{contribution}^{0.8}$, making $10\times$ traffic fabrication yield only $6.3\times$ rewards for $10\times$ resource cost and detection surface.

4. **50% Net Revenue Pool & Role Multipliers (§16.2, §16.5)**:
   - Gross revenue minus transparently published infrastructure costs is split 50% to the Operator Pool and 50% to Protocol Treasury.
   - Role multipliers incentivize high-risk and critical infrastructure:
     - **Exit: 1.8×** (absorbs legal, ISP, and abuse exposure).
     - **Bridge: 1.3×** (high-churn censorship evasion).
     - **Guard: 1.2×** (paid on availability/capacity, not usage).
     - **Mix: 1.0×** (core routing).
     - **HSDir: 0.8×** (directory indexing).

---

## 1. Subsystem Architecture & Mathematical Formulation

### 1.1 Contribution Score Formula (§16.5)

For each relay $i$, the normalized contribution score is:
$$\text{contribution}(i) = 0.35 \cdot \text{reputation\_norm} + 0.30 \cdot \text{uptime\_norm} + 0.25 \cdot \text{verified\_transfer\_norm} + 0.10 \cdot \text{service\_norm}$$

### 1.2 Revenue Share & Payout Allocation Formula (§16.5)

For relay $i$ with role $r$:
$$\text{payout}(i) = \text{OperatorPool} \times \frac{\text{role\_mult}(r) \times (\text{contribution}(i))^{0.8}}{\sum_{j} \left( \text{role\_mult}(r_j) \times (\text{contribution}(j))^{0.8} \right)}$$

Where:
- $\text{role\_mult}(\text{Exit}) = 1.8$
- $\text{role\_mult}(\text{Bridge}) = 1.3$
- $\text{role\_mult}(\text{Guard}) = 1.2$
- $\text{role\_mult}(\text{Mix}) = 1.0$
- $\text{role\_mult}(\text{HSDir}) = 0.8$

### 1.3 Bilateral Receipt Pipeline (§16.4)

```
       Relay A                                          Relay B
          │                                                │
          │ ─── Link Data Cells (Transferred in Epoch) ──► │
          │                                                │
          │ ◄── Signed BilateralReceipt(Epoch, Cells) ──── │
          │                                                │
          ▼                                                ▼
   Reported A: Claim = min(Local_A, Receipt_B)      Reported B: Claim = min(Local_B, Receipt_A)
          │                                                │
          └───────────────────────┬────────────────────────┘
                                  ▼
                   DirAuth Active Measurement Audit
                                  ▼
                     Sublinear Reward Settlement
```

---

## 2. Invariants & Security Guarantees

| Subsystem | Invariant | Specification |
| :--- | :--- | :--- |
| **Separation** | **Decoupled Data Plane** | Zero economic logic or settlement calls in packet forwarding or Sphinx circuits. |
| **Guard Privacy** | **Zero Usage Tracking at Guard** | Guard contribution uses DirAuth-measured capacity only; bytes relayed are omitted from Guard scoring. |
| **Accounting** | **Bilateral Cryptographic Receipts** | Link traffic claims require mutual signed agreement by upstream and downstream relays. |
| **Sybil Deterrence** | **Sublinear Curve ($x^{0.8}$)** | Fractional power distribution curtails reward inflation from manufactured link traffic. |
| **Transparency** | **Auditable Infrastructure Deduction** | Net revenue deductions are published per period before the 50/50 split. |

---

## 3. Four-Step Implementation Plan

### Step 1: Economic Core, Contribution Scoring & Payout Engine (`src/economics.rs`)
- **What We Are Trying to Do**:
  Implement the full Zero Protocol v3.0 economic specification, sublinear reward curve ($x^{0.8}$), role multipliers (Exit 1.8, Guard 1.2, Bridge 1.3, Mix 1.0, HSDir 0.8), and 50% revenue distribution calculator.
- **What We Are Achieving**:
  Strict compliance with §16.2 and §16.5; guard privacy preservation (capacity-based scoring).
- **What We Are Building**:
  - `RelayRole`: Enum with exact multipliers.
  - `ContributionCalculator`: 4-component weighted formula (0.35 Rep, 0.30 Uptime, 0.25 Transfer, 0.10 Service).
  - `PayoutEngine`: Computes operator pool distribution and treasury reserve allocations.

### Step 2: Bilateral Proof-of-Relay Receipts & Anti-Fraud Audit (`src/proof_of_relay.rs`)
- **What We Are Trying to Do**:
  Implement bilateral signed receipts between link neighbours, claim verification (`min(local, countersigned)`), and DirAuth active measurement cross-referencing.
- **What We Are Achieving**:
  Prevention of unilateral self-reported bandwidth inflation.
- **What We Are Building**:
  - `BilateralReceipt`: ML-DSA-65 signed epoch cell transfer vouchers.
  - `ReceiptRegistry`: Stores and verifies counterparty claims.
  - `ProofOfRelayAuditor`: Cross-checks claims against DirAuth probe bandwidth.

### Step 3: Observability Schema & Privacy-Preserving Telemetry (`src/observability.rs`)
- **What We Are Trying to Do**:
  Implement the frozen schema from §15.1 with strict redaction of client IPs, per-circuit timestamps, and session keys (§15.2), including 300-second aggregation windows and calibrated noise.
- **What We Are Achieving**:
  Zero-knowledge health/transfer metrics suitable for network status display without deanonymization vectors.
- **What We Are Building**:
  - `RelayTelemetryRecord`: Frozen JSON-compatible telemetry object.
  - `TelemetryFilter`: Enforces redaction rules and aggregation window limits.

### Step 4: Verification, Deterministic JSON Test Vectors & Migration Inventory
- **What We Are Trying to Do**:
  Provide 100% test coverage for contribution math, sublinear payout distributions, bilateral receipt verification, and telemetry redaction.
- **What We Are Achieving**:
  Deterministic verification across all Phase 9 invariants.
- **What We Are Building**:
  - `tests/phase9_economics_accounting_vectors.json`: Deterministic JSON test vectors.
  - `tests/phase9_economics_accounting_tests.rs`: Complete integration test suite.
  - `PHASE_9_MIGRATION_AND_DEAD_CODE.md`: Migration documentation.

---

## 4. Status Update — Retirement as Implementation (2026-08-27)

**Status: Accepted — RETIRED AS IMPLEMENTATION**

This status update records a governance decision reached after Zero
Protocol selected and implemented B′ as its payments architecture. It does
not alter §§0–3 above, which remain the unedited historical record of the
original design and rationale (repository ADR convention is append-only).

**What is retired:**
- `src/economics.rs` (Step 1 above) — implementation retired in full. Its
  50/50 revenue-split and role-multiplier payout distribution is already
  duplicated by B′'s own `payments_bprime::treasury::RoleShares`, and its
  sublinear ($x^{0.8}$) reward curve directly conflicts with a frozen B′
  governance decision (`PAYMENTS_GOVERNANCE_DECISION_BRIEF.md` G-6: "no
  volume-proportional subsidy, ever") — reusing that curve's concept, not
  merely its code, would contradict a standing decision.
- `src/proof_of_relay.rs` (Step 2 above) — **implementation** retired.
  `BilateralReceipt` was specified in §1.3/§2 above as ML-DSA-65 signed;
  the shipped code instead uses `sign_dummy`/`verify_dummy`, a SHA-256
  keyed-hash placeholder that is not a real signature scheme and was never
  intended to ship. It is not retained in any form.

**What is explicitly retained — the adjacent-relay bilateral receipt
CONCEPT**, independent of the retired code above:
- The bilateral `min(claimed_sent, claimed_received)` reconciliation model
  between two adjacent relays (§1.3/§2 above).
- Adjacent-relay-only attribution: a relay attests only to traffic with its
  immediate neighbor, never to anything about a full circuit.
- Capacity-normalized anti-fraud auditing: claimed transfer bounded against
  independently (DirAuth-)probed capacity via a bounded overage factor.

This concept survives because `docs/migration/PAYMENTS_FINAL_ADR.md` §14
explicitly names it as material that remains relevant regardless of the
B′/Option-A outcome — it is the only existing design for interior Mix/Exit
compensation, a problem B′ itself does not address (B′ covers only the
client→entry-Guard hop). §14 of that document, not this ADR and not
`src/proof_of_relay.rs`, is now the concept's canonical, up-to-date home.
Any future implementation of this concept **must** use the codebase's real
signature primitives (`crypto::dual_sign` / `crypto::ed25519_sign`) — the
existing `sign_dummy`/`verify_dummy` code is explicitly not the retained
design and must not be reused as-is.

**Cross-references:**
- Current B′ Payments ADR: `docs/migration/PAYMENTS_FINAL_ADR.md`
  (Rev 2), §14 "Option A fallback — LIVE" (concept preservation) and §15
  "Repository code status" / §17 "Implementation gate" (do not delete, do
  not wire into B′).
- `src/accounting.rs` is unaffected by this retirement — it is active
  production bandwidth/contribution-unit tracking, unrelated to this ADR's
  economic/reward model or to the B′ ledger.

**Code status:** `src/economics.rs` and `src/proof_of_relay.rs` remain
present in the repository unchanged — this update is a governance/
documentation decision only. Source deletion is a separate, not-yet-
authorized implementation task; see `docs/migration/PAYMENTS_FINAL_ADR.md`
§15/§18 for the outstanding sign-off it depends on.
