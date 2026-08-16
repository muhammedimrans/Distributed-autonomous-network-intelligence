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
