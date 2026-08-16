# ADR-0022: Knowledge Delta Schema and Authentication

**Status:** Approved  
**Date:** 2026-08-16  
**Deciders:** Zero Protocol Core Architecture Team  
**Consulted:** Zero Protocol Security & Privacy Working Group  

---

## 1. Context
Nodes generate periodic local learning proposals called **Knowledge Deltas** ($\Delta K$). These deltas must be transmitted to Directory Authorities for consensus aggregation.

---

## 2. Problem
How do we ensure that Knowledge Deltas are:
1. Deterministically serializable across diverse platforms.
2. Authenticated so that only verified, admitted nodes in the consensus directory can submit proposals.
3. Strictly bounded by schema definitions to prevent payload injections or invalid data types.

---

## 3. Decision
We define a canonical **Knowledge Delta Schema** serialized using JSON Canonicalization Scheme (RFC 8785 / `serde_json_canonicalizer`) and authenticated via the node's post-quantum ML-DSA-65 identity key.

### 3.1 Knowledge Delta Data Structure

```json
{
  "protocol_version": "3.0.0",
  "node_id": "04a1f9...3b8e",
  "epoch": 14028,
  "timestamp_bucket": 1786953600,
  "transport_observations": [
    {
      "asn": 13335,
      "transport_id": "quic",
      "success_rate_dp": 0.88,
      "sample_count_bucket": "50_to_200"
    },
    {
      "asn": 13335,
      "transport_id": "tls13",
      "success_rate_dp": 0.99,
      "sample_count_bucket": "200_plus"
    }
  ],
  "poisson_observations": {
    "observed_p50_latency_ms": 38,
    "observed_p95_latency_ms": 62,
    "recommended_lambda_inv_ms": 42
  },
  "signature": "3045022100...mldsa65"
}
```

### 3.2 Authentication & Submission Rules
1. **Admitted Node Gating:** Only nodes with active, valid Relay Descriptors in the current consensus epoch are permitted to submit deltas.
2. **One Delta Per Epoch:** A node may submit at most one delta per hourly epoch. If duplicate deltas are received from the same `node_id`, only the first cryptographically valid submission is retained.
3. **Strict Range Validation at Parser Level:**
   - `success_rate_dp`: Float in range $[0.0, 1.0]$.
   - `recommended_lambda_inv_ms`: Integer strictly clamped to $[25, 75]$.
   - Unexpected fields or unmapped enum values result in immediate delta rejection.

---

## 4. Alternatives Considered
- **Protobuf / CBOR:** Rejected. While binary formats are compact, Zero Protocol V3 standardized on JSON Canonicalization Scheme (JCS, RFC 8785) via ADR 0003 for cross-platform consensus determinism.
- **Unsigned Gossip Deltas:** Rejected. Allows anonymous attackers to flood the network with poisoning payloads.

---

## 5. Security & Privacy Implications
- **Security:** ML-DSA-65 signatures prevent spoofing and ensure accountability against misbehaving nodes.
- **Privacy:** Bounded discrete buckets for sample counts (`50_to_200`, `200_plus`) eliminate exact traffic volume leakage.

---

## 6. Failure Modes
- Malformed deltas, invalid signatures, or out-of-range parameters are dropped silently with a metrics counter increment (`zdil_delta_rejected_total`).

---

## 7. Test Requirements
1. Serialization/Deserialization round-trip tests with RFC 8785 canonical byte verification.
2. Negative test cases with out-of-bounds parameters (e.g. `recommended_lambda_inv_ms = 120`) proving parser rejection.

---

## 8. Explicit Non-Goals
- Real-time streaming deltas (submissions occur only on 15-minute / hourly boundaries).
