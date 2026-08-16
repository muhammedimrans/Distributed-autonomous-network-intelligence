# EDS-005 — Authority System

**Document type:** Engineering Design Specification
**Status:** Draft for Engineering Readiness Review — **operationally contingent (see §10)**
**Version:** 0.1 · **Date:** 2026-07-29
**Governing architecture:** Specification §9 · ADR-009, ADR-019
**Freeze status:** This subsystem is the outstanding freeze criterion F-07

---

## 1. Scope

Authority lifecycle, membership attestation, client validation, and trust establishment. Path selection
using the resulting membership is EDS-007.

---

## 2. Requirements

| ID | Requirement | Traces to |
|---|---|---|
| **R01** | A client MUST reject membership information not carrying signatures from the required authority threshold. | INV-TRUST-01 · §9.2 |
| **R02** | No unsigned path, warn-and-continue path, or alternative unsigned source may exist. | INV-TRUST-01 · ADR-009 |
| **R03** | Authority public keys MUST ship with the client. Trust on first use MUST NOT be used for the trust root. | INV-AUTH-06 · §9.1 |
| **R04** | Membership information MUST carry a validity period and a monotonically increasing version. | INV-TRUST-02 · §9.3 |
| **R05** | A client MUST reject expired, future-dated beyond tolerance, and version-regressing membership. | INV-TRUST-02 |
| **R06** | A client MUST hold three or more distinct authority trust roots and MUST refuse to bootstrap below that threshold. | Constraint C19 · ADR-019 |
| **R07** | Two authorities MUST NOT share a jurisdiction, an owner, or an infrastructure provider. | ADR-019 §Decision 1 |
| **R08** | On below-threshold agreement a client MUST fail closed. It MUST NOT select a majority view. | ADR-019 §Decision 6 · P2 |
| **R09** | Discovery MUST NOT be a source of trust. A discovery-learned node MUST NOT enter path selection until attested. | INV-TRUST-03 · §9.6 |
| **R10** | Discovery responses MUST NOT exceed the size of the requests that elicit them until source address is validated. | §9.6 · `ZP-H-45` |
| **R11** | Membership records MUST be individually authenticated, MUST carry a replay nonce, and MUST support revocation. | §9.5 |
| **R12** | A client that cannot obtain valid membership MUST NOT construct paths. | INV-TRUST-01 · §9.2 |
| **R13** | Key material used in packet processing MUST be distinct from identity keys and MUST rotate by epoch. | INV-TIME-03 · §9.5 |

---

## 3. State machine

### 3.1 Authority lifecycle

```
  ┌───────────┐ attestation published  ┌───────────┐ threshold assent ┌────────┐
  │ CANDIDATE │───────────────────────►│ PROPOSED  │─────────────────►│ ACTIVE │
  └───────────┘                        └───────────┘                  └───┬────┘
                                                                          │ threshold assent to remove,
                                                                          │ or failure to sign within period,
                                                                          │ or divergent signing
                                                                          ▼
                                                                     ┌─────────┐
                                                                     │ REMOVED │
                                                                     └─────────┘
```

Grounds for removal are exactly three (ADR-019 §Decision 4): loss of independence, failure to sign within
a defined period, or signing membership that diverges from the set without explanation. No other ground
exists, and removal requires the same threshold as admission.

### 3.2 Client trust state

```
  ┌──────────────┐ ≥3 roots present  ┌─────────┐ threshold-verified membership ┌───────┐
  │ UNCONFIGURED │──────────────────►│ ISOLATED│──────────────────────────────►│ READY │
  └──────────────┘                   └─────────┘◄──────────────────────────────└───────┘
         │                                ▲       membership expired / invalid
         │ <3 roots                       │
         ▼                                │ verification failure
   REFUSE TO BOOTSTRAP  ─────────────────►┘
```

**The transition ISOLATED → READY is the single most consequential in the protocol.** It MUST NOT occur
without threshold verification (R01, R02). This is the transition the confirmed finding `ZP-C-42`
describes as currently bypassable.

---

## 4. Inputs

| Input | Source | Validation |
|---|---|---|
| Authority public keys | Shipped with client | Count ≥ 3 (R06); no first-contact acquisition (R03) |
| Membership document | Directory | Threshold signatures, validity window, version monotonicity |
| Independence attestations | Authority publication | Jurisdiction, ownership, infrastructure, personnel, funding |
| Discovery records | Peer exchange | Authenticated; reachability only, never trust (R09) |

## 5. Outputs

| Output | Destination | Constraint |
|---|---|---|
| Verified membership with selection weights | EDS-002, EDS-007 | Identical across clients |
| Epoch key material | EDS-001 | Current and next epoch |
| Bootstrap refusal | Client user-facing surface | Below-threshold roots must be surfaced, not silently degraded |
| Address-validation token | Discovery peers | Required before large responses (R10) |

---

## 6. Failure modes

| Mode | Detection | Behaviour |
|---|---|---|
| Fewer than three trust roots | Startup check | REFUSE TO BOOTSTRAP (R06). Surface the reason |
| Membership unsigned or below threshold | Verification | Reject. Remain ISOLATED (R01, R02, R12) |
| Membership expired or version-regressing | Freshness check | Reject (R05) |
| Authorities diverge | Signature comparison | Fail closed. MUST NOT select a majority (R08) |
| Authority unreachable | Fetch timeout | Remain on current valid membership until expiry, then ISOLATED |
| All authorities unreachable past expiry | Validity elapsed | ISOLATED. No path construction. Fail closed |
| Discovery record fails verification | Record check | Discard. Never promoted to selection eligibility |
| Discovery amplification attempt | Response/request size ratio | Withhold large response pending address validation (R10) |

## 7. Recovery

Membership refresh is periodic and independent of client activity — fetch cadence MUST NOT vary by
protection level or by user behaviour (INV-WIRE-03).

After ISOLATED, recovery is reattempting membership retrieval. There is no degraded mode: a client
without valid membership does not construct paths, and this is not a recoverable error at the protocol
level but a wait state.

---

## 8. Compliance tests

| ID | Test | Proves |
|---|---|---|
| **T01** | Serve unsigned membership | R01, R02 — MUST reject |
| **T02** | Serve membership below the signature threshold | R01 |
| **T03** | Enumerate retrieval paths | R02 — no alternative unsigned source may exist |
| **T04** | Start a client with fewer than three roots | R06 — MUST refuse to bootstrap |
| **T05** | Replay an earlier valid membership document | R04, R05 |
| **T06** | Serve future-dated membership | R05 |
| **T07** | Serve divergent membership from different authorities | R08 — fail closed, no majority selection |
| **T08** | Present a discovery-learned node; attempt selection | R09 — MUST NOT be selectable |
| **T09** | Send a minimal discovery request; measure response size | R10 |
| **T10** | Inspect client for any key persisted from a peer without prior verification | R03 |
| **T11** | Withhold membership past expiry; observe path construction | R12 — MUST cease |

---

## 9. Security constraints

**ADRs:** ADR-009 (trust model, consensus, freshness), ADR-019 (governance, admission, removal, C19).

**Threats:** A-DIR (the most consequential adversary — determines the client's entire path), A-LEGAL
(compulsion of an authority), A-SYBIL (membership inflation), A-DOS (discovery amplification).

**Invariants:** INV-TRUST-01, INV-TRUST-02, INV-TRUST-03, INV-TRUST-04, INV-TRUST-06, INV-AUTH-06,
INV-TIME-03.

**Security Model:** §5 (authenticity — **Conditional on T4/T5, both currently false**), §14 (path
integrity is the load-bearing property).

---

## 10. Operational contingency

This subsystem is fully specified and **not blocked for engineering**. It is blocked for *deployment*.

R06 requires three or more distinct trust roots and refusal to bootstrap below that threshold. The
authority set currently has one member. A conforming implementation will therefore refuse to bootstrap
until the set reaches three.

This is not an engineering defect and requires no ARB escalation — ADR-019 §Impact states it explicitly
and ADR-019 §Risks records it as the principal risk in Version 2. It is recorded here because it
determines the deployment sequence: **EDS-005 may be built and tested against a synthetic three-authority
set, but cannot be deployed until the real set exists.**

Engineering has no action that advances this. It is a governance dependency.
