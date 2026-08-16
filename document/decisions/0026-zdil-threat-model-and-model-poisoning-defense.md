# ADR-0026: ZDIL Threat Model and Model-Poisoning Defense

**Status:** Approved  
**Date:** 2026-08-16  
**Deciders:** Zero Protocol Core Architecture Team  
**Consulted:** Zero Protocol Security & Privacy Working Group  

---

## 1. Context
A decentralized intelligence system operating over an open peer-to-peer network is a primary target for adversarial manipulation, including model poisoning, false telemetry injection, Sybil infiltration, and timing reconstruction attacks.

---

## 2. Problem
How do we protect ZDIL against malicious nodes attempting to corrupt learned parameters, force suboptimal routing, or extract private user behavior?

---

## 3. Decision
We establish a formal **ZDIL Threat Model and Multi-Layered Defense Architecture**.

### 3.1 Threat Vectors & Defensive Countermeasures

```
┌─────────────────────────────────────────────────────────────────────────────────────────┐
│                               ZDIL ADVERSARIAL THREAT MATRIX                            │
├──────────────────────────┬─────────────────────────────────┬────────────────────────────┤
│ ATTACK VECTOR            │ ADVERSARY GOAL                  │ ZDIL DEFENSE MECHANISM     │
├──────────────────────────┼─────────────────────────────────┼────────────────────────────┤
│ 1. Telemetry Poisoning   │ Submit extreme metric values to │ • 20% Symmetric Trimmed    │
│                          │ skew aggregate consensus        │   Mean & Median Filtering  │
│                          │ parameters.                     │ • Minimum Delta Quorum     │
├──────────────────────────┼─────────────────────────────────┼────────────────────────────┤
│ 2. Sybil Delta Flooding  │ Spin up hundreds of fake nodes  │ • Relay Admission Gating   │
│                          │ to dominate parameter voting.   │   (Only active descriptors)│
│                          │                                 │ • 1 Delta per Node / Epoch │
├──────────────────────────┼─────────────────────────────────┼────────────────────────────┤
│ 3. Traffic Reconstruction│ Correlate delta updates to find │ • Differential Privacy     │
│    Side-Channel          │ active user circuit paths.      │   ($\epsilon=0.5$ noise)   │
│                          │                                 │ • 15-min coarse bucketing  │
├──────────────────────────┼─────────────────────────────────┼────────────────────────────┤
│ 4. Malicious ASN Downgrade│ Falsely report UDP failure on  │ • Multi-Observer Cross-    │
│                          │ an ASN to force slow TLS cover. │   Verification (>30 nodes) │
│                          │                                 │ • Canary Health Validation │
├──────────────────────────┼─────────────────────────────────┼────────────────────────────┤
│ 5. Parameter Boundary    │ Inject out-of-bounds parameters │ • Compile-Time Rust Clamps │
│    Exploitation          │ (e.g. 0ms delay, infinite delay)│ • Hard Schema Enforcers    │
├──────────────────────────┼─────────────────────────────────┼────────────────────────────┤
│ 6. Byzantine DirAuth     │ Rogue DirAuths try to push an   │ • BFT 2/3+1 Quorum Signoff │
│    Collusion             │ invalid knowledge root.         │ • Canary Rollback Fallback │
└──────────────────────────┴─────────────────────────────────┴────────────────────────────┘
```

### 3.2 Robust Estimation Formalism
To prevent poisoning attacks from skewing numeric averages, Directory Authorities compute parameter aggregation using the coordinate-wise trimmed mean:

Given observations $X = \{x_1, x_2, \dots, x_N\}$ sorted in ascending order:
$$\bar{X}_{\alpha} = \frac{1}{N - 2\lfloor\alpha N\rfloor} \sum_{i=\lfloor\alpha N\rfloor + 1}^{N - \lfloor\alpha N\rfloor} x_i$$
Where $\alpha = 0.20$ (20% trimming fraction). This guarantees that an adversary controlling less than $20\%$ of the network's admitted nodes has **zero mathematical influence** over the trimmed mean's tail bounds.

---

## 4. Alternatives Considered
- **Trust-Based Reputation Scoring:** Rejected. Centralized reputation scoring creates single points of failure and is vulnerable to whitewashing / Sybil collusion.
- **Proof-of-Work Telemetry Mining:** Rejected. Incurs massive energy and computational waste without preventing statistical skewing.

---

## 5. Security & Privacy Implications
- **Security:** Guarantees Byzantine fault tolerance against up to 20% actively malicious relays and up to 33% Byzantine DirAuths.
- **Privacy:** Differential privacy bounding prevents inversion attacks from reconstructing raw traffic events from published deltas.

---

## 6. Failure Modes
- If more than 20% of deltas are detected as anomalous outliers during an epoch, DirAuths emit an alarm, freeze parameter learning, and revert to baseline V3 defaults.

---

## 7. Test Requirements
1. Adversarial simulation test: Generate 20% malicious nodes submitting $x = 0$ and $x = 1000$, verify aggregated output equals honest median.
2. Sybil test: Verify that duplicate delta submissions from identical or unadmitted node IDs are rejected.

---

## 8. Explicit Non-Goals
- Real-time intrusion detection or deep packet inspection of encrypted wire cells.
