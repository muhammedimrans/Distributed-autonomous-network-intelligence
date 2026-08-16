# ADR-0020: ZDIL Privacy-Preserving Telemetry

**Status:** Approved  
**Date:** 2026-08-16  
**Deciders:** Zero Protocol Core Architecture Team  
**Consulted:** Zero Protocol Security & Privacy Working Group  

---

## 1. Context
For ZDIL to optimize network routing and transport performance, nodes must observe real-world operational health. However, raw telemetry can inadvertently become an intelligence-gathering attack vector that deanonymizes circuits, correlates timing flows, or logs user traffic.

---

## 2. Problem
How do nodes collect statistical operational metrics without observing, logging, or exfiltrating:
- Client IP addresses
- Destination IP addresses or domains
- Circuit IDs or hop correlation keys
- Plaintext payload characteristics or packet timestamps

---

## 3. Decision
We mandate a **Zero-Knowledge Privacy-Preserving Telemetry Pipeline** utilizing Differential Privacy ($\epsilon$-DP), coarse temporal bucketing, and strict memory isolation.

### 3.1 Strict Data Ingestion Guardrails

| Ingestion Status | Metric Type | Permitted Granularity |
| :--- | :--- | :--- |
| ❌ **PROHIBITED** | Client IP / Port | Never extracted or recorded |
| ❌ **PROHIBITED** | Destination IP / Domain / SNI | Never extracted or recorded |
| ❌ **PROHIBITED** | Circuit IDs / Hop Tokens | Never mapped to telemetry events |
| ❌ **PROHIBITED** | Packet Arrival Timestamps | Rounded to 15-minute epoch buckets |
| ❌ **PROHIBITED** | Payload Content / Sizes | Only fixed 1320B wire cells are processed |
| ✅ **PERMITTED** | Transport Handshake Outcome | Success/Failure count per Autonomous System Number (ASN) |
| ✅ **PERMITTED** | Batch Queue Fill Latency | Histogram percentiles (p50, p95, p99) over 15-minute windows |
| ✅ **PERMITTED** | Link Drop Ratios | Total dropped cells / total processed cells per node |

### 3.2 Privacy Filter Mechanics
1. **Coarse Temporal Bucketing:** Raw events are batched into 15-minute bins ($T_{\mathrm{bucket}} = \lfloor \text{timestamp} / 900 \rfloor \times 900$). Individual timestamps are destroyed upon entry.
2. **Coarse Spatial Grouping:** IP addresses are mapped directly to Border Gateway Protocol (BGP) Autonomous System Numbers (ASNs) via a local offline database. The original IP is zeroized immediately.
3. **Local Differential Privacy ($\epsilon$-DP):**
   Before aggregating metrics into a Knowledge Delta, local Laplace noise is added to numeric observation counts:
   $$\text{Observed}_{\mathrm{DP}} = \text{Count} + \mathrm{Laplace}\left(0, \frac{1}{\epsilon}\right), \quad \epsilon = 0.5$$
4. **Minimum Thresholding ($k$-Anonymity):** An ASN must have at least $k \ge 50$ aggregate connection attempts in a window to be included in telemetry. ASNs below $k=50$ are grouped into an `ASN_OTHER` bucket.

---

## 4. Alternatives Considered
- **Raw Prometheus Metric Scraping:** Rejected. Centralized metric scrapers can observe per-second traffic surges and perform timing correlation attacks.
- **Client-Side Telemetry Reporting:** Rejected. Clients should never transmit telemetry back to the network, as reporting patterns could expose client browsing habits.

---

## 5. Security & Privacy Implications
- **Privacy:** Differential privacy guarantees that the presence or absence of any single user session within a 15-minute window cannot be statistically distinguished by a network observer.
- **Security:** Noise injection prevents attackers from micro-probing specific circuits through side-channel telemetry queries.

---

## 6. Failure Modes
- If the offline ASN mapping database is unavailable or corrupt, all transport metrics default to coarse protocol-level totals without ASN segmentation.

---

## 7. Test Requirements
1. Property-based tests verifying that telemetry record data structures contain no fields for IP, port, or circuit ID.
2. Differential privacy verification tests proving Laplace noise distribution parameters.

---

## 8. Explicit Non-Goals
- Individual flow tracking or per-circuit QoS monitoring.
