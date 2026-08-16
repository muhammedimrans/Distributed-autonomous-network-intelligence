# Performance Benchmark Plan

**Version:** 1.0 · **Date:** 2026-07-30

---

## 1. Principle

**Conformance outranks performance.** Where a benchmark can only be met by weakening an invariant, the
benchmark is not met and the shortfall is documented. Targets are never satisfied by relaxing the
architecture.

Baselines are captured against the **current, defective** implementation. They are reference points for
detecting regression — not targets. Several current figures are achieved precisely because the defects
exist: additive cover is cheap, verbatim reply forwarding is fast, and no isolation means few paths.
**Conforming performance will be worse than baseline in several dimensions, and that is expected.**

---

## 2. Benchmark families

| # | Family | Measures | Primary subsystem |
|---|---|---|---|
| **B-1** | Latency | End-to-end RTT per protection level | EDS-002, 006 |
| **B-2** | Throughput | Sustained goodput per rate ladder rung | EDS-006 |
| **B-3** | CPU | Per-packet processing cost, client and relay | EDS-001, 008 |
| **B-4** | Memory | Steady-state and under session load | EDS-008 |
| **B-5** | Bandwidth | Total emission vs application traffic (overhead ratio) | EDS-006 |
| **B-6** | Circuit build time | Path establishment, cold and warm | EDS-002, 005 |
| **B-7** | Relay performance | Packets/second, rejection cost ratio, queue behaviour | EDS-008, 004 |
| **B-8** | Reply path performance | Reverse latency, inbound processing cost, supply overhead | EDS-003 |
| **B-9** | Traffic shaping overhead | Cover cost, rung transition cost, mobile viability | EDS-006 |

---

## 3. Gates

| Benchmark | Gate | Rationale |
|---|---|---|
| B-3 relay per-packet cost | No regression beyond threshold vs baseline | Relay CPU is the network's capacity limit |
| B-4 memory under session load | **Must not scale with session count** | INV-TIME-02; anchor EDS-008·T03 |
| B-7 rejection cost ratio | Invalid rejection orders of magnitude cheaper than valid processing | INV-AUTH-04 |
| B-8 inbound processing cost | **Must be O(1) in key count** | Anchor-adjacent; the linear search is a confirmed defect |
| B-5 overhead ratio | Bounded and documented per rung | Determines mobile viability |
| B-9 lowest-rung viability | **Must be usable on a constrained connection** | Excluding that population shrinks the anonymity set — self-defeating |

**B-4 and B-8 are correctness gates expressed as benchmarks.** Failing them means an invariant is
violated, not that performance is poor.

## 4. What is not gated

| Measure | Why not gated |
|---|---|
| B-1 latency at L3/L4 | Mixing delay is the property. Slower is the intended outcome |
| B-2 throughput ceiling | Bounded by the ladder rung by design |
| B-6 circuit build time | Bounded by authenticated handshakes per hop |

These are measured and reported so their cost is known. They are not optimised at the expense of the
property that causes them.

## 5. Long-lead: ladder parameter measurement

Feeds EDS-006 and gates Phase 5.5. Determines rung ratio, rung count, hysteresis thresholds, decision
epoch interval distribution, and the lowest viable rung.

Must establish jointly:
- Rung occupancy does not disclose protection level (INV-COVER-03)
- Transition patterns do not constitute a fingerprint
- Throughput at each rung is usable for its intended traffic class
- The lowest rung is viable on constrained connections

**Starts at W0.** If no parameter set satisfies all four, that is an ARB escalation (risk ER-02), not an
engineering trade-off.

## 6. Reporting

Every benchmark run records: parameters, environment, sample size, confidence bounds, and delta from
baseline. Results attach to the phase gate. A gate may not pass on a benchmark that has not been run in
the current phase.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-30 | Performance Engineer | Initial plan. |
