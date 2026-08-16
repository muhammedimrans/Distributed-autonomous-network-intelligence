# Phase 9 — Implementation Blueprint

**Status:** Complete · **Branch:** `v2` · **Date:** 2026-08-01
**Architecture baseline:** Zero Protocol **V1.0** — frozen, read-only

---

## Purpose

The engineering construction manual. Converts the frozen architecture into buildable detail.
**Introduces no new protocol behaviour** — every statement traces to a Specification section,
an ADR, or an EDS.

## Documents

| # | Document | Answers |
|---|---|---|
| 1 | [`ZERO_PROTOCOL_V2_IMPLEMENTATION_BLUEPRINT.md`](ZERO_PROTOCOL_V2_IMPLEMENTATION_BLUEPRINT.md) | What is built, in what order, on what principles |
| 2 | [`SYSTEM_ARCHITECTURE.md`](SYSTEM_ARCHITECTURE.md) | How the subsystems fit together |
| 3 | [`MODULE_ARCHITECTURE.md`](MODULE_ARCHITECTURE.md) | What each of the 68 modules owns |
| 4 | [`IMPLEMENTATION_DEPENDENCY_GRAPH.md`](IMPLEMENTATION_DEPENDENCY_GRAPH.md) | Why the build order is what it is |
| 5 | [`NETWORK_ARCHITECTURE.md`](NETWORK_ARCHITECTURE.md) | Topology, trust boundaries, failure domains |
| 6 | [`PACKET_LIFECYCLE.md`](PACKET_LIFECYCLE.md) | A packet from creation to destruction |
| 7 | [`SESSION_AND_CIRCUIT_LIFECYCLE.md`](SESSION_AND_CIRCUIT_LIFECYCLE.md) | Bootstrap through termination |
| 8 | [`CRYPTOGRAPHIC_ARCHITECTURE.md`](CRYPTOGRAPHIC_ARCHITECTURE.md) | Key hierarchy, primitives, rotation |
| 9 | [`FEATURE_TO_CODE_MAPPING.md`](FEATURE_TO_CODE_MAPPING.md) | 18 features → ADR → EDS → module → test |
| 10 | [`FILE_BY_FILE_IMPLEMENTATION_GUIDE.md`](FILE_BY_FILE_IMPLEMENTATION_GUIDE.md) | Per-file required modifications |
| 11 | [`SEQUENCE_DIAGRAMS.md`](SEQUENCE_DIAGRAMS.md) | Twelve protocol interactions |
| 12 | [`STATE_MACHINES.md`](STATE_MACHINES.md) | Eleven state machines, fourteen forbidden transitions |
| 13 | [`IMPLEMENTATION_WAVES.md`](IMPLEMENTATION_WAVES.md) | Eight waves with rollback strategies |
| 14 | [`DEPLOYMENT_ARCHITECTURE.md`](DEPLOYMENT_ARCHITECTURE.md) | Dev through distributed network |
| 15 | [`OBSERVABILITY_ARCHITECTURE.md`](OBSERVABILITY_ARCHITECTURE.md) | Telemetry under OBS-C1 |
| 16 | [`INSTALLER_ARCHITECTURE.md`](INSTALLER_ARCHITECTURE.md) | Install through promotion |
| 17 | [`TESTING_ARCHITECTURE.md`](TESTING_ARCHITECTURE.md) | Eleven test classes, CI gates |
| 18 | [`IMPLEMENTATION_TRACEABILITY_MATRIX.md`](IMPLEMENTATION_TRACEABILITY_MATRIX.md) | Full chain, both directions |

**Reading order for a new engineer:** 1 → 2 → 4 → the EDS for your subsystem → 10 → 13.

---

## Where the blueprint cannot be complete

The stated goal is that a senior engineer could build the system without inferring missing
architectural decisions. **Three points fall short, and the shortfall is in the frozen
architecture, not in this package.**

| Gap | Recorded in | What a builder finds |
|---|---|---|
| Rate ladder parameters — rung count, ratio, dwell, hysteresis | ADR-021 defers to measurement | A complete structure with no values |
| Reply-block supply rate per rung | ADR-018 Future Work | Structure specified, rate empirical |
| Activity-context / diversity interaction at small scale | ADR-017 Future Work | Isolation specified; satisfiability unquantified |

All three are Wave-0 long-lead measurement items. **If no ladder parameter set satisfies
indistinguishability, throughput and mobile viability together, that is an ARB escalation, not
a tuning failure.**

Separately, the Phase 7 audit assessed **61 of 131 EDS requirements as NOT VERIFIED** — not
inspected, which is distinct from absent. Where this blueprint describes existing behaviour, it
states whether that behaviour was verified.

---

## Headline numbers

| | |
|---|---:|
| Modules | 68 (44,825 LoC) |
| Modules requiring change | **15** |
| Features mapped | 18 |
| Invariants traced | **43 / 43** |
| Compliance tests | 125 |
| Regression anchors | 11 (1 passing) |
| Implementation waves | 8 |
| Estimated complexity | ≈ 95 points |
| Critical path | 47.5 points |
| Mermaid diagrams | 60+ |

---

## The four things that decide the outcome

1. **Wave 1 closes five anchors for 17 points** — the best value in the programme. Client
   containment is independent and removes live user-facing harm; start it immediately.
2. **Wave 5 (reply path) is correctly last** and carries the most severe defect. Until it
   lands, the return direction has no unlinkability. That exposure is known and accepted.
3. **Ladder parameter measurement is long-lead** and must start at Wave 0, not Wave 3.
4. **Three independent authorities are a governance dependency**, not an engineering one. No
   code change discharges it, and it gates everything beyond internal beta.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | Blueprint | Initial implementation blueprint, 18 documents. |
