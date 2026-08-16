# Zero Protocol V2 — Master Implementation Blueprint

**Document type:** Engineering construction manual
**Architecture baseline:** Zero Protocol **V1.0** — frozen, read-only
**Branch:** `v2` · **Date:** 2026-08-01
**Package:** `version2/phase-09-implementation-blueprint/`

---

## 0. How to read this blueprint

This is the construction manual. It converts the frozen architecture into buildable
engineering detail. It introduces **no new protocol behaviour** — every statement traces to
an Architecture Specification section, an ADR, or an EDS.

### 0.1 Honest statement of completeness

The stated goal is that a senior engineer could build the system from this blueprint without
inferring missing architectural decisions. Three areas fall short of that, and **the shortfall
is in the frozen architecture, not in this blueprint**:

| Gap | Where recorded | Consequence for a builder |
|---|---|---|
| Rate ladder parameters — rung count, ratio, dwell, hysteresis thresholds | ADR-021 defers to measurement | §12 of `PACKET_LIFECYCLE.md` states the structure; values must be measured before EDS-006 completes |
| Reply-block supply rate per rung | ADR-018 Future Work | Structure specified; rate is empirical |
| Activity-context/diversity interaction at small scale | ADR-017 Future Work | Isolation is specified; whether it is satisfiable at current node count is unquantified |

A builder will reach these three points and find a specified *structure* with an unspecified
*value*. That is the architecture's deliberate position, not an omission here.

Additionally, the Phase 7 audit assessed **61 of 131 EDS requirements as NOT VERIFIED** —
not inspected, which is distinct from absent. Where this blueprint describes an existing
module's behaviour, it says whether that behaviour was verified.

### 0.2 Document set

| # | Document | Answers |
|---|---|---|
| 1 | This document | What is built, in what order, on what principles |
| 2 | `SYSTEM_ARCHITECTURE.md` | How the subsystems fit together |
| 3 | `MODULE_ARCHITECTURE.md` | What each of the 68 Rust modules owns |
| 4 | `IMPLEMENTATION_DEPENDENCY_GRAPH.md` | Why the build order is what it is |
| 5 | `NETWORK_ARCHITECTURE.md` | Topology, trust boundaries, failure domains |
| 6 | `PACKET_LIFECYCLE.md` | A packet from creation to destruction |
| 7 | `SESSION_AND_CIRCUIT_LIFECYCLE.md` | Bootstrap through termination |
| 8 | `CRYPTOGRAPHIC_ARCHITECTURE.md` | Key hierarchy, primitives, rotation |
| 9 | `FEATURE_TO_CODE_MAPPING.md` | Feature → ADR → EDS → module → test |
| 10 | `FILE_BY_FILE_IMPLEMENTATION_GUIDE.md` | Per-file required modifications |
| 11 | `SEQUENCE_DIAGRAMS.md` | Twelve protocol interactions |
| 12 | `STATE_MACHINES.md` | Eight state machines |
| 13 | `IMPLEMENTATION_WAVES.md` | Wave breakdown with rollback |
| 14 | `DEPLOYMENT_ARCHITECTURE.md` | Dev through distributed network |
| 15 | `OBSERVABILITY_ARCHITECTURE.md` | Metrics, logs, alerting under OBS-C1 |
| 16 | `INSTALLER_ARCHITECTURE.md` | Node install through promotion |
| 17 | `TESTING_ARCHITECTURE.md` | Eleven test classes, CI gates |
| 18 | `IMPLEMENTATION_TRACEABILITY_MATRIX.md` | Full chain, both directions |

---

## 1. Overall architecture

Zero Protocol carries IP traffic from a client to a destination such that no single party
learns both the client's identity and the destination, and such that an observer cannot
recover that association by traffic analysis.

```mermaid
flowchart LR
    subgraph CLIENT["Client Host"]
        APP[Applications]
        TUN[TUN / SOCKS5]
        DAEMON[Client Daemon]
        APP --> TUN --> DAEMON
    end

    subgraph AUTH["Authority Set — n &ge; 3"]
        A1[Authority 1]
        A2[Authority 2]
        A3[Authority 3]
    end

    subgraph NET["Mixnet"]
        G[Guard]
        R[Relay]
        M[Mix]
        X[Exit]
        G --> R --> M --> X
    end

    DEST[Public Internet]
    HS[Hidden Service]

    A1 -. threshold-signed membership .-> DAEMON
    A2 -. .-> DAEMON
    A3 -. .-> DAEMON
    DAEMON -->|Sphinx cells| G
    X --> DEST
    M -.rendezvous.-> HS

    classDef auth fill:#e8eef7,stroke:#3b5b8c
    classDef node fill:#eef7ee,stroke:#3b8c4f
    class A1,A2,A3 auth
    class G,R,M,X node
```

### 1.1 Goals — Specification §1.3

| ID | Goal |
|---|---|
| G1 | Routing unlinkability — no party associates origin with destination |
| G2 | Traffic-analysis resistance against an observer of both ends |
| G3 | Post-quantum confidentiality for recorded traffic |
| G4 | Path integrity — the client's path is never adversary-chosen |
| G5 | Indistinguishability of users across protection levels |
| G6 | Honest claims — no property asserted beyond its evidence |

### 1.2 Non-goals — Specification §1.4

Endpoint security · content protection at the destination · guaranteed availability ·
anonymity below the network-scale precondition · deniability of participation.

---

## 2. Subsystems

| # | Subsystem | EDS | Primary modules |
|---|---|---|---|
| 1 | Packet Construction | EDS-001 | `sphinx.rs`, `pq_sphinx.rs`, `packet.rs`, `crypto.rs`, `pq_kdf.rs` |
| 2 | Circuit Lifecycle | EDS-002 | `daemon.rs`, `router.rs`, `guard.rs`, `client.rs` |
| 3 | Reply Path | EDS-003 | `node.rs`, `daemon.rs`, `sphinx.rs` |
| 4 | Congestion | EDS-004 | `mixnet.rs`, `node.rs` |
| 5 | Authority System | EDS-005 | `directory.rs`, `cert.rs`, `csr.rs`, `identity.rs`, `dht.rs`, `gossip.rs` |
| 6 | Traffic Shaping | EDS-006 | `mixnet.rs`, `privacy.rs`, `node.rs` |
| 7 | Client Behaviour | EDS-007 | `daemon.rs`, `tun*.rs`, `ipc.rs`, `config.rs` |
| 8 | Relay Behaviour | EDS-008 | `node.rs`, `replay.rs`, `transport.rs`, `morphing.rs` |
| 9 | Exit Behaviour | EDS-009 | `forwarder.rs`, `socks5.rs`, `dns.rs`, `zero_dns.rs` |
| 10 | Hidden Services | ADR-011 | `hidden_service.rs`, `hs_*.rs`, `intro_*.rs`, `rendezvous*.rs` |
| 11 | Operations | EPIC-13 | `obs.rs`, `metrics.rs`, `node_monitor.rs`, `node_install.rs`, `node_ops.rs` |

---

## 3. Implementation philosophy

Five principles, taken from Specification §1.5. They resolve questions this blueprint does
not anticipate.

| ID | Principle | Consequence for the builder |
|---|---|---|
| **P1** | **One of everything** | One packet construction, one handshake, one wire image. If you find yourself adding a second variant, stop — every alternative is a downgrade target and an anonymity partition |
| **P2** | **No fallback** | A mechanism that degrades on failure provides the weaker guarantee, because an adversary induces the failure. Failure must be failure |
| **P3** | **Variation off the wire** | What a user chooses must not be what an observer sees. Protection level lives in encrypted state and local policy |
| **P4** | **Claims bounded by configuration** | A property is claimed only for the configuration in which it ships |
| **P5** | **Review capacity is a security resource** | Choices that reduce reviewable surface have security value. This is why module size limits exist |

### 3.1 The measurement-first rule

The Phase 7 audit found 1,992 tests and **0 compliance tests**: no test named an EDS
requirement or an invariant, so conformance could not be measured. Wave 0 built the
apparatus.

**Before implementing any subsystem, confirm its compliance tests exist and its regression
anchor fails.** An anchor that passes before remediation is mis-specified, and building
against it produces unverifiable work.

---

## 4. Development order

```mermaid
flowchart TD
    W0["Wave 0 — Measurement<br/>COMPLETE"] --> W1
    W1["Wave 1 — Cheap drift closures<br/>fallback, ports, replay, geometry"] --> W2
    W2["Wave 2 — Trust<br/>authority threshold, C19"] --> W3
    W3["Wave 3 — Shaping<br/>ladder, epochs, cover"] --> W4
    W4["Wave 4 — Exit<br/>enforcement point, isolation"] --> W5
    W5["Wave 5 — Reply path<br/>duplex header"] --> W6
    W6["Wave 6 — Integration &amp; conformance"] --> W7
    W7["Wave 7 — Operations &amp; installer"]

    CONT["Client containment<br/>independent, highest user value"] -.-> W1
```

**Ordering principle:** measurement first, then live-harm removal, then cheap drift closures,
then expensive ones. Detail in `IMPLEMENTATION_WAVES.md`.

**The reply path (EDS-003) is last despite carrying the most severe defect** — it depends on
the packet layer, the circuit layer and the rate ladder. Building it early means building it
twice.

---

## 5. Engineering principles

| ID | Principle | Source |
|---|---|---|
| E1 | No `unwrap`/`expect`/`panic` on a network-reachable path | INV-IMPL-02 |
| E2 | Errors returned, never logged-and-swallowed | Diagnosability |
| E3 | Secret material zeroised on drop | INV-TIME-03 |
| E4 | Constant-time comparison for all secret-dependent equality | INV-AUTH-05 |
| E5 | Module target ≤ 800 lines; new modules ≤ 1,000 | TD-05, `clippy.toml` |
| E6 | Every security check has exactly one implementation | INV-IMPL-03 |
| E7 | Every requirement traces to an invariant and a compliance test | Execution Framework §2 |

**E6 deserves emphasis.** Egress policy was implemented twice and the copies diverged — that
is finding `ZP-H-64`. One implementation that every path traverses makes divergence
structurally impossible rather than currently absent.

---

## 6. Security principles

| ID | Principle | Invariant |
|---|---|---|
| S1 | Identifiers never cross a hop boundary — in packets, logs, metrics or traces | INV-ROUTE-02, OBS-C1 |
| S2 | Relays retain no predecessor→successor association | INV-ROUTE-02 |
| S3 | Emission is independent of real traffic | INV-COVER-01 |
| S4 | No membership accepted below the signature threshold | INV-TRUST-01 |
| S5 | Fail closed — any failure yields no traffic, never degraded traffic | INV-IMPL-01 |
| S6 | Packet size constant on every link | INV-WIRE-01 |
| S7 | One handshake, identity-bound, no fallback | INV-AUTH-01, INV-AUTH-02 |

**S1 is the principle most easily violated by well-intentioned work.** A debugging log line
pairing two peers reconstructs, in persistent searchable form, exactly the association the
protocol exists to remove. This defect was found and fixed in Wave 0 (`node.rs:1814`); the
`log-field-scan` CI gate exists to prevent recurrence.

---

## 7. Performance principles

| ID | Principle |
|---|---|
| PF1 | **Conformance outranks performance.** Where a benchmark can only be met by weakening an invariant, the benchmark is not met and the shortfall is documented |
| PF2 | Baselines are reference points, not targets. Several current figures are good *because* defects exist — additive cover is cheap, verbatim reply forwarding is fast |
| PF3 | Conforming performance will be worse than baseline in several dimensions. That is expected |
| PF4 | Two benchmarks are correctness gates: replay memory independent of session count (INV-TIME-02), inbound processing O(1) in key count |

---

## 8. Deployment principles

| ID | Principle |
|---|---|
| D1 | Three authorities minimum, including in development. A conforming client refuses to bootstrap below threshold (C19) |
| D2 | Health and metrics endpoints bind to loopback only. A reachable `/health` identifies a node to a censor in one request |
| D3 | No identity key in any image, snapshot or backup in plaintext |
| D4 | Time synchronisation is mandatory — epoch validation depends on it |
| D5 | Deployment beyond internal beta requires three *independent* authorities. This is governance, not engineering |

---

## 9. Cross-references

| Source | Role |
|---|---|
| `phase-02-architecture/ZERO_PROTOCOL_V2_ARCHITECTURE_SPECIFICATION.md` | What the protocol is |
| `phase-02-architecture/ARCHITECTURE_INVARIANTS.md` | 43 properties that must hold |
| `phase-02-architecture/THREAT_MODEL.md` · `SECURITY_MODEL.md` | Adversaries; what is and is not guaranteed |
| `adr/ADR-001`…`ADR-021` + 5 amendments | Why each decision was made |
| `phase-03-engineering/EDS-001`…`EDS-009` | Per-subsystem engineering specification |
| `phase-04-freeze/ARCHITECTURE_FREEZE_REPORT_V1.0.md` | Baseline declaration |
| `phase-05-engineering-program/` | Programme, DoD, testing, CI, security review |
| `phase-06-operations/` | Operations, observability, installer |
| `phase-07-implementation/` | Implementation audit — where the code actually stands |
| `phase-09-v2-transition/PHASE_8_ENGINEERING_EXECUTION_FRAMEWORK.md` | How to work |

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | Blueprint | Initial master blueprint. |
