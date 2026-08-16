# Implementation Dependency Graph

**Baseline:** Zero Protocol V1.0 (frozen) · **Date:** 2026-08-01
**Traces to:** `phase-03-engineering/ENGINEERING_DEPENDENCY_GRAPH.md` · `phase-05-*/IMPLEMENTATION_SCHEDULE.md`

---

## 1. Build order

```mermaid
flowchart TD
    BOOT["Bootstrap<br/>bootstrap.rs, bootstrap_registry.rs"]
    AUTH["Authority<br/>directory.rs, cert.rs, csr.rs"]
    CONS["Consensus<br/>threshold verification, C19"]
    DIR["Directory / Membership<br/>capacity weights, diversity attributes"]
    CRYPTO["Crypto<br/>crypto.rs, pq_kdf.rs, identity.rs"]
    PKT["Packet Layer<br/>sphinx.rs, pq_sphinx.rs, packet.rs"]
    XPORT["Transport<br/>transport.rs, morphing.rs"]
    CB["Circuit Builder<br/>router.rs, guard.rs, daemon.rs"]
    SHAPE["Traffic Shaping<br/>mixnet.rs, privacy.rs"]
    CONG["Congestion<br/>estimator / decision / transition"]
    FWD["Forwarding &amp; Exit<br/>forwarder.rs, socks5.rs"]
    REPLY["Reply Path<br/>duplex reply header"]
    HS["Hidden Services<br/>hs_*.rs, intro_*.rs, rendezvous*.rs"]
    MON["Monitoring<br/>obs.rs, metrics.rs, node_monitor.rs"]

    BOOT --> AUTH --> CONS --> DIR
    CRYPTO --> PKT
    DIR --> CB
    PKT --> CB
    XPORT --> CB
    CRYPTO --> AUTH
    CB --> SHAPE --> CONG
    CB --> FWD
    SHAPE --> REPLY
    CB --> REPLY
    FWD --> HS
    REPLY --> HS
    MON -.observes.-> PKT & CB & FWD

    classDef crit fill:#fdecea,stroke:#b3261e
    class AUTH,PKT,CB,REPLY,FWD crit
```

Red nodes are the **critical path**.

---

## 2. Why this order exists

Each edge is a real constraint, not a convention.

| Edge | Why it cannot be reversed |
|---|---|
| **Bootstrap → Authority** | A client must reach *something* before it can verify anything. Bootstrap supplies reachability; it supplies no trust |
| **Authority → Consensus** | Threshold verification needs authority keys shipped with the client. Without them there is nothing to verify against — and `INV-TRUST-01` forbids proceeding on unverified membership |
| **Consensus → Directory** | Selection weights and diversity attributes arrive *inside* the threshold-signed document. Using them before verification is exactly the `ZP-C-42` defect |
| **Crypto → Packet** | Packet construction consumes key derivation and epoch material. Building packets first means building them against a key schedule that may change |
| **Crypto → Authority** | Certificate verification and identity binding need the primitives |
| **Directory → Circuit Builder** | Path selection requires verified membership. A circuit built from unverified membership is a circuit an adversary may have chosen — `INV-TRUST-04` |
| **Packet → Circuit Builder** | Circuits carry packets. Geometry must be settled or every circuit-layer assumption is provisional |
| **Transport → Circuit Builder** | Establishment traverses the transport |
| **Circuit → Shaping** | The emission schedule operates over established paths and the rate ladder feeds reply supply |
| **Shaping → Congestion** | ADR-016 Am.01: congestion updates an estimate read at **decision epochs**, which the ladder defines. Without the ladder there is no epoch to gate on |
| **Circuit + Shaping → Reply Path** | Reply supply is rung-determined (INV-ROUTE-06) and reply headers are path-scoped. Both must exist first |
| **Circuit → Forwarding** | Activity isolation needs multiple concurrent paths |
| **Forwarding + Reply → Hidden Services** | Rendezvous needs both directions working |
| **Monitoring is orthogonal** | It observes but is not depended upon. It may be built at any time — and Wave 0 did |

### 2.1 The one non-obvious ordering

**Reply Path is last despite carrying the most severe defect** (`ZP-C-07`: verbatim
forwarding, no return unlinkability).

It depends on the packet layer (shared geometry), the circuit layer (path-scoped headers) and
the rate ladder (supply rate). Building it earlier means building it against three moving
targets and then rebuilding it. The ARB's rejection of the interim relay-state remediation
(E-01) removed the only shortcut — there is now a single-stage migration and no way to
partially remediate.

**Consequence to state plainly:** the return direction has no unlinkability for the whole of
Waves 1–4. That exposure is known, accepted, and recorded in the Security Model.

---

## 3. Module-level dependencies

```mermaid
flowchart LR
    types[types.rs] --> crypto[crypto.rs]
    crypto --> sphinx[sphinx.rs]
    crypto --> pqkdf[pq_kdf.rs] --> pqsphinx[pq_sphinx.rs]
    crypto --> identity[identity.rs] --> cert[cert.rs]
    cert --> directory[directory.rs]
    identity --> csr[csr.rs] --> cert
    sphinx --> node[node.rs]
    sphinx --> daemon[daemon.rs]
    packet[packet.rs] --> node
    packet --> daemon
    replay[replay.rs] --> node
    directory --> router[router.rs] --> daemon
    guard[guard.rs] --> daemon
    transport[transport.rs] --> node
    morphing[morphing.rs] --> transport
    mixnet[mixnet.rs] --> node
    privacy[privacy.rs] --> daemon
    ippkt[ip_pkt.rs] --> forwarder[forwarder.rs] --> node
    dht[dht.rs] --> node
    gossip[gossip.rs] --> node
    obs[obs.rs] --> node
    tun[tun.rs] --> daemon
    tunstack[tun_stack.rs] --> daemon
    socks5[socks5.rs] --> daemon
```

## 4. Critical path

```mermaid
flowchart LR
    A["Authority<br/>EDS-005<br/>6 pts"] --> B["Packet<br/>EDS-001<br/>5 pts"]
    B --> C["Circuit<br/>EDS-002<br/>5 pts"]
    C --> D["Shaping<br/>EDS-006<br/>10.5 pts"]
    D --> E["Reply Path<br/>EDS-003<br/>13 pts"]
    E --> F["Exit<br/>EDS-009<br/>8 pts"]
```

**47.5 of ~106 programme points on the critical path.** Roughly half the work is off it and
parallelisable given capacity.

**The path's first node carries a non-engineering dependency.** EDS-005 is buildable and
testable against a synthetic three-authority set; the requirement for three *independent*
authorities blocks deployment, not construction, so it does not lengthen the build path.

## 5. Parallelisable work

```mermaid
flowchart TB
    subgraph IND["Independent — start immediately"]
        CONT["Client containment<br/>EDS-007 R01–R06"]
        OPSW["Observability<br/>EPIC-13"]
        FUZZ["Fuzz entry shims"]
        BENCH["Benchmark harness"]
        LADDER["Ladder parameter measurement<br/>LONG-LEAD"]
        CTXQ["Context/diversity study<br/>LONG-LEAD"]
    end
    CRITP["Critical path"]
    IND -.does not block.-> CRITP
```

**The two long-lead items must start at Wave 0 regardless of when their subsystem is
scheduled.** Discovering at Wave 3 that no ladder parameter set satisfies
indistinguishability, throughput and mobile viability together would stall the wave entirely —
and per risk ER-02 that outcome is an ARB escalation, not a tuning failure.

## 6. Blocked edges

**None.** Both Phase 3 escalations were resolved by the ARB before implementation opened:

| Former blocker | Resolution |
|---|---|
| E-01 — interim return posture vs INV-ROUTE-02 | Interim relay-state remediation **permanently rejected**; direct to duplex reply header (ADR-018 Am.01) |
| E-02 — descent trigger conflict | Congestion estimation and ladder transition **formally separated** (ADR-016 Am.01, ADR-021 Am.01) |

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | Blueprint | Initial dependency graph. |
