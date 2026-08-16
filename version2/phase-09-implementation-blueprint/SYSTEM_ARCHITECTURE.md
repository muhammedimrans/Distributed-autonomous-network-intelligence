# System Architecture

**Baseline:** Zero Protocol V1.0 (frozen) · **Date:** 2026-08-01
**Traces to:** Specification §3, §5–§13 · ADR-001…ADR-021

---

## 1. Layer model

The architecture is layered. Each layer depends only on the layer below and **must not
require the layer below to distinguish traffic classes it carries** (Specification §3.2).

```mermaid
flowchart TD
    L1["Application Interface<br/><i>accepts traffic, applies isolation policy</i>"]
    L2["Scheduling<br/><i>traffic-independent emission, slot substitution</i>"]
    L3["Circuit<br/><i>path establishment, return routing supply</i>"]
    L4["Packet<br/><i>fixed-size cells, per-hop routing and confidentiality</i>"]
    L5["Transport<br/><i>obfuscation, reachability</i>"]

    L1 --> L2 --> L3 --> L4 --> L5

    N1["Transport MUST NOT distinguish packet categories"]
    N2["Packet MUST NOT distinguish protection levels<br/>except the encrypted delay parameter"]
    N3["Scheduling MUST NOT let real traffic influence emission timing"]

    L5 -.-> N1
    L4 -.-> N2
    L2 -.-> N3

    classDef note fill:#fff6e5,stroke:#c8a15a,font-size:11px
    class N1,N2,N3 note
```

## 2. Full system component map

```mermaid
flowchart TB
    subgraph CH["Client Host"]
        direction TB
        APPS[Applications]
        subgraph CLIENT["Client Daemon"]
            TUNIF["TUN / SOCKS5<br/>tun.rs, tun_windows.rs, socks5.rs"]
            CTX["Activity Context Mapper<br/>EDS-009 R05"]
            SCHED["Emission Scheduler<br/>EDS-006 · mixnet.rs"]
            CB["Circuit Builder<br/>router.rs, guard.rs"]
            PKT["Packet Construction<br/>sphinx.rs, pq_sphinx.rs"]
            XPORT["Transport<br/>transport.rs, morphing.rs, tls_transport.rs"]
            CONT["Containment<br/>EDS-007 R01"]
            TUNIF --> CTX --> SCHED --> CB --> PKT --> XPORT
            CONT -.enforces.-> TUNIF
        end
        APPS --> TUNIF
    end

    subgraph AC["Authority Cluster — n &ge; 3, distinct jurisdictions"]
        AU1["Authority 1<br/>directory.rs, cert.rs"]
        AU2[Authority 2]
        AU3[Authority 3]
        CONS{{"Threshold-signed<br/>membership"}}
        AU1 --> CONS
        AU2 --> CONS
        AU3 --> CONS
    end

    subgraph BOOT["Bootstrap"]
        BR["bootstrap_registry.rs"]
        BC["bootstrap.rs — cache"]
        DHT["dht.rs — Kademlia"]
        GOS["gossip.rs"]
    end

    subgraph MIXNET["Mixnet"]
        GUARD["Guard<br/>node.rs"]
        RELAY["Relay<br/>node.rs"]
        MIX["Mix<br/>node.rs + delay"]
        EXIT["Exit<br/>forwarder.rs"]
        GUARD --> RELAY --> MIX --> EXIT
    end

    subgraph HSS["Hidden Services"]
        IP["Introduction Point<br/>intro_point.rs"]
        RP["Rendezvous Point<br/>rendezvous.rs"]
        HSVC["Service<br/>hidden_service.rs, hs_listener.rs"]
        VG["Vanguards<br/>hs_vanguard.rs"]
    end

    subgraph OPS["Operations"]
        MET["metrics.rs, node_monitor.rs<br/>loopback only"]
        OBS["obs.rs — category counters"]
        INST["node_install.rs, node_ops.rs"]
    end

    INET[Public Internet]

    CONS ==>|verified membership| CB
    BR --> BC --> CB
    DHT -.reachability only.-> CB
    GOS -.reachability only.-> CB
    XPORT ==> GUARD
    EXIT ==> INET
    MIX -.-> RP
    RP -.-> HSVC
    IP -.-> HSVC
    VG -.-> HSVC
    MIXNET -.-> OPS

    classDef auth fill:#e8eef7,stroke:#3b5b8c
    classDef net fill:#eef7ee,stroke:#3b8c4f
    classDef hs fill:#f7eef7,stroke:#8c3b7f
    classDef ops fill:#f7f4e8,stroke:#8c7a3b
    class AU1,AU2,AU3,CONS auth
    class GUARD,RELAY,MIX,EXIT net
    class IP,RP,HSVC,VG hs
    class MET,OBS,INST ops
```

**Note the dotted edges from `dht.rs` and `gossip.rs`.** Discovery supplies *reachability*,
never *trust* (INV-TRUST-03). A node learned only through discovery may be contacted but must
not enter path selection until attested in threshold-signed membership.

---

## 3. Client

```mermaid
flowchart LR
    subgraph IN["Ingress"]
        T[TUN device]
        S[SOCKS5 :1080]
    end
    subgraph POLICY["Policy"]
        LVL["Protection Level<br/>L1–L4 · privacy.rs"]
        CTX["Activity Context<br/>registrable domain"]
    end
    subgraph PATHS["Path Pool"]
        P1[Path A]
        P2[Path B]
        P3[Path C]
    end
    SCH["Emission Scheduler<br/>memoryless, rung-rated"]
    Q[(Queue)]

    T --> CTX
    S --> CTX
    CTX --> Q
    LVL -.delay class.-> SCH
    Q --> SCH
    SCH --> P1 & P2 & P3

    X["Real traffic arrival MUST NOT<br/>trigger emission — INV-COVER-01"]
    Q -.-> X
    classDef warn fill:#fdecea,stroke:#b3261e,font-size:11px
    class X warn
```

**The forbidden edge is direct:** no path may exist from traffic arrival to transmission.
Arrival enqueues and does nothing else. This is the substance of finding `ZP-C-28` and of
anchor `EDS-006·T02`.

## 4. Bootstrap

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant BR as Bootstrap Registry
    participant BC as Local Cache
    participant A as Authority Set
    participant D as DHT / Gossip

    C->>BC: read cached entry points
    alt cache empty or stale
        C->>BR: fetch published entry points
        BR-->>C: candidate set
    end
    C->>A: fetch membership document
    A-->>C: threshold-signed membership
    C->>C: verify signatures &ge; threshold
    Note over C: reject if unsigned, below threshold,<br/>expired, or version-regressing
    C->>D: discover additional reachable nodes
    D-->>C: peer set (reachability only)
    Note over C,D: discovered nodes NOT selectable<br/>until attested — INV-TRUST-03
```

## 5. Authority cluster and consensus

```mermaid
flowchart TB
    subgraph J1["Jurisdiction A"]
        A1["Authority 1<br/>distinct owner, distinct provider"]
    end
    subgraph J2["Jurisdiction B"]
        A2[Authority 2]
    end
    subgraph J3["Jurisdiction C"]
        A3[Authority 3]
    end

    REG[(Node registrations)]
    MEAS[Capacity measurement]
    DOC["Membership document<br/>validity period + monotonic version"]

    REG --> A1 & A2 & A3
    MEAS --> A1 & A2 & A3
    A1 -->|sign| DOC
    A2 -->|sign| DOC
    A3 -->|sign| DOC
    DOC ==>|threshold verified| CLIENTS[Clients & Nodes]

    DIV{{"Below-threshold agreement?"}}
    DOC --> DIV
    DIV -->|yes| FC["FAIL CLOSED<br/>never select a majority view"]

    classDef fail fill:#fdecea,stroke:#b3261e
    class FC fail
```

**Divergence fails closed.** Selecting a majority view among disagreeing authorities is a
fallback, and an adversary who compromises enough authorities to create disagreement must not
thereby gain the power to decide which view prevails (ADR-019 §Decision 6).

## 6. Identity and certificate system

```mermaid
flowchart LR
    subgraph NODE["Node"]
        ID["Identity Key<br/>Ed25519, durable<br/>identity.rs"]
        KP["Key Protection at rest<br/>key_protect.rs"]
        EP["Epoch Key Material<br/>rotates · crypto.rs"]
    end
    CSR["ZeroCSR<br/>csr.rs"]
    CERT["ZeroCert<br/>cert.rs"]
    AUTH[Authority Set]

    ID --> KP
    ID --> CSR --> AUTH --> CERT --> NODE
    EP -.published per epoch.-> AUTH

    N["Only identity keys may be pinned.<br/>Packet-processing material rotates — INV-TIME-03"]
    EP -.-> N
    classDef note fill:#fff6e5,stroke:#c8a15a,font-size:11px
    class N note
```

## 7. Circuit builder and routing

```mermaid
flowchart TD
    MEM["Verified membership<br/>+ capacity weights"] --> SEL
    SEL["Path Selection<br/>router.rs"]
    DIV["Diversity constraints<br/>no shared /16, ASN, operator"]
    GRD["Guard pinning<br/>sampled set · guard.rs"]
    SEL --> DIV --> GRD --> BUILD
    BUILD["Establish per hop<br/>ONE handshake, identity-bound"]
    BUILD -->|any hop unauthenticated| FAIL["FAIL — no fallback<br/>INV-AUTH-01"]
    BUILD -->|all hops authenticated| ACTIVE[ACTIVE path]
    DIV -->|unsatisfiable| SURF["SURFACE the condition<br/>never silently relax"]

    classDef fail fill:#fdecea,stroke:#b3261e
    class FAIL,SURF fail
```

**Selection weights are network-wide and identical across clients.** Client-observed
weighting is steerable and fingerprints the client — finding `ZP-C-61`.

## 8. Transport

```mermaid
flowchart LR
    PKT[Packet layer] --> SEL{Transport selection<br/><b>by reachability only</b>}
    SEL --> OBF["Authenticated obfuscation<br/>indistinguishable from random"]
    SEL --> MASQ["Masquerade in a real<br/>protocol population"]
    OBF --> WIRE([Wire])
    MASQ --> WIRE

    PROBE["Unauthenticated probe"] --> NODE2[Node]
    NODE2 --> RESP["Response indistinguishable<br/>from an unrelated host — INV-AUTH-05"]

    N["Transport MUST NEVER be selected<br/>by protection level — ADR-008"]
    SEL -.-> N
    classDef note fill:#fff6e5,stroke:#c8a15a,font-size:11px
    class N note
```

## 9. Relay and mix

```mermaid
flowchart LR
    IN([Inbound cell]) --> V{Validate}
    V -->|size mismatch| D1[DISCARD]
    V -->|epoch outside window| D2[DISCARD]
    V -->|auth fail| D3[DISCARD]
    V -->|replayed| D4[DISCARD]
    V -->|ok| DEC[Decode own instruction]
    DEC --> DLY{Delay in range?}
    DLY -->|no| D5["DISCARD — never clamp"]
    DLY -->|yes| HOLD[Hold for sender-specified delay]
    HOLD --> FWD([Forward — length preserved])

    ST["Relay retains NO predecessor→successor state.<br/>Permitted: replay cache, sequence windows,<br/>metrics, rate counters — INV-ROUTE-02"]
    FWD -.-> ST

    classDef disc fill:#fdecea,stroke:#b3261e
    classDef note fill:#fff6e5,stroke:#c8a15a,font-size:11px
    class D1,D2,D3,D4,D5 disc
    class ST note
```

## 10. Exit and gateway

```mermaid
flowchart TB
    IN([Delivered payload]) --> ENF{{"SINGLE egress<br/>enforcement point<br/>INV-EXIT-01"}}
    ENF -->|policy reject| REF[REFUSED]
    ENF -->|cannot evaluate| FC["FAIL CLOSED"]
    ENF -->|pass| QUOTA{Per-client quota}
    QUOTA -->|exhausted| REF
    QUOTA -->|ok| ALLOC["Allocate flow attribute<br/><b>uniformly at random</b>"]
    ALLOC --> RES["Exit-side name resolution<br/>state isolated per context"]
    RES --> OUT([Public Internet])

    N["Every datapath capable of egress<br/>traverses the SAME check.<br/>Duplication caused ZP-H-64"]
    ENF -.-> N
    classDef fail fill:#fdecea,stroke:#b3261e
    classDef note fill:#fff6e5,stroke:#c8a15a,font-size:11px
    class REF,FC fail
    class N note
```

## 11. Reply path

```mermaid
flowchart RL
    EXITN[Exit] -->|reverse routing in-packet| M2[Mix]
    M2 --> R2[Relay]
    R2 --> G2[Guard]
    G2 --> CL[Client]

    N1["Session-scoped duplex reply header.<br/>Relays process reverse packets with the<br/>SAME stateless model as forward — ADR-018 Am.01"]
    N2["Bytes MUST differ on every link.<br/>Verbatim forwarding = total break (ZP-C-07)"]
    M2 -.-> N1
    R2 -.-> N2
    classDef note fill:#fff6e5,stroke:#c8a15a,font-size:11px
    class N1,N2 note
```

## 12. Hidden services

```mermaid
sequenceDiagram
    autonumber
    participant S as Service
    participant IP as Introduction Point
    participant DHT as Descriptor Store
    participant C as Client
    participant RP as Rendezvous Point

    S->>IP: establish introduction circuit
    S->>DHT: publish descriptor under blinded identifier
    Note over DHT: storing node cannot determine<br/>which service it hosts
    C->>DHT: lookup by blinded identifier (over a circuit)
    DHT-->>C: encrypted descriptor
    C->>RP: establish rendezvous, supply cookie
    C->>IP: introduce, carrying RP + cookie + proof of work
    IP->>S: forward introduction
    S->>RP: connect to rendezvous
    RP-->>C: joined
    Note over C,S: neither party learns the other's location
```

## 13. Observability

```mermaid
flowchart LR
    subgraph NODEBOX["Node process"]
        CODE[Protocol code] --> OBSM["obs.rs<br/>argument-free counters"]
        OBSM --> PROM["/metrics"]
        HLTH["/health, /ready"]
    end
    LOOP{{"127.0.0.1 ONLY"}}
    PROM --> LOOP
    HLTH --> LOOP
    LOOP --> SCRAPE["Prometheus<br/>out-of-band channel"]
    SCRAPE --> GRAF[Grafana]

    X["NO cross-node correlation.<br/>No identifier crosses a hop boundary — OBS-C1"]
    OBSM -.-> X
    Y["Publicly reachable /health identifies<br/>a node in one request — INV-AUTH-05"]
    LOOP -.-> Y

    classDef warn fill:#fdecea,stroke:#b3261e,font-size:11px
    class X,Y warn
```

## 14. Installer and administration

```mermaid
stateDiagram-v2
    [*] --> Consent: risks stated
    Consent --> Detect: acknowledged
    Detect --> Acquire: prerequisites ok
    Detect --> [*]: abort (clock, OS, resources)
    Acquire --> Identity: signature verified
    Acquire --> [*]: abort — no override
    Identity --> Configure
    Configure --> Service
    Service --> HealthCheck
    HealthCheck --> Register: all local checks pass
    HealthCheck --> Configure: remediate
    Register --> Pending
    Pending --> ConfigVerified
    ConfigVerified --> HealthVerified
    HealthVerified --> Probation
    Probation --> Production: all 9 criteria sustained
    Probation --> Probation: criterion failing
    Production --> [*]
```

**Promotion is criteria-based, never time-based.** A duration gate promotes any node that
waits; two of the nine criteria are direct conformance checks against ratified invariants.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | Blueprint | Initial system architecture. |
