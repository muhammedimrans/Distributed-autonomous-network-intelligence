# Network Architecture

**Baseline:** Zero Protocol V1.0 (frozen) · **Date:** 2026-08-01
**Traces to:** Specification §3.3, §9 · ADR-009, ADR-010, ADR-019 · `phase-06-operations/OPERATIONS_AND_DEPLOYMENT_PLAN.md`

---

## 1. Node roles

| Role | Position | Learns | Must not learn | Exposure |
|---|---|---|---|---|
| **Guard / Entry** | First | Client network address | Destination, path beyond next hop | Highest client-privacy exposure |
| **Relay** | Intermediate | Predecessor and successor | Either endpoint, content | Lowest |
| **Mix** | Intermediate | As relay, plus the delay it is instructed to apply | Either endpoint, content | Lowest |
| **Exit** | Final | Destination and content | Client address | **Highest operator legal exposure** |
| **Introduction Point** | HS | That it serves an unidentified service | Which service, its location | Low |
| **Rendezvous Point** | HS | That it joins two circuits | Either party's identity or location | Low |
| **Authority** | Out of band | Network composition | Client activity | Highest trust concentration |

**A Mix is a Relay that additionally applies a sender-specified delay.** The distinction is
functional, not structural — mixes and relays must be indistinguishable to an observer, and a
node's role in a path must not be observable from the traffic it carries.

## 2. Complete topology

```mermaid
flowchart TB
    subgraph JA["Jurisdiction A"]
        AU1["Authority 1"]
    end
    subgraph JB["Jurisdiction B"]
        AU2["Authority 2"]
    end
    subgraph JC["Jurisdiction C"]
        AU3["Authority 3"]
    end

    subgraph ASN1["AS 64500"]
        G1[Guard]
        R1[Relay]
    end
    subgraph ASN2["AS 64501"]
        M1[Mix]
        R2[Relay]
    end
    subgraph ASN3["AS 64502"]
        X1[Exit]
        M2[Mix]
    end

    C1[Client]
    INET[Public Internet]

    AU1 & AU2 & AU3 ==>|threshold-signed membership| C1
    C1 --> G1 --> R2 --> M2 --> X1 --> INET

    N["Diversity: no two positions in one path may share<br/>a /16, an ASN, or an operator — ADR-010"]
    ASN1 -.-> N

    classDef auth fill:#e8eef7,stroke:#3b5b8c
    classDef note fill:#fff6e5,stroke:#c8a15a,font-size:11px
    class AU1,AU2,AU3 auth
    class N note
```

## 3. Authority topology

```mermaid
flowchart LR
    subgraph REQ["Independence requirements — ADR-019"]
        R1["Distinct legal jurisdiction"]
        R2["Distinct beneficial owner"]
        R3["Distinct infrastructure provider"]
    end
    subgraph SET["Authority Set"]
        A1[Authority 1]
        A2[Authority 2]
        A3[Authority 3]
    end
    THRESH{{"m-of-n threshold"}}
    A1 & A2 & A3 --> THRESH --> PUB[(Membership document)]

    GATE["C19: client holds n &ge; 3 roots<br/>and REFUSES to bootstrap below"]
    PUB --> GATE

    STATUS["CURRENT STATE: one authority.<br/>T4/T5 are FALSE. Deployment blocked."]
    SET -.-> STATUS

    classDef warn fill:#fdecea,stroke:#b3261e
    class STATUS warn
```

**Stated plainly:** the authority set has one member. A conforming client refuses to bootstrap
below three. This is the binding constraint on Closed Beta and no engineering work discharges
it.

## 4. Bootstrap topology

```mermaid
flowchart TD
    C[New Client] --> CACHE{Local cache valid?}
    CACHE -->|yes| AUTHF
    CACHE -->|no| REG["Bootstrap registry<br/>bootstrap_registry.rs"]
    REG --> AUTHF["Fetch membership from authority set"]
    AUTHF --> VER{Threshold verified?}
    VER -->|no| FAIL["ISOLATED — no paths<br/>INV-TRUST-01"]
    VER -->|yes| READY[READY]
    READY --> DISC["DHT / gossip discovery"]
    DISC --> REACH["Reachability set<br/>NOT selectable until attested"]

    classDef fail fill:#fdecea,stroke:#b3261e
    class FAIL fail
```

## 5. Trust boundaries

```mermaid
flowchart TB
    subgraph TB1["Trusted — client device"]
        APP[Applications]
        DAEMON[Client daemon]
        KEYS[Client key material]
    end
    subgraph TB2["Semi-trusted — authority set"]
        AUTH["Trusted only for membership.<br/>NEVER for client activity."]
    end
    subgraph TB3["Untrusted — every node"]
        G[Guard: sees client address]
        R[Relay: sees neither endpoint]
        X[Exit: sees destination]
    end
    subgraph TB4["Hostile — network"]
        NET[Links between all parties]
    end

    TB1 -->|verified membership only| TB2
    TB1 -->|Sphinx cells| TB3
    TB3 --> TB4

    N["No property may depend on any<br/>SINGLE node behaving correctly"]
    TB3 -.-> N

    classDef trust fill:#eef7ee,stroke:#3b8c4f
    classDef semi fill:#fff6e5,stroke:#c8a15a
    classDef untrust fill:#f7eee8,stroke:#8c5b3b
    classDef hostile fill:#fdecea,stroke:#b3261e
    class TB1 trust
    class TB2 semi
    class TB3 untrust
    class TB4 hostile
```

## 6. Failure domains

```mermaid
flowchart LR
    subgraph FD1["Authority failure"]
        F1["< threshold available"] --> C1["Clients ISOLATED<br/>fail closed, no paths"]
    end
    subgraph FD2["Guard failure"]
        F2[Guard unreachable] --> C2["Path FAILED<br/>independent re-selection"]
    end
    subgraph FD3["Exit failure"]
        F3[Exit unreachable] --> C3["Flows RECLAIMED<br/>other paths unaffected"]
    end
    subgraph FD4["Divergence"]
        F4["Authorities disagree"] --> C4["FAIL CLOSED<br/>never majority-select"]
    end
    subgraph FD5["Clock drift"]
        F5["Node outside epoch tolerance"] --> C5["Rejects valid traffic<br/>operational alarm"]
    end

    classDef fail fill:#fdecea,stroke:#b3261e
    class C1,C4 fail
```

**Every failure domain terminates in fail-closed or in bounded local loss.** No failure path
reduces protection, and none emits traffic outside the tunnel (INV-IMPL-01).

## 7. Deployment topology

```mermaid
flowchart TB
    subgraph DEV["Development — single host"]
        D1[3 authorities] --- D2[guard/relay/mix/exit] --- D3[client + sink]
        DNOTE["internal network only;<br/>exit reaches sink, never the internet"]
    end
    subgraph PROD["Production"]
        P1["Authorities: cloud, provider-diverse"]
        P2["Guards/Relays/Mixes: VPS, many operators"]
        P3["Exits: fewest — highest operator risk"]
    end
    DEV -.same protocol, same conformance.-> PROD

    classDef note fill:#fff6e5,stroke:#c8a15a,font-size:11px
    class DNOTE note
```

**Three authorities are mandatory even in development.** A one-authority dev environment
tests a non-conforming build, because a conforming client refuses to bootstrap.

## 8. Scale precondition

Every anonymity property in this architecture is conditional on the number of independently
operated nodes and the diversity of their operators and jurisdictions.

At the current reference deployment scale, **no anonymity goal holds** (`ZP-M-86`,
Specification §2.6). This is a precondition, not a limitation of the design — no protocol
change substitutes for independent operators. Implementations must surface current network
scale so users can assess whether the stated conditions are met.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | Blueprint | Initial network architecture. |
