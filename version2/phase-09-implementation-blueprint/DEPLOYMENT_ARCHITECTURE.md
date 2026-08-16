# Deployment Architecture

**Baseline:** Zero Protocol V1.0 (frozen) · **Date:** 2026-08-01
**Traces to:** `phase-06-operations/OPERATIONS_AND_DEPLOYMENT_PLAN.md` · ADR-015, ADR-019, ADR-020

---

## 1. Deployment tiers

```mermaid
flowchart LR
    DEV["Development<br/>single host, 8 processes"] --> DOCKER["Local Docker<br/>testnet/ topology"]
    DOCKER --> SINGLE["Single-node<br/>one VPS, synthetic authorities"]
    SINGLE --> CLUSTER["Authority cluster<br/>3 jurisdictions"]
    CLUSTER --> DIST["Distributed network<br/>many operators"]
    DIST --> CLOUD["Cloud-hosted authorities<br/>provider-diverse"]

    G{{"Governance gate:<br/>3 INDEPENDENT authorities"}}
    SINGLE -.blocked by.-> G
    G -.-> CLUSTER
    classDef gate fill:#fdecea,stroke:#b3261e
    class G gate
```

**Everything left of the gate is achievable by engineering. Everything right of it requires
three independent authorities**, which no code change produces.

## 2. Development deployment

```mermaid
flowchart TB
    subgraph HOST["Single host — loopback only"]
        A1[authority-1] & A2[authority-2] & A3[authority-3]
        G[guard] --> R[relay] --> M[mix] --> X[exit] --> S[sink]
        C[client] --> G
        A1 & A2 & A3 -.membership.-> C
    end
    NOTE["Three authorities MANDATORY: a conforming client<br/>refuses to bootstrap below threshold (C19).<br/>Exit reaches sink only — no public egress."]
    HOST -.-> NOTE
    classDef note fill:#fff6e5,stroke:#c8a15a,font-size:11px
    class NOTE note
```

**Cannot be established here:** containment conformance (host networking differs), authority
independence (a governance property), path diversity (single host).

## 3. Local Docker deployment

```mermaid
flowchart TB
    subgraph NET["zpnet — internal: true, no route out"]
        subgraph AUTHS["Authorities"]
            DA1[zp-authority-1] & DA2[zp-authority-2] & DA3[zp-authority-3]
        end
        DG[zp-guard] --> DR[zp-relay] --> DM[zp-mix] --> DX[zp-exit] --> DS[zp-sink]
        DC[zp-client] --> DG
    end
    HOSTM["Host"]
    NET -.->|health endpoints NOT published| HOSTM

    R1["No identity key in any image —<br/>an image with a key is a published private key"]
    R2["Identities generated at container start,<br/>destroyed by down.sh"]
    AUTHS -.-> R1
    DC -.-> R2
    classDef note fill:#fff6e5,stroke:#c8a15a,font-size:11px
    class R1,R2 note
```

## 4. Single-node deployment (VPS)

```mermaid
flowchart TB
    subgraph VPS["VPS instance"]
        SVC["zero service — unprivileged account"]
        KEY["Identity key — WRAPPED at rest"]
        EP["/health, /metrics — 127.0.0.1 ONLY"]
        TS["Time sync — MANDATORY"]
        FW["Firewall: protocol port open,<br/>endpoints closed"]
    end
    NET([Internet]) --> FW --> SVC
    SVC --> KEY
    SVC --> EP
    TS -.epoch validity depends on this.-> SVC

    W["Provider snapshots capture keys.<br/>Operators must be told this explicitly."]
    KEY -.-> W
    classDef warn fill:#fdecea,stroke:#b3261e,font-size:11px
    class W warn
```

## 5. Authority cluster

```mermaid
flowchart TB
    subgraph JA["Jurisdiction A — Provider 1 — Owner 1"]
        AU1[Authority 1]
    end
    subgraph JB["Jurisdiction B — Provider 2 — Owner 2"]
        AU2[Authority 2]
    end
    subgraph JC["Jurisdiction C — Provider 3 — Owner 3"]
        AU3[Authority 3]
    end
    DOC[(Threshold-signed membership)]
    AU1 & AU2 & AU3 --> DOC

    REQ["ADR-019: two authorities MUST NOT share a<br/>jurisdiction, an owner, or an infrastructure provider.<br/>Threshold signing under common control provides the<br/>APPEARANCE of distributed trust without its substance."]
    DOC -.-> REQ
    classDef note fill:#fff6e5,stroke:#c8a15a,font-size:11px
    class REQ note
```

## 6. Distributed network

```mermaid
flowchart TB
    AUTHS["Authority set — 3+"]
    subgraph OPS["Independent operators"]
        O1["Operator A: guards, relays"]
        O2["Operator B: relays, mixes"]
        O3["Operator C: mixes"]
        O4["Operator D: EXITS — fewest, highest risk"]
    end
    AUTHS ==> OPS
    SCALE["Anonymity is conditional on the number of<br/>INDEPENDENTLY OPERATED nodes (T9).<br/>Currently unmet — no protocol change substitutes."]
    OPS -.-> SCALE
    classDef warn fill:#fdecea,stroke:#b3261e,font-size:11px
    class SCALE warn
```

## 7. Cloud deployment constraints

| Constraint | Reason |
|---|---|
| Two authorities must not share a provider | ADR-019 independence |
| Managed key services permitted only where the provider cannot extract | The provider joins the trust story and must be declared |
| **Auto-scaling prohibited for relays** | Node identity is the unit of trust; ephemeral instances create identity churn that breaks reputation continuity and diversity accounting |
| Metadata endpoints unreachable from the exit datapath | Verify per provider; exit policy blocks the range |

## 8. Monitoring stack

```mermaid
flowchart LR
    subgraph NODEP["Node process"]
        OBSC["obs.rs counters"] --> MET["/metrics — 127.0.0.1"]
        HLT["/health, /ready — 127.0.0.1"]
    end
    OOB{{"Out-of-band authenticated channel<br/>NEVER the protocol port"}}
    MET --> OOB --> PROM[Prometheus] --> GRAF[Grafana]
    LOGS["ERROR / WARN / INFO only"] --> OOB --> OO[OpenObserve]
    DBG["DEBUG — node-local ring buffer,<br/>NEVER shipped"]

    X["A publicly reachable /health identifies a node<br/>to a censor in ONE request — INV-AUTH-05"]
    HLT -.-> X
    classDef warn fill:#fdecea,stroke:#b3261e,font-size:11px
    class X warn
```

## 9. Upgrade flow

```mermaid
flowchart TD
    subgraph NB["Non-breaking — rolling"]
        N1[Verify signature] --> N2[Enter WITHDRAWING] --> N3[Drain in-flight]
        N3 --> N4[Replace binary, restart] --> N5[Health verification] --> N6[PRODUCTION]
    end
    subgraph BR["Breaking — coordinated cutover"]
        B1[Announcement, notice period] --> B2[Operator readiness confirmation]
        B2 --> B3[Cutover window — all nodes together] --> B4[Version floor raised]
        B4 --> B5[Conformance verification]
    end
    W["NO version negotiation exists (ADR-015).<br/>Operators who do not act are EXCLUDED —<br/>the accepted cost of having no downgrade surface."]
    BR -.-> W
    classDef warn fill:#fdecea,stroke:#b3261e,font-size:11px
    class W warn
```

## 10. Certificate and key distribution

```mermaid
sequenceDiagram
    autonumber
    participant N as Node
    participant AS as Authority Set
    participant C as Clients

    N->>N: generate identity locally (never supplied)
    N->>AS: ZeroCSR + proof of possession
    AS->>AS: configuration and health verification
    AS-->>N: ZeroCert
    loop every epoch
        N->>AS: publish current + next epoch key material
        AS->>C: membership document (threshold-signed)
        Note over N: retain previous epoch for grace,<br/>then DESTROY — INV-TIME-03
    end
    Note over C: authority roots ship WITH the client.<br/>No trust on first use — INV-AUTH-06
```

## 11. Rollback

| Layer | Rollback | Note |
|---|---|---|
| Binary | Supported | Previous signed release |
| Configuration | Supported | Versioned |
| **Node identity** | **Never** | Compromise means revoke and replace |
| **Protocol version** | **Never** | Lowering the floor reintroduces the downgrade surface |
| **Epoch key material** | **Never** | Rotation is forward-only |

**Rollback across a breaking change is not available.** ADR-015 accepts this explicitly:
confidence comes from pre-cutover verification, not from reversibility.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | Blueprint | Initial deployment architecture. |
