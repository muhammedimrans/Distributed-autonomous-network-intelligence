# Sequence Diagrams

**Baseline:** Zero Protocol V1.0 (frozen) · **Date:** 2026-08-01

Twelve protocol interactions. Each traces to the Specification section and ADRs that govern it.

---

## 1. Bootstrap — Specification §9, ADR-009, ADR-019

```mermaid
sequenceDiagram
    autonumber
    participant U as User
    participant C as Client
    participant P as Platform
    participant BR as Bootstrap Registry
    participant AS as Authority Set

    U->>C: start
    C->>C: load shipped authority roots
    alt fewer than 3 roots
        C--xU: REFUSE to bootstrap (C19 / INV-TRUST-06)
    end
    C->>P: establish containment
    alt cannot establish
        C--xU: tunnel MUST NOT operate (INV-IMPL-01)
    end
    C->>BR: fetch entry points (cache miss only)
    BR-->>C: candidates
    C->>AS: GET membership
    AS-->>C: threshold-signed document
    C->>C: verify signatures, validity window, monotonic version
    alt any check fails
        C->>C: remain ISOLATED — no paths constructed
    else all pass
        C->>C: READY
    end
```

## 2. Node registration — `OPERATOR_INSTALLER_SPECIFICATION.md`

```mermaid
sequenceDiagram
    autonumber
    participant O as Operator
    participant I as Installer
    participant N as Node
    participant AS as Authority Set

    I->>O: consent — role risks stated (exit: abuse complaints)
    O-->>I: acknowledged
    I->>I: detect OS, resources, port, CLOCK (abort if drifted)
    I->>I: download, verify signature (no override on failure)
    I->>N: generate identity locally, wrap at rest
    I->>N: configure — health endpoints loopback ONLY (non-overridable)
    I->>N: install service, unprivileged account
    I->>N: local health self-check
    alt any check fails
        I--xO: block registration, report the failing check
    end
    I->>AS: register (role, addressing, capacity, jurisdiction, ASN, operator, pubkey)
    AS-->>I: accepted, tracking reference
    loop until promoted
        I->>AS: poll lifecycle state
        AS-->>I: per-criterion status (9 criteria, NO time estimate)
    end
```

## 3. Directory synchronisation

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant A1 as Authority 1
    participant A2 as Authority 2
    participant A3 as Authority 3

    Note over C: fetch cadence is FIXED — must not vary by<br/>protection level or user activity (INV-WIRE-03)
    C->>A1: GET membership
    A1-->>C: document + signature
    C->>A2: GET membership
    A2-->>C: document + signature
    C->>A3: GET membership
    A3-->>C: document + signature
    C->>C: compare documents
    alt below-threshold agreement
        C->>C: FAIL CLOSED — never select a majority view
    else threshold agreement
        C->>C: verify validity window and monotonic version
        C->>C: adopt membership + capacity weights
    end
```

## 4. Consensus formation

```mermaid
sequenceDiagram
    autonumber
    participant N as Candidate Node
    participant AS as Authority Set
    participant M as Measurement
    participant D as Membership Document

    N->>AS: registration + proof of key possession
    AS->>AS: configuration verification vs observed reality
    AS->>AS: health verification from authority vantage
    M->>AS: measured capacity
    AS->>AS: probation — 9 criteria measured continuously
    alt all criteria sustained
        AS->>D: include node with capacity weight and diversity attributes
    else any criterion failing
        AS->>N: remain in probation with remediation guidance
    end
    AS->>D: sign (each authority independently)
    D-->>N: published when threshold reached
```

## 5. Circuit creation — Specification §7, ADR-007, ADR-010

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant G as Guard
    participant R as Relay
    participant M as Mix
    participant X as Exit

    C->>C: select path — network-wide weights, diversity constraints
    alt constraints unsatisfiable
        C->>C: SURFACE the condition; do NOT relax
    end
    C->>G: handshake initiation (pre-auth token, X25519, ML-KEM)
    G->>G: cheap pre-auth check BEFORE public-key work
    G-->>C: response bound to G's identity
    C->>C: verify identity binding
    alt unauthenticated or mismatch
        C->>C: path FAILED — no fallback, no weaker retry
    end
    C->>R: handshake (tunnelled through G)
    R-->>C: response
    C->>M: handshake
    M-->>C: response
    C->>X: handshake
    X-->>C: response
    C->>C: path ACTIVE
```

## 6. Packet forwarding

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant G as Guard
    participant M as Mix
    participant X as Exit
    participant D as Destination

    Note over C: scheduler fires; queue non-empty → real payload
    C->>G: cell (constant size)
    G->>G: validate size, epoch, MAC, replay
    G->>G: decode own instruction; hold for sender-specified delay
    G->>M: cell — SAME SIZE, re-randomised
    M->>M: validate; hold for its sender-specified delay
    M->>X: cell — SAME SIZE
    X->>X: validate; terminus — verify end-to-end payload tag HERE ONLY
    X->>X: single egress enforcement point
    X->>D: forward with randomly allocated flow attribute
    Note over G,X: no node retains a predecessor→successor<br/>association (INV-ROUTE-02)
```

## 7. Packet reply — ADR-018 Am.01

```mermaid
sequenceDiagram
    autonumber
    participant D as Destination
    participant X as Exit
    participant M as Mix
    participant G as Guard
    participant C as Client

    Note over C,X: client supplied reply headers earlier,<br/>carried in scheduled emissions at the current rung
    D->>X: response
    X->>X: attach reverse routing IN-PACKET from a reply header
    X->>M: reverse cell
    M->>M: per-hop transform — bytes DIFFER from what arrived
    M->>G: reverse cell
    G->>G: per-hop transform
    G->>C: reverse cell
    C->>C: select key by rotating opaque identifier — O(1), no search
    C->>C: authenticate, peel, inject to TUN
    Note over M,G: relays hold NO return state —<br/>same stateless model as forward
```

## 8. Hidden service connection — ADR-011

```mermaid
sequenceDiagram
    autonumber
    participant S as Service
    participant IP as Introduction Point
    participant DS as Descriptor Store
    participant C as Client
    participant RP as Rendezvous Point

    S->>IP: establish introduction circuit
    S->>DS: publish descriptor under BLINDED identifier
    Note over DS: storing node cannot determine which<br/>service it hosts; space is not traversable
    C->>DS: lookup (OVER A CIRCUIT, never from client address)
    DS-->>C: encrypted descriptor
    C->>RP: establish rendezvous, supply cookie
    C->>IP: introduce — RP address, cookie, proof of work
    IP->>S: forward introduction
    S->>S: verify client effort
    S->>RP: connect
    RP-->>C: joined
    Note over C,S: neither learns the other's location
```

## 9. Cover traffic — ADR-013, ADR-021

```mermaid
sequenceDiagram
    autonumber
    participant A as Application
    participant Q as Queue
    participant S as Scheduler
    participant G as Guard

    A->>Q: traffic arrives
    Note over Q: enqueue ONLY — arrival never triggers emission
    loop every memoryless interval at the current rung
        S->>Q: any queued payload?
        alt queued
            Q-->>S: real payload
            S->>G: cell
        else empty
            S->>S: generate dummy
            S->>G: cell — indistinguishable from real
        end
    end
    Note over S,G: observed rate depends on the RUNG only,<br/>never on real traffic (INV-COVER-01)
```

## 10. Session rotation — Specification §7.6, §4.4

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant OLD as Existing path
    participant NEW as Replacement path

    Note over C: trigger — interval elapsed OR volume threshold
    C->>NEW: establish (indistinguishable from any other establishment)
    NEW-->>C: ACTIVE
    C->>OLD: stop assigning new traffic
    C->>OLD: drain in-flight
    C->>C: destroy old path key material
    Note over C,OLD: rotation must NOT be observable<br/>as a distinct event
```

## 11. Failure recovery — Specification §7.8

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant F as Failed path
    participant N as New path

    F--xC: liveness lost
    C->>C: mark FAILED; destroy key material
    Note over C: containment REMAINS in force throughout
    C->>C: randomised wait — recovery is not a point event
    C->>C: re-select INDEPENDENTLY
    alt selection equals the failed selection
        C->>C: reject and re-select (route-capture guard)
    end
    C->>N: establish
    alt fails again
        C->>C: repeat — NEVER with relaxed requirements
    else succeeds
        C->>C: ACTIVE
    end
```

## 12. Shutdown

```mermaid
sequenceDiagram
    autonumber
    participant U as User
    participant C as Client
    participant N as Network
    participant P as Platform

    U->>C: shutdown
    C->>N: destroy all path key material
    C->>C: cease emission
    C->>P: remove containment — FINAL action, clean shutdown only
    C-->>U: exited
    Note over C,P: on ABNORMAL termination containment PERSISTS<br/>by construction — that is the whole mechanism
```

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | Blueprint | Twelve sequence diagrams. |
