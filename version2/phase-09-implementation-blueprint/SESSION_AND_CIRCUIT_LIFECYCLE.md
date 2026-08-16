# Session and Circuit Lifecycle

**Baseline:** Zero Protocol V1.0 (frozen) · **Date:** 2026-08-01
**Traces to:** Specification §4.4, §7, §9 · ADR-002, ADR-006, ADR-009, ADR-010, ADR-019, ADR-020

---

## 1. Terminology

A **path** exists in the client's state and, at each node, only as key material — **never as
an association between a predecessor and a successor** (INV-ROUTE-02). "Circuit" is retained
in module names for historical reasons; the Glossary prefers *path* and explicitly warns that
the Version 1 stateful connotation must not apply.

## 2. End-to-end lifecycle

```mermaid
stateDiagram-v2
    [*] --> UNCONFIGURED
    UNCONFIGURED --> REFUSED: fewer than 3 trust roots (C19)
    UNCONFIGURED --> ISOLATED: roots present
    ISOLATED --> READY: threshold-verified membership
    READY --> ISOLATED: membership expired / invalid
    READY --> OPERATING: paths established for all contexts
    OPERATING --> READY: all paths lost
    OPERATING --> ISOLATED: membership invalid
    OPERATING --> TRANSITIONING: protection level change
    TRANSITIONING --> READY: teardown, randomised wait, new entry
    OPERATING --> TERMINATING: shutdown
    TERMINATING --> [*]
    REFUSED --> [*]

    note right of ISOLATED
        Containment ACTIVE here.
        No tunnel exists yet — this is
        where fail-closed matters most.
    end note
    note right of TERMINATING
        Containment removed LAST,
        and only on clean shutdown.
    end note
```

## 3. Bootstrap

```mermaid
sequenceDiagram
    autonumber
    participant U as User
    participant C as Client
    participant P as Platform
    participant A as Authority Set

    U->>C: start
    C->>C: load shipped authority trust roots
    alt fewer than 3 roots
        C--xU: REFUSE to bootstrap (C19)
    end
    C->>P: establish containment BEFORE any traffic
    alt containment cannot be established
        C--xU: tunnel MUST NOT operate
    end
    C->>A: fetch membership
    A-->>C: signed document
    C->>C: verify threshold, validity window, monotonic version
    alt any check fails
        C->>C: remain ISOLATED — no paths
    else all pass
        C->>C: READY
    end
```

**Ordering is normative.** Containment precedes traffic; membership verification precedes path
construction. Neither may be reordered for convenience.

## 4. Identity and authentication

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant D as Directory
    participant N as Node

    C->>D: obtain node identity key from verified membership
    Note over C,D: identity comes from the DIRECTORY,<br/>never from first contact (INV-AUTH-06)
    C->>N: handshake initiation
    N->>N: cheap pre-auth check
    N->>N: hybrid agreement, identity bound into derivation
    N-->>C: response
    C->>C: verify derivation binds the expected identity
    alt identity mismatch or unauthenticated
        C->>C: hop FAILS — no fallback, no weaker retry
    end
```

**Authentication is only as good as the identity source.** Binding a handshake to an identity
supplied by a compromised directory yields authenticated communication with the adversary.
This is why ADR-007 depends on ADR-009 and why the two must be built and reviewed together.

## 5. Path construction

```mermaid
flowchart TD
    M["Verified membership + capacity weights"] --> SEL[Select candidate positions]
    SEL --> DIV{Diversity constraints satisfiable?}
    DIV -->|no| SURF["SURFACE the condition<br/>do NOT relax"]
    DIV -->|yes| PIN[Apply entry pinning from sampled set]
    PIN --> H1[Establish hop 1]
    H1 --> H2[Establish hop 2]
    H2 --> H3[Establish hop 3]
    H3 --> H4[Establish terminus]
    H1 & H2 & H3 & H4 -->|any failure| FAIL["FAILED — no relaxed retry"]
    H4 --> ACTIVE[ACTIVE]

    classDef fail fill:#fdecea,stroke:#b3261e
    class FAIL,SURF fail
```

| Rule | Invariant |
|---|---|
| Weights are network-wide, identical across clients | INV-TRUST-04 |
| Local observation may **exclude**, never **weight** | INV-TRUST-04 |
| Entry pinned longer, drawn from a sampled set | ADR-010 |
| Unsatisfiable constraints are surfaced, never relaxed | INV-TRUST-05 |

## 6. Key establishment

```mermaid
flowchart LR
    subgraph PERHOP["Per hop"]
        X["X25519 ephemeral agreement"]
        K["ML-KEM encapsulation"]
        HK["HKDF over full transcript"]
        X --> HK
        K --> HK
        HK --> KM["Hop key material:<br/>routing key, MAC key, payload key"]
    end
    ID["Node identity key"] -.bound into derivation.-> HK
    EP["Epoch selector"] -.selects node key material.-> X
    N["Secure unless BOTH classical and<br/>post-quantum components break"]
    HK -.-> N
    classDef note fill:#fff6e5,stroke:#c8a15a,font-size:11px
    class N note
```

## 7. Session maintenance

```mermaid
flowchart TB
    ACTIVE[ACTIVE path] --> LIVE["Liveness monitoring"]
    LIVE --> SCHED["Carried WITHIN the emission schedule"]
    SCHED --> IND["Indistinguishable from data traffic"]
    ACTIVE --> REFRESH["Membership refresh — fixed cadence"]
    REFRESH --> CAD["Cadence MUST NOT vary by level<br/>or by user activity — INV-WIRE-03"]
    ACTIVE --> EPOCH["Epoch rollover — not a state change"]

    X["Liveness MUST NOT be separately observable.<br/>A distinct keepalive is a protocol fingerprint"]
    SCHED -.-> X
    classDef note fill:#fff6e5,stroke:#c8a15a,font-size:11px
    class X,CAD note
```

## 8. Rotation

```mermaid
stateDiagram-v2
    ACTIVE --> DRAINING: interval elapsed OR volume threshold
    DRAINING --> DESTROYED: in-flight complete or drain timeout
    DESTROYED --> [*]
    note right of DRAINING
        Rotation MUST NOT be observable
        as a distinct event. Building a
        replacement is indistinguishable
        from any other establishment.
    end note
```

Rotation bounds how much traffic any node observes for one client and limits long-term
intersection exposure. Both an interval **and** a volume threshold apply, whichever comes
first.

## 9. Expiry and destruction

| Trigger | Action |
|---|---|
| Rotation | Destroy path key material |
| Level change | Destroy all paths |
| Shutdown | Destroy all, then remove containment last |
| Epoch grace elapsed | Node destroys previous-epoch material regardless of activity |

Destruction must render key material unrecoverable from process memory (INV-TIME-03).

## 10. Recovery

```mermaid
flowchart TD
    F[Path FAILED] --> DK[Destroy key material]
    DK --> W["Randomised wait<br/>so recovery is not a point event"]
    W --> RS["Re-select INDEPENDENTLY"]
    RS --> NR{Same selection as the failed path?}
    NR -->|yes| REJ["Reject — re-select"]
    NR -->|no| EST[Establish]
    EST -->|fails again| F
    EST -->|succeeds| ACTIVE[ACTIVE]

    G["Repeated induced failure is a ROUTE-CAPTURE technique.<br/>Recovery MUST NOT converge on a failed selection,<br/>and failure counts MUST NOT influence weights"]
    NR -.-> G
    classDef note fill:#fff6e5,stroke:#c8a15a,font-size:11px
    class G note
```

**Throughout recovery, containment remains in force.** A path failure must never cause traffic
to leave the tunnel, and must never reduce protection level, shorten the path, or relax
diversity constraints (INV-LEVEL-02).

## 11. Protection level transition

```mermaid
sequenceDiagram
    autonumber
    participant U as Person
    participant C as Client
    participant N as Network

    U->>C: request level change (HUMAN confirmation required)
    Note over C: software-originated requests are REJECTED
    C->>N: tear down ALL paths
    C->>C: randomised wait
    Note over C: prevents the change being a point event<br/>observable to the entry node
    C->>C: select NEW entry position (into timing-resistant levels)
    C->>N: rebuild
    Note over C,N: containment in force throughout;<br/>no user traffic during the sequence
```

**Why the friction is deliberate.** A level change is often prompted by a specific concern.
Without the teardown-wait-rebuild sequence it is a clean departure and arrival from one address
seconds apart — a linking event occurring exactly when the user decided they needed more
protection.

## 12. Termination

```mermaid
flowchart LR
    S[Shutdown requested] --> D[Destroy all path key material]
    D --> Q[Cease emission]
    Q --> R["Remove containment — LAST action"]
    R --> E([Exit])
    AB["Abnormal termination"] --> P["Containment PERSISTS<br/>by construction — INV-IMPL-01"]

    classDef warn fill:#fdecea,stroke:#b3261e
    class P warn
```

**Containment removal is the final action and only on clean shutdown.** A design in which the
terminating process removes containment does not have the property at all — process death is
precisely when containment is needed, and `ZP-C-18` makes death remotely inducible.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | Blueprint | Initial session and circuit lifecycle. |
