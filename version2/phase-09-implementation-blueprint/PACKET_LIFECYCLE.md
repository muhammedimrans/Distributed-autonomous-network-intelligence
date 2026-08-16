# Packet Lifecycle

**Baseline:** Zero Protocol V1.0 (frozen) · **Date:** 2026-08-01
**Traces to:** Specification §5, §6, §12, §13 · ADR-003, ADR-004, ADR-005 (+Am.01), ADR-012, ADR-013, ADR-018 (+Am.01), ADR-021 (+Am.01)

---

## 1. Whole-lifecycle view

```mermaid
flowchart TD
    A["Application traffic arrives"] --> B["Map to activity context"]
    B --> C[(Queue)]
    C -.->|NEVER triggers emission| X1["FORBIDDEN EDGE"]
    S["Emission scheduler fires<br/>memoryless interval at current rung"] --> D{Queue non-empty?}
    D -->|yes| E[Dequeue real payload]
    D -->|no| F[Generate dummy payload]
    E --> G[Pad to fixed cell size]
    F --> G
    G --> H["Sample per-hop delays<br/>sender-chosen, memoryless"]
    H --> I["Construct routing block<br/>padded to MAX_HOPS"]
    I --> J["Layer per-hop transform<br/>LENGTH-PRESERVING"]
    J --> K["Attach end-to-end integrity tag"]
    K --> L["Attach epoch"]
    L --> M[Transport framing] --> N([Wire])

    classDef forbid fill:#fdecea,stroke:#b3261e
    class X1 forbid
```

**The forbidden edge is the whole point.** Arrival enqueues and does nothing else. Only the
scheduler emits. This is INV-COVER-01 and anchor `EDS-006·T02`.

## 2. Packet model

```mermaid
flowchart LR
    subgraph CELL["Fixed-size cell — identical on every link"]
        EPH["Ephemeral public value"]
        GAMMA["Routing MAC"]
        BETA["Routing block<br/>padded to MAX_HOPS<br/>per-hop: next hop, delay, epoch"]
        PAY["Payload<br/>length-preserving transform"]
        TAG["End-to-end integrity tag"]
    end
    N1["Size constant for every path length<br/>and every category — INV-WIRE-01"]
    N2["MAC covers the ENTIRE routing block<br/>INCLUDING filler — INV-ROUTE-03"]
    N3["Payload verified ONCE, at the terminus.<br/>Per-hop payload auth = tagging oracle — INV-PKT-03"]
    CELL -.-> N1
    GAMMA -.-> N2
    TAG -.-> N3
    classDef note fill:#fff6e5,stroke:#c8a15a,font-size:11px
    class N1,N2,N3 note
```

**No byte layout is given here.** Layout is Engineering Design; this document specifies
*properties*. What is normative: constant size, full-block MAC coverage, length preservation,
end-to-end-only payload integrity.

## 3. Padding

| Rule | Invariant |
|---|---|
| Payload padded so length carries no information | INV-WIRE-01 |
| Routing block padded to **maximum** supported path length, not actual | INV-WIRE-02 |
| Cover, loop and real cells identical in size and structure | INV-PKT-04 |

Actual path length must not be inferable. Operating at exactly the maximum forfeits the
construction's core advantage — a structure independent of real path length.

## 4. Hybrid PQ handshake

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant N as Node

    C->>C: generate X25519 ephemeral + ML-KEM encapsulation
    C->>N: initiation (cheap pre-auth token, classical share, KEM ciphertext)
    N->>N: cheap pre-auth check BEFORE any public-key work
    alt pre-auth fails
        N--xC: silence — indistinguishable from an unrelated host
    else pre-auth passes
        N->>N: X25519 agreement + ML-KEM decapsulation
        N->>N: bind node long-term identity into derivation
        N-->>C: response
    end
    C->>C: derive over FULL transcript, length-delimited
    Note over C,N: ONE handshake. No negotiation, no fallback.<br/>Failure to authenticate = failure to build.
```

**Two properties a builder must not weaken:**
1. The cheap pre-auth check precedes expensive work — otherwise a stranger's packet costs the
   node a public-key operation (INV-AUTH-04).
2. Rejection is silent and indistinguishable — otherwise a censor identifies the node by
   probing it (INV-AUTH-05).

## 5. Sphinx construction

```mermaid
flowchart TD
    S["Shared secrets per hop<br/>from hybrid agreement"] --> BL["Blind ephemeral value per hop"]
    BL --> FILL["Compute filler from DOWNSTREAM hop keystreams"]
    FILL --> BUILD["Build routing block back-to-front:<br/>terminus first, entry last"]
    BUILD --> MAC["Compute MAC over ephemeral ‖ full block"]
    MAC --> PAYL["Layer payload transform, outermost last"]
    PAYL --> DONE([Cell])

    N["Filler is keystream-derived, deterministic,<br/>sender-precomputable — verified correct (RS-03)"]
    FILL -.-> N
    classDef note fill:#fff6e5,stroke:#c8a15a,font-size:11px
    class N note
```

**The filler construction is verified correct and must not regress.** RS-03 established that
the MAC covers the complete block including filler. Compliance test `EDS-001·T06` guards this
and currently passes.

## 6. Forward path — per-hop processing

```mermaid
stateDiagram-v2
    [*] --> RECEIVED: cell arrives
    RECEIVED --> DISCARDED: size mismatch
    RECEIVED --> VALIDATED: size exact
    VALIDATED --> DISCARDED: epoch outside window
    VALIDATED --> DISCARDED: MAC verify fails (constant-time)
    VALIDATED --> DISCARDED: replay detected
    VALIDATED --> DECODED: all checks pass
    DECODED --> DISCARDED: own instruction unreadable
    DECODED --> HELD: delay within network maximum
    DECODED --> DISCARDED: delay out of range — NEVER clamp
    HELD --> FORWARDED: delay elapsed, successor present
    HELD --> DELIVERED: terminus — verify payload tag here ONLY
    FORWARDED --> [*]
    DELIVERED --> [*]
    DISCARDED --> [*]: no distinguishable response
```

**Determinism requirement:** every transition is a function of the packet and node-local epoch
state only. No transition may depend on arrival order, on other packets, or on node load
(INV-ROUTE-05).

## 7. Reply headers and return path

```mermaid
flowchart RL
    subgraph SUPPLY["Client supply — rung-determined"]
        GEN[Generate reply headers] --> CARRY["Carried in scheduled emissions"]
    end
    CARRY --> FAR[Far end]
    FAR -->|reverse routing IN-PACKET| H3[Mix]
    H3 -->|per-hop transform| H2[Relay]
    H2 -->|per-hop transform| H1[Guard]
    H1 --> CL["Client — O(1) key selection<br/>via rotating opaque identifier"]

    N1["Relays hold NO return state.<br/>Same stateless model as forward — ADR-018 Am.01"]
    N2["Supply is a function of the RUNG,<br/>never of observed demand — INV-ROUTE-06"]
    N3["Exhaustion: SILENT STALL.<br/>No signal, no fallback, not inferable"]
    H2 -.-> N1
    SUPPLY -.-> N2
    CL -.-> N3
    classDef note fill:#fff6e5,stroke:#c8a15a,font-size:11px
    class N1,N2,N3 note
```

**Why supply must not respond to demand:** supply correlates with expected return volume. A
demand-responsive replenishment signal exposes exactly that quantity. If stalls prove
frequent, the remedy is to revisit the per-rung rate with the ARB — never to make supply
responsive.

## 8. Decryption and destruction

```mermaid
flowchart LR
    A[Return cell arrives] --> B["Select key by opaque identifier — O(1)"]
    B --> C{Authenticate}
    C -->|fail| D[Discard silently]
    C -->|pass| E[Peel layers]
    E --> F[Inject to TUN / SOCKS]
    F --> G["Zeroise plaintext buffers"]
    G --> H["Mark reply header CONSUMED — single use"]
    H --> I["Destroy at epoch expiry"]
```

**Linear key search is forbidden.** It is a denial-of-service amplifier and a timing channel
leaking circuit identity — finding `ZP-H-08`.

## 9. Emission scheduling and the rate ladder

```mermaid
flowchart TD
    EST["Congestion estimator<br/>loss, delay trends — CONTINUOUS"] --> EV[(Internal estimate)]
    EV -.->|read ONLY at| EPOCH{{"Traffic-independent<br/>decision epoch"}}
    EPOCH --> DEC["Decision logic<br/>hysteresis + dwell"]
    DEC --> TRANS["Ladder transition<br/>ADJACENT rung only"]
    TRANS --> RATE["Emission rate parameter"]
    RATE --> SCHED["Memoryless schedule"]

    X["FORBIDDEN: any direct edge from<br/>observation to rung change — INV-COVER-04"]
    EST -.-> X
    E2["Emergency descent: severe sustained congestion only.<br/>Rare, bounded, unpredictable"]
    DEC -.-> E2

    classDef forbid fill:#fdecea,stroke:#b3261e
    classDef note fill:#fff6e5,stroke:#c8a15a,font-size:11px
    class X forbid
    class E2 note
```

### 9.1 Ladder structure — normative

| Property | Requirement | Source |
|---|---|---|
| Shape | **Geometric** — constant ratio between adjacent rungs | ADR-021 §1 |
| Count | Small, fixed, network-wide constant | ADR-021 §2 |
| Transitions | Adjacent rungs only, no skipping | ADR-021 §3 |
| Evaluation | **Only at decision epochs** | ADR-021 Am.01 |
| Hysteresis | Mandatory; descent requires a stronger excursion than ascent | ADR-021 Am.01 |
| Dwell | Minimum time on the occupied rung | ADR-021 §6 |
| Clock | Epochs **not** aligned to any network-wide clock | ADR-021 §7 |
| Rung selection | Determined by **traffic volume**, never protection level | INV-COVER-03 |

### 9.2 Parameters — deferred by the architecture

**Ratio, rung count, dwell duration, hysteresis thresholds and epoch interval distribution are
not specified.** ADR-021 defers them to measurement.

A builder reaches this point with a complete structure and no values. That is the
architecture's deliberate position. The measurement is a Wave-0 long-lead item and must
establish jointly: rung occupancy does not disclose protection level; transition patterns are
not a fingerprint; throughput at each rung is usable; the lowest rung is viable on constrained
connections. **If no parameter set satisfies all four, that is an ARB escalation, not a tuning
failure.**

## 10. Time validity and replay

```mermaid
flowchart LR
    EP["Packet carries epoch"] --> V{Current or previous epoch?}
    V -->|no| D[Reject]
    V -->|yes| R{Already seen this validity period?}
    R -->|yes| D
    R -->|no| ACC[Accept, record]
    ROLL["Epoch rollover"] --> WIPE["Discard detection state WHOLESALE"]
    ROLL --> DESTROY["Destroy previous-epoch key material<br/>after grace period"]

    N["Detection state is NODE-GLOBAL, never per circuit.<br/>Circuits are cheap; per-circuit state is an<br/>exhaustion vector — INV-TIME-02"]
    ACC -.-> N
    classDef note fill:#fff6e5,stroke:#c8a15a,font-size:11px
    class N note
```

**Validity is bounded by elapsed time, never by intervening traffic volume.** A count-bounded
window is defeated by an adversary generating traffic to displace older entries — finding
`ZP-H-25`.

## 11. State transition summary

| State | Entry | Exit | Invariants asserted |
|---|---|---|---|
| RECEIVED | Cell arrives | Size exactly matches | INV-WIRE-01 |
| VALIDATED | Size ok | Epoch valid, MAC verifies, not replayed | INV-TIME-01, INV-ROUTE-03 |
| DECODED | Validated | Own instruction recovered | INV-ROUTE-04 |
| HELD | Delay in range | Delay elapsed | ADR-004 |
| FORWARDED | Successor present | Sent, length preserved | INV-PKT-02, INV-ROUTE-02 |
| DELIVERED | Terminus | Payload tag verified | INV-PKT-03 |
| DISCARDED | Any failure | — | INV-AUTH-05, INV-IMPL-02 |

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | Blueprint | Initial packet lifecycle. |
