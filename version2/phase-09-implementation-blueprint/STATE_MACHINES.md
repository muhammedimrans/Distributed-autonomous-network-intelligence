# State Machines

**Baseline:** Zero Protocol V1.0 (frozen) · **Date:** 2026-08-01
**Traces to:** `phase-02-architecture/PROTOCOL_STATE_MACHINE.md`

Every transition is deterministic — a function of stated inputs only. No transition may depend
on node load, packet arrival order, or measured performance.

---

## 1. Client

```mermaid
stateDiagram-v2
    [*] --> UNCONFIGURED
    UNCONFIGURED --> REFUSED: < 3 trust roots (C19)
    UNCONFIGURED --> ISOLATED: roots present, containment established
    UNCONFIGURED --> REFUSED: containment cannot be established
    ISOLATED --> READY: threshold-verified membership
    ISOLATED --> ISOLATED: verification failure — never proceed unverified
    READY --> OPERATING: paths established for all contexts
    READY --> ISOLATED: membership expired
    OPERATING --> READY: all paths lost
    OPERATING --> ISOLATED: membership invalid
    OPERATING --> TRANSITIONING: level change (human-confirmed only)
    TRANSITIONING --> READY: teardown → randomised wait → new entry
    OPERATING --> TERMINATING: shutdown
    TERMINATING --> [*]
    REFUSED --> [*]

    note right of ISOLATED
        Containment ACTIVE with no tunnel.
        This is where fail-closed matters most.
    end note
```

**Forbidden:** `ISOLATED → READY` without threshold verification. This is the transition
`ZP-C-42` describes as bypassable, and permitting it voids every later guarantee.

## 2. Node

```mermaid
stateDiagram-v2
    [*] --> UNPROVISIONED
    UNPROVISIONED --> ENROLLING: identity generated
    ENROLLING --> SERVING: attested in threshold-signed membership
    SERVING --> SERVING: epoch rollover (NOT a state change)
    SERVING --> WITHDRAWING: withdrawal requested
    SERVING --> PROBATION: promotion criterion regresses
    PROBATION --> SERVING: criteria sustained again
    WITHDRAWING --> RETIRED: epoch material expired
    SERVING --> REVOKED: authority threshold revokes
    REVOKED --> RETIRED
    RETIRED --> [*]

    note right of ENROLLING
        Contactable but NOT selectable.
        Discovery confers reachability,
        never trust (INV-TRUST-03).
    end note
```

## 3. Authority

```mermaid
stateDiagram-v2
    [*] --> CANDIDATE
    CANDIDATE --> PROPOSED: independence attestation published
    PROPOSED --> ACTIVE: threshold assent from existing set
    ACTIVE --> REMOVED: loss of independence
    ACTIVE --> REMOVED: failure to sign within period
    ACTIVE --> REMOVED: signing divergent membership without explanation
    REMOVED --> [*]

    note right of ACTIVE
        Removal requires the SAME threshold
        as admission. Exactly three grounds
        exist — ADR-019 §Decision 4.
    end note
```

## 4. Circuit / path

```mermaid
stateDiagram-v2
    [*] --> SELECTED
    SELECTED --> ESTABLISHING: diversity constraints satisfied
    SELECTED --> SURFACED: constraints unsatisfiable — do NOT relax
    ESTABLISHING --> ACTIVE: every hop authenticated
    ESTABLISHING --> FAILED: any hop unauthenticated
    ACTIVE --> DRAINING: rotation / level change / shutdown
    ACTIVE --> FAILED: liveness lost
    DRAINING --> DESTROYED: in-flight complete or drain timeout
    FAILED --> SELECTED: independent re-selection, no reuse
    DESTROYED --> [*]
    SURFACED --> [*]
```

## 5. Session (per hop)

```mermaid
stateDiagram-v2
    [*] --> INITIATED
    INITIATED --> PRE_AUTH: cheap check before public-key work
    PRE_AUTH --> DISCARDED: token invalid — SILENT
    PRE_AUTH --> AGREEING: token valid
    AGREEING --> ESTABLISHED: hybrid agreement, identity bound
    AGREEING --> FAILED: identity mismatch
    ESTABLISHED --> ROLLED: epoch rollover, grace applies
    ESTABLISHED --> DESTROYED: path destroyed
    ROLLED --> DESTROYED: grace elapsed
    FAILED --> [*]
    DISCARDED --> [*]
    DESTROYED --> [*]
```

## 6. Handshake

```mermaid
stateDiagram-v2
    [*] --> SEND_INIT
    SEND_INIT --> AWAIT_RESP
    AWAIT_RESP --> VERIFY: response received
    AWAIT_RESP --> FAILED: timeout
    VERIFY --> DERIVED: transcript binds identity and type
    VERIFY --> FAILED: binding invalid
    DERIVED --> [*]
    FAILED --> [*]

    note right of FAILED
        FAILED is terminal. There is no
        alternative handshake to fall back to.
        INV-AUTH-01.
    end note
```

## 7. Hidden service

```mermaid
stateDiagram-v2
    [*] --> OFFLINE
    OFFLINE --> INTRO_SETUP: establish introduction circuits
    INTRO_SETUP --> PUBLISHED: descriptor published under blinded identifier
    PUBLISHED --> INTRODUCING: introduction received
    INTRODUCING --> PUBLISHED: client effort insufficient
    INTRODUCING --> RENDEZVOUS: effort verified
    RENDEZVOUS --> CONNECTED: joined at rendezvous point
    CONNECTED --> PUBLISHED: session ends
    PUBLISHED --> OFFLINE: withdraw
    OFFLINE --> [*]
```

## 8. Installer

```mermaid
stateDiagram-v2
    [*] --> CONSENT
    CONSENT --> DETECT: risks acknowledged
    DETECT --> ACQUIRE: prerequisites met
    DETECT --> ABORTED: clock drift / unsupported / insufficient
    ACQUIRE --> IDENTITY: signature verified
    ACQUIRE --> ABORTED: verification failed — NO override
    IDENTITY --> CONFIGURE
    CONFIGURE --> SERVICE
    SERVICE --> HEALTH
    HEALTH --> CONFIGURE: self-check failed
    HEALTH --> REGISTER: all local checks pass
    REGISTER --> PENDING
    PENDING --> CONFIG_VERIFIED
    CONFIG_VERIFIED --> HEALTH_VERIFIED
    HEALTH_VERIFIED --> PROBATION
    PROBATION --> PROBATION: criterion failing — remediation guidance
    PROBATION --> PRODUCTION: all 9 criteria sustained
    PRODUCTION --> PROBATION: criterion regresses
    PRODUCTION --> [*]
    ABORTED --> [*]
```

## 9. Packet processing (per packet, stateless across packets)

```mermaid
stateDiagram-v2
    [*] --> RECEIVED
    RECEIVED --> DISCARDED: size mismatch
    RECEIVED --> VALIDATED
    VALIDATED --> DISCARDED: epoch / MAC / replay
    VALIDATED --> DECODED
    DECODED --> DISCARDED: delay out of range (never clamp)
    DECODED --> HELD
    HELD --> FORWARDED: successor present
    HELD --> DELIVERED: terminus
    FORWARDED --> [*]
    DELIVERED --> [*]
    DISCARDED --> [*]
```

## 10. Emission scheduler

```mermaid
stateDiagram-v2
    [*] --> SCHEDULED
    SCHEDULED --> EMIT_REAL: instant reached, queue non-empty
    SCHEDULED --> EMIT_DUMMY: instant reached, queue empty
    EMIT_REAL --> SCHEDULED: draw next memoryless interval
    EMIT_DUMMY --> SCHEDULED: draw next memoryless interval

    note right of SCHEDULED
        NO transition exists from traffic
        arrival to emission. Arrival enqueues
        and does nothing else — INV-COVER-01.
    end note
```

## 11. Rate ladder

```mermaid
stateDiagram-v2
    [*] --> RUNG_N
    RUNG_N --> RUNG_N_PLUS: decision epoch, estimate above ascent threshold, dwell satisfied
    RUNG_N --> RUNG_N_MINUS: decision epoch, estimate below descent threshold, dwell satisfied
    RUNG_N --> RUNG_N_MINUS: emergency descent (rare, bounded, unpredictable)
    RUNG_N_PLUS --> RUNG_N
    RUNG_N_MINUS --> RUNG_N

    note right of RUNG_N
        Adjacent rungs only. Hysteresis mandatory.
        Evaluated ONLY at traffic-independent
        decision epochs — INV-COVER-04.
    end note
```

---

## 12. Forbidden transitions

| # | Transition | Finding |
|---|---|---|
| F1 | ISOLATED → READY without threshold verification | `ZP-C-42` |
| F2 | Path construction → weaker handshake on failure | `ZP-C-15` |
| F3 | Any state → reduced protection without human instruction | `ZP-M-73` |
| F4 | Traffic arrival → emission | `ZP-C-28` |
| F5 | Path failure → relaxed diversity constraints | `ZP-C-61` |
| F6 | Client failure → traffic outside the tunnel | `ZP-C-68`, `ZP-C-69` |
| F7 | Network input → abnormal termination | `ZP-C-18` |
| F8 | Delay out of range → clamped delay | `ZP-H-03` |
| F9 | Discovery knowledge → selection eligibility | `ZP-C-44` |
| F10 | Forwarding → retained predecessor-successor association | `ZP-H-09` |
| F11 | Node load → altered observable behaviour | ADR-016 |
| F12 | Level change → immediate rebuild without randomised wait | `ZP-M-73` |
| F13 | Congestion observation → immediate ladder transition | E-02, ADR-016 Am.01 |
| F14 | Relay retains predecessor→successor state for reverse traffic | E-01, ADR-018 Am.01 |

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | Blueprint | Eleven state machines, fourteen forbidden transitions. |
