# Installer Architecture

**Baseline:** Zero Protocol V1.0 (frozen) · **Date:** 2026-08-01
**Traces to:** `phase-06-operations/OPERATOR_INSTALLER_SPECIFICATION.md`, `NODE_OPERATOR_GUIDE.md`

---

## 1. Objective

An operator with a fresh host reaches a registered, health-verified node in one command,
without needing to know the constraints that make a node conforming.

```
npx @zeroprotocol/setup      # bootstrap, no prior install
zpctl setup                  # once the control tool is present
```

**Design premise.** Several conformance-critical settings are easy to get wrong and
consequential when wrong. The installer encodes them so correctness is the default rather than
an achievement.

## 2. Flow

```mermaid
flowchart TD
    C0["0 CONSENT<br/>role risks stated, exit warning"] --> C1
    C1["1 DETECT<br/>OS, arch, resources, port, TIME SYNC"] --> C2
    C1 -->|clock drifted / unsupported| AB[ABORT]
    C2["2 ACQUIRE<br/>download, verify signature"] --> C3
    C2 -->|verification fails| AB2["ABORT — delete artefact, NO override"]
    C3["3 IDENTITY<br/>generate locally, wrap at rest"] --> C4
    C4["4 CONFIGURE<br/>loopback binding NON-OVERRIDABLE"] --> C5
    C5["5 SERVICE<br/>unprivileged account, restart policy"] --> C6
    C6["6 HEALTH<br/>local self-check BEFORE contacting anyone"] --> C7
    C6 -->|any check fails| C4
    C7["7 REGISTER<br/>submit to authority set"] --> C8
    C8["8 AWAIT<br/>poll lifecycle, per-criterion display"] --> C9
    C9["9 STATUS<br/>operational dashboard"]

    classDef abort fill:#fdecea,stroke:#b3261e
    class AB,AB2 abort
```

**Every step is idempotent and resumable.** A failure at step *n* re-runs from *n*, never from
zero.

## 3. Non-overridable settings

```mermaid
flowchart LR
    subgraph FIXED["No flag, no config option exists"]
        S1["Health/metrics bind to loopback ONLY"]
        S2["Identity keys wrapped at rest"]
        S3["Time synchronisation required"]
    end
    R["Each corresponds to an invariant.<br/>A flag would make non-conformance<br/>a ONE-FLAG operation."]
    FIXED --> R
    classDef note fill:#fff6e5,stroke:#c8a15a,font-size:11px
    class R note
```

| Setting | Invariant | Why not overridable |
|---|---|---|
| Loopback endpoint binding | INV-AUTH-05 | A reachable `/health` identifies the node to a censor in one request |
| Key wrapping at rest | INV-TIME-03 | Plaintext keys on disk defeat the whole identity model |
| Time sync | INV-TIME-01 | Epoch validation depends on it; drift rejects valid traffic |

## 4. Registration data

| Field | Purpose |
|---|---|
| Node role | Eligibility and exposure |
| Server name, hostname, public IP | Reachability; /16 diversity |
| **Country, region** | Jurisdictional diversity |
| **ASN** (optional) | AS-level diversity — the realistic large-scale adversary is a network operator |
| CPU, RAM, storage | Capacity |
| **Network bandwidth** | **Capacity weighting — the Sybil economic barrier** |
| Public key | Identity (public half only) |
| Operator email | Contact; **abuse routing for exits** |
| Operating system | Support and upgrade targeting |
| Time synchronisation status | Epoch validity precondition |

**Never collected:** private key material, traffic data, client information, logs.

**Declared attributes are load-bearing.** Country, ASN and operator identity feed the path
diversity constraints. A false declaration silently defeats a protection users rely on — the
installer says so at the point of entry, not in a policy document.

## 5. Authority workflow

```mermaid
stateDiagram-v2
    [*] --> Registration
    Registration --> PendingValidation: submission well-formed, key possession proven
    PendingValidation --> ConfigurationVerification
    ConfigurationVerification --> HealthVerification: declared matches observed
    ConfigurationVerification --> PendingValidation: mismatch — remediate
    HealthVerification --> Probation: reachability, clock, version, endpoints ok
    HealthVerification --> PendingValidation: failure — remediate
    Probation --> ProductionApproval: all 9 criteria sustained
    Probation --> Probation: criterion failing
    ProductionApproval --> Probation: criterion regresses
    ProductionApproval --> [*]
```

## 6. Promotion criteria — measurable, never time-based

| # | Criterion | Why |
|---|---|---|
| P-1 | Availability across the window | Unreliable nodes degrade paths |
| P-2 | Clock within epoch tolerance | Drift rejects valid traffic |
| P-3 | Version at or above the floor | No negotiation exists |
| P-4 | Unauthenticated probes receive no distinguishable response | INV-AUTH-05 |
| P-5 | **`replay_state_bytes` does not scale with sessions** | **INV-TIME-02 — direct conformance check** |
| P-6 | **No predecessor→successor state** | **INV-ROUTE-02 — direct conformance check** |
| P-7 | Health/metrics unreachable off-host | Anti-probing |
| P-8 | Egress conformance on every path (exits) | INV-EXIT-01 |
| P-9 | Declared attributes match observed | Diversity integrity |

**No fixed probation period exists.** A duration gate promotes any node that waits — it
measures patience, not conformance. Two criteria (P-5, P-6) are direct checks against ratified
invariants, and a node failing them should never be promoted regardless of elapsed time.

The observation window establishes that criteria hold **sustainably**, not that time has
passed.

## 7. Approval progress display

```
  Registration            ok  accepted
  Pending Validation      ok  complete
  Configuration Verified  ok  complete
  Health Verified         ok  complete
  Probation               ..  6 of 9 criteria met
      P-7 Endpoint exposure   FAIL  metrics reachable externally — see remediation
      P-8 Egress conformance  ..    observation continuing
      P-9 Declared accuracy   ..    observation continuing
  Production Approval     --  pending
```

**Failed criteria carry remediation guidance**, and **no estimated completion time is shown** —
a countdown would imply the gate is temporal when it is not.

## 8. Upgrade, rollback, recovery

```mermaid
flowchart TD
    subgraph UP["Upgrade — non-breaking"]
        U1[Verify signature] --> U2[WITHDRAWING] --> U3[Drain] --> U4[Replace] --> U5[Health verify] --> U6[PRODUCTION]
    end
    subgraph RB["Rollback"]
        R1[Binary: supported]
        R2[Config: supported]
        R3["Identity: NEVER — revoke and replace"]
        R4["Protocol version: NEVER"]
    end
    subgraph RC["Recovery"]
        C1["Key compromise: revoke → retire →<br/>destroy material → new identity → re-register"]
        C2["Unclean shutdown: containment persists;<br/>recovery path must exist WITHOUT the software"]
    end
```

**Retirement step operators skip:** destroying backups and provider snapshots containing key
material. A snapshot with a retired identity's keys is a live private key with no node behind
it.

## 9. Conformance tests

| ID | Verifies |
|---|---|
| INST-T01 | Health endpoints unreachable off-host after install |
| INST-T02 | No plaintext key material on disk |
| INST-T03 | Tampered binary aborts — no override path |
| INST-T04 | Install aborts when the clock is outside tolerance |
| INST-T05 | `DEBUG` logging cannot be configured on a production role |
| INST-T06 | No option exists to bind health endpoints externally |
| INST-T07 | Every step idempotent and resumable |
| INST-T08 | Node failing a probation criterion is not promoted |
| INST-T09 | No private key material transmitted at any step |
| INST-T10 | Exit role cannot proceed without risk acknowledgement |

## 10. Current state

| Component | Status |
|---|---|
| `node_install.rs` — identity, config, systemd unit | ✅ Present (518 LoC) |
| `node_ops.rs` — doctor, upgrade, backup, restore | ✅ Present (1,263 LoC) |
| `csr.rs` — certificate signing request | ✅ Present |
| **Interactive `zpctl setup` / `npx` UX** | ❌ **0 source references** |
| Consent step, prerequisite detection, health self-check | ❌ Absent |
| Authority registration workflow | ❌ Absent |
| Probation and promotion engine | ❌ Absent |
| INST-T01…T10 | ❌ Absent |

**Wave 7.** Framework exists; the operator experience does not.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | Blueprint | Initial installer architecture. |
