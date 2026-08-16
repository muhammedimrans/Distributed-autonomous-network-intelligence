# Operator Installer Specification

**Document type:** Operational engineering
**Version:** 1.0 · **Date:** 2026-07-31
**Architecture baseline:** Zero Protocol **V1.0** (frozen — read-only)

---

## 1. Objective

A node operator with a fresh host reaches a registered, health-verified node in one command, without
needing to know the constraints that make a node conforming.

```
npx @zeroprotocol/setup      # bootstrap, no prior install
zpctl setup                  # once the control tool is present
```

**Design premise.** Several conformance-critical settings are easy to get wrong and consequential when
wrong: health endpoints must bind to loopback only, keys must be wrapped at rest, time sync is mandatory,
and declared attributes feed path-diversity constraints. The installer encodes these so correctness is
the default rather than an achievement.

---

## 2. Constraints

| # | Constraint | Source |
|---|---|---|
| **INST-C1** | Health and metrics endpoints bind to loopback only | INV-AUTH-05, OBS-C3 |
| **INST-C2** | Identity generated on the operator's host. Never transmitted, never supplied | §5 |
| **INST-C3** | Keys wrapped at rest. Never plaintext on disk | INV-TIME-03 |
| **INST-C4** | Binaries verified against the release trust root before execution | Release integrity |
| **INST-C5** | Time synchronisation verified, not assumed | INV-TIME-01 |
| **INST-C6** | A node is not selectable until attested in threshold-signed membership | INV-TRUST-03 |
| **INST-C7** | The installer states operator risk before collecting anything, particularly for exits | ADR-014 operator protection |

---

## 3. Flow

```
  ┌──────────────┐
  │ 0. CONSENT   │  role explained, risks stated, exit warning shown
  └──────┬───────┘
  ┌──────▼───────┐
  │ 1. DETECT    │  OS, arch, resources, network, time sync, port reachability
  └──────┬───────┘
  ┌──────▼───────┐
  │ 2. ACQUIRE   │  download binaries, verify signature, verify checksum
  └──────┬───────┘
  ┌──────▼───────┐
  │ 3. IDENTITY  │  generate keypair, wrap at rest, display fingerprint
  └──────┬───────┘
  ┌──────▼───────┐
  │ 4. CONFIGURE │  role, addressing, loopback-bound endpoints, limits, policy
  └──────┬───────┘
  ┌──────▼───────┐
  │ 5. SERVICE   │  install service, unprivileged account, restart policy
  └──────┬───────┘
  ┌──────▼───────┐
  │ 6. HEALTH    │  local self-check before contacting anyone
  └──────┬───────┘
  ┌──────▼───────┐
  │ 7. REGISTER  │  submit to authority set
  └──────┬───────┘
  ┌──────▼───────┐
  │ 8. AWAIT     │  poll lifecycle state, display progress and criteria
  └──────┬───────┘
  ┌──────▼───────┐
  │ 9. STATUS    │  operational dashboard, next actions
  └──────────────┘
```

Every step is idempotent and resumable. A failure at step *n* re-runs from *n*, never from zero.

---

## 4. Registration data

Collected at step 7. Each field has a stated purpose — operators are told why, not merely asked.

| Field | Required | Purpose |
|---|---|---|
| **Node role** | Yes | Determines eligibility and exposure |
| **Server name** | Yes | Operator-facing label |
| **Hostname** | Yes | Reachability |
| **Public IP** | Yes | Reachability; /16 diversity constraint |
| **Country** | Yes | Jurisdictional diversity |
| **Region** | Yes | Geographic diversity |
| **ASN** | Optional | AS-level diversity — the realistic large-scale adversary is a network operator |
| **CPU** | Yes | Capacity weighting |
| **RAM** | Yes | Capacity; replay state headroom |
| **Storage** | Yes | Capacity |
| **Network bandwidth** | Yes | **Capacity weighting — the Sybil economic barrier** |
| **Public key** | Yes | Identity. Public half only |
| **Operator email** | Yes | Contact; **abuse routing for exits** |
| **Operating system** | Yes | Support and upgrade targeting |
| **Time synchronisation status** | Yes | Epoch validity precondition |

**Never collected:** private key material, traffic data, client information, logs.

**Declared attributes are load-bearing.** Country, ASN, and operator identity feed path diversity. A
false declaration silently defeats a protection users rely on, and the installer says so at the point of
entry rather than in a policy document.

---

## 5. Step detail

### Step 0 — Consent

Before anything is collected or installed:

- Role explained in terms of what the operator will see and be exposed to
- **Exit role:** explicit warning that abuse complaints will occur and providers terminate accounts
- **Authority role:** explicit statement of the independence requirement
- Honest statement that the network is currently too small to provide anonymity (T9)
- Statement that a breaking upgrade excludes operators who do not act

The operator proceeds only after acknowledgement.

### Step 1 — Detect

| Check | Failure handling |
|---|---|
| OS and architecture supported | Abort with supported list |
| CPU, RAM, storage above minimum | Warn below recommended; abort below minimum |
| Protocol port reachable from outside | **Warn, do not abort** — may be a firewall the operator can fix |
| **Time synchronisation active and accurate** | **Abort.** Offer to configure. Drift causes rejection of valid traffic |
| Loopback available for health endpoints | Abort |
| Existing installation | Offer upgrade path, never silent overwrite |

### Step 2 — Acquire

Download → verify signature against the release trust root → verify checksum → stage.

**A binary that fails verification is deleted, not quarantined.** The installer does not offer to
proceed anyway.

### Step 3 — Identity

Generated locally (INST-C2). Wrapped at rest (INST-C3). Fingerprint displayed for the operator's records.

Explicit warnings:
- Provider snapshots capture keys
- Backups must be encrypted
- Identity is durable; compromise means revoke-and-replace, never restore

### Step 4 — Configure

| Setting | Default | Overridable |
|---|---|---|
| Protocol bind | All interfaces | Yes |
| **Health / metrics bind** | **Loopback only** | **No** (INST-C1) |
| Time sync | Required | No |
| Key wrapping | Enabled | No |
| Log level | `INFO` | To `WARN`/`ERROR` only — **not to `DEBUG`** on production |
| Memory limit | Role-appropriate | Yes |
| Exit policy | Default | Yes, declared |

Three settings are deliberately not overridable. Each corresponds to an invariant; making them
configurable would make non-conformance reachable through a flag.

### Step 5 — Service

Unprivileged dedicated account · restart with backoff · memory limit · no shell access to the account ·
logs to the configured destination with retention applied.

### Step 6 — Health

Local self-check **before** contacting the authority set:

- [ ] Process starts and remains running
- [ ] Protocol port bound
- [ ] Health endpoints bound to loopback **and unreachable externally**
- [ ] Clock within tolerance
- [ ] Identity loadable from wrapped storage
- [ ] Version at or above the floor
- [ ] Unauthenticated probe receives no distinguishable response

**Any failure blocks registration.** Registering a node that fails its own health check wastes the
authority workflow and the operator's time.

### Step 7 — Register

Submit §4 data with a proof of key possession. The authority set acknowledges receipt and returns a
tracking reference.

### Step 8 — Await approval

Progress display, not a spinner:

```
  Registration            ✓ accepted
  Pending Validation      ✓ complete
  Configuration Verified  ✓ complete
  Health Verified         ✓ complete
  Probation               ◐ in progress — 6 of 9 criteria met
      P-1 Availability          ✓
      P-2 Clock accuracy        ✓
      P-3 Version currency      ✓
      P-4 Rejection behaviour   ✓
      P-5 Bounded replay state  ✓
      P-6 No linkage state      ✓
      P-7 Endpoint exposure     ✗  metrics reachable externally — see remediation
      P-8 Egress conformance    ◐  observation continuing
      P-9 Declared accuracy     ◐  observation continuing
  Production Approval     — pending
```

**Failed criteria carry remediation guidance.** The operator is told what to fix, not merely that
something is wrong. **No estimated completion time is shown** — promotion is criteria-based (§6), and a
countdown would imply otherwise.

### Step 9 — Status

Node state · criteria status · health summary · version and floor · next scheduled action · support
routes.

---

## 6. Authority workflow

```
  Registration ──► Pending Validation ──► Configuration Verification
                                                     │
                          ┌──────────────────────────┘
                          ▼
                 Health Verification ──► Probation ──► Production Approval
                          │                  │
                          └──── fail ────────┴──── remediation, re-verify
```

| Stage | Automated | Decides |
|---|---|---|
| Registration | Yes | Submission well-formed; key possession proven |
| Pending Validation | Yes | Queued for verification |
| Configuration Verification | Yes | Declared attributes match observed reality |
| Health Verification | Yes | Health criteria met from the authority's vantage |
| Probation | Yes | Limited traffic; the nine criteria measured continuously |
| Production Approval | **Automatic on criteria** | All nine criteria sustained |

### 6.1 Promotion is measurable, never time-based

Promotion occurs when all nine criteria (`NODE_OPERATOR_GUIDE.md` §7) hold across a sustained observation
window. Not after a fixed period.

**Why.** A duration-based gate promotes any node that waits. It measures patience, not conformance. Two
of the criteria — bounded replay state (P-5) and absence of linkage state (P-6) — are direct
conformance checks against ratified invariants, and a node failing them should never be promoted
regardless of how long it has been running.

The observation window exists to establish that criteria hold *sustainably*, not to impose delay.

### 6.2 Regression

A production node failing a criterion returns to Probation, ceases to be selected for new paths, and
honours existing traffic until epoch material expires. The operator is notified with the failing
criterion and remediation guidance.

---

## 7. Failure handling

| Failure | Behaviour |
|---|---|
| Prerequisite unmet | Abort with the specific unmet item and how to fix it |
| Signature verification fails | Abort; delete artefact. **No override** |
| Time sync unavailable | Abort; offer configuration |
| Port unreachable | Warn; continue; flag for verification |
| Identity generation fails | Abort; no partial identity persisted |
| Health self-check fails | Block registration; report the specific check |
| Registration rejected | Display reason and remediation; allow resubmission |
| Criterion fails in probation | Display criterion and remediation; observation continues |
| Network unreachable during any step | Resume from that step; no rollback of completed steps |

**The installer never offers to proceed past a verification failure.** An override flag for signature
verification or endpoint binding would make non-conformance a one-flag operation.

---

## 8. Installer conformance tests

| ID | Test | Verifies |
|---|---|---|
| **INST-T01** | Complete install; probe health endpoints from off-host | INST-C1 — unreachable |
| **INST-T02** | Inspect disk for plaintext key material | INST-C3 — none |
| **INST-T03** | Present a tampered binary | INST-C4 — abort, no override path |
| **INST-T04** | Install with clock outside tolerance | INST-C5 — abort |
| **INST-T05** | Attempt to configure `DEBUG` logging on a production role | Blocked |
| **INST-T06** | Attempt to bind health endpoints externally via flag or config | No such option exists |
| **INST-T07** | Interrupt at each step; resume | Idempotent, resumable |
| **INST-T08** | Register a node failing a probation criterion | Not promoted; criterion reported |
| **INST-T09** | Verify no private key material is transmitted at any step | INST-C2 |
| **INST-T10** | Exit role install without acknowledging the risk statement | Cannot proceed |

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-31 | Operations Engineering | Initial specification. |
