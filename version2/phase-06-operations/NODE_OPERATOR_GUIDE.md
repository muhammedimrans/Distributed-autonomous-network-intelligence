# Node Operator Guide

**Document type:** Operational engineering
**Version:** 1.0 · **Date:** 2026-07-31
**Audience:** Volunteer and institutional node operators
**Architecture baseline:** Zero Protocol **V1.0**

---

## 1. Before you begin

### 1.1 What you are agreeing to

| Role | What it means for you |
|---|---|
| **Mix / Relay** | Lowest exposure. You forward traffic and learn neither endpoint |
| **Guard** | You see the network addresses of users. You do not see where they go |
| **Exit** | **You will receive abuse complaints.** Traffic reaches the public internet from your address. This is the highest-risk role and the reason exits are scarce |
| **Authority** | You attest network membership. You must be independent of other authorities in jurisdiction, ownership, and infrastructure |

### 1.2 Honest statements

These are stated plainly because operators are entitled to them.

- **The network is currently too small to provide anonymity.** `THREAT_MODEL.md` T9 records this. Your
  node helps change that; it does not mean the property exists today.
- **Exit operation carries real legal and commercial risk.** Providers terminate accounts over abuse
  complaints. The egress policy reduces complaint volume; it does not eliminate it.
- **Policy is enforced where we say it is enforced.** A prior version enforced egress policy on one
  datapath and not another. That defect is tracked and its remediation is a release gate. If you are
  told a rule is enforced, it is enforced at a single point that every path traverses.
- **A breaking upgrade excludes operators who do not act.** There is no version negotiation by design.

---

## 2. Installation

Two supported paths, both described in `OPERATOR_INSTALLER_SPECIFICATION.md`:

```
npx @zeroprotocol/setup        # bootstrap without a prior install
zpctl setup                    # once the control tool is present
```

The installer detects prerequisites, obtains verified binaries, generates identity, writes
configuration, configures the service, runs health checks, registers with the authority set, and reports
status while you await approval.

**Do not hand-assemble a node for production.** The installer encodes constraints — loopback-bound
health endpoints, wrapped key storage, time sync verification — that are easy to miss and consequential.

---

## 3. Identity generation

Your node identity is its **durable** name. Reputation, attestation, and selection eligibility attach to
it.

| Property | Requirement |
|---|---|
| Generation | On your host, by the installer. Never supplied to you |
| Storage | Wrapped at rest. Never plaintext on disk |
| Backup | Encrypted only. **A provider snapshot captures your keys** |
| Reuse | **Never** reuse a development identity on the real network |
| Rotation | Identity is durable. Packet-processing key material rotates by epoch automatically |
| Compromise | Revoke, retire, generate new. **Identity is never restored** |

---

## 4. Configuration

| Setting | Notes |
|---|---|
| Role | One role. Changing role requires re-registration |
| Protocol address and port | Publicly reachable |
| **Health / metrics endpoints** | **Loopback only.** Publicly reachable health endpoints identify your node to a censor in one request |
| Time synchronisation | **Mandatory.** Drift beyond epoch tolerance causes rejection of valid traffic |
| Resource limits | Memory bounded |
| Exit policy (exits only) | Default policy; deviations must be declared |
| Operator declaration | Your identifier for diversity accounting — **must be truthful** |

**Truthfulness of the operator field matters.** Path diversity prevents two positions in one path sharing
an operator. A false declaration silently defeats a protection users depend on.

---

## 5. Authority registration

You submit; the authority set decides. Data collected is listed in
`OPERATOR_INSTALLER_SPECIFICATION.md` §4.

**Why declared attributes matter:** jurisdiction, ASN, and operator identity feed the diversity
constraints that keep two positions in one path from sharing a failure domain.

---

## 6. Validation

| Stage | What happens | You do |
|---|---|---|
| **Pending Validation** | Registration queued | Wait; keep the node running |
| **Configuration Verification** | Declared attributes checked against observed reality | Correct any mismatch |
| **Health Verification** | Reachability, clock, version, endpoint exposure checked | Fix failures |

Verification is automated and repeatable. A failure is a defect report, not a rejection — fix and it
re-runs.

---

## 7. Probation and promotion

Your node serves limited traffic under observation.

### Promotion criteria — measurable, not time-based

Promotion occurs when **all** criteria hold over a sustained observation window. A node meeting them
quickly is promoted quickly; a node never meeting them is never promoted.

| # | Criterion | Measure | Why |
|---|---|---|---|
| **P-1** | Availability | Reachable across the window without unexplained interruption | Unreliable nodes degrade paths |
| **P-2** | Clock accuracy | Offset within epoch tolerance throughout | Drift causes rejection of valid traffic |
| **P-3** | Version currency | At or above the version floor | No negotiation exists |
| **P-4** | Correct rejection behaviour | Unauthenticated probes receive no distinguishable response | INV-AUTH-05 |
| **P-5** | Bounded replay state | `replay_state_bytes` does not scale with session count | INV-TIME-02 |
| **P-6** | No linkage state | Inspection shows no predecessor→successor association | INV-ROUTE-02 |
| **P-7** | Endpoint exposure | Health and metrics unreachable from off-host | Anti-probing |
| **P-8** | Egress conformance (exits) | Blocked destinations rejected on **every** path | INV-EXIT-01 |
| **P-9** | Declared attributes accurate | Observed matches declared | Diversity integrity |

**No fixed probation period exists.** A duration-based gate would promote a node that satisfied the clock
merely by waiting.

---

## 8. Health monitoring

| Signal | Healthy | Act when |
|---|---|---|
| Clock offset | Within epoch tolerance | Approaching tolerance — do not wait for breach |
| Membership freshness | Version advancing | Stale past expected refresh |
| Epoch currency | Current | Rejections rising |
| `replay_state_bytes` | Stable, session-independent | Growing with sessions — **conformance escalation** |
| Discard rate | Stable | Sustained rise |
| Queue depth | Below capacity | Sustained saturation |
| Node state | PRODUCTION | Regression to PROBATION |

**Escalation rule.** A conformance signal (`replay_state_bytes` growth, linkage state appearing) is an
**engineering escalation**, not an operational fix. Do not work around it — the workaround would be an
architectural change made in production.

---

## 9. Upgrades

### Non-breaking (rolling)
Verify signature → enter WITHDRAWING → drain in-flight → replace binary → restart → health verification →
PRODUCTION.

### Breaking (coordinated)
Announcement → readiness confirmation → cutover window → version floor raised → conformance verification.

**You must act within the window.** No version negotiation exists; a node below the floor is rejected.
This is the accepted cost of having no downgrade surface, and it is stated at registration.

---

## 10. Revocation

Removal by authority threshold. Grounds are exactly three (ADR-019 §Decision 4):

1. Loss of independence (authorities)
2. Failure to sign within a defined period (authorities)
3. Signing membership diverging from the set without explanation (authorities)

For relay-role nodes: sustained failure of promotion criteria, confirmed misbehaviour, or operator
request.

**If you suspect key compromise:** request revocation immediately, retire the node, destroy key material,
generate a new identity, re-register. Do not attempt to continue on a suspect identity.

## 11. Retirement

| Step | Action |
|---|---|
| 1 | Notify the authority set |
| 2 | Enter WITHDRAWING — honour in-flight traffic; accept no new paths |
| 3 | Wait for epoch material to expire |
| 4 | Confirm removal from membership |
| 5 | Destroy key material |
| 6 | Destroy backups and provider snapshots containing key material |

**Step 6 is the one operators skip.** A snapshot containing a retired identity's keys is a live private
key with no node behind it.

---

## 12. Getting help

| Situation | Route |
|---|---|
| Installation or configuration | Operator support |
| Abuse complaint (exits) | Operator support — templates provided |
| Suspected compromise | **Security contact — immediately** |
| Conformance signal | Engineering escalation |
| Disagreement with a revocation | Authority set |

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-31 | Operations Engineering | Initial guide. |
