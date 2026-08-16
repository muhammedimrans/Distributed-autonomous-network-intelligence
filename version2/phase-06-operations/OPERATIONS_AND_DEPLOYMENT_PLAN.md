# Operations and Deployment Plan

**Document type:** Operational engineering
**Version:** 1.0 · **Date:** 2026-07-31
**Architecture baseline:** Zero Protocol **V1.0** (frozen — read-only)
**Scope:** How nodes are deployed, operated, upgraded, and retired. **No protocol behaviour is defined
here.**

---

## 1. Architectural constraints on operations

Operations inherits constraints from the frozen architecture. These are not negotiable by operational
convenience.

| # | Constraint | Source |
|---|---|---|
| **OPS-C1** | A relay MUST NOT retain state associating an inbound peer with an outbound peer. **This includes operational state** — no log, metric, or trace may reconstruct that association | INV-ROUTE-02 |
| **OPS-C2** | Permitted operational state is limited to that which cannot link input to output: replay caches, replay tags, sequence windows, metrics, rate counters | INV-ROUTE-02, ADR-018 Am.01 |
| **OPS-C3** | A node MUST NOT respond distinguishably to an unauthenticated approach. **Health endpoints MUST NOT be reachable from the protocol port or the public internet** | INV-AUTH-05 |
| **OPS-C4** | Node behaviour observable in traffic MUST NOT vary with load | ADR-016, INV-ROUTE-05 |
| **OPS-C5** | Clients MUST hold ≥3 distinct authority trust roots and refuse to bootstrap below that threshold | INV-TRUST-06, C19 |
| **OPS-C6** | Discovery is not trust — a node reachable via discovery is not selectable until attested | INV-TRUST-03 |
| **OPS-C7** | Persisted operational data is a seizure liability. Granularity must be the minimum that supports operation | `ZP-M-63` |
| **OPS-C8** | Packet-processing key material rotates by epoch; only identity keys may be long-lived | INV-TIME-03 |

---

## 2. Node roles

| Role | Function | Knows | Exposure profile |
|---|---|---|---|
| **Guard / Entry** | First hop | Client network address | Sees who uses the network. Highest client-privacy exposure |
| **Mix** | Intermediate, applies sender-specified delay | Neither endpoint | Lowest exposure |
| **Relay** | Intermediate, forwards | Neither endpoint | Lowest exposure |
| **Exit** | Final hop to public internet | Destination and content | **Highest operator legal exposure.** Abuse complaints terminate exits |
| **Authority** | Attests membership; signs consensus | Network composition | Highest trust concentration. Requires jurisdictional independence |

**Role separation.** A node occupies one role per path. An operator MAY run several nodes, but two nodes
sharing an operator MUST NOT be selectable into the same path — enforced by the diversity constraints in
membership, which requires the operator field to be declared truthfully at registration.

---

## 3. Development topology

Purpose: exercise the full datapath without touching a real network.

```
   ┌──────────────────────────────────────────────────────────────┐
   │  Local test network (single host)                            │
   │                                                              │
   │   authority-1   authority-2   authority-3   ← synthetic set  │
   │        │             │             │          (C19 needs 3)  │
   │        └─────────────┼─────────────┘                         │
   │                      ▼                                       │
   │   client ──► guard ──► relay ──► mix ──► exit ──► sink       │
   │                                                              │
   │   All on loopback. No real internet egress.                  │
   └──────────────────────────────────────────────────────────────┘
```

**Three authorities are mandatory even locally.** A conforming client refuses to bootstrap below the
threshold, so a one-authority dev environment cannot run a conforming client. Developers who "just make
it work" with one authority are testing a non-conforming build.

**Minimum viable dev topology:** 3 authorities + guard + relay + mix + exit + client + sink = 8 processes.

## 4. Production topology

```
        ┌─────────────┐   ┌─────────────┐   ┌─────────────┐
        │ Authority 1 │   │ Authority 2 │   │ Authority 3 │   ← distinct operators,
        │ Jurisdiction│   │ Jurisdiction│   │ Jurisdiction│     owners, jurisdictions,
        │      A      │   │      B      │   │      C      │     infrastructure providers
        └──────┬──────┘   └──────┬──────┘   └──────┬──────┘
               └─────────────────┼─────────────────┘
                       threshold-signed membership
                                 ▼
   ┌──────────┐   ┌──────────┐   ┌──────────┐   ┌──────────┐
   │  Guards  │   │  Relays  │   │   Mixes  │   │  Exits   │
   │  (many)  │   │  (many)  │   │  (many)  │   │ (fewest) │
   └──────────┘   └──────────┘   └──────────┘   └──────────┘
```

**Diversity requirements** (from ADR-010 path diversity and ADR-019 authority independence):

| Dimension | Requirement |
|---|---|
| Authority jurisdiction | All three distinct. No two share a legal jurisdiction |
| Authority ownership | All three distinct beneficial owners |
| Authority infrastructure | All three distinct providers |
| Relay network (/16) | No two positions in a path share |
| Relay autonomous system | No two positions in a path share |
| Relay operator | No two positions in a path share |

**Scale precondition.** `THREAT_MODEL.md` T9 records that anonymity requires substantially more
independently-operated nodes than currently exist. Production topology is a target shape, not a claim
that the target is met.

---

## 5. Deployment targets

### 5.1 Local WSL

**Purpose:** primary developer environment. Full local test network on one host.

| Aspect | Approach |
|---|---|
| Processes | 8 (3 authorities, 4 relay-role nodes, 1 client) |
| Addressing | Loopback with distinct ports per node |
| Identity | Ephemeral, regenerated per environment reset |
| Egress | Blocked. Exit forwards to a local sink, never the internet |
| Persistence | Ephemeral; environment is disposable |
| Containment | **Client containment must be active even locally** — testing without it does not exercise the fail-closed path |

**Known constraint:** WSL networking differs from native; containment behaviour (EDS-007 R01–R05) must
also be validated on native platforms. WSL is not sufficient for containment conformance.

### 5.2 Docker

**Purpose:** reproducible multi-node topologies for integration and adversarial testing.

| Aspect | Approach |
|---|---|
| Composition | One container per node role; a compose topology per test scenario |
| Networking | Isolated bridge network per topology |
| Identity | Generated at container init, discarded on teardown |
| Time | **Host clock shared.** Epoch validation depends on clock agreement (INV-TIME-01) |
| Adversarial variants | Containers built from harness images implementing malicious behaviours |

**Constraint:** container images MUST NOT bake in identity keys. An image containing a node key is a
distributed private key.

### 5.3 VPS

**Purpose:** the realistic production deployment for volunteer operators.

| Aspect | Requirement |
|---|---|
| Isolation | Dedicated unprivileged service account; no shared-tenant key access |
| Key storage | Identity keys wrapped at rest; never in the image, backup, or snapshot in plaintext |
| Time sync | **Mandatory.** Clock drift beyond epoch tolerance causes valid traffic rejection |
| Firewall | Protocol port reachable; **health and metrics endpoints bound to loopback only** (OPS-C3) |
| Resource limits | Memory bounded; replay state must not scale with session count (INV-TIME-02) |
| Snapshots | Provider snapshots capture keys. Operators must be told this explicitly |

### 5.4 Cloud

**Purpose:** authority nodes and higher-capacity relays.

| Aspect | Requirement |
|---|---|
| Provider diversity | **Two authorities MUST NOT share a provider** (ADR-019) |
| Managed key services | Permitted for identity keys where the provider cannot extract them; the provider becomes part of the trust story and must be declared |
| Auto-scaling | **Prohibited for relays.** Node identity is the unit of trust; ephemeral instances create identity churn that degrades reputation continuity and diversity accounting |
| Metadata endpoints | Must remain unreachable from the exit datapath — the exit policy already blocks the metadata range; verify per provider |

---

## 6. Node lifecycle

```
  PROVISION ─► IDENTITY ─► CONFIGURE ─► REGISTER ─► PENDING ─► VERIFY ─► PROBATION ─► PRODUCTION
                                                                                          │
                                            ┌─────────────────────────────────────────────┤
                                            ▼                                             ▼
                                       WITHDRAWING ─────────────────────────────────► RETIRED
                                            ▲                                             ▲
                                            └──────────── REVOKED ────────────────────────┘
```

| Stage | Node state | Selectable | Exit condition |
|---|---|---|---|
| PROVISION | Host prepared | No | Prerequisites satisfied |
| IDENTITY | Keys generated, wrapped at rest | No | Identity established |
| CONFIGURE | Role, addressing, policy set | No | Configuration valid |
| REGISTER | Submitted to authorities | No | Registration accepted |
| PENDING | Awaiting validation | No | Configuration verified |
| VERIFY | Health verification running | No | Health criteria met |
| PROBATION | Serving limited traffic, monitored | **Limited** | Promotion criteria met (see `NODE_OPERATOR_GUIDE.md` §7) |
| PRODUCTION | Full participation | Yes | — |
| WITHDRAWING | Honouring in-flight only | No | Epoch material expired |
| REVOKED | Removed by authority threshold | No | — |
| RETIRED | Keys destroyed | No | — |

**Promotion is criteria-based, never time-based.** A node that meets the criteria in one day is promoted
in one day; a node that never meets them is never promoted.

---

## 7. Upgrade strategy

### 7.1 Non-breaking upgrades

Rolling. Nodes upgrade independently. No coordination required.

| Step | Action |
|---|---|
| 1 | Verify release signature against the real trust root |
| 2 | Enter WITHDRAWING; stop accepting new path construction |
| 3 | Drain — honour in-flight traffic until epoch material expires |
| 4 | Replace binary; restart |
| 5 | Health verification before returning to PRODUCTION |

**Replay state is not preserved across restart** and must not be (INV-TIME-01 bounds validity in time,
so a restart creates at most a bounded exposure that the epoch boundary closes).

### 7.2 Breaking upgrades

**Coordinated cutover. No version negotiation exists** (ADR-015) — a hard version floor is enforced and
peers below it are rejected.

| Step | Action |
|---|---|
| 1 | Announcement with a defined notice period |
| 2 | Operator readiness confirmation across the network |
| 3 | Cutover window; all nodes transition together |
| 4 | Version floor raised; below-floor peers rejected |
| 5 | Post-cutover conformance verification |

**Operators who do not act are excluded.** This is the accepted cost of having no downgrade surface. It
is stated plainly to operators at registration.

## 8. Rollback strategy

| Layer | Rollback | Notes |
|---|---|---|
| **Binary artefact** | Supported | Previous signed release; verify signature |
| **Configuration** | Supported | Versioned; previous known-good restored |
| **Node identity** | **Not rolled back** | Identity is durable. A compromised identity is revoked and replaced, never restored |
| **Protocol version** | **Never** | Lowering the version floor reintroduces the downgrade surface the architecture exists to remove |
| **Epoch key material** | **Never** | Rotation is forward-only; expired material is destroyed |

**Rollback across a breaking change is not available.** The migration philosophy (ADR-015) accepts this
explicitly: no fallback exists because a fallback is a downgrade path. Confidence comes from
pre-cutover verification, not from the ability to reverse.

---

## 9. Operational failure modes

| Failure | Symptom | Response |
|---|---|---|
| Clock drift beyond epoch tolerance | Valid traffic rejected; epoch validation failures rise | Alarm; correct time sync. **Not a protocol response** |
| Membership unobtainable | Node cannot verify its own attestation | Continue serving on current valid membership until expiry, then withdraw |
| Authority divergence | Below-threshold agreement | **Fail closed.** Do not select a majority view (INV-TRUST-06) |
| Replay memory growth | Memory rising with session count | **Conformance defect**, not a capacity issue — INV-TIME-02 requires independence |
| Queue at capacity | Discard rate rising | Stateless discard continues. **Do not shed delay or alter observable behaviour** (OPS-C4) |
| Exit abuse complaint | Provider notice | Verify policy enforcement; policy is enforced at one point (INV-EXIT-01) |
| Key material compromise suspected | — | Revoke identity via authority threshold; retire node; generate new identity |

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-31 | Operations Engineering | Initial plan. |
