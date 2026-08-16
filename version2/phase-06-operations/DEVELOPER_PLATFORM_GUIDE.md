# Developer Platform Guide

**Document type:** Operational engineering
**Version:** 1.0 · **Date:** 2026-07-31
**Architecture baseline:** Zero Protocol **V1.0** (frozen — read-only)

---

## 1. Principles

| # | Principle |
|---|---|
| **D-1** | The local environment runs a **conforming** configuration. A dev setup that only works with non-conforming settings is testing something other than the product |
| **D-2** | **Three authorities are mandatory** even locally. A conforming client refuses to bootstrap below the threshold (C19) |
| **D-3** | Client containment is active locally. Testing without it never exercises the fail-closed path |
| **D-4** | Local exit forwards to a local sink. **Never the public internet** |
| **D-5** | Identities are ephemeral and regenerated on reset. Never reuse a dev identity on a real network |
| **D-6** | Architecture documents are read-only. CI enforces this |

---

## 2. Local test network

**Minimum topology — 8 processes:**

```
  authority-1  authority-2  authority-3      ← threshold set (C19)
        └───────────┼───────────┘
                    ▼
  client ─► guard ─► relay ─► mix ─► exit ─► sink
```

**Bring-up order** (dependencies determine it):

| Step | Component | Ready when |
|---|---|---|
| 1 | Three authorities | Each signing; threshold reachable |
| 2 | Membership published | Version current, threshold-signed |
| 3 | Relay-role nodes | Registered, attested, epoch material current |
| 4 | Sink | Accepting connections |
| 5 | Client | Containment established, membership verified, paths built |

**A node is not usable because it is running.** It is usable when attested in threshold-signed
membership — discovery is not trust (INV-TRUST-03).

### 2.1 Local authority node

Runs the full authority function against a synthetic set.

| Aspect | Local approach |
|---|---|
| Count | **Three.** Not one |
| Keys | Ephemeral per environment |
| Independence | Simulated only — the real property is jurisdictional and cannot be tested locally |
| Divergence testing | Deliberately diverge one authority to verify fail-closed (INV-TRUST-06) |

**What local testing cannot establish:** authority independence. It is a governance property. Local
testing verifies the *mechanism*; only real operators verify the *property*.

### 2.2 Local guard, mix, relay, exit

| Node | Local specifics |
|---|---|
| **Guard** | Sees the client address — expected at this position |
| **Relay** | Statelessness is testable here: inspect state for peer associations (INV-ROUTE-02) |
| **Mix** | Applies sender-specified delay. Local latency is dominated by delay, not network |
| **Exit** | **Sink-only.** Verify the single egress enforcement point (INV-EXIT-01) and that no path bypasses it |

---

## 3. WSL development

Primary developer environment.

**Setup order**

| Step | Action |
|---|---|
| 1 | Toolchain and build dependencies |
| 2 | Local topology brought up per §2 |
| 3 | Compliance harness able to execute all 108 tests |
| 4 | Regression anchors present and **failing** — proving they detect the defects |
| 5 | Fuzzing corpus seeded |

**Known limitations**

| Limitation | Consequence |
|---|---|
| WSL networking differs from native | Containment conformance (EDS-007 R01–R05) **cannot** be established here. Native validation required |
| Clock shared with host | Epoch-drift scenarios need deliberate simulation |
| Single host | Diversity constraints (network, AS, operator) cannot be exercised realistically |

**Do not treat a green WSL run as conformance.** It is a fast feedback loop, not a verdict.

---

## 4. Rust development workflow

| Stage | Requirement |
|---|---|
| Before writing | Read the governing EDS section and the invariants it names. The EDS is the specification, not the issue text |
| While writing | No architectural decision. Ambiguity → escalate (`ENGINEERING_GOVERNANCE_GUIDE.md` §3) |
| Panic-freedom | Lints deny panicking constructs on network-reachable paths (INV-IMPL-02) |
| Key handling | Zeroise on drop; no plaintext key material persisted |
| Before PR | Format, lint, unit, integration, subsystem compliance tests, anchors |

**The traceability chain is a work input, not paperwork.** A task without a named invariant has misread
its source, and the code will be wrong in a way review may not catch.

---

## 5. Docker workflow

| Use | Approach |
|---|---|
| Multi-node topology | One container per node; compose file per scenario |
| Adversarial testing | Harness images implementing malicious peer behaviours (`TESTING_STRATEGY.md` §5) |
| Reproducibility | Pinned base images; **no identity keys baked in** |
| Time | Host clock shared; drift scenarios simulated explicitly |

**Prohibited:** committing an image containing node identity keys. That is publishing a private key.

---

## 6. Git workflow

| Branch | Purpose | Gates |
|---|---|---|
| Feature | One Story | Stages 1–3 |
| Integration | Assembled work | Stages 1–4, compliance verdict |
| Release | Release candidates | Stages 1–5, security sign-off |

**Commit discipline**

- Reference the Story and its requirement IDs.
- **Never touch a protected path.** `version2/adr/**`, `phase-02-*`, `phase-03-*/EDS-*.md`,
  `phase-04-freeze/**` are read-only; the CI architecture guard closes such PRs.
- Programme documents (`phase-05-*`, `phase-06-*`) are engineering-owned and change normally.

---

## 7. CI workflow

Five stages (`CICD_DESIGN.md`). What a developer sees per push:

| Stage | Typical failure | Fix |
|---|---|---|
| 1 Hygiene | Format, lint, dependency audit, **architecture guard** | Guard failure means a protected path was touched — revert it |
| 2 Correctness | Unit, integration, panic lints | — |
| 3 Conformance | Compliance tests, **anchors**, invariant coverage | An anchor regression blocks merge and cannot be waived |
| 4 Assurance | Fuzz, adversarial, statistical, benchmarks | Nightly and at phase gates |
| 5 Artefact | Reproducible build, signing | Release branches only |

---

## 8. Debug workflow

| Situation | Approach |
|---|---|
| Single-node behaviour | `DEBUG` with `op_id`, node-local, in-memory ring buffer |
| Client-side path behaviour | Full client diagnostics — the client legitimately knows its own path |
| **Cross-hop behaviour** | **Reproduce in the local test network.** Cross-node tracing does not exist in production (`OBSERVABILITY_AND_DIAGNOSTICS_PLAN.md` §5) |
| Production symptom | Aggregate metrics only; reproduce locally |
| Statistical property | Statistical test with recorded sample size and confidence bounds |

**Why cross-node tracing is unavailable.** A trace spanning hops records which inbound packet became
which outbound packet — the association INV-ROUTE-02 forbids. The local test network exists precisely so
that this capability is available where no real user traffic is at risk.

**Anti-patterns**

- Adding a cross-hop identifier "temporarily" for debugging
- Enabling `DEBUG` on a production node carrying real traffic
- Logging a peer address alongside another peer address
- Weakening a compliance test to make a local run pass

---

## 9. Environment reset

Full reset destroys all identities and state. Do this whenever the topology has been in an unclear
state — a partially-migrated local network produces failures that resemble protocol defects and are not.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-31 | Developer Platform | Initial guide. |
