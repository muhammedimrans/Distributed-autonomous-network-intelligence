# Phase 6 — Operational Engineering

**Status:** Active · **Version:** 1.0 · **Date:** 2026-07-31
**Architecture baseline:** Zero Protocol **V1.0** (frozen — read-only)

---

## Purpose

Operational engineering documentation for building, deploying, operating, monitoring, and maintaining
Zero Protocol. **Contains no architectural decisions and no protocol behaviour.**

## Documents

| # | Document | Covers |
|---|---|---|
| 1 | [`OPERATIONS_AND_DEPLOYMENT_PLAN.md`](OPERATIONS_AND_DEPLOYMENT_PLAN.md) | Topologies, node roles, WSL/Docker/VPS/cloud, lifecycle, upgrade, rollback |
| 2 | [`OBSERVABILITY_AND_DIAGNOSTICS_PLAN.md`](OBSERVABILITY_AND_DIAGNOSTICS_PLAN.md) | Logging, identifiers, metrics, tracing scope, dashboards, alerting, incident response |
| 3 | [`DEVELOPER_PLATFORM_GUIDE.md`](DEVELOPER_PLATFORM_GUIDE.md) | Local test network, WSL, Rust/Docker/Git/CI/debug workflows |
| 4 | [`NODE_OPERATOR_GUIDE.md`](NODE_OPERATOR_GUIDE.md) | Install, identity, registration, probation, promotion, upgrades, revocation, retirement |
| 5 | [`OPERATOR_INSTALLER_SPECIFICATION.md`](OPERATOR_INSTALLER_SPECIFICATION.md) | `zpctl setup` UX, registration data, authority workflow, promotion criteria |
| 6 | [`ENGINEERING_PROGRAMME_UPDATE.md`](ENGINEERING_PROGRAMME_UPDATE.md) | EPIC-13 registration, features, stories, DoD, CI, traceability |

---

## The design decision that shaped this package

Observability wants to correlate events across hops. **The protocol exists to prevent exactly that
correlation.**

A log line, metric label, or trace span carrying an identifier across a hop boundary reconstructs the
predecessor→successor association INV-ROUTE-02 forbids — in a persisted, searchable, seizable form. It
would be a linking oracle built by the operations team rather than by an adversary.

The package therefore adopts one rule:

> **Identifiers never cross a hop boundary.** Correlation is available within a node and within the
> client, and nowhere else.

Consequences, stated plainly:

- **Cross-node distributed tracing does not exist in production.** Cross-hop debugging is done by
  correlating aggregate symptoms and reproducing in the local test network.
- **Circuit and packet identifiers are client-local and in-process respectively.** Never logged above
  `DEBUG`, never persisted, never transmitted.
- **Health and metrics endpoints bind to loopback only.** A publicly reachable `/health` identifies a
  node to a censor in one request, defeating the anti-probing property the transport layer provides.

This makes some debugging harder. It is the intended trade, and it is the same property the protocol
gives users, applied to the telemetry that describes it.

---

## Other notable positions

**Three authorities are mandatory even locally.** A conforming client refuses to bootstrap below the
threshold (C19), so a single-authority development environment is testing a non-conforming build.

**Promotion is criteria-based, never time-based.** Nine measurable criteria, two of which are direct
conformance checks against ratified invariants. A duration gate would measure patience rather than
conformance.

**Three installer settings are not overridable** — loopback endpoint binding, key wrapping, and time-sync
requirement. Each corresponds to an invariant; a flag would make non-conformance a one-flag operation.

**Operator risk is stated before anything is collected.** Exit operators are told they will receive
abuse complaints; all operators are told the network is currently too small to provide anonymity, and
that a breaking upgrade excludes those who do not act.

---

## Programme impact

| Metric | Before | After |
|---|---|---:|
| Epics | 12 | **13** |
| Features | 67 | **77** |
| Complexity points | 71 | **92** |
| Compliance tests | 108 | **125** |
| Non-waivable anchors | 10 | **11** (OBS-T01 added) |
| Critical path | 37 pts | 37 pts (unchanged) |

EPIC-13 parallels the critical path but **gates release**, so it cannot be deferred to the end.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-31 | Operations Engineering | Initial Phase 6 package. |
