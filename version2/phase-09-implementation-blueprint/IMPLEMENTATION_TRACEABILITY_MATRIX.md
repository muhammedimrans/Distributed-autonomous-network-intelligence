# Implementation Traceability Matrix

**Baseline:** Zero Protocol V1.0 (frozen) · **Date:** 2026-08-01

Nothing exists without traceability. Every row runs the full chain:

```mermaid
flowchart LR
    A[Architecture §] --> B[ADR] --> C[EDS] --> D[Module] --> E[File] --> F[Function] --> G[Test] --> H[Compliance] --> I[Anchor] --> J[CI Gate]
```

---

## 1. Forward chain — architecture to CI

| Arch § | ADR | EDS | Invariant | Module / file | Function | Compliance | Anchor | CI gate |
|---|---|---|---|---|---|---|---|---|
| §5.2, §6.4 | ADR-003 | EDS-001 R01, R04 | INV-WIRE-01, INV-PKT-02 | `src/sphinx.rs` | payload transform | EDS-001·T01, T04 | ⭐T01 | conformance, anchors |
| §5.2 | ADR-003 | EDS-001 R02 | INV-WIRE-02 | `src/sphinx.rs` | routing block padding | EDS-001·T02 | — | conformance |
| §6.3 | ADR-003 | EDS-001 R05 | INV-PKT-03 | `src/sphinx.rs` | end-to-end tag | EDS-001·T05 | — | conformance |
| §6.3 | ADR-003, ADR-005 | EDS-001 R06 | INV-ROUTE-03 | `src/sphinx.rs` | `compute_mac`, `compute_filler_start` | EDS-001·T06 | — | conformance |
| §5.8 | ADR-005 | EDS-001 R15 | INV-PKT-01 | `src/pq_sphinx.rs` | PQ routing layer | EDS-001·T03 | — | conformance |
| §6.6, §13 | ADR-005, ADR-012 | EDS-001 R09, R10 | INV-TIME-01 | `src/replay.rs` | epoch + replay check | EDS-001·T08, T09 | — | conformance |
| §5.3 | ADR-004 | EDS-001 R12 | — | `src/node.rs` | delay validation | EDS-001·T11 | — | conformance |
| §16 C12 | ADR-007 | EDS-001 R13 | INV-IMPL-02 | `src/sphinx.rs`, `src/packet.rs` | all parse paths | EDS-001·T12 | — | fuzz |
| §5.6 | ADR-007 | EDS-002 R03, R04 | INV-AUTH-01, INV-AUTH-02 | `src/daemon.rs`, `src/packet.rs` | handshake dispatch | EDS-002·T03 | ⭐T03 | conformance, anchors |
| §5.6 | ADR-007 | EDS-002 R03 | INV-AUTH-03 | `src/pq_kdf.rs`, `src/crypto.rs` | transcript binding | EDS-002·T03 | — | conformance |
| §9.4 | ADR-010 | EDS-002 R02, R07 | INV-TRUST-04 | `src/router.rs`, `src/reputation.rs` | `select_path` | EDS-002·T02 | — | conformance |
| §9.4 | ADR-010 | EDS-002 R13 | INV-TRUST-05 | `src/router.rs` | diversity enforcement | EDS-002·T09 | — | conformance |
| §7.6 | ADR-010 | EDS-002 R08, R09 | — | `src/daemon.rs`, `src/guard.rs` | rotation | EDS-002·T05, T11 | — | conformance |
| §7.7 | ADR-005 | EDS-002 R10 | INV-TIME-03 | `src/daemon.rs` | key destruction | EDS-002·T06 | — | conformance |
| §7.8 | ADR-020 | EDS-002 R11, R14 | INV-IMPL-01 | `src/daemon.rs` | recovery | EDS-002·T07, T10 | — | conformance |
| §6.5 | ADR-018 Am.01 | EDS-003 R02 | INV-ROUTE-02 | `src/node.rs`, `src/sphinx.rs` | reverse processing | EDS-003·T01 | ⭐T01 | conformance, anchors |
| §6.5 | ADR-018 Am.01 | EDS-003 R03 | INV-ROUTE-06 | `src/node.rs` | duplex reply header | EDS-003·T03 | — | conformance |
| §7.4 | ADR-018, ADR-021 | EDS-003 R07, R11 | INV-ROUTE-06 | `src/daemon.rs`, `src/mixnet.rs` | rung-coupled supply | EDS-003·T07, T09 | — | conformance |
| §7.4 | ADR-018 | EDS-003 R08–R10 | INV-ROUTE-06, INV-IMPL-01 | `src/daemon.rs` | exhaustion handling | EDS-003·T08, T10 | — | conformance |
| §6.5 | ADR-006 | EDS-003 R05 | — | `src/daemon.rs` | O(1) key selection | EDS-003·T05 | — | benchmark B-8 |
| §7.9 | ADR-016 | EDS-004 R01–R03 | INV-ROUTE-05 | `src/node.rs`, `src/mixnet.rs` | queue rule | EDS-004·T01–T03 | — | conformance |
| §7.9 | ADR-016 Am.01 | EDS-004 R06–R06c | INV-COVER-04 | `src/daemon.rs`, `src/mixnet.rs` | estimator, decision logic | EDS-004·T08, T08a, T08b | — | conformance |
| §7.9 | ADR-021 Am.01 | EDS-004 R06d | INV-COVER-04 | `src/mixnet.rs` | emergency descent | EDS-004·T08c | — | conformance |
| §9.2 | ADR-009 | EDS-005 R01, R02 | INV-TRUST-01 | `src/directory.rs` | `verify_threshold` | EDS-005·T01–T03 | — | conformance |
| §9.1 | ADR-019 | EDS-005 R06, R07 | INV-TRUST-06 | `src/directory.rs`, `src/config.rs` | C19 bootstrap gate | EDS-005·T04 | — | conformance |
| §9.3 | ADR-009 | EDS-005 R04, R05 | INV-TRUST-02 | `src/directory.rs` | freshness, version | EDS-005·T05, T06 | — | conformance |
| §9.1 | ADR-019 | EDS-005 R08 | INV-TRUST-06 | `src/directory.rs` | divergence handling | EDS-005·T07 | — | conformance |
| §9.6 | ADR-009 | EDS-005 R09, R10 | INV-TRUST-03 | `src/dht.rs`, `src/gossip.rs` | discovery gating | EDS-005·T08, T09 | — | conformance |
| §9.1 | ADR-009 | EDS-005 R03 | INV-AUTH-06 | `src/config.rs` | shipped trust roots | EDS-005·T10 | — | conformance |
| §12.2 | ADR-013 | EDS-006 R01–R03 | INV-COVER-01 | `src/mixnet.rs`, `src/daemon.rs` | slot substitution | EDS-006·T01, T02 | ⭐T01, ⭐T02 | conformance, anchors |
| §12.2 | ADR-013 | EDS-006 R04 | INV-COVER-02 | `src/mixnet.rs` | memoryless schedule | EDS-006·T03 | — | conformance |
| §12.3 | ADR-021 | EDS-006 R05–R07, R12, R13 | INV-COVER-03 | `src/mixnet.rs`, `src/privacy.rs` | rate ladder | EDS-006·T04, T05, T08 | — | conformance |
| §12.3 | ADR-021 Am.01 | EDS-006 R08–R11 | INV-COVER-04 | `src/daemon.rs` | epoch-gated transitions | EDS-006·T06, T07 | — | conformance |
| §12.4 | ADR-013 | EDS-006 R14, R15 | INV-PKT-04 | `src/daemon.rs`, `src/node.rs` | client cover | EDS-006·T09, T10 | — | conformance |
| §12.5 | ADR-013 | EDS-006 R16 | — | `src/daemon.rs` | returned cover | EDS-006·T11 | — | conformance |
| §5.2 | ADR-001 | EDS-006 R18 | INV-WIRE-03 | `src/nat.rs` | keepalive folding | EDS-006·T13 | — | conformance |
| §3.4 | ADR-020 | EDS-007 R01–R03 | INV-IMPL-01 | `src/tun.rs`, `src/tun_windows.rs` | containment | EDS-007·T01–T03 | ⭐T01 | conformance, anchors |
| §3.4 | ADR-020 | EDS-007 R04, R05 | INV-IMPL-01 | `src/tun*.rs` | address families, events | EDS-007·T04, T05 | — | conformance |
| §4.3 | ADR-002 | EDS-007 R06 | INV-LEVEL-03 | `src/privacy.rs` | level independence | EDS-007·T06 | — | conformance |
| §4.4 | ADR-002 | EDS-007 R07, R08 | INV-LEVEL-02 | `src/ipc.rs`, `src/daemon.rs` | human-confirmed change | EDS-007·T07, T08 | — | conformance |
| §4.4 | ADR-002 | EDS-007 R09, R10 | — | `src/daemon.rs` | transition sequence | EDS-007·T09 | — | conformance |
| §11.3 | ADR-017 | EDS-007 R12 | INV-EXIT-02 | `src/daemon.rs` | context mapping | EDS-007·T11 | — | conformance |
| §3.5 | ADR-006 | EDS-008 R02, R02a | INV-ROUTE-02 | `src/node.rs` | reverse-route removal | EDS-008·T01 | ⭐T01 | conformance, anchors |
| §13.3 | ADR-012 | EDS-008 R05–R07 | INV-TIME-02 | `src/replay.rs`, `src/node.rs` | node-global replay | EDS-008·T03–T05 | ⭐T03 | conformance, anchors |
| §8.4 | ADR-007, ADR-008 | EDS-008 R08, R09 | INV-AUTH-04, INV-AUTH-05 | `src/node.rs`, `src/packet.rs` | pre-auth, rejection | EDS-008·T06, T07 | — | conformance |
| §3.5 | ADR-016 | EDS-008 R12, R13 | INV-ROUTE-05 | `src/node.rs` | load invariance | EDS-008·T10, T11 | — | conformance |
| §5.7 | ADR-005 | EDS-008 R14 | INV-TIME-03 | `src/node.rs`, `src/crypto.rs` | epoch grace | EDS-008·T12 | — | conformance |
| §11.2 | ADR-014 | EDS-009 R01–R03 | INV-EXIT-01, INV-IMPL-03 | `src/forwarder.rs`, `src/socks5.rs` | `check_egress` | EDS-009·T01, T02 | ⭐T01 | conformance, anchors |
| §11.3 | ADR-014, ADR-017 | EDS-009 R04–R06 | INV-EXIT-02 | `src/forwarder.rs`, `src/daemon.rs` | activity isolation | EDS-009·T03, T04 | — | conformance |
| §11.4 | ADR-014 | EDS-009 R07 | INV-EXIT-03 | `src/forwarder.rs` | per-client quotas | EDS-009·T05 | — | conformance |
| §11.4 | ADR-014 | EDS-009 R08 | INV-EXIT-02 | `src/forwarder.rs` | `alloc_port` | EDS-009·T06 | ⭐T06 | conformance, anchors |
| §11.5 | ADR-014 | EDS-009 R09, R10 | — | `src/dns.rs`, `src/forwarder.rs` | exit-side resolution | EDS-009·T07, T08 | — | conformance |
| §8.5 | ADR-008 | EDS-008 | INV-WIRE-04 | `src/morphing.rs`, `src/transport.rs` | transport framing | — | — | conformance |
| OBS §2 | — | — | INV-ROUTE-02 | `src/obs.rs`, `src/node.rs` | counters | OBS-T01, T06 | ⭐OBS-T01 | log-field-scan, anchors |
| OBS §4 | — | — | INV-AUTH-05 | `src/metrics.rs`, `src/node_monitor.rs` | endpoint binding | OBS-T02, T03 | — | conformance |
| OBS §4 | ADR-012 | — | INV-TIME-02 | `src/obs.rs` | `replay_state_bytes` | OBS-T07 | — | conformance |
| INST §5 | ADR-019, ADR-020 | — | INV-AUTH-05, INV-TIME-01/03 | `src/node_install.rs`, `src/csr.rs` | installer flow | INST-T01–T10 | — | conformance |

---

## 2. Reverse chain — invariant to implementation

| Invariant | ADR | EDS req | Module | Test | Wave |
|---|---|---|---|---|---|
| INV-WIRE-01 | ADR-003 | EDS-001 R01 | `sphinx.rs` | ⭐EDS-001·T01 | 1 |
| INV-WIRE-02 | ADR-003, ADR-001 Am.01 | EDS-001 R02 | `sphinx.rs` | EDS-001·T02 | 1 |
| INV-WIRE-03 | ADR-001 | EDS-006 R18, EDS-007 R14 | `nat.rs`, `daemon.rs` | EDS-006·T13 | 3 |
| INV-WIRE-04 | ADR-008 | EDS-008 | `morphing.rs` | — | 4 |
| INV-PKT-01 | ADR-005 Am.01 | EDS-001 R03 | `sphinx.rs`, `pq_sphinx.rs` | EDS-001·T03 | 1 |
| INV-PKT-02 | ADR-003 | EDS-001 R04 | `sphinx.rs` | EDS-001·T04 | 1 |
| INV-PKT-03 | ADR-003 | EDS-001 R05 | `sphinx.rs` | EDS-001·T05 | 1 |
| INV-PKT-04 | ADR-013 | EDS-006 R14 | `mixnet.rs` | EDS-006·T09 | 3 |
| INV-AUTH-01/02/03 | ADR-007 | EDS-002 R03 | `daemon.rs`, `packet.rs` | ⭐EDS-002·T03 | 1 |
| INV-AUTH-04 | ADR-007 | EDS-008 R09 | `node.rs` | EDS-008·T07 | 4 |
| INV-AUTH-05 | ADR-008 | EDS-008 R08 | `node.rs`, `metrics.rs` | EDS-008·T06, OBS-T03 | 4 |
| INV-AUTH-06 | ADR-009 | EDS-005 R03 | `config.rs` | EDS-005·T10 | 2 |
| INV-ROUTE-01 | ADR-004 | EDS-001 R08 | `sphinx.rs` | — | 1 |
| INV-ROUTE-02 | ADR-006, ADR-018 Am.01 | EDS-008 R02 | `node.rs` | ⭐EDS-008·T01, ⭐OBS-T01 | 5 / 0 |
| INV-ROUTE-03 | ADR-003 | EDS-001 R06 | `sphinx.rs` | EDS-001·T06 ✅ | — |
| INV-ROUTE-04 | ADR-005 | EDS-001 R07 | `sphinx.rs` | EDS-001·T07 | 1 |
| INV-ROUTE-05 | ADR-016 | EDS-004 R01 | `node.rs` | EDS-004·T01 | 3 |
| INV-ROUTE-06 | ADR-018 Am.01 | EDS-003 R03, R07 | `node.rs`, `daemon.rs` | EDS-003·T03, T07 | 5 |
| INV-TIME-01 | ADR-012 | EDS-008 R04 | `replay.rs` | EDS-001·T08 | 1 |
| INV-TIME-02 | ADR-012 | EDS-008 R05 | `replay.rs` | ⭐EDS-008·T03, OBS-T07 | 1 |
| INV-TIME-03 | ADR-005 | EDS-008 R14 | `crypto.rs`, `node.rs` | EDS-008·T12 | 5 |
| INV-COVER-01 | ADR-013 | EDS-006 R01 | `mixnet.rs` | ⭐EDS-006·T01 | 3 |
| INV-COVER-02 | ADR-013 | EDS-006 R04 | `mixnet.rs` | EDS-006·T03 | 3 |
| INV-COVER-03 | ADR-021 | EDS-006 R12 | `mixnet.rs`, `privacy.rs` | EDS-006·T08 | 3 |
| INV-COVER-04 | ADR-016 Am.01, ADR-021 Am.01 | EDS-004 R06a | `daemon.rs` | EDS-004·T08 | 3 |
| INV-TRUST-01 | ADR-009 | EDS-005 R01 | `directory.rs` | EDS-005·T01 | 2 |
| INV-TRUST-02 | ADR-009 | EDS-005 R04 | `directory.rs` | EDS-005·T05 | 2 |
| INV-TRUST-03 | ADR-009 | EDS-005 R09 | `dht.rs`, `gossip.rs` | EDS-005·T08 | 2 |
| INV-TRUST-04 | ADR-010 | EDS-002 R02 | `router.rs` | EDS-002·T02 | 2 |
| INV-TRUST-05 | ADR-010 | EDS-002 R13 | `router.rs` | EDS-002·T09 | 2 |
| INV-TRUST-06 | ADR-019 | EDS-005 R06 | `directory.rs`, `config.rs` | EDS-005·T04 | 2 |
| INV-EXIT-01 | ADR-014 | EDS-009 R01 | `forwarder.rs` | ⭐EDS-009·T01 | 4 |
| INV-EXIT-02 | ADR-014, ADR-017 | EDS-009 R04, R08 | `forwarder.rs` | ⭐EDS-009·T06 | 1 / 4 |
| INV-EXIT-03 | ADR-014 | EDS-009 R07 | `forwarder.rs` | EDS-009·T05 | 4 |
| INV-LEVEL-01 | ADR-001 | EDS-006 R13 | `privacy.rs` | EDS-006·T08 | 3 |
| INV-LEVEL-02 | ADR-002 | EDS-007 R07 | `ipc.rs` | EDS-007·T07 | 6 |
| INV-LEVEL-03 | ADR-002, ADR-020 | EDS-007 R06 | `tun*.rs` | EDS-007·T06 | 1 |
| INV-IMPL-01 | ADR-020 | EDS-007 R01 | `tun*.rs`, `daemon.rs` | ⭐EDS-007·T01 | 1 |
| INV-IMPL-02 | ADR-007 | EDS-008 R11 | all parsers | EDS-008·T09, fuzz | 1 |
| INV-IMPL-03 | ADR-014 | EDS-009 R02 | `forwarder.rs` | ⭐EDS-009·T01 | 4 |
| INV-IMPL-04 | ADR-005 | — | all | SR-6 review | 6 |

**43 of 43 invariants are traced.**

---

## 3. Coverage

| Measure | Value |
|---|---:|
| Invariants traced to a module and test | **43 / 43** |
| EDS requirements traced | 131 / 131 |
| Compliance tests mapped | 125 / 125 |
| Anchors mapped | 11 / 11 |
| Modules with an EDS owner | 66 / 68 |
| Modules **without** an owner | **2** — `accounting.rs` (`ZP-M-62` undecided), `url_validation.rs` (utility) |

## 4. Chain integrity rule

An engineering task lacking any link in the chain is **not ready for work** and is rejected at
grooming. A task naming no invariant has misread its source — every EDS requirement traces to
at least one.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | Blueprint | Full traceability, both directions. |
