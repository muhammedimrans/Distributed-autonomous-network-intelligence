# Feature to Code Mapping

**Baseline:** Zero Protocol V1.0 (frozen) · **Date:** 2026-08-01

Every feature maps to its ADRs, EDS, modules, tests and CI gate. Wave assignment follows
`IMPLEMENTATION_WAVES.md`.

**Status legend:** ✅ present · ⚠️ partial · ❌ absent · ❓ not verified (audit gap, **not** an
implementation claim)

---

## F-01 Packet geometry — constant wire size

| | |
|---|---|
| **Purpose** | Wire length must reveal nothing about path position, path length or category |
| **ADRs** | ADR-003, ADR-005 Am.01 |
| **EDS** | EDS-001 R01, R02, R04 |
| **Invariants** | INV-WIRE-01, INV-WIRE-02, INV-PKT-02 |
| **Modules** | `sphinx.rs`, `pq_sphinx.rs`, `crypto.rs` |
| **Functions** | `build()`, `process()`, payload transform |
| **Compliance tests** | `EDS-001·T01` ⭐anchor, `T02`, `T04` |
| **Regression anchor** | **EDS-001·T01** — currently FAIL |
| **Benchmark** | B-3 per-packet CPU; B-5 overhead ratio |
| **CI gate** | `conformance`, `regression-anchors` |
| **Status** | ⚠️ per-hop AEAD expands payload (D-05) |
| **Wave** | 1 |

## F-02 Routing authentication including filler

| | |
|---|---|
| **Purpose** | No part of the routing block may be altered undetectably |
| **ADRs** | ADR-003, ADR-005 · **EDS** EDS-001 R06 · **Invariant** INV-ROUTE-03 |
| **Modules** | `sphinx.rs` — `compute_mac()`, `compute_filler_start()` |
| **Compliance test** | `EDS-001·T06` |
| **Status** | ✅ **VERIFIED CORRECT (RS-03).** Must not regress |
| **Wave** | — (guard only) |

## F-03 Single authenticated handshake

| | |
|---|---|
| **Purpose** | Path construction resistant to an active man-in-the-middle |
| **ADRs** | ADR-007, ADR-009 · **EDS** EDS-002 R03, R04 |
| **Invariants** | INV-AUTH-01, INV-AUTH-02, INV-AUTH-03 |
| **Modules** | `daemon.rs`, `packet.rs`, `pq_kdf.rs` |
| **Functions** | handshake dispatch; `use_auth` gate **to be deleted** |
| **Compliance test** | `EDS-002·T03` ⭐anchor |
| **Status** | ❌ `0x30` fallback reachable — D-04, 18 `use_auth` refs |
| **Wave** | 1 |

## F-04 Relay statelessness

| | |
|---|---|
| **Purpose** | A relay must not be a linking oracle for the traffic it carries |
| **ADRs** | ADR-006, ADR-018 Am.01 · **EDS** EDS-008 R02, R02a |
| **Invariant** | INV-ROUTE-02 |
| **Modules** | `node.rs` — reverse-route table **to be removed** |
| **Compliance test** | `EDS-008·T01` ⭐anchor |
| **Permitted state** | Replay caches, replay tags, sequence windows, metrics, rate counters |
| **Status** | ❌ 33 `sphinx_routes` refs — D-06 |
| **Wave** | 5 |

## F-05 Node-global replay detection

| | |
|---|---|
| **Purpose** | Detection memory must not scale with adversary-created sessions |
| **ADR** | ADR-012 · **EDS** EDS-008 R05–R07 · **Invariants** INV-TIME-01, INV-TIME-02 |
| **Modules** | `replay.rs`, `node.rs` |
| **Compliance tests** | `EDS-008·T03` ⭐anchor, `T04`, `T05` |
| **Benchmark** | B-4 — **a correctness gate expressed as a benchmark** |
| **Status** | ❌ per-session `ReplayWindow::new` — D-07 |
| **Wave** | 1 |

## F-06 Threshold authority trust

| | |
|---|---|
| **Purpose** | No single key or operator may determine a client's network view |
| **ADRs** | ADR-009, ADR-019 · **EDS** EDS-005 R01, R02, R06, R08 |
| **Invariants** | INV-TRUST-01, INV-TRUST-02, INV-TRUST-06 |
| **Modules** | `directory.rs`, `cert.rs`, `config.rs` |
| **Compliance tests** | `EDS-005·T01`…`T07` |
| **Status** | ⚠️ signed consensus ✅ (`ZP-C-42` **closed**); threshold + C19 ❌ (D-11) |
| **Wave** | 2 |

## F-07 Path selection integrity

| | |
|---|---|
| **Purpose** | Selection must not be steerable and must not fingerprint the client |
| **ADR** | ADR-010 · **EDS** EDS-002 R02, R07, R15 · **Invariants** INV-TRUST-04, INV-TRUST-05 |
| **Modules** | `router.rs`, `guard.rs`, `reputation.rs`, `directory.rs` |
| **Compliance tests** | `EDS-002·T02`, `T09`, `T11` |
| **Status** | ❓ not verified |
| **Wave** | 2 |

## F-08 Traffic-independent emission

| | |
|---|---|
| **Purpose** | Observed sending rate must carry no information about real traffic |
| **ADRs** | ADR-013, ADR-021 (+Am.01) · **EDS** EDS-006 R01–R04 |
| **Invariants** | INV-COVER-01, INV-COVER-02 |
| **Modules** | `mixnet.rs`, `daemon.rs`, `privacy.rs` |
| **Compliance tests** | `EDS-006·T01` ⭐anchor, `T02` ⭐anchor, `T03` |
| **Benchmark** | B-9 shaping overhead — **headline metric** |
| **Status** | ❌ fixed-interval additive cover — D-03 |
| **Wave** | 3 |

## F-09 Geometric rate ladder with decision epochs

| | |
|---|---|
| **Purpose** | Reconcile constant-rate emission with variable throughput without disclosing level |
| **ADRs** | ADR-021 (+Am.01), ADR-016 Am.01 · **EDS** EDS-006 R05–R13 |
| **Invariants** | INV-COVER-03, INV-COVER-04 |
| **Modules** | `mixnet.rs`, `privacy.rs`, `daemon.rs` |
| **Compliance tests** | `EDS-006·T04`…`T08` |
| **Parameters** | **Deferred to measurement by ADR-021** — long-lead, starts Wave 0 |
| **Status** | ❌ 0 references to rung, ladder or decision epoch |
| **Wave** | 3 |

## F-10 Separated congestion architecture

| | |
|---|---|
| **Purpose** | Congestion must not let an adversary time an observable transition |
| **ADRs** | ADR-016 (+Am.01), ADR-021 Am.01 · **EDS** EDS-004 R01–R06d |
| **Invariants** | INV-ROUTE-05, INV-COVER-04 |
| **Modules** | `mixnet.rs`, `node.rs`, `daemon.rs` |
| **Compliance tests** | `EDS-004·T01`…`T08c` |
| **Status** | ❌ no estimator/decision/transition separation |
| **Wave** | 3 |

## F-11 Duplex reply header

| | |
|---|---|
| **Purpose** | Return direction must have the same per-hop unlinkability as the forward |
| **ADRs** | ADR-006, ADR-018 (+Am.01), ADR-005 Am.01 · **EDS** EDS-003 R01–R12 |
| **Invariants** | INV-ROUTE-02, INV-ROUTE-06, INV-WIRE-01 |
| **Modules** | `sphinx.rs`, `node.rs`, `daemon.rs` |
| **Compliance tests** | `EDS-003·T01` ⭐anchor, `T02`…`T10` |
| **Benchmark** | B-8 reply path — inbound cost must be **O(1)** |
| **Status** | ❌ 0 references; verbatim forwarding — D-01. **Most severe confirmed defect** |
| **Wave** | 5 |

## F-12 Client containment (fail-closed)

| | |
|---|---|
| **Purpose** | Traffic must never leave the client outside the tunnel |
| **ADR** | ADR-020 · **EDS** EDS-007 R01–R06 · **Invariants** INV-IMPL-01, INV-LEVEL-03 |
| **Modules** | `tun.rs`, `tun_windows.rs`, `daemon.rs`, `vpn.rs` |
| **Compliance tests** | `EDS-007·T01` ⭐anchor, `T02`…`T06` |
| **Status** | ❓ kill switch present (42 refs); persistence across abnormal termination **not verified** |
| **Wave** | 1 — **independent, highest user value, start immediately** |

## F-13 Activity isolation

| | |
|---|---|
| **Purpose** | An exit must not observe a client's complete activity profile |
| **ADRs** | ADR-014, ADR-017 · **EDS** EDS-009 R04–R06, EDS-007 R12 |
| **Invariant** | INV-EXIT-02 |
| **Unit** | **Registrable domain** of the destination (ADR-017) |
| **Modules** | `forwarder.rs`, `daemon.rs`, `socks5.rs` |
| **Compliance tests** | `EDS-009·T03`, `T04`; `EDS-007·T11` |
| **Status** | ❌ absent |
| **Wave** | 4 |

## F-14 Single egress enforcement point

| | |
|---|---|
| **Purpose** | Policy divergence between datapaths must be structurally impossible |
| **ADR** | ADR-014 · **EDS** EDS-009 R01–R03 · **Invariants** INV-EXIT-01, INV-IMPL-03 |
| **Modules** | `forwarder.rs`, `socks5.rs` |
| **Compliance test** | `EDS-009·T01` ⭐anchor |
| **Status** | ❓ `ZP-H-64` indicates divergence |
| **Wave** | 4 |

## F-15 Randomised flow attributes

| | |
|---|---|
| **Purpose** | An observer of the exit's onward link must not group a client's flows |
| **ADR** | ADR-014 · **EDS** EDS-009 R08 · **Invariant** INV-EXIT-02 |
| **Modules** | `forwarder.rs` — `alloc_port()` |
| **Compliance test** | `EDS-009·T06` ⭐anchor |
| **Status** | ❌ sequential `next_port` cursor — D-08 |
| **Wave** | 1 |

## F-16 Transport obfuscation and probing resistance

| | |
|---|---|
| **Purpose** | A node must not be identifiable by an adversary who connects to it |
| **ADR** | ADR-008 · **EDS** EDS-008 R08, R09 · **Invariants** INV-AUTH-04, INV-AUTH-05, INV-WIRE-04 |
| **Modules** | `transport.rs`, `morphing.rs`, `tls_transport.rs` |
| **Compliance tests** | `EDS-008·T06`, `T07` |
| **Status** | ⚠️ mimicry framing on the datagram path — D-10 |
| **Wave** | 4 |

## F-17 Observability under OBS-C1

| | |
|---|---|
| **Purpose** | Telemetry must not reconstruct what the protocol removes |
| **Source** | `OBSERVABILITY_AND_DIAGNOSTICS_PLAN.md` · **Invariant** INV-ROUTE-02 |
| **Modules** | `obs.rs`, `metrics.rs`, `node_monitor.rs` |
| **Compliance tests** | `OBS-T01` ⭐operational anchor, `T02`…`T07` |
| **Status** | ✅ D-09 remediated; loopback binding satisfied. ⚠️ structured logging absent (1,916 print calls) |
| **Wave** | 0 (partial) / 7 |

## F-18 Node installer and promotion

| | |
|---|---|
| **Purpose** | A node reaches registered, health-verified state in one command |
| **Source** | `OPERATOR_INSTALLER_SPECIFICATION.md` |
| **Modules** | `node_install.rs`, `node_ops.rs`, `csr.rs` |
| **Compliance tests** | `INST-T01`…`T10` |
| **Promotion** | Nine criteria, **criteria-based never time-based** |
| **Status** | ⚠️ framework present; interactive UX absent (0 refs to `zpctl setup`) |
| **Wave** | 7 |

---

## Anchor summary

| Anchor | Feature | Wave | Current |
|---|---|---|---|
| EDS-001·T01 | F-01 | 1 | FAIL |
| EDS-002·T03 | F-03 | 1 | FAIL |
| EDS-003·T01 | F-11 | 5 | FAIL |
| EDS-006·T01 | F-08 | 3 | FAIL |
| EDS-006·T02 | F-08 | 3 | FAIL |
| EDS-007·T01 | F-12 | 1 | FAIL |
| EDS-008·T01 | F-04 | 5 | FAIL |
| EDS-008·T03 | F-05 | 1 | FAIL |
| EDS-009·T01 | F-14 | 4 | FAIL |
| EDS-009·T06 | F-15 | 1 | FAIL |
| OBS-T01 | F-17 | 0 | **PASS** |

**All eleven anchors are non-waivable.** An anchor that passes before its remediation lands is
mis-specified, not evidence the defect is fixed.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | Blueprint | Initial feature mapping. |
