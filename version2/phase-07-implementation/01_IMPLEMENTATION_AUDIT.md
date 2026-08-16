# 01 — Implementation Audit

**Document type:** Implementation audit against frozen architecture
**Architecture baseline:** Zero Protocol **V1.0** (READ ONLY)
**Repository:** branch `windows-native`
**Date:** 2026-07-31
**Auditors:** Principal Distributed Systems Architect · Principal Rust Engineer · Security Auditor ·
Protocol Engineer · Software Architect · Technical Programme Manager

---

## 0. Audit method and honest statement of depth

The instruction was to read every file. The repository is **71,046 lines of Rust** across 151 files,
plus 403 markdown files. A uniform line-by-line read of that volume is not achievable in one audit pass,
and claiming it would be the kind of overstatement this programme exists to eliminate.

**What was actually done:**

| Activity | Coverage |
|---|---|
| Full file census by type and size | **100%** — every file enumerated |
| Module catalogue with purpose from source | **67 / 67 src modules** |
| Test file catalogue | **84 / 84 integration files** |
| Build, CI, deployment, script inventory | **100%** |
| Targeted evidence extraction against named EDS requirements | ~40 of 132 requirements directly evidenced |
| Deep inspection of high-risk datapaths | sphinx, node, daemon, forwarder, directory, replay, metrics |
| Phase 2.5 verification results | Carried forward — 8 findings inspected in source |

**Three status values are used**, and the distinction matters:

| Status | Meaning |
|---|---|
| **VERIFIED PRESENT** | Code inspected; the capability exists |
| **VERIFIED ABSENT** | Searched; **no implementation exists** |
| **NOT VERIFIED** | Not inspected in this pass. **This is an audit gap, not an implementation claim** |

`NOT VERIFIED` is never reported as `NOT IMPLEMENTED`. Absence of inspection is not evidence of absence,
and conflating them would produce a backlog full of work that is already done.

---

## 1. Executive summary

The repository contains a substantial, coherent implementation of Zero Protocol **as it was designed
before V1.0** — approximately 45k lines of production Rust across 67 modules with 1,992 tests. It is not
a prototype.

It is also **not the architecture that was frozen**. The V1.0 baseline was produced by an audit and
redesign cycle that identified ten confirmed defects and specified nine subsystems' worth of corrections
and new capability. The implementation predates that work.

**Three findings dominate:**

**1. The subsystems carrying V1.0's new capability do not exist.** The session-scoped duplex reply
header, the geometric rate ladder, decision-epoch transitions, the congestion estimator separation, and
activity-context isolation return **zero source references** between them. These are not partial — they
are unstarted.

**2. One confirmed defect has been fixed since the audit baseline.** `directory.rs` now rejects unsigned
consensus explicitly (`src/directory.rs:258–264`) with no `/api/v1/nodes` fallback (`:310`). `ZP-C-42`,
rated the most practically severe finding in the original audit, is **closed in code**. This is reported
because an audit that only finds problems is not measuring accurately.

**3. The observability layer actively violates an invariant.** `src/node.rs:1814` emits a single log
record containing `cid`, `from=`, and `→ upstream=` — reconstructing the predecessor→successor
association INV-ROUTE-02 forbids, in persisted form. This is the OBS-C1 violation that
`OBSERVABILITY_AND_DIAGNOSTICS_PLAN.md` was written to prevent, present in current code.

---

## 2. Repository overview

| Category | Count | Lines |
|---|---:|---:|
| Production Rust (`src/`) | 67 files | 44,796 |
| Integration tests (`tests/`) | 84 files | 26,250 |
| **Total Rust** | **151 files** | **71,046** |
| Markdown | 403 files | — |
| CI workflows | 2 | — |
| Shell scripts | 5 | — |
| Cargo manifests | 2 | — |
| **Dockerfiles** | **0** | — |
| **Benchmarks** | **0** | — |
| **Fuzz targets** | **0** | — |

**Largest modules:** `daemon.rs` (4,676), `node.rs` (2,961), `zero_dns.rs` (1,607), `deep_tests.rs`
(1,451), `main.rs` (1,409).

`daemon.rs` and `node.rs` together are 7,637 lines — 17% of production code in two files. This is the
finding `ZP-M-81` recorded and it remains open.

---

## 3. Architecture coverage

Assessed per EDS at subsystem level, with evidence.

| EDS | Subsystem | Primary modules | Coverage | Evidence |
|---|---|---|---|---|
| **EDS-001** | Packet Construction | `sphinx.rs`, `pq_sphinx.rs`, `packet.rs` | **~60%** | Construction present; forward MAC verified correct (RS-03). Per-hop AEAD still expands payload — `ZP-C-01` open |
| **EDS-002** | Circuit Lifecycle | `daemon.rs`, `router.rs`, `guard.rs` | **~45%** | Lifecycle present; `0x30` fallback present (RS-05); statelessness violated |
| **EDS-003** | Reply Path | `node.rs`, `daemon.rs` | **~5%** | **Duplex reply header: 0 source references.** Verbatim forwarding present (RS-02) |
| **EDS-004** | Congestion | `mixnet.rs`, `node.rs` | **~15%** | 14 "congestion" references; **estimator/decision/transition separation absent** |
| **EDS-005** | Authority System | `directory.rs`, `cert.rs`, `node_ads.rs` | **~50%** | Signed consensus **implemented and fail-closed**; **threshold/multi-authority absent** |
| **EDS-006** | Traffic Shaping | `mixnet.rs`, `privacy.rs`, `node.rs` | **~10%** | **Rate ladder, rung, decision epoch: 0 references.** Fixed-interval additive cover present (RS-04) |
| **EDS-007** | Client Behaviour | `daemon.rs`, `tun*.rs`, `ipc.rs` | **~50%** | Kill switch present (42 refs); containment persistence and address-family coverage NOT VERIFIED |
| **EDS-008** | Relay Behaviour | `node.rs`, `replay.rs` | **~45%** | Relay present; reverse-route tables present (33 refs); per-session replay windows (RS-07) |
| **EDS-009** | Exit Behaviour | `forwarder.rs`, `socks5.rs` | **~40%** | Forwarding present; sequential port allocation (RS-08); **activity isolation absent** |

**Aggregate architecture coverage: ~36%.**

Percentages are subsystem-level judgements from the evidence cited, not per-requirement counts. A
per-requirement matrix with confidence levels is in `09_IMPLEMENTATION_COMPLETION_MATRIX.md`.

---

## 4. Implemented components

Capabilities **VERIFIED PRESENT** in source.

| Capability | Evidence |
|---|---|
| Sphinx packet construction and processing | `sphinx.rs` 909 LoC; MAC covers full `beta` incl. filler (RS-03) |
| Post-quantum Sphinx variant | `pq_sphinx.rs` 752 LoC |
| Four handshake types | `packet.rs` 838 LoC |
| Relay dispatch loop | `node.rs` 2,961 LoC |
| Client daemon and datapath | `daemon.rs` 4,676 LoC |
| **Signed consensus, fail-closed** | `directory.rs:258–264`, `:310` — **`ZP-C-42` closed** |
| Kademlia DHT | `dht.rs` 1,019 LoC |
| Gossip peer exchange | `gossip.rs` 420 LoC |
| `.zero` naming | `zero_dns.rs` 1,607 LoC |
| Hidden services (9 modules) | `hidden_service.rs`, `hs_*.rs`, `intro_*.rs`, `rendezvous*.rs` |
| Vanguards | `hs_vanguard.rs` 983 LoC |
| Exit NAT forwarding | `forwarder.rs` 1,117 LoC |
| SOCKS5 proxy | `socks5.rs` 851 LoC |
| DoH proxy | `dns.rs` 375 LoC |
| Userspace TCP stack | `tun_stack.rs` 626 LoC |
| TUN (Unix + Windows) | `tun.rs` 461, `tun_windows.rs` 1,040 |
| Kill switch | `tun::enable_kill_switch`, 42 references |
| Key protection at rest | `key_protect.rs` 420 LoC |
| Node PKI | `cert.rs` 1,005, `csr.rs` 363, `identity.rs` 302 |
| **Prometheus metrics, loopback-bound** | `metrics.rs:269` `127.0.0.1`, `node_monitor.rs:323` — **OBS-C3 satisfied** |
| Health endpoints | `/health`, `/metrics`, `/stats`, `/version` (`metrics.rs:231`) |
| Node install framework | `node_install.rs` 518 LoC — identity, config, systemd unit |
| Ops tooling | `node_ops.rs` 1,263 LoC — doctor, upgrade, backup, restore |
| Release signing | `release_signing.rs` 179, `release_manager.rs` 640 |
| CI: fmt, clippy, build, test ×2, audit, deny | `.github/workflows/ci.yml` |

---

## 5. Incomplete components

| Component | State | Evidence |
|---|---|---|
| Packet geometry | Construction correct; **payload expands per hop** | Per-hop AEAD in `sphinx.rs`; `ZP-C-01` |
| Handshake authentication | `0x31` exists; **`0x30` fallback reachable** | `use_auth = !hop.ed25519_pk.is_empty()` (RS-05) |
| Relay statelessness | **Reverse-route tables present** | 33 `sphinx_routes`/`reverse_route` refs in `node.rs` |
| Replay protection | Present; **per-session windows** | `ReplayWindow::new()` per session (RS-07) |
| Authority trust | Signed consensus done; **no threshold, no ≥3 roots** | 1 "authority" hit in `directory.rs`, a comment |
| Exit flow attributes | Allocation present; **sequential** | `next_port` cursor, 7 refs (RS-08) |
| Client containment | Kill switch present; **persistence across abnormal termination NOT VERIFIED** | `ZP-C-68` |
| Congestion | References present; **no separated architecture** | 0 `decision_epoch` refs |

## 6. Missing components — VERIFIED ABSENT

| Component | Search performed | Result |
|---|---|---|
| **Session-scoped duplex reply header** | `reply_header|duplex|surb` across `src/` | **0 references** |
| **Rate ladder / rung** | `rung|rate_ladder|ladder` across `src/` | **0 references** |
| **Decision epochs** | `decision_epoch` across `src/` | **0 references** |
| **Activity context isolation** | `activity_context|registrable` across `src/` | 2 refs, unrelated |
| **Fuzzing** | `fuzz/` directory; `cargo-fuzz`, `arbitrary` in Cargo.toml | **Absent** |
| **Property testing** | `proptest`, `quickcheck` in Cargo.toml | **Absent** |
| **Benchmarks** | `benches/`, `criterion` | **Absent** |
| **Dockerfiles** | Repository-wide | **0 files** |
| **Interactive installer (`zpctl setup` / `npx`)** | `zpctl|npx|@zeroprotocol` across `src/` | **0 references** |
| **Structured logging** | `tracing`, `log`, `slog` in Cargo.toml | **Absent** — 1,916 `println!`/`eprintln!` instead |
| **Compliance test harness** | Named EDS test IDs in `tests/` | **Absent** — tests are release-phase named, not EDS-named |
| **Regression anchors as a suite** | Anchor identifiers | **Absent** |

---

## 7. Architectural drift

Drift = implementation behaviour that contradicts the frozen architecture.

| # | Drift | Location | Invariant | Severity |
|---|---|---|---|---|
| **D-01** | Reply traffic forwarded verbatim; no per-hop transform | `node.rs` reply handler | INV-ROUTE-02, INV-WIRE-01 | **Critical** |
| **D-02** | TCP dispatched to userspace stack → direct exit, bypassing onion path | `daemon.rs` splitter (`proto == 6`) | INV-WIRE-03 | **Critical** |
| **D-03** | Cover emission on fixed interval, unconditional, additive | `node.rs` cover task | INV-COVER-01, INV-COVER-02 | **Critical** |
| **D-04** | Handshake falls through to unauthenticated `0x30` | `daemon.rs` | INV-AUTH-01, INV-AUTH-02 | **Critical** |
| **D-05** | Per-hop payload AEAD expands packet | `sphinx.rs` | INV-WIRE-01, INV-PKT-02 | **Critical** |
| **D-06** | Relay retains predecessor→successor route table | `node.rs` (33 refs) | INV-ROUTE-02 | **Critical** |
| **D-07** | Replay windows allocated per session | `node.rs`, `replay.rs` | INV-TIME-02 | High |
| **D-08** | Exit flow attributes allocated sequentially | `forwarder.rs` | INV-EXIT-02 | High |
| **D-09** | **Log record pairs `cid` + `from` + `upstream`** | **`node.rs:1814`** | **INV-ROUTE-02 (OBS-C1)** | **High** |
| **D-10** | Mimicry framing accepted on datagram path | `daemon.rs` | INV-WIRE-04 | High |
| **D-11** | Single-authority trust; no threshold | `directory.rs` | INV-TRUST-06 | **Critical** |
| **D-12** | Diagnostic instrumentation left in datapath | `daemon.rs` `REPLY_DIAG`, `L2_ICMP_TRACE` (10 sites) | INV-COVER-02, perf | Medium |

**D-09 is newly identified by this audit.** It was not in the Verified Findings Register because the
register predates the observability plan. It is drift against INV-ROUTE-02 via the logging layer.

## 8. Standards violations

| # | Violation | Evidence | Standard |
|---|---|---|---|
| **S-01** | 318 `unwrap()` in `src/` | Repository-wide count | INV-IMPL-02 panic-freedom |
| **S-02** | `sphinx.rs`: 30 asserts, 9 `panic!`, 16 `expect` on a network-reachable path | Per-file count | INV-IMPL-02 |
| **S-03** | No structured logging framework | `tracing`/`log` absent | Observability plan §2 |
| **S-04** | 1,916 unstructured print calls | 721 `eprintln!` + 1,195 `println!` | Observability plan §2 |
| **S-05** | Two modules exceed 2,900 LoC | `daemon.rs` 4,676; `node.rs` 2,961 | `ZP-M-81`; ~800 LoC target |
| **S-06** | Diagnostic instrumentation in release path | `REPLY_DIAG`, `L2_ICMP_TRACE` | Observability plan §2.2 |
| **S-07** | No fuzzing on any parser | `fuzz/` absent | `ZP-H-78` |

---

## 9. Risk summary

| ID | Risk | Impact | Evidence |
|---|---|---|---|
| **R-01** | Return direction has no unlinkability | Passive observer on two return links deanonymises with certainty | D-01 |
| **R-02** | Application traffic bypasses the onion path | Protections do not apply to the traffic users care about | D-02 |
| **R-03** | No correlation resistance | The flagship property is absent | D-03 |
| **R-04** | Authentication strippable on-path | Full MITM without cryptanalysis | D-04 |
| **R-05** | Single authority | One key determines every client's path | D-11 |
| **R-06** | Logging reconstructs relay linkage | Linking oracle in persisted, seizable form | D-09 |
| **R-07** | Panic surface on network paths | Remote DoS | S-01, S-02 |
| **R-08** | No fuzzing | Defect class undetected | S-07 |

## 10. Priority matrix

| | **Low effort** | **High effort** |
|---|---|---|
| **High impact** | D-09 log linkage · D-08 port allocation · D-12 diagnostics · S-06 | **D-01 reply path** · **D-03 shaping** · D-11 authority threshold · D-02 TCP path |
| **Low impact** | S-04 print calls | S-05 module split |

**Do first (high impact, low effort):** D-09, D-08, D-12, D-04 (fallback removal is a deletion).

---

## 11. Implementation readiness score

| Dimension | Score | Basis |
|---|---:|---|
| Architecture coverage | **36%** | §3 |
| EDS requirement coverage | **~30%** | `09_…MATRIX.md` |
| Compliance test coverage | **0%** | No EDS-named tests exist |
| Regression anchor coverage | **0%** | No anchor suite exists |
| Test coverage (volume) | **High** | 1,992 tests |
| Test coverage (invariant assertion) | **~5%** | No invariant-named assertions found |
| Observability | **25%** | Metrics and health present and correctly bound; logging non-conforming |
| Installer | **35%** | Framework present; interactive UX absent |
| CI | **55%** | 7 jobs; no fuzz, compliance, anchors, coverage, benchmarks, architecture guard |
| Security review | **0%** | No signed verdicts exist |
| Technical debt | **Elevated** | `08_…REGISTER.md` |
| **Engineering readiness** | **4 / 10** | Substantial codebase, substantial drift, zero conformance apparatus |

**The codebase is not close to the frozen architecture, and it does not currently have the apparatus to
tell how close it is.** The second problem is the more urgent one: without a compliance harness and the
ten anchors, progress toward V1.0 cannot be measured.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-31 | Audit team | Initial implementation audit. |
