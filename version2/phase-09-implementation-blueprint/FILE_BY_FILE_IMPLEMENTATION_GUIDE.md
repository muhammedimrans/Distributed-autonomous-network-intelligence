# File-by-File Implementation Guide

**Baseline:** Zero Protocol V1.0 (frozen) · **Date:** 2026-08-01  
**Modules:** 68 · **Production LoC:** 44,825

---

## 1. Reading this guide

§2 gives full implementation detail for the **15 modules that require change** to reach V1.0
conformance. §3 lists every remaining module with its disposition.

LoC deltas are estimates for planning, not commitments. Complexity is in relative points
consistent with `phase-05-engineering-program/`.

**Where a module is marked NOT VERIFIED, that is an audit gap** — it was not inspected, which
is distinct from being absent. 61 of 131 EDS requirements carry that status.

---

## 2. Modules requiring change

### `src/sphinx.rs` — 909 LoC

| Field | Detail |
|---|---|
| Current responsibility | Sphinx construction and per-hop processing |
| **Required modifications** | Replace per-hop payload AEAD with a length-preserving stream transform; single end-to-end tag. Pad routing block to raised MAX_HOPS. Carry epoch in the per-hop instruction. Reject out-of-range delay (never clamp). |
| New structures | `PayloadTransform` (length-preserving) |
| New traits | `LengthPreserving` |
| New enums | `ProcessOutcome{Forward,Deliver,Discard(Reason)}` |
| New / changed APIs | `process()->Result<ProcessOutcome,SphinxError>` |
| Functions to change | `build()`, `process()` |
| Functions to remove | per-hop AEAD seal/open |
| Functions to add | `transform_forward()`, `transform_reverse()`, `attach_e2e_tag()`, `verify_e2e_tag()` |
| Expected LoC delta | +180 / −120 |
| Dependencies | crypto.rs, types.rs |
| Tests | EDS-001·T01⭐ T02 T04 T05 T06 |
| **Risk** | **High** — cryptographic wire format |
| Complexity (pts) | 13 |

### `src/packet.rs` — 838 LoC

| Field | Detail |
|---|---|
| Current responsibility | Wire format, handshake messages |
| **Required modifications** | Collapse to one handshake type. Full transcript binding, length-delimited. Cheap pre-auth token. |
| New structures | `PreAuthToken` |
| New traits | — |
| New enums | `HandshakeError` |
| New / changed APIs | one `handshake()` path |
| Functions to change | 4 handshake types |
| Functions to remove | 3 of the 4 handshake paths |
| Functions to add | `bind_transcript()`, `verify_pre_auth()` |
| Expected LoC delta | +150 / −300 |
| Dependencies | crypto.rs, pq_kdf.rs |
| Tests | EDS-002·T03⭐; EDS-008·T07 |
| **Risk** | **High** — AKE |
| Complexity (pts) | 8 |

### `src/daemon.rs` — 4592 LoC

| Field | Detail |
|---|---|
| Current responsibility | Client daemon: datapath, circuits, splitter |
| **Required modifications** | Delete the `use_auth` fallback (18 refs). Route connection-oriented traffic through the onion path, not the userspace stack. Add emission scheduler integration and level-transition sequence. Split the module. |
| New structures | `EmissionScheduler`, `LevelTransition` |
| New traits | — |
| New enums | `TransitionPhase` |
| New / changed APIs | `request_level_change(HumanConfirmed)` |
| Functions to change | splitter, handshake dispatch, inbound verify |
| Functions to remove | `use_auth` branch and the `0x30` path |
| Functions to add | `enqueue_only()`, `on_schedule_tick()`, `teardown_all_paths()` |
| Expected LoC delta | +400 / −350 |
| Dependencies | sphinx.rs, tun*.rs, router.rs, directory.rs |
| Tests | EDS-002·T03⭐ EDS-006·T01⭐ T02⭐ EDS-007·T07 T08 T09 |
| **Risk** | **High** — 4,592 LoC, four confirmed defects |
| Complexity (pts) | 13 |

### `src/node.rs` — 2894 LoC

| Field | Detail |
|---|---|
| Current responsibility | Relay dispatch, sessions, reply relay |
| **Required modifications** | Remove the reverse-route table entirely (33 refs). Implement stateless reverse processing using the forward model. Single node-global ReplayWindow. Cheap pre-auth rejection before public-key work. |
| New structures | `GlobalReplayState` |
| New traits | — |
| New enums | `DiscardReason` (reuse `obs::DiscardReason`) |
| New / changed APIs | `process_reverse()` stateless |
| Functions to change | dispatch, forward, cover emission |
| Functions to remove | `sphinx_routes` map and all lookups |
| Functions to add | `reverse_process()`, `pre_auth_check()` |
| Expected LoC delta | +250 / −420 |
| Dependencies | sphinx.rs, replay.rs, obs.rs |
| Tests | EDS-008·T01⭐ T03⭐ T06 T07 |
| **Risk** | **High** — hot path, 2,894 LoC |
| Complexity (pts) | 8 |

### `src/replay.rs` — 204 LoC

| Field | Detail |
|---|---|
| Current responsibility | Replay detection window |
| **Required modifications** | Convert from per-session instantiation to one node-global, epoch-scoped structure with wholesale discard at rollover. Remove restart-persistence dependence. |
| New structures | `EpochScopedReplay` |
| New traits | — |
| New enums | — |
| New / changed APIs | `insert_global()`, `roll_epoch()` |
| Functions to change | `insert()`, `contains()` |
| Functions to remove | per-session constructor use |
| Functions to add | `roll_epoch()`, `state_bytes()` |
| Expected LoC delta | +90 / −40 |
| Dependencies | — |
| Tests | EDS-008·T03⭐ T04 T05; OBS-T07 |
| **Risk** | Medium |
| Complexity (pts) | 3 |

### `src/directory.rs` — 611 LoC

| Field | Detail |
|---|---|
| Current responsibility | Consensus retrieval and verification |
| **Required modifications** | Add m-of-n threshold verification across an authority set. Enforce ≥3 shipped trust roots and refuse to bootstrap below (C19). Fail closed on divergence — never majority-select. Enforce validity window and monotonic version. |
| New structures | `AuthoritySet`, `ThresholdPolicy` |
| New traits | — |
| New enums | `TrustError{BelowThreshold,Divergent,Stale,Regressed}` |
| New / changed APIs | `verify_threshold()` |
| Functions to change | fetch, verify, pin |
| Functions to remove | single-key TOFU pin |
| Functions to add | `verify_threshold()`, `check_freshness()`, `on_divergence()` |
| Expected LoC delta | +260 / −70 |
| Dependencies | cert.rs, config.rs |
| Tests | EDS-005·T01…T07 |
| **Risk** | **High** — root of trust |
| Complexity (pts) | 6 |

### `src/router.rs` — 134 LoC

| Field | Detail |
|---|---|
| Current responsibility | Path selection |
| **Required modifications** | Apply network-wide capacity weights identical across clients. Enforce diversity constraints; surface when unsatisfiable. |
| New structures | `SelectionWeights`, `DiversityConstraints` |
| New traits | — |
| New enums | `SelectionError{Unsatisfiable}` |
| New / changed APIs | `select_path()` |
| Functions to change | path building |
| Functions to remove | any local weighting |
| Functions to add | `enforce_diversity()`, `surface_constraint_failure()` |
| Expected LoC delta | +140 / −40 |
| Dependencies | directory.rs, reputation.rs |
| Tests | EDS-002·T02 T09 T11 |
| **Risk** | Medium |
| Complexity (pts) | 5 |

### `src/reputation.rs` — 456 LoC

| Field | Detail |
|---|---|
| Current responsibility | Per-node trust scores |
| **Required modifications** | Demote to exclusion-only. Local observation must never influence relative weight. |
| New structures | — |
| New traits | — |
| New enums | `ExclusionReason` |
| New / changed APIs | `may_exclude()` |
| Functions to change | scoring |
| Functions to remove | score-based weighting |
| Functions to add | `may_exclude()` |
| Expected LoC delta | +30 / −200 |
| Dependencies | — |
| Tests | EDS-002·T02 |
| **Risk** | Medium |
| Complexity (pts) | 3 |

### `src/mixnet.rs` — 286 LoC

| Field | Detail |
|---|---|
| Current responsibility | Mixing engine, cover emission |
| **Required modifications** | Replace fixed-interval unconditional cover with a memoryless schedule and slot substitution. Add the geometric rate ladder and epoch-gated transitions with hysteresis. Add the congestion estimator as a separate component. |
| New structures | `RateLadder`, `Rung`, `CongestionEstimator`, `DecisionEpoch` |
| New traits | `EmissionSource` |
| New enums | `TransitionDirection` |
| New / changed APIs | `next_emission_interval()`, `evaluate_transition()` |
| Functions to change | interval cover task |
| Functions to remove | unconditional `interval.tick()` emission |
| Functions to add | `substitute_or_dummy()`, `on_decision_epoch()`, `emergency_descent()` |
| Expected LoC delta | +320 / −90 |
| Dependencies | privacy.rs, obs.rs |
| Tests | EDS-006·T01⭐ T02⭐ T03…T08; EDS-004·T08…T08c |
| **Risk** | **High** — flagship property |
| Complexity (pts) | 10 |

### `src/privacy.rs` — 742 LoC

| Field | Detail |
|---|---|
| Current responsibility | Protection level policy layer |
| **Required modifications** | Map levels to delay class and egress permission only. Ensure the ladder, dwell and transition policy are identical at every level. |
| New structures | `DelayClass` |
| New traits | — |
| New enums | — |
| New / changed APIs | `delay_class_for(level)` |
| Functions to change | level policy |
| Functions to remove | any level-dependent rate |
| Functions to add | `assert_ladder_level_invariant()` |
| Expected LoC delta | +60 / −80 |
| Dependencies | mixnet.rs |
| Tests | EDS-006·T08 T13 |
| **Risk** | Medium |
| Complexity (pts) | 3 |

### `src/forwarder.rs` — 1117 LoC

| Field | Detail |
|---|---|
| Current responsibility | Exit NAT forwarding, flow tracking |
| **Required modifications** | Randomise flow attribute allocation from a shared pool. Introduce a single `check_egress` chokepoint every path traverses. Add per-client quotas and per-context resolution isolation. |
| New structures | `EgressPolicy`, `ClientQuota` |
| New traits | — |
| New enums | `EgressVerdict{Allow,Refuse(Reason)}` |
| New / changed APIs | `check_egress()` — the single point |
| Functions to change | `alloc_port()`, flow insert |
| Functions to remove | `next_port` cursor |
| Functions to add | `check_egress()`, `alloc_port_random()`, `reclaim()` |
| Expected LoC delta | +220 / −80 |
| Dependencies | ip_pkt.rs |
| Tests | EDS-009·T01⭐ T02 T05 T06⭐ |
| **Risk** | Medium-High |
| Complexity (pts) | 8 |

### `src/tun.rs` — 461 LoC

| Field | Detail |
|---|---|
| Current responsibility | TUN interface, containment |
| **Required modifications** | Containment installed outside the process lifetime so it survives abnormal termination. Cover all address families. Event-driven enforcement replacing polling. |
| New structures | `Containment` |
| New traits | `ContainmentBackend` |
| New enums | `ContainmentError` |
| New / changed APIs | `establish()`, `remove_on_clean_shutdown()` |
| Functions to change | kill switch helpers |
| Functions to remove | polling watchdog |
| Functions to add | `establish_persistent()`, `on_network_event()` |
| Expected LoC delta | +180 / −60 |
| Dependencies | platform APIs |
| Tests | EDS-007·T01⭐ T02…T06 |
| **Risk** | **High** — user-facing harm |
| Complexity (pts) | 8 |

### `src/tun_windows.rs` — 1040 LoC

| Field | Detail |
|---|---|
| Current responsibility | Windows TUN via wintun |
| **Required modifications** | As `tun.rs`, using platform-native persistent filtering. |
| New structures | `Containment` impl |
| New traits | `ContainmentBackend` |
| New enums | — |
| New / changed APIs | — |
| Functions to change | adapter management |
| Functions to remove | polling loop |
| Functions to add | `establish_persistent()` |
| Expected LoC delta | +200 / −80 |
| Dependencies | wintun |
| Tests | EDS-007·T01⭐ |
| **Risk** | **High** |
| Complexity (pts) | 8 |

### `src/obs.rs` — 178 LoC

| Field | Detail |
|---|---|
| Current responsibility | Observability category counters |
| **Required modifications** | Add `replay_state_bytes` gauge so INV-TIME-02 conformance is observable. Extend counters as subsystems land. |
| New structures | — |
| New traits | — |
| New enums | extend `DiscardReason` |
| New / changed APIs | `set_replay_state_bytes()` |
| Functions to change | counters, snapshot, render |
| Functions to remove | — |
| Functions to add | `set_replay_state_bytes()` |
| Expected LoC delta | +40 / −0 |
| Dependencies | std only |
| Tests | OBS-T02 T07 |
| **Risk** | Low |
| Complexity (pts) | 1 |

### `src/metrics.rs` — 374 LoC

| Field | Detail |
|---|---|
| Current responsibility | Metrics and health endpoints |
| **Required modifications** | Audit the metric label allowlist; assert no peer/circuit/destination label. Wire `obs::render_prometheus()`. |
| New structures | — |
| New traits | — |
| New enums | — |
| New / changed APIs | — |
| Functions to change | `/health`, `/metrics` |
| Functions to remove | — |
| Functions to add | label allowlist assertion |
| Expected LoC delta | +50 / −10 |
| Dependencies | obs.rs, node_monitor.rs |
| Tests | OBS-T02 T03 |
| **Risk** | Low — **loopback binding already correct** |
| Complexity (pts) | 2 |

---

## 3. All remaining modules

| Module | LoC | Disposition |
|---|---:|---|
| `accounting.rs` | 674 | Bandwidth accounting. **No EDS owner.** `ZP-M-62` retain-or-remove undecided by the ARB. **Do not extend.** |
| `admission.rs` | 98 | Node admission. Feeds the authority registration workflow. |
| `alpha_validation.rs` | 919 | Test scaffold in `src/` — move or feature-gate (TD-06). |
| `bootstrap.rs` | 712 | Bootstrap cache. Entry points must not be a small published set (ADR-008 §8.3). |
| `bootstrap_registry.rs` | 396 | Public bootstrap registry. Same constraint. |
| `cert.rs` | 1005 | ZeroCert. Extend for threshold-signed membership verification. |
| `client.rs` | 547 | Client entry surface. Follows `daemon.rs`. |
| `config.rs` | 262 | Configuration. Add ≥3 trust roots; three settings non-overridable (loopback binding, key wrapping, time sync). |
| `crypto.rs` | 891 | Primitives and derivation. Add domain-separated prefix-free labels; length-delimited transcript inputs. **No module doc — add one** (TD-15). |
| `csr.rs` | 363 | ZeroCSR. Feeds the installer registration workflow. |
| `deep_tests.rs` | 1451 | Test scaffold in `src/` (1,451 LoC) — as above. **No module doc.** |
| `dht.rs` | 1019 | Kademlia DHT. **Reachability only, never trust.** Harden: contact retention favouring established peers, costly identifiers, authenticated sender, bounded response size. |
| `dns.rs` | 375 | DoH proxy. **Resolution must move to the exit** with per-context isolation (ADR-014). |
| `gossip.rs` | 420 | Gossip discovery. As `dht.rs`; peer exchange must be authenticated. |
| `guard.rs` | 389 | Entry pinning. Extend to a sampled set with longer pinning (ADR-010). |
| `hidden_service.rs` | 651 | HS lifecycle. ADR-011 sequences HS work **after** all-user changes. `ZP-H-49` open. |
| `hs_circuit.rs` | 665 | HS circuit builder. As above. |
| `hs_client.rs` | 280 | HS client connection. As above. |
| `hs_listener.rs` | 781 | HS listener. As above. |
| `hs_vanguard.rs` | 983 | Vanguard manager. As above. |
| `identity.rs` | 302 | Node identity. Ensure only identity keys are pinnable (INV-TIME-03). |
| `intro_circuit.rs` | 487 | Introduction circuits. As above. |
| `intro_point.rs` | 267 | Introduction point. As above. |
| `ip_pkt.rs` | 256 | IPv4/IPv6 helpers. Fuzz target required (`ip_packet_parse`). |
| `ipc.rs` | 350 | Daemon↔UI IPC. **Must reject software-originated level changes** (INV-LEVEL-02). |
| `key_protect.rs` | 420 | Key protection at rest. Required by installer INST-C3. |
| `level_tests.rs` | 432 | Test scaffold in `src/` — as above. |
| `lib.rs` | 54 | Crate root. Apply per-module `#![deny(...)]` as modules are cleaned. **No module doc.** |
| `main.rs` | 1410 | Entry point. Module registration only. |
| `morphing.rs` | 713 | Traffic morphing. **D-10** — mimicry framing on the datagram path must be retired (ADR-008). |
| `nat.rs` | 54 | NAT traversal. Keepalives must fold into the emission schedule (EDS-006 R18). |
| `network_status.rs` | 260 | Status snapshot. Feeds dashboards. |
| `network_validation.rs` | 668 | Test scaffold in `src/` — as above. |
| `node_ads.rs` | 879 | Node advertisement. Must not confer selectability (INV-TRUST-03). |
| `node_install.rs` | 518 | Installation framework. Extend to the full interactive installer (INST-T01…T10). |
| `node_monitor.rs` | 412 | Prometheus endpoint. **Loopback binding correct** — preserve. |
| `node_ops.rs` | 1263 | Node operations: doctor, upgrade, backup. Extend for probation criteria reporting. |
| `operational_monitor.rs` | 1021 | Public alpha operations. Feeds alerting. |
| `pq_kdf.rs` | 32 | PQ circuit-key derivation. Consumed by `packet.rs` transcript binding. |
| `pq_sphinx.rs` | 752 | Post-quantum routing layer. Must become **mandatory and non-negotiable** (INV-PKT-01). Capability advertisement removed. Depends on `sphinx.rs` geometry landing first. |
| `release_manager.rs` | 640 | Release channels. Supports coordinated cutover (ADR-015). |
| `release_signing.rs` | 179 | Release signing. **Must move to a real trust root** before Internal Beta. |
| `rendezvous.rs` | 267 | Rendezvous point. As above. |
| `rendezvous_circuit.rs` | 502 | Rendezvous circuits. As above. |
| `socks5.rs` | 851 | SOCKS5 proxy. Must traverse the single egress enforcement point; isolation credential support (ADR-017). |
| `stun.rs` | 191 | STUN client. No change expected. |
| `tls_transport.rs` | 469 | TLS 1.3 transport. Retained as a reachability option. |
| `transport.rs` | 595 | Pluggable transports. Selection must be by reachability only, never protection level. |
| `tun_stack.rs` | 626 | Userspace TCP stack. **Currently the D-02 bypass path** — connection-oriented traffic must be routed through the onion path instead. |
| `types.rs` | 101 | Shared core types. No change expected. |
| `url_validation.rs` | 164 | Utility. **No module doc.** |
| `vpn.rs` | 366 | TUN↔protocol bridge. Follows `tun.rs` containment work. |
| `zero_dns.rs` | 1607 | `.zero` naming over Kademlia. Naming model undecided (`ZP-M-51`) — do not extend. |

---

## 4. Aggregate

| Measure | Value |
|---|---:|
| Modules requiring change | **15** |
| Modules with no change expected | 44 |
| Test scaffold to relocate | 4 (3,470 LoC) |
| Modules without an EDS owner | 2 |
| Estimated net LoC delta | **≈ +2,570 / −1,940** |
| Estimated complexity | **≈ 95 points** |

**The four highest-risk files are `sphinx.rs`, `daemon.rs`, `node.rs` and `directory.rs`.**
Together they carry nine of the twelve confirmed architectural drift items and account for
roughly half the programme's complexity.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | Blueprint | Initial file-by-file guide, 68/68 modules. |
