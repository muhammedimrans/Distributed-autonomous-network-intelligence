# Module Architecture

**Baseline:** Zero Protocol V1.0 (frozen) · **Date:** 2026-08-01  
**Modules:** 68 · **Production LoC:** 44,825

---

## 1. Reading this document

Attributes established by inspection are stated. Attributes requiring full call-graph or
borrow analysis across 44,825 lines are marked **NOT VERIFIED** — an audit gap recorded
honestly rather than filled by inference (consistent with `phase-07-implementation/03_*`).

Concurrency model, memory ownership and lifecycle are given in depth for the eight
highest-risk modules (§3) and summarised for the rest (§4).

---

## 2. Ownership map

```mermaid
flowchart TB
    subgraph PKTL["Packet Layer — EDS-001"]
        sphinx[sphinx.rs 909]
        pqsphinx[pq_sphinx.rs 752]
        packet[packet.rs 838]
        crypto[crypto.rs 891]
        pqkdf[pq_kdf.rs 32]
    end
    subgraph CIRC["Circuit — EDS-002"]
        daemon[daemon.rs 4592]
        router[router.rs 134]
        guard[guard.rs 389]
        client[client.rs 547]
    end
    subgraph TRUST["Authority — EDS-005"]
        directory[directory.rs 611]
        cert[cert.rs 1005]
        identity[identity.rs 302]
        dht[dht.rs 1019]
        gossip[gossip.rs 420]
    end
    subgraph RELAYL["Relay — EDS-008"]
        node[node.rs 2894]
        replay[replay.rs 204]
        transport[transport.rs 595]
        morphing[morphing.rs 713]
    end
    subgraph SHAPE["Shaping — EDS-004/006"]
        mixnet[mixnet.rs 286]
        privacy[privacy.rs 742]
    end
    subgraph EXITL["Exit — EDS-009"]
        forwarder[forwarder.rs 1117]
        socks5[socks5.rs 851]
        zerodns[zero_dns.rs 1607]
    end
    subgraph CLIENTL["Client — EDS-007"]
        tun[tun.rs 461]
        tunwin[tun_windows.rs 1040]
        tunstack[tun_stack.rs 626]
    end
    subgraph OPSL["Operations — EPIC-13"]
        obs[obs.rs 178]
        metrics[metrics.rs 374]
        nodemon[node_monitor.rs 412]
    end
    TRUST ==> CIRC
    PKTL ==> CIRC
    PKTL ==> RELAYL
    CIRC ==> SHAPE
    CIRC ==> EXITL
    CLIENTL ==> CIRC
    RELAYL -.-> OPSL
    EXITL -.-> OPSL
```

---

## 3. High-risk modules — full detail

### `src/sphinx.rs` — 909 LoC · EDS-001 · ADR-003, ADR-005 Am.01

| Attribute | Detail |
|---|---|
| Purpose | Sphinx packet construction and per-hop processing. |
| Owned structures | `SphinxHeader`, `SphinxPacket`, per-hop key material |
| Traits | None exported; free functions |
| Public / internal API | `build()`, `process()`, `compute_mac()`, `compute_filler_start()` |
| Dependencies (outbound) | `crypto.rs`, `types.rs` |
| Referenced by (inbound) | `node.rs` (relay), `daemon.rs` (construct), `pq_sphinx.rs` |
| Error handling | `Result` returns; **production path has 0 panic/assert/unwrap** (verified — the Phase 7 claim to the contrary was retracted). 11 `expect()` on infallible constant-size operations |
| Concurrency model | Synchronous, per-packet, no shared mutable state observed |
| Memory ownership | Fixed-size header arrays; payload owned per call. Zeroisation coverage NOT VERIFIED |
| Lifecycle / state | Stateless — no lifecycle |
| **Required work** | **D-05:** per-hop AEAD expands payload, violating INV-WIRE-01. Replace with length-preserving transform + one end-to-end tag |
| **Note** | MAC verified to cover the full routing block **including filler** (RS-03) — this is correct and must not regress |

### `src/node.rs` — 2894 LoC · EDS-008 · ADR-006, ADR-004, ADR-012

| Attribute | Detail |
|---|---|
| Purpose | Relay node: dispatch loop, session handling, reply relaying, cover emission. |
| Owned structures | Session maps, `ReplayWindow` instances, reverse-route table |
| Traits | None |
| Public / internal API | Message-byte dispatch; `handle_*` per message type |
| Dependencies (outbound) | `sphinx.rs`, `packet.rs`, `replay.rs`, `dht.rs`, `gossip.rs`, `forwarder.rs`, `mixnet.rs`, `obs.rs` |
| Referenced by (inbound) | `main.rs` |
| Error handling | Mixed; 14 `unwrap`, 4 `expect`, 3 `panic!` present |
| Concurrency model | Tokio async; per-session state in maps; cover task on an `interval` timer |
| Memory ownership | **Reverse-route table owns peer associations — the linkage state INV-ROUTE-02 forbids** |
| Lifecycle / state | SERVING state machine; epoch rollover within SERVING |
| **Required work** | **D-01** verbatim reply forwarding · **D-06** reverse-route tables (33 refs) · **D-07** per-session replay windows |
| **Note** | D-09 log linkage removed in Wave 0; `obs.rs` counters substituted |

### `src/daemon.rs` — 4592 LoC · EDS-002/007 · ADR-002, ADR-006, ADR-020

| Attribute | Detail |
|---|---|
| Purpose | Client daemon: datapath, circuit management, packet splitter, background tasks. |
| Owned structures | Circuit state, reply-key windows, TUN handles |
| Traits | None |
| Public / internal API | TUN read/write loops; circuit build/rotate; inbound verification |
| Dependencies (outbound) | `sphinx.rs`, `tun*.rs`, `tun_stack.rs`, `directory.rs`, `router.rs`, `morphing.rs` |
| Referenced by (inbound) | `main.rs` |
| Error handling | 23 `unwrap`, 3 `expect` |
| Concurrency model | Tokio async; many spawned background tasks |
| Memory ownership | Circuit state client-side |
| Lifecycle / state | Client state machine (`STATE_MACHINES.md` §1) |
| **Required work** | **D-02** TCP → userspace stack → direct exit, bypassing the onion path · **D-04** `0x30` handshake fallback via `use_auth` (18 refs) · **D-10** mimicry on the datagram path · **S-05** 4,592 lines |
| **Note** | Datapath diagnostics removed in Wave 0 (15 statements) |

### `src/directory.rs` — 611 LoC · EDS-005 · ADR-009, ADR-019

| Attribute | Detail |
|---|---|
| Purpose | Directory client: consensus retrieval and verification. |
| Owned structures | Pinned trust key, cached membership |
| Traits | None |
| Public / internal API | fetch, verify, pin |
| Dependencies (outbound) | `cert.rs`, `url_validation.rs` |
| Referenced by (inbound) | `daemon.rs`, `node.rs` |
| Error handling | NOT VERIFIED |
| Concurrency model | Async fetch |
| Memory ownership | Owns pinned key |
| Lifecycle / state | Fetch/verify cycle |
| **Required work** | **D-11** single-authority trust; no m-of-n threshold, no ≥3 shipped roots (C19 absent) |
| **Note** | **`ZP-C-42` is CLOSED** — `:258–264` rejects unsigned consensus, `:310` has no fallback. Do not re-implement |

### `src/forwarder.rs` — 1117 LoC · EDS-009 · ADR-014

| Attribute | Detail |
|---|---|
| Purpose | Exit NAT forwarder: TCP/UDP flow tracking and egress. |
| Owned structures | `ForwardTable` — `by_port`, `by_flow` |
| Traits | None |
| Public / internal API | `alloc_port()`, flow insert/lookup, NAT rewrite |
| Dependencies (outbound) | `ip_pkt.rs` |
| Referenced by (inbound) | `node.rs` |
| Error handling | 6 `unwrap` |
| Concurrency model | Tokio async; shared flow table |
| Memory ownership | Flow table owns port allocation state |
| Lifecycle / state | Flow lifecycle: REQUESTED → ACTIVE → RECLAIMED |
| **Required work** | **D-08** sequential `next_port` cursor · no activity isolation · egress policy path coverage NOT VERIFIED (`ZP-H-64`) |
| **Note** | Anchor `EDS-009·T06` targets the allocator directly |

### `src/replay.rs` — 204 LoC · EDS-008 · ADR-012

| Attribute | Detail |
|---|---|
| Purpose | Replay detection window. |
| Owned structures | `ReplayWindow` — set + ordering queue, 65,536 entries |
| Traits | None |
| Public / internal API | `insert()`, `contains()` |
| Dependencies (outbound) | — |
| Referenced by (inbound) | `node.rs` |
| Error handling | 0 `unwrap`; 12 asserts (test module) |
| Concurrency model | Synchronous |
| Memory ownership | Set and queue own nonces |
| Lifecycle / state | Constructed per session — **the defect** |
| **Required work** | **D-07** instantiated per session; INV-TIME-02 requires one node-global, epoch-scoped instance |
| **Note** | Anchor `EDS-008·T03` asserts construction-site count ≤ 1 |

### `src/metrics.rs` — 374 LoC · EPIC-13 · Observability plan

| Attribute | Detail |
|---|---|
| Purpose | Extended metrics server. |
| Owned structures | HTTP listener |
| Traits | None |
| Public / internal API | `/health`, `/metrics`, `/stats`, `/version` |
| Dependencies (outbound) | `node_monitor.rs` |
| Referenced by (inbound) | `main.rs` |
| Error handling | NOT VERIFIED |
| Concurrency model | Async HTTP |
| Memory ownership | — |
| Lifecycle / state | Server lifetime |
| **Required work** | Metric label allowlist NOT VERIFIED; `replay_state_bytes` absent |
| **Note** | **Binds `127.0.0.1:9091` — OBS-C3 SATISFIED.** This is correct and non-obvious; preserve it |

### `src/obs.rs` — 178 LoC · EPIC-13 · Observability plan

| Attribute | Detail |
|---|---|
| Purpose | Observability primitives — argument-free category counters. |
| Owned structures | `ObsCounters` (atomics), `ObsSnapshot` |
| Traits | None |
| Public / internal API | `event_backward_relay_reply()`, `event_discard(DiscardReason)`, `snapshot()`, `render_prometheus()` |
| Dependencies (outbound) | `std` only |
| Referenced by (inbound) | `node.rs` |
| Error handling | Infallible |
| Concurrency model | Lock-free atomics, `Ordering::Relaxed` |
| Memory ownership | `'static` counters |
| Lifecycle / state | Process lifetime |
| **Required work** | None — added in Wave 0, 3/3 tests pass under real compilation |
| **Note** | **Signatures enforce OBS-C1:** the functions take no arguments, so a caller cannot pass an identifier |

---

## 4. All modules

| Module | LoC | EDS | Governing ADR | Concurrency | Purpose |
|---|---:|---|---|---|---|
| `accounting.rs` | 674 | — | ZP-M-62 undecided | Sync / NOT VERIFIED | Bandwidth marketplace accounting — Release 8 |
| `admission.rs` | 98 | EDS-005 | ADR-019 | Sync / NOT VERIFIED | Release 9 — Lightweight node admission contr |
| `alpha_validation.rs` | 919 | test | — | Sync / NOT VERIFIED | Release 17 — Live Network Validation. |
| `bootstrap.rs` | 712 | EDS-005 | ADR-008 | Sync / NOT VERIFIED | Release 5 — Decentralized bootstrap: cache + |
| `bootstrap_registry.rs` | 396 | EDS-005 | ADR-008 | Sync / NOT VERIFIED | Release 16 — Public bootstrap registry with  |
| `cert.rs` | 1005 | EDS-005 | ADR-009 | Sync / NOT VERIFIED | ZeroCert v1 — directory-issued node certific |
| `client.rs` | 547 | EDS-002 | ADR-002 | Sync / NOT VERIFIED | Zero Protocol client. |
| `config.rs` | 262 | EDS-007 | ADR-002 | Sync / NOT VERIFIED | Zero Protocol configuration file. |
| `crypto.rs` | 891 | EDS-001 | ADR-005 | Sync / NOT VERIFIED | (no module doc) |
| `csr.rs` | 363 | EDS-005 | ADR-009 | Sync / NOT VERIFIED | ZeroCSR — Certificate Signing Request submit |
| `daemon.rs` | 4592 | EDS-002/007 | ADR-002, ADR-006 | Tokio async, many spawned tasks | Zero Protocol daemon mode. |
| `deep_tests.rs` | 1451 | test | — | Sync / NOT VERIFIED | (no module doc) |
| `dht.rs` | 1019 | EDS-005 | ADR-009 | Tokio async | Kademlia DHT for Zero Protocol — fully decen |
| `directory.rs` | 611 | EDS-005 | ADR-009, ADR-019 | Sync / NOT VERIFIED | Directory client — used by both nodes and th |
| `dns.rs` | 375 | EDS-009 | ADR-014 | Sync / NOT VERIFIED | DNS over HTTPS proxy — listens on UDP 127.0. |
| `forwarder.rs` | 1117 | EDS-009 | ADR-014 | Tokio async, shared flow table | Exit node IP forwarder — TCP/UDP connection  |
| `gossip.rs` | 420 | EDS-005 | ADR-009 | Tokio async | P2P Node Discovery via Gossip Protocol. |
| `guard.rs` | 389 | EDS-002 | ADR-010 | Sync / NOT VERIFIED | Guard node persistence — pins the first hop  |
| `hidden_service.rs` | 651 | HS | ADR-011 | Sync / NOT VERIFIED | Hidden service lifecycle for Release 4. |
| `hs_circuit.rs` | 665 | HS | ADR-011 | Sync / NOT VERIFIED | R10B-1/2 — HS-dedicated 3-hop Sphinx circuit |
| `hs_client.rs` | 280 | HS | ADR-011 | Sync / NOT VERIFIED | Client-side hidden service connection for Re |
| `hs_listener.rs` | 781 | HS | ADR-011 | Sync / NOT VERIFIED | Hidden service TCP listener for Release 4. |
| `hs_vanguard.rs` | 983 | HS | ADR-011 | Sync / NOT VERIFIED | R12-1 — Hidden service vanguard manager. |
| `identity.rs` | 302 | EDS-005 | ADR-005 | Sync / NOT VERIFIED | Node identity — deterministic NodeID, Ed2551 |
| `intro_circuit.rs` | 487 | HS | ADR-011 | Sync / NOT VERIFIED | R10A-4 — Introduction circuit framework for  |
| `intro_point.rs` | 267 | HS | ADR-011 | Sync / NOT VERIFIED | Introduction Point logic for Release 4 hidde |
| `ip_pkt.rs` | 256 | EDS-001 | ADR-003 | Sync / NOT VERIFIED | Shared IPv4/IPv6 packet helpers and circuit  |
| `ipc.rs` | 350 | EDS-007 | ADR-002 | Sync / NOT VERIFIED | IPC protocol between zero-daemon and UI clie |
| `key_protect.rs` | 420 | EDS-005 | ADR-005 | Sync / NOT VERIFIED | Platform-specific private key protection at  |
| `level_tests.rs` | 432 | test | — | Sync / NOT VERIFIED | (no module doc) |
| `lib.rs` | 54 | — | — | Sync / NOT VERIFIED | (no module doc) |
| `main.rs` | 1410 | — | — | Sync / NOT VERIFIED | Zero Protocol — entry point. |
| `metrics.rs` | 374 | EPIC-13 | OBS plan | Async HTTP | PC5-1 — Extended metrics server: /health, /m |
| `mixnet.rs` | 286 | EDS-004/006 | ADR-013, ADR-016 | Sync / NOT VERIFIED | Selective Mixnet — low-latency mixing engine |
| `morphing.rs` | 713 | EDS-008 | ADR-008 | Sync / NOT VERIFIED | Traffic morphing — makes Zero Protocol look  |
| `nat.rs` | 54 | EDS-008 | ADR-008 | Sync / NOT VERIFIED | NAT Traversal — STUN (RFC 5389) + UDP hole-p |
| `network_status.rs` | 260 | EPIC-13 | OBS plan | Sync / NOT VERIFIED | PC5-2 — Network status snapshot: reads on-di |
| `network_validation.rs` | 668 | test | — | Sync / NOT VERIFIED | Release 16 — Multi-node network validation f |
| `node.rs` | 2894 | EDS-008 | ADR-006, ADR-004 | Tokio async, per-session maps | Zero Protocol — relay node. |
| `node_ads.rs` | 879 | EDS-005 | ADR-009 | Sync / NOT VERIFIED | Release 2 — Decentralized node discovery via |
| `node_install.rs` | 518 | EPIC-13 | Installer spec | Sync / NOT VERIFIED | Release 9 — Node installation framework. |
| `node_monitor.rs` | 412 | EPIC-13 | OBS plan | Async HTTP | PC1-2 — Node monitoring: Prometheus metrics  |
| `node_ops.rs` | 1263 | EPIC-13 | OPS plan | Sync / NOT VERIFIED | Release 14 — Production node operations: doc |
| `obs.rs` | 178 | EPIC-13 | OBS plan | Lock-free atomics | Observability primitives conforming to `OBSE |
| `operational_monitor.rs` | 1021 | EPIC-13 | OPS plan | Sync / NOT VERIFIED | Release 18 — Public Alpha Operations. |
| `packet.rs` | 838 | EDS-001 | ADR-007 | Sync / NOT VERIFIED | Wire format for Zero Protocol. |
| `pq_kdf.rs` | 32 | EDS-001 | ADR-005 | Sync / NOT VERIFIED | Phase 1B PQ-authenticated circuit-key deriva |
| `pq_sphinx.rs` | 752 | EDS-001 | ADR-005 | Sync / NOT VERIFIED | R13 — Post-Quantum Sphinx (Outfox-inspired r |
| `privacy.rs` | 742 | EDS-006 | ADR-002, ADR-021 | Sync / NOT VERIFIED | Multi-Level Privacy Modes — the core policy  |
| `release_manager.rs` | 640 | EPIC-12 | ADR-015 | Sync / NOT VERIFIED | Release 15 — Channel-based release manager w |
| `release_signing.rs` | 179 | EPIC-12 | ADR-015 | Sync / NOT VERIFIED | Release 9 — Release signing and verification |
| `rendezvous.rs` | 267 | HS | ADR-011 | Sync / NOT VERIFIED | Rendezvous Point logic for Release 4 hidden  |
| `rendezvous_circuit.rs` | 502 | HS | ADR-011 | Sync / NOT VERIFIED | R10A-5 — Rendezvous circuit framework for hi |
| `replay.rs` | 204 | EDS-008 | ADR-012 | Sync / NOT VERIFIED | (no module doc) |
| `reputation.rs` | 456 | EDS-002 | ADR-010 | Sync / NOT VERIFIED | Reputation system — tracks per-node trust sc |
| `router.rs` | 134 | EDS-002 | ADR-010 | Sync / NOT VERIFIED | Adaptive Privacy Routing — builds circuit pa |
| `socks5.rs` | 851 | EDS-009 | ADR-014 | Tokio async, per-connection task | SOCKS5 proxy for Zero Protocol. |
| `sphinx.rs` | 909 | EDS-001 | ADR-003, ADR-005 | Sync / NOT VERIFIED | Sphinx packet format for Zero Protocol. |
| `stun.rs` | 191 | EDS-008 | ADR-008 | Sync / NOT VERIFIED | STUN client — RFC 5389 Binding Request/Respo |
| `tls_transport.rs` | 469 | EDS-008 | ADR-008 | Sync / NOT VERIFIED | Real TLS 1.3 transport for Zero Protocol. |
| `transport.rs` | 595 | EDS-008 | ADR-008 | Sync / NOT VERIFIED | Pluggable transports for Zero Protocol. |
| `tun.rs` | 461 | EDS-007 | ADR-020 | Sync / NOT VERIFIED | TUN interface for Zero Protocol. |
| `tun_stack.rs` | 626 | EDS-007 | ADR-001 | Tokio async | Full-tunnel TCP proxy — userspace SYN/SYN-AC |
| `tun_windows.rs` | 1040 | EDS-007 | ADR-020 | Sync / NOT VERIFIED | Windows TUN interface using wintun driver. |
| `types.rs` | 101 | — | — | Sync / NOT VERIFIED | Core types shared across all protocol layers |
| `url_validation.rs` | 164 | — | — | Sync / NOT VERIFIED | (no module doc) |
| `vpn.rs` | 366 | EDS-007 | ADR-020 | Sync / NOT VERIFIED | VPN mode — connects the TUN interface to the |
| `zero_dns.rs` | 1607 | EDS-009 | ADR-011 | Tokio async | Zero DNS — decentralized .zero domain name s |

---

## 5. Modules without an EDS owner

| Module | LoC | Disposition |
|---|---:|---|
| `accounting.rs` | 674 | Incentive layer. `ZP-M-62` retain-or-remove is **undecided** by the ARB. Not in any EDS. Do not extend |
| `url_validation.rs` | 164 | Utility |
| `deep_tests.rs`, `level_tests.rs`, `alpha_validation.rs`, `network_validation.rs` | 3,470 | **Test scaffold inside `src/`** — 7.7% of production code. Ships in release builds unless feature-gated; gating NOT VERIFIED (TD-06) |

---

## 6. Hidden-service subsystem

Nine modules, 4,883 LoC: `hidden_service.rs`, `hs_circuit.rs`, `hs_client.rs`, `hs_listener.rs`,
`hs_vanguard.rs`, `intro_circuit.rs`, `intro_point.rs`, `rendezvous.rs`, `rendezvous_circuit.rs`.

Governed by ADR-011. `ARCHITECTURE_FREEZE_REPORT_V1.0.md` §11 sequences this work **after**
all-user changes, and `ZP-H-49` (lookup address disclosure) remains open. Catalogued here;
not audited against requirements — **NOT VERIFIED**.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | Blueprint | Initial module architecture, 68/68 modules. |
