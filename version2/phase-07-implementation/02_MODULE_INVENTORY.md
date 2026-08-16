# 02 — Module Inventory

**Architecture baseline:** Zero Protocol V1.0 (READ ONLY) · **Date:** 2026-07-31

All 67 production modules. `unwr` = `unwrap()` count · `log` = `println!`+`eprintln!` count ·
`pub` = public function count. Status per `01_IMPLEMENTATION_AUDIT.md` §0.

---

| Module | LoC | EDS | Purpose | pub | unwr | log | Status |
|---|---:|---|---|---:|---:|---:|---|
| `accounting.rs` | 674 | — | Bandwidth marketplace accounting — Release 8. | 31 | 0 | 29 | Present |
| `admission.rs` | 98 | EDS-005 | Release 9 — Lightweight node admission control. | 7 | 0 | 0 | Present |
| `alpha_validation.rs` | 919 | test | Release 17 — Live Network Validation. | 5 | 0 | 24 | Test scaffold |
| `bootstrap.rs` | 712 | EDS-005 | Release 5 — Decentralized bootstrap: cache + directo | 18 | 2 | 22 | Present |
| `bootstrap_registry.rs` | 396 | EDS-005 | Release 16 — Public bootstrap registry with health t | 16 | 3 | 0 | Present |
| `cert.rs` | 1005 | EDS-005 | ZeroCert v1 — directory-issued node certificate. | 10 | 3 | 0 | Present |
| `client.rs` | 547 | EDS-002 | Zero Protocol client. | 2 | 8 | 46 | Present |
| `config.rs` | 262 | EDS-007 | Zero Protocol configuration file. | 5 | 0 | 3 | Present |
| `crypto.rs` | 891 | EDS-001 | (no module doc) | 20 | 10 | 3 | Present |
| `csr.rs` | 363 | EDS-005 | ZeroCSR — Certificate Signing Request submitted by a | 5 | 1 | 0 | Present |
| `daemon.rs` | 4676 | EDS-002/007 | Zero Protocol daemon mode. | 6 | 23 | 208 | **Drift** |
| `deep_tests.rs` | 1451 | test | (no module doc) | 0 | 26 | 0 | Test scaffold |
| `dht.rs` | 1019 | EDS-005 | Kademlia DHT for Zero Protocol — fully decentralised | 32 | 1 | 5 | Present |
| `directory.rs` | 611 | EDS-005 | Directory client — used by both nodes and the routin | 7 | 2 | 3 | Present |
| `dns.rs` | 375 | EDS-009 | DNS over HTTPS proxy — listens on UDP 127.0.0.1:5354 | 2 | 4 | 12 | Present |
| `forwarder.rs` | 1117 | EDS-009 | Exit node IP forwarder — TCP/UDP connection tracking | 16 | 6 | 10 | **Drift** |
| `gossip.rs` | 420 | EDS-005 | P2P Node Discovery via Gossip Protocol. | 17 | 0 | 9 | Present |
| `guard.rs` | 389 | EDS-002 | Guard node persistence — pins the first hop across s | 12 | 2 | 3 | Present |
| `hidden_service.rs` | 651 | HS | Hidden service lifecycle for Release 4. | 9 | 6 | 8 | Present |
| `hs_circuit.rs` | 665 | HS | R10B-1/2 — HS-dedicated 3-hop Sphinx circuit builder | 12 | 3 | 0 | Present |
| `hs_client.rs` | 280 | HS | Client-side hidden service connection for Release 4. | 4 | 15 | 1 | Present |
| `hs_listener.rs` | 781 | HS | Hidden service TCP listener for Release 4. | 6 | 14 | 12 | Present |
| `hs_vanguard.rs` | 983 | HS | R12-1 — Hidden service vanguard manager. | 19 | 47 | 8 | Present |
| `identity.rs` | 302 | EDS-005 | Node identity — deterministic NodeID, Ed25519-anchor | 7 | 0 | 0 | Present |
| `intro_circuit.rs` | 487 | HS | R10A-4 — Introduction circuit framework for hidden-s | 18 | 11 | 0 | Present |
| `intro_point.rs` | 267 | HS | Introduction Point logic for Release 4 hidden servic | 8 | 15 | 1 | Present |
| `ip_pkt.rs` | 256 | EDS-001 | Shared IPv4/IPv6 packet helpers and circuit return-a | 14 | 0 | 1 | Present |
| `ipc.rs` | 350 | EDS-007 | IPC protocol between zero-daemon and UI clients (men | 9 | 0 | 2 | Present |
| `key_protect.rs` | 420 | EDS-005 | Platform-specific private key protection at rest. | 10 | 3 | 0 | Present |
| `level_tests.rs` | 432 | test | (no module doc) | 0 | 0 | 0 | Test scaffold |
| `lib.rs` | 53 | — | (no module doc) | 0 | 0 | 0 | Present |
| `main.rs` | 1409 | — | Zero Protocol — entry point. | 0 | 2 | 215 | Present |
| `metrics.rs` | 374 | EPIC-13 | PC5-1 — Extended metrics server: /health, /metrics,  | 9 | 0 | 5 | Present |
| `mixnet.rs` | 286 | EDS-004/006 | Selective Mixnet — low-latency mixing engine. | 7 | 2 | 0 | Present |
| `morphing.rs` | 713 | EDS-008 | Traffic morphing — makes Zero Protocol look like TLS | 8 | 4 | 0 | Present |
| `nat.rs` | 54 | EDS-008 | NAT Traversal — STUN (RFC 5389) + UDP hole-punching  | 3 | 0 | 0 | Present |
| `network_status.rs` | 260 | EPIC-13 | PC5-2 — Network status snapshot: reads on-disk store | 4 | 1 | 10 | Present |
| `network_validation.rs` | 668 | test | Release 16 — Multi-node network validation framework | 18 | 0 | 26 | Test scaffold |
| `node.rs` | 2961 | EDS-008 | Zero Protocol — relay node. | 4 | 14 | 179 | **Drift** |
| `node_ads.rs` | 879 | EDS-005 | Release 2 — Decentralized node discovery via infrast | 25 | 8 | 15 | Present |
| `node_install.rs` | 518 | EPIC-13 | Release 9 — Node installation framework. | 17 | 0 | 20 | Present |
| `node_monitor.rs` | 412 | EPIC-13 | PC1-2 — Node monitoring: Prometheus metrics endpoint | 6 | 0 | 3 | Present |
| `node_ops.rs` | 1263 | EPIC-13 | Release 14 — Production node operations: doctor, upg | 26 | 13 | 38 | Present |
| `operational_monitor.rs` | 1021 | EPIC-13 | Release 18 — Public Alpha Operations. | 11 | 0 | 15 | Present |
| `packet.rs` | 838 | EDS-001 | Wire format for Zero Protocol. | 12 | 0 | 0 | Present |
| `pq_kdf.rs` | 32 | EDS-001 | Phase 1B PQ-authenticated circuit-key derivation. | 1 | 0 | 0 | Present |
| `pq_sphinx.rs` | 752 | EDS-001 | R13 — Post-Quantum Sphinx (Outfox-inspired routing-l | 7 | 4 | 0 | Present |
| `privacy.rs` | 742 | EDS-006 | Multi-Level Privacy Modes — the core policy layer fo | 24 | 2 | 0 | Present |
| `release_manager.rs` | 640 | EPIC-13 | Release 15 — Channel-based release manager with enfo | 28 | 0 | 12 | Present |
| `release_signing.rs` | 179 | EPIC-13 | Release 9 — Release signing and verification. | 11 | 0 | 0 | Present |
| `rendezvous.rs` | 267 | HS | Rendezvous Point logic for Release 4 hidden services | 10 | 20 | 0 | Present |
| `rendezvous_circuit.rs` | 502 | HS | R10A-5 — Rendezvous circuit framework for hidden-ser | 17 | 9 | 0 | Present |
| `replay.rs` | 204 | EDS-001/008 | (no module doc) | 7 | 0 | 3 | Present |
| `reputation.rs` | 456 | EDS-002 | Reputation system — tracks per-node trust scores. | 26 | 0 | 6 | Present |
| `router.rs` | 134 | EDS-002 | Adaptive Privacy Routing — builds circuit paths base | 5 | 0 | 0 | Present |
| `socks5.rs` | 851 | EDS-009 | SOCKS5 proxy for Zero Protocol. | 2 | 2 | 25 | Present |
| `sphinx.rs` | 909 | EDS-001 | Sphinx packet format for Zero Protocol. | 12 | 4 | 6 | Present |
| `stun.rs` | 191 | EDS-008 | STUN client — RFC 5389 Binding Request/Response. | 2 | 1 | 2 | Present |
| `tls_transport.rs` | 469 | EDS-008 | Real TLS 1.3 transport for Zero Protocol. | 9 | 0 | 7 | Present |
| `transport.rs` | 595 | EDS-008 | Pluggable transports for Zero Protocol. | 11 | 3 | 6 | Present |
| `tun.rs` | 461 | EDS-007 | TUN interface for Zero Protocol. | 19 | 0 | 40 | Present |
| `tun_stack.rs` | 626 | EDS-007 | Full-tunnel TCP proxy — userspace SYN/SYN-ACK for IP | 1 | 0 | 5 | Present |
| `tun_windows.rs` | 1040 | EDS-007 | Windows TUN interface using wintun driver. | 16 | 0 | 125 | Present |
| `types.rs` | 101 | — | Core types shared across all protocol layers. | 4 | 0 | 0 | Present |
| `url_validation.rs` | 164 | — | (no module doc) | 1 | 0 | 0 | Present |
| `vpn.rs` | 366 | EDS-002 | VPN mode — connects the TUN interface to the Zero Pr | 3 | 5 | 21 | Present |
| `zero_dns.rs` | 1607 | EDS-009 | Zero DNS — decentralized .zero domain name system ov | 58 | 19 | 1 | Present |
| **Total** | **44796** | | | | **318** | **1195** | |

---

## Modules with confirmed architectural drift

| Module | Drift | Detail |
|---|---|---|
| `node.rs` | D-01, D-06, D-07, D-09 | Verbatim reply forwarding; reverse-route tables (33 refs); per-session replay windows; log record at `:1814` pairing `cid`+`from`+`upstream` |
| `daemon.rs` | D-02, D-04, D-10, D-12 | TCP splitter to direct exit; `0x30` fallback; mimicry on datagram path; `REPLY_DIAG`/`L2_ICMP_TRACE` at 10 sites |
| `sphinx.rs` | D-05, S-02 | Per-hop payload AEAD expands packet; 30 asserts + 9 `panic!` + 16 `expect` on a network-reachable path |
| `forwarder.rs` | D-08 | Sequential `next_port` cursor |
| `mixnet.rs` | D-03 | Fixed-interval additive cover; no ladder, no epochs |
| `directory.rs` | D-11 | Signed consensus correct; **no threshold, no ≥3 trust roots** |

---

## Modules with no EDS owner

| Module | LoC | Disposition |
|---|---:|---|
| `accounting.rs` | 674 | Incentive layer — ARB-025/`ZP-M-62` retain-or-remove **undecided**. Not in any EDS |
| `url_validation.rs` | 164 | Utility |
| `deep_tests.rs` | 1451 | Test scaffold inside `src/` — should live in `tests/` |
| `level_tests.rs` | 432 | As above |
| `alpha_validation.rs` | 919 | Release-phase validation harness |
| `network_validation.rs` | 668 | Release-phase validation harness |

**3,470 LoC of test/validation scaffold resides in `src/`** — 7.7% of production code. It ships in the
production build unless feature-gated; gating was NOT VERIFIED.

---

## Hidden-service subsystem

Nine modules, 4,883 LoC. Not mapped to an EDS: `ARCHITECTURE_FREEZE_REPORT_V1.0.md` §11 sequences
hidden-service work after all-user changes, and `ZP-H-49` remains open. Catalogued, not audited against
requirements in this pass — **NOT VERIFIED**.

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-31 | Audit team | Initial inventory, 67/67 modules. |
