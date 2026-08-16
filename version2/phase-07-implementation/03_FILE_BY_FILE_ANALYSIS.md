# 03 — File-by-File Analysis

**Architecture baseline:** Zero Protocol V1.0 (READ ONLY) · **Date:** 2026-07-31

## Method and depth

Every file in the repository is enumerated below. For each, the attributes establishable by
inspection in this pass are recorded. Attributes requiring line-by-line reading of all 71,046 lines
— per-file inbound/outbound call graphs, memory-ownership analysis, concurrency analysis — are marked
**NOT VERIFIED** where not established. That is an audit gap, recorded honestly rather than filled by
inference.

Deep narrative analysis was performed on the eight highest-risk modules (§2). The remainder are
catalogued with evidenced attributes (§3–§6).

---

## 1. Census

| Category | Files | Lines |
|---|---:|---:|
| Production Rust | 67 | 44,796 |
| Integration tests | 84 | 26,250 |
| CI workflows | 2 | — |
| Shell scripts | 5 | — |
| Cargo manifests | 2 | — |
| Markdown | 403 | — |
| Dockerfiles | **0** | — |
| Benchmarks | **0** | — |
| Fuzz targets | **0** | — |

---

## 2. Deep analysis — highest-risk modules

### `src/sphinx.rs` — 909 LoC

| Attribute | Finding |
|---|---|
| Purpose | Sphinx packet construction and per-hop processing. |
| Responsibilities | Construct packet; process at hop; derive hop keys; compute/verify MAC; generate filler. |
| Referenced by | `node.rs` (relay processing), `daemon.rs` (construction), `pq_sphinx.rs` |
| References | `crypto.rs`, `types.rs` |
| Security impact | **Highest.** Carries routing unlinkability. MAC verified to cover full `beta` including filler (RS-03) — correct. |
| Concurrency | Synchronous, per-packet, no shared mutable state observed. |
| Memory ownership | Fixed-size arrays for header; payload owned per call. NOT VERIFIED for zeroisation coverage. |
| Error handling | **S-02: 30 asserts, 9 `panic!`, 16 `expect`, 4 `unwrap` on a network-reachable path.** INV-IMPL-02 risk. |
| Logging | None in hot path. |
| Metrics | None. |
| Testing | Unit tests present; **no invariant-named assertion for wire-length invariance**. |
| **Completeness / debt** | **D-05** per-hop AEAD expands payload — INV-WIRE-01 violated. |
| **Missing work** | Replace per-hop AEAD with length-preserving transform; remove panic constructs; add wire-length assertion. |

### `src/node.rs` — 2961 LoC

| Attribute | Finding |
|---|---|
| Purpose | Relay node: dispatch loop, session handling, reply relaying, cover emission. |
| Responsibilities | Message-byte dispatch; handshake handling; Sphinx forward/exit; reply relay; DHT/gossip; cover traffic. |
| Referenced by | `main.rs` |
| References | `sphinx.rs`,`packet.rs`,`replay.rs`,`dht.rs`,`gossip.rs`,`forwarder.rs`,`mixnet.rs` |
| Security impact | **Highest.** Contains D-01, D-06, D-07, D-09 simultaneously. |
| Concurrency | Tokio async; per-session state in maps; cover task on `interval` timer. |
| Memory ownership | Reverse-route table owns peer associations — **the linkage state INV-ROUTE-02 forbids**. |
| Error handling | 14 `unwrap`, 4 `expect`, 10 asserts, 3 `panic!`. |
| Logging | 131 `eprintln!`. **`:1814` emits `cid`+`from`+`upstream` in one record — OBS-C1 violation (D-09).** |
| Metrics | Feeds `node_monitor.rs`. |
| Testing | Integration tests present; no statelessness assertion. |
| **Completeness / debt** | **D-01** verbatim reply forwarding; **D-06** reverse-route tables (33 refs); **D-07** per-session replay windows. |
| **Missing work** | Remove reverse-route tables; implement duplex reply header; node-global replay; redact `:1814`. |

### `src/daemon.rs` — 4676 LoC

| Attribute | Finding |
|---|---|
| Purpose | Client daemon: datapath, circuit management, packet splitter, background tasks. |
| Responsibilities | TUN read/write; packet splitting; circuit build/rotate; inbound reply verification; kill switch. |
| Referenced by | `main.rs` |
| References | `sphinx.rs`,`tun*.rs`,`tun_stack.rs`,`directory.rs`,`router.rs`,`morphing.rs` |
| Security impact | **Highest.** Contains D-02, D-04, D-10, D-12. |
| Concurrency | Tokio async; many spawned background tasks. |
| Memory ownership | Circuit state client-side; reply-key windows. |
| Error handling | 23 `unwrap`, 3 `expect`. |
| Logging | 181 `eprintln!` incl. `REPLY_DIAG`/`L2_ICMP_TRACE` at 10 sites (D-12). |
| Metrics | Limited. |
| Testing | Integration tests present. |
| **Completeness / debt** | **D-02** TCP → userspace stack → direct exit; **D-04** `0x30` fallback; **D-10** mimicry on datagram path; **S-05** 4,676 LoC. |
| **Missing work** | Route TCP through the onion path; delete fallback; remove diagnostics; split module. |

### `src/directory.rs` — 611 LoC

| Attribute | Finding |
|---|---|
| Purpose | Directory client: consensus retrieval and verification. |
| Responsibilities | Fetch consensus; verify signature; TOFU pin; reject unsigned. |
| Referenced by | `daemon.rs`,`node.rs` |
| References | `cert.rs`,`url_validation.rs` |
| Security impact | **High.** Path integrity depends on it. |
| Concurrency | Async fetch. |
| Memory ownership | Owns pinned key. |
| Error handling | NOT VERIFIED. |
| Logging | Present. |
| Metrics | None. |
| Testing | Tests present. |
| **Completeness / debt** | **`ZP-C-42` CLOSED** — `:258–264` rejects unsigned consensus; `:310` no fallback. **D-11 open** — single authority, no threshold. |
| **Missing work** | Implement m-of-n threshold verification and ≥3 shipped trust roots (C19). |

### `src/forwarder.rs` — 1117 LoC

| Attribute | Finding |
|---|---|
| Purpose | Exit NAT forwarder: TCP/UDP flow tracking and egress. |
| Responsibilities | Flow table; port allocation; NAT rewrite; reply MAC. |
| Referenced by | `node.rs` |
| References | `ip_pkt.rs` |
| Security impact | **High.** Operator legal exposure; user activity linkage. |
| Concurrency | Async; shared flow table. |
| Memory ownership | Flow table owns port cursor. |
| Error handling | 6 `unwrap`. |
| Logging | Minimal. |
| Metrics | Limited. |
| Testing | Tests present. |
| **Completeness / debt** | **D-08** sequential `next_port` (7 refs); **no activity isolation**; egress policy path coverage NOT VERIFIED (`ZP-H-64`). |
| **Missing work** | Randomise allocation from a shared pool; single egress enforcement point; per-client quotas. |

### `src/replay.rs` — 204 LoC

| Attribute | Finding |
|---|---|
| Purpose | Replay detection window. |
| Responsibilities | Insert/check nonce; FIFO eviction; persistence. |
| Referenced by | `node.rs` |
| References | — |
| Security impact | High. |
| Concurrency | Sync. |
| Memory ownership | Set + queue own nonces. |
| Error handling | 0 `unwrap`; 12 asserts. |
| Logging | None. |
| Metrics | Feeds monitor. |
| Testing | Tests present. |
| **Completeness / debt** | **D-07** instantiated per session — INV-TIME-02 requires node-global. |
| **Missing work** | Single node-global instance; epoch-scoped wholesale discard. |

### `src/metrics.rs` — 374 LoC

| Attribute | Finding |
|---|---|
| Purpose | Extended metrics server. |
| Responsibilities | `/health`, `/metrics`, `/stats`, `/version`; Prometheus rendering. |
| Referenced by | `main.rs` |
| References | `node_monitor.rs` |
| Security impact | Medium. |
| Concurrency | Async HTTP. |
| Memory ownership | — |
| Error handling | NOT VERIFIED. |
| Logging | 2 `println!` at startup. |
| Metrics | **This is the metrics layer.** |
| Testing | Tests present. |
| **Completeness / debt** | **Binds `127.0.0.1:9091` (`:269`) — OBS-C3 SATISFIED.** Label allowlist NOT VERIFIED. |
| **Missing work** | Verify no peer/circuit/destination labels; add `replay_state_bytes`. |

### `src/node_install.rs` — 518 LoC

| Attribute | Finding |
|---|---|
| Purpose | Node installation framework. |
| Responsibilities | Identity generation; config write; systemd unit; backup timer. |
| Referenced by | `main.rs` |
| References | `identity.rs`,`key_protect.rs` |
| Security impact | Medium. |
| Concurrency | Sync. |
| Memory ownership | Owns generated identity. |
| Error handling | NOT VERIFIED. |
| Logging | Summary printing. |
| Metrics | None. |
| Testing | Tests NOT VERIFIED. |
| **Completeness / debt** | Framework present; **interactive `zpctl setup` / `npx` UX absent (0 refs)**; consent step, prerequisite detection, health self-check, approval polling all absent. |
| **Missing work** | Build installer per `OPERATOR_INSTALLER_SPECIFICATION.md`. |

---

## 3. All production modules

Attributes: LoC and purpose evidenced. Call graph, concurrency, and memory ownership **NOT VERIFIED**
except for the eight modules in §2.

| File | LoC | Purpose |
|---|---:|---|
| `src/accounting.rs` | 674 | Bandwidth marketplace accounting — Release 8. |
| `src/admission.rs` | 98 | Release 9 — Lightweight node admission control. |
| `src/alpha_validation.rs` | 919 | Release 17 — Live Network Validation. |
| `src/bootstrap.rs` | 712 | Release 5 — Decentralized bootstrap: cache + directory.zero + hardcode |
| `src/bootstrap_registry.rs` | 396 | Release 16 — Public bootstrap registry with health tracking and rotati |
| `src/cert.rs` | 1005 | ZeroCert v1 — directory-issued node certificate. |
| `src/client.rs` | 547 | Zero Protocol client. |
| `src/config.rs` | 262 | Zero Protocol configuration file. |
| `src/crypto.rs` | 891 | (no module doc) |
| `src/csr.rs` | 363 | ZeroCSR — Certificate Signing Request submitted by a node to the direc |
| `src/daemon.rs` | 4676 | Zero Protocol daemon mode. |
| `src/deep_tests.rs` | 1451 | (no module doc) |
| `src/dht.rs` | 1019 | Kademlia DHT for Zero Protocol — fully decentralised peer discovery. |
| `src/directory.rs` | 611 | Directory client — used by both nodes and the routing client. |
| `src/dns.rs` | 375 | DNS over HTTPS proxy — listens on UDP 127.0.0.1:5354 (and relays :53 o |
| `src/forwarder.rs` | 1117 | Exit node IP forwarder — TCP/UDP connection tracking. |
| `src/gossip.rs` | 420 | P2P Node Discovery via Gossip Protocol. |
| `src/guard.rs` | 389 | Guard node persistence — pins the first hop across sessions. |
| `src/hidden_service.rs` | 651 | Hidden service lifecycle for Release 4. |
| `src/hs_circuit.rs` | 665 | R10B-1/2 — HS-dedicated 3-hop Sphinx circuit builder. |
| `src/hs_client.rs` | 280 | Client-side hidden service connection for Release 4. |
| `src/hs_listener.rs` | 781 | Hidden service TCP listener for Release 4. |
| `src/hs_vanguard.rs` | 983 | R12-1 — Hidden service vanguard manager. |
| `src/identity.rs` | 302 | Node identity — deterministic NodeID, Ed25519-anchored key bundle. |
| `src/intro_circuit.rs` | 487 | R10A-4 — Introduction circuit framework for hidden-service anonymity. |
| `src/intro_point.rs` | 267 | Introduction Point logic for Release 4 hidden services. |
| `src/ip_pkt.rs` | 256 | Shared IPv4/IPv6 packet helpers and circuit return-address encoding. |
| `src/ipc.rs` | 350 | IPC protocol between zero-daemon and UI clients (menu bar app, CLI). |
| `src/key_protect.rs` | 420 | Platform-specific private key protection at rest. |
| `src/level_tests.rs` | 432 | (no module doc) |
| `src/lib.rs` | 53 | (no module doc) |
| `src/main.rs` | 1409 | Zero Protocol — entry point. |
| `src/metrics.rs` | 374 | PC5-1 — Extended metrics server: /health, /metrics, /stats, /version e |
| `src/mixnet.rs` | 286 | Selective Mixnet — low-latency mixing engine. |
| `src/morphing.rs` | 713 | Traffic morphing — makes Zero Protocol look like TLS 1.3 HTTPS traffic |
| `src/nat.rs` | 54 | NAT Traversal — STUN (RFC 5389) + UDP hole-punching + keepalive. |
| `src/network_status.rs` | 260 | PC5-2 — Network status snapshot: reads on-disk stores and presents a s |
| `src/network_validation.rs` | 668 | Release 16 — Multi-node network validation framework. |
| `src/node.rs` | 2961 | Zero Protocol — relay node. |
| `src/node_ads.rs` | 879 | Release 2 — Decentralized node discovery via infrastructure DHT domain |
| `src/node_install.rs` | 518 | Release 9 — Node installation framework. |
| `src/node_monitor.rs` | 412 | PC1-2 — Node monitoring: Prometheus metrics endpoint + health check. |
| `src/node_ops.rs` | 1263 | Release 14 — Production node operations: doctor, upgrade, backup, rest |
| `src/operational_monitor.rs` | 1021 | Release 18 — Public Alpha Operations. |
| `src/packet.rs` | 838 | Wire format for Zero Protocol. |
| `src/pq_kdf.rs` | 32 | Phase 1B PQ-authenticated circuit-key derivation. |
| `src/pq_sphinx.rs` | 752 | R13 — Post-Quantum Sphinx (Outfox-inspired routing-layer PQ hardening) |
| `src/privacy.rs` | 742 | Multi-Level Privacy Modes — the core policy layer for Zero Protocol. |
| `src/release_manager.rs` | 640 | Release 15 — Channel-based release manager with enforced signature ver |
| `src/release_signing.rs` | 179 | Release 9 — Release signing and verification. |
| `src/rendezvous.rs` | 267 | Rendezvous Point logic for Release 4 hidden services. |
| `src/rendezvous_circuit.rs` | 502 | R10A-5 — Rendezvous circuit framework for hidden-service anonymity. |
| `src/replay.rs` | 204 | (no module doc) |
| `src/reputation.rs` | 456 | Reputation system — tracks per-node trust scores. |
| `src/router.rs` | 134 | Adaptive Privacy Routing — builds circuit paths based on PrivacyLevel. |
| `src/socks5.rs` | 851 | SOCKS5 proxy for Zero Protocol. |
| `src/sphinx.rs` | 909 | Sphinx packet format for Zero Protocol. |
| `src/stun.rs` | 191 | STUN client — RFC 5389 Binding Request/Response. |
| `src/tls_transport.rs` | 469 | Real TLS 1.3 transport for Zero Protocol. |
| `src/transport.rs` | 595 | Pluggable transports for Zero Protocol. |
| `src/tun.rs` | 461 | TUN interface for Zero Protocol. |
| `src/tun_stack.rs` | 626 | Full-tunnel TCP proxy — userspace SYN/SYN-ACK for IPv4 and IPv6 over Z |
| `src/tun_windows.rs` | 1040 | Windows TUN interface using wintun driver. |
| `src/types.rs` | 101 | Core types shared across all protocol layers. |
| `src/url_validation.rs` | 164 | (no module doc) |
| `src/vpn.rs` | 366 | VPN mode — connects the TUN interface to the Zero Protocol circuit. |
| `src/zero_dns.rs` | 1607 | Zero DNS — decentralized .zero domain name system over Kademlia DHT. |

---

## 4. Integration tests — 84 files, 26,250 lines

**Naming is release-phase oriented, not EDS oriented.** No test file maps to an EDS requirement ID,
so compliance coverage cannot be computed from filenames. This is the primary obstacle to measuring
conformance progress.

| Test file | Lines |
|---|---:|
| `tests/auth05_tests.rs` | 105 |
| `tests/beta_phase1_tests.rs` | 496 |
| `tests/beta_phase2_tests.rs` | 302 |
| `tests/c04_4_kdf_tests.rs` | 271 |
| `tests/crypto03_04_phasea_tests.rs` | 177 |
| `tests/crypto03_04_phasec_tests.rs` | 354 |
| `tests/handshake_auth_fixes.rs` | 802 |
| `tests/handshake_auth_tests.rs` | 353 |
| `tests/handshake_runtime_validation.rs` | 779 |
| `tests/ipc_auth_tests.rs` | 230 |
| `tests/key_protect_tests.rs` | 202 |
| `tests/kx_kat_tests.rs` | 446 |
| `tests/obfs4_nonce_tests.rs` | 412 |
| `tests/pc2_hardening_tests.rs` | 171 |
| `tests/phase1a_cert_tests.rs` | 831 |
| `tests/rekey_auth_tests.rs` | 250 |
| `tests/release10a_descriptor_replay_tests.rs` | 305 |
| `tests/release10b_e2e_hidden_service_tests.rs` | 563 |
| `tests/release10b_intro_circuit_tests.rs` | 212 |
| `tests/release10b_introduce2_tests.rs` | 236 |
| `tests/release10b_introduce_tests.rs` | 181 |
| `tests/release10b_rendezvous1_tests.rs` | 252 |
| `tests/release10b_rendezvous2_tests.rs` | 282 |
| `tests/release10b_rendezvous_circuit_tests.rs` | 208 |
| `tests/release10b_splice_tests.rs` | 207 |
| `tests/release10c_e2e_hidden_service_tests.rs` | 326 |
| `tests/release10c_intro_runtime_tests.rs` | 201 |
| `tests/release10c_introduce1_runtime_tests.rs` | 222 |
| `tests/release10c_introduce2_runtime_tests.rs` | 181 |
| `tests/release10c_rendezvous1_runtime_tests.rs` | 200 |
| `tests/release10c_rendezvous2_runtime_tests.rs` | 284 |
| `tests/release10c_rendezvous_runtime_tests.rs` | 257 |
| `tests/release10c_splice_tests.rs` | 236 |
| `tests/release11_e2e_hidden_service_runtime_tests.rs` | 248 |
| `tests/release11_hs_circuit_runtime_tests.rs` | 178 |
| `tests/release11_intro_manager_runtime_tests.rs` | 116 |
| `tests/release11_intro_selection_tests.rs` | 140 |
| `tests/release11_rendezvous_runtime_tests.rs` | 129 |
| `tests/release11_zero_proxy_removal_tests.rs` | 116 |
| `tests/release12_vanguard_tests.rs` | 373 |
| `tests/release13_compatibility_tests.rs` | 243 |
| `tests/release13_nodead_tests.rs` | 199 |
| `tests/release13_pq_sphinx_tests.rs` | 343 |
| `tests/release14_smoke_tests.rs` | 415 |
| `tests/release15_operator_tests.rs` | 358 |
| `tests/release16_network_tests.rs` | 282 |
| `tests/release16a_remediation_tests.rs` | 200 |
| `tests/release17_alpha_validation_tests.rs` | 198 |
| `tests/release18_operations_tests.rs` | 326 |
| `tests/release19_remediation_tests.rs` | 467 |
| `tests/release2_f1_tests.rs` | 350 |
| `tests/release2_tests.rs` | 317 |
| `tests/release3_address_validation_tests.rs` | 99 |
| `tests/release3_bootstrap_tests.rs` | 174 |
| `tests/release3_cache_tests.rs` | 162 |
| `tests/release3_srv_tests.rs` | 139 |
| `tests/release3_ttl_tests.rs` | 170 |
| `tests/release4_dht_tests.rs` | 150 |
| `tests/release4_types_tests.rs` | 531 |
| `tests/release4b_a1_nonce_tests.rs` | 13 |
| `tests/release4b_a3_descriptor_tests.rs` | 225 |
| `tests/release4c_e2e_tests.rs` | 443 |
| `tests/release5_directory_tests.rs` | 710 |
| `tests/release6_reputation_tests.rs` | 799 |
| `tests/release8_accounting_tests.rs` | 856 |
| `tests/release8a_runtime_tests.rs` | 736 |
| `tests/release8b_zero_proxy_tests.rs` | 156 |
| `tests/release9_admission_tests.rs` | 211 |
| `tests/release9_crypto_migration_tests.rs` | 229 |
| `tests/release9_hardening_tests.rs` | 186 |
| `tests/release9_install_tests.rs` | 237 |
| `tests/release9_release_signing_tests.rs` | 285 |
| `tests/release9_reputation_migration_tests.rs` | 296 |
| `tests/replay_hardening_tests.rs` | 359 |
| `tests/return_tag_tests.rs` | 318 |
| `tests/rustcrypto_phaseb_tests.rs` | 198 |
| `tests/rustcrypto_phasec_tests.rs` | 425 |
| `tests/rustcrypto_phased_tests.rs` | 530 |
| `tests/scalarmult_kat_tests.rs` | 265 |
| `tests/tls_circuit_auth_tests.rs` | 563 |
| `tests/tls_integration.rs` | 166 |
| `tests/tls_key_hardening_tests.rs` | 118 |
| `tests/w2_crypto_fix_tests.rs` | 511 |
| `tests/zero_dns_tests.rs` | 458 |

---

## 5. Configuration, CI, scripts

| File | Purpose | Finding |
|---|---|---|
| `Cargo.toml` | Workspace manifest | **No `proptest`, `criterion`, `arbitrary`, `tracing`, `log`** |
| `Cargo.lock` | Dependency lock | Present |
| `deny.toml` | cargo-deny policy | Present; enforced in CI |
| `.github/workflows/ci.yml` | CI | 7 jobs: fmt, clippy, build, test-linux, test-windows, audit, deny |
| `.github/workflows/project-tracker.yml` | Project automation | Not a quality gate |
| `deploy_nodes.sh` | Node distribution | Present |
| `deploy/key-rotation.sh` | Key rotation | Present |
| `deploy/backup-verify.sh` | Backup verification | Present |
| `deploy/release-publish.sh` | Release publication | Present |
| `scripts/update_claude_md.sh` | Doc automation | Not a quality gate |
| `release.json` / `release.sig` | Release manifest | Present |

**CI gaps vs `CICD_DESIGN.md`:** no fuzzing, no compliance tests, no regression anchors, no coverage
reporting, no benchmarks, no artefact/reproducibility stage, **no architecture guard**.

---

## 6. Documentation — 403 markdown files

| Group | Finding |
|---|---|
| `version2/**` | The frozen architecture and programme. **READ ONLY** — untouched by this audit |
| Root (`README.md`, `README1.md`, `CLAUDE.md`, `ZERO_PROTOCOL_KNOWLEDGE.md`) | Predate V1.0. **Contain constants the architecture supersedes** (Appendix B of the V1 spec records the discrepancies). Correcting them is backlog item, not architecture change |
| `docs/`, `paper/` | Pre-V1.0 design material |
| Root audit files | Historical audit artefacts, superseded by `version2/` |

**403 markdown files is itself a finding.** Multiple documents describe protocol constants, and only
`version2/` is authoritative. Contradictory documentation in the repository root is how the original
specification/code divergence arose.

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-31 | Audit team | Full enumeration; deep analysis on 8 modules. |
