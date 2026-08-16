# Zero Protocol V3 Legacy Code Retirement Audit

**Date:** 2026-08-16  
**Scope:** Complete Codebase Inventory of 109 Source Files in `src/`, Module Trees, Callers, Test References, V2 Legacy Identification, and Phased Retirement Plan  
**Audit Standard:** Read-Only Exhaustive Static Analysis & Verification  

---

## 1. Executive Summary

This audit performs an exhaustive, evidence-based inventory of all 109 source files located in the `src/` directory of the Zero Protocol repository.

### Inventory Breakdown
- **Total Source Files in `src/`:** 109 files (67,019 lines of code)
- **Integration Test Files in `tests/`:** 101 test suites
- **Category A (V3 Active Runtime):** 38 files (26,850 lines of code)
- **Category B (V3 Support / Subsystem Libraries):** 60 files (32,657 lines of code)
- **Category C (Required Test Support):** 5 files (4,451 lines of code)
- **Category D (Legacy V2 Still Required During Transition):** 6 files (3,061 lines of code)
- **Category E (Dead / Unused / Safe to Delete Immediately):** 0 files (0 lines of code) — *Every file is currently declared in the module tree and referenced.*
- **Category F (Unknown / Needs Manual Review):** 0 files (All files categorized with verifiable caller evidence).

---

## 2. Classification Definitions

| Category | Description | Policy |
|---|---|---|
| **A** | **V3 Active Runtime** | Core V3 protocol implementation (handshake, wire cells, forward/backward onion, daemon, node loop, consensus, ZDIL). Strictly protected. |
| **B** | **V3 Support / Library** | Active supporting modules (crypto, identity, config, hidden services, transports, economics, routing, monitors). |
| **C** | **Required Test Support** | End-to-end test harnesses, conformance tests, and validation frameworks. |
| **D** | **Legacy V2 Transition** | Legacy V2 Sphinx, old packet types, and classical routing mechanisms required until V3 return path cutover is complete. |
| **E** | **Dead / Safe to Delete** | Unreachable, undeclared, and unreferenced files with zero test/example/runtime callers. |
| **F** | **Needs Review** | Files with ambiguous ownership or mixed runtime dependencies. |

---

## 3. Special Legacy Artifact Search Results

A repository-wide search was conducted for legacy primitives, packet types, and Sphinx structures:

| Pattern | Hits (Files) | Status | Analysis |
|---|---|---|---|
| `packet.rs` | 41 files | **TRANSITION (D)** | Contains legacy wire constants (`MSG_SPHINX`, `MSG_SPHINX_REPLY`) and legacy cell parsing alongside shared types. |
| `sphinx.rs` | 8 files | **TRANSITION (D)** | Legacy L3/L4 Sphinx onion packet constructor, deserializer, and header processing. |
| `pq_sphinx.rs` | 0 files (2 comments) | **RETIRED (E)** | Post-quantum Sphinx packet prototype previously retired and removed. |
| `MSG_SPHINX` (0x05) | `daemon.rs`, `node_loop.rs`, `client.rs`, `forwarder.rs` | **TRANSITION (D)** | Emitted and processed only on legacy fallback branch when `v3_ready == false`. |
| `MSG_SPHINX_REPLY` (0x08) | `daemon.rs`, `node_loop.rs`, `hs_relay.rs`, `forwarder.rs` | **TRANSITION (D)** | Legacy reverse routing message for backward data packets. Replaced by V3 backward WireCell in Phase 3. |
| `RelayCell` / `RelayPayload` | `packet.rs`, `hs_circuit.rs`, `rendezvous.rs` | **SUPPORT (B)** | Hidden service relay payload structures riding inside cells. |
| `legacy X25519 paths` | `daemon.rs`, `crypto.rs` | **TRANSITION (D)** | Classical ECDH handshake used for legacy V2 circuits. |
| `pq_kdf.rs` | `lib.rs`, `main.rs` | **TRANSITION (D)** | Legacy KDF implementation superseded by normative `kdf.rs`. |
| `mix_local.rs` | `main.rs`, `node_loop.rs` | **TRANSITION (D)** | In-process multi-hop test simulation helper for legacy packet routing. |

---

## 4. Runtime Dependency Graphs & Intersection Analysis

### V3 Runtime Graph
```
[TUN Interface]
      │ (Raw IP packet)
      ▼
[daemon.rs (V3 branch: is_v3_ready)]
      │
      ├── [handshake_engine.rs / handshake_runtime.rs] (4-hop ML-KEM-768 + X25519)
      ├── [kdf.rs] (Derived V3SessionKeys: fwd, bwd, hdr, e2e, replay)
      ├── [onion_fwd.rs] (build_client_forward_cell: layered ChaCha20-Poly1305 + Redundancy check)
      └── [wire_cell.rs] (1320-byte WireCell: TransportHeader + RoutingHeader + Payload)
            │
            ▼
      [tls_transport.rs / UdpSocket]
            │
            ▼
      [Guard (Hop 0) :: node_loop.rs]
            ├── Header MAC validation (k_hdr)
            ├── Replay protection (replay.rs :: SlidingReplayWindow)
            └── Forward peeling (onion_fwd.rs :: peel_forward_layer)
                  │
                  ▼
      [Mix1 (Hop 1) :: node_loop.rs] ──► [Mix2 (Hop 2)] ──► [Exit (Hop 3) :: node_loop.rs]
                                                                  │
                                                                  ├── onion_fwd.rs :: recover_exit_payload
                                                                  ├── IP egress / ICMP handler
                                                                  │
                                                                  ▼
                                                      [onion_bwd.rs :: exit_seal] (XChaCha20-Poly1305 under k_e2e)
                                                      [onion_bwd.rs :: apply_layer] (Hop 3 ChaCha20 XOR)
                                                      [wire_cell.rs] (1320-byte Return WireCell)
                                                                  │
                                                                  ▼
                                                      [Backward Relay Path: Exit → Mix2 → Mix1 → Guard]
                                                                  │ (per-hop apply_layer with k_bwd)
                                                                  ▼
                                                      [Client Reception :: daemon.rs]
                                                                  ├── Peels hops 0..3 (onion_bwd.rs :: apply_layer)
                                                                  ├── Opens exit AEAD (onion_bwd.rs :: exit_open)
                                                                  └── Writes plaintext IP to TUN
```

### Legacy V2 Runtime Graph
```
[TUN Interface]
      │
      ▼
[daemon.rs (Legacy branch: !is_v3_ready)]
      ├── [crypto.rs] (Legacy SessionKeys)
      ├── [sphinx.rs] (build_sphinx_packet / build_sphinx_packet_with_reply)
      └── [packet.rs] (MSG_SPHINX / 1600-byte SphinxPacket)
            │
            ▼
      [Legacy UDP Socket]
            │
            ▼
      [Relay :: node_loop.rs (msg_type == MSG_SPHINX)]
            ├── sphinx_routes table recording
            ├── sphinx.rs :: process_sphinx_packet
            └── Exit node unpads and generates [MSG_SPHINX_REPLY]
                  │
                  ▼
      [Legacy Return Path :: node_loop.rs (msg_type == MSG_SPHINX_REPLY)]
            └── Relays back to client via sphinx_routes
```

### Intersection Analysis
1. **`daemon.rs`:** Ingestion switch checks `circ.is_v3_ready()`. When true, executes V3 pipeline exclusively; when false, routes to legacy Sphinx branch.
2. **`node_loop.rs`:** Inspects first byte and packet length. If `len == 1320 && buf[0] == 0x03`, executes V3 `WireCell` handler; if `buf[0] == 0x05`, executes legacy Sphinx handler; if `buf[0] == 0x08`, executes legacy Sphinx Reply handler.
3. **`circuit.rs`:** Holds `V3RelaySession` alongside legacy `CircuitState` and `ReplyRoute`.

---

## 5. Complete Source Code Inventory (109 Files)

| File Path | LoC | Module Decl | Category | Crate Callers | Test Callers | Summary & Recommended Action |
|---|---|---|---|---|---|---|
| `src/accounting.rs` | 674 | `lib.rs`, `main.rs` | **B** | 6 | 3 | Proof-of-relay bandwidth accounting. Keep. |
| `src/admission.rs` | 98 | `lib.rs`, `main.rs` | **B** | 4 | 2 | Node admission and token validation. Keep. |
| `src/alpha_validation.rs` | 920 | `lib.rs`, `main.rs` | **C** | 3 | 2 | Protocol invariant validation suite. Keep. |
| `src/bootstrap.rs` | 712 | `lib.rs`, `main.rs` | **B** | 6 | 4 | Node bootstrap & fallback discovery. Keep. |
| `src/bootstrap_registry.rs` | 396 | `lib.rs`, `main.rs` | **B** | 5 | 2 | Hardcoded bootstrap registry & dirauth seed. Keep. |
| `src/bridge.rs` | 250 | `lib.rs` | **B** | 4 | 2 | Pluggable transport bridge descriptors. Keep. |
| `src/cert.rs` | 1005 | `lib.rs`, `main.rs` | **B** | 8 | 4 | Node TLS & identity certificate verification. Keep. |
| `src/circuit.rs` | 41 | `main.rs` | **A** | 6 | 3 | Circuit state & V3RelaySession definitions. Active V3 core. |
| `src/client.rs` | 688 | `main.rs` | **C** | 3 | 2 | CLI client test sender tool. Keep for manual testing. |
| `src/config.rs` | 294 | `lib.rs`, `main.rs` | **B** | 12 | 6 | Node & client daemon configuration. Keep. |
| `src/consensus_fetch.rs` | 298 | `lib.rs`, `main.rs` | **A** | 7 | 3 | Runtime consensus document fetching & verification. Active V3. |
| `src/consensus_params.rs` | 138 | `lib.rs`, `main.rs` | **A** | 9 | 4 | Dynamic consensus parameter schema. Active V3. |
| `src/credentials.rs` | 661 | `lib.rs`, `main.rs` | **B** | 5 | 3 | Anonymous token credentials & blind signing. Keep. |
| `src/crypto.rs` | 1142 | `lib.rs`, `main.rs` | **A** | 22 | 14 | Ed25519, ML-DSA-65, ChaCha20, BLAKE3 primitives. Active V3. |
| `src/daemon.rs` | 5087 | `main.rs` | **A** | 10 | 8 | Primary client VPN daemon & TUN engine. Active V3. |
| `src/deep_tests.rs` | 1743 | `main.rs` | **C** | 2 | 2 | Deep subsystem integration test harness. Keep. |
| `src/descriptor.rs` | 595 | `lib.rs`, `main.rs` | **B** | 10 | 5 | V3 Node descriptor schema & dual signatures. Keep. |
| `src/dht.rs` | 1019 | `lib.rs`, `main.rs` | **B** | 7 | 4 | Distributed Hash Table for hidden service descriptors. Keep. |
| `src/dirauth/consensus.rs` | 920 | `dirauth/mod.rs` | **A** | 5 | 3 | Deterministic consensus generation. Active V3. |
| `src/dirauth/mod.rs` | 28 | `lib.rs`, `main.rs` | **A** | 4 | 2 | Directory Authority subsystem root. Active V3. |
| `src/dirauth/observation.rs` | 222 | `dirauth/mod.rs` | **A** | 4 | 2 | Peer liveness & bandwidth measurement. Active V3. |
| `src/dirauth/sr.rs` | 336 | `dirauth/mod.rs` | **A** | 4 | 2 | Shared Randomness commit-reveal protocol. Active V3. |
| `src/dirauth/trust.rs` | 209 | `dirauth/mod.rs` | **A** | 4 | 2 | Authority trust weighting & voting threshold. Active V3. |
| `src/dirauth/verify.rs` | 411 | `dirauth/mod.rs` | **A** | 5 | 2 | Consensus threshold signature verification. Active V3. |
| `src/dirauth/vote.rs` | 241 | `dirauth/mod.rs` | **A** | 5 | 2 | Directory authority vote generation. Active V3. |
| `src/directory.rs` | 1745 | `lib.rs`, `main.rs` | **B** | 14 | 8 | Relay directory service & fallback client. Keep. |
| `src/dns.rs` | 375 | `main.rs` | **B** | 4 | 2 | Encrypted DNS / DoH resolver proxy. Keep. |
| `src/double_spend.rs` | 350 | `lib.rs`, `main.rs` | **B** | 4 | 2 | Spend tracking & double-spend prevention. Keep. |
| `src/economics.rs` | 266 | `lib.rs`, `main.rs` | **B** | 4 | 3 | Relay reward curves & staking parameters. Keep. |
| `src/exit_policy.rs` | 331 | `lib.rs`, `main.rs` | **B** | 6 | 4 | Exit node network traffic policy engine. Keep. |
| `src/forwarder.rs` | 1117 | `main.rs` | **D** | 3 | 2 | Legacy exit forwarder. To be refactored into V3 return engine. |
| `src/gossip.rs` | 428 | `lib.rs`, `main.rs` | **B** | 6 | 3 | P2P consensus & descriptor gossip engine. Keep. |
| `src/guard.rs` | 2494 | `lib.rs`, `main.rs` | **A** | 8 | 4 | Primary guard node selection & rotation logic. Active V3. |
| `src/handshake_codec.rs` | 528 | `lib.rs`, `main.rs` | **A** | 7 | 4 | V3 wire binary encoders/decoders. Active V3 core. |
| `src/handshake_engine.rs` | 839 | `lib.rs`, `main.rs` | **A** | 8 | 5 | Hybrid X25519+ML-KEM-768 handshake state machine. Active V3. |
| `src/handshake_runtime.rs` | 575 | `lib.rs`, `main.rs` | **A** | 7 | 4 | Async network client & relay handshake runtime. Active V3. |
| `src/hidden_service.rs` | 646 | `lib.rs`, `main.rs` | **B** | 8 | 5 | Hidden service identity & descriptor management. Keep. |
| `src/hs_circuit.rs` | 665 | `lib.rs`, `main.rs` | **B** | 7 | 4 | Multi-hop circuit builder for onion services. Keep. |
| `src/hs_client.rs` | 275 | `lib.rs`, `main.rs` | **B** | 5 | 3 | Hidden service client connector. Keep. |
| `src/hs_listener.rs` | 781 | `lib.rs`, `main.rs` | **B** | 5 | 3 | Server-side hidden service stream listener. Keep. |
| `src/hs_relay.rs` | 422 | `main.rs` | **B** | 4 | 2 | Hidden service relay helper. Keep. |
| `src/hs_v3.rs` | 362 | `lib.rs`, `main.rs` | **B** | 6 | 3 | V3 onion address derivation & blinded keys. Keep. |
| `src/hs_vanguard.rs` | 983 | `lib.rs`, `main.rs` | **B** | 6 | 3 | Vanguard guard-protection layer for onion services. Keep. |
| `src/identity.rs` | 302 | `lib.rs`, `main.rs` | **B** | 9 | 5 | Node master identity keys and certificates. Keep. |
| `src/intro_circuit.rs` | 487 | `lib.rs`, `main.rs` | **B** | 5 | 3 | Introduction point circuit establishment. Keep. |
| `src/intro_point.rs` | 267 | `lib.rs`, `main.rs` | **B** | 6 | 3 | Introduction point registration & dispatch. Keep. |
| `src/ipc.rs` | 350 | `main.rs` | **B** | 5 | 2 | Local Unix socket IPC for CLI / daemon control. Keep. |
| `src/ip_pkt.rs` | 256 | `main.rs` | **A** | 8 | 4 | Zero-copy IP header parser & ICMP echo generator. Active V3. |
| `src/kdf.rs` | 219 | `lib.rs`, `main.rs` | **A** | 6 | 4 | HKDF-SHA-512 session key schedule. Active V3 core. |
| `src/key_protect.rs` | 550 | `lib.rs`, `main.rs` | **B** | 5 | 3 | Memory-safe key protection & memory locking. Keep. |
| `src/level_tests.rs` | 432 | `main.rs` | **C** | 2 | 2 | Privacy level integration test harness. Keep. |
| `src/lib.rs` | 82 | Crate Root | **A** | - | - | Zero Protocol library root. |
| `src/link_handshake.rs` | 336 | `lib.rs`, `main.rs` | **B** | 5 | 3 | Inter-relay link authentication handshake. Keep. |
| `src/main.rs` | 1433 | Bin Root | **A** | - | - | Zero Protocol binary entry point. |
| `src/metrics.rs` | 374 | `lib.rs`, `main.rs` | **B** | 8 | 3 | Prometheus-compatible operational telemetry. Keep. |
| `src/mix_local.rs` | 54 | `main.rs` | **D** | 2 | 1 | Legacy in-process test relay harness. Transition. |
| `src/morphing.rs` | 713 | `main.rs` | **B** | 5 | 3 | Packet size / timing obfuscation engine. Keep. |
| `src/mtu.rs` | 669 | `lib.rs`, `main.rs` | **B** | 7 | 4 | Path MTU discovery & inner packet clamp. Keep. |
| `src/nat.rs` | 80 | `main.rs` | **B** | 5 | 2 | STUN client & NAT hole-punching coordinator. Keep. |
| `src/network_status.rs` | 260 | `lib.rs`, `main.rs` | **B** | 6 | 3 | Live network health tracker. Keep. |
| `src/network_validation.rs` | 668 | `lib.rs`, `main.rs` | **C** | 3 | 2 | Network convergence and routing validation. Keep. |
| `src/node_ads.rs` | 887 | `lib.rs`, `main.rs` | **B** | 7 | 4 | Relay advertisement publication & parsing. Keep. |
| `src/node_install.rs` | 539 | `lib.rs`, `main.rs` | **B** | 4 | 2 | Automated systemd/launchd installer utility. Keep. |
| `src/node_loop.rs` | 2555 | `main.rs` | **A** | 11 | 6 | Relay event loop & packet forwarding engine. Active V3. |
| `src/node_monitor.rs` | 412 | `lib.rs`, `main.rs` | **B** | 5 | 2 | Node uptime and resource health monitor. Keep. |
| `src/node_ops.rs` | 1263 | `lib.rs`, `main.rs` | **B** | 7 | 3 | Operator CLI commands and node management. Keep. |
| `src/obs.rs` | 178 | `lib.rs`, `main.rs` | **B** | 6 | 2 | Structured observability logging & traces. Keep. |
| `src/observability.rs` | 168 | `lib.rs`, `main.rs` | **B** | 6 | 2 | Extended metrics collector & event tracing. Keep. |
| `src/onion_bwd.rs` | 422 | `lib.rs` | **A** | 5 | 4 | V3 Backward onion ChaCha20 + XChaCha20-Poly1305. Active V3. |
| `src/onion_fwd.rs` | 691 | `lib.rs` | **A** | 7 | 5 | V3 Forward onion layered ChaCha20-Poly1305 + Adiantum. Active V3. |
| `src/operational_monitor.rs` | 1022 | `lib.rs`, `main.rs` | **B** | 5 | 3 | Real-time node operations dashboard backend. Keep. |
| `src/packet.rs` | 838 | `lib.rs`, `main.rs` | **D** | 18 | 12 | Legacy wire packet formats (MSG_SPHINX). Transition. |
| `src/path_selection.rs` | 582 | `lib.rs`, `main.rs` | **B** | 8 | 5 | 4-hop circuit path selection algorithms. Keep. |
| `src/pq_kdf.rs` | 32 | `lib.rs`, `main.rs` | **D** | 3 | 2 | Legacy post-quantum KDF helper. Superseded by kdf.rs. |
| `src/privacy.rs` | 777 | `lib.rs`, `main.rs` | **B** | 9 | 5 | Privacy levels (L1/L2/L3/L4) definition. Keep. |
| `src/proof_of_relay.rs` | 291 | `lib.rs`, `main.rs` | **B** | 5 | 3 | Cryptographic proof of packet relaying. Keep. |
| `src/quic_transport.rs` | 189 | `lib.rs` | **B** | 4 | 2 | QUIC datagram obfuscation transport. Keep. |
| `src/release_manager.rs` | 640 | `lib.rs`, `main.rs` | **B** | 5 | 2 | In-band software release management. Keep. |
| `src/release_signing.rs` | 179 | `lib.rs`, `main.rs` | **B** | 5 | 2 | Release payload dual-signature verification. Keep. |
| `src/rendezvous.rs` | 267 | `lib.rs`, `main.rs` | **B** | 6 | 3 | Rendezvous point dispatch & cookie matching. Keep. |
| `src/rendezvous_circuit.rs` | 502 | `lib.rs`, `main.rs` | **B** | 5 | 3 | Client-to-rendezvous circuit pipeline. Keep. |
| `src/replay.rs` | 482 | `lib.rs`, `main.rs` | **A** | 7 | 5 | SlidingReplayWindow bitmap sequence protector. Active V3. |
| `src/reply.rs` | 111 | `main.rs` | **D** | 3 | 1 | Legacy reply route table for Sphinx. Transition. |
| `src/reputation.rs` | 456 | `lib.rs`, `main.rs` | **B** | 8 | 4 | Peer reputation scoring and failure penalty engine. Keep. |
| `src/socks5.rs` | 851 | `main.rs` | **B** | 4 | 2 | Local SOCKS5 proxy server for browser ingress. Keep. |
| `src/sphinx.rs` | 909 | `lib.rs`, `main.rs` | **D** | 8 | 6 | Legacy Sphinx onion packet serialization & peeling. Transition. |
| `src/stun.rs` | 191 | `main.rs` | **B** | 5 | 2 | RFC 5389 STUN protocol encoder/decoder. Keep. |
| `src/tls_transport.rs` | 534 | `lib.rs`, `main.rs` | **A** | 7 | 4 | Constant-size TLS 1.3 guard link transport. Active V3. |
| `src/traffic_shaping.rs` | 456 | `lib.rs`, `main.rs` | **B** | 6 | 3 | Constant-rate link traffic shaper & jitter scheduler. Keep. |
| `src/transcript.rs` | 175 | `lib.rs`, `main.rs` | **A** | 6 | 4 | V3 Transcript Hash (TH) builder. Active V3 core. |
| `src/transport.rs` | 857 | `lib.rs`, `main.rs` | **B** | 10 | 5 | Abstract transport trait & pluggable transport engine. Keep. |
| `src/transport_selector.rs` | 276 | `lib.rs` | **B** | 5 | 3 | Dynamic transport selector (UDP / TLS / QUIC). Keep. |
| `src/tun.rs` | 461 | `main.rs` | **A** | 6 | 3 | Linux/macOS TUN virtual network interface driver. Active V3. |
| `src/tun_stack.rs` | 626 | `main.rs` | **B** | 5 | 3 | Userspace TCP/IP stack integration for TUN packets. Keep. |
| `src/tun_windows.rs` | 1040 | `main.rs` | **B** | 3 | 1 | Windows Wintun driver interface. Keep. |
| `src/url_validation.rs` | 164 | `lib.rs`, `main.rs` | **B** | 5 | 2 | Directory authority URL sanitizer. Keep. |
| `src/vpn.rs` | 516 | `main.rs` | **B** | 4 | 2 | System VPN route manager & DNS redirector. Keep. |
| `src/wire_cell.rs` | 1258 | `lib.rs`, `main.rs` | **A** | 11 | 7 | 1320-byte WireCell parser, serializer, MAC verifier. Active V3. |
| `src/zdil/aggregation.rs` | 412 | `zdil/mod.rs` | **A** | 4 | 2 | Differential privacy telemetry aggregation. Active V3. |
| `src/zdil/canary.rs` | 620 | `zdil/mod.rs` | **A** | 4 | 2 | Active path probing canary framework. Active V3. |
| `src/zdil/delta.rs` | 494 | `zdil/mod.rs` | **A** | 4 | 2 | Signed telemetry delta vector processing. Active V3. |
| `src/zdil/memory.rs` | 467 | `zdil/mod.rs` | **A** | 4 | 2 | Bounded in-memory telemetry buffer. Active V3. |
| `src/zdil/mod.rs` | 63 | `lib.rs` | **A** | 5 | 2 | Zero-Knowledge Diagnostic & Diagnostic Link root. Active V3. |
| `src/zdil/params.rs` | 493 | `zdil/mod.rs` | **A** | 4 | 2 | Privacy budget and clipping parameters. Active V3. |
| `src/zdil/privacy_filter.rs` | 833 | `zdil/mod.rs` | **A** | 4 | 2 | Local differential privacy noise injector. Active V3. |
| `src/zdil/ring_buffer.rs` | 329 | `zdil/mod.rs` | **A** | 4 | 2 | High-throughput atomic telemetry ring buffer. Active V3. |
| `src/zdil/sync.rs` | 389 | `zdil/mod.rs` | **A** | 4 | 2 | Authority telemetry state synchronization. Active V3. |
| `src/zdil/types.rs` | 673 | `zdil/mod.rs` | **A** | 5 | 3 | Core telemetry types & cryptographic signatures. Active V3. |
| `src/zero_dns.rs` | 1607 | `lib.rs`, `main.rs` | **B** | 8 | 4 | ZeroDNS decentralized namespace & resolver. Keep. |

---

## 6. Detailed Analysis of Category D (Legacy V2 Files)

The following 6 files contain legacy V2 code that is strictly required during the migration transition until the V3 return-path cutover is complete:

1. **`src/packet.rs` (838 lines):**
   - **Role:** Defines legacy message constants (`MSG_PUNCH`, `MSG_SPHINX`, `MSG_SPHINX_REPLY`, `MSG_GOSSIP`, `RELAY_COVER`) and legacy packet struct definitions.
   - **Reason Retained:** `daemon.rs` and `node_loop.rs` currently use `MSG_PUNCH` and `MSG_GOSSIP` constants in addition to legacy Sphinx fallbacks.
   - **Retirement Strategy:** Move shared constants (`MSG_PUNCH`, `MSG_GOSSIP`) to `wire_cell.rs` or `transport.rs`, then retire `packet.rs` after Phase 3.

2. **`src/sphinx.rs` (909 lines):**
   - **Role:** Implements 1600-byte classical Sphinx packet creation, peeling, and routing.
   - **Reason Retained:** Called when a circuit is built in legacy mode (`v3_ready == false`).
   - **Retirement Strategy:** Remove once legacy fallback circuits are disabled in `daemon.rs`.

3. **`src/reply.rs` (111 lines):**
   - **Role:** Legacy return route hash table mapping downstream addresses to upstream hops.
   - **Reason Retained:** Used exclusively by legacy `MSG_SPHINX_REPLY` forwarding.
   - **Retirement Strategy:** Delete simultaneously with `sphinx.rs`.

4. **`src/mix_local.rs` (54 lines):**
   - **Role:** Standalone legacy local mix node test helper.
   - **Reason Retained:** Referenced by legacy integration tests.
   - **Retirement Strategy:** Update tests to use `V3RelaySession` and delete.

5. **`src/forwarder.rs` (1117 lines):**
   - **Role:** Exit node TCP/UDP egress forwarder containing legacy Sphinx reply packing.
   - **Reason Retained:** Provides NAT and OS egress primitives.
   - **Retirement Strategy:** Refactor to output V3 backward WireCells, removing Sphinx reply branches.

6. **`src/pq_kdf.rs` (32 lines):**
   - **Role:** Obsolete KDF wrapper from early post-quantum experiments.
   - **Reason Retained:** Referenced in older test suites.
   - **Retirement Strategy:** Replace callers with `kdf::derive_key` and delete.

---

## 7. Phased Code Retirement Sequence

```
Phase R0: Inventory & Audit (Current Phase - COMPLETE)
  │
Phase R1: Complete V3 Return Path & Client Ingestion (Phase 3 implementation)
  │  ├── Exit seals return IP packet with onion_bwd::exit_seal (XChaCha20-Poly1305)
  │  ├── Mix2/Mix1/Guard apply ChaCha20 backward hop layers (onion_bwd::apply_layer)
  │  └── Client peels hop layers and opens exit AEAD (onion_bwd::exit_open) -> TUN
  │
Phase R2: Disable Legacy Fallback in Client Daemon
  │  ├── Require circ.is_v3_ready() == true for all circuit establishments
  │  └── Remove Sphinx packet assembly in daemon.rs
  │
Phase R3: Remove Legacy Return Route & Sphinx Relay Handlers in node_loop.rs
  │  ├── Remove MSG_SPHINX (0x05) and MSG_SPHINX_REPLY (0x08) branches
  │  └── Delete src/reply.rs and src/mix_local.rs
  │
Phase R4: Retire Legacy Sphinx & Obsolete KDF Files
  │  ├── Delete src/sphinx.rs and src/pq_kdf.rs
  │  └── Migrate remaining shared constants in src/packet.rs to wire_cell.rs
  │
Phase R5: Full Repository Regression & Final Verification
     └── Run full test suite across unit, integration, and fuzz targets
```
