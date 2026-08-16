# Zero Protocol V3 Runtime Cutover — Step 0 Architecture & Mapping

**Status:** Complete Read-Only Architectural Mapping  
**Date:** 2026-08-16  
**Target:** Live Runtime Transition from Legacy V2/Sphinx to Frozen V3 (`WireCell` / Adiantum / Hybrid Handshake)

---

## 1. Overview & Problem Statement

The previous L3 Conformance Audit proved:
1. **L3 Policy is fully wired:** 4-hop path selection, 5-point diversity checks, 3-circuit multipath pooling, memoryless Poisson mixing queues ($\Delta t \sim \text{Exp}(\lambda)$), and rate ladder hold times are actively enforced.
2. **Execution Engine is Legacy V2:** In `daemon.rs`, `node_loop.rs`, and `client.rs`, packets are wrapped using `sphinx::build_sphinx_packet_with_exit_key` and transmitted as **1665-byte `MSG_SPHINX` (0x05)** datagrams or un-authenticated legacy cells.
3. **Frozen V3 Modules are Ready but Isolated:** `src/wire_cell.rs` (1320B geometry), `src/onion_fwd.rs` (Adiantum forward onion), `src/onion_bwd.rs` (Adiantum backward onion), `src/handshake_codec.rs` & `src/handshake_engine.rs` (V3 hybrid handshake), and `src/transport.rs` (pluggable 1320B transport adapter) are implemented and unit-tested against test vectors, but have not yet been wired into the live daemon and relay node event loops.

This document maps **every legacy call site** across the active codebase to its exact V3 replacement, assesses risk, defines dependency boundaries, and identifies the optimal cutover sequence.

---

## 2. Runtime Call Path Comparison

### A. Current Live Runtime Path (Legacy V2 / Sphinx)

```
[ TUN Device (zp0) ]
        │ (Raw IP Packet)
        ▼
[ daemon.rs / client.rs ]
        │  pad_payload() to 1280B
        │  if level >= 3:
        │    sphinx::build_sphinx_packet_with_exit_key()
        │    Header: alpha (32B) + gamma (32B) + beta (512B) = 576B
        │    Payload: Layered XChaCha20-Poly1305 (1024B + 64B MACs)
        │    Store k_reply in sphinx_reply_keys
        │    Serialize: [MSG_SPHINX (0x05)] || [Sphinx (1664B)] = 1665B
        ▼
[ UdpSocket::send_to() ] (Raw UDP Datagram: 1665 Bytes)
        │
        ▼
[ Hop 0: Guard (node_loop.rs) ]
        │  match msg_type == MSG_SPHINX (0x05)
        │  SphinxPacket::deserialize(&buf[1..])
        │  Unwrap 1st layer, blind alpha, shift beta, peel XChaCha20Poly1305
        │  Record reverse route (from, alpha) -> upstream in sphinx_routes
        │  Forward [MSG_SPHINX || sp_peeled] to Mix 1
        ▼
[ Hop 1 & Hop 2: Mix 1 & Mix 2 (node_loop.rs) ]
        │  Unwrap Sphinx layer
        │  Record reverse route in sphinx_routes
        │  MixPolicy::for_level(3) -> Poisson delay Exp(lambda=0.05)
        │  Enqueue in mix_queue -> flush_mix_queue()
        │  Forward [MSG_SPHINX || sp_peeled] to next hop
        ▼
[ Hop 3: Exit Node (node_loop.rs / forwarder.rs) ]
        │  Unwrap innermost Sphinx layer -> decrypt raw IP payload
        │  Forward IP packet to external Internet / TUN
        │
        │  <--- Inbound Return Traffic Arrives --->
        │  Exit creates MSG_SPHINX_REPLY (0x08):
        │  [0x08] || [pad_to_cell(ip_pkt)] || [32B BLAKE2b MAC(k_reply)] = 1057B
        │  Lookup reverse route in sphinx_routes -> send to Mix 2
        ▼
[ Mix 2 & Mix 1 (node_loop.rs) ]
        │  match msg_type == MSG_SPHINX_REPLY (0x08)
        │  Lookup upstream in sphinx_routes -> forward to Guard
        ▼
[ Hop 0: Guard -> daemon.rs ]
        │  Receive MSG_SPHINX_REPLY (1057B)
        │  Verify MAC against stored sphinx_reply_keys
        │  Unpad payload -> write raw IP to TUN (zp0)
```

---

### B. Target Live Runtime Path (Frozen V3 Native)

```
[ TUN Device (zp0) ]
        │ (Raw IP Packet)
        ▼
[ daemon.rs / client.rs ]
        │  Pack into 1280B payload buffer (or fragment via §6)
        │  Build 4-hop Adiantum forward onion (onion_fwd.rs):
        │    Layer 3 (Exit):  Adiantum-Enc(k_fwd_3, tweak_3, payload)
        │    Layer 2 (Mix2):  Adiantum-Enc(k_fwd_2, tweak_2, ...)
        │    Layer 1 (Mix1):  Adiantum-Enc(k_fwd_1, tweak_1, ...)
        │    Layer 0 (Guard): Adiantum-Enc(k_fwd_0, tweak_0, ...)
        │  Construct 40B Wire Header (wire_cell.rs):
        │    TransportHeader (16B): version=0x30, type=Data (0x03), flags
        │    RoutingHeader (24B): cid (8B), seq (8B), epoch (2B)
        │  Seal Header MAC using k_hdr_0 (8B truncated BLAKE2b)
        │  Result: Exactly 1320B WireCell
        ▼
[ transport.rs / TransportConn ] (1320B WireCell framed via RawUdp / Obfs / TLS / QUIC)
        │
        ▼
[ Hop 0: Guard (node_loop.rs) ]
        │  Receive exact 1320B from TransportConn
        │  Verify TransportHeader MAC with k_hdr_0
        │  Validate Sequence in SlidingReplayWindow
        │  Adiantum-Dec(k_fwd_0, tweak_0, payload_1280B)
        │  Read next routing instruction from header/payload
        │  Update CID mapping / routing table
        │  Re-seal TransportHeader MAC with k_hdr_1 for Mix 1
        ▼
[ Hop 1 & Hop 2: Mix 1 & Mix 2 (node_loop.rs) ]
        │  Verify Header MAC with k_hdr_i, check replay window
        │  Adiantum-Dec(k_fwd_i, tweak_i, payload_1280B)
        │  MixEngine: sample Poisson delay Exp(lambda), enqueue in MixQueue
        │  Re-seal TransportHeader MAC with k_hdr_{i+1}
        │  Send exact 1320B to next hop
        ▼
[ Hop 3: Exit Node (node_loop.rs / forwarder.rs) ]
        │  Adiantum-Dec(k_fwd_3, tweak_3, payload_1280B)
        │  Parse inner payload (Data cell / IP packet) -> write to Internet / TUN
        │
        │  <--- Inbound Return Traffic Arrives --->
        │  Pack return IP into 1280B WireCell payload
        │  Layer with Backward Adiantum (onion_bwd.rs) using k_bwd_3
        │  Send 1320B WireCell (type=Data) backward to Mix 2
        ▼
[ Mix 2 & Mix 1 (node_loop.rs) ]
        │  Peel/Layer backward onion with k_bwd_i
        │  Forward 1320B WireCell along CID return mapping
        ▼
[ Hop 0: Guard -> daemon.rs ]
        │  Receive 1320B WireCell
        │  Verify Header MAC, peel remaining backward onion layers
        │  Unpad payload -> write raw IP to TUN (zp0)
```

---

## 3. Exhaustive Legacy Call-Site Audit

### A. Handshake & Circuit Establishment

| File | Function / Location | Legacy Call / Type / Constant | Current Purpose | V3 Replacement | Status of V3 Replacement | Risk & Order |
|---|---|---|---|---|---|---|
| `src/daemon.rs` | `build_one_circuit` (l. 3684-3705) | `packet::MSG_HANDSHAKE_PQ_AUTH` (0x31) / `MSG_HANDSHAKE_PQ` (0x30) | Initiates 4-hop circuit handshake with raw UDP datagrams | `handshake_codec::HandshakeMessage::Create` inside 1320B `WireCell` (`WirePacketType::Create` 0x01) | Exists & tested in `handshake_engine.rs` / `handshake_codec.rs` | **High** (Order 2) — Requires client & node to switch framing simultaneously |
| `src/daemon.rs` | `build_one_circuit` (l. 3730-3860) | `packet::HS_AUTH_REQ_LEN` (1249B), `HS_AUTH_RESP_LEN` (1449B) | Parses legacy asymmetric request/response byte buffers | `handshake_codec::serialize` / `parse` (exact 1280B payload in 1320B cell) | Exists & tested | **High** (Order 2) |
| `src/daemon.rs` | `build_one_circuit_tls` (l. 3990-4100) | `MSG_HANDSHAKE_PQ_AUTH` / `MSG_HANDSHAKE_PQ` over TLS stream | Handshake for TLS-obfuscated circuits | `transport.rs::TlsTransport` carrying 1320B `WireCell` | Exists in `transport.rs` | **Medium** (Order 4) |
| `src/node_loop.rs` | `run_node_inner` (l. 1381-1645) | `msg_type == MSG_HANDSHAKE_PQ` / `MSG_HANDSHAKE_PQ_AUTH` | Relay handling of incoming handshake requests | `handshake_engine::relay_process_create` / `handshake_codec::parse` | Exists & tested | **High** (Order 2) |
| `src/hs_circuit.rs` | `build_hs_circuit` (l. 379-410) | `packet::MSG_HANDSHAKE_PQ` (0x30) | Hidden service circuit handshake | `handshake_codec::HandshakeMessage::Create` | Exists & tested | **Medium** (Order 5) |
| `src/vpn.rs` | `run_vpn` (l. 80-115) | `packet::MSG_HANDSHAKE` (0x01 legacy X25519) | CLI standalone VPN demo handshake | `handshake_codec::HandshakeMessage::Create` | Exists & tested | **Low** (Order 6) |

---

### B. Outbound Data & Onion Encapsulation

| File | Function / Location | Legacy Call / Type / Constant | Current Purpose | V3 Replacement | Status of V3 Replacement | Risk & Order |
|---|---|---|---|---|---|---|
| `src/daemon.rs` | `forward_packet` (l. 2484-2536) | `sphinx::build_sphinx_packet_with_exit_key`, `packet::MSG_SPHINX` (0x05) | Encapsulates TUN IP packet into 1665B Sphinx packet for L3/L4 | `onion_fwd::encrypt_layers_client` + `WireCell::build_data` (1320B) | Exists & tested in `onion_fwd.rs` & `wire_cell.rs` | **Critical** (Order 3) — Core outbound data path |
| `src/client.rs` | `send_sphinx_message` (l. 527-550) | `sphinx::build_sphinx_packet`, `packet::MSG_SPHINX` (0x05) | Standalone client Sphinx test send | `onion_fwd::encrypt_layers_client` + `WireCell` | Exists & tested | **Low** (Order 6) |
| `src/daemon.rs` | `forward_packet` (l. 2540-2565) | `packet::Cell`, `packet::RelayCell`, `packet::MSG_CELL` (0x02), `MSG_RELAY` (0x03) | L1/L2 layered AES-GCM / ChaCha20 onion cells | `onion_fwd::encrypt_layers_client` (Unified Adiantum across all levels) | Exists & tested | **High** (Order 3) |
| `src/vpn.rs` | `run_vpn` (l. 312-325) | `packet::RelayPayload::Data`, `RelayPayload::Hop` | Legacy payload nesting | `onion_fwd.rs` wide-block Adiantum | Exists & tested | **Low** (Order 6) |

---

### C. Relay Node Processing, Mixing, & Forwarding

| File | Function / Location | Legacy Call / Type / Constant | Current Purpose | V3 Replacement | Status of V3 Replacement | Risk & Order |
|---|---|---|---|---|---|---|
| `src/node_loop.rs` | `run_node_inner` (l. 2053-2125) | `msg_type == packet::MSG_SPHINX` (0x05) | Deserializes Sphinx packet, peels 1 header/payload layer, rewrites beta | `onion_fwd::peel_layer_relay` + `WireCell::parse` | Exists & tested in `onion_fwd.rs` | **Critical** (Order 3) — Core relay processing |
| `src/node_loop.rs` | `run_node_inner` (l. 1659-1755) | `msg_type == packet::MSG_CELL` (0x02) | Unwraps legacy client outer cell | `WireCell::parse` + `verify_header_mac` | Exists & tested in `wire_cell.rs` | **High** (Order 3) |
| `src/node_loop.rs` | `run_node_inner` (l. 1760-1860) | `msg_type == packet::MSG_RELAY` (0x03) | Peels legacy intermediate relay cell | `onion_fwd::peel_layer_relay` | Exists & tested in `onion_fwd.rs` | **High** (Order 3) |
| `src/node_loop.rs` | `run_node_inner` (l. 1120-1165) | `mix_queue: VecDeque<QueueEntry>` | Enqueues peeled Sphinx packets for Poisson delay | Same `mix_queue` / `flush_mix_queue` taking 1320B `WireCell` | Queue exists; needs type update to `[u8; 1320]` | **Medium** (Order 3) |
| `src/hs_relay.rs` | `handle_relay_payload` (l. 222-370) | `packet::RelayPayload`, `packet::unpad_cell` | Processes decrypted relay payload at exit/intermediate hops | `onion_fwd::parse_exit_payload` / `WirePacketType::Data` | Exists & tested | **High** (Order 3) |

---

### D. Return Path & Sphinx Reply Relaying

| File | Function / Location | Legacy Call / Type / Constant | Current Purpose | V3 Replacement | Status of V3 Replacement | Risk & Order |
|---|---|---|---|---|---|---|
| `src/node_loop.rs` | `run_node_inner` (l. 2143-2210) | `packet::MSG_SPHINX_REPLY` (0x08), `sphinx::compute_reply_mac` | Exit node constructs reply datagram (1057B) with BLAKE2b MAC | `onion_bwd::layer_return_cell` inside 1320B `WireCell` | Exists & tested in `onion_bwd.rs` | **Critical** (Order 3) |
| `src/node_loop.rs` | `run_node_inner` (l. 2253-2285) | `msg_type == packet::MSG_SPHINX_REPLY` (0x08) | Mix nodes relay reply backward along `sphinx_routes` table | `wire_cell.rs` routing table keyed by Circuit ID (CID) | Exists & tested | **Critical** (Order 3) |
| `src/daemon.rs` | `run_inbound_loop` (l. 2855-2920) | `raw[0] == packet::MSG_SPHINX_REPLY`, `sphinx::verify_reply_mac` | Daemon verifies reply MAC and extracts unpadded IP packet | `onion_bwd::peel_return_layers_client` + `WireCell::parse` | Exists & tested in `onion_bwd.rs` | **Critical** (Order 3) |
| `src/forwarder.rs` | `forward_packet` (l. 715-725, 846-855) | `packet::MSG_SPHINX_REPLY`, `sphinx::compute_reply_mac` | Exit node port forwarder turnaround | `onion_bwd::layer_return_cell` | Exists & tested | **High** (Order 3) |

---

### E. Keepalive, Padding, Cover, & Control Cells

| File | Function / Location | Legacy Call / Type / Constant | Current Purpose | V3 Replacement | Status of V3 Replacement | Risk & Order |
|---|---|---|---|---|---|---|
| `src/daemon.rs` | `run_cover_traffic_loop` (l. 2645-2655) | `packet::build_cover_payload`, `packet::RELAY_COVER` (0x07) | Background client cover traffic injected into Sphinx | `WirePacketType::Padding` (0x06) / `FLAG_COVER` inside 1320B `WireCell` | Exists in `wire_cell.rs` | **Low** (Order 4) |
| `src/node_loop.rs` | `run_cover_loop` (l. 696, 751) | `packet::build_cover_payload`, `packet::build_loop_payload` | Node-to-node link cover / loop cells | `WirePacketType::Padding` / `WirePacketType::Loop` | Exists in `wire_cell.rs` | **Low** (Order 4) |
| `src/node_loop.rs` | `run_node_inner` (l. 1266) | `packet::MSG_PUNCH` (0x10), `packet::MSG_KEEPALIVE` (0x11) | NAT punch and keepalive | `WirePacketType::Keepalive` (0x04) in 1320B cell | Exists in `wire_cell.rs` | **Low** (Order 4) |

---

## 4. Component Readiness & Disposition Analysis

### Group A: V3 Components Ready for Immediate Integration
These modules are complete, have 100% test vector coverage, and have clean APIs ready to be imported:
- `src/wire_cell.rs`: `WireCell`, `TransportHeader`, `RoutingHeader`, `WirePacketType`, `seal_header_mac`, `verify_header_mac`.
- `src/onion_fwd.rs`: `encrypt_layers_client`, `peel_layer_relay`, `parse_exit_payload`, Adiantum tweak generation.
- `src/onion_bwd.rs`: `layer_return_cell`, `peel_return_layers_client`.
- `src/handshake_codec.rs`: `CreatePayload`, `CreatedPayload`, `serialize`, `parse`.
- `src/handshake_engine.rs`: `client_initiate`, `relay_process_create`, `client_complete`, `V3SessionKeys`.

### Group B: V3 Components Requiring Wiring Adaptation
- `src/transport.rs`: Contains async traits (`TransportConn`) and implementations (`RawUdpTransport`, `ObfsTransport`, `TlsTransport`). Needs to be connected to `daemon.rs` and `node_loop.rs` socket loops to replace raw `tokio::net::UdpSocket::send_to / recv_from`.
- `src/mix_local.rs`: Mix queue currently buffers raw `Vec<u8>`; needs to buffer `WireCell` / `[u8; 1320]`.

### Group C: V3 Components with Full Tests but No Runtime Caller
- `src/handshake_engine.rs` (`client_initiate` / `relay_process_create` / `client_complete`).
- `src/onion_fwd.rs` (`encrypt_layers_client` / `peel_layer_relay`).
- `src/onion_bwd.rs` (`layer_return_cell` / `peel_return_layers_client`).
- `src/wire_cell.rs` (Cell packing, serialization, and header MAC sealing).

### Group D: Legacy Modules to be Fully Deprecated & Deleted Post-Cutover
- `src/sphinx.rs`: All 910 lines of legacy Sphinx header construction ($\alpha, \beta, \gamma$), ChaCha20 stream masking, and XChaCha20-Poly1305 layered payload encryption.
- `src/packet.rs`: Legacy `Cell`, `RelayCell`, `RelayPayload`, `HsMessage`, and all `MSG_*` constants.

### Group E: Modules Requiring Temporary Coexistence During Migration
- `src/daemon.rs` & `src/node_loop.rs`: When migrating step-by-step, the dispatcher can inspect `buf[0]`:
  - `0x30` (V3 `PROTOCOL_VERSION`) or `0x01` (`WirePacketType::Create`) routes to the V3 pipeline.
  - Legacy `MSG_*` codes can be gated behind a temporary fallback flag or migrated in lockstep across tests.

---

## 5. Runtime Cutover Matrix

| V2 Runtime Component | Current Caller(s) | V3 Replacement | Tests Available | Migration Risk | Recommended Step |
|---|---|---|---|---|:---:|
| **Handshake Framing (0x30/0x31)** | `daemon::build_one_circuit`, `node_loop::run_node_inner` | `handshake_codec` + `handshake_engine` inside `WireCell` (`WirePacketType::Create` / `Created`) | ✅ `handshake_engine` unit tests & vectors | **High** | **Phase 1** |
| **Circuit Key Derivation** | `daemon.rs`, `node_loop.rs`, `crypto.rs` | `V3SessionKeys` (`k_fwd`, `k_bwd`, `k_hdr`, `k_replay`, `k_ratchet`) | ✅ `handshake_engine` test vectors | **Medium** | **Phase 1** |
| **Forward Onion (MSG_SPHINX / 1665B)** | `daemon::forward_packet`, `client::send_sphinx_message` | `onion_fwd::encrypt_layers_client` + `WireCell` (1320B) | ✅ `onion_fwd` test vectors (`adiantum_onion_fwd.json`) | **Critical** | **Phase 2** |
| **Relay Packet Peeling** | `node_loop` (l. 2053-2125), `hs_relay.rs` | `onion_fwd::peel_layer_relay` + `wire_cell::verify_header_mac` | ✅ `onion_fwd` vectors | **Critical** | **Phase 2** |
| **Return Path (MSG_SPHINX_REPLY)** | `node_loop` (l. 2143), `daemon` (l. 2855), `forwarder` | `onion_bwd::layer_return_cell` + `onion_bwd::peel_return_layers_client` | ✅ `onion_bwd` vectors (`onion_bwd.json`) | **Critical** | **Phase 2** |
| **Mixing & Poisson Queue** | `node_loop` (l. 1120-1165), `mix_local.rs` | `mix_local::flush_mix_queue` operating on `WireCell` | ✅ Phase 6 traffic shaping tests | **Low** | **Phase 2** |
| **Socket Transport Framing** | `daemon.rs`, `node_loop.rs`, `client.rs` | `transport::TransportConn` (`RawUdpTransport` / `ObfsTransport` / `TlsTransport`) | ✅ `transport` unit tests | **Medium** | **Phase 3** |
| **Cover & Loop Packets** | `daemon::run_cover_traffic_loop`, `node_loop::run_cover_loop` | `WireCell` with `FLAG_COVER` / `FLAG_LOOP` (`WirePacketType::Padding` / `Loop`) | ✅ `wire_cell` unit tests | **Low** | **Phase 3** |
| **Legacy VPN & HS Wrappers** | `vpn.rs`, `hs_circuit.rs`, `hs_listener.rs` | Unified `WireCell` + V3 Adiantum streams | ✅ Hidden service tests | **Medium** | **Phase 4** |

---

## 6. Smallest Safe First Migration Unit

### **Phase 1: Hybrid V3 Handshake Cutover (`build_one_circuit` & `node_loop`)**
- **Why this first:**
  1. Handshake establishment is the foundation: all session keys (`k_fwd`, `k_bwd`, `k_hdr`) needed by Adiantum forward/backward onion routing and wire cell MAC validation are derived here.
  2. `handshake_engine.rs` and `handshake_codec.rs` are already 100% written, tested, and spec-compliant.
  3. Swapping `build_one_circuit` and the handshake branch of `node_loop.rs` to produce and consume `HandshakeMessage::Create` / `Created` inside 1320B `WireCell` establishes the V3 cryptographic state without breaking packet routing yet.

### **Subsequent Phased Execution Plan:**
1. **Phase 1:** Wire `handshake_engine` into `daemon::build_one_circuit` and `node_loop::run_node_inner`, returning `V3SessionKeys`.
2. **Phase 2:** Wire `onion_fwd` and `onion_bwd` into `daemon::forward_packet`, `node_loop` (peel & mix), and `daemon::run_inbound_loop` (return verify), transitioning wire traffic to exact 1320B `WireCell` frames.
3. **Phase 3:** Adopt `transport.rs` abstractions for Obfs/TLS/QUIC carrier framing.
4. **Phase 4:** Migrate remaining auxiliary tools (`vpn.rs`, `hs_circuit.rs`) and delete legacy `sphinx.rs` and `packet.rs`.

---
*End of Step 0 Architecture & Mapping Report.*
