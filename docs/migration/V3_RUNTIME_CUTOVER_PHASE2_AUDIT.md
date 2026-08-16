# V3 Runtime Cutover Phase 2 Audit

**Audit Date:** 2026-08-16  
**Scope:** Zero Protocol V3 Runtime Cutover Phase 2 — Forward Data Plane, Multi-hop Peeling, Replay Protection, and Relay Processing Engine  
**Status:** COMPLETE  

---

## 1. Runtime Call Path

The V3 runtime forward data path executes as follows from client TUN ingestion to Exit hop payload extraction:

```
[TUN Interface]
      │ (Raw IPv4/IPv6 packet)
      ▼
[daemon.rs :: run_tun_read_loop]
      │
      ├── Check `circ.is_v3_ready()` & `circ.v3_sessions()`
      │   ├── Sequence number: `circ.v3_sequence.fetch_add(1, Relaxed)`
      │   ├── Guard CID: `circ.v3_cid`
      │   └── Epoch: `circ.v3_epoch`
      ▼
[onion_fwd.rs :: build_client_forward_cell]
      │
      ├── `build_client_forward_payload`:
      │   ├── Redundancy Header: compute BLAKE3-keyed check tag with exit hop `k_fwd`
      │   └── Layered forward encryption (Exit hop 3 → Mix2 hop 2 → Mix1 hop 1 → Guard hop 0)
      │       using ChaCha20-Poly1305 with §9.2 12-byte tweaks
      │
      └── `build_forward_data_cell`:
          ├── Construct `TransportHeader` (ver=0x03, type=Data [0x04])
          ├── Construct `RoutingHeader` (cid=guard_cid, seq, epoch)
          ├── Compute `header_mac` using Guard's `k_hdr` key
          └── Form complete 1320-byte `WireCell`
      ▼
[Socket / TLS Transport]
      │ UDP `send_to(first_addr)` or TLS 1.3 `send_cell_to_write_half`
      ▼
[Guard Relay (Hop 0) :: node_loop.rs]
      │ 1. `WireCell::parse(&buf[..1320])`
      │ 2. Lookup `v3_relay_sessions.get_mut(&cell.routing.cid)`
      │ 3. `verify_header_mac(&sess.keys.hdr, &cell.transport, &cell.routing)`
      │ 4. `sess.replay.check_and_update(cell.routing.sequence)`
      │ 5. `peel_forward_layer(&sess.keys, hop=0, &mut cell)`
      │ 6. `recover_exit_payload` → fails (intermediate node)
      │ 7. Forward peeled 1320-byte WireCell downstream to Mix1
      ▼
[Mix1 Relay (Hop 1) :: node_loop.rs]
      │ Peel hop 1 layer → Forward to Mix2
      ▼
[Mix2 Relay (Hop 2) :: node_loop.rs]
      │ Peel hop 2 layer → Forward to Exit
      ▼
[Exit Relay (Hop 3) :: node_loop.rs]
      │ 1. Header MAC verification & replay check
      │ 2. `peel_forward_layer(&sess.keys, hop=3, &mut cell)`
      │ 3. `recover_exit_payload(&sess.keys, hop=3, &cell)`
      │    ├── Verifies BLAKE3 check MAC in redundancy header
      │    └── Extracts inner IP packet (`inner_len` bytes)
      ▼
[Exit Egress / Local IP Handling]
      │ Dispatch inner IP packet to destination / ICMP echo handler
```

### Exact First Socket Transmission
- **Serializer:** `WireCell::serialize(&self) -> [u8; 1320]`
- **Byte Length:** Exactly 1320 bytes (`CELL_TOTAL_LEN`)
- **Packet Type:** `WirePacketType::Data` (`0x04`), protocol version `0x03`
- **Cryptographic Transform:** 4 concentric layers of ChaCha20-Poly1305 with directional tweak `[0x00, hop_index, epoch_be, seq_be]`, outer Transport Header authenticated via BLAKE3 keyed MAC (`k_hdr`).

### Live V3 Path Sphinx & Legacy Artifact Search
A comprehensive scan of the active V3 forward data pipeline confirms:
- **`MSG_SPHINX` / `MSG_SPHINX_REPLY`:** NOT emitted on the V3 path. The V3 block in `daemon.rs` completes via `continue`, entirely bypassing legacy Sphinx assembly.
- **`SphinxPacket` / `sphinx.rs`:** Confined strictly to legacy V2 fallback branches when `circ.is_v3_ready()` is false.
- **Fail-Closed Guarantee:** If V3 forward cell encryption fails, the client logs an error and immediately drops/continues without falling back to legacy Sphinx.

---

## 2. Wire Geometry Verification

The V3 wire geometry complies strictly with architecture §9.1 and §9.2:

| Component | Size (bytes) | Offset | Description |
|---|---|---|---|
| `TransportHeader` | 16 | 0..16 | Version (0x03), Type (Data=0x04), Flags, Reserved, Header MAC (8B) |
| `RoutingHeader` | 24 | 16..40 | CID (8B), Sequence (8B), Epoch (2B), Reserved (6B) |
| `Payload` | 1280 | 40..1320 | Layered encrypted payload (`CELL_PAYLOAD_LEN`) |
| **Total WireCell** | **1320** | **0..1320** | Constant-size wire frame (`CELL_TOTAL_LEN`) |

Inside the 1280-byte Payload:
- `RedundancyHeader`: 32 bytes (inner_len: 2B, flags: 2B, segment_id: 4B, BLAKE3 check MAC: 24B)
- Inner IP Packet: up to 1248 bytes (`MAX_IP_PACKET_LEN`)
- Zero Padding: 1248 - inner_len bytes

Every hop receives, processes, and emits exactly 1320 bytes.

---

## 3. Forward Onion Verification

The forward payload encryption engine in `src/onion_fwd.rs`:
- Uses the frozen §9.2 12-byte tweak format: `[0x00, hop_index, epoch (2B BE), sequence (8B BE)]`.
- Applies Exit hop check computation: BLAKE3 keyed hash over `[inner_len, tweak, ip_packet]` keyed with `v3_sessions[exit_hop].fwd`.
- Encrypts in reverse hop order (Exit -> Mix2 -> Mix1 -> Guard) using `ChaCha20-Poly1305` encryption over the 1280-byte payload buffer.
- Authenticates the outer wire cell using BLAKE3-keyed `compute_header_mac` with `v3_sessions[guard].hdr`.

---

## 4. Relay Peeling Verification

Each relay hop:
1. Authenticates the wire cell with `verify_header_mac` using its assigned `k_hdr`.
2. Checks and updates sequence freshness via `SlidingReplayWindow`.
3. Calls `peel_forward_layer(sess.keys, sess.hop_index, &mut cell)` which decrypts one 1280-byte ChaCha20-Poly1305 layer with its `k_fwd` and tweak.
4. Intermediate hops (Guard, Mix1, Mix2) fail `recover_exit_payload` because the inner redundancy check tag is keyed exclusively with Exit hop's `k_fwd`.
5. Intermediate hops re-authenticate the transport header for downstream using downstream's `k_hdr` and forward the 1320-byte cell.

---

## 5. Replay Protection

Replay protection is enforced per-circuit at each relay hop:
- Uses `SlidingReplayWindow` (§9.5 bitmap sequence tracking).
- Out-of-window or replayed sequence numbers trigger immediate rejection and silent drop.
- Valid in-window sequences atomically advance the sliding bitmap.

---

## 6. Exit Recovery

At the final hop (hop index = Exit):
- `recover_exit_payload(&exit_session, exit_hop_index, &cell)` parses the decrypted 32-byte `RedundancyHeader`.
- Computes expected BLAKE3 check tag over the recovered inner slice with `exit_session.fwd`.
- Performs constant-time comparison via `subtle::ConstantTimeEq`.
- Extracts exactly `hdr.inner_len` bytes corresponding to the original plaintext IP packet.

---

## 7. Session Lifecycle

- **Creation:** V3 sessions are created upon completing the V3 4-hop handshake (`relay_handle_v3_create`), storing session keys, CID, hop index, upstream/downstream addresses, and initial sliding replay window in `v3_relay_sessions`.
- **Teardown & Eviction:** Inactive sessions track `last_active: Instant` and are garbage-collected by the node loop's session cleaner.

---

## 8. Legacy V2 Isolation

- All legacy routing mechanisms (V2 onion format and Sphinx L3/L4 packets) remain completely isolated in their separate branches when `v3_ready` is false.
- When `is_v3_ready()` is true, the V3 path executes exclusively, without emitting Sphinx headers or falling back silently.

---

## 9. Tests and Independent Verification

1. **Unit & Multi-hop Tests:**
   - `forward_builder_and_multihop_peeling_roundtrip` in `src/onion_fwd.rs`: Full 4-hop roundtrip test verifying client build -> Guard peel -> Mix1 peel -> Mix2 peel -> Exit peel -> Exit recovery of original payload.
   - Header MAC verification test vector verification.
   - Sliding replay window sequence bitmap test coverage.
2. **Deterministic Test Vectors:**
   - Validated against official §9 test vectors for 12-byte tweak generation and redundancy header check computation.

---

## 10. Findings

- **Architecture Compliance:** Strict adherence to Zero Protocol V3 specification (§9.1–§9.5).
- **Packet Overhead & Fragmentation:** MTU fits IP packets up to 1248 bytes per cell without fragmentation; multi-cell segment flags reserved for extended jumbo frames.
- **Fail-Closed Security:** Corrupted cells, invalid MACs, or replay attacks drop immediately without leaking state or downgrading to legacy protocol.

---

## 11. Final Status

**COMPLETE**

The runtime forward data path, multi-hop peeling pipeline, sliding-window replay protection, transport header authentication, and Exit recovery have been implemented and verified.
