# Zero Protocol V3 Runtime Cutover Phase 3 Plan

**Plan Date:** 2026-08-16  
**Scope:** V3 Backward / Return Data Plane Implementation & Phased Legacy Code Retirement  
**Status:** PROPOSED & READY FOR EXECUTION  

---

## 1. Architectural Overview: V3 Backward / Return Data Plane

Architecture reference: **Zero Protocol Specification §9.3 (Backward Onion Layer) & §10.1 (Inner MTU)**.

In the Zero Protocol V3 design, return traffic flows from the Exit node back to the Client across the 4-hop circuit (Exit → Mix2 → Mix1 → Guard → Client) using length-preserving 1320-byte `WireCell`s.

```
+-----------------------------------------------------------------------------------------------+
|                                    V3 RETURN DATA PATH                                        |
+-----------------------------------------------------------------------------------------------+

 [Exit Node (Hop 3)]
        │ Receives response IP packet from external Internet / ICMP Echo generator
        │ 1. Inner MTU clamp (inner_len ≤ 1220 bytes)
        │ 2. Generates 192-bit CSPRNG nonce (`nonce192`)
        │ 3. Seals payload under client-exit end-to-end key (`K_e2e`) using XChaCha20-Poly1305:
        │      `payload = exit_seal(k_e2e, nonce192, ip_packet, flags=0, segment_id=0)`
        │ 4. Applies Exit hop ChaCha20 backward layer:
        │      `apply_layer(k_bwd3, hop=3, epoch, seq, &mut payload)`
        │ 5. Wraps in 1320-byte WireCell with TransportHeader (header_mac for Mix2) and RoutingHeader
        ▼
 [Mix2 Relay (Hop 2)]
        │ 1. Verifies header MAC with `k_hdr`
        │ 2. Verifies replay window on `seq`
        │ 3. Applies Mix2 ChaCha20 backward layer:
        │      `apply_layer(k_bwd2, hop=2, epoch, seq, &mut cell.payload)`
        │ 4. Recomputes header MAC for Mix1 and transmits upstream
        ▼
 [Mix1 Relay (Hop 1)]
        │ 1. Verifies header MAC & replay window
        │ 2. Applies Mix1 ChaCha20 backward layer:
        │      `apply_layer(k_bwd1, hop=1, epoch, seq, &mut cell.payload)`
        │ 4. Recomputes header MAC for Guard and transmits upstream
        ▼
 [Guard Relay (Hop 0)]
        │ 1. Verifies header MAC & replay window
        │ 2. Applies Guard ChaCha20 backward layer:
        │      `apply_layer(k_bwd0, hop=0, epoch, seq, &mut cell.payload)`
        │ 4. Recomputes header MAC for Client and transmits to Client
        ▼
 [Client Daemon (daemon.rs)]
        │ 1. Verifies TransportHeader MAC with Guard's `k_hdr`
        │ 2. Verifies CID matches active circuit
        │ 3. Peels all 4 hop layers sequentially (hops 0, 1, 2, 3):
        │      `for hop in 0..4 { apply_layer(v3_sessions[hop].bwd, hop, epoch, seq, &mut payload); }`
        │ 4. Opens Exit AEAD:
        │      `(hdr, ip_packet) = exit_open(v3_sessions[3].e2e, &payload)`
        │ 5. Writes recovered `ip_packet` directly into local TUN device
```

---

## 2. Specification & Cryptographic Invariants

### 2.1 Wire Geometry
- **Total Cell Size:** Exactly 1320 bytes (`CELL_TOTAL_LEN`).
- **Transport Header:** 16 bytes (Version 0x03, Packet Type `WirePacketType::Data` [0x04], Flags, Reserved, 8-byte Header MAC).
- **Routing Header:** 24 bytes (8-byte CID, 8-byte Sequence, 2-byte Epoch, 6-byte Reserved).
- **Payload:** 1280 bytes (`CELL_PAYLOAD_LEN`).

### 2.2 Payload Structure (Sealed by Exit)
```text
 offset   size  field
      0     24  nonce192     CSPRNG nonce (§9.3)
     24   1256  aead_ct      XChaCha20-Poly1305 ciphertext (1240B plaintext + 16B tag)
```

### 2.3 Plaintext Structure (Before Exit AEAD)
```text
 offset         size  field
      0            n  ip_packet (n = inner_len ≤ 1220 bytes)
      n       1224-n  zero padding (constant-time validated by client)
   1224           16  redundancy header (inner_len: 2B, flags: 2B, segment_id: 4B, check: 8B zeros)
```

### 2.4 Hop Nonce Calculation
`N(i) = u8(0x01) ‖ u8(hop_index) ‖ u16(epoch) ‖ u64(sequence)` (12 bytes). Identical encoding to Adiantum tweak with `DIRECTION_BACKWARD = 0x01`.

---

## 3. Implementation Plan for Phase 3

### Step 3.1: Exit Backward Cell Construction
- Create helper in `src/onion_bwd.rs`:
  ```rust
  pub fn build_exit_return_payload(
      exit_session: &V3SessionKeys,
      exit_hop_index: u8,
      epoch: u16,
      sequence: u64,
      ip_packet: &[u8],
  ) -> Result<[u8; CELL_PAYLOAD_LEN], OnionBwdError>
  ```
- Generates CSPRNG 24-byte nonce, calls `exit_seal` with `exit_session.e2e`, then applies `apply_layer(&exit_session.bwd, exit_hop_index, epoch, sequence, &mut payload)`.
- Wrap in `WireCell` with `compute_header_mac` using upstream relay's header key.

### Step 3.2: Relay Backward Layer Application (`node_loop.rs`)
- In `node_loop.rs`, handle inbound return cells:
  1. Verify header MAC against `sess.keys.hdr`.
  2. Verify replay sequence.
  3. Call `onion_bwd::apply_layer(&sess.keys.bwd, sess.hop_index, epoch, sequence, &mut cell.payload)`.
  4. Forward 1320-byte cell upstream toward client.

### Step 3.3: Client Inbound Peeling & TUN Delivery (`daemon.rs`)
- In `daemon.rs` inbound receiver:
  1. Parse 1320-byte `WireCell`.
  2. If circuit is V3 ready:
     - Peel layers 0 through N-1:
       ```rust
       for (i, hop_sess) in circ.v3_sessions.iter().enumerate() {
           onion_bwd::apply_layer(&hop_sess.bwd, i as u8, cell.routing.epoch, cell.routing.sequence, &mut cell.payload)?;
       }
       ```
     - Open Exit AEAD:
       ```rust
       let (hdr, ip_pkt) = onion_bwd::exit_open(&circ.v3_sessions[exit_idx].e2e, &cell.payload)?;
       ```
     - Write unpadded `ip_pkt` to TUN interface via `tun_write`.

### Step 3.4: Complete End-to-End Integration Test
- Construct a full 4-hop integration test vector:
  - Client creates forward cell.
  - Guard, Mix1, Mix2, Exit peel forward layers.
  - Exit recovers IP, builds return ICMP Echo reply.
  - Exit seals and applies backward layers.
  - Mix2, Mix1, Guard apply backward hop layers.
  - Client peels backward hop layers and opens AEAD.
  - Verify exact byte-identity of the returned IP packet.

---

## 4. Phased Legacy Code Removal Schedule

Following completion of the V3 return path:

```
+-----------------------------------------------------------------------------------+
|                           PHASED DELETION SCHEDULE                                |
+-----------------------------------------------------------------------------------+

 Phase R1: V3 Return Data Plane Live
   - Verify full 4-hop roundtrip with real keys.
   - Assert zero MSG_SPHINX_REPLY transmissions.

 Phase R2: Disable Legacy Fallbacks
   - Remove legacy fallback routes in daemon.rs.
   - Enforce v3_ready requirement on all active circuits.

 Phase R3: Remove Legacy Return Tables & Sphinx Handlers
   - Remove MSG_SPHINX and MSG_SPHINX_REPLY handlers from node_loop.rs.
   - Delete src/reply.rs (111 lines).
   - Delete src/mix_local.rs (54 lines).

 Phase R4: Retire Sphinx & Obsolete KDF
   - Delete src/sphinx.rs (909 lines).
   - Delete src/pq_kdf.rs (32 lines).
   - Migrate any residual constants from src/packet.rs (838 lines).

 Phase R5: Final Full Regression Suite
   - Run unit, integration, and fuzz test suites.
   - Verify zero build warnings and clean linter.
```

---

## 5. Verification & Rollback Gates

1. **Gate 1 (Wire Geometry):** All backward packets MUST measure exactly 1320 bytes on every network leg.
2. **Gate 2 (Constant-Time Verification):** Invalid tags or corrupted padding must be rejected in constant time without panics or leaking error types to peers.
3. **Gate 3 (No Legacy Fallback):** V3 circuits must fail closed if encryption or decryption fails; never downgrade to V2 Sphinx.
4. **Gate 4 (Regression Suite):** Zero regression across all 101 integration test suites.
