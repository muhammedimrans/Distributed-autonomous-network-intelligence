# Phase 4 Migration & Legacy / Dead Code Inventory

**Status:** Active Tracking Document  
**Related ADR:** `document/decisions/0012-phase-4-transport-adaptation-and-bridges.md`  
**Purpose:** Track legacy v2 transport functions, their call sites, deprecation roadmap, and eventual deletion criteria.

---

## 1. Legacy Transport Function Inventory (`src/transport.rs`)

The following legacy functions in `src/transport.rs` operate on variable-length payload slices, use static 4-byte preambles, or use mock TLS record encapsulation instead of the frozen 1320-byte `WireCell` framing:

| Symbol / Item | Location | Reason for Deprecation | Target Replacement (Phase 4) |
| :--- | :--- | :--- | :--- |
| `TransportType` | `src/transport.rs:45` | Legacy enum with `HttpCover` / `Obfs4Lite` / `TlsCover` | `TransportId` (`RawUdp`, `Obfs`, `Tls13`, `Quic`) |
| `obfs4_magic` | `src/transport.rs:70` | Static 4-byte BLAKE2b preamble (`"obfs4-lite-magic"`) creates DPI signature | Removed. Uniform noise + HKDF-SHA512 session masking |
| `obfs4_wrap` | `src/transport.rs:86` | Legacy variable slice XOR framing | `ObfsTransport` / `ObfsConn::send_cell` on `[u8; 1320]` |
| `obfs4_unwrap` | `src/transport.rs:115`| Legacy variable slice unwrap | `ObfsTransport` / `ObfsConn::recv_cell` |
| `tls_wrap` | `src/transport.rs:172` | Mock TLS application data header over raw TCP/UDP | `TlsTransport` with genuine TLS 1.3 `rustls` session |
| `tls_unwrap` | `src/transport.rs:188` | Mock TLS header stripping | `TlsTransport` with constant 1320 B record framing |
| `http_wrap` | `src/transport.rs:218` | Plain HTTP POST + Base64 wrapper (unencrypted ASCII) | Replaced by HTTPS (`TLS13` / `QUIC`) |
| `http_unwrap` | `src/transport.rs:232`| Plain HTTP POST parser | Replaced by HTTPS (`TLS13` / `QUIC`) |
| `derive_transport_key` | `src/transport.rs:323` | Legacy BLAKE2b-32 transport key derivation | KDF-SHA-512 session hierarchy (`src/kdf.rs`) |

---

## 2. Active Legacy Call Sites in Codebase

These files currently call the legacy `transport.rs` functions and will be updated during client/daemon wiring:

1. **`src/client.rs`**:
   - `TransportType::Obfs4Lite => crate::transport::obfs4_wrap(...)`
   - `crate::transport::obfs4_unwrap(...)`
2. **`src/node_loop.rs`**:
   - `crate::transport::tls_unwrap(...)`
   - `crate::transport::obfs4_unwrap(...)`
3. **`src/privacy.rs`**:
   - `PrivacyLevel::transport_type` mapping to `TransportType`
4. **`src/daemon.rs`**:
   - `crate::transport::tls_unwrap(...)`
5. **`src/level_tests.rs`**:
   - Tests asserting legacy `TransportType::Obfs4Lite` / `TlsCover`

---

## 3. Safe Deletion & Validation Checklist

Before deleting the legacy functions:
- [x] Implement `ZeroTransport`, `RawUdpTransport`, `ObfsTransport` in `src/transport.rs`.
- [x] Implement `TlsTransport` in `src/tls_transport.rs`.
- [x] Implement `QuicTransport` in `src/quic_transport.rs`.
- [x] Implement `src/bridge.rs` (Bridge descriptors and DirAuth signature verification).
- [x] Implement `src/transport_selector.rs` (Fallback state machine and probing).
- [x] Create test suite for Phase 4 in `tests/phase4_transport_bridge_tests.rs` against `spec/vectors/transport_bridge.json`.
- [ ] Update `src/client.rs`, `src/node_loop.rs`, `src/privacy.rs`, and `src/daemon.rs` to consume `ZeroTransport` traits and `[u8; 1320]` cells.
- [ ] Run full test suite (`cargo test`) to confirm zero regressions.
- [ ] Purge deprecated legacy functions from `src/transport.rs`.
