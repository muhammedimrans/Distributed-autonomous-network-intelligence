# 0012 — Phase 4: Transport Adaptation Layer & Bridge Subsystem Architecture

**Date:** 2026-08-14  
**Status:** Proposed — Blueprint & Architectural Decision Record for Phase 4 Implementation  
**Affects:** `src/transport.rs` (REFACTOR), `src/tls_transport.rs` (REFACTOR), `src/quic_transport.rs` (NEW), `src/bridge.rs` (NEW), `src/transport_selector.rs` (NEW), `src/wire_cell.rs`, `spec/wire.md`, `spec/vectors/transport_bridge.json`  
**Spec sections:** Architecture §11 (Transport Adaptation Layer), §11.1–11.6, §4 (Cell Structure), §5 (Handshake Wire Protocol), §0 (Invariants), §9.7 (Fail-Closed Discipline)

---

## 1. Ground Truth & Codebase State

An exact inspection of `/src/` establishes the starting point:

1. **`src/transport.rs` (EXISTS, 596 LoC)**:
   - Contains legacy v2/early v3 implementations: `TransportType` (`Raw`, `Obfs4Lite`, `TlsCover`, `HttpCover`), `wrap_packet`, `unwrap_packet`.
   - **Legacy Incompatibilities**:
     - Operates on legacy 1024-byte / variable payload slices rather than frozen 1320-byte `WireCell` (`src/wire_cell.rs`).
     - Contains static 4-byte magic preamble (`"obfs4-lite-magic"`) which creates a deterministic DPI signature.
     - `TlsCover` wraps raw packets with mock TLS 1.3 `0x17 0x03 0x03` header bytes over plain TCP/UDP rather than establishing a real, compliant cryptographic TLS 1.3 session with genuine cipher suites and ALPN.
   - **Disposition**: `REFACTOR` / In-place rewrite of trait contract and framing engine.

2. **`src/tls_transport.rs` (EXISTS, 38 LoC)**:
   - Minimal stub with hardcoded seed node references (`127.0.0.1:9001`).
   - **Disposition**: `REFACTOR` to implement genuine TLS 1.3 transport using `rustls` (or platform TLS) with constant 1320-byte application data framing and active web probe resistance.

3. **`src/bridge.rs` (DOES NOT EXIST)**:
   - No bridge descriptor types, offline DirAuth signature checks, or unlisted guard distribution logic exist in the codebase today.
   - **Disposition**: `NEW`.

4. **`src/transport_selector.rs` (DOES NOT EXIST)**:
   - Connection logic is currently hardcoded in `client.rs` / `node.rs`.
   - **Disposition**: `NEW` (encapsulating sequential fallback, exponential backoff/jitter, and `~/.zero/transport_state.json` persistence).

---

## 2. Hop-1-Only Scope vs. F-017 Cell Geometry Reconciliation

### The F-017 Finding
Finding `F-017` establishes that **wire cell geometry cannot be partially migrated or mixed**:
> *Every cell in the network must strictly adhere to the frozen 1320-byte layout (`TransportHeader` [16 B] ‖ `RoutingHeader` [24 B] ‖ `Payload` [1280 B]). A node cannot accept a 1024-byte or 1600-byte cell at one hop and forward a 1320-byte cell at another.*

### Why Transport Framing is Orthogonal & Reconciled
Transport framing is strictly **hop-by-hop link encapsulation** and does not alter the cell geometry invariant:
1. **End-to-End Invariant**: The cell payload that travels from Client $\to$ Guard $\to$ Mix1 $\to$ Mix2 $\to$ Exit is always an exact, unfragmented 1320-byte `WireCell`.
2. **Hop 1 Link Encapsulation**: Between the Client and Hop 1 (Guard or Bridge), the physical link carrier may be `RAW_UDP`, `OBFS`, `TLS13`, or `QUIC`. 
   - When the Guard receives an `OBFS` or `TLS13` frame, it strips the transport carrier and extracts the pristine 1320-byte `WireCell`.
   - When the Guard forwards that cell to Hop 2 (`Mix1`), it sends the 1320-byte `WireCell` over `RAW_UDP`.
3. **Prevention of Nested Congestion Collapse**: Enforcing `RAW_UDP` for Hops 2–4 ensures that the internal relay mesh remains high-throughput and avoids the fatal TCP-over-TCP melting pot where multi-circuit head-of-line blocking on inner links destroys latency guarantees.

---

## 3. Error Discipline & Fail-Closed Reconciliation (§0 / §9.7 / `wire_cell.rs`)

Zero Protocol mandates a strict **fail-closed** security posture (§0, §9.7):
- Any malformed, out-of-order, or unauthenticated frame MUST result in immediate, silent stream/socket termination with zero distinguishing error leaks.
- `src/wire_cell.rs` defines `WireError` (`InvalidLength`, `BadVersion`, `UnregisteredType`, `BadHeaderMac`, `ReplayRejected`, `InvalidFragment`, `Parse`).

### Alignment: `TransportError` & Boundary Handling

```rust
use thiserror::Error;
use crate::wire_cell::WireError;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("I/O failure: {0}")]
    Io(#[from] std::io::Error),

    #[error("Connection timeout")]
    Timeout,

    #[error("TLS protocol or handshake negotiation error")]
    TlsHandshake(String),

    #[error("QUIC datagram error")]
    Quic(String),

    /// Framing violation — length was not exactly 1320 B (or expected padded frame)
    #[error("Transport framing length mismatch: got {got}, expected {expected}")]
    FramingMismatch { got: usize, expected: usize },

    /// Underlying WireError from cell verification pipeline (§7)
    #[error("Wire cell verification failed: {0}")]
    Wire(#[from] WireError),

    #[error("Bridge descriptor signature verification failed")]
    BridgeAuthFailed,

    #[error("Active probe detected — dropped connection")]
    ProbeDetected,

    #[error("Transport connection closed")]
    Closed,
}
```

#### Fail-Closed Invariant on the Wire
On any `FramingMismatch`, `Wire(WireError::BadHeaderMac)`, or `TlsHandshake` failure:
- The server/relay **MUST NOT** send back descriptive error packets or custom rejection codes (which act as an oracle for censors).
- The socket is terminated immediately (or, in the case of TLS active probes, smoothly routed to the innocuous decoy web handler).

---

## 4. Architectural Decisions & Interface Contract

### 4.1 `ZeroTransport` Interface Contract (`src/transport.rs`)

```rust
use async_trait::async_trait;
use std::net::SocketAddr;
use std::time::Duration;

pub const CELL_SIZE: usize = 1320;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum TransportId {
    RawUdp = 0x01,
    Obfs   = 0x02,
    Tls13  = 0x03,
    Quic   = 0x04,
}

#[async_trait]
pub trait ZeroTransport: Send + Sync {
    fn id(&self) -> TransportId;
    fn name(&self) -> &'static str;
    async fn connect(&self, addr: SocketAddr, server_name: Option<&str>) -> Result<Box<dyn TransportConn>, TransportError>;
    async fn listen(&self, bind_addr: SocketAddr) -> Result<Box<dyn TransportListener>, TransportError>;
    fn wire_overhead(&self) -> usize;
    fn is_stream(&self) -> bool;
}

#[async_trait]
pub trait TransportConn: Send + Sync {
    async fn send_cell(&mut self, cell: &[u8; CELL_SIZE]) -> Result<(), TransportError>;
    async fn recv_cell(&mut self) -> Result<[u8; CELL_SIZE], TransportError>;
    async fn close(&mut self) -> Result<(), TransportError>;
    fn peer_addr(&self) -> SocketAddr;
}

#[async_trait]
pub trait TransportListener: Send + Sync {
    async fn accept(&mut self) -> Result<Box<dyn TransportConn>, TransportError>;
    fn local_addr(&self) -> SocketAddr;
}
```

---

## 5. Prior Art & Lineage

The Zero Protocol v3 transport design explicitly builds upon proven, field-tested anti-censorship protocols:

1. **obfs4 (Yawning Angel, Tor Project)**:
   - *Adopted*: Elligator2 / uniform noise framing without static magic bytes; pseudorandom per-packet timing and padding distribution.
   - *Refined*: Key derivation upgraded to `HKDF-SHA512` and integrated directly into the post-quantum session key hierarchy.
2. **Shadowsocks-2022 (SIP022)**:
   - *Adopted*: Separate subkey derivation for header and payload; replay protection cache at the proxy boundary.
3. **v2ray / Xray VMess & VLESS with REALITY / XTLS**:
   - *Adopted*: Real TLS 1.3 handshake with legitimate third-party SNI and fallback to genuine HTTP/2 web servers upon receiving unauthenticated active probes.
4. **Tor Pluggable Transports Specification (v2.0 / RFC 9221 QUIC Datagrams)**:
   - *Adopted*: Separation of circuit protocol and link transports; native UDP datagram transport over port 443 via QUIC unreliably framed datagrams.

---

## 6. Honest Limitations & Threat Surface Analysis (ADR 0009/0010 Standard)

Consistent with ADR 0009 and ADR 0010, we document what Phase 4 transports **actually defend against** versus what an adversary can still do.

### What Phase 4 Transports Defend Against
1. **Static Keyword & Byte Signature DPI**:
   - `OBFS` presents uniform Shannon entropy ($H \ge 7.98$) with zero constant magic headers or byte offsets.
   - `TLS13` establishes a genuine cryptographic TLS 1.3 session (not a mock header) matching standard browser cipher suites.
2. **Port-Based Whitelisting / Blacklisting**:
   - `TLS13` and `QUIC` operate over TCP/UDP Port 443, making blunt port blocking disruptive to standard web traffic.
3. **Naive Active Probing**:
   - Attackers sending TLS ClientHello probes or HTTP `GET /` requests receive a valid HTTP/2 200 OK webpage or reverse-proxy stream instead of dropped sockets or identifiable protocol errors.
4. **Public Relay Enumeration**:
   - The Bridge subsystem ensures censored users can reach the network without contacting publicly indexed DirAuth consensus IPs.

### What a Well-Resourced Adversary Can Still Do
1. **Long-Term Flow Watermarking & Statistical Traffic Analysis**:
   - A nation-state adversary observing both ingress to the guard/bridge and egress from the exit node can correlate packet burst timings and volume over time. Transport obfuscation cannot eliminate flow timing correlation across an entire circuit session.
2. **Machine-Learning Website Fingerprinting (WF)**:
   - If user activity generates distinct burst patterns (e.g. loading a specific web page), an on-path eavesdropper monitoring packet intervals and sizes on the TLS/QUIC stream may achieve statistical classification unless cover traffic (Phase 5) is active.
3. **Server Name Indication (SNI) / IP Discrepancy Filtering**:
   - If using domain fronting or unencrypted SNI where the destination IP does not belong to the SNI's advertised CDN/AS range, sophisticated middleboxes comparing IP-to-SNI ownership will drop the connection. ECH (Encrypted Client Hello) reduces but does not completely eliminate this if the IP is blocked outright.
4. **Bridge Fleet Attrition / Targeted Infiltration**:
   - A dedicated adversary obtaining valid invitation tokens can systematically query the bridge distributor to discover and blacklist bridge IPs over time. Partition slicing slows down but cannot mathematically prevent bridge burning.

---

## 7. Bridge Distribution: Alternatives Considered & Rejected

### Alternative 1: Public DHT-Based Bridge Publishing
- *Concept*: Store bridge descriptors encrypted in the DHT using a shared passphrase.
- *Why Rejected*: A censor obtaining the passphrase or scraping DHT keyspace can enumerate 100% of network bridges within minutes and add them to the national firewall blocklist.

### Alternative 2: Anonymous Blind Token Issuance (Full Privacy Pass) in Phase 4
- *Concept*: Issue blind signatures over client tokens to completely decouple bridge distribution from user identity.
- *Why Rejected*: Introducing complex zero-knowledge anonymous credential issuers at Phase 4 is out-of-order; anonymous credentials belong to Phase 6. Phase 4 requires an immediate, reliable, offline-verifiable bridge distribution mechanism.

### Alternative 3: Dynamic Domain-Fronting via Centralized Cloudflare Workers
- *Concept*: Hardcode central serverless endpoints that proxy bridge requests.
- *Why Rejected*: Introduces a single point of failure and vendor lock-in. A censor can block the specific worker subdomain or provider ASN.

### Chosen Decision: DirAuth-Signed Out-of-Band Slices with Offline Validation
- Bridges register with DirAuths via authenticated control channels.
- DirAuths sign bridge descriptors using the root `ML-DSA-65` and `Ed25519` authority keys.
- Bridges are sliced into isolated subsets ($S_0, S_1, \dots, S_n$) keyed by HMAC-SHA256 of verified distributor tokens (email, matrix, captchas).
- Clients verify descriptors completely **offline** against their pinned DirAuth trust store before initiating connection attempts.

---

## 8. Test Vectors & Conformance Matrix

All implementations MUST pass the deterministic test vector suite in `spec/vectors/transport_bridge.json`:
1. `RAW_UDP`: Exact 1320 B cell frame verification.
2. `OBFS`: KDF masking derivation (`HKDF-SHA512`), entropy score $\ge 7.95$, and variable padding validation.
3. `TLS13`: Fixed 1320 B TLS `ApplicationData` record framing (`0x0528`).
4. `QUIC`: RFC 9221 datagram frame parsing.
5. `BridgeAuth`: Dual `ML-DSA-65` and `Ed25519` offline descriptor validation (accepting valid signatures, rejecting tampered payloads).
6. `Fallback`: Deterministic timeout progression (`RAW_UDP` $\to$ `QUIC` $\to$ `TLS13` $\to$ `Bridge`).
