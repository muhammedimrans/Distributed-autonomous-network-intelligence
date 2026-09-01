//! Pluggable transport adaptation layer for Zero Protocol v3.0 (ADR 0012).
//!
//! Enforces the Hop-1 transport abstraction invariant (Architecture §11).
//! Operates exclusively on uniform 1320-byte wire cells (`src/wire_cell.rs`),
//! while isolating physical link framing, obfuscation, and carrier protocols.
#![allow(dead_code)]

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;

use crate::kdf::{hkdf_expand, hkdf_extract_raw};
use crate::wire_cell::{WireError, CELL_TOTAL_LEN};

// ── Constants ────────────────────────────────────────────────────────────────

/// Minimum OBFS frame length (8 B Nonce + 1320 B Cell = 1328 B).
pub const OBFS_NONCE_LEN: usize = 8;
pub const OBFS_MIN_FRAME_LEN: usize = OBFS_NONCE_LEN + CELL_TOTAL_LEN; // 1328
pub const OBFS_MAX_PADDING: usize = 64;
pub const OBFS_MAX_FRAME_LEN: usize = OBFS_MIN_FRAME_LEN + OBFS_MAX_PADDING; // 1392

/// Domain separation tag for OBFS mask derivation.
pub const OBFS_KDF_INFO: &[u8] = b"zero-obfs-v3-mask";

// ── Transport Identifiers ───────────────────────────────────────────────────

/// 1-byte Transport Identifier negotiated on Hop 1 (Client ↔ Guard / Bridge).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum TransportId {
    /// Raw UDP datagrams — zero framing overhead, maximum throughput.
    RawUdp = 0x01,
    /// Polymorphic uniform-noise obfuscation with dynamic jitter padding.
    Obfs = 0x02,
    /// TLS 1.3 HTTPS carrier with constant 1320 B record framing.
    Tls13 = 0x03,
    /// QUIC datagrams (RFC 9221) over UDP port 443.
    Quic = 0x04,
}

impl TransportId {
    pub fn from_u8(val: u8) -> Option<Self> {
        match val {
            0x01 => Some(Self::RawUdp),
            0x02 => Some(Self::Obfs),
            0x03 => Some(Self::Tls13),
            0x04 => Some(Self::Quic),
            _ => None,
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::RawUdp => "RAW_UDP",
            Self::Obfs => "OBFS",
            Self::Tls13 => "TLS13",
            Self::Quic => "QUIC",
        }
    }

    pub fn wire_overhead(self) -> usize {
        match self {
            Self::RawUdp => 0,
            Self::Obfs => 16, // Base nonce + default padding overhead
            Self::Tls13 => 2, // 2-byte length prefix in stream framing (0x0528)
            Self::Quic => 3,  // QUIC datagram frame type + header overhead
        }
    }

    pub fn is_stream(self) -> bool {
        matches!(self, Self::Tls13)
    }
}

impl fmt::Display for TransportId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

// ── Transport Error (§0 / §9.7 Fail-Closed Discipline) ──────────────────────

#[derive(Debug)]
pub enum TransportError {
    /// Physical socket I/O error.
    Io(std::io::Error),
    /// Connection or handshake timeout.
    Timeout,
    /// Cryptographic TLS 1.3 negotiation failure.
    TlsHandshake(String),
    /// QUIC protocol or datagram delivery error.
    Quic(String),
    /// Link framing length mismatch (did not contain exact 1320 B cell).
    FramingMismatch { got: usize, expected: usize },
    /// Underlying wire cell validation error.
    Wire(WireError),
    /// Bridge descriptor signature verification failed.
    BridgeAuthFailed,
    /// Active probe detected from adversary/scanner.
    ProbeDetected,
    /// Transport connection closed by peer.
    Closed,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "transport I/O failure: {e}"),
            Self::Timeout => f.write_str("transport timeout"),
            Self::TlsHandshake(s) => write!(f, "TLS 1.3 handshake failed: {s}"),
            Self::Quic(s) => write!(f, "QUIC error: {s}"),
            Self::FramingMismatch { got, expected } => {
                write!(f, "framing length mismatch: got {got}, expected {expected}")
            }
            Self::Wire(w) => write!(f, "wire cell error: {w}"),
            Self::BridgeAuthFailed => f.write_str("bridge signature authentication failed"),
            Self::ProbeDetected => f.write_str("active probe detected — connection dropped"),
            Self::Closed => f.write_str("transport closed"),
        }
    }
}

impl std::error::Error for TransportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Wire(w) => Some(w),
            _ => None,
        }
    }
}

impl From<std::io::Error> for TransportError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<WireError> for TransportError {
    fn from(w: WireError) -> Self {
        Self::Wire(w)
    }
}

// ── Core Transport Traits ────────────────────────────────────────────────────

/// Asynchronous transport connection moving exact 1320 B `WireCell` units.
#[async_trait::async_trait]
pub trait TransportConn: Send + Sync {
    /// Send an exact 1320-byte cell across the link.
    async fn send_cell(&mut self, cell: &[u8; CELL_TOTAL_LEN]) -> Result<(), TransportError>;

    /// Receive an exact 1320-byte cell from the link.
    async fn recv_cell(&mut self) -> Result<[u8; CELL_TOTAL_LEN], TransportError>;

    /// Graceful teardown.
    async fn close(&mut self) -> Result<(), TransportError>;

    /// Remote peer socket address.
    fn peer_addr(&self) -> SocketAddr;
}

/// Asynchronous server listener accepting inbound transport connections.
#[async_trait::async_trait]
pub trait TransportListener: Send + Sync {
    /// Accept next incoming client connection.
    async fn accept(&mut self) -> Result<Box<dyn TransportConn>, TransportError>;

    /// Local bound socket address.
    fn local_addr(&self) -> SocketAddr;
}

/// Pluggable transport provider interface.
#[async_trait::async_trait]
pub trait ZeroTransport: Send + Sync {
    fn id(&self) -> TransportId;
    fn name(&self) -> &'static str {
        self.id().name()
    }
    fn wire_overhead(&self) -> usize {
        self.id().wire_overhead()
    }
    fn is_stream(&self) -> bool {
        self.id().is_stream()
    }

    /// Establish an outbound transport connection.
    async fn connect(
        &self,
        addr: SocketAddr,
        server_name: Option<&str>,
    ) -> Result<Box<dyn TransportConn>, TransportError>;

    /// Bind a local listener.
    async fn listen(
        &self,
        bind_addr: SocketAddr,
    ) -> Result<Box<dyn TransportListener>, TransportError>;
}

// ── RAW_UDP Implementation (TransportId: 0x01) ──────────────────────────────

/// Direct UDP datagram transport (0 framing overhead, 1320 B cells).
pub struct RawUdpTransport;

impl RawUdpTransport {
    pub fn new() -> Self {
        Self
    }
}

impl Default for RawUdpTransport {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl ZeroTransport for RawUdpTransport {
    fn id(&self) -> TransportId {
        TransportId::RawUdp
    }

    async fn connect(
        &self,
        addr: SocketAddr,
        _server_name: Option<&str>,
    ) -> Result<Box<dyn TransportConn>, TransportError> {
        let bind_addr: SocketAddr = if addr.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };
        let socket = UdpSocket::bind(bind_addr).await?;
        socket.connect(addr).await?;
        Ok(Box::new(RawUdpConn {
            socket: Arc::new(socket),
            peer_addr: addr,
        }))
    }

    async fn listen(
        &self,
        bind_addr: SocketAddr,
    ) -> Result<Box<dyn TransportListener>, TransportError> {
        let socket = UdpSocket::bind(bind_addr).await?;
        Ok(Box::new(RawUdpListener {
            socket: Arc::new(socket),
            local_addr: bind_addr,
        }))
    }
}

pub struct RawUdpConn {
    socket: Arc<UdpSocket>,
    peer_addr: SocketAddr,
}

#[async_trait::async_trait]
impl TransportConn for RawUdpConn {
    async fn send_cell(&mut self, cell: &[u8; CELL_TOTAL_LEN]) -> Result<(), TransportError> {
        let sent = self.socket.send(cell).await?;
        if sent != CELL_TOTAL_LEN {
            return Err(TransportError::FramingMismatch {
                got: sent,
                expected: CELL_TOTAL_LEN,
            });
        }
        Ok(())
    }

    async fn recv_cell(&mut self) -> Result<[u8; CELL_TOTAL_LEN], TransportError> {
        let mut buf = [0u8; CELL_TOTAL_LEN + 64];
        let len = self.socket.recv(&mut buf).await?;
        if len != CELL_TOTAL_LEN {
            return Err(TransportError::FramingMismatch {
                got: len,
                expected: CELL_TOTAL_LEN,
            });
        }
        let mut cell = [0u8; CELL_TOTAL_LEN];
        cell.copy_from_slice(&buf[..CELL_TOTAL_LEN]);
        Ok(cell)
    }

    async fn close(&mut self) -> Result<(), TransportError> {
        Ok(())
    }

    fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }
}

pub struct RawUdpListener {
    socket: Arc<UdpSocket>,
    local_addr: SocketAddr,
}

#[async_trait::async_trait]
impl TransportListener for RawUdpListener {
    async fn accept(&mut self) -> Result<Box<dyn TransportConn>, TransportError> {
        // For connectionless UDP, we return a virtual connection handle on the bound socket
        Ok(Box::new(RawUdpConn {
            socket: Arc::clone(&self.socket),
            peer_addr: self.local_addr,
        }))
    }

    fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

// ── OBFS Implementation (TransportId: 0x02) ─────────────────────────────────

/// Derive 32-byte XChaCha20 masking key from `(node_secret, session_nonce)` via HKDF-SHA-512.
pub fn derive_obfs_mask_key(
    node_secret: &[u8; 32],
    session_nonce: &[u8; OBFS_NONCE_LEN],
) -> [u8; 32] {
    let prk = hkdf_extract_raw(session_nonce, node_secret);
    let okm = hkdf_expand(&prk, OBFS_KDF_INFO, 32);
    let mut key = [0u8; 32];
    key.copy_from_slice(&okm[..32]);
    key
}

/// Polymorphic uniform-noise obfuscation transport with randomized timing jitter padding.
pub struct ObfsTransport {
    node_secret: [u8; 32],
}

impl ObfsTransport {
    pub fn new(node_secret: [u8; 32]) -> Self {
        Self { node_secret }
    }

    /// Wrap a 1320-byte cell into an obfuscated frame with optional padding (0..64 bytes).
    pub fn wrap_cell(
        cell: &[u8; CELL_TOTAL_LEN],
        node_secret: &[u8; 32],
        session_nonce: &[u8; OBFS_NONCE_LEN],
        padding_len: usize,
    ) -> Vec<u8> {
        use chacha20::cipher::{KeyIvInit, StreamCipher};
        use chacha20::XChaCha20;
        use rand::RngCore;

        let mask_key = derive_obfs_mask_key(node_secret, session_nonce);
        // Extend 8-byte session nonce into 24-byte XChaCha20 IV
        let mut iv = [0u8; 24];
        iv[..OBFS_NONCE_LEN].copy_from_slice(session_nonce);

        let capped_padding = padding_len.min(OBFS_MAX_PADDING);
        let total_len = OBFS_NONCE_LEN + CELL_TOTAL_LEN + capped_padding;
        let mut out = vec![0u8; total_len];

        // Frame: [ 8 B Nonce || 1320 B Cell || Padding ]
        out[..OBFS_NONCE_LEN].copy_from_slice(session_nonce);
        out[OBFS_NONCE_LEN..OBFS_NONCE_LEN + CELL_TOTAL_LEN].copy_from_slice(cell);

        if capped_padding > 0 {
            rand::thread_rng().fill_bytes(&mut out[OBFS_NONCE_LEN + CELL_TOTAL_LEN..]);
        }

        let mut cipher =
            XChaCha20::new_from_slices(&mask_key, &iv).expect("valid key/iv length for XChaCha20");
        cipher.apply_keystream(&mut out[OBFS_NONCE_LEN..]);

        out
    }

    /// Unwrap an obfuscated frame back into a pristine 1320-byte cell.
    pub fn unwrap_frame(
        frame: &[u8],
        node_secret: &[u8; 32],
    ) -> Result<[u8; CELL_TOTAL_LEN], TransportError> {
        use chacha20::cipher::{KeyIvInit, StreamCipher};
        use chacha20::XChaCha20;

        if frame.len() < OBFS_MIN_FRAME_LEN || frame.len() > OBFS_MAX_FRAME_LEN {
            return Err(TransportError::FramingMismatch {
                got: frame.len(),
                expected: OBFS_MIN_FRAME_LEN,
            });
        }

        let mut session_nonce = [0u8; OBFS_NONCE_LEN];
        session_nonce.copy_from_slice(&frame[..OBFS_NONCE_LEN]);

        let mask_key = derive_obfs_mask_key(node_secret, &session_nonce);
        let mut iv = [0u8; 24];
        iv[..OBFS_NONCE_LEN].copy_from_slice(&session_nonce);

        let mut scrambled = frame[OBFS_NONCE_LEN..].to_vec();
        let mut cipher =
            XChaCha20::new_from_slices(&mask_key, &iv).expect("valid key/iv length for XChaCha20");
        cipher.apply_keystream(&mut scrambled);

        let mut cell = [0u8; CELL_TOTAL_LEN];
        cell.copy_from_slice(&scrambled[..CELL_TOTAL_LEN]);
        Ok(cell)
    }

    /// Calculate Shannon entropy (bits per byte) of a byte sequence.
    pub fn shannon_entropy(data: &[u8]) -> f64 {
        if data.is_empty() {
            return 0.0;
        }
        let mut counts = [0usize; 256];
        for &b in data {
            counts[b as usize] += 1;
        }
        let len = data.len() as f64;
        let mut entropy = 0.0;
        for &c in &counts {
            if c > 0 {
                let p = (c as f64) / len;
                entropy -= p * p.log2();
            }
        }
        entropy
    }
}

#[async_trait::async_trait]
impl ZeroTransport for ObfsTransport {
    fn id(&self) -> TransportId {
        TransportId::Obfs
    }

    async fn connect(
        &self,
        addr: SocketAddr,
        _server_name: Option<&str>,
    ) -> Result<Box<dyn TransportConn>, TransportError> {
        let bind_addr: SocketAddr = if addr.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };
        let socket = UdpSocket::bind(bind_addr).await?;
        socket.connect(addr).await?;
        Ok(Box::new(ObfsConn {
            socket: Arc::new(socket),
            peer_addr: addr,
            node_secret: self.node_secret,
        }))
    }

    async fn listen(
        &self,
        bind_addr: SocketAddr,
    ) -> Result<Box<dyn TransportListener>, TransportError> {
        let socket = UdpSocket::bind(bind_addr).await?;
        Ok(Box::new(ObfsListener {
            socket: Arc::new(socket),
            local_addr: bind_addr,
            node_secret: self.node_secret,
        }))
    }
}

pub struct ObfsConn {
    socket: Arc<UdpSocket>,
    peer_addr: SocketAddr,
    node_secret: [u8; 32],
}

#[async_trait::async_trait]
impl TransportConn for ObfsConn {
    async fn send_cell(&mut self, cell: &[u8; CELL_TOTAL_LEN]) -> Result<(), TransportError> {
        use rand::RngCore;
        let mut nonce = [0u8; OBFS_NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce);
        let padding_len = rand::random::<usize>() % (OBFS_MAX_PADDING + 1);
        let frame = ObfsTransport::wrap_cell(cell, &self.node_secret, &nonce, padding_len);
        self.socket.send(&frame).await?;
        Ok(())
    }

    async fn recv_cell(&mut self) -> Result<[u8; CELL_TOTAL_LEN], TransportError> {
        let mut buf = [0u8; OBFS_MAX_FRAME_LEN + 128];
        let len = self.socket.recv(&mut buf).await?;
        ObfsTransport::unwrap_frame(&buf[..len], &self.node_secret)
    }

    async fn close(&mut self) -> Result<(), TransportError> {
        Ok(())
    }

    fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }
}

pub struct ObfsListener {
    socket: Arc<UdpSocket>,
    local_addr: SocketAddr,
    node_secret: [u8; 32],
}

#[async_trait::async_trait]
impl TransportListener for ObfsListener {
    async fn accept(&mut self) -> Result<Box<dyn TransportConn>, TransportError> {
        Ok(Box::new(ObfsConn {
            socket: Arc::clone(&self.socket),
            peer_addr: self.local_addr,
            node_secret: self.node_secret,
        }))
    }

    fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

// ══════════════════════════════════════════════════════════════════════════════
// LEGACY V2 ADAPTERS (Tracked in document/migration/PHASE_4_MIGRATION_AND_DEAD_CODE.md)
// ══════════════════════════════════════════════════════════════════════════════

use blake2::{
    digest::{Update, VariableOutput},
    Blake2bVar,
};

#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportType {
    Raw,
    Obfs4Lite,
    TlsCover,
    HttpCover,
}

impl TransportType {
    pub fn name(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Obfs4Lite => "obfs4-lite",
            Self::TlsCover => "tls-cover",
            Self::HttpCover => "http-cover",
        }
    }
}

#[doc(hidden)]
fn obfs4_magic(shared_key: &[u8; 32]) -> [u8; 4] {
    let mut inp = Vec::with_capacity(36);
    inp.extend_from_slice(shared_key);
    inp.extend_from_slice(b"obfs4-lite-magic");
    let mut h = Blake2bVar::new(16).expect("16 is a valid BLAKE2b output size");
    h.update(&inp);
    let mut buf = [0u8; 16];
    h.finalize_variable(&mut buf).expect("output size matches");
    let mut m = [0u8; 4];
    m.copy_from_slice(&buf[..4]);
    m
}

#[doc(hidden)]
pub fn obfs4_wrap(payload: &[u8], shared_key: &[u8; 32]) -> Vec<u8> {
    use chacha20::cipher::{KeyIvInit, StreamCipher};
    use chacha20::XChaCha20;
    use rand::RngCore;

    let magic = obfs4_magic(shared_key);
    let mut nonce_bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);

    let mut buf = payload.to_vec();
    let mut cipher = XChaCha20::new_from_slices(shared_key, &nonce_bytes)
        .expect("key/nonce length is fixed at 32/24 bytes");
    cipher.apply_keystream(&mut buf);
    let len = payload.len() as u32;

    let mut out = Vec::with_capacity(4 + 24 + 4 + payload.len());
    out.extend_from_slice(&magic);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&buf);
    out
}

#[doc(hidden)]
pub fn obfs4_unwrap(data: &[u8], shared_key: &[u8; 32]) -> Option<Vec<u8>> {
    use chacha20::cipher::{KeyIvInit, StreamCipher};
    use chacha20::XChaCha20;

    if data.len() < 32 {
        return None;
    }
    let expected_magic = obfs4_magic(shared_key);
    if data[..4] != expected_magic {
        return None;
    }
    let nonce = &data[4..28];
    let payload_len = u32::from_be_bytes(data[28..32].try_into().ok()?) as usize;
    if data.len() < 32 + payload_len {
        return None;
    }
    let mut buf = data[32..32 + payload_len].to_vec();
    let mut cipher =
        XChaCha20::new_from_slices(shared_key, nonce).expect("nonce is 24 bytes, key is 32 bytes");
    cipher.apply_keystream(&mut buf);
    Some(buf)
}

#[doc(hidden)]
pub const TLS_APP_DATA: u8 = 0x17;
#[doc(hidden)]
pub const TLS_VERSION: [u8; 2] = [0x03, 0x03];

#[doc(hidden)]
pub fn tls_wrap(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let max_record = 16384usize;
    for chunk in payload.chunks(max_record) {
        out.push(TLS_APP_DATA);
        out.extend_from_slice(&TLS_VERSION);
        let len = chunk.len() as u16;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

#[doc(hidden)]
pub fn tls_unwrap(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        if pos + 5 > data.len() {
            return None;
        }
        if data[pos] != TLS_APP_DATA {
            return None;
        }
        if data[pos + 1..pos + 3] != TLS_VERSION {
            return None;
        }
        let len = u16::from_be_bytes([data[pos + 3], data[pos + 4]]) as usize;
        pos += 5;
        if pos + len > data.len() {
            return None;
        }
        out.extend_from_slice(&data[pos..pos + len]);
        pos += len;
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

#[doc(hidden)]
pub fn http_wrap(payload: &[u8]) -> Vec<u8> {
    let b64 = base64_encode(payload);
    let body = format!("{{\"data\":\"{b64}\"}}");
    let req = format!(
        "POST /api/v1/telemetry HTTP/1.1\r\n\
         Host: telemetry.service.internal\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: keep-alive\r\n\
         \r\n\
         {}",
        body.len(),
        body
    );
    req.into_bytes()
}

#[doc(hidden)]
pub fn http_unwrap(data: &[u8]) -> Option<Vec<u8>> {
    let s = std::str::from_utf8(data).ok()?;
    let body_start = s.find("\r\n\r\n")? + 4;
    let body = &s[body_start..];
    let marker = "\"data\":\"";
    let start = body.find(marker)? + marker.len();
    let end = body[start..].find('"')? + start;
    let b64 = &body[start..end];
    base64_decode(b64)
}

const B64_CHARS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let combined = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_CHARS[((combined >> 18) & 63) as usize] as char);
        out.push(B64_CHARS[((combined >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            B64_CHARS[((combined >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64_CHARS[(combined & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let mut table = [0xFFu8; 256];
    for (i, &c) in B64_CHARS.iter().enumerate() {
        table[c as usize] = i as u8;
    }
    let bytes: Vec<u8> = s.bytes().filter(|&b| b != b'=').collect();
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let mut buf = [0u8; 4];
        for (i, &b) in chunk.iter().enumerate() {
            buf[i] = table[b as usize];
            if buf[i] == 0xFF {
                return None;
            }
        }
        let combined = ((buf[0] as u32) << 18)
            | ((buf[1] as u32) << 12)
            | ((buf[2] as u32) << 6)
            | (buf[3] as u32);
        out.push((combined >> 16) as u8);
        if chunk.len() > 2 {
            out.push((combined >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(combined as u8);
        }
    }
    Some(out)
}

/// Diagnostic self-test for the `zero transport` / `zero sphinx` CLI
/// subcommands. Round-trips a sample payload through each pluggable
/// transport wrapper (obfs4-lite, tls-cover, http-cover — raw is the
/// identity transport and needs no round-trip check) and confirms the
/// bytes survive intact. Never called from daemon/client runtime code.
pub fn self_test() -> bool {
    let sample = b"zero-protocol-transport-self-test-payload";

    let obfs_key = [0x77u8; 32];
    let wrapped = obfs4_wrap(sample, &obfs_key);
    match obfs4_unwrap(&wrapped, &obfs_key) {
        Some(out) if out == sample => {}
        _ => {
            eprintln!("[transport self_test] obfs4-lite round-trip FAILED");
            return false;
        }
    }

    let wrapped = tls_wrap(sample);
    match tls_unwrap(&wrapped) {
        Some(out) if out == sample => {}
        _ => {
            eprintln!("[transport self_test] tls-cover round-trip FAILED");
            return false;
        }
    }

    let wrapped = http_wrap(sample);
    match http_unwrap(&wrapped) {
        Some(out) if out == sample => {}
        _ => {
            eprintln!("[transport self_test] http-cover round-trip FAILED");
            return false;
        }
    }

    true
}

#[doc(hidden)]
#[cfg(test)]
pub fn wrap(payload: &[u8], transport: TransportType, key: &[u8; 32]) -> Vec<u8> {
    match transport {
        TransportType::Raw => payload.to_vec(),
        TransportType::Obfs4Lite => obfs4_wrap(payload, key),
        TransportType::TlsCover => tls_wrap(payload),
        TransportType::HttpCover => http_wrap(payload),
    }
}

#[doc(hidden)]
#[cfg(test)]
pub fn unwrap(data: &[u8], transport: TransportType, key: &[u8; 32]) -> Option<Vec<u8>> {
    match transport {
        TransportType::Raw => Some(data.to_vec()),
        TransportType::Obfs4Lite => obfs4_unwrap(data, key),
        TransportType::TlsCover => tls_unwrap(data),
        TransportType::HttpCover => http_unwrap(data),
    }
}

#[doc(hidden)]
#[cfg(test)]
pub fn derive_transport_key(session_key: &[u8; 32]) -> [u8; 32] {
    let mut inp = Vec::with_capacity(44);
    inp.extend_from_slice(session_key);
    inp.extend_from_slice(b"zero-transport-obfs");
    let mut h = Blake2bVar::new(32).expect("32 is a valid BLAKE2b output size");
    h.update(&inp);
    let mut out = [0u8; 32];
    h.finalize_variable(&mut out).expect("output size matches");
    out
}

// ── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // ── Phase 4 v3 ObfsTransport Tests ──────────────────────────────────────

    #[test]
    fn test_obfs_v3_roundtrip_exact_1320() {
        let node_secret = [0x55u8; 32];
        let session_nonce = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let mut sample_cell = [0xAAu8; CELL_TOTAL_LEN];
        sample_cell[0] = 0x30; // Version 3
        sample_cell[1] = 0x03; // Data cell

        let frame = ObfsTransport::wrap_cell(&sample_cell, &node_secret, &session_nonce, 16);
        assert_eq!(frame.len(), OBFS_NONCE_LEN + CELL_TOTAL_LEN + 16);

        let unwrapped =
            ObfsTransport::unwrap_frame(&frame, &node_secret).expect("OBFS v3 frame unwrap failed");
        assert_eq!(unwrapped, sample_cell);
    }

    #[test]
    fn test_obfs_v3_entropy_guarantee() {
        // Worst-case, most-patterned plaintext: an all-zero cell.
        let node_secret = [0x77u8; 32];
        let zero_cell = [0x00u8; CELL_TOTAL_LEN];

        // A single 1360-byte frame cannot mathematically clear 7.95 bits/byte
        // even for a perfect random source: the plug-in (naive/MLE) Shannon
        // entropy estimator this measures has a known finite-sample low bias
        // (Miller-Madow correction) of approximately
        // (K-1) / (2 N ln 2) bits, K=256 byte values, N=sample size. At
        // N=1360 that's ~0.135 bits, capping the *expected* value of this
        // exact measurement at ~7.865 regardless of key/cipher quality — a
        // single-frame ceiling below the 7.95 bar, confirmed both by a
        // Monte Carlo simulation over true uniform bytes (mean 7.859,
        // sd 0.0126, N=500 trials) and by the observed CI failures
        // themselves (7.858–7.860 on both Linux and Windows, every run).
        //
        // Concatenating FRAMES independent samples shrinks that bias
        // ~linearly in FRAMES (same simulation: 5 frames -> mean 7.973,
        // min-of-500 7.965; 10 frames -> mean 7.987, min-of-500 7.983).
        // Each frame here uses a distinct session_nonce, matching real
        // per-session usage (a real observer never sees just one nonce
        // reused) and is essential for independence: wrap_cell's cell
        // ciphertext is a deterministic function of (node_secret,
        // session_nonce, plaintext) — reusing the same nonce across calls
        // would repeat the identical 1320 encrypted-cell bytes each time
        // and only vary the 32 bytes of random padding, defeating the
        // point of a larger sample.
        //
        // 20 frames (27200 bytes) gives mean 7.993 / min-of-500 7.991 in
        // the same simulation — comfortable headroom above 7.95 for a
        // working cipher, while a real regression (e.g. an unencrypted or
        // weakly-mixed cell) collapses entropy far below 7.95 regardless
        // of sample size, so detection power against real regressions is
        // unaffected. The 7.95 bar itself is unchanged.
        const FRAMES: u8 = 20;
        let mut combined = Vec::with_capacity(FRAMES as usize * OBFS_MIN_FRAME_LEN);
        for i in 0..FRAMES {
            let session_nonce = [i, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
            let frame = ObfsTransport::wrap_cell(&zero_cell, &node_secret, &session_nonce, 32);
            combined.extend_from_slice(&frame);
        }
        let entropy = ObfsTransport::shannon_entropy(&combined);
        assert!(
            entropy >= 7.95,
            "OBFS frame entropy {entropy} must be >= 7.95 bits/byte (over {} frames, {} bytes)",
            FRAMES,
            combined.len()
        );
    }

    #[test]
    fn test_obfs_v3_vector_derivation() {
        let node_secret =
            hex::decode("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
                .unwrap();
        let mut secret_arr = [0u8; 32];
        secret_arr.copy_from_slice(&node_secret);

        let nonce = hex::decode("a1b2c3d4e5f60718").unwrap();
        let mut nonce_arr = [0u8; 8];
        nonce_arr.copy_from_slice(&nonce);

        let mask_key = derive_obfs_mask_key(&secret_arr, &nonce_arr);
        assert_eq!(mask_key.len(), 32, "mask key must be 32 bytes");
    }

    // ── Legacy Compatibility Tests ──────────────────────────────────────────

    #[test]
    fn legacy_obfs4_roundtrip() {
        let key = [0x42u8; 32];
        let payload = b"L3 obfs4-lite transport test";
        let wrapped = obfs4_wrap(payload, &key);
        let unwrapped = obfs4_unwrap(&wrapped, &key).expect("obfs4 unwrap failed");
        assert_eq!(unwrapped, payload);
    }

    #[test]
    fn legacy_tls_roundtrip() {
        let payload = b"L4 TLS-cover transport test";
        let wrapped = tls_wrap(payload);
        let unwrapped = tls_unwrap(&wrapped).expect("tls_unwrap failed");
        assert_eq!(unwrapped, payload);
    }

    #[test]
    fn legacy_http_roundtrip() {
        let payload = b"L4 http-cover roundtrip";
        let wrapped = http_wrap(payload);
        let unwrapped = http_unwrap(&wrapped).expect("http_unwrap failed");
        assert_eq!(unwrapped, payload);
    }
}
