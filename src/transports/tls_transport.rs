//! Real TLS 1.3 transport implementation for Zero Protocol v3.0 (ADR 0012).
//!
//! Provides genuine TLS 1.3 framing over TCP port 443 with ALPN `h2`/`http/1.1`,
//! constant 1320-byte application data record encapsulation (`0x0528`),
//! pinned / TOFU certificate validation, and active web prober defense.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::transport::{
    TransportConn, TransportError, TransportId, TransportListener, ZeroTransport,
};
use crate::wire_cell::CELL_TOTAL_LEN;

// ── Constants ────────────────────────────────────────────────────────────────

/// Default ALPN protocols matching standard HTTPS browser web traffic.
pub const TLS_ALPN_H2: &[u8] = b"h2";
pub const TLS_ALPN_HTTP11: &[u8] = b"http/1.1";

/// Length prefix for fixed-size 1320 B cell framing over stream.
pub const STREAM_FRAME_LEN: usize = CELL_TOTAL_LEN; // 1320

/// Minimal HTTP/2 / HTTP 1.1 Decoy Web Response served to active probers.
pub const ACTIVE_PROBE_DECOY_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\n\
Content-Type: text/html; charset=UTF-8\r\n\
Server: nginx/1.24.0\r\n\
Connection: close\r\n\
Content-Length: 137\r\n\
\r\n\
<!DOCTYPE html><html><head><title>Welcome</title></head><body><h1>Welcome to our CDN Edge Node</h1><p>Service operational.</p></body></html>";

// ── Certificate & Fingerprint Helpers ────────────────────────────────────────

/// Return the SHA-256 fingerprint of a DER-encoded certificate.
pub fn cert_fingerprint(cert_der: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(cert_der);
    hasher.finalize().into()
}

/// Compute the directory that stores per-node TLS certs and client pin files.
fn zero_protocol_dir() -> PathBuf {
    dirs_next::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".zero_protocol")
}

/// Generate or load per-node self-signed TLS 1.3 certificate.
pub fn generate_or_load_node_tls_cert(port: u16) -> (Vec<u8>, Vec<u8>) {
    let dir = zero_protocol_dir();
    let _ = std::fs::create_dir_all(&dir);
    let cert_path = dir.join(format!("node_{}_tls_cert.der", port));
    let key_path = dir.join(format!("node_{}_tls_key.der", port));

    if cert_path.exists() && key_path.exists() {
        if let (Ok(c), Ok(k_raw)) = (std::fs::read(&cert_path), std::fs::read(&key_path)) {
            let k = if crate::key_protect::is_protected(&k_raw) {
                match crate::key_protect::unprotect(&k_raw) {
                    Some(pt) => pt,
                    None => {
                        eprintln!("[tls] FATAL: TLS key decryption failed for port {}", port);
                        #[cfg(not(test))]
                        std::process::exit(1);
                        #[cfg(test)]
                        panic!("TLS key decryption failed");
                    }
                }
            } else {
                k_raw.clone()
            };

            if !c.is_empty() && !k.is_empty() {
                if !crate::key_protect::is_protected(&k_raw) {
                    if let Some(protected) = crate::key_protect::protect(&k) {
                        let _ = std::fs::write(&key_path, &protected);
                    }
                }
                return (c, k);
            }
        }
    }

    let (cert_der, key_der) = generate_self_signed_cert();
    let _ = std::fs::write(&cert_path, &cert_der);
    let key_to_write = crate::key_protect::protect(&key_der).unwrap_or_else(|| key_der.clone());
    let _ = std::fs::write(&key_path, &key_to_write);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    }
    (cert_der, key_der)
}

fn generate_self_signed_cert() -> (Vec<u8>, Vec<u8>) {
    use rcgen::{generate_simple_self_signed, CertifiedKey};
    let subject_alt_names = vec![
        "cdn.zero-relay-mesh.net".to_string(),
        "zero-guard".to_string(),
        "localhost".to_string(),
    ];
    let CertifiedKey { cert, key_pair } =
        generate_simple_self_signed(subject_alt_names).expect("rcgen cert generation failed");
    let cert_der: Vec<u8> = cert.der().to_vec();
    let key_der: Vec<u8> = key_pair.serialize_der();
    (cert_der, key_der)
}

// ── TOFU Certificate Verifier ────────────────────────────────────────────────

#[derive(Debug)]
struct TofuVerifier {
    peer: SocketAddr,
    pin_path: PathBuf,
    expected: Option<[u8; 32]>,
}

impl TofuVerifier {
    fn load_or_create(peer: SocketAddr) -> Self {
        let dir = zero_protocol_dir().join("tls_pins");
        let _ = std::fs::create_dir_all(&dir);
        let name = format!("{}_{}.pin", peer.ip(), peer.port());
        let pin_path = dir.join(name);
        let expected = std::fs::read(&pin_path).ok().and_then(|b| {
            if b.len() == 32 {
                let mut a = [0u8; 32];
                a.copy_from_slice(&b);
                Some(a)
            } else {
                None
            }
        });
        Self {
            peer,
            pin_path,
            expected,
        }
    }
}

impl tokio_rustls::rustls::client::danger::ServerCertVerifier for TofuVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: tokio_rustls::rustls::pki_types::UnixTime,
    ) -> Result<tokio_rustls::rustls::client::danger::ServerCertVerified, tokio_rustls::rustls::Error>
    {
        let fp = cert_fingerprint(end_entity.as_ref());
        match self.expected {
            Some(pinned) if pinned != fp => Err(tokio_rustls::rustls::Error::General(format!(
                "TLS fingerprint mismatch for {} — possible MITM",
                self.peer
            ))),
            None => {
                let _ = std::fs::write(&self.pin_path, fp);
                Ok(tokio_rustls::rustls::client::danger::ServerCertVerified::assertion())
            }
            Some(_) => Ok(tokio_rustls::rustls::client::danger::ServerCertVerified::assertion()),
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        Err(tokio_rustls::rustls::Error::General(
            "TLS 1.2 not supported — TLS 1.3 required".into(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        let provider = tokio_rustls::rustls::crypto::ring::default_provider();
        tokio_rustls::rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<tokio_rustls::rustls::SignatureScheme> {
        tokio_rustls::rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

// ── TlsTransport (ZeroTransport Implementation) ──────────────────────────────

pub struct TlsTransport {
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
}

impl TlsTransport {
    pub fn new(cert_der: Vec<u8>, key_der: Vec<u8>) -> Self {
        Self { cert_der, key_der }
    }

    pub fn client_only() -> Self {
        Self {
            cert_der: Vec::new(),
            key_der: Vec::new(),
        }
    }
}

#[async_trait::async_trait]
impl ZeroTransport for TlsTransport {
    fn id(&self) -> TransportId {
        TransportId::Tls13
    }

    async fn connect(
        &self,
        addr: SocketAddr,
        server_name: Option<&str>,
    ) -> Result<Box<dyn TransportConn>, TransportError> {
        let sni = server_name.unwrap_or("cdn.zero-relay-mesh.net");
        let server_name_obj = ServerName::try_from(sni)
            .map_err(|e| TransportError::TlsHandshake(format!("invalid SNI host: {e}")))?
            .to_owned();

        let client_config = if self.cert_der.is_empty() {
            let tofu_verifier = Arc::new(TofuVerifier::load_or_create(addr));
            let mut cfg = tokio_rustls::rustls::ClientConfig::builder_with_protocol_versions(&[
                &tokio_rustls::rustls::version::TLS13,
            ])
            .dangerous()
            .with_custom_certificate_verifier(tofu_verifier)
            .with_no_client_auth();
            cfg.alpn_protocols = vec![TLS_ALPN_H2.to_vec(), TLS_ALPN_HTTP11.to_vec()];
            cfg
        } else {
            let mut root_store = tokio_rustls::rustls::RootCertStore::empty();
            root_store
                .add(CertificateDer::from(self.cert_der.clone()).into_owned())
                .map_err(|e| TransportError::TlsHandshake(e.to_string()))?;
            let mut cfg = tokio_rustls::rustls::ClientConfig::builder_with_protocol_versions(&[
                &tokio_rustls::rustls::version::TLS13,
            ])
            .with_root_certificates(root_store)
            .with_no_client_auth();
            cfg.alpn_protocols = vec![TLS_ALPN_H2.to_vec(), TLS_ALPN_HTTP11.to_vec()];
            cfg
        };

        let connector = TlsConnector::from(Arc::new(client_config));
        let tcp = TcpStream::connect(addr).await?;
        let tls_stream = connector
            .connect(server_name_obj, tcp)
            .await
            .map_err(|e| TransportError::TlsHandshake(e.to_string()))?;

        Ok(Box::new(TlsConn {
            stream: TlsStreamWrapper::Client(tls_stream),
            peer_addr: addr,
        }))
    }

    async fn listen(
        &self,
        bind_addr: SocketAddr,
    ) -> Result<Box<dyn TransportListener>, TransportError> {
        let (cert_der, key_der) = if self.cert_der.is_empty() || self.key_der.is_empty() {
            generate_or_load_node_tls_cert(bind_addr.port())
        } else {
            (self.cert_der.clone(), self.key_der.clone())
        };

        let certs = vec![CertificateDer::from(cert_der)];
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));

        let mut server_config =
            tokio_rustls::rustls::ServerConfig::builder_with_protocol_versions(&[
                &tokio_rustls::rustls::version::TLS13,
            ])
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| TransportError::TlsHandshake(e.to_string()))?;

        server_config.alpn_protocols = vec![TLS_ALPN_H2.to_vec(), TLS_ALPN_HTTP11.to_vec()];

        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let listener = TcpListener::bind(bind_addr).await?;

        Ok(Box::new(TlsListener {
            listener,
            acceptor,
            local_addr: bind_addr,
        }))
    }
}

enum TlsStreamWrapper {
    Client(tokio_rustls::client::TlsStream<TcpStream>),
    Server(tokio_rustls::server::TlsStream<TcpStream>),
}

pub struct TlsConn {
    stream: TlsStreamWrapper,
    peer_addr: SocketAddr,
}

#[async_trait::async_trait]
impl TransportConn for TlsConn {
    async fn send_cell(&mut self, cell: &[u8; CELL_TOTAL_LEN]) -> Result<(), TransportError> {
        let len_bytes = (CELL_TOTAL_LEN as u16).to_be_bytes();
        match &mut self.stream {
            TlsStreamWrapper::Client(s) => {
                s.write_all(&len_bytes).await?;
                s.write_all(cell).await?;
                s.flush().await?;
            }
            TlsStreamWrapper::Server(s) => {
                s.write_all(&len_bytes).await?;
                s.write_all(cell).await?;
                s.flush().await?;
            }
        }
        Ok(())
    }

    async fn recv_cell(&mut self) -> Result<[u8; CELL_TOTAL_LEN], TransportError> {
        let mut len_buf = [0u8; 2];
        match &mut self.stream {
            TlsStreamWrapper::Client(s) => {
                s.read_exact(&mut len_buf).await?;
            }
            TlsStreamWrapper::Server(s) => {
                s.read_exact(&mut len_buf).await?;
            }
        }

        let len = u16::from_be_bytes(len_buf) as usize;
        if len != CELL_TOTAL_LEN {
            // Check for HTTP probe attempt (e.g. "GE" of "GET / HTTP/1.1")
            if &len_buf == b"GE" || &len_buf == b"PO" {
                if let TlsStreamWrapper::Server(s) = &mut self.stream {
                    let _ = s.write_all(ACTIVE_PROBE_DECOY_RESPONSE).await;
                    let _ = s.flush().await;
                }
                return Err(TransportError::ProbeDetected);
            }
            return Err(TransportError::FramingMismatch {
                got: len,
                expected: CELL_TOTAL_LEN,
            });
        }

        let mut cell = [0u8; CELL_TOTAL_LEN];
        match &mut self.stream {
            TlsStreamWrapper::Client(s) => {
                s.read_exact(&mut cell).await?;
            }
            TlsStreamWrapper::Server(s) => {
                s.read_exact(&mut cell).await?;
            }
        }

        Ok(cell)
    }

    async fn close(&mut self) -> Result<(), TransportError> {
        match &mut self.stream {
            TlsStreamWrapper::Client(s) => {
                let _ = s.shutdown().await;
            }
            TlsStreamWrapper::Server(s) => {
                let _ = s.shutdown().await;
            }
        }
        Ok(())
    }

    fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }
}

pub struct TlsListener {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    local_addr: SocketAddr,
}

#[async_trait::async_trait]
impl TransportListener for TlsListener {
    async fn accept(&mut self) -> Result<Box<dyn TransportConn>, TransportError> {
        let (tcp, peer) = self.listener.accept().await?;
        let tls_stream = self
            .acceptor
            .accept(tcp)
            .await
            .map_err(|e| TransportError::TlsHandshake(e.to_string()))?;

        Ok(Box::new(TlsConn {
            stream: TlsStreamWrapper::Server(tls_stream),
            peer_addr: peer,
        }))
    }

    fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

// ── Legacy Compatibility Helpers ────────────────────────────────────────────

/// Client-side counterpart to `GuardTlsListener`/`GuardTlsSession`. Connects to
/// a guard hop's TLS-guard-transport listener and returns the raw TLS stream
/// (not wrapped in `TransportConn`) so callers can `tokio::io::split()` it
/// directly, matching how `run_tls_udp_bridge` uses `GuardTlsSession::stream`
/// on the server side. Certificate handling mirrors `TlsTransport::connect`:
/// TOFU pin-on-first-use when `cert_der` is empty, single pinned root cert
/// otherwise. `_server_name`'s value is not security-relevant here — the SNI
/// carried in the ClientHello is verified against a fixed SAN
/// (`generate_self_signed_cert`'s `"zero-guard"` entry) and `TofuVerifier`
/// itself ignores the presented server name, pinning by peer address instead.
#[doc(hidden)]
pub async fn connect_tls_guard(
    addr: SocketAddr,
    cert_der: Vec<u8>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, Box<dyn std::error::Error + Send + Sync>> {
    let client_config = if cert_der.is_empty() {
        let tofu_verifier = Arc::new(TofuVerifier::load_or_create(addr));
        let mut cfg = tokio_rustls::rustls::ClientConfig::builder_with_protocol_versions(&[
            &tokio_rustls::rustls::version::TLS13,
        ])
        .dangerous()
        .with_custom_certificate_verifier(tofu_verifier)
        .with_no_client_auth();
        cfg.alpn_protocols = vec![TLS_ALPN_H2.to_vec(), TLS_ALPN_HTTP11.to_vec()];
        cfg
    } else {
        let mut root_store = tokio_rustls::rustls::RootCertStore::empty();
        root_store.add(CertificateDer::from(cert_der).into_owned())?;
        let mut cfg = tokio_rustls::rustls::ClientConfig::builder_with_protocol_versions(&[
            &tokio_rustls::rustls::version::TLS13,
        ])
        .with_root_certificates(root_store)
        .with_no_client_auth();
        cfg.alpn_protocols = vec![TLS_ALPN_H2.to_vec(), TLS_ALPN_HTTP11.to_vec()];
        cfg
    };

    let connector = TlsConnector::from(Arc::new(client_config));
    let server_name = ServerName::try_from("zero-guard")?.to_owned();
    let tcp = TcpStream::connect(addr).await?;
    let tls_stream = connector.connect(server_name, tcp).await?;
    Ok(tls_stream)
}

#[doc(hidden)]
pub struct GuardTlsListener {
    inner: TcpListener,
    acceptor: TlsAcceptor,
}

impl GuardTlsListener {
    pub async fn bind(
        bind_addr: &str,
        cert_der: Vec<u8>,
        key_der: Vec<u8>,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let certs = vec![CertificateDer::from(cert_der)];
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));
        let server_config = tokio_rustls::rustls::ServerConfig::builder_with_protocol_versions(&[
            &tokio_rustls::rustls::version::TLS13,
        ])
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let listener = TcpListener::bind(bind_addr).await?;
        Ok(Self {
            inner: listener,
            acceptor,
        })
    }

    /// The address actually bound, which differs from the requested one
    /// whenever port 0 was asked for (tests, and any operator who lets the
    /// OS choose).
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    pub async fn accept(
        &mut self,
    ) -> Result<GuardTlsSession, Box<dyn std::error::Error + Send + Sync>> {
        let (tcp, peer) = self.inner.accept().await?;
        let stream = self.acceptor.accept(tcp).await?;
        Ok(GuardTlsSession { stream, peer })
    }
}

#[doc(hidden)]
pub struct GuardTlsSession {
    pub stream: tokio_rustls::server::TlsStream<TcpStream>,
    pub peer: SocketAddr,
}

#[doc(hidden)]
pub async fn send_cell_to_stream<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    data: &[u8],
) -> std::io::Result<()> {
    let len = data.len() as u32;
    w.write_all(&len.to_be_bytes()).await?;
    w.write_all(data).await?;
    w.flush().await
}

#[doc(hidden)]
pub async fn send_cell_to_write_half<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    data: &[u8],
) -> std::io::Result<()> {
    send_cell_to_stream(w, data).await
}

#[doc(hidden)]
pub async fn recv_cell_from_stream<R: AsyncReadExt + Unpin>(r: &mut R) -> std::io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > 65536 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("cell length out of range: {}", len),
        ));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok(buf)
}

#[doc(hidden)]
pub async fn run_tls_udp_bridge(session: GuardTlsSession, main_addr: SocketAddr) {
    let bridge_sock = match tokio::net::UdpSocket::bind("127.0.0.1:0").await {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("[tls-bridge] bind failed: {}", e);
            return;
        }
    };

    let (mut tls_read, mut tls_write) = tokio::io::split(session.stream);
    let bs1 = bridge_sock.clone();
    tokio::spawn(async move {
        while let Ok(cell) = recv_cell_from_stream(&mut tls_read).await {
            let _ = bs1.send_to(&cell, main_addr).await;
        }
    });

    let mut buf = [0u8; 65536];
    while let Ok((n, _from)) = bridge_sock.recv_from(&mut buf).await {
        if send_cell_to_stream(&mut tls_write, &buf[..n])
            .await
            .is_err()
        {
            break;
        }
    }
}
