//! Integration tests for the real TLS 1.3 transport layer.

// These tests work directly with rcgen / tokio-rustls / tokio so they are
// independent of the crate-internal tls_transport module.

use std::net::SocketAddr;
use std::sync::Arc;

use rcgen::{generate_simple_self_signed, CertifiedKey};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::RootCertStore;
use tokio_rustls::{TlsAcceptor, TlsConnector};

// ── Framing helpers (mirrors tls_transport.rs) ────────────────────────────────

async fn send_cell<W: AsyncWriteExt + Unpin>(w: &mut W, data: &[u8]) -> std::io::Result<()> {
    let len = data.len() as u32;
    w.write_all(&len.to_be_bytes()).await?;
    w.write_all(data).await?;
    w.flush().await
}

async fn recv_cell<R: AsyncReadExt + Unpin>(r: &mut R) -> std::io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    assert!(len > 0 && len <= 65536, "cell length out of range: {}", len);
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok(buf)
}

fn fingerprint(cert_der: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(cert_der);
    h.finalize().into()
}

fn make_cert() -> (Vec<u8>, Vec<u8>) {
    let CertifiedKey { cert, key_pair } =
        generate_simple_self_signed(vec!["zero-guard".to_string()]).unwrap();
    (cert.der().to_vec(), key_pair.serialize_der())
}

fn install_ring_provider() {
    // Install the ring crypto provider once per process.
    // Subsequent calls are silently ignored if it is already installed.
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
}

fn make_acceptor(cert_der: Vec<u8>, key_der: Vec<u8>) -> TlsAcceptor {
    install_ring_provider();
    let certs = vec![CertificateDer::from(cert_der)];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));
    let cfg = tokio_rustls::rustls::ServerConfig::builder_with_protocol_versions(&[
        &tokio_rustls::rustls::version::TLS13,
    ])
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .unwrap();
    TlsAcceptor::from(Arc::new(cfg))
}

fn make_connector(guard_cert_der: Vec<u8>) -> TlsConnector {
    install_ring_provider();
    let mut root_store = RootCertStore::empty();
    root_store
        .add(CertificateDer::from(guard_cert_der).into_owned())
        .unwrap();
    let cfg = tokio_rustls::rustls::ClientConfig::builder_with_protocol_versions(&[
        &tokio_rustls::rustls::version::TLS13,
    ])
    .with_root_certificates(root_store)
    .with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
}

// ── Test 1: length-prefixed framing over plain TCP ────────────────────────────

#[tokio::test]
async fn test_tls_framing() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (conn, _) = listener.accept().await.unwrap();
        let (mut r, _w) = tokio::io::split(conn);
        recv_cell(&mut r).await.unwrap()
    });

    let client = tokio::spawn(async move {
        let conn = TcpStream::connect(addr).await.unwrap();
        let (_r, mut w) = tokio::io::split(conn);
        send_cell(&mut w, b"hello zero tls framing").await.unwrap();
    });

    client.await.unwrap();
    let received = server.await.unwrap();
    assert_eq!(received, b"hello zero tls framing");
}

// ── Test 2: cert generation + fingerprint stability ───────────────────────────

#[test]
fn test_cert_generation() {
    let (cert1, _) = make_cert();
    let fp1 = fingerprint(&cert1);

    // A freshly-generated cert should have a 32-byte non-zero fingerprint
    assert_eq!(fp1.len(), 32);
    assert_ne!(fp1, [0u8; 32]);

    // Same cert bytes → same fingerprint (determinism check)
    let fp2 = fingerprint(&cert1);
    assert_eq!(fp1, fp2);

    // A different cert should have a different fingerprint
    let (cert2, _) = make_cert();
    let fp3 = fingerprint(&cert2);
    assert_ne!(
        fp1, fp3,
        "two different certs must have different fingerprints"
    );
}

// ── Test 3: full TLS 1.3 guard connect + cell exchange ───────────────────────

#[tokio::test]
async fn test_tls_guard_connect() {
    let (cert_der, key_der) = make_cert();
    let acceptor = make_acceptor(cert_der.clone(), key_der);
    let connector = make_connector(cert_der);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr: SocketAddr = listener.local_addr().unwrap();

    // Server: accept one TLS session and echo the first cell
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(tcp).await.unwrap();
        let (mut r, mut w) = tokio::io::split(tls);
        let cell = recv_cell(&mut r).await.unwrap();
        send_cell(&mut w, &cell).await.unwrap();
    });

    // Client: connect, send a cell, expect the echo back
    let client = tokio::spawn(async move {
        let tcp = TcpStream::connect(tls_addr).await.unwrap();
        let server_name = tokio_rustls::rustls::pki_types::ServerName::try_from("zero-guard")
            .unwrap()
            .to_owned();
        let tls = connector.connect(server_name, tcp).await.unwrap();
        let (mut r, mut w) = tokio::io::split(tls);

        let payload = b"sphinx cell payload for guard";
        send_cell(&mut w, payload).await.unwrap();
        let echo = recv_cell(&mut r).await.unwrap();
        assert_eq!(echo.as_slice(), payload.as_slice());
    });

    server.await.unwrap();
    client.await.unwrap();
}
