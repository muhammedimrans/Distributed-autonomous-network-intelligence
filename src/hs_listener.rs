//! Hidden service TCP listener for Release 4.
//!
//! Handles the service side of the rendezvous handshake:
//!   1. Read [4-byte BE length][HsMessage::Introduce1 bytes] from the client.
//!   2. Decrypt the INTRODUCE2 payload, derive session keys, send Rendezvous2.
//!   3. Proxy length-prefixed encrypted frames bidirectionally to the local service port.
#![allow(clippy::needless_borrows_for_generic_args)]
#![allow(clippy::let_unit_value)]
#![allow(clippy::clone_on_copy)]

use crate::accounting::AccountingMetrics;
use crate::hidden_service::{HiddenService, HiddenServiceConfig, HsIdentity};
use crate::packet::HsMessage;
use blake2::{Blake2b, Digest};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type Blake2b256 = Blake2b<blake2::digest::consts::U32>;

/// Maximum frame length accepted (slightly larger than SPHINX_LEN to allow for overhead).
const MAX_FRAME_LEN: u32 = 65_599;

/// Deterministic listener port for a given `.zero` domain.
/// Returns a value in [4200, 4399] so that a single host can serve
/// multiple hidden services without port collisions.
pub fn hs_port_for_domain(domain: &str) -> u16 {
    let sum: u32 = domain.bytes().map(|b| b as u32).sum();
    4200 + (sum % 200) as u16
}

/// Read one length-prefixed frame from `stream`.
/// Wire format: [4-byte big-endian length][<length> bytes of payload]
/// Returns an error if the declared length exceeds MAX_FRAME_LEN or on I/O failure.
pub async fn read_hs_frame(stream: &mut TcpStream) -> Result<Vec<u8>, String> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| format!("[hs_listener] frame length read error: {}", e))?;
    let len = u32::from_be_bytes(len_buf);
    if len > MAX_FRAME_LEN {
        return Err(format!(
            "[hs_listener] frame too large: {} > {}",
            len, MAX_FRAME_LEN
        ));
    }
    let mut payload = vec![0u8; len as usize];
    stream
        .read_exact(&mut payload)
        .await
        .map_err(|e| format!("[hs_listener] frame payload read error: {}", e))?;
    Ok(payload)
}

/// Write one length-prefixed frame to `stream`.
/// Wire format: [4-byte big-endian length][data]
pub async fn write_hs_frame(stream: &mut TcpStream, data: &[u8]) -> Result<(), String> {
    let len = data.len() as u32;
    let len_buf = len.to_be_bytes();
    stream
        .write_all(&len_buf)
        .await
        .map_err(|e| format!("[hs_listener] frame length write error: {}", e))?;
    stream
        .write_all(data)
        .await
        .map_err(|e| format!("[hs_listener] frame payload write error: {}", e))?;
    Ok(())
}

/// TCP listener loop for a hidden service.
///
/// Binds to `bind_addr`, accepts connections, and spawns `handle_hs_connection`
/// for each one. The loop exits cleanly when `cancel` is triggered.
pub async fn run_hs_listener(
    bind_addr: std::net::SocketAddr,
    identity: HsIdentity,
    local_port: u16,
    domain: String,
    cancel: tokio_util::sync::CancellationToken,
    acct_metrics: Option<Arc<AccountingMetrics>>,
) {
    let listener = match TcpListener::bind(bind_addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "[hs_listener] failed to bind {} for {}: {}",
                bind_addr, domain, e
            );
            return;
        }
    };
    eprintln!(
        "[hs_listener] listening on {} for domain {}",
        bind_addr, domain
    );

    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                eprintln!("[hs_listener] shutting down listener for {}", domain); // privacy-ok: operator's own hidden-service domain
                return;
            }
            accept_result = listener.accept() => {
                match accept_result {
                    Ok((stream, _peer)) => {
                        eprintln!("[hs_listener] local connection accepted");
                        let identity_clone = identity.clone();
                        let metrics_clone = acct_metrics.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_hs_connection(stream, identity_clone, local_port, metrics_clone).await {
                                eprintln!("[hs_listener] connection error: {}", e);
                            }
                        });
                    }
                    Err(e) => {
                        eprintln!("[hs_listener] accept error on {}: {}", domain, e); // privacy-ok: operator's own hidden-service domain
                    }
                }
            }
        }
    }
}

/// Handle one inbound hidden service connection.
///
/// Protocol:
///   1. Read Introduce1 frame and verify service_pubkey matches this identity.
///   2. Create a HiddenService and call handle_introduce2 to decrypt/validate the payload.
///   3. Generate a fresh ephemeral X25519 keypair (svc_eph_sk / svc_eph_pk).
///   4. Compute the RENDEZVOUS1 auth tag, build Rendezvous2, send it.
///   5. Connect to 127.0.0.1:local_port (the actual local service).
///   6. Derive session keys (k_cs, k_sc) — mirrors derive_session_keys() in hidden_service.rs.
///   7. Proxy bidirectional encrypted data via proxy_hs_data.
///
/// `pub` to allow integration testing from `tests/`.
pub async fn handle_hs_connection(
    mut stream: TcpStream,
    identity: HsIdentity,
    local_port: u16,
    acct_metrics: Option<Arc<AccountingMetrics>>,
) -> Result<(), String> {
    if let Some(ref m) = acct_metrics {
        m.total_hs_connections
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    // ── Step 1: read and parse the Introduce1 frame ───────────────────────────
    let frame = read_hs_frame(&mut stream).await?;
    let msg = HsMessage::from_bytes(&frame)
        .ok_or_else(|| "[hs_listener] failed to parse HsMessage from frame".to_string())?;

    let (service_pubkey, encrypted_payload) = match msg {
        HsMessage::Introduce1 {
            service_pubkey,
            encrypted_payload,
        } => (service_pubkey, encrypted_payload),
        other => {
            return Err(format!(
                "[hs_listener] expected Introduce1, got {:?}",
                other
            ));
        }
    };

    // ── Step 2: verify this Introduce1 is addressed to us ────────────────────
    // service_pubkey carries the Ed25519 verifying key (matches descriptor.service_pubkey).
    if service_pubkey != identity.verifying_key {
        return Err(format!(
            "[hs_listener] Introduce1 addressed to unknown service pubkey {:?}",
            service_pubkey
        ));
    }

    // ── Step 3: decrypt the INTRODUCE2 payload ────────────────────────────────
    // Build a minimal HiddenService for handle_introduce2 (no config needed for decryption).
    let config = HiddenServiceConfig {
        domain: String::new(),
        local_port,
        max_sessions: 200,
    };
    let hs = HiddenService::new(config, identity.clone());

    let decrypted = hs
        .handle_introduce2(&encrypted_payload)
        .await
        .ok_or_else(|| "[hs_listener] INTRODUCE2 decryption/validation failed".to_string())?;

    // ── Step 4: generate service ephemeral keypair ────────────────────────────
    let svc_eph_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let svc_eph_pk = x25519_dalek::PublicKey::from(&svc_eph_sk).to_bytes();

    // ── Step 5: compute auth tag and send Rendezvous2 ────────────────────────
    let auth_tag = HiddenService::compute_rendezvous1_auth(
        &svc_eph_sk,
        &decrypted.client_eph_pk,
        &decrypted.cookie,
    );

    let rendezvous2 = HsMessage::Rendezvous2 {
        service_eph_pk: svc_eph_pk,
        auth_tag,
    };
    write_hs_frame(&mut stream, &rendezvous2.to_bytes()).await?;

    // ── Step 6: connect to the local service ─────────────────────────────────
    let local_addr = format!("127.0.0.1:{}", local_port);
    let mut svc = TcpStream::connect(&local_addr).await.map_err(|e| {
        format!(
            "[hs_listener] cannot connect to local service {}: {}",
            local_addr, e
        )
    })?;

    // ── Step 7: derive session keys (service perspective) ────────────────────
    //
    // Service computes:
    //   dh1 = X25519(identity.dh_secret, client_eph_pk)   // mirrors client's X25519(client_eph_sk, svc_static_pk)
    //   dh2 = X25519(svc_eph_sk,         client_eph_pk)   // mirrors client's X25519(client_eph_sk, svc_eph_pk)
    //   master = BLAKE2b-256("zero-hs-v1-handshake" || dh1 || dh2 || cookie)
    //   k_cs   = BLAKE2b-256("zero-hs-v1-cs" || master)
    //   k_sc   = BLAKE2b-256("zero-hs-v1-sc" || master)
    let client_eph_pk_obj = x25519_dalek::PublicKey::from(decrypted.client_eph_pk);
    let dh1 = identity.dh_secret.diffie_hellman(&client_eph_pk_obj);
    let dh2 = svc_eph_sk.diffie_hellman(&client_eph_pk_obj);

    let mut mh = Blake2b256::new();
    mh.update(b"zero-hs-v1-handshake");
    mh.update(dh1.as_bytes());
    mh.update(dh2.as_bytes());
    mh.update(&decrypted.cookie.0);
    let master: [u8; 32] = mh.finalize().into();

    let mut ch = Blake2b256::new();
    ch.update(b"zero-hs-v1-cs");
    ch.update(&master);
    let k_cs: [u8; 32] = ch.finalize().into();

    let mut sh = Blake2b256::new();
    sh.update(b"zero-hs-v1-sc");
    sh.update(&master);
    let k_sc: [u8; 32] = sh.finalize().into();

    eprintln!(
        "[hs_listener] handshake complete, starting proxy to {}",
        local_addr
    );

    // ── Step 8: bidirectional encrypted proxy ────────────────────────────────
    proxy_hs_data(&mut stream, &mut svc, k_cs, k_sc, acct_metrics).await
}

/// Bidirectional encrypted proxy between a hidden service client and the local service.
///
/// Client→Service direction (inbound frames from `client`):
///   Read [4-byte BE len][ciphertext] from client, decrypt with k_cs, write plaintext to svc.
///
/// Service→Client direction (outbound data from `svc`):
///   Read raw bytes from svc, encrypt with k_sc, write [4-byte BE len][ciphertext] to client.
///
/// Runs both directions concurrently. When either side closes or errors, both halves
/// are shut down and the function returns.
async fn proxy_hs_data(
    client: &mut TcpStream,
    svc: &mut TcpStream,
    k_cs: [u8; 32],
    k_sc: [u8; 32],
    acct_metrics: Option<Arc<AccountingMetrics>>,
) -> Result<(), String> {
    // Split both streams into independent read/write halves.
    let (mut client_rd, mut client_wr) = tokio::io::split(client);
    let (mut svc_rd, mut svc_wr) = tokio::io::split(svc);

    let metrics_cs = acct_metrics.clone();
    let metrics_sc = acct_metrics.clone();

    // Client → Service task.
    // Reads length-prefixed encrypted frames from the client, decrypts them, forwards to svc.
    let cs_task = async move {
        let mut nonce_cs: u64 = 0;
        loop {
            // Read 4-byte BE length prefix.
            let mut len_buf = [0u8; 4];
            match client_rd.read_exact(&mut len_buf).await {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    eprintln!("[hs_proxy] client closed (c→s)");
                    return Ok::<(), String>(());
                }
                Err(e) => {
                    return Err(format!("[hs_proxy] client read len error (c→s): {}", e));
                }
            }
            let len = u32::from_be_bytes(len_buf);
            if len > MAX_FRAME_LEN {
                return Err(format!("[hs_proxy] frame too large from client: {}", len));
            }

            // Read ciphertext.
            let mut ciphertext = vec![0u8; len as usize];
            client_rd
                .read_exact(&mut ciphertext)
                .await
                .map_err(|e| format!("[hs_proxy] client read body error (c→s): {}", e))?;

            // Decrypt with k_cs.
            let plaintext = crate::hs_client::decrypt_sc(&k_cs, nonce_cs, &ciphertext)
                .ok_or_else(|| format!("[hs_proxy] decryption failed (c→s) nonce={}", nonce_cs))?;
            nonce_cs += 1;

            // Forward plaintext to local service.
            svc_wr
                .write_all(&plaintext)
                .await
                .map_err(|e| format!("[hs_proxy] svc write error (c→s): {}", e))?;
            if let Some(ref m) = metrics_cs {
                m.total_hidden_service_bytes
                    .fetch_add(plaintext.len() as u64, std::sync::atomic::Ordering::Relaxed);
            }
        }
    };

    // Service → Client task.
    // Reads raw bytes from svc, encrypts them, sends as length-prefixed frames to the client.
    let sc_task = async move {
        let mut nonce_sc: u64 = 0;
        let mut buf = vec![0u8; 8192];
        loop {
            let n = match svc_rd.read(&mut buf).await {
                Ok(0) => {
                    eprintln!("[hs_proxy] service closed (s→c)");
                    return Ok::<(), String>(());
                }
                Ok(n) => n,
                Err(e) => {
                    return Err(format!("[hs_proxy] svc read error (s→c): {}", e));
                }
            };

            // Encrypt with k_sc.
            let ciphertext = crate::hs_client::encrypt_cs(&k_sc, nonce_sc, &buf[..n])
                .ok_or_else(|| format!("[hs_proxy] encryption failed (s→c) nonce={}", nonce_sc))?;
            nonce_sc += 1;

            // Write length-prefixed encrypted frame to client.
            let len_buf = (ciphertext.len() as u32).to_be_bytes();
            client_wr
                .write_all(&len_buf)
                .await
                .map_err(|e| format!("[hs_proxy] client write len error (s→c): {}", e))?;
            client_wr
                .write_all(&ciphertext)
                .await
                .map_err(|e| format!("[hs_proxy] client write body error (s→c): {}", e))?;
            if let Some(ref m) = metrics_sc {
                m.total_hidden_service_bytes
                    .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
            }
        }
    };

    // Run both directions concurrently; stop as soon as either finishes (EOF or error).
    tokio::select! {
        result = cs_task => {
            result.map_err(|e| format!("[hs_proxy] c→s task failed: {}", e))
        }
        result = sc_task => {
            result.map_err(|e| format!("[hs_proxy] s→c task failed: {}", e))
        }
    }
}

/// Receive one INTRODUCE2 message from the intro circuit and spawn a full
/// circuit-based hidden service connection handler.
///
/// Called in a loop by the daemon's intro polling task. Each invocation
/// handles exactly one inbound connection attempt.
pub async fn poll_introduce2_via_circuit(
    hsc: &crate::hs_circuit::HsSphinxCircuit,
    identity: HsIdentity,
    local_port: u16,
    acct_metrics: Option<Arc<AccountingMetrics>>,
    dht: Option<Arc<crate::dht::DhtNode>>,
    vanguard_manager: Option<Arc<crate::hs_vanguard::HsVanguardManager>>,
    domain: String,
) -> Result<(), String> {
    // Wait for next INTRODUCE2 arriving on the intro circuit.
    let raw = hsc.recv_hs_message(300).await?;

    let hs_msg = crate::packet::HsMessage::from_bytes(&raw)
        .ok_or_else(|| "[hs_listener] failed to parse HsMessage from intro circuit".to_string())?;

    let (service_pubkey, encrypted_payload) = match hs_msg {
        crate::packet::HsMessage::Introduce1 {
            service_pubkey,
            encrypted_payload,
        } => (service_pubkey, encrypted_payload),
        other => {
            // Non-Introduce1 message on intro circuit — may be IntroduceRegisterAck etc.
            // Security hardening (Master Phase, Part 3): this used to Debug-print the
            // whole message — several HsMessage variants carry a rendezvous cookie or
            // auth tag, both `payload bytes`-class content per CLAUDE.md's forbidden
            // telemetry list. Replaced with a bare, argument-free counter.
            let _ = other;
            crate::obs::event_hs_unexpected_intro_message();
            return Ok(());
        }
    };

    if service_pubkey != identity.verifying_key {
        // Security hardening (Master Phase, Part 3): this used to embed the full
        // 32-byte service pubkey (via Debug) in the returned error, which then
        // reaches an eprintln! at the daemon's poll-loop call site. A closed,
        // static message preserves the diagnostic value without the identifier,
        // matching the pattern already used by this codebase's other HS error
        // returns (e.g. `intro_point.rs`'s "rate limited"/"service not registered").
        return Err("[hs_listener] Introduce2 addressed to wrong service".to_string());
    }

    // Spawn a handler for this connection attempt.
    let identity_h = identity.clone();
    let dht_h = dht.clone();
    let vanguard_h = vanguard_manager.clone();
    let domain_h = domain.clone();
    tokio::spawn(async move {
        if let Err(e) = handle_hs_connection_via_circuit(
            encrypted_payload,
            identity_h,
            local_port,
            acct_metrics,
            dht_h,
            vanguard_h,
            domain_h,
        )
        .await
        {
            eprintln!("[hs_listener] circuit connection handler error: {}", e);
        }
    });

    Ok(())
}

/// Handle one hidden service connection received via the introduction circuit.
///
/// Protocol (service side):
///   1. Decrypt INTRODUCE2 payload to get RP address + cookie + client ephemeral PK.
///   2. Build a 3-hop rendezvous circuit to the RP relay.
///   3. Send RENDEZVOUS1 (cookie, service eph key, auth tag) via the rendezvous circuit.
///   4. Derive session keys (k_cs, k_sc).
///   5. Connect to the local service on `local_port`.
///   6. Proxy bidirectional data via the rendezvous circuit.
async fn handle_hs_connection_via_circuit(
    encrypted_payload: Vec<u8>,
    identity: HsIdentity,
    local_port: u16,
    acct_metrics: Option<Arc<AccountingMetrics>>,
    dht: Option<Arc<crate::dht::DhtNode>>,
    vanguard_manager: Option<Arc<crate::hs_vanguard::HsVanguardManager>>,
    domain: String,
) -> Result<(), String> {
    use blake2::{Blake2b, Digest};
    type Blake2b256 = Blake2b<blake2::digest::consts::U32>;

    if let Some(ref m) = acct_metrics {
        m.total_hs_connections
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    // Persist HS connection count to AccountingStore so earnings include hs_conn units.
    {
        let mut store = crate::accounting::AccountingStore::load("client");
        store.record_hs_connection(&domain);
        store.refresh_earnings();
        let _ = store.save();
    }

    // ── Step 1: Decrypt INTRODUCE2 ────────────────────────────────────────────
    let config = HiddenServiceConfig {
        domain: String::new(),
        local_port,
        max_sessions: 200,
    };
    let hs = HiddenService::new(config, identity.clone());
    let decrypted = hs
        .handle_introduce2(&encrypted_payload)
        .await
        .ok_or_else(|| "[hs_listener] INTRODUCE2 decryption failed".to_string())?;

    // ── Step 2: Build rendezvous circuit to RP ────────────────────────────────
    let dht =
        dht.ok_or_else(|| "[hs_listener] DHT unavailable for rendezvous circuit".to_string())?;
    let guards = crate::node_ads::discover_guards(&dht).await;
    let mixes = crate::node_ads::discover_mixes(&dht).await;

    if guards.is_empty() || mixes.is_empty() {
        return Err("[hs_listener] no relay nodes for service rendezvous circuit".to_string());
    }

    let svc_cookie = crate::zero_dns::RendezvousCookie(decrypted.cookie.0);
    let rp_x25519_pk = decrypted.rp_node_id;

    // R12: pick L2/L3 vanguards for the service rendezvous circuit when the manager is present.
    let (rv_l2_spec, rv_l3_spec, rv_mix_spec) = if let Some(ref vgr) = vanguard_manager {
        let picked_l2 = vgr.pick_l2();
        let picked_l3 = picked_l2.as_ref().and_then(|l2| vgr.pick_l3(&l2.address));
        if let (Some(l2), Some(l3)) = (picked_l2.as_ref(), picked_l3.as_ref()) {
            (
                Some(crate::hs_circuit::HsHopSpec::unauthenticated(
                    &l2.address,
                    l2.x25519_pk(),
                )),
                Some(crate::hs_circuit::HsHopSpec::unauthenticated(
                    &l3.address,
                    l3.x25519_pk(),
                )),
                None,
            )
        } else if !mixes.is_empty() {
            (
                None,
                None,
                Some(crate::hs_circuit::HsHopSpec::unauthenticated(
                    &mixes[0].address,
                    mixes[0].x25519_pk,
                )),
            )
        } else {
            (None, None, None)
        }
    } else if !mixes.is_empty() {
        (
            None,
            None,
            Some(crate::hs_circuit::HsHopSpec::unauthenticated(
                &mixes[0].address,
                mixes[0].x25519_pk,
            )),
        )
    } else {
        (None, None, None)
    };

    let rv_pool = crate::rendezvous_circuit::RendezvousCircuitPool::new();
    let rv_request = crate::rendezvous_circuit::RendezvousCircuitRequest {
        rp_signing_pk: rp_x25519_pk,
        rp_x25519_pk,
        rp_address: decrypted.rp_addr.clone(),
        cookie: svc_cookie.clone(),
        guard_spec: Some(crate::hs_circuit::HsHopSpec::unauthenticated(
            &guards[0].address,
            guards[0].x25519_pk,
        )),
        mix_spec: rv_mix_spec,
        l2_vanguard_spec: rv_l2_spec,
        l3_vanguard_spec: rv_l3_spec,
    };

    let rv_ref = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        rv_pool.build_circuit(rv_request),
    )
    .await
    .map_err(|_| "[hs_listener] rendezvous circuit build timed out".to_string())?
    .map_err(|e| format!("[hs_listener] rendezvous circuit build failed: {}", e))?;

    let svc_hsc = rv_ref
        .lock()
        .unwrap()
        .snapshot_hs_circuit()
        .ok_or_else(|| "[hs_listener] no Sphinx circuit in rendezvous ref".to_string())?;

    // ── Step 3: Generate service ephemeral key and compute auth tag ───────────
    let svc_eph_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let svc_eph_pk = x25519_dalek::PublicKey::from(&svc_eph_sk).to_bytes();

    let auth_tag = HiddenService::compute_rendezvous1_auth(
        &svc_eph_sk,
        &decrypted.client_eph_pk,
        &decrypted.cookie,
    );

    // ── Step 4: Send RENDEZVOUS1 via service rendezvous circuit ──────────────
    let rendezvous1 = crate::packet::HsMessage::Rendezvous1 {
        cookie: svc_cookie.clone(),
        service_eph_pk: svc_eph_pk,
        auth_tag,
    };
    svc_hsc
        .send_hs_message(&rendezvous1.to_bytes())
        .await
        .map_err(|e| format!("[hs_listener] send RENDEZVOUS1: {}", e))?;

    // ── Step 5: Derive session keys ───────────────────────────────────────────
    let client_eph_pk_obj = x25519_dalek::PublicKey::from(decrypted.client_eph_pk);
    let dh1 = identity.dh_secret.diffie_hellman(&client_eph_pk_obj);
    let dh2 = svc_eph_sk.diffie_hellman(&client_eph_pk_obj);

    let mut mh = Blake2b256::new();
    mh.update(b"zero-hs-v1-handshake");
    mh.update(dh1.as_bytes());
    mh.update(dh2.as_bytes());
    mh.update(&decrypted.cookie.0);
    let master: [u8; 32] = mh.finalize().into();

    let mut ch = Blake2b256::new();
    ch.update(b"zero-hs-v1-cs");
    ch.update(&master);
    let k_cs: [u8; 32] = ch.finalize().into();

    let mut sh = Blake2b256::new();
    sh.update(b"zero-hs-v1-sc");
    sh.update(&master);
    let k_sc: [u8; 32] = sh.finalize().into();

    eprintln!(
        "[hs_listener] circuit handshake complete — proxying to 127.0.0.1:{}",
        local_port
    );

    // ── Step 6: Connect to local service ────────────────────────────────────
    let local_addr = format!("127.0.0.1:{}", local_port);
    let mut svc = TcpStream::connect(&local_addr).await.map_err(|e| {
        format!(
            "[hs_listener] connect to local service {}: {}",
            local_addr, e
        )
    })?;

    // ── Step 7: Proxy data via circuit ───────────────────────────────────────
    proxy_hs_via_circuit(&svc_hsc, &mut svc, k_cs, k_sc, acct_metrics).await
}

/// Bidirectional data proxy between a hidden service circuit and the local service TCP socket.
///
/// Inbound (client → service): `recv_hs_message()` → decrypt with k_cs → write to svc.
/// Outbound (service → client): read from svc → encrypt with k_sc → `send_hs_message()`.
async fn proxy_hs_via_circuit(
    hsc: &crate::hs_circuit::HsSphinxCircuit,
    svc: &mut TcpStream,
    k_cs: [u8; 32],
    k_sc: [u8; 32],
    acct_metrics: Option<Arc<AccountingMetrics>>,
) -> Result<(), String> {
    let (mut svc_rd, mut svc_wr) = svc.split();
    let hsc_recv = hsc.snapshot();
    let hsc_send = hsc.snapshot();

    // Client → local service
    let client_to_svc = async move {
        let mut nonce: u64 = 0;
        loop {
            let raw = hsc_recv.recv_hs_message(60).await?;
            // raw is the decrypted blob from the circuit relay.
            // It may be wrapped as RelayPayload::Data or be raw ciphertext.
            let ct = if let Some(crate::packet::RelayPayload::Data(inner)) =
                crate::packet::RelayPayload::deserialize(&raw)
            {
                inner
            } else {
                raw
            };
            // Skip HS control messages (e.g., RendezvousJoined) that arrive on
            // the service's RV circuit before application data begins.
            if crate::packet::HsMessage::from_bytes(&ct).is_some() {
                continue;
            }
            let plain = crate::hs_client::decrypt_sc(&k_cs, nonce, &ct)
                .ok_or_else(|| format!("decrypt_cs nonce={}", nonce))?;
            nonce += 1;
            svc_wr
                .write_all(&plain)
                .await
                .map_err(|e| format!("svc write: {}", e))?;
        }
        #[allow(unreachable_code)]
        Ok::<(), String>(())
    };

    // Local service → client
    let svc_to_client = async move {
        let mut nonce: u64 = 0;
        let mut buf = vec![0u8; 8192];
        loop {
            let n = svc_rd
                .read(&mut buf)
                .await
                .map_err(|e| format!("svc read: {}", e))?;
            if n == 0 {
                return Ok::<(), String>(());
            }
            let ct = crate::hs_client::encrypt_cs(&k_sc, nonce, &buf[..n])
                .ok_or_else(|| format!("encrypt_sc nonce={}", nonce))?;
            nonce += 1;
            hsc_send.send_hs_message(&ct).await?;
            if let Some(ref m) = acct_metrics {
                m.total_hidden_service_bytes
                    .fetch_add(ct.len() as u64, std::sync::atomic::Ordering::Relaxed);
            }
        }
    };

    tokio::select! {
        r = client_to_svc => r.map_err(|e| format!("[hs_listener] circuit proxy c→s: {}", e)),
        r = svc_to_client => r.map_err(|e| format!("[hs_listener] circuit proxy s→c: {}", e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hs_port_for_domain_range() {
        for domain in &["foo.zero", "bar.zero", "x.zero", "longerdomainname.zero"] {
            let port = hs_port_for_domain(domain);
            assert!(
                (4200..4400).contains(&port),
                "port {} out of range [4200, 4400) for domain {}",
                port,
                domain
            );
        }
    }

    #[test]
    fn hs_port_for_domain_deterministic() {
        let d = "myblog.zero";
        assert_eq!(hs_port_for_domain(d), hs_port_for_domain(d));
    }

    #[test]
    fn hs_port_for_domain_formula() {
        let domain = "abc.zero";
        let sum: u32 = domain.bytes().map(|b| b as u32).sum();
        let expected = 4200 + (sum % 200) as u16;
        assert_eq!(hs_port_for_domain(domain), expected);
    }

    #[tokio::test]
    async fn read_write_hs_frame_roundtrip() {
        // Use a loopback TCP pair via a bound listener.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let payload = b"hello hs frame";
        let payload_clone = payload.to_vec();

        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let received = read_hs_frame(&mut conn).await.unwrap();
            received
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        write_hs_frame(&mut client, payload).await.unwrap();

        let received = server.await.unwrap();
        assert_eq!(received, payload_clone);
    }

    #[tokio::test]
    async fn read_hs_frame_rejects_oversized() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            read_hs_frame(&mut conn).await
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        // Write a frame claiming to be MAX_FRAME_LEN+1 bytes.
        let oversized = (MAX_FRAME_LEN + 1).to_be_bytes();
        client.write_all(&oversized).await.unwrap();

        let result = server.await.unwrap();
        assert!(result.is_err(), "oversized frame must be rejected");
        let msg = result.unwrap_err();
        assert!(
            msg.contains("too large"),
            "error message must mention too large: {}",
            msg
        );
    }
}
