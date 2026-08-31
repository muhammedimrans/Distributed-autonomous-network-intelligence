//! VPN mode — connects the TUN interface to the Zero Protocol circuit.
//!
//! Outbound: TUN captures IP packet → onion encrypt → UDP circuit → exit → internet
//! Inbound:  internet reply → exit → UDP circuit → onion decrypt → TUN inject → app
#![allow(dead_code)]

use crate::crypto::{self, RatchetState};
use crate::directory::{self, CircuitPath, DirectoryClient, HopInfo};
use crate::packet;
use crate::packet::RelayPayload;
use crate::privacy::PrivacyLevel;
use crate::tun::{self, CLIENT_TUN_IP, TUN_MTU};

// ---------------------------------------------------------------------------
// run_vpn
// ---------------------------------------------------------------------------

pub async fn run_vpn(level_str: &str, dir_url: &str) {
    crypto::init();

    let level = PrivacyLevel::parse_level(level_str).unwrap_or(PrivacyLevel::L2MultiHop);

    println!("╔═══════════════════════════════════════════════════");
    println!("║  Zero Protocol VPN — Level {}", level);
    println!("╚═══════════════════════════════════════════════════");

    // ── 1. Create TUN device ───────────────────────────────────────────
    let tun = match tun::create_tun(CLIENT_TUN_IP, "zp0").await {
        Ok(t) => t,
        Err(e) => {
            eprintln!("✗ TUN device failed: {}", e);
            eprintln!("  Run with: sudo cargo run -- vpn {}", level_str);
            std::process::exit(1);
        }
    };

    // Add the host route so the OS sends 10.7.0.1 traffic through the TUN.
    // This is what makes `ping 10.7.0.1` actually reach our interface.
    tun::add_route(&tun.interface_name);
    tun::check_route(&tun.interface_name);
    tun::print_setup_instructions(&tun.interface_name, CLIENT_TUN_IP);

    // ── 2. Fetch circuit paths (multipath for L3) ──────────────────────
    let circuit_count = level.circuit_count();
    let path = match fetch_path(dir_url, level).await {
        Ok(p) => p,
        Err(e) => {
            eprintln!(
                "✗ The network's identity could not be verified — refusing to connect.\n  {}",
                e
            );
            std::process::exit(1);
        }
    };
    println!(
        "Circuit[0]: Client → {}",
        path.hops
            .iter()
            .map(|h| h.address.to_string())
            .collect::<Vec<_>>()
            .join(" → ")
    );
    if circuit_count > 1 {
        println!("Multipath : {} circuits active (L3)", circuit_count);
    }

    // ── 3. Handshake all hops ─────────────────────────────────────────
    let socket = std::sync::Arc::new(
        tokio::net::UdpSocket::bind("0.0.0.0:0")
            .await
            .expect("bind failed"),
    );
    let mut buf = [0u8; 65536];

    println!("\n── Circuit build ──────────────────────────────────");
    let mut sessions: Vec<crypto::SessionKeys> = Vec::new();

    for (i, hop) in path.hops.iter().enumerate() {
        let (pk, sk) = crypto::generate_keypair();
        let mut hs = vec![packet::MSG_HANDSHAKE];
        hs.extend_from_slice(pk.as_ref());
        socket.send_to(&hs, hop.address).await.unwrap();

        let (_len, _) = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            socket.recv_from(&mut buf),
        )
        .await
        .unwrap_or_else(|_| panic!("Handshake timeout hop {}", i + 1))
        .unwrap();

        // Server response: [MSG_HANDSHAKE][pk 32B][confirm MAC 32B]
        // Only the first 32 bytes after the type byte are the server's public key.
        let server_pk: [u8; 32] = buf[1..33].try_into().expect("bad server pk");
        let session = crypto::client_session(&pk, &sk, &server_pk)
            .expect("low-order server pk in handshake reply");
        println!(
            "  Hop {} ({})  key: {:x?}…",
            i + 1,
            hop.address,
            &session.circuit_key[..4]
        );
        sessions.push(session);
    }
    println!("── Circuit ready ───────────────────────────────────\n");

    let sessions = std::sync::Arc::new(sessions);

    // ── Forward secrecy ratchets ────────────────────────────────────────
    // Stub TH: real transcript hash requires handshake_engine (CREATE/CREATED
    // path). The toy X25519 MSG_HANDSHAKE path here never computes TH, so we
    // pass [0u8;32]. Do not treat this as production key schedule wiring.
    const STUB_TH: [u8; 32] = [0u8; 32];
    let ms_from_circuit_key = |ck: &[u8; 32]| -> [u8; 64] {
        let mut ms = [0u8; 64];
        ms[..32].copy_from_slice(ck);
        // Remainder left zero: toy path has no real 64-byte MS from HKDF-Extract.
        ms
    };
    let send_ratchets: Vec<_> = sessions
        .iter()
        .enumerate()
        .map(|(i, s)| {
            std::sync::Arc::new(tokio::sync::Mutex::new(RatchetState::new(
                ms_from_circuit_key(&s.circuit_key),
                STUB_TH,
                i as u8,
            )))
        })
        .collect();
    let send_ratchets = std::sync::Arc::new(send_ratchets);
    let recv_ratchet = std::sync::Arc::new(tokio::sync::Mutex::new({
        let exit_hop = (sessions.len() - 1) as u8;
        let mut r = RatchetState::new(
            ms_from_circuit_key(&sessions.last().unwrap().circuit_key),
            STUB_TH,
            exit_hop,
        );
        r.warm_lookahead();
        r
    }));
    let path_arc = std::sync::Arc::new(path);

    // Use a FIXED circuit_id for this entire VPN session.
    // Every IP packet uses the same cid so the node can find the circuit state.
    let session_circuit_id: u32 = rand::random();
    println!("Session circuit_id: {}", session_circuit_id);

    // ── 4. Outbound: TUN capture → encrypt → send ─────────────────────
    {
        let sessions = sessions.clone();
        let send_ratchets = send_ratchets.clone();
        let path = path_arc.clone();
        let socket = socket.clone();
        let mut capture_rx = tun.capture_rx;
        let cid = session_circuit_id;

        tokio::spawn(async move {
            while let Some(ip_pkt) = capture_rx.recv().await {
                if ip_pkt.len() > TUN_MTU {
                    eprintln!("[vpn out] packet too large ({} bytes)", ip_pkt.len());
                    continue;
                }

                let hop_addrs: Vec<String> =
                    path.hops.iter().map(|h| h.address.to_string()).collect();
                // Collect current ratchet keys + advance send ratchets
                let mut ratchet_keys = Vec::with_capacity(send_ratchets.len());
                for ratch in send_ratchets.iter() {
                    ratchet_keys.push(ratch.lock().await.current_key());
                }
                for ratch in send_ratchets.iter() {
                    ratch.lock().await.advance();
                }
                let epoch = send_ratchets[0].lock().await.epoch;
                // Pad to fixed cell size before encryption
                let ip_pkt_padded = crate::packet::pad_to_cell(&ip_pkt);
                let onion =
                    build_onion_ratcheted(&hop_addrs, &sessions, &ratchet_keys, &ip_pkt_padded);
                let nonce: [u8; 24] = rand::random();
                let cell = crypto::encrypt_cell_with_nonce(
                    &sessions[0].transport_send,
                    cid,
                    epoch,
                    &onion,
                    nonce,
                );
                if let Err(e) = socket
                    .send_to(&cell.serialize(), path.hops[0].address)
                    .await
                {
                    eprintln!("[vpn out] send error: {}", e);
                }
            }
        });
    }

    // ── 5. Inbound: recv → decrypt → TUN inject ───────────────────────
    {
        let sessions = sessions.clone();
        let recv_ratchet = recv_ratchet.clone();
        let socket = socket.clone();
        let inject_tx = tun.inject_tx.clone();

        tokio::spawn(async move {
            let mut buf = [0u8; 65536];
            loop {
                let (len, _) = match socket.recv_from(&mut buf).await {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("[vpn in] recv: {}", e);
                        continue;
                    }
                };

                let raw = &buf[..len];
                if raw.is_empty() {
                    continue;
                }

                // Strip outer framing — may be MSG_RELAY wrapping MSG_CELL
                let cell_bytes: &[u8] = match raw[0] {
                    t if t == packet::MSG_CELL => raw,
                    t if t == packet::MSG_RELAY => {
                        if raw.len() < 6 {
                            continue;
                        }
                        &raw[5..]
                    }
                    _ => continue,
                };

                let exit = sessions.last().unwrap();
                let cell = match crate::packet::Cell::deserialize(cell_bytes) {
                    Some(c) => c,
                    None => continue,
                };
                let onion_blob = match crypto::decrypt_cell(&exit.transport_recv, &cell) {
                    Some(b) => b,
                    None => {
                        eprintln!("[vpn in] transport decrypt failed");
                        continue;
                    }
                };
                // Trial-decrypt with the candidate key for this epoch,
                // then commit only if decryption succeeds (desync safe).
                let rk = {
                    let mut r = recv_ratchet.lock().await;
                    match r.try_key_for_epoch(cell.epoch) {
                        Some(k) => k,
                        None => {
                            eprintln!(
                                "[vpn in] ratchet desync: epoch gap too large                                  (got {} at {}) — circuit needs rebuild",
                                cell.epoch, r.epoch
                            );
                            continue;
                        }
                    }
                };
                let ip_pkt = match crypto::onion_decrypt(&rk, &onion_blob) {
                    Some(p) => {
                        // Decryption succeeded — commit the ratchet advance
                        recv_ratchet.lock().await.commit_epoch(cell.epoch);
                        p
                    }
                    None => {
                        // Fallback: try static circuit_key (exit node not yet ratcheted)
                        match crypto::onion_decrypt(&exit.circuit_key, &onion_blob) {
                            Some(p) => p,
                            None => {
                                eprintln!("[vpn in] onion peel failed");
                                continue;
                            }
                        }
                    }
                };

                // The exit pads replies with pad_to_cell: [real_len 2B][payload][random].
                // Unpad before IPv4 check — without this the first byte is the length prefix.
                // Fail closed on bad pad (F-007): silent discard, no inject of still-padded bytes.
                let Some(ip_pkt) = crate::packet::unpad_cell(&ip_pkt) else {
                    continue;
                };
                if crate::ip_pkt::is_ip_packet(&ip_pkt) {
                    tun::log_ip_packet("inbound", &ip_pkt);
                    if inject_tx.send(ip_pkt).await.is_err() {
                        break;
                    }
                } else {
                    // Silently drop non-IPv4 packets from circuit
                }
            }
        });
    }

    println!("VPN running — press Ctrl+C to stop.");
    tokio::signal::ctrl_c().await.ok();
    println!("\nVPN shutdown.");
}

// ---------------------------------------------------------------------------
// Build onion for a raw IP packet payload
// ---------------------------------------------------------------------------

fn build_onion_ratcheted(
    hops: &[String],
    _sessions: &[crypto::SessionKeys],
    ratchet_keys: &[[u8; 32]],
    ip_pkt: &[u8],
) -> Vec<u8> {
    let n = hops.len();
    let exit_payload = crate::packet::RelayPayload::Data(ip_pkt.to_vec()).serialize();
    let mut blob = crypto::onion_encrypt(&ratchet_keys[n - 1], &exit_payload, None);
    for i in (0..n - 1).rev() {
        let relay = crate::packet::RelayPayload::Hop {
            next_hop: hops[i + 1].clone(),
            inner_onion: blob,
        }
        .serialize();
        blob = crypto::onion_encrypt(&ratchet_keys[i], &relay, None);
    }
    blob
}

fn build_onion(hops: &[String], sessions: &[crypto::SessionKeys], ip_pkt: &[u8]) -> Vec<u8> {
    let n = hops.len();
    let exit_payload = RelayPayload::Data(ip_pkt.to_vec()).serialize();
    let mut blob = crypto::onion_encrypt(&sessions[n - 1].circuit_key, &exit_payload, None);
    for i in (0..n - 1).rev() {
        let relay = RelayPayload::Hop {
            next_hop: hops[i + 1].clone(),
            inner_onion: blob,
        }
        .serialize();
        blob = crypto::onion_encrypt(&sessions[i].circuit_key, &relay, None);
    }
    blob
}

// ---------------------------------------------------------------------------
// Path selection
// ---------------------------------------------------------------------------

async fn fetch_path(
    dir_url: &str,
    level: PrivacyLevel,
) -> Result<CircuitPath, directory::DirectoryFetchError> {
    let dir = DirectoryClient::new(dir_url);
    if dir.health_check().await {
        match dir.fetch_nodes().await {
            Ok(nodes) => {
                if let Some(path) = directory::select_path(&nodes, level.as_u8(), true, None) {
                    println!("✓ Circuit from directory ({} online)", nodes.online_nodes);
                    return Ok(path);
                }
            }
            Err(e) if e.is_verification_failure() => {
                // Trust-chain rejection — CLAUDE.md "never downgrade silently".
                // Must not reach the localhost_fallback() call below.
                return Err(e);
            }
            Err(_) => {}
        }
    }
    println!("⚠ Directory unavailable — using localhost fallback");
    Ok(localhost_fallback(level))
}

pub fn localhost_fallback(level: PrivacyLevel) -> CircuitPath {
    let addrs: &[&str] = match level {
        PrivacyLevel::L1Direct => &["127.0.0.1:9001"],
        PrivacyLevel::L2MultiHop => &["127.0.0.1:9001", "127.0.0.1:9002", "127.0.0.1:9003"],
        PrivacyLevel::L3SelectiveMix => &[
            "127.0.0.1:9001",
            "127.0.0.1:9002",
            "127.0.0.1:9003",
            "127.0.0.1:9004",
        ],
    };
    CircuitPath {
        hops: addrs
            .iter()
            .enumerate()
            .map(|(i, &a)| HopInfo {
                address: a.parse().unwrap(),
                public_key: format!("local-{}", i),
                node_type: if i == addrs.len() - 1 {
                    "exit".into()
                } else if i == 0 {
                    "guard".into()
                } else {
                    "relay".into()
                },
                ed25519_pk: String::new(),
                ml_dsa65_pk: String::new(),
                x25519_pk: String::new(),
                ml_kem_768: String::new(),
                fingerprint: String::new(),
            })
            .collect(),
    }
}

// ---------------------------------------------------------------------------
// Public helpers for daemon.rs
// ---------------------------------------------------------------------------

pub fn build_onion_pub(
    hops: &[String],
    sessions: &[crate::crypto::SessionKeys],
    ip_pkt: &[u8],
) -> Vec<u8> {
    build_onion(hops, sessions, ip_pkt)
}

// ---------------------------------------------------------------------------
// F-033 — fetch_path must not silently fall back to localhost on a
// trust-chain (verification-class) failure. See CLAUDE.md "never downgrade
// silently" and directory.rs::DirectoryFetchError. Same pattern and same
// dev-fixtures/F-019 rationale as client.rs's f033_fetch_circuit_path_tests
// (site 1) — see that module's comments for the full explanation.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod f033_fetch_path_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[cfg(feature = "dev-fixtures")]
    static ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[tokio::test]
    #[cfg(feature = "dev-fixtures")]
    async fn verification_failure_does_not_reach_localhost_fallback() {
        let _guard = ENV_MUTEX.lock().unwrap();
        std::env::set_var(crate::dirauth::DEV_DIRAUTH_ENV, "1");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut conn, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = [0u8; 1024];
                let _ = conn.read(&mut buf).await;
                let req = String::from_utf8_lossy(&buf);
                let resp = if req.starts_with("GET /health") {
                    "HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n".to_string()
                } else {
                    // Not valid JSON — verify_consensus_raw fails at the parse
                    // step (ConsensusVerifyError::Parse), a Rejected-class error.
                    let body = b"not a consensus document";
                    format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{}",
                        body.len(),
                        String::from_utf8_lossy(body)
                    )
                };
                let _ = conn.write_all(resp.as_bytes()).await;
            }
        });

        let result = fetch_path(
            &format!("http://127.0.0.1:{port}"),
            PrivacyLevel::L2MultiHop,
        )
        .await;

        let Err(e) = result else {
            panic!(
                "expected Err on a Rejected-class failure, got Ok — this means \
                 a verification failure silently reached localhost_fallback"
            );
        };
        assert!(
            e.is_verification_failure(),
            "expected a verification-class error, got {e:?}"
        );
        // Err at all is the proof: localhost_fallback() only executes on the
        // final unconditional line, which the `return Err(e)` guard arm
        // above never reaches. There is no CircuitPath value here to
        // inspect — that absence IS the fallback-not-taken property.

        std::env::remove_var(crate::dirauth::DEV_DIRAUTH_ENV);
    }

    #[tokio::test]
    #[cfg(feature = "dev-fixtures")]
    async fn network_unreachable_still_falls_back_to_localhost() {
        let _guard = ENV_MUTEX.lock().unwrap();
        std::env::set_var(crate::dirauth::DEV_DIRAUTH_ENV, "1");

        // Control case: nothing listening on this port at all — Unreachable,
        // not Rejected. Confirms the guard discriminates rather than
        // failing everything closed.
        let result = fetch_path("http://127.0.0.1:1", PrivacyLevel::L2MultiHop).await;
        let path = result.expect("network-class failure must still fall back, not error");
        assert_eq!(path.hops[0].address.to_string(), "127.0.0.1:9001");

        std::env::remove_var(crate::dirauth::DEV_DIRAUTH_ENV);
    }

    #[test]
    fn equivocation_is_classified_as_verification_failure() {
        // Honest scope note, same as client.rs's site-1 test: fetch_path
        // constructs one fresh DirectoryClient and calls fetch_nodes() once,
        // so real Equivocation cannot fire through this call site while
        // F-029 stands (every DirectoryClient's `observations` is
        // fresh-and-empty). This asserts the one honest thing testable
        // here: the classifier already treats Equivocation as
        // verification-class.
        let e =
            directory::DirectoryFetchError::Equivocation(crate::dirauth::EquivocationDetected {
                period: 1,
                hashes: vec![[0u8; 32], [1u8; 32]],
                sources: vec!["a".into(), "b".into()],
            });
        assert!(e.is_verification_failure());
    }
}
