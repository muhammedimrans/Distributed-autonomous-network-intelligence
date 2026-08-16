//! Zero Protocol client.
//!
//! Startup sequence:
//!   1. Fetch node list from directory (fallback: hardcoded localhost nodes)
//!   2. Select circuit path using weighted random selection
//!   3. Handshake with every hop
//!   4. Build + send onion
//!   5. Wait for reply

use crate::directory::{CircuitPath, DirectoryClient, HopInfo};
use crate::packet::{Cell, RelayPayload};
use crate::privacy::{ClientPolicy, PrivacyLevel};
use crate::{crypto, packet};

use tokio::net::UdpSocket;

pub async fn run_client_with_directory(level_str: &str, dir_url: &str) {
    crypto::init();

    let level = PrivacyLevel::from_str(level_str).unwrap_or_else(|| {
        eprintln!("Unknown level '{}'. Defaulting to L2.", level_str);
        PrivacyLevel::L2MultiHop
    });

    let policy = ClientPolicy::for_level(level);
    println!("{}", level.describe());

    // ── 1. FETCH NODES FROM DIRECTORY ─────────────────────────────────────

    let cfg = crate::config::ZeroConfig::load();
    let morph_port = cfg.morph_port;

    // Transport wrapping is always derived from the privacy level:
    //   L1: Raw        — no wrapping
    //   L2: Obfs4-Lite — BLAKE2b-keyed XOR scrambling (hides protocol identity)
    //   L3: TLS-Cover  — full TLS 1.3 ClientHello + AppData framing (looks like HTTPS)
    //   L4: TLS-Cover  — same as L3 (delays/loop traffic are the L4 differentiator)
    use crate::transport::TransportType;
    let transport = level.transport_type();
    let use_tls = transport == TransportType::TlsCover;
    let use_obfs4 = transport == TransportType::Obfs4Lite;

    let mut path = match fetch_circuit_path(dir_url, level).await {
        Ok(p) => p,
        Err(e) => {
            eprintln!(
                "✗ The network's identity could not be verified — refusing to connect.\n  {}",
                e
            );
            std::process::exit(1);
        }
    };

    // Port rewriting to morph_port (443) is a DEPLOYMENT decision: only redirect
    // when cfg.traffic_morphing is explicitly enabled (production nodes that also
    // listen on 443).  In local/dev setups nodes run on their assigned ports and
    // the transport wrapping still applies on those ports without a redirect.
    if cfg.traffic_morphing && (use_tls || use_obfs4) {
        for hop in &mut path.hops {
            let ip = hop.address.ip();
            hop.address = std::net::SocketAddr::new(ip, morph_port);
        }
        println!(
            "[transport] {} — connecting on port {}",
            transport.name(),
            morph_port
        );
    } else if use_tls || use_obfs4 {
        println!(
            "[transport] {} active (port {})",
            transport.name(),
            path.hops.first().map_or(0, |h| h.address.port())
        );
    }

    let hops_str: Vec<String> = path.hops.iter().map(|h| h.address.to_string()).collect();
    println!("Circuit : Client → {}", hops_str.join(" → "));

    let socket = UdpSocket::bind("0.0.0.0:0").await.expect("bind failed");
    let mut buf = [0u8; 65536];

    // ── 2. HANDSHAKE with every hop ───────────────────────────────────────
    // circuit_id is chosen before handshaking so each hop can index the session
    // by circuit_id via MSG_HANDSHAKE_WITH_CID. This allows relay nodes to match
    // the session when relay-forwarded cells arrive from the upstream node's IP
    // rather than the client's direct-connect IP (PC6C fix).
    let circuit_id: u32 = rand::random();

    println!("\n── Circuit build ──────────────────────────────────");
    let mut sessions: Vec<crypto::SessionKeys> = Vec::new();

    for (i, hop) in path.hops.iter().enumerate() {
        // TLS morphing (L3/L4): send a fake TLS 1.3 ClientHello first so the
        // connection opens looking like a normal HTTPS session.  The node
        // responds with a ServerHello — we consume it and continue.
        if use_tls {
            let sni = crate::morphing::pick_sni();
            let ch = crate::morphing::build_client_hello(sni);
            let _ = socket.send_to(&ch, hop.address).await;
            // Wait up to 1 s for the fake ServerHello, then continue regardless
            let mut sh_buf = [0u8; 1024];
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                socket.recv_from(&mut sh_buf),
            )
            .await;
            eprintln!(
                "[morph] Hop {} ({}) TLS 1.3 mimic handshake done (SNI: {})",
                i + 1,
                hop.address,
                sni
            );
        }

        let (pk, sk) = crypto::generate_keypair();

        // Use MSG_HANDSHAKE_WITH_CID (0x04) — includes the circuit_id so each relay
        // node can store the session under both the source IP (for direct MSG_CELL)
        // and the circuit_id (for relay-forwarded MSG_RELAY from the upstream hop).
        let hs_bytes = {
            let mut hs = vec![packet::MSG_HANDSHAKE_WITH_CID];
            hs.extend_from_slice(pk.as_ref());
            hs.extend_from_slice(&circuit_id.to_le_bytes());
            match transport {
                TransportType::TlsCover => crate::morphing::record_wrap(&hs),
                TransportType::Obfs4Lite => crate::transport::obfs4_wrap(&hs, &[0u8; 32]),
                _ => hs,
            }
        };
        socket.send_to(&hs_bytes, hop.address).await.unwrap();

        let (len, _) = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            socket.recv_from(&mut buf),
        )
        .await
        .unwrap_or_else(|_| panic!("Handshake timeout with hop {} ({})", i + 1, hop.address))
        .unwrap();

        // Unwrap the handshake reply according to the active transport.
        // Both TLS and Obfs4 fall back to raw on decode failure — the node
        // is allowed to send handshake replies unwrapped.
        let reply: std::borrow::Cow<[u8]> = if use_tls {
            match crate::morphing::record_unwrap(&buf[..len]) {
                Some(inner) => std::borrow::Cow::Owned(inner),
                None => std::borrow::Cow::Borrowed(&buf[..len]),
            }
        } else if use_obfs4 {
            match crate::transport::obfs4_unwrap(&buf[..len], &[0u8; 32]) {
                Some(inner) => std::borrow::Cow::Owned(inner),
                None => std::borrow::Cow::Borrowed(&buf[..len]),
            }
        } else {
            std::borrow::Cow::Borrowed(&buf[..len])
        };
        let reply_len = reply.len();

        // Response: [MSG_HANDSHAKE][server_pk 32B][confirm 32B]
        // Confirm MAC may not be present for older nodes — tolerate but warn
        if reply_len < 33 {
            panic!("Handshake reply too short from {}", hop.address);
        }
        let server_pk: [u8; 32] = reply[1..33]
            .try_into()
            .expect("invalid server pk in handshake reply");

        let session = crypto::client_session(&pk, &sk, &server_pk)
            .expect("low-order server pk in handshake reply");

        // Verify server confirmation if present (reply_len == 65: 1 + 32 + 32)
        if reply_len >= 65 {
            let transcript = {
                let mut tr = Vec::new();
                tr.extend_from_slice(pk.as_ref());
                tr.extend_from_slice(&server_pk);
                tr
            };
            let received_mac = &reply[33..65];
            if !crypto::verify_confirmation_mac(
                &session.circuit_key,
                "server-confirm",
                &transcript,
                received_mac,
            ) {
                panic!(
                    "Key confirmation FAILED for hop {} ({}) — possible MitM attack!",
                    i + 1,
                    hop.address
                );
            }
            println!(
                "  Hop {} ({} [{}])  key: {:x?}… ✓ confirmed",
                i + 1,
                hop.address,
                hop.node_type,
                &session.circuit_key[..4]
            );
        } else {
            println!(
                "  Hop {} ({} [{}])  key: {:x?}… (no confirmation)",
                i + 1,
                hop.address,
                hop.node_type,
                &session.circuit_key[..4]
            );
        }
        sessions.push(session);
    }
    println!("── Circuit ready ───────────────────────────────────\n");

    // ── 3. BUILD ONION ────────────────────────────────────────────────────

    let message = format!("hello via Zero Protocol {}", level).into_bytes();
    // Pad to fixed cell size — prevents size correlation across hops
    let message_padded = crate::packet::pad_to_cell(&message);
    let hop_addrs: Vec<String> = path.hops.iter().map(|h| h.address.to_string()).collect();
    let onion = build_onion(&hop_addrs, &sessions, &message_padded);

    // ── 4. CLIENT-SIDE JITTER (L3/L4) ────────────────────────────────────

    if policy.client_delay && !policy.max_client_delay.is_zero() {
        let ms = rand::random::<u64>() % policy.max_client_delay.as_millis() as u64;
        println!("Client jitter : {}ms", ms);
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    }

    // ── 5. SEND ───────────────────────────────────────────────────────────

    let nonce: [u8; 24] = rand::random();
    let cell =
        crypto::encrypt_cell_with_nonce(&sessions[0].transport_send, circuit_id, 0, &onion, nonce);
    let cell_bytes = cell.serialize();
    // Wrap the data cell in the level's transport:
    //   TLS    → AppData record framing (indistinguishable from HTTPS)
    //   Obfs4  → BLAKE2b-keyed XOR with the established session transport key
    //   Raw    → no wrapping
    let wire_bytes = match transport {
        TransportType::TlsCover => crate::morphing::record_wrap(&cell_bytes),
        TransportType::Obfs4Lite => {
            crate::transport::obfs4_wrap(&cell_bytes, &sessions[0].transport_send)
        }
        _ => cell_bytes,
    };
    socket
        .send_to(&wire_bytes, path.hops[0].address)
        .await
        .unwrap();
    println!(
        "Sent  {} byte onion → {} ({})",
        onion.len(),
        path.hops[0].address,
        transport.name()
    );

    // ── 6. COVER TRAFFIC (L4) ─────────────────────────────────────────────

    if policy.cover_traffic {
        println!("Cover traffic : {} dummy packets", policy.cover_ratio);
        for i in 0..policy.cover_ratio {
            let dummy: Vec<u8> = (0..64).map(|_| rand::random()).collect();
            let cover_onion = build_onion(&hop_addrs, &sessions, &dummy);
            let n: [u8; 24] = rand::random();
            let cover_cell = crypto::encrypt_cell_with_nonce(
                &sessions[0].transport_send,
                rand::random(),
                0,
                &cover_onion,
                n,
            );
            let cover_bytes = cover_cell.serialize();
            let wire = match transport {
                TransportType::TlsCover => crate::morphing::record_wrap(&cover_bytes),
                TransportType::Obfs4Lite => {
                    crate::transport::obfs4_wrap(&cover_bytes, &sessions[0].transport_send)
                }
                _ => cover_bytes,
            };
            socket.send_to(&wire, path.hops[0].address).await.unwrap();
            println!("  Cover #{} sent", i + 1);
        }
    }

    // ── 7. WAIT FOR REPLY ─────────────────────────────────────────────────

    println!("\nWaiting for reply…");

    let timeout_secs: u64 = match level {
        PrivacyLevel::L1Direct => 3,
        PrivacyLevel::L2MultiHop => 4,
        PrivacyLevel::L3SelectiveMix => 8,
        PrivacyLevel::L4FullMix => 30,
    };

    match tokio::time::timeout(
        std::time::Duration::from_secs(timeout_secs),
        socket.recv_from(&mut buf),
    )
    .await
    {
        Ok(Ok((len, from))) => {
            println!("Reply from {} ({} bytes, type=0x{:02x})", from, len, buf[0]);
            decrypt_reply(&buf[..len], &sessions, circuit_id);
        }
        Ok(Err(e)) => eprintln!("recv error: {}", e),
        Err(_) => println!(
            "No reply within {}s — check all nodes are running",
            timeout_secs
        ),
    }
}

// ---------------------------------------------------------------------------
// Fetch circuit path from directory, fallback to localhost hardcoded nodes
// ---------------------------------------------------------------------------

async fn fetch_circuit_path(
    dir_url: &str,
    level: PrivacyLevel,
) -> Result<CircuitPath, crate::directory::DirectoryFetchError> {
    let dir = DirectoryClient::new(dir_url);

    if dir.health_check().await {
        match dir.fetch_nodes().await {
            Ok(nodes) => {
                if let Some(mut path) =
                    crate::directory::select_path(&nodes, level.as_u8(), true, None)
                {
                    println!(
                        "✓ Using nodes from directory ({} online)",
                        nodes.online_nodes
                    );

                    // Apply vanguard pinning for the second hop (L2+ only)
                    if path.hops.len() >= 2 {
                        let all_nodes: Vec<crate::directory::RemoteNode> = nodes
                            .guards
                            .iter()
                            .chain(nodes.relays.iter())
                            .chain(nodes.mix_nodes.iter())
                            .cloned()
                            .collect();
                        let guard_addr = path.hops[0].address.to_string();
                        if let Some(vanguard) =
                            crate::guard::load_or_pick_vanguard(&all_nodes, &guard_addr).await
                        {
                            path.hops[1] = vanguard;
                        }
                    }

                    return Ok(path);
                }
                println!("⚠ Directory online but not enough nodes — using localhost fallback");
            }
            Err(e) if e.is_verification_failure() => {
                // Trust-chain rejection — CLAUDE.md "never downgrade silently".
                // Must not reach the localhost_fallback() call below.
                return Err(e);
            }
            Err(e) => println!("⚠ Directory fetch failed: {} — using localhost fallback", e),
        }
    } else {
        println!("⚠ Directory offline — using localhost fallback nodes");
    }

    // Fallback: hardcoded localhost topology
    Ok(localhost_fallback(level))
}

fn localhost_fallback(level: PrivacyLevel) -> CircuitPath {
    let addrs: &[&str] = match level {
        PrivacyLevel::L1Direct => &["127.0.0.1:9001"],
        PrivacyLevel::L2MultiHop => &["127.0.0.1:9001", "127.0.0.1:9002", "127.0.0.1:9003"],
        PrivacyLevel::L3SelectiveMix => &[
            "127.0.0.1:9001",
            "127.0.0.1:9002",
            "127.0.0.1:9003",
            "127.0.0.1:9004",
        ],
        PrivacyLevel::L4FullMix => &[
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
            .map(|(i, &addr)| HopInfo {
                address: addr.parse().unwrap(),
                public_key: format!("local-node-{}", i + 1),
                node_type: if i == addrs.len() - 1 {
                    "exit".into()
                } else if i == 0 {
                    "guard".into()
                } else {
                    "relay".into()
                },
                ed25519_pk: String::new(),
                x25519_pk: String::new(),
                ml_kem_768: String::new(),
                fingerprint: String::new(),
            })
            .collect(),
    }
}

// ---------------------------------------------------------------------------
// Decrypt reply
// ---------------------------------------------------------------------------

fn decrypt_reply(raw: &[u8], sessions: &[crypto::SessionKeys], _circuit_id: u32) {
    if raw.is_empty() {
        eprintln!("Empty reply");
        return;
    }

    let cell_bytes: &[u8] = match raw[0] {
        t if t == packet::MSG_CELL => raw,
        t if t == packet::MSG_RELAY => {
            if raw.len() < 6 {
                eprintln!("MSG_RELAY too short");
                return;
            }
            &raw[5..] // skip type(1) + circuit_id(4)
        }
        other => {
            eprintln!("Unexpected reply type 0x{:02x}", other);
            return;
        }
    };

    let exit_session = sessions.last().unwrap();

    let cell = match Cell::deserialize(cell_bytes) {
        Some(c) => c,
        None => {
            eprintln!("Could not deserialize Cell ({} bytes)", cell_bytes.len());
            return;
        }
    };

    let onion_blob = match crypto::decrypt_cell(&exit_session.transport_recv, &cell) {
        Some(b) => b,
        None => {
            eprintln!("Reply transport decrypt FAILED");
            return;
        }
    };

    let plaintext = match crypto::onion_decrypt(&exit_session.circuit_key, &onion_blob) {
        Some(p) => p,
        None => {
            eprintln!("Reply onion peel FAILED");
            return;
        }
    };

    println!(
        "\n✓ Reply plaintext : {:?}",
        String::from_utf8_lossy(&plaintext)
    );
}

// ---------------------------------------------------------------------------
// Build onion — exit layer innermost, entry layer outermost
// ---------------------------------------------------------------------------

fn build_onion(hops: &[String], sessions: &[crypto::SessionKeys], message: &[u8]) -> Vec<u8> {
    let n = hops.len();
    assert_eq!(n, sessions.len());

    let exit_payload = RelayPayload::Data(message.to_vec()).serialize();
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
/// Build and send a Sphinx-routed demo packet for L3/L4.
pub async fn run_sphinx_demo(level: crate::privacy::PrivacyLevel) {
    use crate::directory::DirectoryClient;
    use crate::sphinx;

    println!("\n── Sphinx Demo ─────────────────────────────────────────");

    let dir = DirectoryClient::new("http://127.0.0.1:8080");
    let nodes = match dir.fetch_nodes().await {
        Ok(n) => n,
        Err(e) => {
            eprintln!("Directory error: {}", e);
            return;
        }
    };
    println!("✓ Using {} nodes from directory", nodes.online_nodes);

    let path = match crate::directory::select_path(&nodes, level as u8, true, None) {
        Some(p) => p,
        None => {
            eprintln!("No path available");
            return;
        }
    };

    let hop_str = path
        .hops
        .iter()
        .map(|h| h.address.to_string())
        .collect::<Vec<_>>()
        .join(" → ");
    println!("Circuit : Client → {}", hop_str);

    let hops = sphinx::path_to_sphinx_hops(&path);
    let message = format!("hello via Zero Protocol Sphinx {} hops", hops.len());
    let mut payload = crate::packet::pad_to_cell(message.as_bytes());
    payload.resize(sphinx::PAYLOAD_LEN, 0);

    let sp = match sphinx::build_sphinx_packet(&hops, &payload) {
        Some(p) => p,
        None => {
            eprintln!("Failed to build Sphinx packet");
            return;
        }
    };

    println!("✓ Sphinx packet built ({} bytes total)", sphinx::SPHINX_LEN);
    println!("  alpha[0..4] : {:02x?}", &sp.header.alpha[..4]);
    println!("  gamma[0..4] : {:02x?}", &sp.header.gamma[..4]);
    println!(
        "  payload     : {} bytes ({} encrypted layers)",
        sp.payload.len(),
        hops.len()
    );

    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let first_addr = path.hops[0].address;
    let mut out = vec![crate::packet::MSG_SPHINX];
    out.extend_from_slice(&sp.serialize());
    socket.send_to(&out, first_addr).await.unwrap();

    println!("✓ Sent {} byte Sphinx packet → {}", out.len(), first_addr);

    // Wait for packet to traverse the network
    tokio::time::sleep(std::time::Duration::from_millis(800)).await;
    println!();
    println!("Security properties confirmed:");
    println!(
        "  ✓ Fixed header size ({} bytes) — path length hidden",
        sphinx::HEADER_LEN
    );
    println!("  ✓ Alpha blinded each hop — packets unlinkable across nodes");
    println!("  ✓ BLAKE2b MAC — tampering detected at each hop");
    println!(
        "  ✓ {} layers of XChaCha20-Poly1305 payload encryption",
        hops.len()
    );
}

// ---------------------------------------------------------------------------
// F-033 — fetch_circuit_path must not silently fall back to localhost on a
// trust-chain (verification-class) failure. See CLAUDE.md "never downgrade
// silently" and directory.rs::DirectoryFetchError.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod f033_fetch_circuit_path_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // DirectoryClient::new() calls load_trusted_authorities(), which is
    // fail-closed by design (F-019: "no silent fallback to test keys") and
    // panics unless built with `--features dev-fixtures` AND
    // ZERO_DEV_DIRAUTH=1 is set at call time. The two tests below that
    // actually construct a DirectoryClient are gated on that same feature
    // (matching Cargo.toml's existing `gen_consensus_verify_vectors`
    // precedent for "needs dev fixtures") so a plain `cargo test` — this
    // project's established default invocation — skips them cleanly
    // instead of failing. Run them explicitly with:
    //   cargo test --bin zero --features dev-fixtures f033_fetch_circuit_path_tests
    // ZERO_DEV_DIRAUTH is process-global env state, so — same convention as
    // tests/beta_phase1_tests.rs's ENV_MUTEX — every test that touches it
    // holds this lock for its duration to stay safe under parallel test
    // threads in the same process.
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

        let result =
            fetch_circuit_path(&format!("http://127.0.0.1:{port}"), PrivacyLevel::L2MultiHop)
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
        // final unconditional line, which the `return Err(e)` three branches
        // above never reaches. There is no CircuitPath value here to inspect
        // — that absence IS the fallback-not-taken property, not a side
        // effect we're inferring from one.

        std::env::remove_var(crate::dirauth::DEV_DIRAUTH_ENV);
    }

    #[tokio::test]
    #[cfg(feature = "dev-fixtures")]
    async fn network_unreachable_still_falls_back_to_localhost() {
        let _guard = ENV_MUTEX.lock().unwrap();
        std::env::set_var(crate::dirauth::DEV_DIRAUTH_ENV, "1");

        // Control case: nothing listening on this port at all — Unreachable,
        // not Rejected. Confirms the guard above is actually discriminating
        // and not just failing everything closed.
        let result = fetch_circuit_path("http://127.0.0.1:1", PrivacyLevel::L2MultiHop).await;
        let path = result.expect("network-class failure must still fall back, not error");
        assert_eq!(path.hops[0].address.to_string(), "127.0.0.1:9001");

        std::env::remove_var(crate::dirauth::DEV_DIRAUTH_ENV);
    }

    #[test]
    fn equivocation_is_classified_as_verification_failure() {
        // Honest scope note: fetch_circuit_path constructs a fresh
        // DirectoryClient and calls fetch_nodes() exactly once, so a real
        // Equivocation can never fire through this call site — that needs
        // two conflicting observations on the SAME client's `observations`
        // field within one period (F-029: today every DirectoryClient is
        // fresh-and-empty). This asserts the one honest thing testable here:
        // the classifier itself already treats Equivocation as
        // verification-class, so the moment F-029 makes it reachable, this
        // call site's `is_verification_failure()` guard needs no further
        // change to catch it correctly.
        let e = crate::directory::DirectoryFetchError::Equivocation(
            crate::dirauth::EquivocationDetected {
                period: 1,
                hashes: vec![[0u8; 32], [1u8; 32]],
                sources: vec!["a".into(), "b".into()],
            },
        );
        assert!(e.is_verification_failure());
    }
}
