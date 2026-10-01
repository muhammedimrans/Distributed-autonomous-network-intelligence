//! Live V3-native hidden-service connection driver (ADR 0039, progress
//! P4-2/P4-4/P4-7). Binds the pieces proven in `tests/hs_v3_e2e_test.rs` to
//! real telescoped V3 circuits and UDP sockets: the service registers at an
//! introduction point and joins rendezvous points; the client establishes a
//! rendezvous point, introduces, and exchanges end-to-end-sealed application
//! data over the rendezvous splice.
//!
//! Bin-only: uses `crate::daemon`'s circuit builder and `CircuitCore`
//! send/recv helpers. Intro point and rendezvous point are chosen relays
//! (their addresses passed in); descriptor publication/fetch over V3 is a
//! separate concern — the client is given the service's DH public key
//! directly, exactly what a descriptor would carry (§13.2).

use std::net::SocketAddr;
use std::time::Duration;

use crate::daemon::{build_one_circuit_v3, CircuitCore};
use crate::hidden_service::{HiddenService, HiddenServiceConfig, HsIdentity};
use crate::hs_control::{IntroControl, RendezvousControl};
use crate::onion_fwd::{FLAG_INTRO, FLAG_RENDEZVOUS};
use crate::zero_dns::RendezvousCookie;

const RECV_TIMEOUT: Duration = Duration::from_secs(20);

/// Fetch the verified node list (also stores the consensus tip that the
/// telescoped build binds every hop's transcript to) and build a V3 circuit
/// whose terminal hop is `terminal`.
async fn build_circuit_to(dir_url: &str, terminal: SocketAddr) -> Result<CircuitCore, String> {
    let dir = crate::directory::DirectoryClient::new(dir_url);
    let nodes = dir
        .fetch_nodes()
        .await
        .map_err(|e| format!("fetch_nodes: {e}"))?;
    let mut rep = crate::reputation::ReputationStore::load();
    let path = crate::directory::select_hs_path_to(&nodes, terminal, 3, Some(&rep))
        .map_err(|e| format!("select_hs_path_to {terminal}: {e}"))?;
    build_one_circuit_v3(path, &mut rep, false).await
}

/// App-data framing over a spliced circuit: `msg_nonce(8 LE) ‖ ciphertext`.
fn frame(msg_nonce: u64, ct: &[u8]) -> Vec<u8> {
    let mut v = msg_nonce.to_le_bytes().to_vec();
    v.extend_from_slice(ct);
    v
}
fn unframe(body: &[u8]) -> Option<(u64, &[u8])> {
    let n = u64::from_le_bytes(body.get(..8)?.try_into().ok()?);
    Some((n, &body[8..]))
}

/// Relay a TCP stream over a spliced rendezvous circuit until either end
/// closes, encrypting every chunk end-to-end.
///
/// `send_key` and `recv_key` are this side's halves of the session: the
/// client passes `(k_cs, k_sc)`, the service passes `(k_sc, k_cs)`. They
/// are separate keys, so each direction counts nonces independently and
/// neither side's counter is ever derived from what the peer sent — see
/// `hs_client::StreamCounters` for why that matters.
///
/// Both halves run concurrently and either one finishing tears the other
/// down, so a close in one direction does not leave the stream
/// half-open forever.
pub async fn relay_stream(
    rp: std::sync::Arc<CircuitCore>,
    tcp: tokio::net::TcpStream,
    send_key: [u8; 32],
    recv_key: [u8; 32],
) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (mut tcp_read, mut tcp_write) = tokio::io::split(tcp);
    let cancel = std::sync::Arc::new(tokio::sync::Notify::new());

    // Uplink: local stream -> circuit.
    let up_rp = rp.clone();
    let up_cancel = cancel.clone();
    let uplink = tokio::spawn(async move {
        let mut counters = crate::hs_client::StreamCounters::new();
        let mut buf = vec![0u8; crate::hs_client::MAX_STREAM_CHUNK];
        loop {
            let n = tokio::select! {
                _ = up_cancel.notified() => break,
                r = tcp_read.read(&mut buf) => match r {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                },
            };
            let Some(seq) = counters.next_send() else {
                // Nonce space exhausted. Stopping is the only safe move;
                // wrapping would reuse a nonce under this key.
                eprintln!("[hs-relay] message nonce space exhausted — closing the stream");
                break;
            };
            let Some(ct) = crate::hs_client::seal_msg(&send_key, seq, &buf[..n]) else {
                break;
            };
            if !up_rp.send_v3_control(0, &frame(seq, &ct)).await {
                break;
            }
        }
        up_cancel.notify_waiters();
    });

    // Downlink: circuit -> local stream.
    let mut counters = crate::hs_client::StreamCounters::new();
    loop {
        let recv = tokio::select! {
            _ = cancel.notified() => break,
            r = rp.recv_v3_backward(RECV_TIMEOUT) => r,
        };
        let Some((flags, body)) = recv else {
            // A quiet circuit is not a closed one; only an explicit close
            // or a failing write ends the relay.
            continue;
        };
        if flags != 0 {
            continue; // rendezvous control, not application data
        }
        let Some((seq, ct)) = unframe(&body) else {
            continue;
        };
        if !counters.accept_recv(seq) {
            // A repeat or a reorder. Indistinguishable from an attacker
            // splicing an old frame back in, so it is dropped rather than
            // written to the application.
            eprintln!("[hs-relay] dropping a replayed or out-of-order frame");
            continue;
        }
        let Some(pt) = crate::hs_client::open_msg(&recv_key, seq, ct) else {
            // Authentication failure. Silent discard, per §0 — answering
            // would tell the sender which guess was close.
            continue;
        };
        if tcp_write.write_all(&pt).await.is_err() {
            break;
        }
    }

    cancel.notify_waiters();
    let _ = tcp_write.shutdown().await;
    let _ = uplink.await;
    Ok(())
}

/// Run a hidden service: register at `intro_addr`, then for each incoming

/// introduction join the client's rendezvous point and echo application data
/// back (an echo is the minimal service that proves both directions of the
/// end-to-end tunnel). Runs until `max_conns` introductions have been served.
pub async fn serve(
    dir_url: &str,
    intro_addr: SocketAddr,
    identity: HsIdentity,
) -> Result<(), String> {
    let svc = HiddenService::new(
        HiddenServiceConfig {
            domain: "live.zero".into(),
            local_port: 0,
            max_sessions: 64,
        },
        identity.clone(),
    );
    println!(
        "[hs-serve] service dh_pubkey={}",
        hex::encode(identity.dh_pubkey)
    );

    let intro = build_circuit_to(dir_url, intro_addr).await?;
    if !intro
        .send_v3_control(
            FLAG_INTRO,
            &IntroControl::Register {
                service_pubkey: identity.dh_pubkey,
                intro_auth_pubkey: [0u8; 32],
            }
            .encode(),
        )
        .await
    {
        return Err("register send failed".into());
    }
    // RegisterAck (best-effort confirmation).
    if let Some((f, b)) = intro.recv_v3_backward(RECV_TIMEOUT).await {
        if f & FLAG_INTRO != 0
            && matches!(
                IntroControl::decode(&b),
                Some(IntroControl::RegisterAck { .. })
            )
        {
            println!("[hs-serve] registered at intro point {intro_addr}");
        }
    }

    // Serve introductions until the process is killed (each spawns an echo
    // proxy task that must outlive a single introduction).
    loop {
        let Some((flags, body)) = intro.recv_v3_backward(Duration::from_secs(120)).await else {
            continue;
        };
        if flags & FLAG_INTRO == 0 {
            continue;
        }
        let Some(IntroControl::Introduce { payload, .. }) = IntroControl::decode(&body) else {
            continue;
        };
        let Some(dec) = svc.handle_introduce2(&payload).await else {
            eprintln!("[hs-serve] introduce decrypt/validate failed");
            continue;
        };
        let Ok(rp_addr) = dec.rp_addr.parse::<SocketAddr>() else {
            continue;
        };
        println!("[hs-serve] introduced; joining rendezvous {rp_addr}");
        let svc_eph_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
        let svc_eph_pk = x25519_dalek::PublicKey::from(&svc_eph_sk).to_bytes();
        let auth_tag =
            HiddenService::compute_rendezvous1_auth(&svc_eph_sk, &dec.client_eph_pk, &dec.cookie);
        let (k_cs, k_sc) = HiddenService::derive_session_keys_service(
            &identity.dh_secret,
            &svc_eph_sk,
            &dec.client_eph_pk,
            &dec.cookie,
        );
        let rp = match build_circuit_to(dir_url, rp_addr).await {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[hs-serve] rp circuit: {e}");
                continue;
            }
        };
        rp.send_v3_control(
            FLAG_RENDEZVOUS,
            &RendezvousControl::Join {
                cookie: dec.cookie.0,
                service_eph_pk: svc_eph_pk,
                auth_tag,
            }
            .encode(),
        )
        .await;
        // Echo application data end-to-end over the splice until idle.
        //
        // The reply used to be sealed under the **client's** message
        // nonce (`encrypt_sc(&k_sc, n, ...)` with `n` straight off the
        // wire). That let a client choose the nonce the service encrypts
        // under, so two frames carrying the same `n` produced two
        // messages under `(k_sc, n)` — and XChaCha20-Poly1305 under a
        // repeated nonce leaks the XOR of the plaintexts and the
        // Poly1305 key. Each direction now counts for itself, and the
        // receive side refuses anything not strictly newer.
        tokio::spawn(async move {
            let mut counters = crate::hs_client::StreamCounters::new();
            loop {
                let Some((flags, body)) = rp.recv_v3_backward(Duration::from_secs(30)).await else {
                    break;
                };
                if flags != 0 {
                    continue; // RV_JOINED and control cells
                }
                let Some((n, ct)) = unframe(&body) else {
                    continue;
                };
                if !counters.accept_recv(n) {
                    continue; // replay or reorder
                }
                let Some(req) = crate::hs_client::open_msg(&k_cs, n, ct) else {
                    continue;
                };
                let mut resp = b"echo:".to_vec();
                resp.extend_from_slice(&req);
                let Some(seq) = counters.next_send() else {
                    break;
                };
                if let Some(ct) = crate::hs_client::seal_msg(&k_sc, seq, &resp) {
                    rp.send_v3_control(0, &frame(seq, &ct)).await;
                }
            }
        });
    }
}

/// Connect to a hidden service: establish a rendezvous point at `rp_addr`,
/// introduce via `intro_addr` to `service_dh_pubkey`, then send `request`
/// end-to-end and return the response.
pub async fn connect(
    dir_url: &str,
    intro_addr: SocketAddr,
    rp_addr: SocketAddr,
    service_dh_pubkey: [u8; 32],
    request: &[u8],
) -> Result<Vec<u8>, String> {
    let (rp, session) =
        establish_rendezvous(dir_url, intro_addr, rp_addr, service_dh_pubkey).await?;
    println!(
        "[hs-connect] rendezvous established; sending {} bytes",
        request.len()
    );

    let mut counters = crate::hs_client::StreamCounters::new();
    let seq = counters.next_send().ok_or("nonce space exhausted")?;
    let ct = crate::hs_client::seal_msg(&session.k_cs, seq, request).ok_or("seal request")?;
    rp.send_v3_control(0, &frame(seq, &ct)).await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        if tokio::time::Instant::now() >= deadline {
            return Err("timed out waiting for response".into());
        }
        let Some((flags, body)) = rp.recv_v3_backward(RECV_TIMEOUT).await else {
            continue;
        };
        if flags != 0 {
            continue;
        }
        let Some((n, resp_ct)) = unframe(&body) else {
            continue;
        };
        if !counters.accept_recv(n) {
            continue;
        }
        if let Some(pt) = crate::hs_client::open_msg(&session.k_sc, n, resp_ct) {
            return Ok(pt);
        }
    }
}

/// Connect to a hidden service and relay `tcp` over the rendezvous splice
/// in **both** directions until either end closes.
///
/// This is what a SOCKS5 tunnel needs and what [`connect`] cannot be:
/// `connect` sends one message and returns one reply, which carries a
/// plain `GET` with `Connection: close` and silently breaks anything
/// needing both directions open — TLS above all.
pub async fn connect_stream(
    dir_url: &str,
    intro_addr: SocketAddr,
    rp_addr: SocketAddr,
    service_dh_pubkey: [u8; 32],
    tcp: tokio::net::TcpStream,
) -> Result<(), String> {
    let (rp, session) =
        establish_rendezvous(dir_url, intro_addr, rp_addr, service_dh_pubkey).await?;
    println!("[hs-connect] rendezvous established; relaying the stream");
    relay_stream(rp, tcp, session.k_cs, session.k_sc).await
}

/// Establish a rendezvous point, introduce to the service through
/// `intro_addr`, and return the joined circuit plus the end-to-end
/// session keys.
pub(crate) async fn establish_rendezvous(
    dir_url: &str,
    intro_addr: SocketAddr,
    rp_addr: SocketAddr,
    service_dh_pubkey: [u8; 32],
) -> Result<(std::sync::Arc<CircuitCore>, crate::hs_client::HsSession), String> {
    let rp = build_circuit_to(dir_url, rp_addr).await?;
    let cookie = RendezvousCookie::generate();
    rp.send_v3_control(
        FLAG_RENDEZVOUS,
        &RendezvousControl::Establish { cookie: cookie.0 }.encode(),
    )
    .await;
    // RV_ESTABLISHED (best-effort).
    let _ = rp.recv_v3_backward(RECV_TIMEOUT).await;

    let (client_eph_sk, _pk, payload) = crate::hs_client::build_introduce2_payload(
        &rp_addr.to_string(),
        &[0u8; 32],
        &cookie,
        &service_dh_pubkey,
    )
    .ok_or("build introduce payload")?;

    let intro = build_circuit_to(dir_url, intro_addr).await?;
    intro
        .send_v3_control(
            FLAG_INTRO,
            &IntroControl::Introduce {
                service_pubkey: service_dh_pubkey,
                payload,
            }
            .encode(),
        )
        .await;

    // Wait for RV_DELIVER on the rendezvous circuit.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let session = loop {
        if tokio::time::Instant::now() >= deadline {
            return Err("timed out waiting for RV_DELIVER".into());
        }
        let Some((flags, body)) = rp.recv_v3_backward(RECV_TIMEOUT).await else {
            continue;
        };
        if flags & FLAG_RENDEZVOUS == 0 {
            continue;
        }
        if let Some(RendezvousControl::Deliver {
            service_eph_pk,
            auth_tag,
        }) = RendezvousControl::decode(&body)
        {
            break crate::hs_client::verify_rendezvous2_and_derive_keys(
                &client_eph_sk,
                &service_dh_pubkey,
                &service_eph_pk,
                &auth_tag,
                &cookie,
            )
            .ok_or("RV_DELIVER auth tag verification failed")?;
        }
    };
    Ok((std::sync::Arc::new(rp), session))
}
