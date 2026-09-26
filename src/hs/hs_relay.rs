//! Hidden-service relay dispatch: HsNodeState, dispatch_hs_message,
//! and handle_relay_payload.
use crate::circuit::ReplyRoute;
use crate::mix_local::QueueEntry;
use crate::reply::{forward, send_reply};
use crate::{
    crypto::SessionKeys,
    packet::{HsMessage, RelayCell, RelayPayload},
    privacy::MixPolicy,
};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;

// ---------------------------------------------------------------------------
// Shared hidden-service node state (B3: HsMessage runtime wiring)
// ---------------------------------------------------------------------------

/// Hidden-service registries shared across a node's main loop.
/// Passed through the call stack to `handle_relay_payload` so that
/// INTRODUCE1/2, RendezvousEstablish/1/2, and IntroduceRegister messages
/// can be dispatched to their respective handlers without dead-code paths.
pub struct HsNodeState {
    pub intro_registry: Arc<crate::intro_point::IntroRegistry>,
    pub rendezvous_table: Arc<crate::rendezvous::RendezvousTable>,
}

impl HsNodeState {
    pub fn new() -> Self {
        Self {
            intro_registry: Arc::new(crate::intro_point::IntroRegistry::new()),
            rendezvous_table: Arc::new(crate::rendezvous::RendezvousTable::new()),
        }
    }
}

// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// HsMessage dispatcher (B3)
// ---------------------------------------------------------------------------

/// Dispatch a decoded HsMessage to the appropriate hidden-service handler.
///
/// Receive paths:
///   INTRODUCE_REGISTER    → IntroRegistry::register()
///   INTRODUCE1            → IntroRegistry::prepare_forward() → send INTRODUCE2 via circuit
///   RENDEZVOUS_ESTABLISH  → RendezvousTable::establish()
///   RENDEZVOUS1           → RendezvousTable::join() → send RENDEZVOUS2 via circuit
///   RENDEZVOUS2 / others  → logged (handled client-side)
pub(crate) async fn dispatch_hs_message(
    bind: &str,
    msg: HsMessage,
    cid: u32,
    from: SocketAddr,
    hs: &HsNodeState,
    socket: &UdpSocket,
    session: &crate::crypto::SessionKeys,
) {
    match msg {
        HsMessage::IntroduceRegister {
            service_pubkey,
            intro_auth_pubkey,
        } => {
            hs.intro_registry.register(
                service_pubkey,
                intro_auth_pubkey,
                from,
                cid,
                session.circuit_key,
            );
            // Security hardening: this arm formerly logged the circuit ID and a
            // service-pubkey prefix in one eprintln! record — a `circuit IDs`
            // violation per CLAUDE.md's forbidden-telemetry list. Replaced with
            // a bare, argument-free counter (see `obs::event_hs_intro_register`,
            // same pattern as the SEC-DOWNGRADE-02 fixes elsewhere in obs.rs).
            crate::obs::event_hs_intro_register();
        }
        HsMessage::Introduce1 {
            service_pubkey,
            encrypted_payload,
        } => {
            match hs
                .intro_registry
                .prepare_forward(&service_pubkey, cid, &encrypted_payload)
            {
                Ok((seq, _svc_addr, _svc_cid, auth_tag)) => {
                    if let Some((circuit_key, upstream, stored_cid)) =
                        hs.intro_registry.get_circuit_info(&service_pubkey)
                    {
                        let introduce2 = HsMessage::Introduce2 {
                            encrypted_payload,
                            intro_auth_tag: auth_tag,
                            sequence: seq,
                        };
                        let msg_bytes = introduce2.to_bytes();
                        let _ = crate::hs_circuit::HsSphinxCircuit::send_hs_reply_to(
                            socket,
                            &circuit_key,
                            stored_cid,
                            upstream,
                            &msg_bytes,
                        )
                        .await;
                        eprintln!("[{}] [hs] Introduce1 → INTRODUCE2", bind);
                    } else {
                        eprintln!("[{}] [hs] Introduce1: no circuit info for service", bind);
                    }
                }
                Err(e) => {
                    eprintln!("[{}] [hs] Introduce1 rejected: {}", bind, e);
                }
            }
        }
        HsMessage::RendezvousEstablish { cookie } => {
            let cr = crate::rendezvous::CircuitRef {
                addr: from,
                circuit_id: cid,
                circuit_key: session.circuit_key,
            };
            match hs.rendezvous_table.establish(cookie, cr) {
                Ok(()) => {
                    eprintln!("[{}] [hs] RendezvousEstablish", bind);
                }
                Err(e) => {
                    eprintln!("[{}] [hs] RendezvousEstablish rejected: {}", bind, e);
                }
            }
        }
        HsMessage::Rendezvous1 {
            cookie,
            service_eph_pk,
            auth_tag,
        } => {
            let svc_cr = crate::rendezvous::CircuitRef {
                addr: from,
                circuit_id: cid,
                circuit_key: session.circuit_key,
            };
            match hs.rendezvous_table.join(&cookie, svc_cr) {
                Ok(client_cr) => {
                    let rendezvous2 = HsMessage::Rendezvous2 {
                        service_eph_pk,
                        auth_tag,
                    };
                    let r2_bytes = rendezvous2.to_bytes();
                    // Send RENDEZVOUS2 to client via their circuit
                    let _ = crate::hs_circuit::HsSphinxCircuit::send_hs_reply_to(
                        socket,
                        &client_cr.circuit_key,
                        client_cr.circuit_id,
                        client_cr.addr,
                        &r2_bytes,
                    )
                    .await;
                    // Send RENDEZVOUS_JOINED to service
                    let joined = HsMessage::RendezvousJoined { cookie };
                    let j_bytes = joined.to_bytes();
                    let _ = crate::hs_circuit::HsSphinxCircuit::send_hs_reply_to(
                        socket,
                        &session.circuit_key,
                        cid,
                        from,
                        &j_bytes,
                    )
                    .await;
                    eprintln!("[{}] [hs] Rendezvous1 spliced", bind);
                }
                Err(e) => {
                    eprintln!("[{}] [hs] Rendezvous1 rejected: {}", bind, e);
                }
            }
        }
        HsMessage::Introduce2 { .. } => {
            // Should not arrive at a relay — only at the service endpoint.
            crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
        }
        HsMessage::Rendezvous2 { .. } => {
            // Client-side message misdirected to a relay — relay drops it.
            crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
        }
        HsMessage::RendezvousJoined { .. } => {
            eprintln!("[{}] [hs] RendezvousJoined", bind);
        }
        HsMessage::IntroduceRegisterAck { .. } => {
            eprintln!("[{}] [hs] IntroduceRegisterAck (relay drops)", bind);
        }
    }
}

// Handle decoded RelayPayload
// ---------------------------------------------------------------------------

pub(crate) async fn handle_relay_payload(
    bind: &str,
    socket: &UdpSocket,
    mix_queue: &mut VecDeque<QueueEntry>,
    policy: &MixPolicy,
    cid: u32,
    relay_bytes: &[u8],
    session: &SessionKeys,
    upstream: SocketAddr,
    forwarder: &crate::forwarder::ExitForwarder,
    exit_policy: &crate::forwarder::ExitPolicy,
    fwd_reply_tx: &tokio::sync::mpsc::Sender<(u32, Vec<u8>, std::net::SocketAddr)>,
    morph: bool,
    sphinx_routes: &mut HashMap<SocketAddr, ReplyRoute>,
    hs_state: &HsNodeState,
) -> Option<SocketAddr> {
    let deserialized = RelayPayload::deserialize(relay_bytes);
    match deserialized {
        Some(RelayPayload::Hop {
            next_hop,
            inner_onion,
        }) => {
            let dest: SocketAddr = match next_hop.parse() {
                Ok(a) => a,
                Err(_e) => {
                    crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
                    return None;
                }
            };
            crate::obs::event_forward_relay();

            // Record the reverse route NOW — before the packet enters the mix queue.
            // The mix queue flushes via send_to directly, so any sphinx_routes insert
            // that happens after forward() returns would be too late if the queue
            // flushes before the caller's dest_opt check executes.
            crate::obs::event_route_installed();
            sphinx_routes.insert(
                dest,
                ReplyRoute {
                    upstream,
                    k_reply: [0u8; 32],
                },
            );

            let fwd = RelayCell {
                circuit_id: cid,
                blob: inner_onion,
            }
            .serialize();
            forward(socket, mix_queue, policy, fwd, dest, bind, morph).await;
            Some(dest)
        }

        Some(RelayPayload::Ping { seq, sent_ms }) => {
            // Echo back a Pong so client can measure RTT
            let pong = RelayPayload::Pong { seq, sent_ms }.serialize();
            send_reply(
                socket, mix_queue, policy, session, cid, &pong, upstream, bind, morph,
            )
            .await;
            None
        }

        Some(RelayPayload::Pong { .. }) => {
            // Pong arriving at a relay node — shouldn't happen, ignore
            None
        }

        Some(RelayPayload::Data(raw)) => {
            // ── Spliced rendezvous circuit forwarding ─────────────────────────────────
            // If this circuit_id is one side of a spliced rendezvous pair, forward the
            // raw Data bytes to the other circuit. The RP is opaque to the content.
            //
            // Security hardening (Master Phase, Part 2): the lookup now also checks
            // this exact payload against the matched entry's own bounded replay
            // window (see `rendezvous::SPLICE_REPLAY_WINDOW_CAPACITY`'s doc comment
            // for why a content-hash dedup cache is the correct, wire-format-safe
            // mechanism here). A replay is discarded, not forwarded.
            match hs_state.rendezvous_table.check_splice_and_replay(cid, &raw) {
                crate::rendezvous::SpliceForward::Forward(other_cr) => {
                    use crate::packet::RelayCell;
                    let blob = crate::crypto::onion_encrypt(&other_cr.circuit_key, &raw, None);
                    let out = RelayCell {
                        circuit_id: other_cr.circuit_id,
                        blob,
                    }
                    .serialize();
                    let _ = socket.send_to(&out, other_cr.addr).await;
                    return None;
                }
                crate::rendezvous::SpliceForward::Replay => {
                    crate::obs::event_discard(crate::obs::DiscardReason::Replay);
                    return None;
                }
                crate::rendezvous::SpliceForward::NotSpliced => {}
            }
            // Exit node — unpad the cell and inspect the payload.
            let payload = crate::packet::unpad_cell(&raw).unwrap_or(raw);

            // B3: HsMessage dispatch — check first byte for HS discriminator.
            // HS bytes 0x40-0x47 are outside the unicast IPv4 first-octet range (1-223),
            // so they cannot collide with real IP packets.
            if let Some(hs_msg) = HsMessage::from_bytes(&payload) {
                dispatch_hs_message(bind, hs_msg, cid, upstream, hs_state, socket, session).await;
                return None;
            }

            let (reply_dest, ip_pkt): (std::net::SocketAddr, &[u8]) =
                if let Some((addr, n)) = crate::ip_pkt::decode_return_prefix(&payload) {
                    (addr, &payload[n..])
                } else {
                    (upstream, &payload[..])
                };

            // Derive the reply authentication key from the circuit session.
            // Verifiable by the client because it holds the same circuit_key.
            let relay_reply_key = crate::hs_crypto::derive_relay_reply_key(&session.circuit_key);

            let is_icmp_echo = crate::ip_pkt::is_icmp_echo_request(ip_pkt);

            if is_icmp_echo {
                // Always relay reply back to upstream (the node that forwarded to us),
                // not directly to reply_dest extracted from the 6-byte prefix.
                // reply_dest is unreachable for L1/L2 (STUN skipped, symmetric NAT),
                // and sphinx_routes on upstream will route the reply back to the client.
                if let Some(reply_pkt) = crate::ip_pkt::build_icmp_echo_reply(ip_pkt) {
                    let body = crate::packet::pad_to_cell(&reply_pkt);
                    let mac = crate::hs_crypto::compute_reply_mac(&relay_reply_key, &body);
                    let mut out = vec![crate::packet::MSG_SPHINX_REPLY];
                    out.extend_from_slice(&body);
                    out.extend_from_slice(&mac);
                    let _ = socket.send_to(&out, upstream).await;
                    crate::obs::event_exit_forward(crate::obs::ExitTrafficKind::Icmp);
                } else {
                    crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
                }
            } else if crate::ip_pkt::is_ip_packet(ip_pkt) {
                let protocol = crate::ip_pkt::ip_protocol(ip_pkt);
                if protocol == 6 || protocol == 17 {
                    // TCP or UDP — forward to real internet destination
                    let _ = forwarder
                        .forward_packet(
                            ip_pkt,
                            reply_dest,
                            cid,
                            fwd_reply_tx.clone(),
                            relay_reply_key,
                            exit_policy,
                        )
                        .await;
                    crate::obs::event_exit_forward(if protocol == 6 {
                        crate::obs::ExitTrafficKind::Tcp
                    } else {
                        crate::obs::ExitTrafficKind::Udp
                    });
                } else {
                    crate::obs::event_exit_forward(crate::obs::ExitTrafficKind::Other);
                }
            } else {
                crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
            }
            None
        }

        Some(RelayPayload::Cover) => {
            // Cover packet — silently drop at exit
            None
        }

        Some(RelayPayload::Loop) => {
            // Loop traffic packet — silently drop at exit.
            // These packets traversed the full mixnet like real user flows
            // but carry no user data. Their purpose is to create fake flows
            // that a global passive adversary cannot distinguish from real ones.
            None
        }

        None => {
            crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Tests: dispatch_hs_message / handle_relay_payload
// ---------------------------------------------------------------------------
//
// Exercises the dispatch/wiring layer in this file with real UDP sockets and
// real onion encryption — not mocks. The registries these dispatch functions
// call into (`IntroRegistry`, `RendezvousTable`) already have their own unit
// tests in `intro_point.rs`/`rendezvous.rs` covering rate limits, sequence
// numbers, and table bounds directly; these tests instead cover what only
// exists here: that a decoded `HsMessage`/`RelayPayload` reaches the right
// handler, that a success reply is real, correctly-addressed, and decryptable
// wire bytes, and that every rejection path fails closed (sends nothing)
// rather than crashing or silently misrouting.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{decrypt_cell, onion_decrypt};
    use crate::packet::Cell;
    use crate::rendezvous::{CircuitRef, RENDEZVOUS_ESTABLISH_RATE};
    use crate::zero_dns::RendezvousCookie;
    use std::net::Ipv4Addr;
    use std::time::Duration;

    async fn bind() -> UdpSocket {
        UdpSocket::bind("127.0.0.1:0").await.unwrap()
    }

    fn test_session(key_byte: u8) -> SessionKeys {
        SessionKeys {
            transport_send: [key_byte; 32],
            transport_recv: [key_byte.wrapping_add(1); 32],
            circuit_key: [key_byte.wrapping_add(2); 32],
        }
    }

    /// Mixing disabled so `forward()`/`send_reply()` send immediately
    /// instead of queuing behind a Poisson delay — these tests assert on
    /// real socket receipt within a short timeout.
    fn test_policy() -> MixPolicy {
        MixPolicy {
            mixing_enabled: false,
            max_delay: Duration::ZERO,
            batch_min: 1,
            lambda_ms: 0.0,
            constant_cover: false,
            cover_interval_ms: 0,
        }
    }

    async fn expect_none_within(socket: &UdpSocket, why: &str) {
        let mut buf = [0u8; 64];
        let res =
            tokio::time::timeout(Duration::from_millis(200), socket.recv_from(&mut buf)).await;
        assert!(res.is_err(), "{why}");
    }

    // ── dispatch_hs_message ──────────────────────────────────────────────

    #[tokio::test]
    async fn introduce_register_stores_the_service() {
        let hs = HsNodeState::new();
        let relay_socket = bind().await;
        let service_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let session = test_session(0x10);
        let service_pubkey = [0xAAu8; 32];

        assert!(!hs.intro_registry.is_registered(&service_pubkey));
        dispatch_hs_message(
            "test",
            HsMessage::IntroduceRegister {
                service_pubkey,
                intro_auth_pubkey: [0xBBu8; 32],
            },
            123,
            service_addr,
            &hs,
            &relay_socket,
            &session,
        )
        .await;
        assert!(hs.intro_registry.is_registered(&service_pubkey));
        let (circuit_key, upstream, cid) =
            hs.intro_registry.get_circuit_info(&service_pubkey).unwrap();
        assert_eq!(circuit_key, session.circuit_key);
        assert_eq!(upstream, service_addr);
        assert_eq!(cid, 123);
    }

    #[tokio::test]
    async fn introduce1_unknown_service_is_rejected_and_sends_nothing() {
        let hs = HsNodeState::new();
        let relay_socket = bind().await;
        let observer_socket = bind().await;
        let session = test_session(0x20);

        dispatch_hs_message(
            "test",
            HsMessage::Introduce1 {
                service_pubkey: [0x99u8; 32],
                encrypted_payload: vec![1, 2, 3],
            },
            1,
            observer_socket.local_addr().unwrap(),
            &hs,
            &relay_socket,
            &session,
        )
        .await;

        expect_none_within(
            &observer_socket,
            "no reply must be sent for an unregistered service (fail-closed)",
        )
        .await;
    }

    #[tokio::test]
    async fn introduce1_success_forwards_a_real_introduce2_to_the_registered_service() {
        let hs = HsNodeState::new();
        let relay_socket = bind().await;
        let service_socket = bind().await;
        let service_addr = service_socket.local_addr().unwrap();

        let service_pubkey = [0x11u8; 32];
        let service_session = test_session(0x30);
        let service_cid = 555u32;
        dispatch_hs_message(
            "test",
            HsMessage::IntroduceRegister {
                service_pubkey,
                intro_auth_pubkey: [0x22u8; 32],
            },
            service_cid,
            service_addr,
            &hs,
            &relay_socket,
            &service_session,
        )
        .await;

        let encrypted_payload = vec![0xEEu8; 40];
        let client_session = test_session(0x40); // irrelevant to routing for Introduce1
        dispatch_hs_message(
            "test",
            HsMessage::Introduce1 {
                service_pubkey,
                encrypted_payload: encrypted_payload.clone(),
            },
            999,
            "127.0.0.1:2".parse().unwrap(),
            &hs,
            &relay_socket,
            &client_session,
        )
        .await;

        let mut buf = [0u8; 4096];
        let (n, _) =
            tokio::time::timeout(Duration::from_secs(2), service_socket.recv_from(&mut buf))
                .await
                .expect("INTRODUCE2 must arrive")
                .unwrap();
        let cell = RelayCell::deserialize(&buf[..n]).unwrap();
        assert_eq!(cell.circuit_id, service_cid);
        let plaintext = onion_decrypt(&service_session.circuit_key, &cell.blob).unwrap();
        match HsMessage::from_bytes(&plaintext).unwrap() {
            HsMessage::Introduce2 {
                encrypted_payload: got,
                sequence,
                ..
            } => {
                assert_eq!(got, encrypted_payload);
                assert_eq!(sequence, 0);
            }
            other => panic!("expected Introduce2, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn rendezvous_establish_rate_limit_fails_closed() {
        let hs = HsNodeState::new();
        let relay_socket = bind().await;
        let client_addr: SocketAddr = "127.0.0.1:3".parse().unwrap();
        let session = test_session(0x50);
        let cid = 42u32;

        for _ in 0..RENDEZVOUS_ESTABLISH_RATE {
            let cookie = RendezvousCookie::generate();
            dispatch_hs_message(
                "test",
                HsMessage::RendezvousEstablish { cookie },
                cid,
                client_addr,
                &hs,
                &relay_socket,
                &session,
            )
            .await;
        }
        let before = hs.rendezvous_table.len();

        let extra_cookie = RendezvousCookie::generate();
        dispatch_hs_message(
            "test",
            HsMessage::RendezvousEstablish {
                cookie: extra_cookie,
            },
            cid,
            client_addr,
            &hs,
            &relay_socket,
            &session,
        )
        .await;

        assert_eq!(
            hs.rendezvous_table.len(),
            before,
            "rate-limited establish must not add a new entry"
        );
        assert!(hs
            .rendezvous_table
            .get_client_circuit(&extra_cookie)
            .is_none());
    }

    #[tokio::test]
    async fn rendezvous1_unknown_cookie_sends_nothing() {
        let hs = HsNodeState::new();
        let relay_socket = bind().await;
        let observer_socket = bind().await;
        let session = test_session(0x60);

        dispatch_hs_message(
            "test",
            HsMessage::Rendezvous1 {
                cookie: RendezvousCookie::generate(), // never established
                service_eph_pk: [1u8; 32],
                auth_tag: [2u8; 32],
            },
            7,
            observer_socket.local_addr().unwrap(),
            &hs,
            &relay_socket,
            &session,
        )
        .await;

        expect_none_within(
            &observer_socket,
            "an unknown cookie must fail closed with no reply",
        )
        .await;
    }

    #[tokio::test]
    async fn rendezvous1_success_notifies_client_and_service() {
        let hs = HsNodeState::new();
        let relay_socket = bind().await;
        let client_socket = bind().await;
        let service_socket = bind().await;
        let client_addr = client_socket.local_addr().unwrap();
        let service_addr = service_socket.local_addr().unwrap();

        let client_session = test_session(0x70);
        let cookie = RendezvousCookie::generate();
        let client_cid = 11u32;
        dispatch_hs_message(
            "test",
            HsMessage::RendezvousEstablish { cookie },
            client_cid,
            client_addr,
            &hs,
            &relay_socket,
            &client_session,
        )
        .await;

        let service_session = test_session(0x80);
        let service_cid = 22u32;
        let service_eph_pk = [0xABu8; 32];
        let auth_tag = [0xCDu8; 32];
        dispatch_hs_message(
            "test",
            HsMessage::Rendezvous1 {
                cookie,
                service_eph_pk,
                auth_tag,
            },
            service_cid,
            service_addr,
            &hs,
            &relay_socket,
            &service_session,
        )
        .await;

        let mut buf = [0u8; 4096];
        let (n, _) =
            tokio::time::timeout(Duration::from_secs(2), client_socket.recv_from(&mut buf))
                .await
                .expect("RENDEZVOUS2 must arrive")
                .unwrap();
        let cell = RelayCell::deserialize(&buf[..n]).unwrap();
        assert_eq!(cell.circuit_id, client_cid);
        let pt = onion_decrypt(&client_session.circuit_key, &cell.blob).unwrap();
        match HsMessage::from_bytes(&pt).unwrap() {
            HsMessage::Rendezvous2 {
                service_eph_pk: got_pk,
                auth_tag: got_tag,
            } => {
                assert_eq!(got_pk, service_eph_pk);
                assert_eq!(got_tag, auth_tag);
            }
            other => panic!("expected Rendezvous2, got {other:?}"),
        }

        let (n2, _) =
            tokio::time::timeout(Duration::from_secs(2), service_socket.recv_from(&mut buf))
                .await
                .expect("RENDEZVOUS_JOINED must arrive")
                .unwrap();
        let cell2 = RelayCell::deserialize(&buf[..n2]).unwrap();
        assert_eq!(cell2.circuit_id, service_cid);
        let pt2 = onion_decrypt(&service_session.circuit_key, &cell2.blob).unwrap();
        match HsMessage::from_bytes(&pt2).unwrap() {
            HsMessage::RendezvousJoined { cookie: got_cookie } => {
                assert_eq!(got_cookie, cookie);
            }
            other => panic!("expected RendezvousJoined, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn rendezvous1_replay_after_join_is_rejected() {
        let hs = HsNodeState::new();
        let relay_socket = bind().await;
        let client_socket = bind().await;
        let service_socket = bind().await;
        let client_addr = client_socket.local_addr().unwrap();
        let service_addr = service_socket.local_addr().unwrap();

        let client_session = test_session(0x90);
        let cookie = RendezvousCookie::generate();
        dispatch_hs_message(
            "test",
            HsMessage::RendezvousEstablish { cookie },
            111,
            client_addr,
            &hs,
            &relay_socket,
            &client_session,
        )
        .await;

        let service_session = test_session(0xA0);
        let msg = HsMessage::Rendezvous1 {
            cookie,
            service_eph_pk: [3u8; 32],
            auth_tag: [4u8; 32],
        };
        dispatch_hs_message(
            "test",
            msg.clone(),
            222,
            service_addr,
            &hs,
            &relay_socket,
            &service_session,
        )
        .await;
        let mut buf = [0u8; 4096];
        tokio::time::timeout(Duration::from_secs(2), client_socket.recv_from(&mut buf))
            .await
            .expect("first join must notify the client")
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), service_socket.recv_from(&mut buf))
            .await
            .expect("first join must notify the service")
            .unwrap();

        // Same cookie again: `join()` returns Err("already consumed") —
        // dispatch must send nothing this time.
        dispatch_hs_message(
            "test",
            msg,
            222,
            service_addr,
            &hs,
            &relay_socket,
            &service_session,
        )
        .await;
        expect_none_within(
            &client_socket,
            "a replayed Rendezvous1 for an already-joined cookie must not produce a second RENDEZVOUS2",
        )
        .await;
    }

    #[tokio::test]
    async fn rendezvous1_for_a_swept_expired_cookie_fails_closed() {
        // `RendezvousState::TimedOut` (rendezvous.rs) is never actually
        // constructed anywhere in this codebase — `sweep_expired()` removes
        // a stale entry outright rather than marking it TimedOut, and
        // `RENDEZVOUS_WAIT_SECS` (60s) makes exercising the real clock
        // impractical for a unit test. What this test covers instead is the
        // same fail-closed path a genuinely-expired-then-swept cookie takes:
        // establish, then remove (exactly what `sweep_expired` does to a
        // stale entry), then confirm Rendezvous1 is rejected exactly like a
        // cookie that never existed — proving expiry-by-removal fails
        // closed, not open.
        let hs = HsNodeState::new();
        let relay_socket = bind().await;
        let client_socket = bind().await;
        let client_addr = client_socket.local_addr().unwrap();
        let session = test_session(0xB0);
        let cookie = RendezvousCookie::generate();

        hs.rendezvous_table
            .establish(
                cookie,
                CircuitRef {
                    addr: client_addr,
                    circuit_id: 1,
                    circuit_key: session.circuit_key,
                },
            )
            .unwrap();
        assert!(hs.rendezvous_table.get_client_circuit(&cookie).is_some());
        hs.rendezvous_table.remove(&cookie);

        dispatch_hs_message(
            "test",
            HsMessage::Rendezvous1 {
                cookie,
                service_eph_pk: [9u8; 32],
                auth_tag: [9u8; 32],
            },
            2,
            client_addr,
            &hs,
            &relay_socket,
            &session,
        )
        .await;

        expect_none_within(
            &client_socket,
            "an expired/swept cookie must fail closed with no reply, same as an unknown one",
        )
        .await;
    }

    #[tokio::test]
    async fn misdirected_client_only_messages_are_discarded_without_panic() {
        // Introduce2/Rendezvous2 should only ever arrive at the client, never
        // at a relay — this proves the discard arms run to completion (no
        // panic) rather than actually testing an observable side effect.
        let hs = HsNodeState::new();
        let relay_socket = bind().await;
        let session = test_session(0xC0);
        let from: SocketAddr = "127.0.0.1:4".parse().unwrap();

        dispatch_hs_message(
            "test",
            HsMessage::Introduce2 {
                encrypted_payload: vec![1],
                intro_auth_tag: [0u8; 32],
                sequence: 0,
            },
            1,
            from,
            &hs,
            &relay_socket,
            &session,
        )
        .await;
        dispatch_hs_message(
            "test",
            HsMessage::Rendezvous2 {
                service_eph_pk: [0u8; 32],
                auth_tag: [0u8; 32],
            },
            1,
            from,
            &hs,
            &relay_socket,
            &session,
        )
        .await;
    }

    // ── handle_relay_payload ─────────────────────────────────────────────

    struct Fixture {
        socket: UdpSocket,
        mix_queue: VecDeque<QueueEntry>,
        policy: MixPolicy,
        forwarder: crate::forwarder::ExitForwarder,
        exit_policy: crate::forwarder::ExitPolicy,
        fwd_reply_tx: tokio::sync::mpsc::Sender<(u32, Vec<u8>, SocketAddr)>,
        _fwd_reply_rx: tokio::sync::mpsc::Receiver<(u32, Vec<u8>, SocketAddr)>,
        sphinx_routes: HashMap<SocketAddr, ReplyRoute>,
        hs: HsNodeState,
    }

    async fn fixture() -> Fixture {
        let (fwd_reply_tx, _fwd_reply_rx) = tokio::sync::mpsc::channel(4);
        Fixture {
            socket: bind().await,
            mix_queue: VecDeque::new(),
            policy: test_policy(),
            forwarder: crate::forwarder::ExitForwarder::new(Ipv4Addr::new(127, 0, 0, 1)),
            exit_policy: crate::forwarder::ExitPolicy::default(),
            fwd_reply_tx,
            _fwd_reply_rx,
            sphinx_routes: HashMap::new(),
            hs: HsNodeState::new(),
        }
    }

    #[tokio::test]
    async fn malformed_relay_bytes_return_none() {
        let mut f = fixture().await;
        let session = test_session(0xD0);
        let upstream: SocketAddr = "127.0.0.1:5".parse().unwrap();

        for bad in [&b""[..], &[0xFFu8, 0xFF, 0xFF][..]] {
            let result = handle_relay_payload(
                "test",
                &f.socket,
                &mut f.mix_queue,
                &f.policy,
                1,
                bad,
                &session,
                upstream,
                &f.forwarder,
                &f.exit_policy,
                &f.fwd_reply_tx,
                false,
                &mut f.sphinx_routes,
                &f.hs,
            )
            .await;
            assert!(result.is_none(), "undecodable relay_bytes must return None");
        }
    }

    #[tokio::test]
    async fn hop_payload_forwards_to_next_hop_and_installs_reverse_route() {
        let mut f = fixture().await;
        let next_hop_socket = bind().await;
        let next_hop_addr = next_hop_socket.local_addr().unwrap();
        let session = test_session(0xE0);
        let upstream: SocketAddr = "127.0.0.1:6".parse().unwrap();
        let cid = 77u32;

        let inner_onion = vec![0xEEu8; 10];
        let relay_bytes = RelayPayload::Hop {
            next_hop: next_hop_addr.to_string(),
            inner_onion: inner_onion.clone(),
        }
        .serialize();

        let result = handle_relay_payload(
            "test",
            &f.socket,
            &mut f.mix_queue,
            &f.policy,
            cid,
            &relay_bytes,
            &session,
            upstream,
            &f.forwarder,
            &f.exit_policy,
            &f.fwd_reply_tx,
            false,
            &mut f.sphinx_routes,
            &f.hs,
        )
        .await;
        assert_eq!(result, Some(next_hop_addr));
        assert!(
            f.sphinx_routes.contains_key(&next_hop_addr),
            "reverse route must be installed before the hop is forwarded"
        );

        let mut buf = [0u8; 4096];
        let (n, _) =
            tokio::time::timeout(Duration::from_secs(2), next_hop_socket.recv_from(&mut buf))
                .await
                .expect("hop cell must arrive at next_hop")
                .unwrap();
        let cell = RelayCell::deserialize(&buf[..n]).unwrap();
        assert_eq!(cell.circuit_id, cid);
        assert_eq!(cell.blob, inner_onion);
    }

    #[tokio::test]
    async fn ping_payload_replies_with_a_real_pong() {
        let mut f = fixture().await;
        let upstream_socket = bind().await;
        let upstream = upstream_socket.local_addr().unwrap();
        let session = test_session(0xF0);
        let cid = 88u32;

        let relay_bytes = RelayPayload::Ping {
            seq: 4242,
            sent_ms: 99,
        }
        .serialize();
        let result = handle_relay_payload(
            "test",
            &f.socket,
            &mut f.mix_queue,
            &f.policy,
            cid,
            &relay_bytes,
            &session,
            upstream,
            &f.forwarder,
            &f.exit_policy,
            &f.fwd_reply_tx,
            false,
            &mut f.sphinx_routes,
            &f.hs,
        )
        .await;
        assert!(result.is_none());

        let mut buf = [0u8; 4096];
        let (n, _) =
            tokio::time::timeout(Duration::from_secs(2), upstream_socket.recv_from(&mut buf))
                .await
                .expect("pong must arrive")
                .unwrap();
        let outer = RelayCell::deserialize(&buf[..n]).unwrap();
        assert_eq!(outer.circuit_id, cid);
        let cell = Cell::deserialize(&outer.blob).unwrap();
        let onion = decrypt_cell(&session.transport_send, &cell).unwrap();
        let payload = onion_decrypt(&session.circuit_key, &onion).unwrap();
        match RelayPayload::deserialize(&payload).unwrap() {
            RelayPayload::Pong { seq, sent_ms } => {
                assert_eq!(seq, 4242);
                assert_eq!(sent_ms, 99);
            }
            _ => panic!("expected Pong"),
        }
    }

    #[tokio::test]
    async fn data_payload_with_hs_discriminator_dispatches_to_hs_layer() {
        let mut f = fixture().await;
        let session = test_session(0x01);
        let upstream: SocketAddr = "127.0.0.1:7".parse().unwrap();
        let cid = 5u32;

        let service_pubkey = [0x11u8; 32];
        let raw = HsMessage::IntroduceRegister {
            service_pubkey,
            intro_auth_pubkey: [0x22u8; 32],
        }
        .to_bytes();
        let relay_bytes = RelayPayload::Data(raw).serialize();

        let result = handle_relay_payload(
            "test",
            &f.socket,
            &mut f.mix_queue,
            &f.policy,
            cid,
            &relay_bytes,
            &session,
            upstream,
            &f.forwarder,
            &f.exit_policy,
            &f.fwd_reply_tx,
            false,
            &mut f.sphinx_routes,
            &f.hs,
        )
        .await;
        assert!(result.is_none());
        assert!(
            f.hs.intro_registry.is_registered(&service_pubkey),
            "an HS discriminator byte inside a Data payload must reach the HS \
             dispatch layer, not fall through to IP/exit handling"
        );
    }

    #[tokio::test]
    async fn data_payload_forwards_spliced_bytes_to_the_other_circuit() {
        let mut f = fixture().await;
        let other_socket = bind().await;
        let other_addr = other_socket.local_addr().unwrap();
        let session = test_session(0x02);
        let upstream: SocketAddr = "127.0.0.1:8".parse().unwrap();
        let this_cid = 100u32;
        let other_key = [0x55u8; 32];

        let cookie = RendezvousCookie::generate();
        let client_cr = CircuitRef {
            addr: upstream,
            circuit_id: this_cid,
            circuit_key: [0u8; 32],
        };
        f.hs.rendezvous_table.establish(cookie, client_cr).unwrap();
        let service_cr = CircuitRef {
            addr: other_addr,
            circuit_id: 200,
            circuit_key: other_key,
        };
        f.hs.rendezvous_table.join(&cookie, service_cr).unwrap();

        let raw = b"splice-me".to_vec();
        let relay_bytes = RelayPayload::Data(raw.clone()).serialize();
        let result = handle_relay_payload(
            "test",
            &f.socket,
            &mut f.mix_queue,
            &f.policy,
            this_cid,
            &relay_bytes,
            &session,
            upstream,
            &f.forwarder,
            &f.exit_policy,
            &f.fwd_reply_tx,
            false,
            &mut f.sphinx_routes,
            &f.hs,
        )
        .await;
        assert!(result.is_none());

        let mut buf = [0u8; 4096];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), other_socket.recv_from(&mut buf))
            .await
            .expect("spliced data must arrive at the other circuit")
            .unwrap();
        let cell = RelayCell::deserialize(&buf[..n]).unwrap();
        assert_eq!(cell.circuit_id, 200);
        let decrypted = onion_decrypt(&other_key, &cell.blob).unwrap();
        assert_eq!(decrypted, raw);
    }

    #[tokio::test]
    async fn data_payload_exact_replay_on_spliced_circuit_is_dropped() {
        let mut f = fixture().await;
        let other_socket = bind().await;
        let other_addr = other_socket.local_addr().unwrap();
        let session = test_session(0x03);
        let upstream: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let this_cid = 101u32;
        let other_key = [0x66u8; 32];

        let cookie = RendezvousCookie::generate();
        f.hs.rendezvous_table
            .establish(
                cookie,
                CircuitRef {
                    addr: upstream,
                    circuit_id: this_cid,
                    circuit_key: [0u8; 32],
                },
            )
            .unwrap();
        f.hs.rendezvous_table
            .join(
                &cookie,
                CircuitRef {
                    addr: other_addr,
                    circuit_id: 201,
                    circuit_key: other_key,
                },
            )
            .unwrap();

        let raw = b"replay-me".to_vec();
        let relay_bytes = RelayPayload::Data(raw).serialize();

        // First delivery: forwarded.
        handle_relay_payload(
            "test",
            &f.socket,
            &mut f.mix_queue,
            &f.policy,
            this_cid,
            &relay_bytes,
            &session,
            upstream,
            &f.forwarder,
            &f.exit_policy,
            &f.fwd_reply_tx,
            false,
            &mut f.sphinx_routes,
            &f.hs,
        )
        .await;
        let mut buf = [0u8; 4096];
        tokio::time::timeout(Duration::from_secs(2), other_socket.recv_from(&mut buf))
            .await
            .expect("first delivery must be forwarded")
            .unwrap();

        // Exact-duplicate delivery: must be dropped as a replay, not
        // forwarded a second time.
        let result = handle_relay_payload(
            "test",
            &f.socket,
            &mut f.mix_queue,
            &f.policy,
            this_cid,
            &relay_bytes,
            &session,
            upstream,
            &f.forwarder,
            &f.exit_policy,
            &f.fwd_reply_tx,
            false,
            &mut f.sphinx_routes,
            &f.hs,
        )
        .await;
        assert!(result.is_none());
        expect_none_within(
            &other_socket,
            "an exact-duplicate spliced payload must be treated as a replay and dropped, not forwarded a second time",
        )
        .await;
    }

    #[tokio::test]
    async fn data_payload_on_a_circuit_outside_any_splice_is_discarded_not_misrouted() {
        let mut f = fixture().await;
        let session = test_session(0x04);
        let upstream: SocketAddr = "127.0.0.1:10".parse().unwrap();
        let cid = 999u32; // never part of any established/joined splice

        // Not an HS message, not a well-formed IP packet, not ICMP — must be
        // discarded rather than panicking or being (mis)treated as spliced.
        let raw = vec![0x00u8, 0x01, 0x02, 0x03];
        let relay_bytes = RelayPayload::Data(raw).serialize();
        let result = handle_relay_payload(
            "test",
            &f.socket,
            &mut f.mix_queue,
            &f.policy,
            cid,
            &relay_bytes,
            &session,
            upstream,
            &f.forwarder,
            &f.exit_policy,
            &f.fwd_reply_tx,
            false,
            &mut f.sphinx_routes,
            &f.hs,
        )
        .await;
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn cover_and_loop_payloads_are_silently_dropped() {
        let mut f = fixture().await;
        let session = test_session(0x05);
        let upstream: SocketAddr = "127.0.0.1:11".parse().unwrap();

        for relay_bytes in [
            RelayPayload::Cover.serialize(),
            RelayPayload::Loop.serialize(),
        ] {
            let result = handle_relay_payload(
                "test",
                &f.socket,
                &mut f.mix_queue,
                &f.policy,
                1,
                &relay_bytes,
                &session,
                upstream,
                &f.forwarder,
                &f.exit_policy,
                &f.fwd_reply_tx,
                false,
                &mut f.sphinx_routes,
                &f.hs,
            )
            .await;
            assert!(result.is_none());
        }
    }
}
