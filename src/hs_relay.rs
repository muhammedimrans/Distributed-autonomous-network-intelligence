//! Hidden-service relay dispatch: HsNodeState, dispatch_hs_message,
//! and handle_relay_payload.
use crate::{
    crypto::SessionKeys,
    packet::{HsMessage, RelayCell, RelayPayload},
    privacy::MixPolicy,
};
use crate::circuit::ReplyRoute;
use crate::mix_local::{flush_mix_queue, QueueEntry};
use crate::reply::{forward, send_reply};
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
            eprintln!(
                "[{}] [hs] IntroduceRegister service={} circuit={}",
                bind,
                hex::encode(&service_pubkey[..4]),
                cid
            );
        }
        HsMessage::Introduce1 {
            service_pubkey,
            encrypted_payload,
        } => {
            match hs
                .intro_registry
                .prepare_forward(&service_pubkey, cid, &encrypted_payload)
            {
                Ok((seq, _svc_addr, svc_cid, auth_tag)) => {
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
                        eprintln!(
                            "[{}] [hs] Introduce1 → INTRODUCE2 via circuit cid={}",
                            bind, svc_cid
                        );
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
                    eprintln!(
                        "[{}] [hs] RendezvousEstablish cookie={}",
                        bind,
                        hex::encode(&cookie.0[..4])
                    );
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
                    eprintln!(
                        "[{}] [hs] Rendezvous1 spliced cookie={}",
                        bind,
                        hex::encode(&cookie.0[..4])
                    );
                }
                Err(e) => {
                    eprintln!("[{}] [hs] Rendezvous1 rejected: {}", bind, e);
                }
            }
        }
        HsMessage::Introduce2 { sequence, .. } => {
            // Should not arrive at a relay — only at the service endpoint.
            eprintln!(
                "[{}] [hs] unexpected Introduce2 seq={} from {} — dropped",
                bind, sequence, from
            );
        }
        HsMessage::Rendezvous2 { .. } => {
            eprintln!(
                "[{}] [hs] Rendezvous2 from {} (client-side, relay drops)",
                bind, from
            );
        }
        HsMessage::RendezvousJoined { cookie } => {
            eprintln!(
                "[{}] [hs] RendezvousJoined cookie={} from {}",
                bind,
                hex::encode(&cookie.0[..4]),
                from
            );
        }
        HsMessage::IntroduceRegisterAck { service_pubkey } => {
            eprintln!(
                "[{}] [hs] IntroduceRegisterAck service={} (relay drops)",
                bind,
                hex::encode(&service_pubkey[..4])
            );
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
                Err(e) => {
                    eprintln!("[{}] Bad next_hop '{}': {}", bind, next_hop, e);
                    return None;
                }
            };
            println!("[{}] ▶  Forward cid={} → {}", bind, cid, dest);

            // Record the reverse route NOW — before the packet enters the mix queue.
            // The mix queue flushes via send_to directly, so any sphinx_routes insert
            // that happens after forward() returns would be too late if the queue
            // flushes before the caller's dest_opt check executes.
            eprintln!(
                "[{}] [DIAG] sphinx_routes.insert (hop): dest={} upstream={}",
                bind, dest, upstream
            );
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
            if let Some(other_cr) = hs_state.rendezvous_table.get_other_circuit(cid) {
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
                    eprintln!(
                        "[{}] ✉  EXIT relay — extracted return_addr={} from payload prefix",
                        bind, addr
                    );
                    (addr, &payload[n..])
                } else {
                    (upstream, &payload[..])
                };

            // Derive the reply authentication key from the circuit session.
            // Verifiable by the client because it holds the same circuit_key.
            let relay_reply_key = crate::sphinx::derive_relay_reply_key(&session.circuit_key);

            let is_icmp_echo = crate::ip_pkt::is_icmp_echo_request(ip_pkt);

            if is_icmp_echo {
                // Always relay reply back to upstream (the node that forwarded to us),
                // not directly to reply_dest extracted from the 6-byte prefix.
                // reply_dest is unreachable for L1/L2 (STUN skipped, symmetric NAT),
                // and sphinx_routes on upstream will route the reply back to the client.
                eprintln!(
                    "[{}][EXIT_REPLY] ICMP echo → building MSG_SPHINX_REPLY \
                     relay_reply_key={:02x}{:02x}{:02x}{:02x}… upstream={} cid={:#010x}",
                    bind,
                    relay_reply_key[0], relay_reply_key[1],
                    relay_reply_key[2], relay_reply_key[3],
                    upstream, cid
                );
                println!(
                    "[{}] ✉  EXIT — ICMP Echo {} bytes → relaying reply via upstream {}",
                    bind,
                    ip_pkt.len(),
                    upstream
                );
                if let Some(reply_pkt) = crate::ip_pkt::build_icmp_echo_reply(ip_pkt) {
                    let body = crate::packet::pad_to_cell(&reply_pkt);
                    let mac = crate::sphinx::compute_reply_mac(&relay_reply_key, &body);
                    let mut out = vec![crate::packet::MSG_SPHINX_REPLY];
                    out.extend_from_slice(&body);
                    out.extend_from_slice(&mac);
                    let _ = socket.send_to(&out, upstream).await;
                } else {
                }
            } else if crate::ip_pkt::is_ip_packet(ip_pkt) {
                let protocol = crate::ip_pkt::ip_protocol(ip_pkt);
                if protocol == 6 || protocol == 17 {
                    // TCP or UDP — forward to real internet destination
                    println!(
                        "[{}] ✉  EXIT — {} bytes {} → forwarding",
                        bind,
                        ip_pkt.len(),
                        if protocol == 6 { "TCP" } else { "UDP" }
                    );
                    let _ = forwarder
                        .forward_packet(
                            ip_pkt,
                            reply_dest,
                            cid,
                            fwd_reply_tx.clone(),
                            relay_reply_key,
                        )
                        .await;
                } else {
                    println!(
                        "[{}] ✉  EXIT — {} bytes IPv4 proto={} (unsupported)",
                        bind,
                        ip_pkt.len(),
                        protocol
                    );
                }
            } else {
                let text = String::from_utf8_lossy(ip_pkt);
                println!(
                    "[{}] ✉  EXIT — {} bytes (non-IPv4): {:?}",
                    bind,
                    ip_pkt.len(),
                    text
                );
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
            eprintln!("[{}] Bad RelayPayload ({} bytes)", bind, relay_bytes.len());
            None
        }
    }
}


