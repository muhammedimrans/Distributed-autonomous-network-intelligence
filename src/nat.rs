//! NAT Traversal — STUN (RFC 5389) + UDP hole-punching + keepalive.
//!
//! External address discovery uses a proper STUN Binding Request/Response
//! exchange (stun.l.google.com:19302 by default).  Falls back to direct
//! connect (raw hole-punching) if STUN is unreachable.
//!
//! ADR 0006 Part A: when a consensus tip is held, each keepalive tick also
//! sends a 1320 B wire `0x04` KEEPALIVE cell advertising `(period, hash)`
//! on the same UDP path (in addition to legacy NAT `0x11`).
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

use crate::dirauth::{new_consensus_tip, ConsensusTip};

const KEEPALIVE_INTERVAL_SECS: u64 = 4;
const PUNCH_PACKETS: usize = 5;
const PUNCH_INTERVAL_MS: u64 = 50;
pub const MSG_PUNCH: u8 = 0x10;
pub const MSG_KEEPALIVE: u8 = 0x11;

/// Discover this socket's external IP:port via STUN (RFC 5389).
/// Falls back to the socket's local address if STUN is unreachable.
pub async fn stun_external_addr(socket: &UdpSocket) -> SocketAddr {
    crate::stun::external_addr_or_local(socket, crate::stun::DEFAULT_STUN_SERVER).await
}

/// Punch holes to all circuit hops; returns this socket's external address.
pub async fn punch_circuit(socket: &UdpSocket, hops: &[SocketAddr]) -> SocketAddr {
    let ext = stun_external_addr(socket).await;
    let payload = [MSG_PUNCH, 0x00, 0x00, 0x00];
    for i in 0..PUNCH_PACKETS {
        for &hop in hops {
            let _ = socket.send_to(&payload, hop).await;
        }
        if i < PUNCH_PACKETS - 1 {
            tokio::time::sleep(std::time::Duration::from_millis(PUNCH_INTERVAL_MS)).await;
        }
    }
    ext
}

/// Legacy NAT keepalive only (no consensus advertise).
pub fn start_keepalive(socket: Arc<UdpSocket>, peers: Vec<SocketAddr>, cancel: CancellationToken) {
    start_keepalive_with_tip(socket, peers, cancel, new_consensus_tip());
}

/// NAT `0x11` keepalive plus optional wire `0x04` consensus advertise when tip is set.
pub fn start_keepalive_with_tip(
    socket: Arc<UdpSocket>,
    peers: Vec<SocketAddr>,
    cancel: CancellationToken,
    tip: ConsensusTip,
) {
    tokio::spawn(async move {
        let mut interval =
            tokio::time::interval(std::time::Duration::from_secs(KEEPALIVE_INTERVAL_SECS));
        interval.tick().await;
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = interval.tick()    => {}
            }
            let nat = [MSG_KEEPALIVE, 0x00, 0x00, 0x00];
            let advertise = tip
                .read()
                .ok()
                .and_then(|g| *g)
                .filter(|(p, _)| *p != 0)
                .map(|(p, h)| crate::wire_cell::encode_consensus_keepalive_cell(p, &h));
            for &peer in &peers {
                let _ = socket.send_to(&nat, peer).await;
                if let Some(ref cell) = advertise {
                    let _ = socket.send_to(cell, peer).await;
                }
            }
        }
    });
}
