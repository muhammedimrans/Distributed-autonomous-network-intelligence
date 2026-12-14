//! NAT Traversal — STUN (RFC 5389) + UDP hole-punching + keepalive.
//!
//! External address discovery uses a proper STUN Binding Request/Response
//! exchange (stun.l.google.com:19302 by default).  Falls back to direct
//! connect (raw hole-punching) if STUN is unreachable.
//!
//! ADR 0006 Part A: when a consensus tip is held, each keepalive tick also
//! sends a 1320 B wire `0x04` KEEPALIVE cell advertising `(period, hash)`
//! on the same UDP path. With no tip held, a NAT `0x11` keepalive padded to a
//! full 1320 B cell is sent instead (ADR 0047: no 4-byte datagrams).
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

/// A NAT control datagram padded to a full cell, so that on the wire it is
/// the same size as every other client -> Guard datagram.
///
/// ADR 0047 (issue 4): the bare 4-byte `[tag, 0, 0, 0]` datagrams were the
/// only client -> Guard packets that were not 1320 bytes, so a passive
/// observer could pick them out by length alone. A relay drops any datagram
/// whose first byte is `MSG_PUNCH` or `MSG_KEEPALIVE` before it looks at
/// anything else (the fast path in `relay/node_loop.rs` keys on byte 0, not
/// on the length), so padding needs no relay change and old relays behave the
/// same. Bytes 1.. are random so the datagram is not a run of zeroes.
pub fn nat_control_datagram(tag: u8) -> [u8; crate::wire_cell::CELL_TOTAL_LEN] {
    let mut d = [0u8; crate::wire_cell::CELL_TOTAL_LEN];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut d[1..]);
    d[0] = tag;
    d
}

/// Send the NAT punch to each of `hops` (V3: the Guard only). No STUN.
pub async fn punch_hops(socket: &UdpSocket, hops: &[SocketAddr]) {
    for i in 0..PUNCH_PACKETS {
        for &hop in hops {
            let _ = socket.send_to(&nat_control_datagram(MSG_PUNCH), hop).await;
        }
        if i < PUNCH_PACKETS - 1 {
            tokio::time::sleep(std::time::Duration::from_millis(PUNCH_INTERVAL_MS)).await;
        }
    }
}

/// Punch holes to all circuit hops; returns this socket's external address.
///
/// This asks a public STUN server (`stun.l.google.com`) for the external
/// address, which is a contact from the client's real address with a host that
/// is neither the Guard nor in the consensus. The V3 circuit builder does not
/// use the address (P3-10) and therefore calls [`punch_hops`] instead.
pub async fn punch_circuit(socket: &UdpSocket, hops: &[SocketAddr]) -> SocketAddr {
    let ext = stun_external_addr(socket).await;
    punch_hops(socket, hops).await;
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
            let advertise = tip
                .read()
                .ok()
                .and_then(|g| *g)
                .filter(|(p, _)| *p != 0)
                .map(|(p, h)| crate::wire_cell::encode_consensus_keepalive_cell(p, &h));
            for &peer in &peers {
                match advertise {
                    // The 1320 B 0x04 cell travels the same path and keeps the
                    // NAT mapping open by itself, so the extra datagram adds
                    // nothing but a second packet per tick (ADR 0047).
                    Some(ref cell) => {
                        let _ = socket.send_to(cell, peer).await;
                    }
                    // No consensus tip yet: fall back to the NAT keepalive,
                    // padded to a full cell so its length is not a marker.
                    None => {
                        let _ = socket
                            .send_to(&nat_control_datagram(MSG_KEEPALIVE), peer)
                            .await;
                    }
                }
            }
        }
    });
}
