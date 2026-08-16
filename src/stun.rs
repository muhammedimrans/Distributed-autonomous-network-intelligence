//! STUN client — RFC 5389 Binding Request/Response.
//!
//! Sends a STUN Binding Request to a STUN server and parses the
//! XOR-MAPPED-ADDRESS (or MAPPED-ADDRESS) attribute to discover the
//! client's external IP:port as seen by the internet.
//!
//! Default server: stun.l.google.com:19302
//! Falls back to direct connect if STUN fails.

use std::net::SocketAddr;
use tokio::net::UdpSocket;

pub const DEFAULT_STUN_SERVER: &str = "stun.l.google.com:19302";

// STUN magic cookie (RFC 5389)
const MAGIC_COOKIE: u32 = 0x2112A442;

// STUN message types
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_RESPONSE: u16 = 0x0101;

// STUN attribute types
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// Parse a STUN Binding Response and extract the mapped address.
/// Prefers XOR-MAPPED-ADDRESS; falls back to MAPPED-ADDRESS.
fn parse_binding_response(data: &[u8], transaction_id: &[u8; 12]) -> Option<SocketAddr> {
    if data.len() < 20 {
        return None;
    }

    let msg_type = u16::from_be_bytes([data[0], data[1]]);
    if msg_type != BINDING_RESPONSE {
        return None;
    }

    let msg_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    let cookie = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    if cookie != MAGIC_COOKIE {
        return None;
    }
    if data.len() < 20 + msg_len {
        return None;
    }

    // Verify transaction ID
    if &data[8..20] != transaction_id {
        return None;
    }

    // Parse attributes
    let attrs = &data[20..20 + msg_len];
    let mut offset = 0usize;
    let mut mapped: Option<SocketAddr> = None;
    let mut xor_mapped: Option<SocketAddr> = None;

    while offset + 4 <= attrs.len() {
        let attr_type = u16::from_be_bytes([attrs[offset], attrs[offset + 1]]);
        let attr_len = u16::from_be_bytes([attrs[offset + 2], attrs[offset + 3]]) as usize;
        offset += 4;

        if offset + attr_len > attrs.len() {
            break;
        }
        let value = &attrs[offset..offset + attr_len];

        match attr_type {
            ATTR_MAPPED_ADDRESS => {
                mapped = parse_mapped_address(value);
            }
            ATTR_XOR_MAPPED_ADDRESS => {
                xor_mapped = parse_xor_mapped_address(value, transaction_id);
            }
            _ => {}
        }

        // Attributes are padded to 4-byte boundaries
        offset += (attr_len + 3) & !3;
    }

    // Prefer XOR-MAPPED-ADDRESS (more NAT-friendly)
    xor_mapped.or(mapped)
}

/// Parse a MAPPED-ADDRESS attribute value.
/// Format: 1 byte reserved, 1 byte family (0x01=IPv4), 2 bytes port, 4 bytes IPv4
fn parse_mapped_address(value: &[u8]) -> Option<SocketAddr> {
    if value.len() < 8 {
        return None;
    }
    if value[1] != 0x01 {
        return None;
    } // IPv4 only for now
    let port = u16::from_be_bytes([value[2], value[3]]);
    let ip = std::net::Ipv4Addr::new(value[4], value[5], value[6], value[7]);
    Some(SocketAddr::new(ip.into(), port))
}

/// Parse an XOR-MAPPED-ADDRESS attribute value.
/// XOR'd with magic cookie (port) and magic cookie || transaction_id (IP).
fn parse_xor_mapped_address(value: &[u8], transaction_id: &[u8; 12]) -> Option<SocketAddr> {
    if value.len() < 8 {
        return None;
    }
    if value[1] != 0x01 {
        return None;
    } // IPv4 only

    let xport = u16::from_be_bytes([value[2], value[3]]);
    let port = xport ^ (MAGIC_COOKIE >> 16) as u16;

    let cookie_bytes = MAGIC_COOKIE.to_be_bytes();
    let ip = std::net::Ipv4Addr::new(
        value[4] ^ cookie_bytes[0],
        value[5] ^ cookie_bytes[1],
        value[6] ^ cookie_bytes[2],
        value[7] ^ cookie_bytes[3],
    );

    let _ = transaction_id; // only needed for IPv6 XOR
    Some(SocketAddr::new(ip.into(), port))
}

/// Discover the external address for a **specific already-bound socket**.
///
/// Unlike `discover_external_addr`, this sends the STUN Binding Request
/// through `socket` itself — so the NAT router creates (or reuses) a
/// mapping for that socket's port.  The XOR-MAPPED-ADDRESS returned by
/// the STUN server is therefore the exact public IP:port that remote
/// peers must use to send UDP packets back to `socket`.
///
/// This is the correct function to call when you need the return address
/// for Sphinx payloads: run it on the socket that will receive replies.
pub async fn discover_on_socket(socket: &UdpSocket, stun_server: &str) -> Option<SocketAddr> {
    let stun_addr: SocketAddr = tokio::net::lookup_host(stun_server)
        .await
        .ok()?
        .find(|a| a.is_ipv4())
        .or_else(|| stun_server.parse().ok())?;

    let mut transaction_id = [0u8; 12];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut transaction_id);

    let mut req = Vec::with_capacity(20);
    req.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
    req.extend_from_slice(&0u16.to_be_bytes());
    req.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    req.extend_from_slice(&transaction_id);

    for attempt in 0..3u64 {
        if socket.send_to(&req, stun_addr).await.is_err() {
            continue;
        }
        let timeout_ms = 500 * (1 << attempt);
        let mut buf = [0u8; 512];
        if let Ok(Ok((len, _))) = tokio::time::timeout(
            std::time::Duration::from_millis(timeout_ms),
            socket.recv_from(&mut buf),
        )
        .await
        {
            if let Some(addr) = parse_binding_response(&buf[..len], &transaction_id) {
                return Some(addr);
            }
        }
    }
    None
}

/// High-level helper: discover external address via STUN on the given
/// already-bound socket, falling back to its local address on failure.
pub async fn external_addr_or_local(socket: &UdpSocket, stun_server: &str) -> SocketAddr {
    match discover_on_socket(socket, stun_server).await {
        Some(ext) => {
            eprintln!(
                "[stun] external address: {} (via socket {:?})",
                ext,
                socket.local_addr().ok()
            );
            ext
        }
        None => {
            let local = socket
                .local_addr()
                .unwrap_or_else(|_| "0.0.0.0:0".parse().unwrap());
            eprintln!("[stun] STUN failed — using local address: {}", local);
            local
        }
    }
}
