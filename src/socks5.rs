//! SOCKS5 proxy for Zero Protocol.
//!
//! `.zero` domain interception:
//! If the destination hostname ends with `.zero`, the SOCKS5 handler bypasses
//! normal DNS resolution and instead performs a DHT descriptor lookup. This
//! allows `curl http://blog.zero` to transparently resolve hidden services.
//!
//! Connection path for `.zero` (Release 4B, partial):
//!   1. Detect `.zero` suffix in CONNECT request.
//!   2. Derive DHT key: BLAKE2b-256("zero-hs-v1-desc" || service_pubkey).
//!   3. Look up HiddenServiceDescriptor via DHT iterative_find_value.
//!   4. Validate descriptor signature.
//!   5. [Release 4C] Build rendezvous circuit + send INTRODUCE1.
//!   6. [Release 4C] Complete RENDEZVOUS2 handshake → encrypted tunnel.
//!
//! In Release 4B, steps 5-6 return SOCKS5 error 0x03 (Network unreachable)
//! with a diagnostic message indicating what was found.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

pub const SOCKS5_PORT: u16 = 1080;

// ---------------------------------------------------------------------------
// V3 bridge — carries SOCKS5 bytes through the real onion-routed V3
// forward/backward pipeline (`onion_fwd`/`onion_bwd`/`forward_packet_v3`)
// instead of the direct, unauthenticated `TcpStream::connect(exit_addr)`
// used by the classical path below. See
// docs/migration/CRITICAL_TCP_V3_BYPASS_REMEDIATION_REPORT.md.
//
// SOCKS5 has no captured TUN packet to piggyback on, so this synthesizes
// one: each SOCKS5 CONNECT is assigned a synthetic local port (from a
// reserved range, disjoint from any real TUN-assigned port) on
// `crate::tun::CLIENT_TUN_IP`, and its bytes are wrapped into real IP/TCP
// segments via the shared `ip_pkt::build_tcp_segment` — the same builder
// `forwarder.rs`'s exit-side V3 TCP handling uses — and fed into the same
// `sphinx_pkt_tx` channel real captured TUN packets already use. No new
// transport/crypto: this is packet synthesis only, feeding the existing V3
// data plane.
// ---------------------------------------------------------------------------

/// Reserved synthetic local port range for SOCKS5-originated V3 flows —
/// disjoint from real OS-assigned TUN ephemeral ports, so a synthetic flow
/// can never collide with (or be confused for) genuine TUN traffic.
const V3_SOCKS5_PORT_BASE: u16 = 55000;
const V3_SOCKS5_PORT_COUNT: u16 = 4000;

/// Signals delivered to a SOCKS5 connection's local flow handler from the
/// V3 backward-cell consumer (`daemon.rs`).
#[derive(Debug)]
enum V3Socks5Event {
    /// A real SYN-ACK arrived from the exit — carries its seq number so we
    /// can ack it correctly on the next segment we send.
    Established(u32),
    /// A real RST (or destination-unreachable) arrived — connect failed.
    Refused,
    /// A real data segment's payload.
    Data(Vec<u8>),
    /// A real FIN arrived — clean close.
    Closed,
}

/// Registry of live SOCKS5-originated V3 flows, keyed by synthetic local
/// port (unique per flow since `CLIENT_TUN_IP` is constant). Shared
/// (`Arc`) between `start_socks5_proxy`'s connection handlers and
/// `daemon.rs`'s V3 backward-cell consumer.
pub struct V3SocksFlowTable {
    flows: Mutex<std::collections::HashMap<u16, mpsc::Sender<V3Socks5Event>>>,
    next_port: AtomicU16,
}

impl Default for V3SocksFlowTable {
    fn default() -> Self {
        Self::new()
    }
}

impl V3SocksFlowTable {
    pub fn new() -> Self {
        Self {
            flows: Mutex::new(std::collections::HashMap::new()),
            next_port: AtomicU16::new(0),
        }
    }

    /// Allocate a free synthetic port and register `tx` for it. `None` if
    /// every port in the reserved range is currently in use — the fixed
    /// range size is itself the bound on concurrent SOCKS5-V3 flows
    /// (Step 5 "memory usage is bounded").
    fn register(&self, tx: mpsc::Sender<V3Socks5Event>) -> Option<u16> {
        let mut flows = self.flows.lock().unwrap();
        if flows.len() >= V3_SOCKS5_PORT_COUNT as usize {
            return None;
        }
        for _ in 0..V3_SOCKS5_PORT_COUNT {
            let offset = self.next_port.fetch_add(1, Ordering::Relaxed) % V3_SOCKS5_PORT_COUNT;
            let port = V3_SOCKS5_PORT_BASE + offset;
            if let std::collections::hash_map::Entry::Vacant(e) = flows.entry(port) {
                e.insert(tx);
                return Some(port);
            }
        }
        None
    }

    fn deregister(&self, port: u16) {
        self.flows.lock().unwrap().remove(&port);
    }

    /// Try to route a recovered V3 backward IP packet to a registered
    /// SOCKS5 flow. Returns `true` if the packet was addressed to a
    /// synthetic SOCKS5-V3 port (whether or not a live flow still exists
    /// for it) — the caller must not also inject a matched packet into the
    /// real TUN device, since no real kernel socket owns that port.
    pub fn try_deliver_backward_packet(&self, ip_pkt: &[u8]) -> bool {
        let Some(dst_ip) = crate::ip_pkt::dst_ip(ip_pkt) else {
            return false;
        };
        if dst_ip != IpAddr::V4(crate::tun::CLIENT_TUN_IP) {
            return false;
        }
        if crate::ip_pkt::ip_protocol(ip_pkt) != 6 {
            return false;
        }
        let Some(off) = crate::ip_pkt::l4_offset(ip_pkt) else {
            return false;
        };
        if ip_pkt.len() < off + 4 {
            return false;
        }
        let dst_port = u16::from_be_bytes([ip_pkt[off + 2], ip_pkt[off + 3]]);
        if !(V3_SOCKS5_PORT_BASE..V3_SOCKS5_PORT_BASE + V3_SOCKS5_PORT_COUNT).contains(&dst_port) {
            return false;
        }

        let tx = {
            let flows = self.flows.lock().unwrap();
            flows.get(&dst_port).cloned()
        };
        let Some(tx) = tx else {
            // Addressed to our reserved range but no live flow (already
            // closed/never existed) — still "handled": never fall through
            // to real-TUN injection for a synthetic port.
            return true;
        };
        if ip_pkt.len() < off + 14 {
            return true;
        }
        let flags = ip_pkt[off + 13];
        let tcp_off = ((ip_pkt[off + 12] >> 4) as usize) * 4;
        let payload = if ip_pkt.len() > off + tcp_off {
            ip_pkt[off + tcp_off..].to_vec()
        } else {
            vec![]
        };
        let is_syn = flags & 0x02 != 0;
        let is_ack = flags & 0x10 != 0;
        let is_rst = flags & 0x04 != 0;
        let is_fin = flags & 0x01 != 0;

        let event = if is_rst {
            V3Socks5Event::Refused
        } else if is_syn && is_ack {
            let seq = u32::from_be_bytes([
                ip_pkt[off + 4],
                ip_pkt[off + 5],
                ip_pkt[off + 6],
                ip_pkt[off + 7],
            ]);
            V3Socks5Event::Established(seq)
        } else if is_fin {
            V3Socks5Event::Closed
        } else if !payload.is_empty() {
            V3Socks5Event::Data(payload)
        } else {
            return true; // pure ACK — nothing to deliver
        };
        let _ = tx.try_send(event);
        true
    }
}

/// Everything `handle_socks5` needs to bridge into the V3 data plane
/// instead of connecting directly to the exit. `None` (via
/// `start_socks5_proxy`'s `v3` parameter) preserves the classical,
/// non-`require_v3` behavior below completely unchanged.
#[derive(Clone)]
pub struct Socks5V3Context {
    pub sphinx_tx: mpsc::Sender<Vec<u8>>,
    pub flows: Arc<V3SocksFlowTable>,
}

pub async fn start_socks5_proxy(
    exit_addr: SocketAddr,
    dht: Option<std::sync::Arc<crate::dht::DhtNode>>,
    cancel: tokio_util::sync::CancellationToken,
    v3: Option<Socks5V3Context>,
) {
    let bind = format!("127.0.0.1:{}", SOCKS5_PORT);
    let listener = match TcpListener::bind(&bind).await {
        Ok(l) => {
            println!("[socks5] listening on {} -> {}", bind, exit_addr);
            l
        }
        Err(e) => {
            eprintln!("[socks5] bind failed: {}", e);
            return;
        }
    };
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            result = listener.accept() => {
                match result {
                    Ok((stream, _from)) => {
                        let exit = exit_addr;
                        let dht2 = dht.clone();
                        let v3_2 = v3.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_socks5(stream, exit, dht2, v3_2).await {
                                eprintln!("[socks5] connection failed: {}", e);
                            }
                        });
                    }
                    Err(e) => eprintln!("[socks5] accept error: {}", e),
                }
            }
        }
    }
}

async fn handle_socks5(
    mut client: TcpStream,
    exit_addr: SocketAddr,
    dht: Option<std::sync::Arc<crate::dht::DhtNode>>,
    v3: Option<Socks5V3Context>,
) -> Result<(), String> {
    let mut buf = [0u8; 256];
    let n = client.read(&mut buf).await.map_err(|e| e.to_string())?;
    if n < 2 || buf[0] != 5 {
        return Err("not socks5".into());
    }

    // AUTH-07: optional SOCKS5 password authentication (RFC 1929).
    // Only active when ZERO_SOCKS5_PASSWORD env var is set.
    // If not set, fall back to no-auth (existing behaviour).
    let require_auth = std::env::var("ZERO_SOCKS5_PASSWORD").ok();
    let nauth = buf[1] as usize;
    let offered = if n >= 2 + nauth {
        &buf[2..2 + nauth]
    } else {
        &buf[2..n]
    };
    let client_offers_userpass = offered.contains(&0x02u8);
    let client_offers_noauth = offered.contains(&0x00u8);

    if require_auth.is_some() && client_offers_userpass {
        // Negotiate username/password sub-authentication (method 0x02).
        client
            .write_all(&[5, 0x02])
            .await
            .map_err(|e| e.to_string())?;

        // Read the RFC 1929 subnegotiation:
        // VER(1) ULEN(1) UNAME(ULEN) PLEN(1) PASSWD(PLEN)
        let mut auth_buf = [0u8; 515]; // max: 1 + 1 + 255 + 1 + 255 = 513, plus margin
        let an = client
            .read(&mut auth_buf)
            .await
            .map_err(|e| e.to_string())?;
        if an < 3 || auth_buf[0] != 0x01 {
            let _ = client.write_all(&[0x01, 0x01]).await;
            return Err("SOCKS5 auth: bad subnegotiation version".into());
        }
        let ulen = auth_buf[1] as usize;
        if an < 2 + ulen + 1 {
            let _ = client.write_all(&[0x01, 0x01]).await;
            return Err("SOCKS5 auth: buffer too short for username".into());
        }
        let plen = auth_buf[2 + ulen] as usize;
        if an < 3 + ulen + plen {
            let _ = client.write_all(&[0x01, 0x01]).await;
            return Err("SOCKS5 auth: buffer too short for password".into());
        }
        let password = std::str::from_utf8(&auth_buf[3 + ulen..3 + ulen + plen]).unwrap_or("");
        let expected = require_auth.as_deref().unwrap_or("");

        // Constant-time password comparison (AUTH-01 style hardening).
        if password.as_bytes().ct_eq(expected.as_bytes()).into() {
            client
                .write_all(&[0x01, 0x00])
                .await
                .map_err(|e| e.to_string())?; // success
        } else {
            let _ = client.write_all(&[0x01, 0x01]).await; // failure
            return Err("SOCKS5 auth: password mismatch".into());
        }
    } else if require_auth.is_none() && client_offers_noauth {
        // No password configured — accept no-auth (existing behaviour).
        client
            .write_all(&[5, 0x00])
            .await
            .map_err(|e| e.to_string())?;
    } else {
        // No acceptable auth method.
        let _ = client.write_all(&[5, 0xFF]).await;
        return Err("SOCKS5: no acceptable auth method offered".into());
    }

    let n = client.read(&mut buf).await.map_err(|e| e.to_string())?;
    if n < 4 || buf[0] != 5 {
        return Err("bad request".into());
    }
    if buf[1] != 1 {
        let _ = client.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        return Err("only CONNECT supported".into());
    }

    let (host, port) = match buf[3] {
        1 => {
            if n < 10 {
                return Err("short ipv4".into());
            }
            let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
            let port = u16::from_be_bytes([buf[8], buf[9]]);
            (ip.to_string(), port)
        }
        3 => {
            let len = buf[4] as usize;
            if n < 5 + len + 2 {
                return Err("short domain".into());
            }
            let domain = String::from_utf8_lossy(&buf[5..5 + len]).to_string();
            // Reject domains containing whitespace or control chars — they would
            // split or terminate the ZERO_PROXY line sent to the exit node,
            // allowing header injection / SSRF policy bypass.
            if domain.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                return Err("invalid domain: control characters not allowed".into());
            }
            if domain.len() > 253 {
                return Err("domain too long".into());
            }
            let port = u16::from_be_bytes([buf[5 + len], buf[5 + len + 1]]);
            (domain, port)
        }
        t => {
            let _ = client.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Err(format!("unsupported atyp {}", t));
        }
    };

    println!("[socks5] CONNECT {}:{}", host, port);

    // .zero domain interception: bypass normal DNS and route through DHT.
    // Full circuit integration is pending Release 4C (intro+rendezvous circuits).
    if host.ends_with(".zero") {
        return handle_zero_domain(&mut client, &host, port, exit_addr, dht.as_ref()).await;
    }

    // V3 bridge: require_v3 circuits must never reach the direct
    // `TcpStream::connect(exit_addr)` path below — that is the exact
    // TCP-bypasses-Sphinx defect class this remediation removes for SOCKS5.
    // See docs/migration/CRITICAL_TCP_V3_BYPASS_REMEDIATION_REPORT.md.
    if let Some(ref v3_ctx) = v3 {
        return handle_connect_v3(&mut client, &host, port, v3_ctx).await;
    }

    let mut exit = match tokio::time::timeout(
        std::time::Duration::from_secs(10),
        TcpStream::connect(exit_addr),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Err(format!("exit connect failed: {}", e));
        }
        Err(_) => {
            let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Err("exit connect timeout".into());
        }
    };

    let req = format!("ZERO_PROXY {} {}\r\n", host, port);
    exit.write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;

    let mut resp = [0u8; 64];
    let n = tokio::time::timeout(std::time::Duration::from_secs(10), exit.read(&mut resp))
        .await
        .map_err(|_| "exit resp timeout".to_string())?
        .map_err(|e| e.to_string())?;

    let resp_str = String::from_utf8_lossy(&resp[..n]);
    if !resp_str.starts_with("OK") {
        let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        return Err(format!("exit refused: {}", resp_str.trim()));
    }

    client
        .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .map_err(|e| e.to_string())?;
    println!("[socks5] tunnel open {}:{}", host, port);

    let (mut cr, mut cw) = client.into_split();
    let (mut er, mut ew) = exit.into_split();
    let t1 = tokio::spawn(async move { tokio::io::copy(&mut cr, &mut ew).await });
    let t2 = tokio::spawn(async move { tokio::io::copy(&mut er, &mut cw).await });
    let _ = tokio::join!(t1, t2);
    println!("[socks5] tunnel closed {}:{}", host, port);
    Ok(())
}

/// Bridge a SOCKS5 CONNECT into the real V3 onion-forward/backward data
/// plane instead of `TcpStream::connect(exit_addr)`. Synthesizes a real
/// TCP 3-way handshake and data stream (SYN → SYN-ACK → data → FIN) on a
/// reserved local port, exactly like a captured TUN packet would carry,
/// and feeds it into the same `sphinx_tx` channel / `forward_packet_v3`
/// exit-side machinery the TUN path uses — no separate crypto/transport.
/// See docs/migration/CRITICAL_TCP_V3_BYPASS_REMEDIATION_REPORT.md.
async fn handle_connect_v3(
    client: &mut TcpStream,
    host: &str,
    port: u16,
    v3: &Socks5V3Context,
) -> Result<(), String> {
    // Client-side hostname resolution — a deliberate, disclosed behavior
    // difference from the classical path (which resolves at the exit via
    // the `ZERO_PROXY <host> <port>` line, avoiding a client-side DNS
    // leak). The V3 forward path carries only a raw IP packet through the
    // onion layers — there is no side channel to hand the exit a hostname
    // — so a concrete destination IP must be resolved here before a
    // synthetic SYN can be built. Disclosed in the remediation report's
    // security review (§13) rather than introduced silently.
    let dst_ip: IpAddr = if let Ok(v4) = host.parse::<Ipv4Addr>() {
        IpAddr::V4(v4)
    } else if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
        IpAddr::V6(v6)
    } else {
        match tokio::net::lookup_host(format!("{}:0", host)).await {
            Ok(mut it) => match it.next() {
                Some(a) => a.ip(),
                None => {
                    let _ = client.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                    return Err(format!("[socks5-v3] DNS resolution failed for {}", host));
                }
            },
            Err(_) => {
                let _ = client.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                return Err(format!("[socks5-v3] DNS resolution failed for {}", host));
            }
        }
    };
    // The synthetic source is IPv4 CLIENT_TUN_IP; `ip_pkt::build_tcp_segment`
    // requires matching address families, so an IPv6 destination cannot be
    // represented yet — reject explicitly rather than silently failing.
    if !matches!(dst_ip, IpAddr::V4(_)) {
        let _ = client.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        return Err(format!(
            "[socks5-v3] IPv6 destinations not yet supported: {}",
            host
        ));
    }

    let (tx, mut rx) = mpsc::channel::<V3Socks5Event>(64);
    let local_port = match v3.flows.register(tx) {
        Some(p) => p,
        None => {
            let _ = client.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Err("[socks5-v3] no free synthetic port (flow table full)".into());
        }
    };

    let src_ip = IpAddr::V4(crate::tun::CLIENT_TUN_IP);
    let our_isn: u32 = rand::random();

    let syn =
        crate::ip_pkt::build_tcp_segment(src_ip, local_port, dst_ip, port, our_isn, 0, 0x02, &[]);
    let syn = match syn {
        Some(p) => p,
        None => {
            v3.flows.deregister(local_port);
            let _ = client.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Err("[socks5-v3] failed to build synthetic SYN".into());
        }
    };
    if v3.sphinx_tx.send(syn).await.is_err() {
        v3.flows.deregister(local_port);
        let _ = client.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        return Err("[socks5-v3] V3 forward channel closed".into());
    }

    let established_seq =
        match tokio::time::timeout(std::time::Duration::from_secs(15), rx.recv()).await {
            Ok(Some(V3Socks5Event::Established(seq))) => seq,
            Ok(Some(V3Socks5Event::Refused)) => {
                v3.flows.deregister(local_port);
                let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                return Err(format!(
                    "[socks5-v3] connection refused by exit for {}:{}",
                    host, port
                ));
            }
            Ok(Some(_)) | Ok(None) => {
                v3.flows.deregister(local_port);
                let _ = client.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                return Err("[socks5-v3] unexpected event waiting for SYN-ACK".into());
            }
            Err(_) => {
                v3.flows.deregister(local_port);
                let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                return Err(format!("[socks5-v3] connect timeout for {}:{}", host, port));
            }
        };

    client
        .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .map_err(|e| e.to_string())?;
    // No destination host/port in this log line — CLAUDE.md forbids
    // logging destination addresses/ports. `local_port` is a synthetic,
    // per-flow identifier internal to this process, not a network address.
    println!("[socks5-v3] tunnel open via synthetic port {}", local_port);

    // our_seq: bytes we (the synthetic client) have sent, starting just
    // past our own SYN. peer_seq: bytes received from the exit's real
    // stream, starting just past its SYN-ACK — used as the ack field on
    // our own segments, mirroring `forwarder.rs`'s exit-side V3TcpFlow.
    let our_seq = Arc::new(AtomicU32::new(our_isn.wrapping_add(1)));
    let peer_seq = Arc::new(AtomicU32::new(established_seq.wrapping_add(1)));

    // Single task, `tokio::select!` between the two directions (not
    // `tokio::spawn`): `client` is a borrow (`&mut TcpStream`), and the two
    // split halves borrowing it cannot be moved into independently spawned
    // 'static tasks — the same constraint `socks5_circuit_proxy` above
    // already works within for the classical `.zero` proxy loop.
    let (mut cr, mut cw) = tokio::io::split(client);
    let sphinx_tx = v3.sphinx_tx.clone();

    let read_to_v3 = async {
        let mut buf = vec![0u8; 8192];
        loop {
            let n = match cr.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => break,
            };
            let seq = our_seq.fetch_add(n as u32, Ordering::Relaxed);
            let ack = peer_seq.load(Ordering::Relaxed);
            if let Some(seg) = crate::ip_pkt::build_tcp_segment(
                src_ip,
                local_port,
                dst_ip,
                port,
                seq,
                ack,
                0x18,
                &buf[..n],
            ) {
                if sphinx_tx.send(seg).await.is_err() {
                    break;
                }
            }
        }
        let seq = our_seq.load(Ordering::Relaxed);
        let ack = peer_seq.load(Ordering::Relaxed);
        if let Some(fin) =
            crate::ip_pkt::build_tcp_segment(src_ip, local_port, dst_ip, port, seq, ack, 0x11, &[])
        {
            let _ = sphinx_tx.send(fin).await;
        }
    };

    let write_from_v3 = async {
        while let Some(event) = rx.recv().await {
            match event {
                V3Socks5Event::Data(payload) => {
                    peer_seq.fetch_add(payload.len() as u32, Ordering::Relaxed);
                    if cw.write_all(&payload).await.is_err() {
                        break;
                    }
                }
                V3Socks5Event::Closed | V3Socks5Event::Refused => break,
                V3Socks5Event::Established(_) => {}
            }
        }
    };

    tokio::select! {
        _ = read_to_v3 => {},
        _ = write_from_v3 => {},
    }

    v3.flows.deregister(local_port);
    println!("[socks5-v3] tunnel closed on synthetic port {}", local_port);
    Ok(())
}

/// Handle a SOCKS5 CONNECT to a `.zero` hidden service domain.
///
/// Full connect path (Release 11 — circuit-based):
///   1. Two-step DHT lookup: domain → service_pubkey → HiddenServiceDescriptor.
///   2. Pick an intro point from the descriptor.
///   3. Discover relay nodes for circuit building.
///   4. Build rendezvous circuit to RP relay.
///   5. Send RENDEZVOUS_ESTABLISH via circuit.
///   6. Wait for RENDEZVOUS_JOINED via circuit.
///   7. Build intro circuit to IP relay.
///   8. Build INTRODUCE1 payload (RP address + cookie).
///   9. Send INTRODUCE1 via intro circuit.
///  10. Wait for RENDEZVOUS2 via rendezvous circuit.
///  11. Parse RENDEZVOUS2, verify auth tag, derive session keys.
///  12. Send SOCKS5 success.
///  13. Bidirectional proxy via rendezvous circuit.
async fn handle_zero_domain(
    client: &mut TcpStream,
    domain: &str,
    _port: u16,
    _exit_addr: std::net::SocketAddr,
    dht: Option<&std::sync::Arc<crate::dht::DhtNode>>,
) -> Result<(), String> {
    let dht = match dht {
        Some(d) => d,
        None => {
            let _ = client.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Err(format!("[socks5] .zero: DHT unavailable for {}", domain));
        }
    };

    eprintln!("[socks5] .zero domain: {} — DHT lookup", domain);

    // ── Step 1: two-step DHT lookup ───────────────────────────────────────────
    let (desc, intro_points) = match tokio::time::timeout(
        std::time::Duration::from_secs(15),
        crate::node_ads::lookup_descriptor(dht, domain),
    )
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => {
            eprintln!("[socks5] .zero: no descriptor for {}", domain);
            let _ = client.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Err(format!("[socks5] host unreachable: {}", domain));
        }
        Err(_) => {
            eprintln!("[socks5] .zero: DHT lookup timed out for {}", domain);
            let _ = client.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Err(format!("[socks5] DHT timeout: {}", domain));
        }
    };

    // ── Step 2: pick an intro point ───────────────────────────────────────────
    let ip = &intro_points[0];
    eprintln!("[socks5] .zero: intro point {} for {}", ip.address, domain);

    // ── Step 3: discover relay nodes for circuit building ─────────────────────
    let guards = crate::node_ads::discover_nodes_with_fallback(dht, "guard").await;
    let mixes = crate::node_ads::discover_nodes_with_fallback(dht, "mix").await;
    let exits = crate::node_ads::discover_nodes_with_fallback(dht, "exit").await;

    if guards.is_empty() || mixes.is_empty() {
        eprintln!("[socks5] .zero: no relay nodes available for {}", domain);
        let _ = client.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        return Err(format!("[socks5] .zero: no relay nodes for {}", domain));
    }

    // Choose an RP relay (preferably different from the intro relay).
    let rp = match exits
        .iter()
        .find(|n| n.address != ip.address)
        .or_else(|| exits.first())
    {
        Some(r) => r.clone(),
        None => {
            eprintln!("[socks5] .zero: no RP relay available for {}", domain);
            let _ = client.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Err(format!("[socks5] .zero: no RP relay for {}", domain));
        }
    };

    // ── Step 4: build rendezvous circuit to RP ────────────────────────────────
    let cookie = crate::zero_dns::RendezvousCookie::generate();
    let rv_pool = crate::rendezvous_circuit::RendezvousCircuitPool::new();
    let rv_request = crate::rendezvous_circuit::RendezvousCircuitRequest {
        rp_signing_pk: rp.signing_pk,
        rp_x25519_pk: rp.x25519_pk,
        rp_address: rp.address.clone(),
        cookie,
        guard_spec: Some(crate::hs_circuit::HsHopSpec::unauthenticated(
            &guards[0].address,
            guards[0].x25519_pk,
        )),
        mix_spec: Some(crate::hs_circuit::HsHopSpec::unauthenticated(
            &mixes[0].address,
            mixes[0].x25519_pk,
        )),
        l2_vanguard_spec: None,
        l3_vanguard_spec: None,
    };

    let rv_ref = match tokio::time::timeout(
        std::time::Duration::from_secs(30),
        rv_pool.build_circuit(rv_request),
    )
    .await
    {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            eprintln!("[socks5] .zero: rendezvous circuit build failed: {}", e);
            let _ = client.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Err(format!("[socks5] .zero: rendezvous circuit: {}", e));
        }
        Err(_) => {
            eprintln!("[socks5] .zero: rendezvous circuit build timed out");
            let _ = client.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Err("[socks5] .zero: rendezvous circuit timeout".to_string());
        }
    };

    let rv_hsc = rv_ref
        .lock()
        .unwrap()
        .snapshot_hs_circuit()
        .ok_or_else(|| "[socks5] .zero: no Sphinx circuit in rendezvous ref".to_string())?;

    // ── Step 5: send RENDEZVOUS_ESTABLISH via circuit ─────────────────────────
    let rv_establish = crate::packet::HsMessage::RendezvousEstablish { cookie };
    rv_hsc
        .send_hs_message(&rv_establish.to_bytes())
        .await
        .map_err(|e| format!("[socks5] .zero: send RendezvousEstablish: {}", e))?;

    // ── Step 7: build intro circuit to IP relay ───────────────────────────────
    // NOTE: No ack is sent by the RP after RendezvousEstablish. RendezvousJoined
    // is sent by the RP to the SERVICE (not the client) after the service sends
    // Rendezvous1. The client proceeds directly to sending INTRODUCE1.
    let intro_guard = guards.last().unwrap_or(&guards[0]);
    let intro_mix = mixes.last().unwrap_or(&mixes[0]);
    let intro_mgr = crate::intro_circuit::IntroCircuitManager::new([0u8; 32]);
    let intro_request = crate::intro_circuit::IntroCircuitRequest {
        relay_signing_pk: ip.signing_pk,
        relay_x25519_pk: ip.x25519_pk,
        relay_address: ip.address.clone(),
        service_signing_pk: desc.service_pubkey,
        intro_auth_pk: ip.signing_pk,
        guard_spec: Some(crate::hs_circuit::HsHopSpec::unauthenticated(
            &intro_guard.address,
            intro_guard.x25519_pk,
        )),
        mix_spec: Some(crate::hs_circuit::HsHopSpec::unauthenticated(
            &intro_mix.address,
            intro_mix.x25519_pk,
        )),
        l2_vanguard_spec: None,
        l3_vanguard_spec: None,
    };

    let intro_ref = match tokio::time::timeout(
        std::time::Duration::from_secs(30),
        intro_mgr.build_circuit(intro_request),
    )
    .await
    {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            let _ = client.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Err(format!("[socks5] .zero: intro circuit build failed: {}", e));
        }
        Err(_) => {
            let _ = client.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Err("[socks5] .zero: intro circuit build timed out".to_string());
        }
    };

    let intro_hsc = intro_ref
        .lock()
        .unwrap()
        .snapshot_hs_circuit()
        .ok_or_else(|| "[socks5] .zero: no Sphinx circuit in intro ref".to_string())?;

    // ── Step 8: build INTRODUCE1 payload (RP address + cookie) ───────────────
    let (client_eph_sk, _client_eph_pk, enc_payload) =
        match crate::hs_client::build_introduce2_payload(
            &rp.address,
            &rp.x25519_pk,
            &cookie,
            &desc.service_dh_pubkey,
        ) {
            Some(r) => r,
            None => {
                let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                return Err("[socks5] .zero: failed to build INTRODUCE2 payload".into());
            }
        };

    let introduce1 = crate::packet::HsMessage::Introduce1 {
        service_pubkey: desc.service_pubkey,
        encrypted_payload: enc_payload,
    };

    // ── Step 9: send INTRODUCE1 via intro circuit ─────────────────────────────
    intro_hsc
        .send_hs_message(&introduce1.to_bytes())
        .await
        .map_err(|e| format!("[socks5] .zero: send INTRODUCE1: {}", e))?;

    // ── Step 10: wait for RENDEZVOUS2 via rendezvous circuit ──────────────────
    let rv2_raw = match tokio::time::timeout(
        std::time::Duration::from_secs(60),
        rv_hsc.recv_hs_message(60),
    )
    .await
    {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Err(format!("[socks5] .zero: recv RENDEZVOUS2: {}", e));
        }
        Err(_) => {
            let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Err("[socks5] .zero: RENDEZVOUS2 timeout".to_string());
        }
    };

    // ── Step 11: parse RENDEZVOUS2, verify auth tag, derive session keys ──────
    let (service_eph_pk, auth_tag) = match crate::packet::HsMessage::from_bytes(&rv2_raw) {
        Some(crate::packet::HsMessage::Rendezvous2 {
            service_eph_pk,
            auth_tag,
        }) => (service_eph_pk, auth_tag),
        other => {
            let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Err(format!(
                "[socks5] .zero: expected Rendezvous2, got {:?}",
                other
            ));
        }
    };

    let session = match crate::hs_client::verify_rendezvous2_and_derive_keys(
        &client_eph_sk,
        &desc.service_dh_pubkey,
        &service_eph_pk,
        &auth_tag,
        &cookie,
    ) {
        Some(s) => s,
        None => {
            let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Err("[socks5] .zero: RENDEZVOUS2 auth verification failed".into());
        }
    };

    eprintln!(
        "[socks5] .zero: circuit handshake complete for {} — starting proxy",
        domain
    );

    // ── Step 12: send SOCKS5 success ──────────────────────────────────────────
    client
        .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .map_err(|e| format!("[socks5] .zero: send SOCKS5 success: {}", e))?;

    // ── Step 13: bidirectional proxy via rendezvous circuit ───────────────────
    // Application data flows as circuit cells, encrypted with k_cs / k_sc.
    // The RP relay forwards MSG_RELAY data cells between spliced circuits.
    let k_cs = session.k_cs;
    let k_sc = session.k_sc;
    socks5_circuit_proxy(client, &rv_hsc, k_cs, k_sc).await
}

/// Bidirectional encrypted proxy via a hidden service rendezvous circuit.
///
/// Browser → circuit: read plaintext, encrypt with k_cs, send via send_hs_message.
/// Circuit → browser: recv_hs_message, unwrap RelayPayload::Data, decrypt with k_sc, write to browser.
async fn socks5_circuit_proxy(
    client: &mut TcpStream,
    rv_hsc: &crate::hs_circuit::HsSphinxCircuit,
    k_cs: [u8; 32],
    k_sc: [u8; 32],
) -> Result<(), String> {
    let (mut client_rd, mut client_wr) = tokio::io::split(client);
    let rv_send = rv_hsc.snapshot();
    let rv_recv = rv_hsc.snapshot();

    // Browser → service: read plaintext, encrypt with k_cs, send via circuit
    let app_to_hs = async move {
        use tokio::io::AsyncReadExt;
        let mut nonce: u64 = 0;
        let mut buf = vec![0u8; 8192];
        loop {
            let n = match client_rd.read(&mut buf).await {
                Ok(0) => return Ok::<(), String>(()),
                Ok(n) => n,
                Err(e) => return Err(format!("client read: {}", e)),
            };
            let ct = crate::hs_client::encrypt_cs(&k_cs, nonce, &buf[..n])
                .ok_or_else(|| format!("encrypt_cs nonce={}", nonce))?;
            nonce += 1;
            rv_send.send_hs_message(&ct).await?;
        }
    };

    // Service → browser: recv from circuit, decrypt with k_sc, write to browser
    let hs_to_app = async move {
        use tokio::io::AsyncWriteExt;
        let mut nonce: u64 = 0;
        loop {
            let raw = rv_recv.recv_hs_message(30).await?;
            // The relay may deliver raw ciphertext OR RelayPayload::Data-wrapped ciphertext.
            let ct = if let Some(crate::packet::RelayPayload::Data(inner)) =
                crate::packet::RelayPayload::deserialize(&raw)
            {
                inner
            } else {
                raw
            };
            let plain = crate::hs_client::decrypt_sc(&k_sc, nonce, &ct)
                .ok_or_else(|| format!("decrypt_sc nonce={}", nonce))?;
            nonce += 1;
            client_wr
                .write_all(&plain)
                .await
                .map_err(|e| format!("client write: {}", e))?;
        }
        #[allow(unreachable_code)]
        Ok::<(), String>(())
    };

    tokio::select! {
        r = app_to_hs => r.map_err(|e| format!("[socks5] .zero proxy app→hs: {}", e)),
        r = hs_to_app => r.map_err(|e| format!("[socks5] .zero proxy hs→app: {}", e)),
    }
}

pub async fn handle_proxy_connection(mut stream: TcpStream) {
    let mut buf = [0u8; 256];
    let n = match stream.read(&mut buf).await {
        Ok(n) if n > 0 => n,
        _ => return,
    };
    let header = String::from_utf8_lossy(&buf[..n]).trim().to_string();

    if let Some(stripped) = header.strip_prefix("ZERO_ICMP ") {
        let dst_str = stripped.trim().to_string();
        let dst_ip: Ipv4Addr = match dst_str.parse() {
            Ok(ip) => ip,
            Err(_) => {
                let _ = stream.write_all(b"ERR bad ip\r\n").await;
                return;
            }
        };
        let policy = crate::forwarder::ExitPolicy::load();
        if let crate::forwarder::PolicyVerdict::Block { reason } = policy.check(dst_ip, 0) {
            let msg = format!("ERR blocked: {}\r\n", reason);
            let _ = stream.write_all(msg.as_bytes()).await;
            return;
        }
        let _ = stream.write_all(b"OK\r\n").await;
        eprintln!("[icmp] ZERO_ICMP request to {}", dst_ip);
        handle_icmp_proxy(stream, dst_ip).await;
        return;
    }

    if !header.starts_with("ZERO_PROXY ") {
        let _ = stream.write_all(b"ERR bad header\r\n").await;
        return;
    }
    let rest = &header["ZERO_PROXY ".len()..];
    let parts: Vec<&str> = rest.split_whitespace().collect();
    if parts.len() != 2 {
        let _ = stream.write_all(b"ERR bad format\r\n").await;
        return;
    }
    let host = parts[0].to_string();
    let port: u16 = match parts[1].parse() {
        Ok(p) => p,
        Err(_) => {
            let _ = stream.write_all(b"ERR bad port\r\n").await;
            return;
        }
    };

    // Resolve host to a concrete SocketAddr, apply exit policy, then connect
    // using that SAME address — one DNS lookup prevents TOCTOU where a hostile
    // DNS server could return a policy-passing IP first and an attack IP second.
    let connect_addr: std::net::SocketAddr = {
        use std::net::IpAddr;
        let stripped = host.trim_start_matches('[').trim_end_matches(']');
        let ip: IpAddr = if let Ok(v4) = host.parse::<Ipv4Addr>() {
            IpAddr::V4(v4)
        } else if let Ok(v6) = stripped.parse::<std::net::Ipv6Addr>() {
            IpAddr::V6(v6)
        } else {
            // Domain: resolve once, reuse for both policy check and connect.
            match tokio::net::lookup_host(format!("{}:0", &host)).await {
                Ok(mut iter) => match iter.next() {
                    Some(a) => a.ip(),
                    None => {
                        let _ = stream.write_all(b"ERR dns failed\r\n").await;
                        return;
                    }
                },
                Err(_) => {
                    let _ = stream.write_all(b"ERR dns failed\r\n").await;
                    return;
                }
            }
        };
        let policy = crate::forwarder::ExitPolicy::load();
        if let crate::forwarder::PolicyVerdict::Block { reason } = policy.check_ip(ip, port) {
            let msg = format!("ERR blocked: {}\r\n", reason);
            let _ = stream.write_all(msg.as_bytes()).await;
            return;
        }
        std::net::SocketAddr::new(ip, port)
    };
    let upstream = match tokio::time::timeout(
        std::time::Duration::from_secs(10),
        TcpStream::connect(connect_addr),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            let msg = format!("ERR connect failed: {}\r\n", e);
            let _ = stream.write_all(msg.as_bytes()).await;
            return;
        }
        Err(_) => {
            let _ = stream.write_all(b"ERR timeout\r\n").await;
            return;
        }
    };

    println!("[proxy] connected -> {}", connect_addr);
    let _ = stream.write_all(b"OK\r\n").await;

    let (mut sr, mut sw) = stream.into_split();
    let (mut ur, mut uw) = upstream.into_split();
    let t1 = tokio::spawn(async move { tokio::io::copy(&mut sr, &mut uw).await });
    let t2 = tokio::spawn(async move { tokio::io::copy(&mut ur, &mut sw).await });
    let _ = tokio::join!(t1, t2);
    println!("[proxy] closed {}", connect_addr);
}

// ---------------------------------------------------------------------------
// ICMP proxy — exit-side handler for ZERO_ICMP requests
// ---------------------------------------------------------------------------

#[cfg(not(target_os = "windows"))]
async fn handle_icmp_proxy(mut stream: TcpStream, dst_ip: Ipv4Addr) {
    let mut len_buf = [0u8; 2];
    if stream.read_exact(&mut len_buf).await.is_err() {
        return;
    }
    let payload_len = u16::from_be_bytes(len_buf) as usize;
    if !(8..=1500).contains(&payload_len) {
        return;
    }
    let mut icmp_payload = vec![0u8; payload_len];
    if stream.read_exact(&mut icmp_payload).await.is_err() {
        return;
    }

    let orig_id = u16::from_be_bytes([icmp_payload[4], icmp_payload[5]]);

    let result = tokio::task::spawn_blocking(move || {
        icmp_send_recv(
            dst_ip,
            &icmp_payload,
            orig_id,
            std::time::Duration::from_secs(5),
        )
    })
    .await;

    match result {
        Ok(Some(reply)) => {
            let len_be = (reply.len() as u16).to_be_bytes();
            let _ = stream.write_all(&len_be).await;
            let _ = stream.write_all(&reply).await;
            eprintln!("[icmp] replied {} bytes -> {}", reply.len(), dst_ip);
        }
        _ => eprintln!("[icmp] no reply from {}", dst_ip),
    }
}

#[cfg(target_os = "windows")]
async fn handle_icmp_proxy(mut stream: TcpStream, dst_ip: Ipv4Addr) {
    let _ = stream
        .write_all(b"ERR icmp not supported on windows exit\r\n")
        .await;
    eprintln!(
        "[icmp] ZERO_ICMP unsupported on windows exit for {}",
        dst_ip
    );
}

#[cfg(not(target_os = "windows"))]
fn icmp_send_recv(
    dst_ip: Ipv4Addr,
    payload: &[u8],
    orig_id: u16,
    timeout: std::time::Duration,
) -> Option<Vec<u8>> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP) };
    if fd < 0 {
        eprintln!(
            "[icmp] socket() failed: {}",
            std::io::Error::last_os_error()
        );
        return None;
    }

    let tv = libc::timeval {
        tv_sec: timeout.as_secs() as libc::time_t,
        tv_usec: 0,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    let dst_addr = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from(dst_ip).to_be(),
        },
        sin_zero: [0; 8],
    };

    let sent = unsafe {
        libc::sendto(
            fd,
            payload.as_ptr() as *const libc::c_void,
            payload.len(),
            0,
            &dst_addr as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        eprintln!(
            "[icmp] sendto() failed: {}",
            std::io::Error::last_os_error()
        );
        unsafe {
            libc::close(fd);
        }
        return None;
    }

    let mut reply_buf = vec![0u8; 2048];
    let rn = unsafe {
        libc::recv(
            fd,
            reply_buf.as_mut_ptr() as *mut libc::c_void,
            reply_buf.len(),
            0,
        )
    };
    unsafe {
        libc::close(fd);
    }

    if rn <= 0 {
        eprintln!("[icmp] recv() timed out or failed for {}", dst_ip);
        return None;
    }
    let rn = rn as usize;
    let reply = &mut reply_buf[..rn];
    if reply.len() < 8 {
        return None;
    }

    // Kernel replaced our ICMP identifier with the socket port; restore original.
    reply[4] = (orig_id >> 8) as u8;
    reply[5] = (orig_id & 0xff) as u8;
    reply[2] = 0;
    reply[3] = 0;
    let cksum = icmp_checksum(reply);
    reply[2] = (cksum >> 8) as u8;
    reply[3] = (cksum & 0xff) as u8;

    Some(reply.to_vec())
}

// RFC 1071 checksum — see `crate::ip_pkt::internet_checksum` (imported
// below, Unix-only to match this file's sole caller). Code Health Audit
// finding D3: this file previously carried its own copy under the name
// `icmp_checksum`, confirmed byte-for-byte equivalent to the canonical
// one, now consolidated.
#[cfg(not(target_os = "windows"))]
use crate::ip_pkt::internet_checksum as icmp_checksum;

// ---------------------------------------------------------------------------
// V3 SOCKS5 bridge — focused tests (CRITICAL_TCP_V3_BYPASS_REMEDIATION_
// REPORT.md §11). `V3SocksFlowTable`'s port-allocation and backward-packet
// classification logic is pure and synchronous, so it is tested directly
// here rather than via a running SOCKS5 proxy. Note (same honest-scope
// caveat as `tests/runtime4_general_tcp_udp_return_tests.rs`): `socks5.rs`
// is bin-only, so these run only via `cargo test --bin zero`, which is
// currently blocked crate-wide by pre-existing, unrelated compile breakage
// in handshake_runtime.rs/directory.rs/onion_fwd.rs/onion_bwd.rs/
// zdil/privacy_filter.rs (none touched by this remediation) — see the
// report's §11/§16 for the disclosed scope.
#[cfg(test)]
mod v3_socks5_bridge_tests {
    use super::*;

    /// A backward-direction packet as it actually arrives at
    /// `try_deliver_backward_packet`: FROM the real destination TO the
    /// client's synthetic `CLIENT_TUN_IP:dst_port` — the reverse of an
    /// outbound client packet.
    fn syn_ack_pkt(dst_port: u16, seq: u32) -> Vec<u8> {
        crate::ip_pkt::build_tcp_segment(
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            80,
            IpAddr::V4(crate::tun::CLIENT_TUN_IP),
            dst_port,
            seq,
            1,
            0x12,
            &[],
        )
        .unwrap()
    }

    #[test]
    fn register_allocates_distinct_ports_and_refuses_at_capacity() {
        let table = V3SocksFlowTable::new();
        let mut ports = std::collections::HashSet::new();
        for _ in 0..V3_SOCKS5_PORT_COUNT {
            let (tx, _rx) = mpsc::channel(1);
            let p = table.register(tx).expect("must succeed under the cap");
            assert!(
                ports.insert(p),
                "each registration must get a distinct port"
            );
        }
        let (tx, _rx) = mpsc::channel(1);
        assert!(
            table.register(tx).is_none(),
            "must refuse once every reserved port is in use"
        );
    }

    #[test]
    fn deregister_frees_a_port_for_reuse() {
        // Allocation is round-robin over the reserved range (see
        // `register`'s `next_port` counter), not a LIFO free-list —
        // deliberately, so a port isn't handed to a brand-new flow right
        // after its previous owner closes, which would make a
        // still-in-flight late packet for the OLD flow ambiguous with the
        // NEW one (see packet_for_a_deregistered_port_is_still_claimed_
        // not_leaked_to_tun). So the observable invariant is "a freed port
        // becomes available again" — not "the very next register() call
        // returns that exact port" — proven by exhausting the range, then
        // showing exactly one more registration succeeds after freeing
        // exactly one port.
        let table = V3SocksFlowTable::new();
        let mut rxs = Vec::with_capacity(V3_SOCKS5_PORT_COUNT as usize);
        let mut first_port = None;
        for _ in 0..V3_SOCKS5_PORT_COUNT {
            let (tx, rx) = mpsc::channel(1);
            let p = table.register(tx).expect("must succeed under the cap");
            first_port.get_or_insert(p);
            rxs.push(rx);
        }
        let (tx_over, _rx_over) = mpsc::channel(1);
        assert!(
            table.register(tx_over).is_none(),
            "table must be at capacity"
        );

        table.deregister(first_port.unwrap());
        let (tx2, _rx2) = mpsc::channel(1);
        assert!(
            table.register(tx2).is_some(),
            "a freed port must become available again"
        );
    }

    // ── Item 18 (SOCKS5-side): concurrent flows stay isolated — a backward ─
    // packet for one flow's port must never be delivered to another flow.
    #[tokio::test]
    async fn concurrent_flows_are_isolated_by_port() {
        let table = V3SocksFlowTable::new();
        let (tx_a, mut rx_a) = mpsc::channel(4);
        let (tx_b, mut rx_b) = mpsc::channel(4);
        let port_a = table.register(tx_a).unwrap();
        let port_b = table.register(tx_b).unwrap();
        assert_ne!(port_a, port_b);

        assert!(table.try_deliver_backward_packet(&syn_ack_pkt(port_a, 500)));
        match rx_a.try_recv() {
            Ok(V3Socks5Event::Established(seq)) => assert_eq!(seq, 500),
            other => panic!("flow A must receive its own SYN-ACK, got {other:?}"),
        }
        assert!(
            rx_b.try_recv().is_err(),
            "flow B must not see flow A's event"
        );
    }

    // ── Item 3/18: a packet not addressed to the reserved synthetic range ──
    // must be reported as "not ours" so the caller falls through to real
    // TUN injection instead of swallowing genuine TUN-destined traffic.
    #[test]
    fn packet_outside_the_reserved_port_range_is_not_claimed() {
        let table = V3SocksFlowTable::new();
        let (tx, _rx) = mpsc::channel(1);
        let _ = table.register(tx).unwrap();
        // A real TUN-assigned ephemeral port, well outside 55000-58999.
        let pkt = syn_ack_pkt(40000, 1);
        assert!(
            !table.try_deliver_backward_packet(&pkt),
            "must not claim a packet outside the reserved range"
        );
    }

    #[test]
    fn packet_for_a_deregistered_port_is_still_claimed_not_leaked_to_tun() {
        let table = V3SocksFlowTable::new();
        let (tx, _rx) = mpsc::channel(1);
        let port = table.register(tx).unwrap();
        table.deregister(port);
        let pkt = syn_ack_pkt(port, 1);
        assert!(table.try_deliver_backward_packet(&pkt), "a reserved-range port must never fall through to TUN injection, even after its flow closed");
    }

    #[test]
    fn rst_is_classified_as_refused() {
        let table = V3SocksFlowTable::new();
        let (tx, mut rx) = mpsc::channel(4);
        let port = table.register(tx).unwrap();
        let rst = crate::ip_pkt::build_tcp_segment(
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            80,
            IpAddr::V4(crate::tun::CLIENT_TUN_IP),
            port,
            0,
            0,
            0x04,
            &[],
        )
        .unwrap();
        assert!(table.try_deliver_backward_packet(&rst));
        assert!(matches!(rx.try_recv(), Ok(V3Socks5Event::Refused)));
    }
}
