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
    v3: Socks5V3Context,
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
    v3: Socks5V3Context,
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

    println!("[socks5] CONNECT request received");

    // .zero domain interception: bypass normal DNS and route through DHT.
    // Full circuit integration is pending Release 4C (intro+rendezvous circuits).
    if host.ends_with(".zero") {
        return handle_zero_domain(client, &host, port, exit_addr, dht.as_ref()).await;
    }

    // P3-5: every SOCKS5 CONNECT goes through the real V3 onion path. The
    // classical direct `TcpStream::connect(exit_addr)` + `ZERO_PROXY` exit
    // shortcut (which bypassed Guard/Mix1/Mix2 entirely) is deleted.
    handle_connect_v3(&mut client, &host, port, &v3).await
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
                // No destination host/port: CLAUDE.md's forbidden-fields
                // list covers "destination addresses or ports", and this
                // string reaches the daemon's log via the caller's
                // `[socks5] connection failed: {e}`. The synthetic port is
                // a process-local flow id, not a network address, so it is
                // the identifier that belongs here.
                return Err(format!(
                    "[socks5-v3] exit refused the connection on synthetic port {local_port}"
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
                return Err(format!(
                    "[socks5-v3] no SYN-ACK from the exit within 15s on synthetic port {local_port}"
                ));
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
/// # What resolves, and what does not
///
/// Only a **v3 self-authenticating address** resolves (ADR 0045). A short
/// vanity name like `blog.zero` is refused, and that refusal is the
/// point rather than a missing feature: nothing binds such a name to a
/// key. Resolving it would mean asking the DHT "who is blog.zero?" and
/// believing the answer, which is precisely the trust ADRs 0045 and 0046
/// removed. A v3 address carries the service's Ed25519 key, so the
/// answer is already in the name the user typed.
///
/// # What this does
///
/// Parse the address, derive the descriptor's location from it, fetch,
/// and verify the descriptor against the address — version floor, name
/// binding and both signatures, via `verify_for_address`. On success the
/// client holds everything a connection needs: the service's DH public
/// key and its introduction points.
///
/// Carrying the SOCKS stream over the rendezvous splice is the remaining
/// step (P4-5). `hs_v3_conn::connect` today exchanges a single
/// request/response pair, and the service side echoes; a SOCKS tunnel
/// needs a duplex relay at both ends. Until that lands this refuses the
/// CONNECT rather than half-working — a half-duplex tunnel would carry
/// plain HTTP and silently break anything that needs both directions
/// open, TLS included.
async fn handle_zero_domain(
    mut client: TcpStream,
    domain: &str,
    _port: u16,
    _exit_addr: std::net::SocketAddr,
    dht: Option<&std::sync::Arc<crate::dht::DhtNode>>,
) -> Result<(), String> {
    // SOCKS5 "host unreachable" on every failure path below.
    async fn refuse(c: &mut TcpStream) {
        let _ = c
            .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
    }

    let address = match crate::hs_v3::HsAddressV3::parse_address(domain) {
        Ok(a) => a,
        Err(e) => {
            refuse(&mut client).await;
            return Err(format!(
                "[socks5] .zero: not a v3 address ({e}). Only self-authenticating v3 \
                 addresses resolve — a plain name has nothing binding it to a service key, \
                 so resolving it would mean trusting the directory for identity"
            ));
        }
    };

    let Some(dht) = dht else {
        refuse(&mut client).await;
        return Err("[socks5] .zero: no DHT available to look the descriptor up in".into());
    };

    let Some((desc, intro_points)) = crate::node_ads::resolve_hs_address(dht, &address).await
    else {
        refuse(&mut client).await;
        return Err(
            "[socks5] .zero: no descriptor that this address vouches for — either the service \
             is not published, or what was published is not its descriptor"
                .into(),
        );
    };

    // Deliberately logs no address and no key: a resolved hidden service
    // is exactly the kind of thing the forbidden-fields list exists for.
    println!(
        "[socks5] .zero resolved: descriptor v{} verified against the address, {} intro points",
        desc.version,
        intro_points.len()
    );

    let dir_url = directory_url_from_args();
    let dir = crate::directory::DirectoryClient::new(&dir_url);
    let Ok(nodes) = dir.fetch_nodes().await else {
        refuse(&mut client).await;
        return Err(
            "[socks5] .zero: could not fetch a verified consensus to choose a \
                    rendezvous point from"
                .into(),
        );
    };

    // Try the service's introduction points in turn: a service publishes
    // several precisely so one being down is not the service being down.
    //
    // Only the *rendezvous* is retried, never the relay. Establishing a
    // rendezvous does not touch the client's socket, so a failed attempt
    // costs nothing and can be repeated; relaying consumes the stream, so
    // it happens once, after a meeting point is actually established.
    let mut last_err = String::from("no usable introduction point");
    let mut established = None;
    for ip in &intro_points {
        let Ok(intro_addr) = ip.address.parse::<std::net::SocketAddr>() else {
            continue;
        };
        // The rendezvous point must not also be the introduction point —
        // one relay on both legs would see both halves of the meeting.
        let Some(rp_addr) = crate::directory::select_rendezvous_point(&nodes, &[intro_addr]) else {
            last_err = "no V3-capable relay available as a rendezvous point".into();
            break;
        };
        match crate::hs_v3_conn::establish_rendezvous(
            &dir_url,
            intro_addr,
            rp_addr,
            desc.service_dh_pubkey,
        )
        .await
        {
            Ok(pair) => {
                established = Some(pair);
                break;
            }
            Err(e) => last_err = e,
        }
    }

    if let Some((rp, session)) = established {
        // SOCKS5 success must go out before the tunnel carries anything,
        // or the client will not start speaking.
        if client
            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .is_err()
        {
            return Err("[socks5] .zero: client went away before the tunnel opened".into());
        }
        let r = crate::hs_v3_conn::relay_stream(rp, client, session.k_cs, session.k_sc).await;
        println!("[socks5] .zero tunnel closed");
        return r.map_err(|e| format!("[socks5] .zero: tunnel failed: {e}"));
    }

    refuse(&mut client).await;
    Err(format!("[socks5] .zero: {last_err}"))
}

/// The directory URL this process was started with, mirroring `main`'s
/// `--dir` handling so a daemon and its SOCKS5 listener never disagree
/// about which directory they trust.
fn directory_url_from_args() -> String {
    std::env::args()
        .collect::<Vec<_>>()
        .windows(2)
        .find(|w| w[0] == "--dir")
        .map(|w| w[1].clone())
        .unwrap_or_else(|| crate::directory::DEFAULT_DIRECTORY_URL.to_string())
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
        if let crate::forwarder::PolicyVerdict::Block { reason } =
            policy.check_egress(std::net::IpAddr::V4(dst_ip), 0)
        {
            let msg = format!("ERR blocked: {}\r\n", reason);
            let _ = stream.write_all(msg.as_bytes()).await;
            return;
        }
        let _ = stream.write_all(b"OK\r\n").await;
        eprintln!("[icmp] ZERO_ICMP request");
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
        if let crate::forwarder::PolicyVerdict::Block { reason } = policy.check_egress(ip, port) {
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

    println!("[proxy] connected");
    let _ = stream.write_all(b"OK\r\n").await;

    let (mut sr, mut sw) = stream.into_split();
    let (mut ur, mut uw) = upstream.into_split();
    let t1 = tokio::spawn(async move { tokio::io::copy(&mut sr, &mut uw).await });
    let t2 = tokio::spawn(async move { tokio::io::copy(&mut ur, &mut sw).await });
    let _ = tokio::join!(t1, t2);
    println!("[proxy] closed");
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
            eprintln!("[icmp] reply received");
        }
        _ => eprintln!("[icmp] no reply"),
    }
}

#[cfg(target_os = "windows")]
async fn handle_icmp_proxy(mut stream: TcpStream, dst_ip: Ipv4Addr) {
    let _ = stream
        .write_all(b"ERR icmp not supported on windows exit\r\n")
        .await;
    let _ = dst_ip;
    eprintln!("[icmp] ZERO_ICMP unsupported on windows exit");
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
        eprintln!("[icmp] recv() timed out or failed");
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
