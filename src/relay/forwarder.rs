// src/forwarder.rs
//! Exit node IP forwarder — TCP/UDP connection tracking.
//!
//! When the exit node receives a real IP packet (TCP or UDP) from the
//! onion circuit, it must:
//!
//!   1. Forward the packet to the real internet destination
//!   2. Track the connection so reply packets can be routed back
//!   3. Rewrite the source IP (NAT) so the destination replies to us
//!   4. When the reply arrives, route it back through the circuit
//!
//! Architecture
//! ------------
//!
//!   Client TUN (10.7.0.2)
//!       │  IP packet: src=10.7.0.2 dst=8.8.8.8 UDP dport=53
//!       ▼
//!   Exit node receives via circuit
//!       │  ForwardTable.insert(flow) → assigns ephemeral port
//!       │  Rewrites src IP to exit's real IP, src port to ephemeral
//!       ▼
//!   Real internet: src=exit_ip:ephemeral dst=8.8.8.8:53
//!       │  DNS reply arrives: src=8.8.8.8:53 dst=exit_ip:ephemeral
//!       ▼
//!   ForwardTable.lookup(ephemeral) → original circuit + client flow
//!       │  Rewrites dst back to 10.7.0.2, dst port to original
//!       ▼
//!   Reply sent back through circuit → client TUN injects to app
//!
//! Protocols supported
//! -------------------
//!   UDP  — stateless, tracked by 5-tuple, expires after 30s idle
//!   TCP  — stateful, tracked by 5-tuple, expires after 5min idle
//!   ICMP — handled separately (echo reply built directly, no forwarding)
//!
//! Security notes
//! --------------
//!   - Ephemeral ports are drawn from 40000–60000 to avoid conflicts
//!   - Each circuit gets its own source port to prevent cross-circuit leaks
//!   - Entries expire automatically to prevent table exhaustion

use crate::ip_pkt::internet_checksum;
use dirs_next::home_dir as dirs_home_dir;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::tcp_endpoint::{carry, is_syn, End, Start};
use crate::tcp_sender::Path;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// UDP flow expires after 30s of inactivity
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------------------
// Flow key — identifies a unique connection
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub protocol: u8, // 6=TCP 17=UDP
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
}

impl FlowKey {
    pub fn from_packet(pkt: &[u8]) -> Option<Self> {
        let protocol = crate::ip_pkt::ip_protocol(pkt);
        if protocol != 6 && protocol != 17 {
            return None;
        }
        let off = crate::ip_pkt::l4_offset(pkt)?;
        let src_ip = crate::ip_pkt::src_ip(pkt)?;
        let dst_ip = crate::ip_pkt::dst_ip(pkt)?;
        let src_port = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let dst_port = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
        Some(FlowKey {
            protocol,
            src_ip,
            src_port,
            dst_ip,
            dst_port,
        })
    }
}

// ---------------------------------------------------------------------------
// Flow entry — maps ephemeral port back to original circuit
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// ForwardTable
// ---------------------------------------------------------------------------

/// Thread-safe connection tracking table.
/// Keyed by ephemeral port (for reply lookup) and by original flow (for dedup).

// =============================================================================
// Exit Policy — liability protection for node operators
//
// Called before every TCP/UDP connection the exit node opens.
// Blocks traffic categories that generate DMCA notices, abuse complaints,
// and law enforcement queries. Operators can customise via:
//   ~/.zero_protocol/exit_policy.toml
// =============================================================================

#[derive(Debug, PartialEq)]
pub enum PolicyVerdict {
    Allow,
    Block { reason: &'static str },
}

#[derive(Debug, Clone)]
pub struct ExitPolicy {
    pub block_bittorrent: bool, // ports 6881-6889, 51413
    pub block_smtp: bool,       // port 25 — spam relay
    pub block_low_ports: bool,  // ports <1024 except 80,443,53
    pub block_private_ip: bool, // RFC1918 + loopback SSRF protection
    pub blocked_domains: Vec<String>,
}

impl Default for ExitPolicy {
    fn default() -> Self {
        Self {
            block_bittorrent: true,
            block_smtp: true,
            block_low_ports: true,
            block_private_ip: true,
            blocked_domains: vec![],
        }
    }
}

impl ExitPolicy {
    pub fn load() -> Self {
        let mut policy = Self::default();
        let mut cfg_path = match dirs_home_dir() {
            Some(h) => h,
            None => std::path::PathBuf::from("."),
        };
        cfg_path.push(".zero_protocol");
        cfg_path.push("exit_policy.toml");

        if cfg_path.exists() {
            if let Ok(content) = std::fs::read_to_string(&cfg_path) {
                for line in content.lines() {
                    let line = line.trim();
                    if line.starts_with('#') || line.is_empty() {
                        continue;
                    }
                    if let Some((k, v)) = line.split_once('=') {
                        let (k, v) = (k.trim(), v.trim().trim_matches('"'));
                        match k {
                            "block_bittorrent" => policy.block_bittorrent = v == "true",
                            "block_smtp" => policy.block_smtp = v == "true",
                            "block_low_ports" => policy.block_low_ports = v == "true",
                            "block_private_ip" => policy.block_private_ip = v == "true",
                            "blocked_domain" => policy.blocked_domains.push(v.to_string()),
                            _ => {}
                        }
                    }
                }
            }
        } else {
            // Write default config so operators can discover and edit it
            if let Some(parent) = cfg_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let default_cfg = "\
# Zero Protocol — Exit Node Policy\n\
# Restart the node after changes.\n\
\n\
# Block BitTorrent ports (DMCA protection)\n\
block_bittorrent = true\n\
\n\
# Block port 25 (spam relay protection)\n\
block_smtp = true\n\
\n\
# Block ports <1024 except 80/443/53\n\
block_low_ports = true\n\
\n\
# Block RFC1918 private IPs (SSRF protection)\n\
block_private_ip = true\n\
\n\
# Add blocked domains one per line:\n\
# blocked_domain = \"example.com\"\n";
            let _ = std::fs::write(&cfg_path, default_cfg);
            eprintln!(
                "[exit_policy] Default config written to {}",
                cfg_path.display()
            );
        }
        policy
    }

    /// The single egress enforcement point (ADR-014, anchor EDS-009-T01).
    /// Every exit datapath — V3 (`forward_packet_v3`), classical
    /// (`forward_packet`) and the SOCKS5 exit — calls this and only this
    /// before opening anything toward a destination, so the rules cannot
    /// diverge between paths again.
    pub fn check_egress(&self, dst_ip: IpAddr, dst_port: u16) -> PolicyVerdict {
        self.check_ip(dst_ip, dst_port)
    }

    fn check_ip(&self, dst_ip: IpAddr, dst_port: u16) -> PolicyVerdict {
        if self.block_private_ip {
            match dst_ip {
                IpAddr::V4(v4) => {
                    let o = v4.octets();
                    let private = o[0] == 10                                         // 10.0.0.0/8
                        || (o[0] == 172 && o[1] >= 16 && o[1] <= 31)               // 172.16.0.0/12
                        || (o[0] == 192 && o[1] == 168)                             // 192.168.0.0/16
                        || o[0] == 127                                               // 127.0.0.0/8
                        || v4.is_unspecified()                                       // 0.0.0.0/8
                        || v4.is_broadcast()                                         // 255.255.255.255
                        || (o[0] == 100 && (o[1] & 0xC0) == 64)                    // 100.64.0.0/10 CGNAT
                        || (o[0] == 169 && o[1] == 254)                             // 169.254.0.0/16 link-local
                        || (o[0] == 192 && o[1] == 0   && o[2] == 2)               // 192.0.2.0/24 TEST-NET-1
                        || (o[0] == 198 && o[1] == 51  && o[2] == 100)             // 198.51.100.0/24 TEST-NET-2
                        || (o[0] == 203 && o[1] == 0   && o[2] == 113)             // 203.0.113.0/24 TEST-NET-3
                        || (o[0] == 192 && o[1] == 88  && o[2] == 99); // 192.88.99.0/24 6to4 anycast
                    if private {
                        return PolicyVerdict::Block {
                            reason: "private/loopback IP blocked (SSRF protection)",
                        };
                    }
                }
                IpAddr::V6(v6) => {
                    let s0 = v6.segments()[0];
                    let is_link_local = (s0 & 0xffc0) == 0xfe80; // fe80::/10
                    let is_site_local = (s0 & 0xffc0) == 0xfec0; // fec0::/10 (deprecated)
                    let is_multicast = (s0 & 0xff00) == 0xff00; // ff00::/8
                    if v6.is_loopback()
                        || v6.is_unspecified()
                        || v6.is_unique_local()  // fc00::/7
                        || is_link_local
                        || is_site_local
                        || is_multicast
                    {
                        return PolicyVerdict::Block {
                            reason: "private/ULA/link-local IPv6 blocked (SSRF protection)",
                        };
                    }
                }
            }
        }
        self.check_ports(dst_port)
    }

    fn check_ports(&self, dst_port: u16) -> PolicyVerdict {
        // Block BitTorrent — primary source of DMCA notices
        if self.block_bittorrent && ((6881..=6889).contains(&dst_port) || dst_port == 51413) {
            return PolicyVerdict::Block {
                reason: "BitTorrent port blocked (DMCA protection)",
            };
        }

        // Block SMTP — prevents spam relay abuse
        if self.block_smtp && dst_port == 25 {
            return PolicyVerdict::Block {
                reason: "SMTP port 25 blocked (spam relay protection)",
            };
        }

        // Block privileged ports except 80/443/53
        if self.block_low_ports && dst_port < 1024 && !matches!(dst_port, 80 | 443 | 53) {
            return PolicyVerdict::Block {
                reason: "privileged port blocked (policy: allow 80/443/53 only)",
            };
        }

        PolicyVerdict::Allow
    }
}

// ---------------------------------------------------------------------------
// Packet rewriting helpers
// ---------------------------------------------------------------------------

// RFC 1071 checksum — see `crate::ip_pkt::internet_checksum` (imported
// above). Code Health Audit finding D3: this file previously carried its
// own copy, confirmed byte-for-byte equivalent to the canonical one, now
// consolidated.

fn udp_checksum_v4(pkt: &[u8], ihl: usize) -> u16 {
    let src_ip = &pkt[12..16];
    let dst_ip = &pkt[16..20];
    let udp_len = (pkt.len() - ihl) as u16;
    let mut pseudo = Vec::with_capacity(12 + pkt.len() - ihl);
    pseudo.extend_from_slice(src_ip);
    pseudo.extend_from_slice(dst_ip);
    pseudo.push(0);
    pseudo.push(17); // UDP
    pseudo.extend_from_slice(&udp_len.to_be_bytes());
    pseudo.extend_from_slice(&pkt[ihl..]);
    internet_checksum(&pseudo)
}

fn udp_checksum_v6(pkt: &[u8], off: usize) -> u16 {
    let udp_len = (pkt.len() - off) as u16;
    let mut pseudo = Vec::with_capacity(40 + (pkt.len() - off));
    pseudo.extend_from_slice(&pkt[8..24]);
    pseudo.extend_from_slice(&pkt[24..40]);
    pseudo.extend_from_slice(&udp_len.to_be_bytes());
    pseudo.push(0);
    pseudo.push(17);
    pseudo.extend_from_slice(&pkt[off..]);
    internet_checksum(&pseudo)
}

// ---------------------------------------------------------------------------
// ExitForwarder — the public-facing API used by node.rs
// ---------------------------------------------------------------------------

const TUN_GATEWAY_IP: Ipv4Addr = Ipv4Addr::new(10, 7, 0, 1);
const UPSTREAM_DNS_V4: &str = "8.8.8.8:53";
const UPSTREAM_DNS_V6: &str = "[2001:4860:4860::8888]:53";

/// The TCP connections open through this exit, each with the way in for the
/// client's packets. The circuit is part of the key: another circuit using the
/// same addresses and ports must neither read, replace nor end this one.
type TcpFlowKey = (FlowKey, [u8; 8]);
type TcpFlows = Arc<Mutex<std::collections::HashMap<TcpFlowKey, mpsc::Sender<Vec<u8>>>>>;

/// Removes a connection from the table when its task ends, however it ends.
struct TcpFlowEntry(TcpFlows, TcpFlowKey);

impl Drop for TcpFlowEntry {
    fn drop(&mut self) {
        if let Ok(mut flows) = self.0.lock() {
            flows.remove(&self.1);
        }
    }
}

/// Bounds on open connections: a flood of SYNs costs memory and descriptors
/// that the whole relay shares, and one circuit may not take them all.
const MAX_TCP_FLOWS: usize = 4096;
const MAX_TCP_FLOWS_PER_CIRCUIT: usize = 512;
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Client packets waiting for one connection's task.
const TCP_FLOW_QUEUE: usize = 1024;
/// Packets without a connection wait this long for its SYN, which a mix may have
/// delayed or the network lost, and are then answered with a reset. The client
/// repeats a lost SYN sooner than that.
const TCP_WITHOUT_SYN: Duration = Duration::from_millis(2500);
const MAX_TCP_WITHOUT_SYN: usize = 1024;
const MAX_PACKETS_WITHOUT_SYN: usize = 64;
/// Circuits whose speed is remembered.
const MAX_PATHS: usize = 4096;
type Paths = std::collections::HashMap<[u8; 8], (Arc<Path>, std::time::Instant)>;

#[derive(Clone)]
pub struct ExitForwarder {
    /// Direct socket for sending Sphinx-wrapped replies back to daemon
    socket: Option<Arc<tokio::net::UdpSocket>>,
    tcp_flows: TcpFlows,
    /// Packets that came before their connection's SYN.
    tcp_early: Arc<Mutex<std::collections::HashMap<TcpFlowKey, Vec<Vec<u8>>>>>,
    /// What is known about the way back to each circuit's client.
    paths: Arc<Mutex<Paths>>,
}

impl Default for ExitForwarder {
    fn default() -> Self {
        Self::new()
    }
}

impl ExitForwarder {
    pub fn new() -> Self {
        Self {
            socket: None,
            tcp_flows: TcpFlows::default(),
            tcp_early: Arc::default(),
            paths: Arc::default(),
        }
    }

    /// Attach the node's UDP socket so the forwarder can send replies directly.
    /// Must be called before forward_packet() for replies to work.
    pub fn with_socket(mut self, socket: Arc<tokio::net::UdpSocket>) -> Self {
        self.socket = Some(socket);
        self
    }

    /// Runtime-4 — V3-native sibling of `forward_packet`. Reuses the same
    /// TCP-connect/UDP-bind mechanics and the same `build_tcp_reply_ip`/
    /// `build_udp_reply_ip` packet builders the classical path already
    /// uses, but replies as a real authenticated V3 `WireCell`
    /// (`onion_bwd::build_exit_return_cell_segment`) sent to the circuit's
    /// upstream hop, instead of classical `MSG_SPHINX_REPLY`.
    ///
    /// Does not touch `self.table`/`ForwardTable` at all: unlike the
    /// classical path, a V3 reply does not need a port-keyed lookup to find
    /// its way back to the right circuit — the reply-routing context
    /// (`V3ReplyCtx`) is carried directly in the spawned task's closure, so
    /// no shared table entry, and no ephemeral-port NAT rewrite, is needed
    /// for that purpose. Outbound sockets still get their own OS-assigned
    /// ephemeral port automatically, exactly as the classical TCP branch
    /// already relies on implicitly.
    pub async fn forward_packet_v3(
        &self,
        pkt: &[u8],
        policy: &ExitPolicy,
        v3_ctx: V3ReplyCtx,
    ) -> Option<()> {
        let flow = FlowKey::from_packet(pkt)?;
        let protocol = flow.protocol;
        if protocol != 6 && protocol != 17 {
            return None;
        }

        let tun_gw_v6 = IpAddr::V6(crate::ip_pkt::EXIT_TUN_IPV6);
        let (dst_ip, dst_port) = if flow.dst_ip == IpAddr::V4(TUN_GATEWAY_IP) && flow.dst_port == 53
        {
            (UPSTREAM_DNS_V4.parse::<SocketAddr>().ok()?.ip(), 53u16)
        } else if flow.dst_ip == tun_gw_v6 && flow.dst_port == 53 {
            (UPSTREAM_DNS_V6.parse::<SocketAddr>().ok()?.ip(), 53u16)
        } else {
            (flow.dst_ip, flow.dst_port)
        };

        // Phase 5: every outbound V3 TCP/UDP request MUST continue through
        // the existing Safe Exit policy before any connection is attempted
        // — the same `ExitPolicy` (SSRF/private-network/DMCA-category
        // blocking) the SOCKS5 path already enforces (`socks5.rs`), reused
        // verbatim, not weakened or duplicated.
        if let PolicyVerdict::Block { reason: _ } = policy.check_egress(dst_ip, dst_port) {
            crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
            refuse(pkt, &v3_ctx).await;
            return None;
        }

        match protocol {
            17 => {
                let off = crate::ip_pkt::l4_offset(pkt)?;
                let payload = pkt[off + 8..].to_vec();
                let dst = SocketAddr::new(dst_ip, dst_port);
                let any = if dst.is_ipv4() {
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                } else {
                    IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                };
                let sock = tokio::net::UdpSocket::bind((any, 0)).await.ok()?;
                sock.send_to(&payload, dst).await.ok()?;
                let orig_ip = flow.src_ip;
                let orig_port = flow.src_port;
                tokio::spawn(async move {
                    let mut buf = [0u8; 65536];
                    // Multiple datagrams: keep listening until the flow
                    // goes idle, not just a single reply (Phase 4/8 item 5).
                    loop {
                        let (n, from_addr) =
                            match tokio::time::timeout(UDP_IDLE_TIMEOUT, sock.recv_from(&mut buf))
                                .await
                            {
                                Ok(Ok(r)) => r,
                                _ => break,
                            };
                        if let Some(ip_pkt) =
                            build_udp_reply_ip(&buf[..n], from_addr, orig_ip, orig_port)
                        {
                            send_v3_backward_ip(&v3_ctx, &ip_pkt).await;
                        }
                    }
                });
                crate::obs::event_exit_forward(crate::obs::ExitTrafficKind::Udp);
            }
            6 => {
                let destination = SocketAddr::new(dst_ip, dst_port);
                if !self.forward_tcp(pkt, flow, destination, v3_ctx.clone()) {
                    refuse(pkt, &v3_ctx).await;
                }
                crate::obs::event_exit_forward(crate::obs::ExitTrafficKind::Tcp);
            }
            _ => {}
        }
        Some(())
    }

    /// What is known about the way back over a circuit.
    fn path_to(&self, ctx: &V3ReplyCtx) -> Arc<Path> {
        const FORGET: Duration = Duration::from_secs(600);
        let now = std::time::Instant::now();
        let mut paths = lock(&self.paths);
        if paths.len() >= MAX_PATHS {
            paths.retain(|_, (_, used)| used.elapsed() < FORGET);
        }
        if paths.len() >= MAX_PATHS && !paths.contains_key(&ctx.cid) {
            return Arc::new(Path::new(ctx.slots.clock()));
        }
        let known =
            (paths.entry(ctx.cid)).or_insert_with(|| (Arc::new(Path::new(ctx.slots.clock())), now));
        known.1 = now;
        known.0.clone()
    }

    /// Keep a packet whose connection does not exist, in case its SYN is still
    /// on the way. Otherwise the connection is over, for instance because the
    /// client moved to a new circuit, and it should learn that.
    fn keep_for_syn(&self, pkt: &[u8], key: TcpFlowKey, ctx: V3ReplyCtx) {
        const RST: u8 = 0x04;
        let mut early = lock(&self.tcp_early);
        if let Some(waiting) = early.get_mut(&key) {
            if waiting.len() < MAX_PACKETS_WITHOUT_SYN {
                waiting.push(pkt.to_vec());
            }
            return;
        }
        let is_reset = crate::ip_pkt::l4_offset(pkt)
            .and_then(|off| pkt.get(off + 13))
            .is_none_or(|flags| flags & RST != 0);
        if is_reset || early.len() >= MAX_TCP_WITHOUT_SYN {
            return;
        }
        let reset = reset_for(pkt);
        early.insert(key.clone(), vec![pkt.to_vec()]);
        drop(early);
        let early = self.tcp_early.clone();
        tokio::spawn(async move {
            tokio::time::sleep(TCP_WITHOUT_SYN).await;
            let still_waiting = lock(&early).remove(&key).is_some();
            if let Some(reset) = reset.filter(|_| still_waiting) {
                send_v3_backward_ip(&ctx, &reset).await;
            }
        });
    }

    /// Give a client's TCP packet to its connection, opening one for a SYN.
    /// Returns false if there are too many already.
    fn forward_tcp(
        &self,
        pkt: &[u8],
        flow: FlowKey,
        destination: SocketAddr,
        ctx: V3ReplyCtx,
    ) -> bool {
        let key = (flow, ctx.cid);
        let (tx, rx) = {
            let mut flows = self.tcp_flows.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(open) = flows.get(&key) {
                // A full queue drops the packet and TCP sends it again.
                let _ = open.try_send(pkt.to_vec());
                return true;
            }
            if !is_syn(pkt) {
                drop(flows);
                self.keep_for_syn(pkt, key, ctx);
                return true;
            }
            let same_circuit = flows.keys().filter(|(_, cid)| *cid == ctx.cid).count();
            if flows.len() >= MAX_TCP_FLOWS || same_circuit >= MAX_TCP_FLOWS_PER_CIRCUIT {
                crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
                return false;
            }
            // Entered before connecting, so that a repeated SYN joins the
            // queue instead of opening a second connection.
            let (tx, rx) = mpsc::channel(TCP_FLOW_QUEUE);
            flows.insert(key.clone(), tx.clone());
            (tx, rx)
        };
        let _ = tx.try_send(pkt.to_vec());
        let early = lock(&self.tcp_early).remove(&key);
        for packet in early.into_iter().flatten() {
            let _ = tx.try_send(packet);
        }
        drop(tx);
        let path = self.path_to(&ctx);
        let entry = TcpFlowEntry(self.tcp_flows.clone(), key);
        // The address the client dialled, which is the one it expects answers from.
        let dialled = SocketAddr::new(entry.1 .0.dst_ip, entry.1 .0.dst_port);
        let reset = reset_for(pkt);
        tokio::spawn(async move {
            let _entry = entry;
            let connecting = tokio::net::TcpStream::connect(destination);
            let failure = match tokio::time::timeout(TCP_CONNECT_TIMEOUT, connecting).await {
                Ok(Ok(stream)) => {
                    let (to_client, mut packets) = mpsc::channel::<Vec<u8>>(64);
                    let send = async {
                        while let Some(packet) = packets.recv().await {
                            send_v3_backward_ip(&ctx, &packet).await;
                        }
                    };
                    let _ = stream.set_nodelay(true);
                    let end = End {
                        local: dialled,
                        start: Start::Answer,
                        path: Some(path),
                        broken: CancellationToken::new(),
                        answered: None,
                    };
                    tokio::join!(carry(end, rx, to_client, stream), send);
                    return;
                }
                // The kind and number only: an io::Error's text can carry the
                // address, which must not be logged.
                Ok(Err(e)) => format!("{:?} errno={:?}", e.kind(), e.raw_os_error()),
                Err(_) => "timed out".to_string(),
            };
            eprintln!("[exit] TCP connect failed: {failure}; answering with a reset");
            crate::obs::event_transport_send_failed();
            if let Some(reset) = reset {
                send_v3_backward_ip(&ctx, &reset).await;
            }
        });
        true
    }
}

/// Tell the client at once that a connection will not be made. It may have told
/// its program already that it is open.
async fn refuse(pkt: &[u8], ctx: &V3ReplyCtx) {
    if let Some(reset) = is_syn(pkt).then(|| reset_for(pkt)).flatten() {
        send_v3_backward_ip(ctx, &reset).await;
    }
}

fn lock<T>(shared: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(|e| e.into_inner())
}

/// The reset that answers `pkt`, for a connection that does not exist.
pub(crate) fn reset_for(pkt: &[u8]) -> Option<Vec<u8>> {
    const RST_ACK: u8 = 0x14;
    let flow = FlowKey::from_packet(pkt)?;
    let off = crate::ip_pkt::l4_offset(pkt)?;
    let word = |at: usize| -> Option<u32> {
        let bytes = pkt.get(off + at..off + at + 4)?;
        Some(u32::from_be_bytes(bytes.try_into().ok()?))
    };
    // What the other side expects next: after a SYN, one past the number that it
    // has chosen for us or that it does not check.
    let opening = u32::from(is_syn(pkt));
    crate::ip_pkt::build_tcp_segment(
        flow.dst_ip,
        flow.dst_port,
        flow.src_ip,
        flow.src_port,
        word(8)?.wrapping_add(opening),
        word(4)?.wrapping_add(opening),
        RST_ACK,
        &[],
    )
}

/// Reply-routing context for `ExitForwarder::forward_packet_v3` — the V3
/// analogue of the classical path's `(reply_to, circuit_id, reply_key)`
/// trio, carrying real session state instead of a Sphinx reply key.
#[derive(Clone)]
pub struct V3ReplyCtx {
    /// The owning session's current-epoch keys (ADR 0038 §2). Read at send
    /// time, so a flow that outlives an epoch rollover seals its later
    /// backward cells under the new epoch; the cell's `epoch` field is
    /// taken from the same snapshot, so keys and epoch never disagree.
    pub keys: crate::circuit::V3KeyCell,
    pub hdr_key: [u8; 32],
    pub hop_index: u8,
    pub cid: [u8; 8],
    /// Independent, monotonically increasing backward-direction sequence
    /// counter — MUST NOT reuse the triggering forward cell's sequence for
    /// more than one backward cell (nonce-reuse hazard: `apply_layer`'s
    /// ChaCha20 keystream is keyed only by `(hop_index, epoch, sequence)`,
    /// so any two backward cells for the same hop/epoch/sequence would XOR
    /// under an identical keystream). Shared (`Arc`) with the owning
    /// `V3RelaySession` so every backward cell for a circuit — across every
    /// concurrent flow — draws from one unbroken counter.
    pub bwd_sequence: std::sync::Arc<std::sync::atomic::AtomicU64>,
    pub upstream: SocketAddr,
    pub socket: std::sync::Arc<tokio::net::UdpSocket>,
    /// On a steady circuit replies wait here for the client's clock (ADR 0055).
    pub slots: Arc<crate::steady::Slots>,
}

async fn send_v3_backward_ip(ctx: &V3ReplyCtx, ip_packet: &[u8]) {
    if ip_packet.is_empty() {
        return;
    }
    if ip_packet.len() <= crate::onion_bwd::MAX_BWD_IP_LEN {
        send_v3_segment(ctx, ip_packet, 0, 0).await;
        return;
    }
    // Oversized single packet (rare — TCP reads are already bounded to fit;
    // large single UDP datagrams are the realistic case here): split across
    // multiple backward cells using the already-frozen §9.4/§10.3
    // redundancy-header fields (architecture §10.3 item 3, the spec's own
    // fallback tier). Bounded to the client's 8-segment reassembly window
    // (`bwd_reassembly::MAX_SEGMENTS`) — a set the client could never
    // complete is dropped here rather than partially transmitted.
    let chunks: Vec<&[u8]> = ip_packet.chunks(crate::onion_bwd::MAX_BWD_IP_LEN).collect();
    if chunks.len() as u32 > crate::bwd_reassembly::MAX_SEGMENTS {
        return;
    }
    let n = chunks.len();
    for (i, chunk) in chunks.iter().enumerate() {
        let flags = if i + 1 < n {
            crate::onion_fwd::FLAG_SEGMENT_CONTINUES
        } else {
            0
        };
        send_v3_segment(ctx, chunk, flags, i as u32).await;
    }
}

async fn send_v3_segment(ctx: &V3ReplyCtx, chunk: &[u8], flags: u16, segment_id: u32) {
    if ctx.slots.is_steady() {
        let item = crate::steady::Item {
            body: chunk.to_vec(),
            flags,
            segment: segment_id,
        };
        return ctx.slots.put(item).await;
    }
    send_v3_cell(ctx, chunk, flags, segment_id).await;
}

/// The cells that one cell from the client earns on a steady circuit. Their
/// number never depends on what is waiting.
pub(crate) async fn send_steady_replies(ctx: &V3ReplyCtx) {
    ctx.slots.cell_came(std::time::Instant::now());
    for _ in 0..ctx.slots.replies() {
        let item = ctx
            .slots
            .next(crate::onion_bwd::MAX_BWD_IP_LEN)
            .unwrap_or_else(crate::steady::Item::cover_back);
        send_v3_cell(ctx, &item.body, item.flags, item.segment).await;
    }
}

async fn send_v3_cell(ctx: &V3ReplyCtx, chunk: &[u8], flags: u16, segment_id: u32) {
    let seq = ctx
        .bwd_sequence
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    // Circuit torn down (DESTROY): nothing more is sealed for it.
    let Some(keys) = crate::circuit::current_keys(&ctx.keys) else {
        return;
    };
    if let Ok(cell) = crate::onion_bwd::build_exit_return_cell_segment(
        &keys,
        &ctx.hdr_key,
        ctx.hop_index,
        ctx.cid,
        keys.epoch,
        seq,
        chunk,
        flags,
        segment_id,
    ) {
        let _ = ctx.socket.send_to(&cell.serialize(), ctx.upstream).await;
    }
}

// ---------------------------------------------------------------------------
// Reply packet builders
// ---------------------------------------------------------------------------

pub(crate) fn build_udp_reply_ip(
    udp_payload: &[u8],
    from: SocketAddr,
    dst_ip: IpAddr,
    dst_port: u16,
) -> Option<Vec<u8>> {
    match (from.ip(), dst_ip) {
        (IpAddr::V4(src_ip), IpAddr::V4(dst_v4)) => {
            build_udp_reply(udp_payload, src_ip, src_port_from(from), dst_v4, dst_port)
        }
        (IpAddr::V6(src_ip), IpAddr::V6(dst_v6)) => {
            build_udp_reply_v6(udp_payload, src_ip, from.port(), dst_v6, dst_port)
        }
        _ => None,
    }
}

fn src_port_from(from: SocketAddr) -> u16 {
    from.port()
}

/// Build a minimal IPv4/UDP reply packet from raw UDP payload.
fn build_udp_reply(
    udp_payload: &[u8],
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
) -> Option<Vec<u8>> {
    let udp_len = (8 + udp_payload.len()) as u16;
    let total = 20 + 8 + udp_payload.len();

    let mut pkt = vec![0u8; total];
    // IP header
    pkt[0] = 0x45; // version=4 ihl=5
    pkt[2] = (total >> 8) as u8;
    pkt[3] = (total & 0xff) as u8;
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    // IP checksum
    let ip_ck = internet_checksum(&pkt[..20]);
    pkt[10] = (ip_ck >> 8) as u8;
    pkt[11] = (ip_ck & 0xff) as u8;
    // UDP header
    pkt[20] = (src_port >> 8) as u8;
    pkt[21] = (src_port & 0xff) as u8;
    pkt[22] = (dst_port >> 8) as u8;
    pkt[23] = (dst_port & 0xff) as u8;
    pkt[24] = (udp_len >> 8) as u8;
    pkt[25] = (udp_len & 0xff) as u8;
    // UDP payload
    pkt[28..].copy_from_slice(udp_payload);
    // UDP checksum
    let udp_ck = udp_checksum_v4(&pkt, 20);
    pkt[26] = (udp_ck >> 8) as u8;
    pkt[27] = (udp_ck & 0xff) as u8;

    Some(pkt)
}

fn build_udp_reply_v6(
    udp_payload: &[u8],
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
) -> Option<Vec<u8>> {
    let udp_len = (8 + udp_payload.len()) as u16;
    let total = 40 + 8 + udp_payload.len();
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x60;
    pkt[4] = ((total - 40) >> 8) as u8;
    pkt[5] = ((total - 40) & 0xff) as u8;
    pkt[6] = 17;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src_ip.octets());
    pkt[24..40].copy_from_slice(&dst_ip.octets());
    pkt[40] = (src_port >> 8) as u8;
    pkt[41] = (src_port & 0xff) as u8;
    pkt[42] = (dst_port >> 8) as u8;
    pkt[43] = (dst_port & 0xff) as u8;
    pkt[44] = (udp_len >> 8) as u8;
    pkt[45] = (udp_len & 0xff) as u8;
    pkt[48..].copy_from_slice(udp_payload);
    let udp_ck = udp_checksum_v6(&pkt, 40);
    pkt[46] = (udp_ck >> 8) as u8;
    pkt[47] = (udp_ck & 0xff) as u8;
    Some(pkt)
}

// ---------------------------------------------------------------------------
// Detect exit node's own IP
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TCP V3 bypass remediation — focused tests (CRITICAL_TCP_V3_BYPASS_
// REMEDIATION_REPORT.md §11). These exercise the real
// `forward_packet_v3` TCP branch end-to-end: a real local TCP
// destination, real ML-KEM-768/X25519 V3 session keys from a real
// handshake, and real `onion_bwd`/`wire_cell` encryption on every
// backward cell captured off a real UDP socket — the same primitives
// `node_loop.rs` and `daemon.rs` use in production, not a stand-in. The
// cross-CID/cross-circuit and WireCell-authentication/replay claims that
// are properties of the *shared* transport (unchanged by this
// remediation) are already covered by
// `tests/runtime4_general_tcp_udp_return_tests.rs`; what's new here is
// specific to `V3TcpFlow`'s own CID scoping and the TCP handshake/seq/ack
// synthesis this remediation added.
// ---------------------------------------------------------------------------
#[cfg(test)]
mod v3_tcp_bridge_tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    struct SessionPair {
        client_side: crate::handshake_engine::V3SessionKeys,
        relay_side: crate::handshake_engine::V3SessionKeys,
    }

    async fn single_hop_session_pair(salt: u8) -> SessionPair {
        let (relay_pk, relay_sk) = crate::crypto::generate_keypair();
        let relay_pq = crate::crypto::pq_generate_keypair();
        let relay_mlkem_ek: [u8; 1184] = relay_pq.ek.as_slice().try_into().unwrap();
        let relay_fingerprint = [salt; 32];
        let consensus_hash = [salt.wrapping_add(1); 32];
        let network_id = 1u32;
        let epoch = 0u16;
        let hop_index = 0u8;
        let cid = [salt; 8];

        let relay_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_sock.local_addr().unwrap();
        let client_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let relay_sk_c = relay_sk;
        let relay_pk_c = relay_pk;
        let relay_mlkem_c = relay_mlkem_ek;
        let relay_fp_c = relay_fingerprint;
        let hash_c = consensus_hash;

        let relay_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (n, from) = relay_sock.recv_from(&mut buf).await.unwrap();
            let cell = crate::wire_cell::WireCell::parse(&buf[..n]).unwrap();
            let (resp_cell, relay_keys) = crate::handshake_runtime::relay_handle_v3_create(
                &cell,
                &relay_sk_c,
                &relay_pk_c,
                &relay_mlkem_c,
                &relay_fp_c,
                network_id,
                &hash_c,
            )
            .unwrap();
            relay_sock
                .send_to(&resp_cell.serialize(), from)
                .await
                .unwrap();
            relay_keys
        });

        let client_keys = crate::handshake_runtime::client_handshake_v3(
            &client_sock,
            relay_addr,
            hop_index,
            cid,
            epoch,
            network_id,
            &relay_fingerprint,
            &relay_pk,
            &relay_mlkem_ek,
            &consensus_hash,
            std::time::Duration::from_secs(5),
        )
        .await
        .unwrap();

        let relay_keys = relay_task.await.unwrap();
        SessionPair {
            client_side: client_keys,
            relay_side: relay_keys,
        }
    }

    /// Build a real `V3ReplyCtx` whose backward cells are sent, real UDP
    /// wire bytes and all, to `upstream_sock` — the test's own "client".
    async fn test_ctx(sess: &SessionPair, cid: [u8; 8]) -> (V3ReplyCtx, tokio::net::UdpSocket) {
        let exit_sock =
            std::sync::Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let upstream_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_sock.local_addr().unwrap();
        let ctx = V3ReplyCtx {
            keys: crate::circuit::new_key_cell(std::sync::Arc::new(sess.relay_side.clone())),
            hdr_key: sess.relay_side.hdr,
            hop_index: 0,
            cid,
            bwd_sequence: std::sync::Arc::new(AtomicU64::new(1)),
            upstream: upstream_addr,
            slots: Arc::default(),
            socket: exit_sock,
        };
        (ctx, upstream_sock)
    }

    /// Receive one backward WireCell off `upstream_sock` and open it with
    /// the client-side session keys — exactly what `daemon.rs`'s inbound
    /// task does with a real hop's reply.
    async fn recv_and_open(
        upstream_sock: &tokio::net::UdpSocket,
        sess: &SessionPair,
    ) -> (crate::onion_fwd::RedundancyHeader, Vec<u8>) {
        let mut buf = [0u8; 4096];
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            upstream_sock.recv_from(&mut buf),
        )
        .await
        .expect("backward cell must arrive")
        .unwrap();
        let cell = crate::wire_cell::WireCell::parse(&buf[..n]).unwrap();
        crate::onion_bwd::client_peel_and_open_return_cell(
            std::slice::from_ref(&sess.client_side),
            &cell,
        )
        .unwrap()
    }

    fn permissive_policy() -> ExitPolicy {
        ExitPolicy {
            block_private_ip: false,
            ..Default::default()
        }
    }

    const SYN: u8 = 0x02;
    const RST: u8 = 0x04;
    const PSH_ACK: u8 = 0x18;

    fn packet(port: u16, to: SocketAddr, seq: u32, ack: u32, flags: u8, data: &[u8]) -> Vec<u8> {
        let client = IpAddr::V4(Ipv4Addr::new(10, 7, 0, 2));
        crate::ip_pkt::build_tcp_segment(client, port, to.ip(), to.port(), seq, ack, flags, data)
            .unwrap()
    }

    /// Sequence number, acknowledgement, flags and data of an IPv4 packet.
    fn parts(ip: &[u8]) -> (u32, u32, u8, &[u8]) {
        let word = |at: usize| u32::from_be_bytes(ip[at..at + 4].try_into().unwrap());
        let data = 20 + (ip[32] >> 4) as usize * 4;
        (word(24), word(28), ip[33], &ip[data..])
    }

    /// Echoes everything, and counts its connections.
    async fn echo_server() -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = accepted.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        (at, accepted)
    }

    async fn stays_silent(sock: &tokio::net::UdpSocket) -> bool {
        let mut buf = [0u8; 64];
        tokio::time::timeout(Duration::from_millis(300), sock.recv_from(&mut buf))
            .await
            .is_err()
    }

    /// ADR 0055: what goes to the client depends on what came from it, and not on
    /// how much is waiting.
    #[tokio::test]
    async fn a_steady_circuit_answers_every_cell_with_the_same_number() {
        let sess = single_hop_session_pair(0xD9).await;
        let (ctx, up) = test_ctx(&sess, [0xD9; 8]).await;
        let site = SocketAddr::from(([192, 0, 2, 1], 443));
        let reply = |n: usize| packet(5000, site, 1, 1, 0x10, &vec![7; n]);
        // Not steady yet: a reply leaves at once.
        send_v3_backward_ip(&ctx, &reply(0)).await;
        assert_eq!(recv_and_open(&up, &sess).await.1, reply(0));
        ctx.slots.make_steady(4);
        for waiting in [0, 1, 3, 60] {
            for _ in 0..waiting {
                send_v3_backward_ip(&ctx, &reply(1000)).await;
                send_v3_backward_ip(&ctx, &reply(0)).await;
            }
            assert!(stays_silent(&up).await, "nothing leaves by itself");
            let mut found = 0;
            for _ in 0..16 {
                send_steady_replies(&ctx).await;
                for _ in 0..4 {
                    let (header, body) = recv_and_open(&up, &sess).await;
                    if header.flags & crate::onion_fwd::FLAG_COVER == 0 {
                        found += crate::steady::packets(header.flags, &body).count();
                    } else {
                        assert!(body.is_empty());
                    }
                }
                assert!(up.try_recv(&mut [0; 9]).is_err(), "four, and not one more");
            }
            assert_eq!(found, 2 * waiting);
        }
    }

    /// Two circuits use the same addresses and ports. Each gets a connection
    /// of its own, and the answer to one never reaches the other.
    #[tokio::test]
    async fn data_round_trips_and_never_crosses_circuits() {
        let (to, accepted) = echo_server().await;
        let forwarder = ExitForwarder::new();
        let policy = permissive_policy();
        let sess_a = single_hop_session_pair(0xD1).await;
        let sess_b = single_hop_session_pair(0xD2).await;
        let (ctx_a, up_a) = test_ctx(&sess_a, [0xD1; 8]).await;
        let (ctx_b, up_b) = test_ctx(&sess_b, [0xD2; 8]).await;

        let syn = packet(55200, to, 100, 0, SYN, &[]);
        forwarder
            .forward_packet_v3(&syn, &policy, ctx_a.clone())
            .await;
        let (_, answer) = recv_and_open(&up_a, &sess_a).await;
        let (isn, ack, flags, _) = parts(&answer);
        assert_eq!((ack, flags), (101, 0x12), "a real SYN-ACK");
        forwarder.forward_packet_v3(&syn, &policy, ctx_b).await;
        let _ = recv_and_open(&up_b, &sess_b).await;
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 2);

        let data = packet(55200, to, 101, isn.wrapping_add(1), PSH_ACK, b"from-A");
        forwarder.forward_packet_v3(&data, &policy, ctx_a).await;
        loop {
            let (_, ip) = recv_and_open(&up_a, &sess_a).await;
            let (_, ack, _, data) = parts(&ip);
            assert_eq!(ack, 107);
            if !data.is_empty() {
                assert_eq!(data, b"from-A");
                break;
            }
        }
        // B may repeat its SYN-ACK later, but not within this time.
        assert!(stays_silent(&up_b).await);
    }

    /// A lost SYN-ACK is one lost cell: the client asks again, gets the same
    /// answer, and the exit opens no second connection.
    #[tokio::test]
    async fn a_repeated_syn_gets_the_same_answer_from_one_connection() {
        let (to, accepted) = echo_server().await;
        let forwarder = ExitForwarder::new();
        let policy = permissive_policy();
        let sess = single_hop_session_pair(0xC7).await;
        let (ctx, up) = test_ctx(&sess, [0xC7; 8]).await;
        let syn = packet(55777, to, 4242, 0, SYN, &[]);
        forwarder
            .forward_packet_v3(&syn, &policy, ctx.clone())
            .await;
        let (_, first) = recv_and_open(&up, &sess).await;
        forwarder.forward_packet_v3(&syn, &policy, ctx).await;
        let (_, again) = recv_and_open(&up, &sess).await;
        assert_eq!(parts(&first).0, parts(&again).0);
        assert_eq!(parts(&first).1, 4243);
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_refused_connection_is_answered_with_a_reset() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = listener.local_addr().unwrap();
        drop(listener);
        let forwarder = ExitForwarder::new();
        let sess = single_hop_session_pair(0xE2).await;
        let (ctx, up) = test_ctx(&sess, [0xE2; 8]).await;
        let syn = packet(50000, to, 7, 0, SYN, &[]);
        forwarder
            .forward_packet_v3(&syn, &permissive_policy(), ctx)
            .await;
        let (_, ip) = recv_and_open(&up, &sess).await;
        assert_eq!(parts(&ip).1, 8);
        assert_eq!(parts(&ip).2 & RST, RST);
        tokio::task::yield_now().await;
        assert!(forwarder.tcp_flows.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn one_circuit_cannot_take_every_connection() {
        let (to, accepted) = echo_server().await;
        let forwarder = ExitForwarder::new();
        let policy = permissive_policy();
        let sess = single_hop_session_pair(0xE1).await;
        let (ctx, up) = test_ctx(&sess, [0xE1; 8]).await;
        let (tx, _rx) = mpsc::channel(1);
        let fill = |n: usize, cid: [u8; 8]| {
            let mut flows = forwarder.tcp_flows.lock().unwrap();
            for i in 0..n {
                let key = FlowKey {
                    protocol: 6,
                    src_ip: IpAddr::V4(Ipv4Addr::new(10, 7, 0, 2)),
                    src_port: 1 + i as u16,
                    dst_ip: to.ip(),
                    dst_port: to.port(),
                };
                flows.insert((key, cid), tx.clone());
            }
        };
        let syn = packet(59999, to, 1, 0, SYN, &[]);
        fill(MAX_TCP_FLOWS_PER_CIRCUIT, [0xE1; 8]);
        forwarder
            .forward_packet_v3(&syn, &policy, ctx.clone())
            .await;
        // At its limit the circuit gets a refusal and not silence.
        assert!(is_reset(&recv_and_open(&up, &sess).await.1));
        forwarder.tcp_flows.lock().unwrap().clear();
        fill(MAX_TCP_FLOWS, [0; 8]);
        forwarder.forward_packet_v3(&syn, &policy, ctx).await;
        assert!(is_reset(&recv_and_open(&up, &sess).await.1));
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    fn is_reset(packet: &[u8]) -> bool {
        packet[33] & 0x04 != 0
    }

    #[tokio::test]
    async fn a_forbidden_destination_is_refused_at_once() {
        let (to, accepted) = echo_server().await;
        let sess = single_hop_session_pair(0xE2).await;
        let (ctx, up) = test_ctx(&sess, [0xE2; 8]).await;
        let policy = ExitPolicy::default();
        let forwarder = ExitForwarder::new();
        let syn = packet(59998, to, 1, 0, SYN, &[]);
        forwarder
            .forward_packet_v3(&syn, &policy, ctx.clone())
            .await;
        assert!(is_reset(&recv_and_open(&up, &sess).await.1));
        // Only the SYN is answered, or every packet would cost one.
        let data = packet(59998, to, 2, 1, 0x18, b"data");
        forwarder.forward_packet_v3(&data, &policy, ctx).await;
        assert!(stays_silent(&up).await);
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}

#[cfg(test)]
mod egress_chokepoint_tests {
    use super::*;

    #[test]
    fn check_egress_is_the_one_policy_entry_point() {
        let p = ExitPolicy::default();
        assert!(matches!(
            p.check_egress(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)), 443),
            PolicyVerdict::Block { .. }
        ));
        assert_eq!(
            p.check_egress(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443),
            PolicyVerdict::Allow
        );
        // Every exit datapath goes through it (source check — the paths live
        // in different modules and must not grow their own rules again).
        let fwd = include_str!("forwarder.rs");
        let socks = include_str!("../client_runtime/socks5.rs");
        assert!(
            fn_body(fwd, "pub async fn forward_packet_v3(").contains("check_egress("),
            "forward_packet_v3 must call check_egress"
        );
        assert!(!socks.contains(".check_ip(") && !socks.contains("policy.check("));
    }

    fn fn_body<'a>(src: &'a str, sig: &str) -> &'a str {
        let start = src.find(sig).unwrap();
        let rest = &src[start + sig.len()..];
        let end = rest.find("\n    pub ").unwrap_or(rest.len());
        &rest[..end]
    }
}
