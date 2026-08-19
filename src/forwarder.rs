// src/forwarder.rs
//! Exit node IP forwarder — TCP/UDP connection tracking.
#![allow(dead_code)]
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

use crate::accounting::AccountingMetrics;
use dirs_next::home_dir as dirs_home_dir;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Ephemeral port range for NAT rewriting
const EPHEMERAL_START: u16 = 40_000;
const EPHEMERAL_END: u16 = 60_000;

/// UDP flow expires after 30s of inactivity
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// TCP flow expires after 5min of inactivity
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Max concurrent tracked flows (prevent table exhaustion)
const MAX_FLOWS: usize = 4096;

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

#[derive(Debug, Clone)]
pub struct FlowEntry {
    /// Original client flow (before NAT rewrite)
    pub original: FlowKey,
    /// Ephemeral source port assigned to this flow on the exit node
    pub ephemeral_port: u16,
    /// Where to send the reply (circuit upstream address)
    pub reply_to: SocketAddr,
    /// Circuit ID for reply routing
    pub circuit_id: u32,
    /// 32-byte key used to MAC MSG_SPHINX_REPLY packets on this flow
    pub reply_key: [u8; 32],
    /// Last activity — used for expiry
    pub last_seen: Instant,
    /// Protocol-specific timeout
    pub timeout: Duration,
}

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

    pub fn check_ip(&self, dst_ip: IpAddr, dst_port: u16) -> PolicyVerdict {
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

    pub fn check(&self, dst_ip: std::net::Ipv4Addr, dst_port: u16) -> PolicyVerdict {
        self.check_ip(IpAddr::V4(dst_ip), dst_port)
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

#[derive(Debug, Default)]
pub struct ForwardTable {
    /// ephemeral_port → FlowEntry
    by_port: HashMap<u16, FlowEntry>,
    /// FlowKey → ephemeral_port (to avoid creating duplicate entries)
    by_flow: HashMap<FlowKey, u16>,
    /// Next ephemeral port to try (wraps around)
    next_port: u16,
}

impl ForwardTable {
    pub fn new() -> Self {
        Self {
            by_port: HashMap::new(),
            by_flow: HashMap::new(),
            next_port: EPHEMERAL_START,
        }
    }

    /// Insert or refresh a flow. Returns the ephemeral port to use.
    /// Returns None if the table is full.
    pub fn insert(
        &mut self,
        flow: FlowKey,
        reply_to: SocketAddr,
        circuit_id: u32,
        reply_key: [u8; 32],
    ) -> Option<u16> {
        // Already tracked?
        if let Some(&ep) = self.by_flow.get(&flow) {
            if let Some(entry) = self.by_port.get_mut(&ep) {
                entry.last_seen = Instant::now();
                return Some(ep);
            }
        }

        // Table full?
        if self.by_port.len() >= MAX_FLOWS {
            self.expire();
            if self.by_port.len() >= MAX_FLOWS {
                eprintln!("[forwarder] Table full ({} flows) — dropping", MAX_FLOWS);
                return None;
            }
        }

        // Allocate a fresh ephemeral port
        let ep = self.alloc_port()?;
        let timeout = if flow.protocol == 6 {
            TCP_IDLE_TIMEOUT
        } else {
            UDP_IDLE_TIMEOUT
        };
        let entry = FlowEntry {
            original: flow.clone(),
            ephemeral_port: ep,
            reply_to,
            circuit_id,
            reply_key,
            last_seen: Instant::now(),
            timeout,
        };
        self.by_port.insert(ep, entry);
        self.by_flow.insert(flow, ep);
        Some(ep)
    }

    /// Look up a flow by the ephemeral port (for reply routing).
    pub fn lookup_by_port(&mut self, port: u16) -> Option<&FlowEntry> {
        let entry = self.by_port.get_mut(&port)?;
        entry.last_seen = Instant::now();
        self.by_port.get(&port)
    }

    /// Remove expired entries.
    pub fn expire(&mut self) {
        let now = Instant::now();
        let expired: Vec<u16> = self
            .by_port
            .iter()
            .filter(|(_, e)| now.duration_since(e.last_seen) > e.timeout)
            .map(|(&p, _)| p)
            .collect();
        for port in expired {
            if let Some(entry) = self.by_port.remove(&port) {
                self.by_flow.remove(&entry.original);
            }
        }
    }

    fn alloc_port(&mut self) -> Option<u16> {
        let start = self.next_port;
        loop {
            let p = self.next_port;
            self.next_port = if self.next_port >= EPHEMERAL_END {
                EPHEMERAL_START
            } else {
                self.next_port + 1
            };
            if !self.by_port.contains_key(&p) {
                return Some(p);
            }
            if self.next_port == start {
                return None; // full
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Packet rewriting helpers
// ---------------------------------------------------------------------------

pub fn rewrite_src_ip(pkt: &[u8], new_src_ip: IpAddr, new_src_port: u16) -> Option<Vec<u8>> {
    if crate::ip_pkt::is_ipv4(pkt) {
        let IpAddr::V4(new_src_ip) = new_src_ip else {
            return None;
        };
        let ihl = crate::ip_pkt::ipv4_header_len(pkt);
        if pkt.len() < ihl + 8 {
            return None;
        }
        let mut p = pkt.to_vec();
        p[12..16].copy_from_slice(&new_src_ip.octets());
        p[ihl] = (new_src_port >> 8) as u8;
        p[ihl + 1] = (new_src_port & 0xff) as u8;
        p[10] = 0;
        p[11] = 0;
        let ip_ck = internet_checksum(&p[..ihl]);
        p[10] = (ip_ck >> 8) as u8;
        p[11] = (ip_ck & 0xff) as u8;
        fix_transport_checksum_v4(&mut p, ihl);
        Some(p)
    } else if crate::ip_pkt::is_ipv6(pkt) {
        let IpAddr::V6(new_src_ip) = new_src_ip else {
            return None;
        };
        let off = 40;
        if pkt.len() < off + 8 {
            return None;
        }
        let mut p = pkt.to_vec();
        p[8..24].copy_from_slice(&new_src_ip.octets());
        p[off] = (new_src_port >> 8) as u8;
        p[off + 1] = (new_src_port & 0xff) as u8;
        fix_transport_checksum_v6(&mut p, off);
        Some(p)
    } else {
        None
    }
}

fn fix_transport_checksum_v4(pkt: &mut [u8], ihl: usize) {
    if pkt.len() < ihl + 8 {
        return;
    }
    let protocol = pkt[9];
    match protocol {
        17 => {
            pkt[ihl + 6] = 0;
            pkt[ihl + 7] = 0;
            let ck = udp_checksum_v4(pkt, ihl);
            pkt[ihl + 6] = (ck >> 8) as u8;
            pkt[ihl + 7] = (ck & 0xff) as u8;
        }
        6 => {
            pkt[ihl + 16] = 0;
            pkt[ihl + 17] = 0;
            let ck = tcp_checksum_v4(pkt, ihl);
            pkt[ihl + 16] = (ck >> 8) as u8;
            pkt[ihl + 17] = (ck & 0xff) as u8;
        }
        _ => {}
    }
}

fn fix_transport_checksum_v6(pkt: &mut [u8], off: usize) {
    if pkt.len() < off + 8 {
        return;
    }
    let protocol = pkt[6];
    match protocol {
        17 => {
            pkt[off + 6] = 0;
            pkt[off + 7] = 0;
            let ck = udp_checksum_v6(pkt, off);
            pkt[off + 6] = (ck >> 8) as u8;
            pkt[off + 7] = (ck & 0xff) as u8;
        }
        6 => {
            pkt[off + 16] = 0;
            pkt[off + 17] = 0;
            let ck = tcp_checksum_v6(pkt, off);
            pkt[off + 16] = (ck >> 8) as u8;
            pkt[off + 17] = (ck & 0xff) as u8;
        }
        _ => {}
    }
}

/// RFC 1071 checksum over a byte slice.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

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

fn tcp_checksum_v4(pkt: &[u8], ihl: usize) -> u16 {
    let src_ip = &pkt[12..16];
    let dst_ip = &pkt[16..20];
    let tcp_len = (pkt.len() - ihl) as u16;
    let mut pseudo = Vec::with_capacity(12 + pkt.len() - ihl);
    pseudo.extend_from_slice(src_ip);
    pseudo.extend_from_slice(dst_ip);
    pseudo.push(0);
    pseudo.push(6); // TCP
    pseudo.extend_from_slice(&tcp_len.to_be_bytes());
    pseudo.extend_from_slice(&pkt[ihl..]);
    internet_checksum(&pseudo)
}

fn tcp_checksum_v6(pkt: &[u8], off: usize) -> u16 {
    let tcp_len = (pkt.len() - off) as u16;
    let mut pseudo = Vec::with_capacity(40 + (pkt.len() - off));
    pseudo.extend_from_slice(&pkt[8..24]);
    pseudo.extend_from_slice(&pkt[24..40]);
    pseudo.extend_from_slice(&tcp_len.to_be_bytes());
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&pkt[off..]);
    internet_checksum(&pseudo)
}

// ---------------------------------------------------------------------------
// ExitForwarder — the public-facing API used by node.rs
// ---------------------------------------------------------------------------

const TUN_GATEWAY_IP: Ipv4Addr = Ipv4Addr::new(10, 7, 0, 1);
const UPSTREAM_DNS_V4: &str = "8.8.8.8:53";
const UPSTREAM_DNS_V6: &str = "[2001:4860:4860::8888]:53";

/// Shared state for the exit node's IP forwarder.
/// Clone this and pass it into the node's packet handler.
/// Persistent TCP connections keyed by 5-tuple
type TcpConnTable =
    Arc<Mutex<std::collections::HashMap<FlowKey, Arc<tokio::sync::Mutex<tokio::net::TcpStream>>>>>;

#[derive(Clone)]
pub struct ExitForwarder {
    // API-07: std::sync::Mutex is intentional here — the lock is never held
    // across an .await point. All critical sections are short synchronous
    // operations (insert, remove, lookup). If we ever hold the lock across
    // an await we must switch to tokio::sync::Mutex.
    table: Arc<Mutex<ForwardTable>>,
    exit_ip: Ipv4Addr,
    exit_ip6: Option<Ipv6Addr>,
    /// Direct socket for sending Sphinx-wrapped replies back to daemon
    socket: Option<Arc<tokio::net::UdpSocket>>,
    /// Persistent TCP connections: FlowKey → TcpStream
    /// std::sync::Mutex intentional — lock is never held across .await
    tcp_conns: TcpConnTable,
    acct_metrics: Option<Arc<AccountingMetrics>>,
}

impl ExitForwarder {
    /// Create a new forwarder. `exit_ip` should be the node's own IP.
    pub fn new(exit_ip: Ipv4Addr) -> Self {
        Self {
            table: Arc::new(Mutex::new(ForwardTable::new())),
            exit_ip,
            exit_ip6: detect_local_ipv6(),
            socket: None,
            tcp_conns: Arc::new(Mutex::new(std::collections::HashMap::new())),
            acct_metrics: None,
        }
    }

    /// Attach the node's UDP socket so the forwarder can send replies directly.
    /// Must be called before forward_packet() for replies to work.
    pub fn with_socket(mut self, socket: Arc<tokio::net::UdpSocket>) -> Self {
        self.socket = Some(socket);
        self
    }

    pub fn with_acct_metrics(mut self, metrics: Arc<AccountingMetrics>) -> Self {
        self.acct_metrics = Some(metrics);
        self
    }

    /// Forward an IP packet received from the circuit to the real internet.
    /// Replies are sent directly to reply_to via the attached socket,
    /// wrapped in [MSG_SPHINX][padded_ip_packet] so the daemon's inbound
    /// task recognises them.
    pub async fn forward_packet(
        &self,
        pkt: &[u8],
        reply_to: SocketAddr, // daemon's UDP return address
        circuit_id: u32,
        reply_tx: tokio::sync::mpsc::Sender<(u32, Vec<u8>, SocketAddr)>,
        reply_key: [u8; 32],
    ) -> Option<()> {
        let flow = FlowKey::from_packet(pkt)?;
        let protocol = flow.protocol;

        // Only handle TCP (6) and UDP (17) — ICMP handled separately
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

        let ep = {
            let mut table = self.table.lock().unwrap();
            table.expire();
            table.insert(flow.clone(), reply_to, circuit_id, reply_key)?
        };

        let nat_src = match flow.src_ip {
            IpAddr::V4(_) => IpAddr::V4(self.exit_ip),
            IpAddr::V6(_) => self
                .exit_ip6
                .map(IpAddr::V6)
                .unwrap_or(IpAddr::V4(self.exit_ip)),
        };
        let rewritten = rewrite_src_ip(pkt, nat_src, ep)?;

        if let Some(ref m) = self.acct_metrics {
            m.total_bytes_exited
                .fetch_add(pkt.len() as u64, std::sync::atomic::Ordering::Relaxed);
        }

        match protocol {
            17 => {
                let off = crate::ip_pkt::l4_offset(&rewritten)?;
                let payload = rewritten[off + 8..].to_vec();
                let dst = SocketAddr::new(dst_ip, dst_port);

                let bind_addr = format!("0.0.0.0:{}", ep);
                match StdUdpSocket::bind(&bind_addr) {
                    Ok(sock) => {
                        sock.set_nonblocking(true).ok();
                        let _ = sock.send_to(&payload, dst);
                        // Spawn a brief listener for the reply
                        let table = self.table.clone();
                        let ep_copy = ep;
                        let node_sock = self.socket.clone();
                        tokio::spawn(async move {
                            let sock = tokio::net::UdpSocket::from_std(sock).ok()?;
                            let mut buf = [0u8; 65536];
                            if let Ok(Ok((n, from_addr))) =
                                tokio::time::timeout(UDP_IDLE_TIMEOUT, sock.recv_from(&mut buf))
                                    .await
                            {
                                let entry = {
                                    let mut t = table.lock().unwrap();
                                    t.lookup_by_port(ep_copy).cloned()
                                };
                                if let Some(e) = entry {
                                    let reply_ip = build_udp_reply_ip(
                                        &buf[..n],
                                        from_addr,
                                        e.original.src_ip,
                                        e.original.src_port,
                                    );
                                    if let Some(ip_pkt) = reply_ip {
                                        // Send directly via node socket as Sphinx reply
                                        // This bypasses the circuit table lookup —
                                        // same as how ICMP replies are sent at the exit.
                                        if let Some(ref s) = node_sock {
                                            let padded = crate::packet::pad_to_cell(&ip_pkt);
                                            let mac = crate::sphinx::compute_reply_mac(
                                                &e.reply_key,
                                                &padded,
                                            );
                                            let mut out = vec![crate::packet::MSG_SPHINX_REPLY];
                                            out.extend_from_slice(&padded);
                                            out.extend_from_slice(&mac);
                                            let _ = s.send_to(&out, e.reply_to).await;
                                            crate::obs::event_backward_relay_reply();
                                        } else {
                                            // Fallback: use reply channel
                                            let _ = reply_tx
                                                .send((e.circuit_id, ip_pkt, e.reply_to))
                                                .await;
                                        }
                                    }
                                }
                            }
                            Some(())
                        });
                        crate::obs::event_exit_forward(crate::obs::ExitTrafficKind::Udp);
                    }
                    Err(e) => {
                        eprintln!("[forwarder] UDP bind ep={} failed: {}", ep, e);
                        return None;
                    }
                }
            }
            6 => {
                // TCP: bidirectional proxy via persistent TcpStream per 5-tuple
                // The flow key uniquely identifies this TCP connection.
                // On first packet (SYN or first data), open a TcpStream.
                // On subsequent packets, write payload to the existing stream.
                // Reply bytes are wrapped in IP/TCP and sent directly via
                // the node socket as MSG_SPHINX to reply_to.
                let off = crate::ip_pkt::l4_offset(&rewritten)?;
                let tcp_flags = if rewritten.len() > off + 13 {
                    rewritten[off + 13]
                } else {
                    0
                };
                let tcp_off = ((rewritten[off + 12] >> 4) as usize) * 4;
                let payload = if rewritten.len() > off + tcp_off {
                    rewritten[off + tcp_off..].to_vec()
                } else {
                    vec![]
                };
                let is_syn = tcp_flags & 0x02 != 0;
                let is_fin = tcp_flags & 0x01 != 0;
                let is_rst = tcp_flags & 0x04 != 0;

                let dst_sock = SocketAddr::new(dst_ip, dst_port);

                // Look up or create TcpStream for this flow
                let stream_opt = {
                    let tc = self.tcp_conns.lock().unwrap();
                    tc.get(&flow).cloned()
                };

                if is_rst || is_fin {
                    // Close any existing connection
                    let mut tc = self.tcp_conns.lock().unwrap();
                    tc.remove(&flow);
                } else if stream_opt.is_none() && (is_syn || !payload.is_empty()) {
                    // New connection — spawn a task that opens TcpStream and proxies
                    let tcp_conns = self.tcp_conns.clone();
                    let node_sock = self.socket.clone();
                    let orig_ip = flow.src_ip;
                    let orig_port = flow.src_port;
                    let reply_addr = reply_to;
                    let flow_clone = flow.clone();
                    let tcp_reply_key = reply_key;

                    // Get the entry for reply_to (already inserted above in table)
                    tokio::spawn(async move {
                        use tokio::io::{AsyncReadExt, AsyncWriteExt};
                        match tokio::time::timeout(
                            std::time::Duration::from_secs(10),
                            tokio::net::TcpStream::connect(dst_sock),
                        )
                        .await
                        {
                            Ok(Ok(stream)) => {
                                let stream = std::sync::Arc::new(tokio::sync::Mutex::new(stream));
                                {
                                    let mut tc = tcp_conns.lock().unwrap();
                                    tc.insert(flow_clone.clone(), stream.clone());
                                }
                                // Write initial payload if any
                                if !payload.is_empty() {
                                    let mut s = stream.lock().await;
                                    let _ = s.write_all(&payload).await;
                                }
                                // Read loop — send replies back via node socket
                                loop {
                                    let mut buf = vec![0u8; 16384];
                                    let n = {
                                        let mut s = stream.lock().await;
                                        match tokio::time::timeout(
                                            TCP_IDLE_TIMEOUT,
                                            s.read(&mut buf),
                                        )
                                        .await
                                        {
                                            Ok(Ok(n)) => n,
                                            _ => 0,
                                        }
                                    };
                                    if n == 0 {
                                        // Connection closed or timed out
                                        let mut tc = tcp_conns.lock().unwrap();
                                        tc.remove(&flow_clone);
                                        break;
                                    }
                                    // Wrap in IP/TCP reply and send via node socket
                                    if let Some(ref s) = node_sock {
                                        if let Some(ip_pkt) = build_tcp_reply_ip(
                                            &buf[..n],
                                            dst_sock,
                                            orig_ip,
                                            orig_port,
                                        ) {
                                            let padded = crate::packet::pad_to_cell(&ip_pkt);
                                            let mac = crate::sphinx::compute_reply_mac(
                                                &tcp_reply_key,
                                                &padded,
                                            );
                                            let mut out = vec![crate::packet::MSG_SPHINX_REPLY];
                                            out.extend_from_slice(&padded);
                                            out.extend_from_slice(&mac);
                                            let _ = s.send_to(&out, reply_addr).await;
                                            crate::obs::event_backward_relay_reply();
                                        }
                                    }
                                }
                            }
                            Ok(Err(_e)) => {
                                crate::obs::event_transport_send_failed();
                            }
                            Err(_) => {
                                crate::obs::event_transport_send_failed();
                            }
                        }
                    });
                } else if let Some(stream) = stream_opt {
                    // Existing connection — write new payload
                    if !payload.is_empty() {
                        tokio::spawn(async move {
                            use tokio::io::AsyncWriteExt;
                            let mut s = stream.lock().await;
                            let _ = s.write_all(&payload).await;
                        });
                    }
                }
                crate::obs::event_exit_forward(crate::obs::ExitTrafficKind::Tcp);
            }
            _ => {}
        }
        Some(())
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
        if let PolicyVerdict::Block { reason: _ } = policy.check_ip(dst_ip, dst_port) {
            crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
            return None;
        }

        if let Some(ref m) = self.acct_metrics {
            m.total_bytes_exited
                .fetch_add(pkt.len() as u64, std::sync::atomic::Ordering::Relaxed);
        }

        match protocol {
            17 => {
                let off = crate::ip_pkt::l4_offset(pkt)?;
                let payload = pkt[off + 8..].to_vec();
                let dst = SocketAddr::new(dst_ip, dst_port);
                let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await.ok()?;
                sock.send_to(&payload, dst).await.ok()?;
                let orig_ip = flow.src_ip;
                let orig_port = flow.src_port;
                tokio::spawn(async move {
                    let mut buf = [0u8; 65536];
                    // Multiple datagrams: keep listening until the flow
                    // goes idle, not just a single reply (Phase 4/8 item 5).
                    loop {
                        let (n, from_addr) = match tokio::time::timeout(
                            UDP_IDLE_TIMEOUT,
                            sock.recv_from(&mut buf),
                        )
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
                let off = crate::ip_pkt::l4_offset(pkt)?;
                let tcp_flags = if pkt.len() > off + 13 { pkt[off + 13] } else { 0 };
                let tcp_off = ((pkt[off + 12] >> 4) as usize) * 4;
                let payload = if pkt.len() > off + tcp_off {
                    pkt[off + tcp_off..].to_vec()
                } else {
                    vec![]
                };
                let is_syn = tcp_flags & 0x02 != 0;
                let is_fin = tcp_flags & 0x01 != 0;
                let is_rst = tcp_flags & 0x04 != 0;
                let dst_sock = SocketAddr::new(dst_ip, dst_port);

                let stream_opt = {
                    let tc = self.tcp_conns.lock().unwrap();
                    tc.get(&flow).cloned()
                };

                if is_rst || is_fin {
                    let mut tc = self.tcp_conns.lock().unwrap();
                    tc.remove(&flow);
                } else if stream_opt.is_none() && (is_syn || !payload.is_empty()) {
                    let tcp_conns = self.tcp_conns.clone();
                    let orig_ip = flow.src_ip;
                    let orig_port = flow.src_port;
                    let flow_clone = flow.clone();

                    tokio::spawn(async move {
                        use tokio::io::{AsyncReadExt, AsyncWriteExt};
                        match tokio::time::timeout(
                            std::time::Duration::from_secs(10),
                            tokio::net::TcpStream::connect(dst_sock),
                        )
                        .await
                        {
                            Ok(Ok(stream)) => {
                                let stream = std::sync::Arc::new(tokio::sync::Mutex::new(stream));
                                {
                                    let mut tc = tcp_conns.lock().unwrap();
                                    tc.insert(flow_clone.clone(), stream.clone());
                                }
                                if !payload.is_empty() {
                                    let mut s = stream.lock().await;
                                    let _ = s.write_all(&payload).await;
                                }
                                loop {
                                    // Bounded read: each chunk, once wrapped
                                    // in IP/TCP headers, must fit a single
                                    // backward cell (MAX_BWD_IP_LEN=1220)
                                    // without needing segmentation for the
                                    // common case — see the Runtime-4
                                    // completion report §8 for why this is
                                    // used instead of outbound-SYN MSS
                                    // clamping (architecture §10.3 item 1).
                                    let mut buf = vec![0u8; crate::onion_bwd::MAX_BWD_IP_LEN - 40];
                                    let n = {
                                        let mut s = stream.lock().await;
                                        match tokio::time::timeout(TCP_IDLE_TIMEOUT, s.read(&mut buf))
                                            .await
                                        {
                                            Ok(Ok(n)) => n,
                                            _ => 0,
                                        }
                                    };
                                    if n == 0 {
                                        let mut tc = tcp_conns.lock().unwrap();
                                        tc.remove(&flow_clone);
                                        break;
                                    }
                                    if let Some(ip_pkt) =
                                        build_tcp_reply_ip(&buf[..n], dst_sock, orig_ip, orig_port)
                                    {
                                        send_v3_backward_ip(&v3_ctx, &ip_pkt).await;
                                    }
                                }
                            }
                            _ => {
                                crate::obs::event_transport_send_failed();
                            }
                        }
                    });
                } else if let Some(stream) = stream_opt {
                    if !payload.is_empty() {
                        tokio::spawn(async move {
                            use tokio::io::AsyncWriteExt;
                            let mut s = stream.lock().await;
                            let _ = s.write_all(&payload).await;
                        });
                    }
                }
                crate::obs::event_exit_forward(crate::obs::ExitTrafficKind::Tcp);
            }
            _ => {}
        }
        Some(())
    }
}

/// Reply-routing context for `ExitForwarder::forward_packet_v3` — the V3
/// analogue of the classical path's `(reply_to, circuit_id, reply_key)`
/// trio, carrying real session state instead of a Sphinx reply key.
#[derive(Clone)]
pub struct V3ReplyCtx {
    pub keys: std::sync::Arc<crate::handshake_engine::V3SessionKeys>,
    pub hdr_key: [u8; 32],
    pub hop_index: u8,
    pub cid: [u8; 8],
    pub epoch: u16,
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
    let seq = ctx
        .bwd_sequence
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if let Ok(cell) = crate::onion_bwd::build_exit_return_cell_segment(
        &ctx.keys,
        &ctx.hdr_key,
        ctx.hop_index,
        ctx.cid,
        ctx.epoch,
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

pub(crate) fn build_tcp_reply_ip(
    tcp_payload: &[u8],
    from: SocketAddr,
    dst_ip: IpAddr,
    dst_port: u16,
) -> Option<Vec<u8>> {
    match (from.ip(), dst_ip) {
        (IpAddr::V4(src_ip), IpAddr::V4(dst_v4)) => {
            build_tcp_reply(tcp_payload, src_ip, from.port(), dst_v4, dst_port)
        }
        (IpAddr::V6(src_ip), IpAddr::V6(dst_v6)) => {
            build_tcp_reply_v6(tcp_payload, src_ip, from.port(), dst_v6, dst_port)
        }
        _ => None,
    }
}

/// Build a minimal IPv4/TCP reply packet from raw TCP payload.
fn build_tcp_reply(
    tcp_payload: &[u8],
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
) -> Option<Vec<u8>> {
    let total = 20 + 20 + tcp_payload.len(); // IP + TCP(min) + payload

    let mut pkt = vec![0u8; total];
    // IP header
    pkt[0] = 0x45;
    pkt[2] = (total >> 8) as u8;
    pkt[3] = (total & 0xff) as u8;
    pkt[8] = 64;
    pkt[9] = 6; // TCP
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let ip_ck = internet_checksum(&pkt[..20]);
    pkt[10] = (ip_ck >> 8) as u8;
    pkt[11] = (ip_ck & 0xff) as u8;
    // TCP header (minimal — ACK+PSH)
    pkt[20] = (src_port >> 8) as u8;
    pkt[21] = (src_port & 0xff) as u8;
    pkt[22] = (dst_port >> 8) as u8;
    pkt[23] = (dst_port & 0xff) as u8;
    pkt[32] = 0x50; // data offset = 5 (20 bytes)
    pkt[33] = 0x18; // PSH + ACK
    pkt[34] = 0xff; // window
    pkt[35] = 0xff;
    // TCP payload
    if !tcp_payload.is_empty() {
        pkt[40..].copy_from_slice(tcp_payload);
    }
    let tcp_ck = tcp_checksum_v4(&pkt, 20);
    pkt[36] = (tcp_ck >> 8) as u8;
    pkt[37] = (tcp_ck & 0xff) as u8;

    Some(pkt)
}

fn build_tcp_reply_v6(
    tcp_payload: &[u8],
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
) -> Option<Vec<u8>> {
    let total = 40 + 20 + tcp_payload.len();
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x60;
    pkt[4] = ((total - 40) >> 8) as u8;
    pkt[5] = ((total - 40) & 0xff) as u8;
    pkt[6] = 6;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src_ip.octets());
    pkt[24..40].copy_from_slice(&dst_ip.octets());
    pkt[40] = (src_port >> 8) as u8;
    pkt[41] = (src_port & 0xff) as u8;
    pkt[42] = (dst_port >> 8) as u8;
    pkt[43] = (dst_port & 0xff) as u8;
    pkt[52] = 0x50;
    pkt[53] = 0x18;
    pkt[54] = 0xff;
    pkt[55] = 0xff;
    if !tcp_payload.is_empty() {
        pkt[60..].copy_from_slice(tcp_payload);
    }
    let tcp_ck = tcp_checksum_v6(&pkt, 40);
    pkt[56] = (tcp_ck >> 8) as u8;
    pkt[57] = (tcp_ck & 0xff) as u8;
    Some(pkt)
}

// ---------------------------------------------------------------------------
// Detect exit node's own IP
// ---------------------------------------------------------------------------

/// Detect the local IP address to use as the exit node's source IP.
/// Prefers the first non-loopback IPv4 address found.
/// Falls back to 127.0.0.1 for localhost testing.
pub fn detect_local_ip() -> Ipv4Addr {
    // Try connecting to a public address to find our outbound IP
    if let Ok(sock) = StdUdpSocket::bind("0.0.0.0:0") {
        if sock.connect("8.8.8.8:80").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                if let IpAddr::V4(ip) = addr.ip() {
                    if !ip.is_loopback() {
                        return ip;
                    }
                }
            }
        }
    }
    Ipv4Addr::new(127, 0, 0, 1)
}

pub fn detect_local_ipv6() -> Option<Ipv6Addr> {
    if let Ok(sock) = StdUdpSocket::bind("[::]:0") {
        if sock.connect("[2001:4860:4860::8888]:80").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                if let IpAddr::V6(ip) = addr.ip() {
                    if !ip.is_loopback() {
                        return Some(ip);
                    }
                }
            }
        }
    }
    None
}
