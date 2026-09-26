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
use crate::ip_pkt::internet_checksum;
use dirs_next::home_dir as dirs_home_dir;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::sync::atomic::{AtomicU32, Ordering};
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

#[derive(Debug, Default)]
pub struct ForwardTable {
    /// ephemeral_port → FlowEntry
    by_port: HashMap<u16, FlowEntry>,
    /// FlowKey → ephemeral_port (to avoid creating duplicate entries)
    by_flow: HashMap<FlowKey, u16>,
}

impl ForwardTable {
    pub fn new() -> Self {
        Self {
            by_port: HashMap::new(),
            by_flow: HashMap::new(),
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

    /// Uniformly random ephemeral port (anchor EDS-009-T06): successive
    /// flows of one client must not get adjacent, groupable ports. Probes
    /// forward from a random start only when that port is taken.
    fn alloc_port(&mut self) -> Option<u16> {
        let span = u32::from(EPHEMERAL_END - EPHEMERAL_START) + 1;
        let start = rand::random::<u32>() % span;
        (0..span)
            .map(|i| EPHEMERAL_START + ((start + i) % span) as u16)
            .find(|p| !self.by_port.contains_key(p))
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

/// V3-only TCP flow state — carries real sequence/ack tracking so the
/// exit's synthesized reply packets form a genuine TCP stream the client's
/// real kernel TCP/IP stack will accept (CRITICAL_TCP_V3_BYPASS_REMEDIATION_REPORT.md).
/// Classical `TcpConnTable`/`tcp_conns` is untouched by this type.
#[derive(Clone)]
struct V3TcpFlow {
    /// Write half only. The read half is owned exclusively by this flow's
    /// read loop task (moved in at connect time, never shared) so that an
    /// in-flight destination read — which can legitimately block for up to
    /// `TCP_IDLE_TIMEOUT` — never holds a lock a concurrent client-data
    /// write also needs. A single `Mutex<TcpStream>` guarding both
    /// directions previously self-deadlocked: the read loop held the lock
    /// across its `.read().await`, so the write task (which must send the
    /// client's own request before the destination has anything to reply
    /// with) could never acquire it to write — a real destination echoing
    /// input would never be reached by any request/response protocol.
    write_half: Arc<tokio::sync::Mutex<tokio::net::tcp::OwnedWriteHalf>>,
    /// Next byte we expect from the client — our ACK number toward the client.
    client_seq: Arc<AtomicU32>,
    /// Next byte we send toward the client — our SEQ number toward the client.
    server_seq: Arc<AtomicU32>,
    /// The circuit that opened this flow. `FlowKey` is a bare 5-tuple with
    /// no circuit identity — without this, a stale flow left behind by one
    /// circuit could be silently reused (data spliced into, or torn down
    /// by) a different circuit that happens to reuse the same 5-tuple after
    /// rotation (Step 5: "flows cannot cross circuits... circuit rotation
    /// cannot silently reuse obsolete flow state"). Checked on every lookup
    /// in `forward_packet_v3` below.
    cid: [u8; 8],
}

// Keyed by (5-tuple, owning circuit CID), not the 5-tuple alone: a bare
// `FlowKey` key let a second circuit's SYN on the same reused 5-tuple
// silently overwrite (orphan) a still-live flow the first circuit owns —
// defeating the CID-scoped lookup filter below, which only stops a
// *read* from crossing circuits, not a same-key *insert* from clobbering
// another circuit's live entry.
type V3TcpConnTable = Arc<Mutex<std::collections::HashMap<(FlowKey, [u8; 8]), V3TcpFlow>>>;

/// Bound on concurrently tracked V3 TCP flows — mirrors `MAX_FLOWS` for the
/// classical `ForwardTable`, applied here too so a flood of SYNs cannot
/// exhaust exit memory via unbounded `v3_tcp_conns` growth.
const MAX_V3_TCP_FLOWS: usize = 4096;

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
    /// V3-only real-TCP-semantics flow table — separate from `tcp_conns`
    /// (the classical path's table) so this task's remediation cannot
    /// change classical `forward_packet` behavior at all. See
    /// `V3TcpFlow`/`forward_packet_v3`'s `protocol == 6` branch.
    v3_tcp_conns: V3TcpConnTable,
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
            v3_tcp_conns: Arc::new(Mutex::new(std::collections::HashMap::new())),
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
        policy: &ExitPolicy,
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

        // Same single chokepoint as the V3 and SOCKS5 paths — this path
        // previously applied no exit policy at all.
        if let PolicyVerdict::Block { reason: _ } = policy.check_egress(dst_ip, dst_port) {
            crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
            return None;
        }

        let ep = {
            let mut table = self.table.lock().unwrap_or_else(|e| e.into_inner());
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
                                            let mac = crate::hs_crypto::compute_reply_mac(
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
                                            let mac = crate::hs_crypto::compute_reply_mac(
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
        if let PolicyVerdict::Block { reason: _ } = policy.check_egress(dst_ip, dst_port) {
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
                let off = crate::ip_pkt::l4_offset(pkt)?;
                let tcp_flags = if pkt.len() > off + 13 {
                    pkt[off + 13]
                } else {
                    0
                };
                let tcp_off = ((pkt[off + 12] >> 4) as usize) * 4;
                let payload = if pkt.len() > off + tcp_off {
                    pkt[off + tcp_off..].to_vec()
                } else {
                    vec![]
                };
                let is_syn = tcp_flags & 0x02 != 0;
                let is_fin = tcp_flags & 0x01 != 0;
                let is_rst = tcp_flags & 0x04 != 0;
                // The client's own SYN sequence number — needed to build a
                // real SYN-ACK (ack = client_isn + 1), not just a flags byte.
                let client_seq_in_pkt = if pkt.len() > off + 8 {
                    u32::from_be_bytes([pkt[off + 4], pkt[off + 5], pkt[off + 6], pkt[off + 7]])
                } else {
                    0
                };
                let dst_sock = SocketAddr::new(dst_ip, dst_port);
                let orig_ip = flow.src_ip;
                let orig_port = flow.src_port;

                // CID-scoped lookup: a stale entry left by a different
                // circuit that happens to reuse this 5-tuple after rotation
                // must be invisible here — otherwise this circuit's data
                // could be spliced into (or could tear down) a real
                // destination stream it never opened. See `V3TcpFlow::cid`.
                let flow_opt = {
                    let tc = self.v3_tcp_conns.lock().unwrap();
                    tc.get(&(flow.clone(), v3_ctx.cid)).cloned()
                };

                if is_rst || is_fin {
                    let removed = {
                        let mut tc = self.v3_tcp_conns.lock().unwrap();
                        tc.remove(&(flow.clone(), v3_ctx.cid))
                    };
                    // Acknowledge the client's own FIN with a real FIN+ACK so
                    // its kernel completes a clean close instead of sitting
                    // in FIN_WAIT — the read-loop below does the same for a
                    // destination-initiated close.
                    if is_fin {
                        if let Some(flow_state) = removed {
                            let ack = client_seq_in_pkt.wrapping_add(1);
                            let seq = flow_state.server_seq.load(Ordering::Relaxed);
                            if let Some(ip_pkt) = build_v3_tcp_reply_ip(
                                &[],
                                dst_sock,
                                orig_ip,
                                orig_port,
                                seq,
                                ack,
                                0x11,
                            ) {
                                send_v3_backward_ip(&v3_ctx, &ip_pkt).await;
                            }
                        }
                    }
                } else if flow_opt.is_none() && is_syn {
                    // Step 5 — bounded flow table: refuse new flows once at
                    // capacity rather than growing v3_tcp_conns without limit.
                    let at_capacity = {
                        let tc = self.v3_tcp_conns.lock().unwrap();
                        tc.len() >= MAX_V3_TCP_FLOWS
                    };
                    if at_capacity {
                        crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
                        return Some(());
                    }

                    let v3_tcp_conns = self.v3_tcp_conns.clone();
                    let flow_clone = flow.clone();
                    let flow_cid = v3_ctx.cid;
                    let v3_ctx = v3_ctx.clone();
                    let client_isn = client_seq_in_pkt;

                    tokio::spawn(async move {
                        use tokio::io::AsyncReadExt;
                        match tokio::time::timeout(
                            std::time::Duration::from_secs(10),
                            tokio::net::TcpStream::connect(dst_sock),
                        )
                        .await
                        {
                            Ok(Ok(stream)) => {
                                let our_isn: u32 = rand::random();
                                let client_seq =
                                    Arc::new(AtomicU32::new(client_isn.wrapping_add(1)));
                                let server_seq = Arc::new(AtomicU32::new(our_isn.wrapping_add(1)));
                                // Split so the read loop below (which blocks
                                // on `.read()` for up to TCP_IDLE_TIMEOUT) and
                                // a concurrent client-data write never
                                // contend for the same lock — see the
                                // `V3TcpFlow::write_half` doc comment.
                                let (mut read_half, write_half) = stream.into_split();
                                let write_half = Arc::new(tokio::sync::Mutex::new(write_half));
                                {
                                    let mut tc = v3_tcp_conns.lock().unwrap();
                                    tc.insert(
                                        (flow_clone.clone(), flow_cid),
                                        V3TcpFlow {
                                            write_half: write_half.clone(),
                                            client_seq: client_seq.clone(),
                                            server_seq: server_seq.clone(),
                                            cid: flow_cid,
                                        },
                                    );
                                }
                                // Real TCP handshake completion: a genuine
                                // SYN-ACK through the V3 backward path before
                                // any data, so the client's real kernel TCP/IP
                                // stack — which sent a real SYN and is waiting
                                // for a real reply — accepts what follows
                                // instead of RSTing an unsolicited segment.
                                if let Some(synack) = build_v3_tcp_reply_ip(
                                    &[],
                                    dst_sock,
                                    orig_ip,
                                    orig_port,
                                    our_isn,
                                    client_isn.wrapping_add(1),
                                    0x12,
                                ) {
                                    send_v3_backward_ip(&v3_ctx, &synack).await;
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
                                    let read_result = tokio::time::timeout(
                                        TCP_IDLE_TIMEOUT,
                                        read_half.read(&mut buf),
                                    )
                                    .await;
                                    let n = match read_result {
                                        Ok(Ok(n)) => n,
                                        Ok(Err(_)) => {
                                            // Real error (e.g. destination RST)
                                            // — pass a RST through rather than
                                            // leaving the client's kernel to
                                            // time out silently.
                                            {
                                                let mut tc = v3_tcp_conns.lock().unwrap();
                                                // This task's own (flow, cid)
                                                // entry only — a different
                                                // circuit reusing this 5-tuple
                                                // has its own separate key and
                                                // is untouched.
                                                tc.remove(&(flow_clone.clone(), flow_cid));
                                            }
                                            let ack = client_seq.load(Ordering::Relaxed);
                                            let seq = server_seq.load(Ordering::Relaxed);
                                            if let Some(rst) = build_v3_tcp_reply_ip(
                                                &[],
                                                dst_sock,
                                                orig_ip,
                                                orig_port,
                                                seq,
                                                ack,
                                                0x04,
                                            ) {
                                                send_v3_backward_ip(&v3_ctx, &rst).await;
                                            }
                                            return;
                                        }
                                        Err(_) => 0, // idle timeout — treat as a clean close below
                                    };
                                    if n == 0 {
                                        {
                                            let mut tc = v3_tcp_conns.lock().unwrap();
                                            tc.remove(&(flow_clone.clone(), flow_cid));
                                        }
                                        let ack = client_seq.load(Ordering::Relaxed);
                                        let seq = server_seq.load(Ordering::Relaxed);
                                        if let Some(fin) = build_v3_tcp_reply_ip(
                                            &[],
                                            dst_sock,
                                            orig_ip,
                                            orig_port,
                                            seq,
                                            ack,
                                            0x11,
                                        ) {
                                            send_v3_backward_ip(&v3_ctx, &fin).await;
                                        }
                                        break;
                                    }
                                    let ack = client_seq.load(Ordering::Relaxed);
                                    let seq = server_seq.fetch_add(n as u32, Ordering::Relaxed);
                                    if let Some(ip_pkt) = build_v3_tcp_reply_ip(
                                        &buf[..n],
                                        dst_sock,
                                        orig_ip,
                                        orig_port,
                                        seq,
                                        ack,
                                        0x18,
                                    ) {
                                        send_v3_backward_ip(&v3_ctx, &ip_pkt).await;
                                    }
                                }
                            }
                            _ => {
                                crate::obs::event_transport_send_failed();
                                // Destination unreachable/refused/timed out —
                                // tell the client's real kernel with a RST
                                // instead of leaving it to hang waiting for a
                                // SYN-ACK that will never arrive.
                                if let Some(rst) = build_v3_tcp_reply_ip(
                                    &[],
                                    dst_sock,
                                    orig_ip,
                                    orig_port,
                                    0,
                                    client_isn.wrapping_add(1),
                                    0x14,
                                ) {
                                    send_v3_backward_ip(&v3_ctx, &rst).await;
                                }
                            }
                        }
                    });
                } else if let Some(flow_state) = flow_opt {
                    if !payload.is_empty() {
                        let ack = flow_state
                            .client_seq
                            .fetch_add(payload.len() as u32, Ordering::Relaxed)
                            .wrapping_add(payload.len() as u32);
                        let seq = flow_state.server_seq.load(Ordering::Relaxed);
                        let v3_ctx = v3_ctx.clone();
                        let write_half = flow_state.write_half.clone();
                        tokio::spawn(async move {
                            use tokio::io::AsyncWriteExt;
                            // Real ACK for the client's data — the exit now
                            // owns the real stream, so this is a genuine ACK,
                            // not the client-local fake one tun_stack.rs used
                            // to synthesize for a connection it never actually
                            // controlled the far end of.
                            if let Some(ack_pkt) = build_v3_tcp_reply_ip(
                                &[],
                                dst_sock,
                                orig_ip,
                                orig_port,
                                seq,
                                ack,
                                0x10,
                            ) {
                                send_v3_backward_ip(&v3_ctx, &ack_pkt).await;
                            }
                            // Locks only the write half — never contends with
                            // this flow's read loop, which owns the read half
                            // exclusively (see `V3TcpFlow::write_half`).
                            let mut w = write_half.lock().await;
                            let _ = w.write_all(&payload).await;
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

/// V3-only: build a TCP reply IP packet with real seq/ack/flags — the
/// authenticated-transport analogue of `build_tcp_reply_ip` above (kept
/// unmodified for the classical path), completing genuine TCP handshake
/// semantics so the client's real kernel TCP/IP stack accepts what
/// follows a SYN-ACK instead of RSTing an out-of-sequence segment.
/// Delegates to the shared `ip_pkt::build_tcp_segment` also used by
/// `socks5.rs`'s V3 synthetic-flow builder, rather than a third copy of
/// the same checksum/header logic.
fn build_v3_tcp_reply_ip(
    tcp_payload: &[u8],
    from: SocketAddr,
    dst_ip: IpAddr,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
) -> Option<Vec<u8>> {
    crate::ip_pkt::build_tcp_segment(
        from.ip(),
        from.port(),
        dst_ip,
        dst_port,
        seq,
        ack,
        flags,
        tcp_payload,
    )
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
        crate::onion_bwd::client_peel_and_open_return_cell(&[sess.client_side.clone()], &cell)
            .unwrap()
    }

    fn permissive_policy() -> ExitPolicy {
        ExitPolicy {
            block_private_ip: false,
            ..Default::default()
        }
    }

    // ── Items 8, 9, 10: real SYN → real exit-side connect → real SYN-ACK, ──
    // then real echoed data, both returned as genuine V3 backward cells the
    // client-side keys open to the exact same bytes an application sent.
    #[tokio::test]
    async fn syn_opens_a_real_destination_connection_and_data_round_trips_as_v3_backward_cells() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dst = listener.local_addr().unwrap();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 256];
                if let Ok(n) = sock.read(&mut buf).await {
                    let _ = sock.write_all(&buf[..n]).await;
                }
            }
        });

        let forwarder = ExitForwarder::new(Ipv4Addr::new(127, 0, 0, 1));
        let sess = single_hop_session_pair(0xC1).await;
        let cid = [0xC1u8; 8];
        let (ctx, upstream_sock) = test_ctx(&sess, cid).await;
        let policy = permissive_policy();

        let src_port = 55123u16;
        let client_isn = 1000u32;
        let syn = crate::ip_pkt::build_tcp_segment(
            IpAddr::V4(Ipv4Addr::new(10, 7, 0, 2)),
            src_port,
            dst.ip(),
            dst.port(),
            client_isn,
            0,
            0x02,
            &[],
        )
        .unwrap();
        forwarder
            .forward_packet_v3(&syn, &policy, ctx.clone())
            .await;

        let (_hdr, synack_ip) = recv_and_open(&upstream_sock, &sess).await;
        let off = 20; // IPv4, no options
        assert_eq!(
            synack_ip[off + 13] & 0x12,
            0x12,
            "must be a real SYN-ACK, not a hardcoded flags byte"
        );
        let synack_ack = u32::from_be_bytes([
            synack_ip[off + 8],
            synack_ip[off + 9],
            synack_ip[off + 10],
            synack_ip[off + 11],
        ]);
        assert_eq!(
            synack_ack,
            client_isn.wrapping_add(1),
            "SYN-ACK ack must be the client's real ISN + 1"
        );

        let payload = b"hello-through-v3";
        let data_pkt = crate::ip_pkt::build_tcp_segment(
            IpAddr::V4(Ipv4Addr::new(10, 7, 0, 2)),
            src_port,
            dst.ip(),
            dst.port(),
            client_isn.wrapping_add(1),
            0,
            0x18,
            payload,
        )
        .unwrap();
        forwarder
            .forward_packet_v3(&data_pkt, &policy, ctx.clone())
            .await;

        // First backward cell for the data packet is the exit's ACK of it;
        // the second carries the real destination's echoed bytes.
        let (_hdr, ack_ip) = recv_and_open(&upstream_sock, &sess).await;
        assert_eq!(ack_ip[off + 13] & 0x10, 0x10, "must ACK the client's data");
        let (_hdr, echo_ip) = recv_and_open(&upstream_sock, &sess).await;
        let tcp_off = ((echo_ip[off + 12] >> 4) as usize) * 4;
        assert_eq!(
            &echo_ip[off + tcp_off..],
            payload,
            "recovered bytes must equal what the real destination echoed"
        );
    }

    // ── Item 15 (TCP-specific): V3TcpFlow lookups are scoped to the ────────
    // owning circuit's CID — a different circuit reusing the identical
    // 5-tuple after rotation must open its own independent real connection,
    // never splice onto (or tear down) another circuit's live flow.
    #[tokio::test]
    async fn v3_tcp_flow_never_crosses_circuits_on_a_reused_five_tuple() {
        use std::sync::atomic::{AtomicUsize, Ordering as O};
        let accept_count = std::sync::Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dst = listener.local_addr().unwrap();
        {
            let accept_count = accept_count.clone();
            tokio::spawn(async move {
                loop {
                    if let Ok((mut sock, _)) = listener.accept().await {
                        accept_count.fetch_add(1, O::Relaxed);
                        tokio::spawn(async move {
                            use tokio::io::{AsyncReadExt, AsyncWriteExt};
                            let mut buf = [0u8; 256];
                            while let Ok(n) = sock.read(&mut buf).await {
                                if n == 0 {
                                    break;
                                }
                                let _ = sock.write_all(&buf[..n]).await;
                            }
                        });
                    } else {
                        break;
                    }
                }
            });
        }

        let forwarder = ExitForwarder::new(Ipv4Addr::new(127, 0, 0, 1));
        let sess_a = single_hop_session_pair(0xD1).await;
        let sess_b = single_hop_session_pair(0xD2).await;
        let cid_a = [0xD1u8; 8];
        let cid_b = [0xD2u8; 8];
        let (ctx_a, up_a) = test_ctx(&sess_a, cid_a).await;
        let (ctx_b, up_b) = test_ctx(&sess_b, cid_b).await;
        let policy = permissive_policy();

        // Identical 5-tuple for both circuits: same synthetic source port,
        // same destination — exactly the "reused after rotation" scenario.
        let src_ip = IpAddr::V4(Ipv4Addr::new(10, 7, 0, 2));
        let src_port = 55200u16;

        let syn_a = crate::ip_pkt::build_tcp_segment(
            src_ip,
            src_port,
            dst.ip(),
            dst.port(),
            100,
            0,
            0x02,
            &[],
        )
        .unwrap();
        forwarder
            .forward_packet_v3(&syn_a, &policy, ctx_a.clone())
            .await;
        let _ = recv_and_open(&up_a, &sess_a).await; // circuit A's SYN-ACK

        // Circuit B opens on the exact same 5-tuple while A's flow is still live.
        let syn_b = crate::ip_pkt::build_tcp_segment(
            src_ip,
            src_port,
            dst.ip(),
            dst.port(),
            200,
            0,
            0x02,
            &[],
        )
        .unwrap();
        forwarder
            .forward_packet_v3(&syn_b, &policy, ctx_b.clone())
            .await;
        let _ = recv_and_open(&up_b, &sess_b).await; // circuit B's own, independent SYN-ACK

        assert_eq!(
            accept_count.load(O::Relaxed),
            2,
            "circuit B must open its own real connection, never reuse circuit A's"
        );

        // Data sent under circuit A's CID must still reach A's connection,
        // not B's — proven by A's echo arriving on A's backward channel.
        let data_a = crate::ip_pkt::build_tcp_segment(
            src_ip,
            src_port,
            dst.ip(),
            dst.port(),
            101,
            0,
            0x18,
            b"from-A",
        )
        .unwrap();
        forwarder
            .forward_packet_v3(&data_a, &policy, ctx_a.clone())
            .await;
        let _ = recv_and_open(&up_a, &sess_a).await; // A's ACK of its own data
        let (_hdr, echo_a) = recv_and_open(&up_a, &sess_a).await;
        let off = 20;
        let tcp_off = ((echo_a[off + 12] >> 4) as usize) * 4;
        assert_eq!(&echo_a[off + tcp_off..], b"from-A");

        // Nothing was ever delivered to circuit B's backward channel for A's data.
        let mut probe = [0u8; 64];
        let none_for_b = tokio::time::timeout(
            std::time::Duration::from_millis(300),
            up_b.recv_from(&mut probe),
        )
        .await;
        assert!(
            none_for_b.is_err(),
            "circuit A's data must never surface on circuit B's backward channel"
        );
    }

    // ── Step 5 "memory usage bounded": v3_tcp_conns refuses new flows at ───
    // MAX_V3_TCP_FLOWS rather than growing without bound.
    #[tokio::test]
    async fn v3_tcp_flow_table_refuses_new_flows_at_capacity() {
        let forwarder = ExitForwarder::new(Ipv4Addr::new(127, 0, 0, 1));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dst = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                if listener.accept().await.is_err() {
                    break;
                }
            }
        });
        let stream = tokio::net::TcpStream::connect(dst).await.unwrap();
        let (_read_half, write_half) = stream.into_split();
        let filler = V3TcpFlow {
            write_half: std::sync::Arc::new(tokio::sync::Mutex::new(write_half)),
            client_seq: std::sync::Arc::new(AtomicU32::new(0)),
            server_seq: std::sync::Arc::new(AtomicU32::new(0)),
            cid: [0u8; 8],
        };
        {
            let mut tc = forwarder.v3_tcp_conns.lock().unwrap();
            for i in 0..MAX_V3_TCP_FLOWS {
                tc.insert(
                    (
                        FlowKey {
                            protocol: 6,
                            src_ip: IpAddr::V4(Ipv4Addr::new(10, 7, 0, 2)),
                            src_port: 40000u16.wrapping_add(i as u16),
                            dst_ip: dst.ip(),
                            dst_port: dst.port(),
                        },
                        [0u8; 8],
                    ),
                    filler.clone(),
                );
            }
        }

        let sess = single_hop_session_pair(0xE1).await;
        let (ctx, upstream_sock) = test_ctx(&sess, [0xE1u8; 8]).await;
        let policy = permissive_policy();
        let syn = crate::ip_pkt::build_tcp_segment(
            IpAddr::V4(Ipv4Addr::new(10, 7, 0, 2)),
            59999,
            dst.ip(),
            dst.port(),
            1,
            0,
            0x02,
            &[],
        )
        .unwrap();
        forwarder.forward_packet_v3(&syn, &policy, ctx).await;

        let table_len = forwarder.v3_tcp_conns.lock().unwrap().len();
        assert_eq!(
            table_len, MAX_V3_TCP_FLOWS,
            "a SYN at capacity must not grow the table"
        );
        let mut probe = [0u8; 64];
        let no_synack = tokio::time::timeout(
            std::time::Duration::from_millis(300),
            upstream_sock.recv_from(&mut probe),
        )
        .await;
        assert!(
            no_synack.is_err(),
            "a refused-at-capacity SYN must not produce a SYN-ACK"
        );
    }
}

#[cfg(test)]
mod egress_chokepoint_tests {
    use super::*;

    fn syn_to(dst: IpAddr, port: u16) -> Vec<u8> {
        crate::ip_pkt::build_tcp_segment(
            IpAddr::V4(Ipv4Addr::new(10, 7, 0, 2)),
            40_001,
            dst,
            port,
            1,
            0,
            0x02,
            &[],
        )
        .unwrap()
    }

    async fn classical(pkt: &[u8], policy: &ExitPolicy) -> (Option<()>, usize) {
        let f = ExitForwarder::new(Ipv4Addr::new(127, 0, 0, 1));
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let r = f
            .forward_packet(pkt, "127.0.0.1:9".parse().unwrap(), 1, tx, [0; 32], policy)
            .await;
        let flows = f
            .table
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .by_port
            .len();
        (r, flows)
    }

    #[tokio::test]
    async fn classical_exit_path_now_enforces_the_exit_policy() {
        let strict = ExitPolicy::default();
        for (dst, port) in [
            (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 80),
            (IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 443),
            (IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 80),
            (IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 25),
            (IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 6881),
        ] {
            let (r, flows) = classical(&syn_to(dst, port), &strict).await;
            assert!(r.is_none(), "{dst}:{port} must be refused");
            assert_eq!(
                flows, 0,
                "{dst}:{port}: refused before any flow state exists"
            );
        }
    }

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
        for (name, body) in [
            (
                "forward_packet",
                fn_body(fwd, "pub async fn forward_packet("),
            ),
            (
                "forward_packet_v3",
                fn_body(fwd, "pub async fn forward_packet_v3("),
            ),
        ] {
            assert!(
                body.contains("check_egress("),
                "{name} must call check_egress"
            );
        }
        assert_eq!(
            socks.matches("check_egress(").count(),
            2,
            "both SOCKS5 exit branches"
        );
        assert!(!socks.contains(".check_ip(") && !socks.contains("policy.check("));
    }

    fn fn_body<'a>(src: &'a str, sig: &str) -> &'a str {
        let start = src.find(sig).unwrap();
        let rest = &src[start + sig.len()..];
        let end = rest.find("\n    pub ").unwrap_or(rest.len());
        &rest[..end]
    }

    #[test]
    fn ephemeral_ports_are_random_unique_and_bounded() {
        let mut t = ForwardTable::new();
        let mut ports = Vec::new();
        for i in 0..200u16 {
            let flow = FlowKey {
                src_ip: IpAddr::V4(Ipv4Addr::new(10, 7, 0, 2)),
                src_port: 1000 + i,
                dst_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                dst_port: 443,
                protocol: 6,
            };
            let p = t
                .insert(flow, "127.0.0.1:9".parse().unwrap(), 1, [0; 32])
                .unwrap();
            assert!((EPHEMERAL_START..=EPHEMERAL_END).contains(&p));
            ports.push(p);
        }
        let mut sorted = ports.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), ports.len(), "no port handed out twice");
        let adjacent = ports
            .windows(2)
            .filter(|w| w[1] == w[0].wrapping_add(1))
            .count();
        assert!(
            adjacent < 5,
            "successive flows must not get adjacent ports ({adjacent}/199)"
        );
    }
}
