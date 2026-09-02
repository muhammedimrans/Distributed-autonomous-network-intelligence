//! P2P Node Discovery via Gossip Protocol.
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;

pub const PEER_TTL_SECS: i64 = 86_400;
pub const GOSSIP_INTERVAL_SECS: u64 = 30;
pub const GOSSIP_FANOUT: usize = 3;
pub const GOSSIP_MAX_PEERS: usize = 32;
/// Max new peers accepted from a single gossip message (Sybil cap)
pub const GOSSIP_MAX_NEW_PER_MSG: usize = 10;
/// Max peers accepted from a single IP across all messages
pub const GOSSIP_MAX_PER_SOURCE: usize = 5;
/// Max gossip message size in bytes (prevents oversized packet attacks)
pub const GOSSIP_MAX_MSG_BYTES: usize = 4096;
/// How long to remember a rate-limited source (seconds)
const RATE_WINDOW_SECS: i64 = 60;
const PEERS_FILE: &str = ".zero/peers.json";
const TYPE_GUARD: u8 = 0x01;
const TYPE_RELAY: u8 = 0x02;
const TYPE_EXIT: u8 = 0x03;
const TYPE_MIX: u8 = 0x04;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerInfo {
    pub address: String,
    pub node_type: String,
    pub last_seen: i64,
    pub public_key: String,
}
impl PeerInfo {
    pub fn is_stale(&self) -> bool {
        chrono::Utc::now().timestamp() - self.last_seen > PEER_TTL_SECS
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct PeerStore {
    peers: HashMap<String, PeerInfo>,
}
impl PeerStore {
    pub fn load() -> Self {
        let path = peers_path();
        if path.exists() {
            if let Ok(s) = std::fs::read_to_string(&path) {
                if let Ok(store) = serde_json::from_str::<PeerStore>(&s) {
                    println!("[gossip] Loaded {} peers", store.peers.len());
                    return store;
                }
            }
        }
        println!("[gossip] Starting with empty peer list");
        Self::default()
    }
    pub fn save(&self) {
        let path = peers_path();
        if let Some(p) = path.parent() {
            let _ = std::fs::create_dir_all(p);
        }
        if let Ok(s) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(&path, s);
        }
    }
    pub fn upsert(&mut self, peer: PeerInfo) -> bool {
        let is_new = !self.peers.contains_key(&peer.address);
        self.peers.insert(peer.address.clone(), peer);
        is_new
    }
    pub fn merge(&mut self, peers: Vec<PeerInfo>) -> usize {
        peers.into_iter().filter(|p| self.upsert(p.clone())).count()
    }
    pub fn expire(&mut self) -> usize {
        let before = self.peers.len();
        self.peers.retain(|_, p| !p.is_stale());
        before - self.peers.len()
    }
    pub fn sample(&self, n: usize, exclude: &str) -> Vec<PeerInfo> {
        use rand::seq::SliceRandom;
        let mut live: Vec<&PeerInfo> = self
            .peers
            .values()
            .filter(|p| !p.is_stale() && p.address != exclude)
            .collect();
        live.shuffle(&mut rand::thread_rng());
        live.into_iter().take(n).cloned().collect()
    }

    pub fn count(&self) -> usize {
        self.peers.len()
    }
    pub fn to_remote_nodes(&self) -> Vec<crate::directory::RemoteNode> {
        self.peers
            .values()
            .filter(|p| !p.is_stale())
            .map(|p| crate::directory::RemoteNode {
                public_key: p.public_key.clone(),
                address: p.address.clone(),
                node_type: p.node_type.clone(),
                bandwidth: 100,
                uptime: 1.0,
                weight: 50,
                online: true,
                ed25519_pk: String::new(),
                ml_dsa65_pk: String::new(),
                x25519_pk: String::new(),
                ml_kem_768: String::new(),
                fingerprint: String::new(),
                family: Vec::new(),
                stake: crate::descriptor::Stake::default(),
                // Gossip-sourced peer, no verified consensus descriptor —
                // see RemoteNode::revoked's doc comment.
                revoked: false,
                network_attribution: None,
            })
            .collect()
    }
}

pub fn encode_gossip(peers: &[PeerInfo]) -> Vec<u8> {
    let count = peers.len().min(GOSSIP_MAX_PEERS) as u16;
    let mut buf = Vec::new();
    buf.extend_from_slice(&count.to_be_bytes());
    for peer in peers.iter().take(GOSSIP_MAX_PEERS) {
        let addr = peer.address.as_bytes();
        let al = addr.len().min(255) as u8;
        buf.push(al);
        buf.extend_from_slice(&addr[..al as usize]);
        buf.push(type_to_byte(&peer.node_type));
        buf.extend_from_slice(&peer.last_seen.to_be_bytes());
        let pk = peer.public_key.as_bytes();
        let pl = pk.len().min(255) as u8;
        buf.push(pl);
        buf.extend_from_slice(&pk[..pl as usize]);
    }
    buf
}

pub fn decode_gossip(data: &[u8]) -> Option<Vec<PeerInfo>> {
    if data.len() < 2 {
        return None;
    }
    let count = u16::from_be_bytes(data[0..2].try_into().ok()?) as usize;
    let mut offset = 2usize;
    // F8: don't trust the attacker-controlled wire `count` for a large upfront
    // allocation; the loop below still bounds-checks against actual data length,
    // so well-formed-message parsing is unaffected -- this only caps the hint.
    let mut peers = Vec::with_capacity(count.min(GOSSIP_MAX_NEW_PER_MSG));
    for _ in 0..count {
        if offset >= data.len() {
            break;
        }
        let al = data[offset] as usize;
        offset += 1;
        if offset + al > data.len() {
            break;
        }
        let address = String::from_utf8(data[offset..offset + al].to_vec()).ok()?;
        offset += al;
        if offset >= data.len() {
            break;
        }
        let node_type = byte_to_type(data[offset]);
        offset += 1;
        if offset + 8 > data.len() {
            break;
        }
        let last_seen = i64::from_be_bytes(data[offset..offset + 8].try_into().ok()?);
        offset += 8;
        let pk = if offset < data.len() {
            let pl = data[offset] as usize;
            offset += 1;
            if offset + pl <= data.len() {
                let s = String::from_utf8(data[offset..offset + pl].to_vec()).unwrap_or_default();
                offset += pl;
                s
            } else {
                String::new()
            }
        } else {
            String::new()
        };
        peers.push(PeerInfo {
            address,
            node_type,
            last_seen,
            public_key: pk,
        });
    }
    Some(peers)
}

pub fn start_gossip_task(
    socket: Arc<UdpSocket>,
    peers: Arc<RwLock<PeerStore>>,
    my_addr: String,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let mut interval =
            tokio::time::interval(std::time::Duration::from_secs(GOSSIP_INTERVAL_SECS));
        interval.tick().await;
        loop {
            tokio::select! { _ = cancel.cancelled() => break, _ = interval.tick() => {} }
            let mut store = peers.write().await;
            let expired = store.expire();
            if expired > 0 {
                println!("[gossip] Expired {} stale peers", expired);
                store.save();
            }
            let targets = store.sample(GOSSIP_FANOUT, &my_addr);
            let payload = store.sample(GOSSIP_MAX_PEERS, &my_addr);
            drop(store);
            if targets.is_empty() {
                continue;
            }
            let mut msg = vec![crate::packet::MSG_GOSSIP];
            msg.extend_from_slice(&encode_gossip(&payload));
            for t in &targets {
                if let Ok(addr) = t.address.parse::<SocketAddr>() {
                    let _ = socket.send_to(&msg, addr).await;
                }
            }
            println!(
                "[gossip] Gossiped {} peers to {} nodes",
                payload.len(),
                targets.len()
            );
        }
    });
}

pub async fn handle_gossip(
    data: &[u8],
    from: SocketAddr,
    peers: &Arc<RwLock<PeerStore>>,
    my_addr: &str,
    limiter: &Arc<tokio::sync::Mutex<GossipRateLimiter>>,
) -> usize {
    // 1. Enforce max message size
    if data.len() > GOSSIP_MAX_MSG_BYTES {
        return 0;
    }

    // 2. Decode
    let incoming = match decode_gossip(data) {
        Some(p) => p,
        None => {
            return 0;
        }
    };

    // 3. Cap peers-per-message (Sybil flood prevention)
    let incoming: Vec<PeerInfo> = incoming.into_iter().take(GOSSIP_MAX_NEW_PER_MSG).collect();

    // 4. Validate each peer address — drop malformed/private entries
    let incoming: Vec<PeerInfo> = incoming
        .into_iter()
        .filter(|p| is_valid_peer_address(&p.address))
        .filter(|p| p.address != my_addr)
        .collect();

    if incoming.is_empty() {
        return 0;
    }

    // 5. Per-source rate limiting
    let source_ip = from.ip().to_string();
    {
        let mut lim = limiter.lock().await;
        lim.expire();
        if !lim.check_and_record(&source_ip, incoming.len()) {
            return 0;
        }
    }

    // 6. Merge into peer store
    let sender = PeerInfo {
        address: from.to_string(),
        node_type: "relay".to_string(),
        last_seen: chrono::Utc::now().timestamp(),
        public_key: String::new(),
    };
    let mut store = peers.write().await;
    let n1 = if sender.address != my_addr {
        store.upsert(sender) as usize
    } else {
        0
    };
    let n2 = store.merge(incoming);
    let new_total = n1 + n2;
    if new_total > 0 {
        store.save();
    }
    new_total
}

pub const BOOTSTRAP_PEERS: &[(&str, &str)] =
    &[("127.0.0.1:9001", "guard"), ("127.0.0.1:9002", "exit")];

// ---------------------------------------------------------------------------
// Per-source rate limiter — tracks how many peers each IP has introduced
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
pub struct GossipRateLimiter {
    /// Map of source_ip -> (peer_count_introduced, window_start_timestamp)
    sources: std::collections::HashMap<String, (usize, i64)>,
}

impl GossipRateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns true if this source is allowed to introduce more peers.
    /// Resets the window if RATE_WINDOW_SECS has passed.
    pub fn check_and_record(&mut self, source_ip: &str, new_peers: usize) -> bool {
        let now = chrono::Utc::now().timestamp();
        let entry = self
            .sources
            .entry(source_ip.to_string())
            .or_insert((0, now));

        // Reset window if expired
        if now - entry.1 > RATE_WINDOW_SECS {
            *entry = (0, now);
        }

        // Check if adding new_peers would exceed the per-source cap
        if entry.0 + new_peers > GOSSIP_MAX_PER_SOURCE * GOSSIP_FANOUT {
            return false;
        }

        entry.0 += new_peers;
        true
    }

    /// Remove expired entries to prevent unbounded memory growth
    pub fn expire(&mut self) {
        let now = chrono::Utc::now().timestamp();
        self.sources
            .retain(|_, (_, ts)| now - *ts <= RATE_WINDOW_SECS * 2);
    }
}

pub fn seed_bootstrap(store: &mut PeerStore) {
    if store.count() > 0 {
        return;
    }
    let now = chrono::Utc::now().timestamp();
    for (addr, ntype) in BOOTSTRAP_PEERS {
        store.upsert(PeerInfo {
            address: addr.to_string(),
            node_type: ntype.to_string(),
            last_seen: now,
            public_key: String::new(),
        });
    }
    println!("[gossip] Seeded {} bootstrap peers", BOOTSTRAP_PEERS.len());
}

/// Validate a peer address — reject private/loopback in prod, malformed always.
/// In dev mode (localhost bootstrap peers) we allow 127.x.x.x addresses.
fn is_valid_peer_address(addr: &str) -> bool {
    use std::net::SocketAddr;
    match addr.parse::<SocketAddr>() {
        Err(_) => false,
        Ok(sa) => {
            // Always reject unspecified (0.0.0.0) and port 0
            if sa.port() == 0 {
                return false;
            }
            match sa.ip() {
                std::net::IpAddr::V4(ip) => {
                    if ip.is_unspecified() {
                        return false;
                    }
                    // Allow loopback in dev (bootstrap peers are 127.x.x.x)
                    // In production, set ZERO_PROD=1 to reject loopback peers
                    let prod = std::env::var("ZERO_PROD").is_ok();
                    if prod && (ip.is_loopback() || ip.is_private() || ip.is_link_local()) {
                        return false;
                    }
                    true
                }
                std::net::IpAddr::V6(ip) => !ip.is_unspecified(),
            }
        }
    }
}

fn peers_path() -> std::path::PathBuf {
    std::env::var("HOME")
        .ok()
        .map(std::path::PathBuf::from)
        .unwrap_or_default()
        .join(PEERS_FILE)
}
fn type_to_byte(t: &str) -> u8 {
    match t {
        "guard" => TYPE_GUARD,
        "relay" => TYPE_RELAY,
        "exit" => TYPE_EXIT,
        "mix" => TYPE_MIX,
        _ => TYPE_RELAY,
    }
}
fn byte_to_type(b: u8) -> String {
    match b {
        TYPE_GUARD => "guard",
        TYPE_RELAY => "relay",
        TYPE_EXIT => "exit",
        TYPE_MIX => "mix",
        _ => "relay",
    }
    .to_string()
}

// Final-audit invariant: `handle_gossip` (invoked once per received
// MSG_GOSSIP packet — node_loop.rs's per-datagram dispatch loop) must never
// log the sender's address — it previously logged `from`/`source_ip` on
// oversized packets, malformed packets, rate-limited sources, and new-peer
// merges, a client/peer-IP hot-path leak on CLAUDE.md's forbidden list. Same
// source-scanning technique as
// `bprime_bridge::tests::test_bprime_24_close_dispatch_never_logs`.
#[cfg(test)]
mod hot_path_no_client_metadata_logging_tests {
    #[test]
    fn handle_gossip_never_logs() {
        let src = include_str!("gossip.rs");
        let start = src
            .find("pub async fn handle_gossip")
            .expect("handle_gossip must exist in gossip.rs");
        let body = extract_balanced_fn_body(&src[start..]);
        for forbidden in ["eprintln!", "println!", "log::", "tracing::"] {
            assert!(
                !body.contains(forbidden),
                "the gossip packet-handling hot path must never log — found `{forbidden}` in its body"
            );
        }
    }

    /// Extracts a `{`-delimited function body via real brace counting,
    /// starting from a slice that begins at the function's `fn`/`async fn`
    /// keyword.
    fn extract_balanced_fn_body(from_fn_keyword: &str) -> &str {
        let brace_start = from_fn_keyword
            .find('{')
            .expect("function must have a body");
        let bytes = from_fn_keyword.as_bytes();
        let mut depth = 0i32;
        for (i, &b) in bytes.iter().enumerate().skip(brace_start) {
            if b == b'{' {
                depth += 1;
            } else if b == b'}' {
                depth -= 1;
                if depth == 0 {
                    return &from_fn_keyword[..=i];
                }
            }
        }
        panic!("unbalanced braces starting at fn keyword");
    }
}
