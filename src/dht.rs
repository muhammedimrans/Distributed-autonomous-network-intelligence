//! Kademlia DHT for Zero Protocol — fully decentralised peer discovery.
//!
//! No central directory server. Nodes find each other via XOR-distance
//! routing and self-certified NodeDescriptors signed with Ed25519.
//!
#![allow(dead_code)]
#![allow(clippy::needless_range_loop)]
#![allow(clippy::len_without_is_empty)]
#![allow(clippy::collapsible_match)]
//! Properties:
//!   NodeId  = BLAKE2b-256(Ed25519 signing pubkey)
//!   K = 8   nodes per k-bucket, 256 buckets
//!   Alpha=3 parallel iterative lookups
//!   Min=3   peers required before circuit can be built
//!
//! Wire: MSG_DHT (0x50) prefix then [msg_id:4B][rpc:1B][sender_id:32B][payload]
//! RPC types: PING=0x01 PONG=0x02 FIND_NODE=0x03 FIND_RESP=0x04 STORE=0x05 STORE_ACK=0x06

use blake2::{
    digest::{Update, VariableOutput},
    Blake2bVar,
};
use ed25519_dalek::{Signature as Ed25519Sig, Signer, SigningKey, Verifier, VerifyingKey};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, RwLock};

// ── Constants ─────────────────────────────────────────────────────────────────

pub const K: usize = 8;
pub const ALPHA: usize = 3;
pub const ID_BITS: usize = 256;
pub const MIN_NODES: usize = 3;

const REPLICATION_RETRIES: u32 = 2;
const REPLICATION_TIMEOUT_MS: u64 = 500;

const RPC_PING: u8 = 0x01;
const RPC_PONG: u8 = 0x02;
const RPC_FIND_NODE: u8 = 0x03;
const RPC_FIND_RESP: u8 = 0x04;
const RPC_STORE: u8 = 0x05;
const RPC_STORE_ACK: u8 = 0x06;
const RPC_STORE_VALUE: u8 = 0x07;
const RPC_FIND_VALUE: u8 = 0x08;
const RPC_FIND_VALUE_RESP: u8 = 0x09;
pub const REPLICATION_K: usize = 16;

pub const MSG_DHT: u8 = 0x50;

// ── NodeId ────────────────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct NodeId(pub [u8; 32]);

impl NodeId {
    pub fn from_signing_key(pk: &[u8; 32]) -> Self {
        let mut inp = Vec::with_capacity(43);
        inp.extend_from_slice(pk);
        inp.extend_from_slice(b"zero-dht-id");
        let mut h = Blake2bVar::new(32).expect("32 is a valid BLAKE2b output size");
        h.update(&inp);
        let mut id = [0u8; 32];
        h.finalize_variable(&mut id).expect("output size matches");
        NodeId(id)
    }

    pub fn xor_dist(&self, other: &NodeId) -> [u8; 32] {
        let mut d = [0u8; 32];
        for i in 0..32 {
            d[i] = self.0[i] ^ other.0[i];
        }
        d
    }

    fn leading_zeros_dist(&self, other: &NodeId) -> usize {
        let d = self.xor_dist(other);
        let mut n = 0usize;
        for b in &d {
            if *b == 0 {
                n += 8;
            } else {
                n += b.leading_zeros() as usize;
                break;
            }
        }
        n
    }

    pub fn bucket_idx(&self, other: &NodeId) -> usize {
        let lz = self.leading_zeros_dist(other);
        if lz >= ID_BITS {
            0
        } else {
            ID_BITS - 1 - lz
        }
    }

    pub fn hex4(&self) -> String {
        hex::encode(&self.0[..4])
    }
}

// ── NodeRole ──────────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeRole {
    Guard = 0,
    Mix = 1,
    Exit = 2,
}

impl NodeRole {
    fn from_byte(b: u8) -> Self {
        match b {
            0 => NodeRole::Guard,
            2 => NodeRole::Exit,
            _ => NodeRole::Mix,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            NodeRole::Guard => "guard",
            NodeRole::Mix => "mix",
            NodeRole::Exit => "exit",
        }
    }
}

// ── NodeDescriptor ────────────────────────────────────────────────────────────

/// Self-certified node announcement. Signed with Ed25519 signing key.
#[derive(Clone, Debug)]
pub struct NodeDescriptor {
    pub node_id: NodeId,
    pub address: String,
    pub signing_pk: [u8; 32],
    pub x25519_pk: [u8; 32],
    pub role: NodeRole,
    pub timestamp: u64,
    pub sig_bytes: [u8; 64],
}

impl NodeDescriptor {
    fn msg_body(&self) -> Vec<u8> {
        let mut m = Vec::new();
        let ab = self.address.as_bytes();
        m.push(ab.len() as u8);
        m.extend_from_slice(ab);
        m.extend_from_slice(&self.signing_pk);
        m.extend_from_slice(&self.x25519_pk);
        m.push(self.role as u8);
        m.extend_from_slice(&self.timestamp.to_le_bytes());
        m
    }

    /// Create and self-sign a descriptor.
    pub fn create(
        address: String,
        signing_pk: [u8; 32],
        x25519_pk: [u8; 32],
        role: NodeRole,
        sk: &SigningKey,
    ) -> Self {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let node_id = NodeId::from_signing_key(&signing_pk);
        let mut d = NodeDescriptor {
            node_id,
            address,
            signing_pk,
            x25519_pk,
            role,
            timestamp: ts,
            sig_bytes: [0u8; 64],
        };
        let sig: Ed25519Sig = sk.sign(&d.msg_body());
        d.sig_bytes.copy_from_slice(&sig.to_bytes());
        d
    }

    /// Verify signature and check freshness (within 2 hours).
    pub fn verify(&self) -> bool {
        let pk = match VerifyingKey::from_bytes(&self.signing_pk) {
            Ok(p) => p,
            Err(_) => return false,
        };
        let body = self.msg_body();
        let sig = Ed25519Sig::from_bytes(&self.sig_bytes);
        if pk.verify(&body, &sig).is_err() {
            return false;
        }
        // Freshness check
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        now.saturating_sub(self.timestamp) < 7200
    }

    /// Wire serialisation.
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let ab = self.address.as_bytes();
        out.push(ab.len() as u8);
        out.extend_from_slice(ab);
        out.extend_from_slice(&self.signing_pk);
        out.extend_from_slice(&self.x25519_pk);
        out.push(self.role as u8);
        out.extend_from_slice(&self.timestamp.to_le_bytes());
        out.extend_from_slice(&self.sig_bytes);
        out
    }

    /// Returns (descriptor, bytes_consumed) or None.
    pub fn deserialize(data: &[u8]) -> Option<(Self, usize)> {
        if data.is_empty() {
            return None;
        }
        let al = data[0] as usize;
        let need = 1 + al + 32 + 32 + 1 + 8 + 64;
        if data.len() < need {
            return None;
        }
        let address = String::from_utf8(data[1..1 + al].to_vec()).ok()?;
        let mut off = 1 + al;
        let mut spk = [0u8; 32];
        spk.copy_from_slice(&data[off..off + 32]);
        off += 32;
        let mut xpk = [0u8; 32];
        xpk.copy_from_slice(&data[off..off + 32]);
        off += 32;
        let role = NodeRole::from_byte(data[off]);
        off += 1;
        let ts = u64::from_le_bytes(data[off..off + 8].try_into().ok()?);
        off += 8;
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&data[off..off + 64]);
        off += 64;
        Some((
            NodeDescriptor {
                node_id: NodeId::from_signing_key(&spk),
                address,
                signing_pk: spk,
                x25519_pk: xpk,
                role,
                timestamp: ts,
                sig_bytes: sig,
            },
            off,
        ))
    }
}

// ── K-bucket ──────────────────────────────────────────────────────────────────

struct KBucket {
    nodes: Vec<NodeDescriptor>,
}

impl KBucket {
    fn new() -> Self {
        KBucket { nodes: Vec::new() }
    }
    fn insert(&mut self, desc: NodeDescriptor) {
        self.nodes.retain(|n| n.node_id != desc.node_id);
        if self.nodes.len() >= K {
            self.nodes.remove(0);
        }
        self.nodes.push(desc);
    }
}

// ── RoutingTable ──────────────────────────────────────────────────────────────

pub struct RoutingTable {
    pub own_id: NodeId,
    buckets: Vec<KBucket>,
}

impl RoutingTable {
    pub fn new(own_id: NodeId) -> Self {
        RoutingTable {
            own_id,
            buckets: (0..ID_BITS).map(|_| KBucket::new()).collect(),
        }
    }
    pub fn insert(&mut self, desc: NodeDescriptor) {
        if desc.node_id == self.own_id {
            return;
        }
        let idx = self.own_id.bucket_idx(&desc.node_id);
        self.buckets[idx].insert(desc);
    }
    pub fn closest_k(&self, target: &NodeId, k: usize) -> Vec<NodeDescriptor> {
        let mut all: Vec<&NodeDescriptor> =
            self.buckets.iter().flat_map(|b| b.nodes.iter()).collect();
        all.sort_by(|a, b| {
            target
                .xor_dist(&a.node_id)
                .cmp(&target.xor_dist(&b.node_id))
        });
        all.iter().take(k).map(|&d| d.clone()).collect()
    }
    pub fn len(&self) -> usize {
        self.buckets.iter().map(|b| b.nodes.len()).sum()
    }
    pub fn all(&self) -> Vec<NodeDescriptor> {
        self.buckets
            .iter()
            .flat_map(|b| b.nodes.iter().cloned())
            .collect()
    }
}

// ── ReplicationMetrics ────────────────────────────────────────────────────────

/// Atomic counters tracking DHT replication health.
pub struct ReplicationMetrics {
    pub attempts: std::sync::atomic::AtomicU64,
    pub successes: std::sync::atomic::AtomicU64,
    pub failures: std::sync::atomic::AtomicU64,
}

impl ReplicationMetrics {
    fn new() -> Self {
        Self {
            attempts: std::sync::atomic::AtomicU64::new(0),
            successes: std::sync::atomic::AtomicU64::new(0),
            failures: std::sync::atomic::AtomicU64::new(0),
        }
    }
    pub fn record_attempt(&self) {
        self.attempts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    pub fn record_success(&self) {
        self.successes
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    pub fn record_failure(&self) {
        self.failures
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    pub fn success_rate(&self) -> f64 {
        let a = self.attempts.load(std::sync::atomic::Ordering::Relaxed);
        let s = self.successes.load(std::sync::atomic::Ordering::Relaxed);
        if a == 0 {
            1.0
        } else {
            s as f64 / a as f64
        }
    }
}

// ── DhtNode ───────────────────────────────────────────────────────────────────

pub struct DhtNode {
    pub routing: Arc<RwLock<RoutingTable>>,
    /// Stable node identity (derived from the DHT signing key — never changes).
    node_id: NodeId,
    /// Own descriptor refreshed every renewal cycle so Pong/Store responses stay within
    /// the 2-hour freshness window enforced by NodeDescriptor::verify().
    own_desc: Arc<RwLock<NodeDescriptor>>,
    socket: Arc<UdpSocket>,
    pending: Arc<Mutex<HashMap<u32, tokio::sync::oneshot::Sender<DhtReply>>>>,
    pub value_store: std::sync::Arc<tokio::sync::Mutex<crate::zero_dns::DhtValueStore>>,
    pub replication_metrics: Arc<ReplicationMetrics>,
    resolver_cache: Arc<tokio::sync::Mutex<crate::zero_dns::ResolverCache>>,
}

#[derive(Debug)]
enum DhtReply {
    Pong(NodeDescriptor),
    FindResp(Vec<NodeDescriptor>),
    StoreAck,
    FindValueResp(Vec<crate::zero_dns::ZeroDnsRecord>, Vec<NodeDescriptor>),
}

impl DhtNode {
    /// Create from an existing shared socket (normal case — node shares its UDP socket).
    pub fn from_socket(socket: Arc<UdpSocket>, own_desc: NodeDescriptor) -> Self {
        let own_id = own_desc.node_id;
        DhtNode {
            routing: Arc::new(RwLock::new(RoutingTable::new(own_id))),
            node_id: own_id,
            own_desc: Arc::new(RwLock::new(own_desc)),
            socket,
            pending: Arc::new(Mutex::new(HashMap::new())),
            value_store: std::sync::Arc::new(tokio::sync::Mutex::new(
                crate::zero_dns::DhtValueStore::new(),
            )),
            replication_metrics: Arc::new(ReplicationMetrics::new()),
            resolver_cache: Arc::new(tokio::sync::Mutex::new(
                crate::zero_dns::ResolverCache::new(),
            )),
        }
    }

    /// Replace the own descriptor with a freshly signed one so Pong responses
    /// remain within the 2-hour freshness window even on long-running nodes.
    pub async fn refresh_own_desc(&self, new_desc: NodeDescriptor) {
        *self.own_desc.write().await = new_desc;
    }

    /// Public accessor for the replication metrics counter.
    pub fn replication_metrics(&self) -> &ReplicationMetrics {
        &self.replication_metrics
    }

    /// Public accessor for the resolver cache.
    pub fn resolver_cache(&self) -> &Arc<tokio::sync::Mutex<crate::zero_dns::ResolverCache>> {
        &self.resolver_cache
    }

    /// Create with a dedicated socket (daemon client).
    pub async fn new_client(own_desc: NodeDescriptor) -> std::io::Result<Self> {
        let socket = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
        Ok(Self::from_socket(socket, own_desc))
    }

    fn build_msg(&self, msg_id: u32, rpc: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 4 + 1 + 32 + payload.len());
        out.push(MSG_DHT);
        out.extend_from_slice(&msg_id.to_be_bytes());
        out.push(rpc);
        out.extend_from_slice(&self.node_id.0);
        out.extend_from_slice(payload);
        out
    }

    async fn resolve(&self, msg_id: u32, reply: DhtReply) {
        if let Some(tx) = self.pending.lock().await.remove(&msg_id) {
            let _ = tx.send(reply);
        }
    }

    /// Handle raw MSG_DHT bytes (after the 0x50 prefix byte).
    pub async fn handle_packet(&self, data: &[u8], from: SocketAddr) {
        if data.len() < 37 {
            return;
        }
        let msg_id = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        let rpc = data[4];
        let payload = &data[37..]; // skip sender_id

        match rpc {
            RPC_PING => {
                let own_bytes = self.own_desc.read().await.serialize();
                let reply = self.build_msg(msg_id, RPC_PONG, &own_bytes);
                let _ = self.socket.send_to(&reply, from).await;
            }
            RPC_PONG => {
                if let Some((desc, _)) = NodeDescriptor::deserialize(payload) {
                    if desc.verify() {
                        let d2 = desc.clone();
                        self.routing.write().await.insert(desc);
                        self.resolve(msg_id, DhtReply::Pong(d2)).await;
                    }
                }
            }
            RPC_FIND_NODE => {
                if payload.len() < 32 {
                    return;
                }
                let mut tid = [0u8; 32];
                tid.copy_from_slice(&payload[..32]);
                let target = NodeId(tid);
                let closest = self.routing.read().await.closest_k(&target, K);
                let mut resp = vec![closest.len() as u8];
                for d in &closest {
                    resp.extend_from_slice(&d.serialize());
                }
                let reply = self.build_msg(msg_id, RPC_FIND_RESP, &resp);
                let _ = self.socket.send_to(&reply, from).await;
            }
            RPC_FIND_RESP => {
                let mut nodes = Vec::new();
                if !payload.is_empty() {
                    let count = payload[0] as usize;
                    let mut off = 1;
                    for _ in 0..count {
                        if let Some((desc, consumed)) = NodeDescriptor::deserialize(&payload[off..])
                        {
                            if desc.verify() {
                                self.routing.write().await.insert(desc.clone());
                                nodes.push(desc);
                            }
                            off += consumed;
                        } else {
                            break;
                        }
                    }
                }
                self.resolve(msg_id, DhtReply::FindResp(nodes)).await;
            }
            RPC_STORE => {
                if let Some((desc, _)) = NodeDescriptor::deserialize(payload) {
                    if desc.verify() {
                        self.routing.write().await.insert(desc);
                    }
                }
                let reply = self.build_msg(msg_id, RPC_STORE_ACK, &[]);
                let _ = self.socket.send_to(&reply, from).await;
            }
            RPC_STORE_ACK => {
                self.resolve(msg_id, DhtReply::StoreAck).await;
            }
            RPC_STORE_VALUE => {
                // payload = [key:32][record_len:2BE][record_bytes]
                if payload.len() >= 34 {
                    let mut key = [0u8; 32];
                    key.copy_from_slice(&payload[..32]);
                    let record_len = u16::from_be_bytes([payload[32], payload[33]]) as usize;
                    if payload.len() >= 34 + record_len {
                        let record_bytes = &payload[34..34 + record_len];
                        if let Some((record, _)) =
                            crate::zero_dns::ZeroDnsRecord::deserialize(record_bytes)
                        {
                            if record.verify() {
                                self.value_store.lock().await.try_store(record);
                            }
                        }
                    }
                }
                let reply = self.build_msg(msg_id, RPC_STORE_ACK, &[]);
                let _ = self.socket.send_to(&reply, from).await;
            }
            RPC_FIND_VALUE => {
                // payload = [key:32]
                if payload.len() >= 32 {
                    let mut key = [0u8; 32];
                    key.copy_from_slice(&payload[..32]);
                    let records = self.value_store.lock().await.get(&key);
                    let resp_payload = if !records.is_empty() {
                        // found=1, count, [len:2BE][bytes] per record
                        let mut p = vec![0x01u8, records.len() as u8];
                        for r in &records {
                            let bytes = r.serialize();
                            p.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                            p.extend_from_slice(&bytes);
                        }
                        p
                    } else {
                        let target = NodeId(key);
                        let closest = self.routing.read().await.closest_k(&target, K);
                        let mut p = vec![0x00u8, closest.len() as u8];
                        for d in &closest {
                            p.extend_from_slice(&d.serialize());
                        }
                        p
                    };
                    let reply = self.build_msg(msg_id, RPC_FIND_VALUE_RESP, &resp_payload);
                    let _ = self.socket.send_to(&reply, from).await;
                }
            }
            RPC_FIND_VALUE_RESP => {
                // payload = [found:1][count:1][...]
                if payload.len() >= 2 {
                    let found = payload[0];
                    let count = payload[1] as usize;
                    if found == 0x01 {
                        // Parse records
                        let mut records = Vec::new();
                        let mut off = 2;
                        for _ in 0..count {
                            if off + 2 > payload.len() {
                                break;
                            }
                            let len = u16::from_be_bytes([payload[off], payload[off + 1]]) as usize;
                            off += 2;
                            if off + len > payload.len() {
                                break;
                            }
                            if let Some((r, _)) = crate::zero_dns::ZeroDnsRecord::deserialize(
                                &payload[off..off + len],
                            ) {
                                if r.verify() {
                                    records.push(r);
                                }
                            }
                            off += len;
                        }
                        self.resolve(msg_id, DhtReply::FindValueResp(records, vec![]))
                            .await;
                    } else {
                        // Parse NodeDescriptors
                        let mut nodes = Vec::new();
                        let mut off = 2;
                        for _ in 0..count {
                            if let Some((desc, consumed)) =
                                NodeDescriptor::deserialize(&payload[off..])
                            {
                                if desc.verify() {
                                    self.routing.write().await.insert(desc.clone());
                                    nodes.push(desc);
                                }
                                off += consumed;
                            } else {
                                break;
                            }
                        }
                        self.resolve(msg_id, DhtReply::FindValueResp(vec![], nodes))
                            .await;
                    }
                }
            }
            _ => {}
        }
    }

    pub async fn ping(&self, addr: SocketAddr) -> Option<NodeDescriptor> {
        let msg_id = rand_id();
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.pending.lock().await.insert(msg_id, tx);
        let _ = self
            .socket
            .send_to(&self.build_msg(msg_id, RPC_PING, &[]), addr)
            .await;
        match tokio::time::timeout(Duration::from_millis(500), rx).await {
            Ok(Ok(DhtReply::Pong(d))) => Some(d),
            _ => {
                self.pending.lock().await.remove(&msg_id);
                None
            }
        }
    }

    async fn find_node_rpc(
        &self,
        addr: SocketAddr,
        target: &NodeId,
    ) -> Option<Vec<NodeDescriptor>> {
        let msg_id = rand_id();
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.pending.lock().await.insert(msg_id, tx);
        let _ = self
            .socket
            .send_to(&self.build_msg(msg_id, RPC_FIND_NODE, &target.0), addr)
            .await;
        match tokio::time::timeout(Duration::from_millis(500), rx).await {
            Ok(Ok(DhtReply::FindResp(nodes))) => Some(nodes),
            _ => {
                self.pending.lock().await.remove(&msg_id);
                None
            }
        }
    }

    pub async fn store_self(&self, addr: SocketAddr) {
        let msg_id = rand_id();
        let _ = self
            .socket
            .send_to(
                &self.build_msg(msg_id, RPC_STORE, &self.own_desc.read().await.serialize()),
                addr,
            )
            .await;
    }

    /// Send a FIND_VALUE RPC and wait up to 500ms for a response.
    async fn send_find_value(
        &self,
        addr: SocketAddr,
        key: &[u8; 32],
    ) -> Option<(Vec<crate::zero_dns::ZeroDnsRecord>, Vec<NodeDescriptor>)> {
        let msg_id = rand_id();
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.pending.lock().await.insert(msg_id, tx);
        let _ = self
            .socket
            .send_to(&self.build_msg(msg_id, RPC_FIND_VALUE, key), addr)
            .await;
        match tokio::time::timeout(Duration::from_millis(500), rx).await {
            Ok(Ok(DhtReply::FindValueResp(records, nodes))) => Some((records, nodes)),
            _ => {
                self.pending.lock().await.remove(&msg_id);
                None
            }
        }
    }

    /// Send a STORE_VALUE RPC (fire-and-forget).
    async fn send_store_value(
        &self,
        addr: SocketAddr,
        key: &[u8; 32],
        record: &crate::zero_dns::ZeroDnsRecord,
    ) {
        let serialized = record.serialize();
        let mut payload = Vec::with_capacity(32 + 2 + serialized.len());
        payload.extend_from_slice(key);
        payload.extend_from_slice(&(serialized.len() as u16).to_be_bytes());
        payload.extend_from_slice(&serialized);
        let msg_id = rand_id();
        let _ = self
            .socket
            .send_to(&self.build_msg(msg_id, RPC_STORE_VALUE, &payload), addr)
            .await;
    }

    /// Send a STORE_VALUE RPC and await ACK with exponential-backoff retries.
    /// Returns true if any retry received an ACK before timeout.
    async fn send_store_value_with_ack(
        &self,
        addr: SocketAddr,
        key: &[u8; 32],
        record: &crate::zero_dns::ZeroDnsRecord,
    ) -> bool {
        let serialized = record.serialize();
        let mut payload = Vec::with_capacity(32 + 2 + serialized.len());
        payload.extend_from_slice(key);
        payload.extend_from_slice(&(serialized.len() as u16).to_be_bytes());
        payload.extend_from_slice(&serialized);

        let mut timeout_ms = REPLICATION_TIMEOUT_MS;
        // Total attempts = 1 initial + REPLICATION_RETRIES.
        for attempt in 0..=REPLICATION_RETRIES {
            let msg_id = rand_id();
            let (tx, rx) = tokio::sync::oneshot::channel();
            self.pending.lock().await.insert(msg_id, tx);
            let _ = self
                .socket
                .send_to(&self.build_msg(msg_id, RPC_STORE_VALUE, &payload), addr)
                .await;
            match tokio::time::timeout(Duration::from_millis(timeout_ms), rx).await {
                Ok(Ok(DhtReply::StoreAck)) => return true,
                _ => {
                    self.pending.lock().await.remove(&msg_id);
                    // exponential backoff
                    timeout_ms = timeout_ms.saturating_mul(2);
                    let _ = attempt; // satisfy unused warning
                }
            }
        }
        false
    }

    /// Iterative DHT lookup for DNS records.
    pub async fn iterative_find_value(&self, key: [u8; 32]) -> Vec<crate::zero_dns::ZeroDnsRecord> {
        // Resolver cache: fastest path.
        if let Some(cached) = self.resolver_cache.lock().await.get(&key) {
            return cached;
        }

        // Check local store next.
        let local = self.value_store.lock().await.get(&key);
        if !local.is_empty() {
            self.resolver_cache.lock().await.put(key, local.clone());
            return local;
        }

        let target = NodeId(key);
        let initial = self.routing.read().await.closest_k(&target, ALPHA);
        if initial.is_empty() {
            return vec![];
        }

        let mut queried: HashSet<NodeId> = HashSet::new();
        let mut to_query = initial;
        let mut best_records: Vec<crate::zero_dns::ZeroDnsRecord> = vec![];

        for _ in 0..8 {
            let batch: Vec<NodeDescriptor> = to_query
                .iter()
                .filter(|d| !queried.contains(&d.node_id))
                .take(ALPHA)
                .cloned()
                .collect();
            if batch.is_empty() {
                break;
            }
            for desc in &batch {
                queried.insert(desc.node_id);
                if let Ok(addr) = desc.address.parse::<SocketAddr>() {
                    if let Some((records, nodes)) = self.send_find_value(addr, &key).await {
                        crate::zero_dns::merge_find_value_records(&mut best_records, records);
                        for n in nodes {
                            if !queried.contains(&n.node_id) {
                                to_query.push(n);
                            }
                        }
                    }
                }
            }
        }

        let best_records_filtered: Vec<crate::zero_dns::ZeroDnsRecord> = best_records
            .into_iter()
            .filter(|r| !r.is_tombstone() && r.is_valid_ttl())
            .collect();

        if !best_records_filtered.is_empty() {
            self.resolver_cache
                .lock()
                .await
                .put(key, best_records_filtered.clone());
        }
        best_records_filtered
    }

    /// Replicate a DNS record to the K closest nodes and store locally.
    /// Tracks per-peer ACKs via the replication_metrics counter.
    pub async fn replicate_value(&self, record: &crate::zero_dns::ZeroDnsRecord) {
        let key = crate::zero_dns::dht_key_for_domain(&record.domain);
        let target = NodeId(key);
        let closest = self.routing.read().await.closest_k(&target, REPLICATION_K);
        let total = closest.len();
        let mut acks: usize = 0;
        for desc in &closest {
            if let Ok(addr) = desc.address.parse::<SocketAddr>() {
                self.replication_metrics.record_attempt();
                if self.send_store_value_with_ack(addr, &key, record).await {
                    acks += 1;
                    self.replication_metrics.record_success();
                } else {
                    self.replication_metrics.record_failure();
                }
            }
        }
        eprintln!("[dht] replicate: {}/{} peers acked", acks, total);
        // Store locally
        self.value_store.lock().await.try_store(record.clone());
    }

    /// Spawn a background task that sweeps expired DNS records every 60 seconds.
    pub fn spawn_sweep_task(self: std::sync::Arc<Self>) {
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                self.value_store.lock().await.sweep_expired();
            }
        });
    }

    async fn iterative_find(&self, target: &NodeId) {
        let initial = self.routing.read().await.closest_k(target, ALPHA);
        if initial.is_empty() {
            return;
        }
        let mut queried: HashSet<NodeId> = HashSet::new();
        let mut to_query = initial;
        for _ in 0..8 {
            let batch: Vec<_> = to_query
                .iter()
                .filter(|d| !queried.contains(&d.node_id))
                .take(ALPHA)
                .cloned()
                .collect();
            if batch.is_empty() {
                break;
            }
            for desc in &batch {
                queried.insert(desc.node_id);
                if let Ok(addr) = desc.address.parse::<SocketAddr>() {
                    if let Some(closer) = self.find_node_rpc(addr, target).await {
                        for c in closer {
                            if !queried.contains(&c.node_id) {
                                to_query.push(c);
                            }
                        }
                    }
                }
            }
        }
    }

    /// Bootstrap: ping seeds, announce self, iterative lookup, announce to closest.
    pub async fn bootstrap(&self, seeds: &[String]) -> usize {
        for seed_str in seeds {
            if let Ok(addr) = seed_str.parse::<SocketAddr>() {
                eprintln!("[dht] bootstrap → {}", addr);
                if let Some(desc) = self.ping(addr).await {
                    self.routing.write().await.insert(desc);
                    self.store_self(addr).await;
                }
            }
        }
        let own = self.node_id;
        self.iterative_find(&own).await;
        let closest = self.routing.read().await.closest_k(&own, K);
        for d in &closest {
            if let Ok(a) = d.address.parse::<SocketAddr>() {
                self.store_self(a).await;
            }
        }
        self.routing.read().await.len()
    }

    pub async fn known_peers(&self) -> Vec<NodeDescriptor> {
        self.routing.read().await.all()
    }

    /// Pump this node's own socket indefinitely, dispatching all received
    /// MSG_DHT frames to handle_packet. Spawn this in a background task.
    pub async fn run(self: std::sync::Arc<Self>) {
        let mut buf = [0u8; 65536];
        loop {
            match self.socket.recv_from(&mut buf).await {
                Ok((n, from)) => {
                    // Packets arriving here have NO MSG_DHT prefix byte —
                    // they were sent by another DhtNode::build_msg which
                    // includes it, so strip it if present.
                    let data = if n > 0 && buf[0] == MSG_DHT {
                        &buf[1..n]
                    } else {
                        &buf[..n]
                    };
                    self.handle_packet(data, from).await;
                }
                Err(e) => {
                    eprintln!("[dht] socket error: {}", e);
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
        }
    }
}

fn rand_id() -> u32 {
    let mut b = [0u8; 4];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut b);
    u32::from_le_bytes(b)
}

// ── Unit tests (binary-only crate types) ─────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // Final-audit invariant: `handle_packet` (the per-datagram DHT RPC
    // dispatcher, invoked once per received UDP packet) must never log the
    // sender's address — it previously logged `from` on every PONG and
    // STORE, a client/peer-IP hot-path leak on CLAUDE.md's forbidden list.
    // Same source-scanning technique as
    // `bprime_bridge::tests::test_bprime_24_close_dispatch_never_logs`.
    #[test]
    fn handle_packet_never_logs() {
        let src = include_str!("dht.rs");
        let start = src
            .find("pub async fn handle_packet")
            .expect("handle_packet must exist in dht.rs");
        let body = extract_balanced_fn_body(&src[start..]);
        for forbidden in ["eprintln!", "println!", "log::", "tracing::"] {
            assert!(
                !body.contains(forbidden),
                "the DHT packet-handling hot path must never log — found `{forbidden}` in its body"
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

    #[test]
    fn replication_metrics_initial_state() {
        let m = ReplicationMetrics::new();
        assert_eq!(
            m.attempts.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "no attempts initially"
        );
        assert_eq!(
            m.successes.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "no successes initially"
        );
        assert_eq!(
            m.failures.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "no failures initially"
        );
        // With 0 attempts the success rate defaults to 1.0 (no failures observed).
        assert_eq!(m.success_rate(), 1.0);
    }

    #[test]
    fn replication_metrics_counters_increment() {
        let m = ReplicationMetrics::new();
        m.record_attempt();
        m.record_attempt();
        m.record_success();
        m.record_failure();
        assert_eq!(m.attempts.load(std::sync::atomic::Ordering::Relaxed), 2);
        assert_eq!(m.successes.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(m.failures.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[test]
    fn replication_metrics_success_rate() {
        let m = ReplicationMetrics::new();
        for _ in 0..10 {
            m.record_attempt();
        }
        for _ in 0..7 {
            m.record_success();
        }
        for _ in 0..3 {
            m.record_failure();
        }
        assert!((m.success_rate() - 0.7).abs() < 1e-9);
    }

    #[test]
    fn replication_metrics_thread_safety() {
        use std::sync::Arc;
        let m = Arc::new(ReplicationMetrics::new());
        let mut handles = vec![];
        for _ in 0..8 {
            let m = m.clone();
            handles.push(std::thread::spawn(move || {
                for _ in 0..100 {
                    m.record_attempt();
                    m.record_success();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(m.attempts.load(std::sync::atomic::Ordering::Relaxed), 800);
        assert_eq!(m.successes.load(std::sync::atomic::Ordering::Relaxed), 800);
        assert_eq!(m.success_rate(), 1.0);
    }
}
