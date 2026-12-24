//! Zero DNS — decentralized .zero domain name system over Kademlia DHT.
//!
//! Records are self-certified: each ZeroDnsRecord carries an Ed25519 signature
//! from the domain owner. DHT storage nodes cannot forge records. Ownership is
//! locked to the first Ed25519 pubkey that successfully stores a record for a
#![allow(dead_code)]
#![allow(clippy::should_implement_trait)]
//! domain — a different pubkey is always rejected for the same domain.
//!
//! DHT key derivation: SHA-256("zero-dns-v1:" + normalized_domain)
//! Canonical signing input: b"zero-dns-v1" || version:8LE || domain_len:1 || domain
//!                          || type:1 || value_len:2LE || value || ttl:4LE
//!                          || owner_pk:32 || timestamp:8LE
//! Wire format: [version:8LE][domain_len:1][domain][type:1][value_len:2BE][value]
//!              [ttl:4BE][owner_pk:32][timestamp:8LE][sig:64]

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{SystemTime, UNIX_EPOCH};

// ── Constants ─────────────────────────────────────────────────────────────────

pub const DNS_KEY_PREFIX: &str = "zero-dns-v1:";
pub const DNS_DOMAIN_SUFFIX: &str = ".zero";
pub const DNS_TTL_MIN: u32 = 60;
pub const DNS_TTL_MAX: u32 = 86400;
pub const DNS_FRESHNESS_SECS: u64 = 7200;
pub const DNS_CLOCK_SKEW_SECS: u64 = 300;
pub const REPLICATION_K: usize = 16;
pub const VALUE_STORE_MAX: usize = 8192;

/// Maximum allowed TTL for NodeAd records (2x renewal interval).
pub const NODE_AD_TTL_HARD_MAX: u32 = 3600;
/// Remove tombstones after 24 hours.
pub const TOMBSTONE_EXPIRY_SECS: u64 = 86400;
/// Lifetime of a hidden service descriptor in the DHT (4 hours).
pub const DESCRIPTOR_LIFETIME_SECS: u32 = 14_400;

// ── SRV infrastructure service names ─────────────────────────────────────────
pub const SRV_SPHINX_UDP: &str = "_sphinx._udp.zero";
pub const SRV_GUARD_TCP: &str = "_guard._tcp.zero";
pub const SRV_MIX_UDP: &str = "_mix._udp.zero";
pub const SRV_EXIT_TCP: &str = "_exit._tcp.zero";

const RESERVED_DOMAINS: &[&str] = &[
    "guards.zero",
    "mixes.zero",
    "relays.zero",
    "exits.zero",
    "bridges.zero",
    "directory.zero",
];

// ── ZeroDnsType ───────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ZeroDnsType {
    A = 1,
    Aaaa = 2,
    Cname = 3,
    Txt = 4,
    Mx = 5,
    Srv = 6,
    /// Internal type for node advertisements stored under infrastructure domains.
    /// Not a standard DNS QTYPE — never returned in DNS wire responses.
    NodeAd = 7,
    /// Hidden service descriptor stored under the service's DHT key.
    /// Not a standard DNS QTYPE — internal use only.
    HiddenService = 8,
}

impl ZeroDnsType {
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(ZeroDnsType::A),
            2 => Some(ZeroDnsType::Aaaa),
            3 => Some(ZeroDnsType::Cname),
            4 => Some(ZeroDnsType::Txt),
            5 => Some(ZeroDnsType::Mx),
            6 => Some(ZeroDnsType::Srv),
            7 => Some(ZeroDnsType::NodeAd),
            8 => Some(ZeroDnsType::HiddenService),
            _ => None,
        }
    }

    pub fn to_dns_qtype(self) -> u16 {
        match self {
            ZeroDnsType::A => 1,
            ZeroDnsType::Aaaa => 28,
            ZeroDnsType::Cname => 5,
            ZeroDnsType::Txt => 16,
            ZeroDnsType::Mx => 15,
            ZeroDnsType::Srv => 33,
            // NodeAd and HiddenService have no standard DNS QTYPE — internal use only.
            ZeroDnsType::NodeAd => 0,
            ZeroDnsType::HiddenService => 0,
        }
    }

    pub fn from_dns_qtype(q: u16) -> Option<Self> {
        match q {
            1 => Some(ZeroDnsType::A),
            28 => Some(ZeroDnsType::Aaaa),
            5 => Some(ZeroDnsType::Cname),
            16 => Some(ZeroDnsType::Txt),
            15 => Some(ZeroDnsType::Mx),
            33 => Some(ZeroDnsType::Srv),
            _ => None, // NodeAd (7) not reachable via standard QTYPE
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ZeroDnsType::A => "A",
            ZeroDnsType::Aaaa => "AAAA",
            ZeroDnsType::Cname => "CNAME",
            ZeroDnsType::Txt => "TXT",
            ZeroDnsType::Mx => "MX",
            ZeroDnsType::Srv => "SRV",
            ZeroDnsType::NodeAd => "NODEAD",
            ZeroDnsType::HiddenService => "HIDDENSERVICE",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_uppercase().as_str() {
            "A" => Some(ZeroDnsType::A),
            "AAAA" => Some(ZeroDnsType::Aaaa),
            "CNAME" => Some(ZeroDnsType::Cname),
            "TXT" => Some(ZeroDnsType::Txt),
            "MX" => Some(ZeroDnsType::Mx),
            "SRV" => Some(ZeroDnsType::Srv),
            "NODEAD" => Some(ZeroDnsType::NodeAd),
            "HIDDENSERVICE" => Some(ZeroDnsType::HiddenService),
            _ => None,
        }
    }
}

// ── ZeroDnsRecord ─────────────────────────────────────────────────────────────

#[derive(Clone, Debug)]
pub struct ZeroDnsRecord {
    pub version: u64,
    pub domain: String,
    pub record_type: ZeroDnsType,
    pub value: String,
    pub ttl: u32,
    pub owner_pubkey: [u8; 32],
    pub timestamp: u64,
    pub signature: [u8; 64],
}

impl ZeroDnsRecord {
    pub fn normalize_domain(domain: &str) -> String {
        domain.to_lowercase().trim_end_matches('.').to_string()
    }

    pub fn is_reserved(domain: &str) -> bool {
        is_reserved_domain(domain)
    }

    pub fn is_tombstone(&self) -> bool {
        self.value.is_empty() && self.ttl == 0
    }

    pub fn is_valid_ttl(&self) -> bool {
        if self.is_tombstone() {
            return false;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        now < self.timestamp + self.ttl as u64
    }

    /// Canonical bytes for signing.
    /// b"zero-dns-v1" || version:8LE || domain_len:1 || domain
    ///   || type:1 || value_len:2LE || value || ttl:4LE
    ///   || owner_pk:32 || timestamp:8LE
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"zero-dns-v1");
        out.extend_from_slice(&self.version.to_le_bytes());
        let domain_bytes = self.domain.as_bytes();
        out.push(domain_bytes.len() as u8);
        out.extend_from_slice(domain_bytes);
        out.push(self.record_type as u8);
        let value_bytes = self.value.as_bytes();
        out.extend_from_slice(&(value_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(value_bytes);
        out.extend_from_slice(&self.ttl.to_le_bytes());
        out.extend_from_slice(&self.owner_pubkey);
        out.extend_from_slice(&self.timestamp.to_le_bytes());
        out
    }

    /// Sign the canonical_bytes with the given signing key and store in self.signature.
    pub fn sign(&mut self, sk: &ed25519_dalek::SigningKey) {
        use ed25519_dalek::Signer;
        let sig = sk.sign(&self.canonical_bytes());
        self.signature.copy_from_slice(&sig.to_bytes());
    }

    /// Verify Ed25519 signature + timestamp freshness + version >= 1 + domain ends with ".zero".
    pub fn verify(&self) -> bool {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};

        // Version check
        if self.version < 1 {
            return false;
        }
        // Domain must end with .zero
        if !self.domain.ends_with(DNS_DOMAIN_SUFFIX) {
            return false;
        }
        // Timestamp freshness (skip for tombstones since ttl=0)
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        // Not older than DNS_FRESHNESS_SECS
        if now.saturating_sub(self.timestamp) > DNS_FRESHNESS_SECS {
            return false;
        }
        // Not more than DNS_CLOCK_SKEW_SECS in the future
        if self.timestamp > now + DNS_CLOCK_SKEW_SECS {
            return false;
        }
        // Ed25519 signature check
        let vk = match VerifyingKey::from_bytes(&self.owner_pubkey) {
            Ok(k) => k,
            Err(_) => return false,
        };
        let sig = Signature::from_bytes(&self.signature);
        vk.verify(&self.canonical_bytes(), &sig).is_ok()
    }

    /// Returns true if self is strictly newer than other by (version, timestamp).
    pub fn is_newer_than(&self, other: &Self) -> bool {
        (self.version, self.timestamp) > (other.version, other.timestamp)
    }

    /// Serialize to wire format.
    /// [version:8LE][domain_len:1][domain][type:1][value_len:2BE][value]
    /// [ttl:4BE][owner_pk:32][timestamp:8LE][sig:64]
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.version.to_le_bytes());
        let domain_bytes = self.domain.as_bytes();
        out.push(domain_bytes.len() as u8);
        out.extend_from_slice(domain_bytes);
        out.push(self.record_type as u8);
        let value_bytes = self.value.as_bytes();
        out.extend_from_slice(&(value_bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(value_bytes);
        out.extend_from_slice(&self.ttl.to_be_bytes());
        out.extend_from_slice(&self.owner_pubkey);
        out.extend_from_slice(&self.timestamp.to_le_bytes());
        out.extend_from_slice(&self.signature);
        out
    }

    /// Deserialize from wire format. Returns (record, bytes_consumed) or None.
    pub fn deserialize(data: &[u8]) -> Option<(Self, usize)> {
        if data.len() < 8 + 1 {
            return None;
        }
        let mut off = 0;
        // version:8LE
        let version = u64::from_le_bytes(data[off..off + 8].try_into().ok()?);
        off += 8;
        // domain_len:1
        let domain_len = data[off] as usize;
        off += 1;
        if data.len() < off + domain_len + 1 + 2 {
            return None;
        }
        let domain = String::from_utf8(data[off..off + domain_len].to_vec()).ok()?;
        off += domain_len;
        // type:1
        let record_type = ZeroDnsType::from_byte(data[off])?;
        off += 1;
        // value_len:2BE
        if data.len() < off + 2 {
            return None;
        }
        let value_len = u16::from_be_bytes([data[off], data[off + 1]]) as usize;
        off += 2;
        if data.len() < off + value_len + 4 + 32 + 8 + 64 {
            return None;
        }
        let value = String::from_utf8(data[off..off + value_len].to_vec()).ok()?;
        off += value_len;
        // ttl:4BE
        let ttl = u32::from_be_bytes(data[off..off + 4].try_into().ok()?);
        off += 4;
        // owner_pk:32
        let mut owner_pubkey = [0u8; 32];
        owner_pubkey.copy_from_slice(&data[off..off + 32]);
        off += 32;
        // timestamp:8LE
        let timestamp = u64::from_le_bytes(data[off..off + 8].try_into().ok()?);
        off += 8;
        // sig:64
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&data[off..off + 64]);
        off += 64;

        Some((
            ZeroDnsRecord {
                version,
                domain,
                record_type,
                value,
                ttl,
                owner_pubkey,
                timestamp,
                signature,
            },
            off,
        ))
    }
}

// ── Free functions ────────────────────────────────────────────────────────────

/// Compute the DHT key for a domain: SHA256("zero-dns-v1:" + normalize(domain))
pub fn dht_key_for_domain(domain: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let normalized = ZeroDnsRecord::normalize_domain(domain);
    let input = format!("{}{}", DNS_KEY_PREFIX, normalized);
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let result = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&result);
    key
}

pub fn is_reserved_domain(domain: &str) -> bool {
    let norm = ZeroDnsRecord::normalize_domain(domain);
    RESERVED_DOMAINS.contains(&norm.as_str())
}

/// Merge incoming DNS records into `best`, keeping the newest per logical slot.
///
/// `NodeAd` records use `owner_pubkey` as the dedup key so every announcing
/// node keeps its own slot (multi-owner infrastructure domains: guards.zero, etc.).
///
/// All other record types use `record_type` as the dedup key — one record per
/// type per domain — preserving the original single-owner semantics.
pub fn merge_find_value_records(best: &mut Vec<ZeroDnsRecord>, incoming: Vec<ZeroDnsRecord>) {
    for r in incoming {
        if r.record_type == ZeroDnsType::NodeAd || r.record_type == ZeroDnsType::HiddenService {
            // Multi-owner: deduplicate by (record_type, owner_pubkey)
            let rtype = r.record_type;
            let pos = best
                .iter()
                .position(|x| x.record_type == rtype && x.owner_pubkey == r.owner_pubkey);
            match pos {
                Some(idx) if r.is_newer_than(&best[idx]) => best[idx] = r,
                None => best.push(r),
                _ => {}
            }
        } else {
            // Single-owner: deduplicate by record_type (original behaviour)
            let pos = best.iter().position(|x| x.record_type == r.record_type);
            match pos {
                Some(idx) if r.is_newer_than(&best[idx]) => best[idx] = r,
                None => best.push(r),
                _ => {}
            }
        }
    }
}

// ── DhtValueStore ─────────────────────────────────────────────────────────────

pub enum StoreResult {
    Accepted,
    Rejected(&'static str),
}

struct DomainEntry {
    /// For user domains: Some(pk) locked on first write.
    /// For infrastructure domains (NodeAd records): None — multi-owner.
    single_owner: Option<[u8; 32]>,
    /// Single-owner records (user domains): type_byte → ZeroDnsRecord.
    by_type: HashMap<u8, ZeroDnsRecord>,
    /// Multi-owner node advertisements (infrastructure domains only):
    /// owner_pubkey → ZeroDnsRecord of type NodeAd.
    by_node: Option<HashMap<[u8; 32], ZeroDnsRecord>>,
}

pub struct DhtValueStore {
    entries: HashMap<[u8; 32], DomainEntry>,
}

impl DhtValueStore {
    pub fn new() -> Self {
        DhtValueStore {
            entries: HashMap::new(),
        }
    }

    pub fn try_store(&mut self, record: ZeroDnsRecord) -> StoreResult {
        let is_infra = is_reserved_domain(&record.domain);
        let is_node_ad = record.record_type == ZeroDnsType::NodeAd;

        // NodeAd records may ONLY go to infrastructure domains.
        if is_node_ad && !is_infra {
            return StoreResult::Rejected("NodeAd type only allowed for infrastructure domains");
        }
        // Non-NodeAd records may NOT go to reserved domains.
        if !is_node_ad && is_infra {
            return StoreResult::Rejected("reserved domain");
        }

        // Verify signature + freshness for all paths.
        if !record.verify() {
            eprintln!("[dht-store] REJECTED domain={} type={:?}: invalid signature or stale record (ends_with_zero={})",
                record.domain, record.record_type, record.domain.ends_with(".zero"));
            return StoreResult::Rejected("invalid signature or stale record");
        }

        // A HiddenService record whose domain is a v3 address must carry a
        // dual-signed descriptor bound to that address (ADR 0049). Other
        // HiddenService records (petname records) are not covered.
        if record.record_type == ZeroDnsType::HiddenService {
            if let Ok(address) = crate::hs_v3::HsAddressV3::parse_address(&record.domain) {
                if let Err(why) = validate_hs_descriptor_record(&record, &address) {
                    return StoreResult::Rejected(why);
                }
            }
        }

        // TTL enforcement (tombstones bypass — they signal deletion with ttl=0).
        if !record.is_tombstone() {
            if record.record_type == ZeroDnsType::NodeAd {
                if record.ttl > NODE_AD_TTL_HARD_MAX {
                    return StoreResult::Rejected("NodeAd TTL exceeds maximum (3600s)");
                }
            } else if record.record_type == ZeroDnsType::HiddenService {
                if record.ttl < DNS_TTL_MIN || record.ttl > DESCRIPTOR_LIFETIME_SECS {
                    return StoreResult::Rejected("HiddenService TTL out of range [60, 14400]");
                }
            } else {
                if record.ttl < DNS_TTL_MIN || record.ttl > DNS_TTL_MAX {
                    return StoreResult::Rejected("TTL out of range [60, 86400]");
                }
                // SRV-specific value validation
                if record.record_type == ZeroDnsType::Srv {
                    match SrvValue::parse(&record.value) {
                        None => return StoreResult::Rejected("malformed SRV value"),
                        Some(srv) if !srv.is_valid() => {
                            return StoreResult::Rejected("invalid SRV fields");
                        }
                        _ => {}
                    }
                }
            }
        }

        let key = dht_key_for_domain(&record.domain);

        // ── Infrastructure (multi-owner NodeAd) path ──────────────────────────
        if is_infra && is_node_ad {
            // Evict oldest entry if at capacity.
            if !self.entries.contains_key(&key) && self.entries.len() >= VALUE_STORE_MAX {
                let oldest_key = self
                    .entries
                    .iter()
                    .min_by_key(|(_, e)| e.by_type.values().map(|r| r.timestamp).max().unwrap_or(0))
                    .map(|(k, _)| *k);
                if let Some(old_key) = oldest_key {
                    self.entries.remove(&old_key);
                }
            }
            let entry = self.entries.entry(key).or_insert_with(|| DomainEntry {
                single_owner: None,
                by_type: HashMap::new(),
                by_node: Some(HashMap::new()),
            });
            let by_node = entry.by_node.get_or_insert_with(HashMap::new);
            // One NodeAd per owner_pubkey; accept if new or strictly newer.
            if let Some(existing) = by_node.get(&record.owner_pubkey) {
                if !record.is_newer_than(existing) {
                    return StoreResult::Rejected("not newer");
                }
            }
            by_node.insert(record.owner_pubkey, record);
            return StoreResult::Accepted;
        }

        // ── User-domain (single-owner) path ───────────────────────────────────
        let type_byte = record.record_type as u8;

        // Evict oldest entry if at capacity.
        if !self.entries.contains_key(&key) && self.entries.len() >= VALUE_STORE_MAX {
            let oldest_key = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.by_type.values().map(|r| r.timestamp).max().unwrap_or(0))
                .map(|(k, _)| *k);
            if let Some(old_key) = oldest_key {
                self.entries.remove(&old_key);
            }
        }

        if let Some(entry) = self.entries.get_mut(&key) {
            // Ownership lock: only the original owner may update.
            if let Some(owner) = entry.single_owner {
                if owner != record.owner_pubkey {
                    return StoreResult::Rejected("different owner");
                }
            }
            // Must be strictly newer.
            if let Some(existing) = entry.by_type.get(&type_byte) {
                if !record.is_newer_than(existing) {
                    return StoreResult::Rejected("not newer");
                }
            }
            entry.by_type.insert(type_byte, record);
        } else {
            let mut by_type = HashMap::new();
            by_type.insert(type_byte, record.clone());
            self.entries.insert(
                key,
                DomainEntry {
                    single_owner: Some(record.owner_pubkey),
                    by_type,
                    by_node: None,
                },
            );
        }
        StoreResult::Accepted
    }

    /// Return all non-tombstone, non-expired records for the given key.
    /// For infrastructure domains, returns live NodeAd records from all nodes.
    pub fn get(&self, key: &[u8; 32]) -> Vec<ZeroDnsRecord> {
        match self.entries.get(key) {
            Some(entry) => {
                let mut out: Vec<ZeroDnsRecord> = entry
                    .by_type
                    .values()
                    .filter(|r| !r.is_tombstone() && r.is_valid_ttl())
                    .cloned()
                    .collect();
                if let Some(ref bn) = entry.by_node {
                    out.extend(bn.values().filter(|r| r.is_valid_ttl()).cloned());
                }
                out
            }
            None => vec![],
        }
    }

    /// Remove expired records; keep DomainEntry alive to preserve ownership locks.
    /// Tombstones are kept for `TOMBSTONE_EXPIRY_SECS` (24h) so ownership locks
    /// remain enforceable even after deletion, then evicted.
    pub fn sweep_expired(&mut self) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        for entry in self.entries.values_mut() {
            entry.by_type.retain(|_, r| {
                if r.is_tombstone() {
                    now.saturating_sub(r.timestamp) < TOMBSTONE_EXPIRY_SECS
                } else {
                    r.is_valid_ttl()
                }
            });
            if let Some(ref mut bn) = entry.by_node {
                bn.retain(|_, r| r.is_valid_ttl());
            }
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl Default for DhtValueStore {
    fn default() -> Self {
        Self::new()
    }
}

// ── DNS wire format ───────────────────────────────────────────────────────────

pub fn is_zero_domain(qname: &str) -> bool {
    qname.ends_with(DNS_DOMAIN_SUFFIX)
}

/// Parse DNS query name starting at byte 12.
/// Returns (name, offset_after_root_label) or None.
pub fn parse_query_name(msg: &[u8]) -> Option<(String, usize)> {
    if msg.len() < 13 {
        return None;
    }
    let mut pos = 12;
    let mut labels = Vec::new();
    loop {
        if pos >= msg.len() {
            return None;
        }
        let len = msg[pos] as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        // No compression support (query messages don't use compression)
        if len & 0xc0 == 0xc0 {
            // Pointer — skip 2 bytes
            pos += 2;
            break;
        }
        pos += 1;
        if pos + len > msg.len() {
            return None;
        }
        let label = std::str::from_utf8(&msg[pos..pos + len]).ok()?;
        labels.push(label.to_string());
        pos += len;
    }
    let name = labels.join(".").to_lowercase();
    Some((name, pos))
}

/// Read 2 bytes at name_end as the query type.
pub fn parse_query_type(msg: &[u8], name_end: usize) -> Option<u16> {
    if name_end + 2 > msg.len() {
        return None;
    }
    Some(u16::from_be_bytes([msg[name_end], msg[name_end + 1]]))
}

/// Build a DNS response for .zero records (RFC 1035 wire format).
pub fn build_dns_response(query: &[u8], records: &[ZeroDnsRecord]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    // Parse question section end
    let (_, name_end) = parse_query_name(query)?;
    if name_end + 4 > query.len() {
        return None;
    }
    let question_end = name_end + 4; // name + qtype(2) + qclass(2)

    let mut resp = vec![
        // ID: echo query[0..2]
        query[0],
        query[1],
        // Flags: QR=1, Opcode=0, AA=0, TC=0, RD=(query[2]&1), RA=1, RCODE=0
        0x80 | (query[2] & 0x01),
        0x80,
    ];
    // QDCOUNT=1
    resp.extend_from_slice(&1u16.to_be_bytes());
    // ANCOUNT
    resp.extend_from_slice(&(records.len() as u16).to_be_bytes());
    // NSCOUNT=0
    resp.extend_from_slice(&0u16.to_be_bytes());
    // ARCOUNT=0
    resp.extend_from_slice(&0u16.to_be_bytes());
    // Question section: echo query[12..question_end]
    resp.extend_from_slice(&query[12..question_end]);

    for record in records {
        // Name pointer [0xC0, 0x0C]
        resp.push(0xC0);
        resp.push(0x0C);
        // TYPE
        resp.extend_from_slice(&record.record_type.to_dns_qtype().to_be_bytes());
        // CLASS=IN(1)
        resp.extend_from_slice(&1u16.to_be_bytes());
        // TTL
        resp.extend_from_slice(&record.ttl.to_be_bytes());
        // RDATA
        let rdata = build_rdata(record)?;
        resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        resp.extend_from_slice(&rdata);
    }
    Some(resp)
}

fn build_rdata(record: &ZeroDnsRecord) -> Option<Vec<u8>> {
    match record.record_type {
        ZeroDnsType::A => {
            let ip: Ipv4Addr = record.value.parse().ok()?;
            Some(ip.octets().to_vec())
        }
        ZeroDnsType::Aaaa => {
            let ip: Ipv6Addr = record.value.parse().ok()?;
            Some(ip.octets().to_vec())
        }
        ZeroDnsType::Txt => {
            let bytes = record.value.as_bytes();
            let len = bytes.len().min(255);
            let mut out = vec![len as u8];
            out.extend_from_slice(&bytes[..len]);
            Some(out)
        }
        ZeroDnsType::Cname => Some(encode_dns_name(&record.value)),
        ZeroDnsType::Mx => {
            // value = "10 mail.example.zero"
            let mut parts = record.value.splitn(2, ' ');
            let priority: u16 = parts.next()?.parse().ok()?;
            let hostname = parts.next()?;
            let mut out = priority.to_be_bytes().to_vec();
            out.extend_from_slice(&encode_dns_name(hostname));
            Some(out)
        }
        ZeroDnsType::Srv => {
            // value = "10 20 443 target.zero"
            let mut parts = record.value.splitn(4, ' ');
            let priority: u16 = parts.next()?.parse().ok()?;
            let weight: u16 = parts.next()?.parse().ok()?;
            let port: u16 = parts.next()?.parse().ok()?;
            let target = parts.next()?;
            let mut out = Vec::new();
            out.extend_from_slice(&priority.to_be_bytes());
            out.extend_from_slice(&weight.to_be_bytes());
            out.extend_from_slice(&port.to_be_bytes());
            out.extend_from_slice(&encode_dns_name(target));
            Some(out)
        }
        // NodeAd and HiddenService records are internal; never returned in DNS wire responses.
        ZeroDnsType::NodeAd => None,
        ZeroDnsType::HiddenService => None,
    }
}

fn encode_dns_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let name = name.trim_end_matches('.');
    for label in name.split('.') {
        let bytes = label.as_bytes();
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0x00);
    out
}

/// Build an NXDOMAIN (RCODE=3) response.
pub fn build_nxdomain(query: &[u8]) -> Vec<u8> {
    if query.len() < 12 {
        return vec![0, 0, 0x81, 0x83, 0, 0, 0, 0, 0, 0, 0, 0];
    }
    // Find end of question section
    let question_section = if let Some((_, name_end)) = parse_query_name(query) {
        let end = (name_end + 4).min(query.len());
        query[12..end].to_vec()
    } else {
        vec![]
    };

    let mut resp = vec![
        // ID
        query[0],
        query[1],
        // Flags: QR=1, RA=1, RCODE=3 (NXDOMAIN)
        0x80 | (query[2] & 0x01),
        0x83,
    ];
    // QDCOUNT=1 (if we have a question), ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    if !question_section.is_empty() {
        resp.extend_from_slice(&1u16.to_be_bytes());
    } else {
        resp.extend_from_slice(&0u16.to_be_bytes());
    }
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    // Echo question section
    resp.extend_from_slice(&question_section);
    resp
}

// ── SrvValue ──────────────────────────────────────────────────────────────────

/// Parsed representation of an SRV record value.
/// Wire format stored in ZeroDnsRecord.value: "priority weight port target".
#[derive(Clone, Debug, PartialEq)]
pub struct SrvValue {
    pub priority: u16,
    pub weight: u16,
    pub port: u16,
    pub target: String,
}

impl SrvValue {
    /// Parse from a ZeroDnsRecord.value string.
    pub fn parse(s: &str) -> Option<Self> {
        let parts: Vec<&str> = s.splitn(4, ' ').collect();
        if parts.len() != 4 {
            return None;
        }
        let priority = parts[0].parse::<u16>().ok()?;
        let weight = parts[1].parse::<u16>().ok()?;
        let port = parts[2].parse::<u16>().ok()?;
        let target = parts[3].to_string();
        Some(SrvValue {
            priority,
            weight,
            port,
            target,
        })
    }

    /// Serialize back to the ZeroDnsRecord.value string format.
    pub fn to_value_string(&self) -> String {
        format!(
            "{} {} {} {}",
            self.priority, self.weight, self.port, self.target
        )
    }

    /// Validate: port must not be 0, target must end with .zero or be ".".
    pub fn is_valid(&self) -> bool {
        if self.port == 0 {
            return false;
        }
        if self.target.is_empty() {
            return false;
        }
        self.target == "." || self.target.ends_with(".zero")
    }
}

// ── ResolverCache ─────────────────────────────────────────────────────────────

use std::time::Instant;

struct CacheEntry {
    records: Vec<ZeroDnsRecord>,
    stored_at: Instant,
    min_ttl_secs: u64,
}

/// In-process cache for DHT-resolved DNS records.
///
/// Caches are keyed by DHT key (SHA-256(prefix || domain)) and store the
/// minimum record TTL (capped at 300s) so callers never serve records
/// past their declared lifetime.
pub struct ResolverCache {
    entries: HashMap<[u8; 32], CacheEntry>,
    hits: u64,
    misses: u64,
}

impl ResolverCache {
    pub fn new() -> Self {
        ResolverCache {
            entries: HashMap::new(),
            hits: 0,
            misses: 0,
        }
    }

    /// Look up cached records for a DHT key.
    /// Returns `None` if cache miss or expired. Never returns expired records.
    pub fn get(&mut self, key: &[u8; 32]) -> Option<Vec<ZeroDnsRecord>> {
        if let Some(entry) = self.entries.get(key) {
            if entry.stored_at.elapsed().as_secs() < entry.min_ttl_secs {
                self.hits += 1;
                return Some(entry.records.clone());
            }
        }
        self.misses += 1;
        None
    }

    /// Store records in the cache. The cache TTL is the minimum record TTL,
    /// capped at 300 seconds. If `records` is empty, nothing is cached.
    pub fn put(&mut self, key: [u8; 32], records: Vec<ZeroDnsRecord>) {
        if records.is_empty() {
            return;
        }
        let min_ttl_secs = records
            .iter()
            .map(|r| r.ttl as u64)
            .min()
            .unwrap_or(60)
            .min(300);
        self.entries.insert(
            key,
            CacheEntry {
                records,
                stored_at: Instant::now(),
                min_ttl_secs,
            },
        );
    }

    /// Evict all expired entries.
    pub fn evict_expired(&mut self) {
        self.entries
            .retain(|_, e| e.stored_at.elapsed().as_secs() < e.min_ttl_secs);
    }

    pub fn hits(&self) -> u64 {
        self.hits
    }
    pub fn misses(&self) -> u64 {
        self.misses
    }
    pub fn cached_keys(&self) -> usize {
        self.entries.len()
    }
    pub fn hit_ratio(&self) -> f64 {
        let total = self.hits + self.misses;
        if total == 0 {
            0.0
        } else {
            self.hits as f64 / total as f64
        }
    }
}

impl Default for ResolverCache {
    fn default() -> Self {
        Self::new()
    }
}

// ── Address validation ───────────────────────────────────────────────────────

/// Validate an address string for use in a NodeAd or other public announcement.
///
/// Returns `Ok(())` if the address is routable and well-formed, or
/// `Err(reason)` if it should be rejected.
pub fn validate_announce_addr(addr: &str) -> Result<(), &'static str> {
    let sa: std::net::SocketAddr = addr.parse().map_err(|_| "malformed address")?;

    if sa.port() == 0 {
        return Err("port 0 is not valid");
    }

    match sa.ip() {
        std::net::IpAddr::V4(v4) => {
            if v4.is_unspecified() {
                return Err("unspecified address (0.0.0.0)");
            }
            if v4.is_loopback() {
                return Err("loopback address (127.x.x.x)");
            }
            if v4.is_broadcast() {
                return Err("broadcast address");
            }
            if v4.is_multicast() {
                return Err("multicast address");
            }
            if v4.is_link_local() {
                return Err("link-local address (169.254.x.x)");
            }
            // Manual private-range check (no stable std API).
            let o = v4.octets();
            if o[0] == 10
                || (o[0] == 172 && o[1] >= 16 && o[1] <= 31)
                || (o[0] == 192 && o[1] == 168)
            {
                return Err("private address range");
            }
        }
        std::net::IpAddr::V6(v6) => {
            if v6.is_unspecified() {
                return Err("unspecified address (::)");
            }
            if v6.is_loopback() {
                return Err("loopback address (::1)");
            }
            if v6.is_multicast() {
                return Err("multicast address");
            }
        }
    }

    Ok(())
}

// ── Hidden Service constants ──────────────────────────────────────────────────

pub const MAX_INTRO_POINTS: usize = 5;
pub const MIN_INTRO_POINTS: usize = 1;
pub const DESCRIPTOR_ROTATION_SECS: u64 = 86_400;
pub const DESCRIPTOR_MAX_BYTES: usize = 4096;
pub const RENDEZVOUS_WAIT_SECS: u64 = 60;
pub const RENDEZVOUS_TABLE_MAX: usize = 1024;

// ── RendezvousCookie ──────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct RendezvousCookie(pub [u8; 32]);

impl RendezvousCookie {
    pub fn generate() -> Self {
        use rand::RngCore;
        let mut b = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut b);
        Self(b)
    }
}

// ── IntroductionPoint ─────────────────────────────────────────────────────────

#[derive(Clone, Debug)]
pub struct IntroductionPoint {
    pub node_id: [u8; 32],
    pub address: String,
    pub x25519_pk: [u8; 32],
    pub signing_pk: [u8; 32],
    pub intro_auth_pubkey: [u8; 32],
}

impl IntroductionPoint {
    /// Serialize to bytes: node_id(32) || x25519_pk(32) || signing_pk(32)
    ///   || intro_auth_pubkey(32) || addr_len(1) || addr_bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        let addr = self.address.as_bytes();
        let mut v = Vec::with_capacity(32 * 4 + 1 + addr.len());
        v.extend_from_slice(&self.node_id);
        v.extend_from_slice(&self.x25519_pk);
        v.extend_from_slice(&self.signing_pk);
        v.extend_from_slice(&self.intro_auth_pubkey);
        v.push(addr.len() as u8);
        v.extend_from_slice(addr);
        v
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < 32 * 4 + 1 {
            return None;
        }
        let node_id = b[0..32].try_into().ok()?;
        let x25519_pk = b[32..64].try_into().ok()?;
        let signing_pk = b[64..96].try_into().ok()?;
        let intro_auth_pubkey = b[96..128].try_into().ok()?;
        let addr_len = b[128] as usize;
        if b.len() < 129 + addr_len {
            return None;
        }
        let address = std::str::from_utf8(&b[129..129 + addr_len])
            .ok()?
            .to_string();
        Some(Self {
            node_id,
            address,
            x25519_pk,
            signing_pk,
            intro_auth_pubkey,
        })
    }
}

// ── HiddenServiceDescriptor ───────────────────────────────────────────────────

/// Descriptor version 1 — 32-byte ml_kem placeholder (legacy, read-only compat).
pub const DESCRIPTOR_VERSION_V1: u8 = 1;
/// Descriptor version 2 — presence-flagged optional ML-KEM-768 pubkey field.
/// Wire format at offset 65: 0x00 = absent, 0x01 + 1184 bytes = present.
pub const DESCRIPTOR_VERSION_V2: u8 = 2;
/// Descriptor version 3 — adds nonce(16) + sequence(8LE) for replay protection (R10A-2 / AUTH-06).
/// Wire layout after the ml_kem block: nonce(16) || sequence(8LE) || created_at(8LE) || …
pub const DESCRIPTOR_VERSION_V3: u8 = 3;
/// Descriptor version 4 — dual-signed (ML-DSA-65 + Ed25519), ADR 0049.
/// Layout: the v3 layout, then `ml_dsa_65_pk(1952)` after `encrypted_intro_points`;
/// the wire form appends `ed25519_sig(64) || ml_dsa_65_sig(3309)`.
/// Pinned by `spec/vectors/hs_descriptor_v4.json`.
pub const DESCRIPTOR_VERSION_V4: u8 = 4;
/// Domain label in front of the bytes both v4 signatures cover.
pub const HS_DESC_V4_SIG_LABEL: &[u8] = b"zero-hs-v4-descriptor-sig";
/// Upper bound on a v4 descriptor's wire length, checked before any hex
/// decode of a DHT record value (no unbounded allocation from the network).
pub const HS_DESCRIPTOR_MAX_WIRE_LEN: usize = 24_576;

/// Maximum age of a descriptor before verify() rejects it as stale.
pub const DESCRIPTOR_FRESHNESS_SECS: u64 = 7200; // 2 hours

#[derive(Clone, Debug)]
pub struct HiddenServiceDescriptor {
    pub version: u8,
    pub service_pubkey: [u8; 32],
    pub service_dh_pubkey: [u8; 32],
    /// Optional ML-KEM-768 public key for post-quantum handshake (Release 5+).
    /// `None` in Release 4 — field reserved for forward compatibility.
    /// Wire encoding (v2+): 0x00 = absent, 0x01 || key[1184 bytes] = present.
    /// Legacy v1 descriptors stored a 32-byte zero placeholder — read as None.
    pub ml_kem_pubkey: Option<[u8; 1184]>,
    /// Random 16-byte nonce, freshly generated for each publication (v3+).
    /// Zero-filled for v1/v2 descriptors decoded from legacy wire bytes.
    pub nonce: [u8; 16],
    /// Monotonically increasing sequence counter per service pubkey (v3+).
    /// Guards against descriptor downgrade: only a descriptor with a higher
    /// sequence than any previously-accepted descriptor is valid.
    pub sequence: u64,
    pub created_at: u64,
    pub lifetime: u32,
    pub encrypted_intro_points: Vec<u8>,
    /// ML-DSA-65 verifying key (1952 B) the address commits to (v4+); empty before.
    pub ml_dsa_65_pk: Vec<u8>,
    /// Ed25519 signature over [`Self::signed_message`].
    pub signature: [u8; 64],
    /// ML-DSA-65 signature (3309 B) over the same bytes (v4+); empty before.
    pub ml_dsa_65_sig: Vec<u8>,
}

/// The keys a hidden service signs a descriptor with. Borrowed from the
/// service's identity (`HsIdentity::signing_keys`).
pub struct HsSigningKeys<'a> {
    pub ed25519: &'a ed25519_dalek::SigningKey,
    pub ml_dsa_65_seed: &'a [u8; crate::crypto::MLDSA65_SEED_LEN],
    pub ml_dsa_65_pk: &'a [u8],
}

impl HiddenServiceDescriptor {
    /// DHT key under which this descriptor is stored.
    pub fn dht_key(service_pubkey: &[u8; 32]) -> [u8; 32] {
        use blake2::{digest::VariableOutput, Blake2bVar};
        let mut h = Blake2bVar::new(32).expect("32 is a valid BLAKE2b output size");
        use std::io::Write;
        h.write_all(b"zero-hs-v1-desc").unwrap();
        h.write_all(service_pubkey).unwrap();
        let mut out = [0u8; 32];
        h.finalize_variable(&mut out).expect("correct output size");
        out
    }

    /// Serialize to bytes for signing / DHT storage.
    ///
    /// **v1 (legacy):** version(1) || service_pubkey(32) || service_dh_pubkey(32)
    ///   || ml_kem_placeholder(32, always zero) || created_at:8LE || lifetime:4LE
    ///   || enc_len:4LE || encrypted_intro_points
    ///
    /// **v2:** version(1) || service_pubkey(32) || service_dh_pubkey(32)
    ///   || ml_kem_present(1) [|| ml_kem_pubkey(1184 if present)]
    ///   || created_at:8LE || lifetime:4LE || enc_len:4LE || encrypted_intro_points
    ///
    /// **v3 (current):** same as v2, then nonce(16) || sequence(8LE) inserted
    ///   after the ml_kem block and before created_at.
    pub fn to_bytes_unsigned(&self) -> Vec<u8> {
        let mut v = Vec::new();
        v.push(self.version);
        v.extend_from_slice(&self.service_pubkey);
        v.extend_from_slice(&self.service_dh_pubkey);
        if self.version == DESCRIPTOR_VERSION_V1 {
            // Legacy: write 32 zero bytes for compatibility with old peers.
            v.extend_from_slice(&[0u8; 32]);
        } else {
            // v2+: presence flag + optional 1184-byte key.
            match &self.ml_kem_pubkey {
                None => v.push(0x00),
                Some(key) => {
                    v.push(0x01);
                    v.extend_from_slice(key);
                }
            }
        }
        if self.version >= DESCRIPTOR_VERSION_V3 {
            // v3+: replay-protection fields immediately before created_at.
            v.extend_from_slice(&self.nonce);
            v.extend_from_slice(&self.sequence.to_le_bytes());
        }
        v.extend_from_slice(&self.created_at.to_le_bytes());
        v.extend_from_slice(&self.lifetime.to_le_bytes());
        let enc_len = self.encrypted_intro_points.len() as u32;
        v.extend_from_slice(&enc_len.to_le_bytes());
        v.extend_from_slice(&self.encrypted_intro_points);
        if self.version >= DESCRIPTOR_VERSION_V4 {
            // v4+: the ML-DSA-65 key is part of the signed body, so the
            // Ed25519 signature binds it.
            v.extend_from_slice(&self.ml_dsa_65_pk);
        }
        v
    }

    /// The bytes both v4 signatures cover: the domain label, then the
    /// unsigned body.
    pub fn signed_message(&self) -> Vec<u8> {
        let mut m = HS_DESC_V4_SIG_LABEL.to_vec();
        m.extend_from_slice(&self.to_bytes_unsigned());
        m
    }

    /// Serialize to bytes including signature(s) (for DHT value field).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = self.to_bytes_unsigned();
        v.extend_from_slice(&self.signature);
        if self.version >= DESCRIPTOR_VERSION_V4 {
            v.extend_from_slice(&self.ml_dsa_65_sig);
        }
        v
    }

    /// Deserialize from bytes. Handles v1 (legacy 32-byte placeholder),
    /// v2 (presence-flag + optional 1184-byte key), and v3+ (+ nonce + sequence).
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        // Minimum for v1: 1+32+32+32+8+4+4+64 = 177
        // Minimum for v2 (None): 1+32+32+1+8+4+4+64 = 146
        // Minimum for v3 (None): 1+32+32+1+16+8+8+4+4+64 = 170
        if b.len() < 146 {
            return None;
        }
        let version = b[0];
        let service_pubkey: [u8; 32] = b[1..33].try_into().ok()?;
        let service_dh_pubkey: [u8; 32] = b[33..65].try_into().ok()?;

        // Parse ml_kem_pubkey depending on descriptor version.
        let (ml_kem_pubkey, off): (Option<[u8; 1184]>, usize) = if version == DESCRIPTOR_VERSION_V1
        {
            // Legacy: 32-byte zero placeholder — read and discard, map to None.
            if b.len() < 65 + 32 {
                return None;
            }
            (None, 65 + 32)
        } else {
            // v2+: presence flag.
            let flag = *b.get(65)?;
            if flag == 0x01 {
                let end = 66 + 1184;
                if b.len() < end {
                    return None;
                }
                let key: [u8; 1184] = b[66..end].try_into().ok()?;
                (Some(key), end)
            } else {
                // 0x00 = absent (or any other byte treated as absent for forward compat)
                (None, 66)
            }
        };

        // v3+: read nonce(16) + sequence(8LE) before created_at.
        let (nonce, sequence, off) = if version >= DESCRIPTOR_VERSION_V3 {
            if b.len() < off + 24 {
                return None;
            }
            let nonce: [u8; 16] = b[off..off + 16].try_into().ok()?;
            let sequence = u64::from_le_bytes(b[off + 16..off + 24].try_into().ok()?);
            (nonce, sequence, off + 24)
        } else {
            ([0u8; 16], 0u64, off)
        };

        if b.len() < off + 8 + 4 + 4 {
            return None;
        }
        let created_at = u64::from_le_bytes(b[off..off + 8].try_into().ok()?);
        let lifetime = u32::from_le_bytes(b[off + 8..off + 12].try_into().ok()?);
        let enc_len = u32::from_le_bytes(b[off + 12..off + 16].try_into().ok()?) as usize;
        let enc_end = (off + 16).checked_add(enc_len)?;
        if b.len() < enc_end {
            return None;
        }
        let encrypted_intro_points = b[off + 16..enc_end].to_vec();

        // v4+: the ML-DSA-65 key sits inside the signed body, after the intro points.
        let (ml_dsa_65_pk, body_end) = if version >= DESCRIPTOR_VERSION_V4 {
            let end = enc_end.checked_add(crate::crypto::MLDSA65_PK_LEN)?;
            if b.len() < end {
                return None;
            }
            (b[enc_end..end].to_vec(), end)
        } else {
            (Vec::new(), enc_end)
        };
        if b.len() < body_end.checked_add(64)? {
            return None;
        }
        let signature: [u8; 64] = b[body_end..body_end + 64].try_into().ok()?;
        let ml_dsa_65_sig = if version >= DESCRIPTOR_VERSION_V4 {
            // Exactly one ML-DSA-65 signature and nothing after it: no
            // trailing bytes that would give one descriptor two encodings.
            if b.len() != body_end + 64 + crate::crypto::MLDSA65_SIG_LEN {
                return None;
            }
            b[body_end + 64..].to_vec()
        } else {
            Vec::new()
        };
        Some(Self {
            version,
            service_pubkey,
            service_dh_pubkey,
            ml_kem_pubkey,
            nonce,
            sequence,
            created_at,
            lifetime,
            encrypted_intro_points,
            ml_dsa_65_pk,
            signature,
            ml_dsa_65_sig,
        })
    }

    /// Verify a descriptor: version 4, fresh, and BOTH signatures valid.
    ///
    /// Returns false if:
    /// - the version is not 4. Versions 1 to 3 are Ed25519-only and are
    ///   refused rather than accepted as a weaker format (ADR 0049 §2.2);
    /// - the descriptor is older than DESCRIPTOR_FRESHNESS_SECS;
    /// - the ML-DSA-65 key or signature has the wrong length;
    /// - either the Ed25519 or the ML-DSA-65 signature fails.
    ///
    /// This does NOT say the key belongs to any address. A caller resolving a
    /// v3 address must use [`Self::verify_for_address`].
    pub fn verify(&self) -> bool {
        use crate::crypto::{ed25519_verify, ml_dsa65_verify, MLDSA65_PK_LEN, MLDSA65_SIG_LEN};

        if self.version != DESCRIPTOR_VERSION_V4 {
            return false;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if now.saturating_sub(self.created_at) > DESCRIPTOR_FRESHNESS_SECS {
            return false;
        }
        if self.ml_dsa_65_pk.len() != MLDSA65_PK_LEN || self.ml_dsa_65_sig.len() != MLDSA65_SIG_LEN
        {
            return false;
        }
        let msg = self.signed_message();
        // Both must pass; neither result short-circuits the other's meaning.
        ed25519_verify(&self.service_pubkey, &msg, &self.signature)
            && ml_dsa65_verify(&self.ml_dsa_65_pk, &msg, &self.ml_dsa_65_sig)
    }

    /// The v3 address of the service that sealed this descriptor, derived from
    /// the keys it carries. Only meaningful once the descriptor verifies.
    pub fn address(&self) -> crate::hs_v3::HsAddressV3 {
        crate::hs_v3::HsAddressV3::new(
            crate::hs_v3::HsAddressV3::hash_ml_dsa65_pk(&self.ml_dsa_65_pk),
            self.service_pubkey,
        )
    }

    /// The DHT record that carries this descriptor (ADR 0049): domain is the
    /// v3 address, version is the descriptor sequence, owner is the service
    /// key. `signing_key` signs only the envelope.
    pub fn to_dht_record(
        &self,
        signing_key: &ed25519_dalek::SigningKey,
        timestamp: u64,
    ) -> ZeroDnsRecord {
        let mut record = ZeroDnsRecord {
            version: self.sequence,
            domain: self.address().to_onion_address(),
            record_type: ZeroDnsType::HiddenService,
            value: hex::encode(self.to_bytes()),
            ttl: self.lifetime.min(DESCRIPTOR_LIFETIME_SECS),
            owner_pubkey: self.service_pubkey,
            timestamp,
            signature: [0u8; 64],
        };
        record.sign(signing_key);
        record
    }

    /// Verify this descriptor for `address`: the address must commit to the
    /// key pair the descriptor carries (`HsAddressV3::commits_to`, constant
    /// time, both halves), and only then are the signatures checked. A
    /// descriptor that verifies under keys the address does not name proves
    /// nothing, which is the reason the address binds the ML-DSA-65 key.
    pub fn verify_for_address(&self, address: &crate::hs_v3::HsAddressV3) -> bool {
        address.commits_to(&self.service_pubkey, &self.ml_dsa_65_pk) && self.verify()
    }

    /// Encrypt intro points and return a signed descriptor.
    /// Uses XChaCha20-Poly1305 with key derived from service_pubkey + period.
    /// Always produces DESCRIPTOR_VERSION_V4 (ADR 0049): a random 16-byte
    /// nonce, the caller-supplied sequence counter, and both an Ed25519 and
    /// an ML-DSA-65 signature. There is no Ed25519-only sealing path.
    pub fn seal(
        intro_points: &[IntroductionPoint],
        service_pubkey: &[u8; 32],
        service_dh_pubkey: &[u8; 32],
        created_at: u64,
        keys: &HsSigningKeys<'_>,
    ) -> Option<Self> {
        Self::seal_with_sequence(
            intro_points,
            service_pubkey,
            service_dh_pubkey,
            created_at,
            keys,
            0,
        )
    }

    /// Like `seal()` but allows the caller to specify the sequence counter.
    /// Used when the service has already published prior descriptors and must
    /// present a strictly higher sequence to pass replay checks.
    pub fn seal_with_sequence(
        intro_points: &[IntroductionPoint],
        service_pubkey: &[u8; 32],
        service_dh_pubkey: &[u8; 32],
        created_at: u64,
        keys: &HsSigningKeys<'_>,
        sequence: u64,
    ) -> Option<Self> {
        use blake2::{digest::VariableOutput, Blake2bVar};
        use chacha20poly1305::{
            aead::{Aead, KeyInit},
            XChaCha20Poly1305, XNonce,
        };
        use rand::RngCore;
        use std::io::Write;

        if intro_points.len() < MIN_INTRO_POINTS || intro_points.len() > MAX_INTRO_POINTS {
            return None;
        }
        // The keys must be the service's own, and the ML-DSA-65 seed must be
        // the one the public key came from: a mismatch would seal a
        // descriptor no verifier accepts.
        if *service_pubkey != keys.ed25519.verifying_key().to_bytes()
            || keys.ml_dsa_65_pk.len() != crate::crypto::MLDSA65_PK_LEN
            || crate::descriptor::ml_dsa65_pk_from_seed(keys.ml_dsa_65_seed) != keys.ml_dsa_65_pk
        {
            return None;
        }

        // Serialize intro points
        let mut plain = Vec::new();
        plain.push(intro_points.len() as u8);
        for ip in intro_points {
            let ib = ip.to_bytes();
            plain.extend_from_slice(&(ib.len() as u16).to_le_bytes());
            plain.extend_from_slice(&ib);
        }

        // Derive encryption key: BLAKE2b-32("zero-hs-v1-desc-enc" || service_pubkey || period)
        let period = created_at / DESCRIPTOR_ROTATION_SECS;
        let mut kh = Blake2bVar::new(32).expect("32 is valid");
        kh.write_all(b"zero-hs-v1-desc-enc").unwrap();
        kh.write_all(service_pubkey).unwrap();
        kh.write_all(&period.to_le_bytes()).unwrap();
        let mut enc_key = [0u8; 32];
        kh.finalize_variable(&mut enc_key)
            .expect("correct output size");

        // Derive encryption nonce: BLAKE2b-24("zero-hs-v1-desc-nonce" || created_at:8LE || service_pubkey)
        let mut nh = Blake2bVar::new(24).expect("24 is valid");
        nh.write_all(b"zero-hs-v1-desc-nonce").unwrap();
        nh.write_all(&created_at.to_le_bytes()).unwrap();
        nh.write_all(service_pubkey).unwrap();
        let mut enc_nonce_bytes = [0u8; 24];
        nh.finalize_variable(&mut enc_nonce_bytes)
            .expect("correct output size");

        let cipher = XChaCha20Poly1305::new_from_slice(&enc_key).ok()?;
        let enc_nonce = XNonce::from(enc_nonce_bytes);
        let encrypted_intro_points = cipher.encrypt(&enc_nonce, plain.as_slice()).ok()?;

        // Fresh random 16-byte replay nonce (distinct from the AEAD nonce).
        let mut replay_nonce = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut replay_nonce);

        let mut desc = Self {
            version: DESCRIPTOR_VERSION_V4,
            service_pubkey: *service_pubkey,
            service_dh_pubkey: *service_dh_pubkey,
            ml_kem_pubkey: None,
            nonce: replay_nonce,
            sequence,
            created_at,
            lifetime: DESCRIPTOR_LIFETIME_SECS,
            encrypted_intro_points,
            ml_dsa_65_pk: keys.ml_dsa_65_pk.to_vec(),
            signature: [0u8; 64],
            ml_dsa_65_sig: Vec::new(),
        };

        // Sign: both signatures cover the same label + unsigned body, which
        // already contains the ML-DSA-65 key.
        use ed25519_dalek::Signer;
        let msg = desc.signed_message();
        desc.signature = keys.ed25519.sign(&msg).to_bytes();
        desc.ml_dsa_65_sig = crate::crypto::ml_dsa65_sign(keys.ml_dsa_65_seed, &msg)?;
        Some(desc)
    }

    /// Decrypt and deserialize the intro point list.
    /// Returns None if decryption fails (wrong key, tampered ciphertext).
    pub fn open(&self) -> Option<Vec<IntroductionPoint>> {
        use blake2::{digest::VariableOutput, Blake2bVar};
        use chacha20poly1305::{
            aead::{Aead, KeyInit},
            XChaCha20Poly1305, XNonce,
        };
        use std::io::Write;

        let period = self.created_at / DESCRIPTOR_ROTATION_SECS;
        let mut kh = Blake2bVar::new(32).expect("32 is valid");
        kh.write_all(b"zero-hs-v1-desc-enc").unwrap();
        kh.write_all(&self.service_pubkey).unwrap();
        kh.write_all(&period.to_le_bytes()).unwrap();
        let mut enc_key = [0u8; 32];
        kh.finalize_variable(&mut enc_key)
            .expect("correct output size");

        let mut nh = Blake2bVar::new(24).expect("24 is valid");
        nh.write_all(b"zero-hs-v1-desc-nonce").unwrap();
        nh.write_all(&self.created_at.to_le_bytes()).unwrap();
        nh.write_all(&self.service_pubkey).unwrap();
        let mut nonce_bytes = [0u8; 24];
        nh.finalize_variable(&mut nonce_bytes)
            .expect("correct output size");

        let cipher = XChaCha20Poly1305::new_from_slice(&enc_key).ok()?;
        let nonce = XNonce::from(nonce_bytes);
        let plain = cipher
            .decrypt(&nonce, self.encrypted_intro_points.as_slice())
            .ok()?;

        if plain.is_empty() {
            return None;
        }
        let count = plain[0] as usize;
        let mut ips = Vec::with_capacity(count);
        let mut pos = 1usize;
        for _ in 0..count {
            if pos + 2 > plain.len() {
                return None;
            }
            let len = u16::from_le_bytes([plain[pos], plain[pos + 1]]) as usize;
            pos += 2;
            if pos + len > plain.len() {
                return None;
            }
            let ip = IntroductionPoint::from_bytes(&plain[pos..pos + len])?;
            ips.push(ip);
            pos += len;
        }
        Some(ips)
    }
}

// ── The DHT record that carries a v3 descriptor (ADR 0049) ───────────────────

/// Check that `record` is a well-formed carrier for a v4 descriptor of
/// `address`, and return the descriptor. Every DHT node runs this on STORE and
/// every client on lookup, so it uses only the record and the address.
///
/// The envelope's own Ed25519 signature is NOT what protects anyone here: a
/// post-quantum adversary can forge it. What protects them is that every
/// envelope field is tied to the dual-signed descriptor, and the descriptor's
/// keys to the address. Checks are ordered cheapest first, so the one
/// ML-DSA-65 verification runs last.
pub fn validate_hs_descriptor_record(
    record: &ZeroDnsRecord,
    address: &crate::hs_v3::HsAddressV3,
) -> Result<HiddenServiceDescriptor, &'static str> {
    use subtle::ConstantTimeEq;

    if record.record_type != ZeroDnsType::HiddenService {
        return Err("not a HiddenService record");
    }
    if record.is_tombstone() {
        return Err("tombstones are refused for a v3 address");
    }
    if record.domain != address.to_onion_address() {
        return Err("domain is not the canonical v3 address");
    }
    // Bound the allocation before decoding: two hex characters per byte.
    if record.value.len() > HS_DESCRIPTOR_MAX_WIRE_LEN * 2 {
        return Err("descriptor value too large");
    }
    let raw = hex::decode(&record.value).map_err(|_| "descriptor value is not hex")?;
    let desc = HiddenServiceDescriptor::from_bytes(&raw).ok_or("descriptor does not parse")?;
    if desc.version != DESCRIPTOR_VERSION_V4 {
        return Err("descriptor is not version 4");
    }
    if !address.commits_to(&desc.service_pubkey, &desc.ml_dsa_65_pk) {
        return Err("descriptor keys do not match the address");
    }
    if !bool::from(record.owner_pubkey.ct_eq(&desc.service_pubkey)) {
        return Err("record owner is not the service key");
    }
    if record.version < 1 || record.version != desc.sequence {
        return Err("record version is not the descriptor sequence");
    }
    if record.ttl == 0 || record.ttl > desc.lifetime {
        return Err("record ttl exceeds the descriptor lifetime");
    }
    if !desc.verify() {
        return Err("descriptor is stale or its signatures do not verify");
    }
    Ok(desc)
}

/// From the records a DHT lookup returned, pick the descriptor to use for
/// `address`: validate EVERY candidate and take the highest sequence among
/// those that pass. Taking the highest-version record and verifying only that
/// one lets a single bad record with a large version hide a good one.
pub fn select_valid_descriptor(
    records: &[ZeroDnsRecord],
    address: &crate::hs_v3::HsAddressV3,
) -> Option<HiddenServiceDescriptor> {
    records
        .iter()
        .filter_map(|r| validate_hs_descriptor_record(r, address).ok())
        .max_by_key(|d| (d.sequence, d.created_at))
}

// ── DescriptorReplayCache (AUTH-06 / R10A-2) ─────────────────────────────────

// key = (service_pubkey, nonce), value = (max_seq_seen, last_accepted_unix)
type ReplayCacheInner = std::collections::HashMap<([u8; 32], [u8; 16]), (u64, u64)>;

/// Per-node-process cache that rejects replayed or stale `HiddenServiceDescriptor`s.
///
/// A descriptor is accepted if and only if:
/// 1. Its nonce has never been seen before, **or** its sequence is strictly higher
///    than the last-accepted sequence for the same (service_pubkey, nonce) pair.
/// 2. Its `created_at` is within the last `DESCRIPTOR_FRESHNESS_SECS` seconds.
///
/// Call `check_and_update()` after `descriptor.verify()` passes.
/// Call `sweep_expired()` periodically to evict stale entries.
pub struct DescriptorReplayCache {
    inner: std::sync::Mutex<ReplayCacheInner>,
}

impl DescriptorReplayCache {
    pub fn new() -> Self {
        Self {
            inner: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// Returns `true` if the descriptor is fresh and not a replay, and records it.
    /// Returns `false` if it is expired or the sequence is not strictly higher than
    /// a previously-accepted descriptor with the same (pubkey, nonce) pair.
    pub fn check_and_update(&self, desc: &HiddenServiceDescriptor) -> bool {
        // Freshness gate (redundant with verify(), but defence-in-depth).
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if now.saturating_sub(desc.created_at) > DESCRIPTOR_FRESHNESS_SECS {
            return false;
        }

        let key = (desc.service_pubkey, desc.nonce);
        let mut guard = self.inner.lock().unwrap();
        match guard.get(&key) {
            Some(&(prev_seq, _)) if desc.sequence <= prev_seq => {
                // Replay: same or lower sequence — reject.
                false
            }
            _ => {
                guard.insert(key, (desc.sequence, now));
                true
            }
        }
    }

    /// Remove entries whose last-accepted timestamp is older than
    /// `DESCRIPTOR_FRESHNESS_SECS`. Safe to call from a background task.
    pub fn sweep_expired(&self) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut guard = self.inner.lock().unwrap();
        guard.retain(|_, (_, ts)| now.saturating_sub(*ts) <= DESCRIPTOR_FRESHNESS_SECS);
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for DescriptorReplayCache {
    fn default() -> Self {
        Self::new()
    }
}

// ── Unit tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn make_test_record(
        domain: &str,
        rtype: ZeroDnsType,
        value: &str,
        ttl: u32,
        sk: &SigningKey,
        version: u64,
    ) -> ZeroDnsRecord {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut r = ZeroDnsRecord {
            version,
            domain: domain.to_string(),
            record_type: rtype,
            value: value.to_string(),
            ttl,
            owner_pubkey: sk.verifying_key().to_bytes(),
            timestamp: now,
            signature: [0u8; 64],
        };
        r.sign(sk);
        r
    }

    #[test]
    fn key_deterministic() {
        let k1 = dht_key_for_domain("wallet.zero");
        let k2 = dht_key_for_domain("wallet.zero");
        assert_eq!(k1, k2);
    }

    #[test]
    fn key_case_insensitive() {
        let k1 = dht_key_for_domain("WALLET.ZERO");
        let k2 = dht_key_for_domain("wallet.zero");
        assert_eq!(k1, k2);
    }

    #[test]
    fn key_strips_trailing_dot() {
        let k1 = dht_key_for_domain("wallet.zero.");
        let k2 = dht_key_for_domain("wallet.zero");
        assert_eq!(k1, k2);
    }

    #[test]
    fn record_sign_verify_ok() {
        let sk = SigningKey::generate(&mut rand::thread_rng());
        let r = make_test_record("wallet.zero", ZeroDnsType::A, "10.7.0.100", 3600, &sk, 1);
        assert!(r.verify());
    }

    #[test]
    fn record_tampered_value_rejected() {
        let sk = SigningKey::generate(&mut rand::thread_rng());
        let mut r = make_test_record("wallet.zero", ZeroDnsType::A, "10.7.0.100", 3600, &sk, 1);
        // Tamper with the value after signing
        r.value = "10.7.0.200".to_string();
        assert!(!r.verify());
    }

    #[test]
    fn record_serialize_deserialize_roundtrip() {
        let sk = SigningKey::generate(&mut rand::thread_rng());
        let r = make_test_record("wallet.zero", ZeroDnsType::A, "10.7.0.100", 3600, &sk, 1);
        let bytes = r.serialize();
        let (r2, consumed) =
            ZeroDnsRecord::deserialize(&bytes).expect("deserialize should succeed");
        assert_eq!(consumed, bytes.len());
        assert_eq!(r.version, r2.version);
        assert_eq!(r.domain, r2.domain);
        assert_eq!(r.record_type, r2.record_type);
        assert_eq!(r.value, r2.value);
        assert_eq!(r.ttl, r2.ttl);
        assert_eq!(r.owner_pubkey, r2.owner_pubkey);
        assert_eq!(r.timestamp, r2.timestamp);
        assert_eq!(r.signature, r2.signature);
    }

    #[test]
    fn tombstone_detected() {
        let sk = SigningKey::generate(&mut rand::thread_rng());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut r = ZeroDnsRecord {
            version: 1,
            domain: "wallet.zero".to_string(),
            record_type: ZeroDnsType::A,
            value: String::new(),
            ttl: 0,
            owner_pubkey: sk.verifying_key().to_bytes(),
            timestamp: now,
            signature: [0u8; 64],
        };
        r.sign(&sk);
        assert!(r.is_tombstone());
    }
}
