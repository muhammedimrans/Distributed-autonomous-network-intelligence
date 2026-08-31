//! Release 2 — Decentralized node discovery via infrastructure DHT domains.
//!
//! A `NodeAd` is a self-certified node announcement stored under one of the
//! reserved infrastructure domains (guards.zero, mixes.zero, exits.zero,
//! relays.zero, bridges.zero).  Multiple nodes (owners) can each store their
#![allow(dead_code)]
//! own NodeAd under the same domain key — the DhtValueStore `by_node` map
//! keyed by `owner_pubkey` makes this possible.
//!
//! Wire format (v3):
//!   [signing_pk:32][x25519_pk:32][addr_len:1][addr_bytes][role_len:1][role_bytes]
//!   [timestamp:8LE][ttl:4LE][sig:64][pq_routing_supported:1]
//!   [has_ml_kem_768:1][ml_kem_768:1184 if has_ml_kem_768]
//!
//! Canonical bytes (what is signed, v3):
//!   b"zero-node-ad-v3" || signing_pk:32 || x25519_pk:32
//!   || addr_len:1 || addr || role_len:1 || role
//!   || timestamp:8LE || ttl:4LE || pq_routing_supported:1
//!   || has_ml_kem_768:1 || ml_kem_768:1184 if has_ml_kem_768
//!
//! The "zero-node-ad-v3" prefix (changed from "zero-node-ad-v2" for the
//! C3-2/testnet-unblock ML-KEM-768 capability field, itself changed from
//! "zero-node-ad-v1" in R13) is a breaking wire change, following the same
//! precedent R13 established: old V1/V2 ads fail verify() with the new
//! canonical bytes. Deployments must re-create NodeAds after upgrading.
//!
//! `ml_kem_768`, when present, is the relay's real ML-KEM-768 encapsulation
//! (public) key — the same key material carried in the signed consensus
//! relay descriptor (`descriptor.rs`) and validated by
//! `RemoteNode::is_v3_capable()`. It is covered by the same Ed25519
//! signature (`signing_pk`/`signature`) that already authenticates every
//! other NodeAd field, so a DHT consumer gets the same trust guarantee for
//! V3 capability that it already gets for the node's address/role: the
//! claim is bound to the relay's identity key, not merely asserted. This
//! reuses the existing C3-2 capability model (an ML-KEM-768 public key,
//! format-validated by `is_v3_capable()`/`ml_kem_768_hex_is_valid()`) rather
//! than inventing a new capability representation — see
//! `docs/migration/DHT_V3_CAPABILITY_ADVERTISEMENT_AND_TESTNET_COMPLETION_REPORT.md`.

use std::time::{SystemTime, UNIX_EPOCH};

// ── Constants ─────────────────────────────────────────────────────────────────

/// 30-minute announcement lifetime.
pub const NODE_AD_TTL: u32 = 1800;
/// Maximum record age before verify() rejects it (2 hours).
pub const NODE_AD_FRESHNESS_SECS: u64 = 7200;
/// Re-announce interval (15 minutes).
pub const NODE_AD_RENEWAL_SECS: u64 = 900;
/// Clock skew tolerance for freshness check.
const NODE_AD_CLOCK_SKEW: u64 = 300;

pub const DOMAIN_GUARDS: &str = "guards.zero";
pub const DOMAIN_MIXES: &str = "mixes.zero";
pub const DOMAIN_EXITS: &str = "exits.zero";
pub const DOMAIN_RELAYS: &str = "relays.zero";
pub const DOMAIN_BRIDGES: &str = "bridges.zero";

// ── NodeAd ────────────────────────────────────────────────────────────────────

#[derive(Clone, Debug)]
pub struct NodeAd {
    pub signing_pk: [u8; 32],
    pub x25519_pk: [u8; 32],
    pub address: String,
    pub role: String,
    pub timestamp: u64,
    pub ttl: u32,
    pub signature: [u8; 64],
    /// R13: whether this relay supports V2 PQ Sphinx routing headers.
    pub pq_routing_supported: bool,
    /// The relay's real ML-KEM-768 encapsulation key, if it is V3-capable.
    /// `None` for a relay that has not (yet) advertised V3 capability —
    /// `to_remote_node()` maps this to the same empty-string convention
    /// `RemoteNode::is_v3_capable()` already treats as "not capable".
    /// Covered by the Ed25519 signature — see the module doc comment.
    pub ml_kem_768: Option<[u8; crate::crypto::MLKEM768_EK_SIZE]>,
}

impl NodeAd {
    /// Create a signed NodeAd.
    pub fn create(
        signing_pk: [u8; 32],
        x25519_pk: [u8; 32],
        address: String,
        role: String,
        sk: &ed25519_dalek::SigningKey,
    ) -> Self {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut ad = NodeAd {
            signing_pk,
            x25519_pk,
            address,
            role,
            timestamp: ts,
            ttl: NODE_AD_TTL,
            signature: [0u8; 64],
            pq_routing_supported: false,
            ml_kem_768: None,
        };
        ad.sign(sk);
        ad
    }

    /// Canonical bytes for signing/verification (V3 format).
    ///
    /// The prefix changed from "zero-node-ad-v2" to "zero-node-ad-v3" and
    /// `ml_kem_768` (presence byte + 1184-byte key when present) is appended
    /// after `pq_routing_supported`, following the same breaking-change
    /// precedent R13 established for the v1→v2 transition: old signatures
    /// do not verify with the new canonical bytes.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"zero-node-ad-v3");
        out.extend_from_slice(&self.signing_pk);
        out.extend_from_slice(&self.x25519_pk);
        let addr_bytes = self.address.as_bytes();
        out.push(addr_bytes.len() as u8);
        out.extend_from_slice(addr_bytes);
        let role_bytes = self.role.as_bytes();
        out.push(role_bytes.len() as u8);
        out.extend_from_slice(role_bytes);
        out.extend_from_slice(&self.timestamp.to_le_bytes());
        out.extend_from_slice(&self.ttl.to_le_bytes());
        out.push(self.pq_routing_supported as u8);
        match &self.ml_kem_768 {
            Some(ek) => {
                out.push(1u8);
                out.extend_from_slice(ek);
            }
            None => out.push(0u8),
        }
        out
    }

    /// Sign and store in self.signature.
    pub fn sign(&mut self, sk: &ed25519_dalek::SigningKey) {
        use ed25519_dalek::Signer;
        let sig = sk.sign(&self.canonical_bytes());
        self.signature.copy_from_slice(&sig.to_bytes());
    }

    /// Verify Ed25519 signature and freshness window.
    pub fn verify(&self) -> bool {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};

        // Timestamp freshness
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if now.saturating_sub(self.timestamp) > NODE_AD_FRESHNESS_SECS {
            return false;
        }
        if self.timestamp > now + NODE_AD_CLOCK_SKEW {
            return false;
        }

        // Ed25519 signature
        let vk = match VerifyingKey::from_bytes(&self.signing_pk) {
            Ok(k) => k,
            Err(_) => return false,
        };
        let sig = Signature::from_bytes(&self.signature);
        vk.verify(&self.canonical_bytes(), &sig).is_ok()
    }

    /// Returns true if the TTL has expired since timestamp.
    pub fn is_expired(&self) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        now >= self.timestamp + self.ttl as u64
    }

    /// Serialize to wire format (V3: appends pq_routing_supported byte, then
    /// a has_ml_kem_768 presence byte and the 1184-byte key if present).
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.signing_pk);
        out.extend_from_slice(&self.x25519_pk);
        let addr_bytes = self.address.as_bytes();
        out.push(addr_bytes.len() as u8);
        out.extend_from_slice(addr_bytes);
        let role_bytes = self.role.as_bytes();
        out.push(role_bytes.len() as u8);
        out.extend_from_slice(role_bytes);
        out.extend_from_slice(&self.timestamp.to_le_bytes());
        out.extend_from_slice(&self.ttl.to_le_bytes());
        out.extend_from_slice(&self.signature);
        out.push(self.pq_routing_supported as u8);
        match &self.ml_kem_768 {
            Some(ek) => {
                out.push(1u8);
                out.extend_from_slice(ek);
            }
            None => out.push(0u8),
        }
        out
    }

    /// Deserialize from wire format. Returns `(NodeAd, bytes_consumed)` or None.
    pub fn deserialize(data: &[u8]) -> Option<(Self, usize)> {
        // Need at least: 32+32+1+0+1+0+8+4+64 = 142 bytes minimum
        if data.len() < 142 {
            return None;
        }
        let mut off = 0;

        // signing_pk:32
        let mut signing_pk = [0u8; 32];
        signing_pk.copy_from_slice(&data[off..off + 32]);
        off += 32;

        // x25519_pk:32
        let mut x25519_pk = [0u8; 32];
        x25519_pk.copy_from_slice(&data[off..off + 32]);
        off += 32;

        // addr_len:1 + addr_bytes
        let addr_len = data[off] as usize;
        off += 1;
        if data.len() < off + addr_len + 1 {
            return None;
        }
        let address = String::from_utf8(data[off..off + addr_len].to_vec()).ok()?;
        off += addr_len;

        // role_len:1 + role_bytes
        let role_len = data[off] as usize;
        off += 1;
        if data.len() < off + role_len + 8 + 4 + 64 {
            return None;
        }
        let role = String::from_utf8(data[off..off + role_len].to_vec()).ok()?;
        off += role_len;

        // timestamp:8LE
        let timestamp = u64::from_le_bytes(data[off..off + 8].try_into().ok()?);
        off += 8;

        // ttl:4LE
        let ttl = u32::from_le_bytes(data[off..off + 4].try_into().ok()?);
        off += 4;

        // sig:64
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&data[off..off + 64]);
        off += 64;

        // Optional trailing byte: pq_routing_supported (absent in V1 wire format → false)
        let pq_routing_supported = if data.len() > off {
            data[off] != 0
        } else {
            false
        };
        if data.len() > off {
            off += 1;
        }

        // Optional trailing has_ml_kem_768 presence byte + 1184-byte key
        // (absent in V1/V2 wire format → None, i.e. not V3-capable).
        let ml_kem_768 = if data.len() > off {
            let has_key = data[off] != 0;
            off += 1;
            if has_key && data.len() >= off + crate::crypto::MLKEM768_EK_SIZE {
                let mut ek = [0u8; crate::crypto::MLKEM768_EK_SIZE];
                ek.copy_from_slice(&data[off..off + crate::crypto::MLKEM768_EK_SIZE]);
                off += crate::crypto::MLKEM768_EK_SIZE;
                Some(ek)
            } else {
                None
            }
        } else {
            None
        };

        Some((
            NodeAd {
                signing_pk,
                x25519_pk,
                address,
                role,
                timestamp,
                ttl,
                signature,
                pq_routing_supported,
                ml_kem_768,
            },
            off,
        ))
    }

    /// Return the infrastructure domain for the given role string, or None.
    pub fn domain_for_role(role: &str) -> Option<&'static str> {
        match role {
            "guard" => Some(DOMAIN_GUARDS),
            "mix" => Some(DOMAIN_MIXES),
            "exit" => Some(DOMAIN_EXITS),
            "relay" => Some(DOMAIN_RELAYS),
            "bridge" => Some(DOMAIN_BRIDGES),
            _ => None,
        }
    }

    /// Return the infrastructure domain for this NodeAd's role.
    pub fn domain(&self) -> Option<&'static str> {
        Self::domain_for_role(&self.role)
    }

    /// Wrap this NodeAd in a signed ZeroDnsRecord and return it.
    /// Returns None if the role has no associated infrastructure domain.
    pub fn to_signed_dns_record(
        &self,
        sk: &ed25519_dalek::SigningKey,
    ) -> Option<crate::zero_dns::ZeroDnsRecord> {
        let domain = self.domain()?;
        let mut record = crate::zero_dns::ZeroDnsRecord {
            version: 1,
            domain: domain.to_string(),
            record_type: crate::zero_dns::ZeroDnsType::NodeAd,
            value: hex::encode(self.serialize()),
            ttl: self.ttl,
            owner_pubkey: self.signing_pk,
            timestamp: self.timestamp,
            signature: [0u8; 64],
        };
        record.sign(sk);
        Some(record)
    }

    /// Decode a NodeAd from a ZeroDnsRecord of type NodeAd.
    pub fn from_dns_record(r: &crate::zero_dns::ZeroDnsRecord) -> Option<Self> {
        if r.record_type != crate::zero_dns::ZeroDnsType::NodeAd {
            return None;
        }
        let bytes = hex::decode(&r.value).ok()?;
        let (ad, _) = Self::deserialize(&bytes)?;
        Some(ad)
    }

    /// Convert to a RemoteNode for use in circuit building.
    pub fn to_remote_node(&self) -> crate::directory::RemoteNode {
        crate::directory::RemoteNode {
            address: self.address.clone(),
            public_key: hex::encode(self.x25519_pk),
            node_type: self.role.clone(),
            bandwidth: 0,
            uptime: 1.0,
            weight: 100,
            online: true,
            ed25519_pk: hex::encode(self.signing_pk),
            ml_dsa65_pk: String::new(),
            x25519_pk: hex::encode(self.x25519_pk),
            ml_kem_768: self.ml_kem_768.map(hex::encode).unwrap_or_default(),
            fingerprint: String::new(),
            family: Vec::new(),
            stake: crate::descriptor::Stake::default(),
            // DHT-sourced NodeAd, no verified consensus descriptor to
            // check against — see RemoteNode::revoked's doc comment.
            revoked: false,
            network_attribution: None,
        }
    }
}

// ── Module-level async helpers ────────────────────────────────────────────────

/// Announce this node under its role's infrastructure domain (e.g. guards.zero).
/// Stores the signed NodeAd via dht.replicate_value().
///
/// Refuses to publish unroutable addresses (0.0.0.0, ::, loopback) — callers
/// should use `resolve_announce_addr` to obtain a routable address first.
///
/// `admission_token` is checked against the local admission allowlist before
/// publication. When admission is disabled (default), any token (including None)
/// is accepted. When admission is enabled, the token must be in the allowlist.
#[allow(clippy::too_many_arguments)]
pub async fn announce_self(
    dht: &std::sync::Arc<crate::dht::DhtNode>,
    signing_pk: [u8; 32],
    x25519_pk: [u8; 32],
    address: String,
    role: String,
    sk: &ed25519_dalek::SigningKey,
    admission_token: Option<&str>,
    ml_kem_768: Option<[u8; crate::crypto::MLKEM768_EK_SIZE]>,
) {
    // R10A-1: admission check before any publication.
    if let Err(reason) = crate::admission::validate_admission(admission_token) {
        eprintln!(
            "[node_ads] NodeAd publication blocked by admission control for role={}: {}",
            role, reason
        );
        return;
    }

    // Comprehensive address validation — rejects unspecified, loopback, broadcast,
    // multicast, link-local, private ranges, malformed strings, and port 0.
    if let Err(reason) = crate::zero_dns::validate_announce_addr(&address) {
        eprintln!(
            "[node_ads] skipping NodeAd for {} — address {}: {}",
            role, address, reason
        );
        return;
    }
    let mut ad = NodeAd::create(signing_pk, x25519_pk, address, role, sk);
    // Attach the relay's real ML-KEM-768 capability (if any) and re-sign so
    // the Ed25519 signature covers it — see the module doc comment.
    ad.ml_kem_768 = ml_kem_768;
    ad.sign(sk);
    if let Some(record) = ad.to_signed_dns_record(sk) {
        dht.replicate_value(&record).await;
        eprintln!(
            "[node_ads] NodeAd published: role={} addr={}",
            &ad.role, &ad.address
        );
    }
}

/// Discover all live nodes of the given role via DHT lookup.
/// Returns NodeAd records that pass verify() and are not expired.
pub async fn discover_nodes(dht: &std::sync::Arc<crate::dht::DhtNode>, role: &str) -> Vec<NodeAd> {
    let Some(domain) = NodeAd::domain_for_role(role) else {
        return vec![];
    };
    let key = crate::zero_dns::dht_key_for_domain(domain);
    let records = dht.iterative_find_value(key).await;

    records
        .iter()
        .filter(|r| r.record_type == crate::zero_dns::ZeroDnsType::NodeAd)
        .filter_map(NodeAd::from_dns_record)
        .filter(|ad| ad.verify() && !ad.is_expired())
        .collect()
}

// ── F2 — Infrastructure Discovery convenience wrappers ───────────────────────

/// Discover all live guard NodeAds from DHT.
pub async fn discover_guards(dht: &std::sync::Arc<crate::dht::DhtNode>) -> Vec<NodeAd> {
    discover_nodes(dht, "guard").await
}

/// Discover all live mix NodeAds from DHT.
pub async fn discover_mixes(dht: &std::sync::Arc<crate::dht::DhtNode>) -> Vec<NodeAd> {
    discover_nodes(dht, "mix").await
}

/// Discover all live exit NodeAds from DHT.
pub async fn discover_exits(dht: &std::sync::Arc<crate::dht::DhtNode>) -> Vec<NodeAd> {
    discover_nodes(dht, "exit").await
}

/// Discover guards and return as RemoteNode for circuit building.
pub async fn discover_guards_as_remote(
    dht: &std::sync::Arc<crate::dht::DhtNode>,
) -> Vec<crate::directory::RemoteNode> {
    discover_guards(dht)
        .await
        .into_iter()
        .map(|ad| ad.to_remote_node())
        .collect()
}

/// Discover mixes and return as RemoteNode for circuit building.
pub async fn discover_mixes_as_remote(
    dht: &std::sync::Arc<crate::dht::DhtNode>,
) -> Vec<crate::directory::RemoteNode> {
    discover_mixes(dht)
        .await
        .into_iter()
        .map(|ad| ad.to_remote_node())
        .collect()
}

/// Discover exits and return as RemoteNode for circuit building.
pub async fn discover_exits_as_remote(
    dht: &std::sync::Arc<crate::dht::DhtNode>,
) -> Vec<crate::directory::RemoteNode> {
    discover_exits(dht)
        .await
        .into_iter()
        .map(|ad| ad.to_remote_node())
        .collect()
}

/// Build minimal NodeAds from hardcoded seed config for the given role.
///
/// Used as a fallback when DHT discovery returns empty (e.g., DHT response
/// packets are blocked by VPS firewall). The signing_pk field is populated
/// with the X25519 key as a placeholder — it is only used as metadata in the
/// HS descriptor's intro_point node_id field, not for signature verification.
pub fn seed_node_ads_for_role(role: &str) -> Vec<NodeAd> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    crate::config::ZeroConfig::seed_nodes()
        .into_iter()
        .filter(|n| n.node_type == role)
        .filter_map(|n| {
            let bytes = hex::decode(&n.public_key).ok()?;
            if bytes.len() != 32 {
                return None;
            }
            let mut pk = [0u8; 32];
            pk.copy_from_slice(&bytes);
            Some(NodeAd {
                signing_pk: pk,
                x25519_pk: pk,
                address: n.address,
                role: n.node_type,
                timestamp: now,
                ttl: NODE_AD_TTL,
                signature: [0u8; 64],
                pq_routing_supported: false,
                // Placeholder ad, unsigned — never claims V3 capability.
                ml_kem_768: None,
            })
        })
        .collect()
}

/// Discover nodes for the given role, falling back to hardcoded seed config
/// when DHT returns no results (e.g., DHT socket responses blocked by firewall).
pub async fn discover_nodes_with_fallback(
    dht: &std::sync::Arc<crate::dht::DhtNode>,
    role: &str,
) -> Vec<NodeAd> {
    let ads = discover_nodes(dht, role).await;
    if ads.is_empty() {
        let fallback = seed_node_ads_for_role(role);
        if !fallback.is_empty() {
            eprintln!(
                "[node_ads] DHT discover_{} empty — using {} hardcoded seed fallback(s)",
                role,
                fallback.len()
            );
        }
        fallback
    } else {
        ads
    }
}

// ── Hidden Service DHT helpers ────────────────────────────────────────────────

/// Publish a hidden service descriptor to the DHT.
pub async fn publish_descriptor(
    dht: &std::sync::Arc<crate::dht::DhtNode>,
    descriptor: &crate::zero_dns::HiddenServiceDescriptor,
    version: u64,
    signing_key: &ed25519_dalek::SigningKey,
) {
    use crate::zero_dns::{ZeroDnsRecord, ZeroDnsType, DESCRIPTOR_LIFETIME_SECS};
    // Domain must end with ".zero" to pass ZeroDnsRecord::verify() in try_store.
    // Use a deterministic ".zero" domain derived from the service pubkey so both
    // publish and lookup agree on the same dht_key_for_domain() storage key.
    let domain = format!("hs{}.zero", hex::encode(&descriptor.service_pubkey));
    let value = hex::encode(descriptor.to_bytes());
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut record = ZeroDnsRecord {
        version,
        domain,
        record_type: ZeroDnsType::HiddenService,
        value,
        ttl: descriptor.lifetime.min(DESCRIPTOR_LIFETIME_SECS),
        owner_pubkey: descriptor.service_pubkey,
        timestamp: ts,
        signature: [0u8; 64],
    };
    record.sign(signing_key);
    dht.replicate_value(&record).await;
    eprintln!(
        "[hs] published descriptor service={} version={}",
        hex::encode(&descriptor.service_pubkey[..4]),
        version
    );
}

/// Publish a name-pointer record at dht_key_for_domain(domain) mapping the human-readable
/// `.zero` domain to the service's Ed25519 pubkey (hex-encoded).
///
/// This is the first step of the two-step lookup used by `lookup_descriptor`:
///   Step 1: dht_key_for_domain(domain) → hex(service_pubkey)  [this record]
///   Step 2: HiddenServiceDescriptor::dht_key(service_pubkey) → descriptor bytes
pub async fn publish_hs_name_record(
    dht: &std::sync::Arc<crate::dht::DhtNode>,
    domain: &str,
    service_pubkey: &[u8; 32],
    signing_key: &ed25519_dalek::SigningKey,
) {
    use crate::zero_dns::{ZeroDnsRecord, ZeroDnsType};
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let owner_pubkey = signing_key.verifying_key().to_bytes();
    // Use the human-readable domain so dht_key_for_domain(record.domain) produces
    // the same single-hash key that iterative_find_value(dht_key_for_domain(domain)) queries.
    let mut record = ZeroDnsRecord {
        version: 1,
        domain: domain.to_string(),
        record_type: ZeroDnsType::HiddenService,
        value: hex::encode(service_pubkey),
        ttl: 3600,
        owner_pubkey,
        timestamp: ts,
        signature: [0u8; 64],
    };
    record.sign(signing_key);
    dht.replicate_value(&record).await;
    eprintln!(
        "[hs] published name record: {}  → {}",
        domain,
        hex::encode(&service_pubkey[..4])
    );
}

/// Look up a hidden service descriptor from the DHT.
/// `domain` is a human-readable ".zero" name or a 64-hex-char DHT key.
pub async fn lookup_descriptor(
    dht: &std::sync::Arc<crate::dht::DhtNode>,
    domain: &str,
) -> Option<(
    crate::zero_dns::HiddenServiceDescriptor,
    Vec<crate::zero_dns::IntroductionPoint>,
)> {
    use crate::zero_dns::{
        dht_key_for_domain, HiddenServiceDescriptor, ZeroDnsType, MIN_INTRO_POINTS,
    };
    // Step 1: resolve service pubkey from name record (or use direct hex input).
    // Step 2: look up descriptor at the canonical domain derived from service pubkey.
    //
    // publish_descriptor stores the descriptor with domain="hs<spk_hex>.zero" so that
    // ZeroDnsRecord::verify() passes (domain must end with ".zero"). The storage key is
    // dht_key_for_domain("hs<spk_hex>.zero"). We must use the same key here.
    let service_pubkey: [u8; 32] =
        if domain.len() == 64 && domain.chars().all(|c| c.is_ascii_hexdigit()) {
            // Caller passed the 64-hex service pubkey directly.
            let mut k = [0u8; 32];
            hex::decode_to_slice(domain, &mut k).ok()?;
            k
        } else {
            // Two-step: look up name record to get service pubkey.
            let name_key = dht_key_for_domain(domain);
            let records = dht.iterative_find_value(name_key).await;
            eprintln!(
                "[lookup_descriptor] step1 domain={} name_key={} records={}",
                domain,
                hex::encode(&name_key[..4]),
                records.len()
            );
            let hs = match records
                .into_iter()
                .find(|r| r.record_type == ZeroDnsType::HiddenService)
            {
                Some(r) => r,
                None => {
                    eprintln!("[lookup_descriptor] step1 FAILED: no HiddenService record found");
                    return None;
                }
            };
            let mut spk = [0u8; 32];
            if hex::decode_to_slice(&hs.value, &mut spk).is_err() {
                eprintln!("[lookup_descriptor] step1 FAILED: bad hex in name record value");
                return None;
            }
            eprintln!(
                "[lookup_descriptor] step1 OK: spk={}",
                hex::encode(&spk[..4])
            );
            spk
        };
    let desc_domain = format!("hs{}.zero", hex::encode(&service_pubkey));
    let desc_lookup_key = dht_key_for_domain(&desc_domain);
    eprintln!(
        "[lookup_descriptor] step2 desc_domain={} key={}",
        &desc_domain[..12],
        hex::encode(&desc_lookup_key[..4])
    );
    let records = dht.iterative_find_value(desc_lookup_key).await;
    eprintln!("[lookup_descriptor] step2 records={}", records.len());
    let rec = match records
        .into_iter()
        .filter(|r| r.record_type == ZeroDnsType::HiddenService)
        .max_by_key(|r| r.version)
    {
        Some(r) => r,
        None => {
            eprintln!("[lookup_descriptor] step2 FAILED: no descriptor record");
            return None;
        }
    };
    let raw = hex::decode(&rec.value).ok()?;
    let desc = HiddenServiceDescriptor::from_bytes(&raw)?;
    if !desc.verify() {
        eprintln!("[hs] descriptor signature invalid for {}", domain);
        return None;
    }
    let ips = desc.open()?;
    if ips.len() < MIN_INTRO_POINTS {
        eprintln!("[hs] too few intro points: {}", ips.len());
        return None;
    }
    Some((desc, ips))
}

// ── Unit tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn make_sk() -> SigningKey {
        SigningKey::generate(&mut rand::thread_rng())
    }

    fn make_ad(role: &str, addr: &str, sk: &SigningKey) -> NodeAd {
        let spk: [u8; 32] = sk.verifying_key().to_bytes();
        let (xpk, _) = crate::crypto::generate_keypair();
        NodeAd::create(spk, xpk, addr.to_string(), role.to_string(), sk)
    }

    // ── 1. NodeAd sign and verify round-trip ─────────────────────────────────

    #[test]
    fn node_ad_sign_verify() {
        let sk = make_sk();
        let ad = make_ad("guard", "89.167.84.13:9001", &sk);
        assert!(ad.verify(), "fresh NodeAd must verify");
    }

    #[test]
    fn node_ad_tampered_address_fails_verify() {
        let sk = make_sk();
        let mut ad = make_ad("guard", "89.167.84.13:9001", &sk);
        ad.address = "1.2.3.4:9001".to_string();
        assert!(!ad.verify(), "tampered address must fail verify");
    }

    #[test]
    fn node_ad_wrong_key_fails_verify() {
        let sk1 = make_sk();
        let sk2 = make_sk();
        let ad = make_ad("guard", "89.167.84.13:9001", &sk1);
        // Replace signing_pk with a different key — verify must fail
        let mut ad2 = ad.clone();
        ad2.signing_pk = sk2.verifying_key().to_bytes();
        assert!(!ad2.verify());
    }

    // ── 2. Serialization round-trip ──────────────────────────────────────────

    #[test]
    fn node_ad_serialise_deserialise() {
        let sk = make_sk();
        let ad = make_ad("mix", "204.168.177.167:9002", &sk);
        let bytes = ad.serialize();
        let (ad2, consumed) = NodeAd::deserialize(&bytes).expect("deserialize must succeed");
        assert_eq!(consumed, bytes.len());
        assert_eq!(ad.address, ad2.address);
        assert_eq!(ad.role, ad2.role);
        assert_eq!(ad.signing_pk, ad2.signing_pk);
        assert_eq!(ad.x25519_pk, ad2.x25519_pk);
        assert_eq!(ad.signature, ad2.signature);
        assert!(ad2.verify());
    }

    #[test]
    fn node_ad_deserialise_truncated_returns_none() {
        let sk = make_sk();
        let ad = make_ad("exit", "204.168.195.49:9004", &sk);
        let bytes = ad.serialize();
        assert!(NodeAd::deserialize(&bytes[..10]).is_none());
    }

    // ── 3. domain_for_role ───────────────────────────────────────────────────

    #[test]
    fn domain_for_role_maps_correctly() {
        assert_eq!(NodeAd::domain_for_role("guard"), Some(DOMAIN_GUARDS));
        assert_eq!(NodeAd::domain_for_role("mix"), Some(DOMAIN_MIXES));
        assert_eq!(NodeAd::domain_for_role("exit"), Some(DOMAIN_EXITS));
        assert_eq!(NodeAd::domain_for_role("relay"), Some(DOMAIN_RELAYS));
        assert_eq!(NodeAd::domain_for_role("bridge"), Some(DOMAIN_BRIDGES));
        assert_eq!(NodeAd::domain_for_role("unknown"), None);
    }

    // ── 4. to_remote_node conversion ─────────────────────────────────────────

    #[test]
    fn node_ad_to_remote_node_fields() {
        let sk = make_sk();
        let ad = make_ad("guard", "89.167.84.13:9001", &sk);
        let rn = ad.to_remote_node();
        assert_eq!(rn.address, "89.167.84.13:9001");
        assert_eq!(rn.node_type, "guard");
        assert!(rn.online);
        assert_eq!(rn.weight, 100);
        assert_eq!(rn.public_key, hex::encode(ad.x25519_pk));
    }

    // ── 5. ZeroDnsRecord round-trip via to_signed_dns_record / from_dns_record

    #[test]
    fn node_ad_dns_record_roundtrip() {
        let sk = make_sk();
        let ad = make_ad("guard", "89.167.84.13:9001", &sk);
        let record = ad.to_signed_dns_record(&sk).expect("must produce record");
        assert_eq!(record.domain, DOMAIN_GUARDS);
        assert_eq!(record.record_type, crate::zero_dns::ZeroDnsType::NodeAd);
        let ad2 = NodeAd::from_dns_record(&record).expect("must parse back");
        assert_eq!(ad.address, ad2.address);
        assert_eq!(ad.role, ad2.role);
        assert!(ad2.verify());
    }

    #[test]
    fn node_ad_unknown_role_has_no_dns_record() {
        let sk = make_sk();
        let spk: [u8; 32] = sk.verifying_key().to_bytes();
        let (xpk, _) = crate::crypto::generate_keypair();
        let ad = NodeAd::create(
            spk,
            xpk,
            "127.0.0.1:1".to_string(),
            "unknown".to_string(),
            &sk,
        );
        assert!(ad.to_signed_dns_record(&sk).is_none());
    }

    // ── 6. is_expired ────────────────────────────────────────────────────────

    #[test]
    fn fresh_node_ad_not_expired() {
        let sk = make_sk();
        let ad = make_ad("exit", "204.168.195.49:9004", &sk);
        assert!(!ad.is_expired());
    }

    #[test]
    fn old_node_ad_is_expired() {
        let sk = make_sk();
        let mut ad = make_ad("exit", "204.168.195.49:9004", &sk);
        ad.timestamp = 0; // Unix epoch — definitely expired
        assert!(ad.is_expired());
    }

    // ── 7. DhtValueStore multi-owner infrastructure domain behavior ──────────

    #[test]
    fn multi_owner_infra_domain_stores_multiple_nodes() {
        let sk1 = make_sk();
        let sk2 = make_sk();
        let sk3 = make_sk();

        let ad1 = make_ad("guard", "89.167.84.13:9001", &sk1);
        let ad2 = make_ad("guard", "10.0.0.1:9001", &sk2);
        let ad3 = make_ad("guard", "10.0.0.2:9001", &sk3);

        let mut store = crate::zero_dns::DhtValueStore::new();
        let r1 = ad1.to_signed_dns_record(&sk1).unwrap();
        let r2 = ad2.to_signed_dns_record(&sk2).unwrap();
        let r3 = ad3.to_signed_dns_record(&sk3).unwrap();

        use crate::zero_dns::StoreResult;
        assert!(matches!(store.try_store(r1), StoreResult::Accepted));
        assert!(matches!(store.try_store(r2), StoreResult::Accepted));
        assert!(matches!(store.try_store(r3), StoreResult::Accepted));

        let key = crate::zero_dns::dht_key_for_domain(DOMAIN_GUARDS);
        let records = store.get(&key);
        assert_eq!(records.len(), 3, "all three guards should be stored");
    }

    #[test]
    fn infra_domain_rejects_non_node_ad() {
        let sk = make_sk();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut r = crate::zero_dns::ZeroDnsRecord {
            version: 1,
            domain: DOMAIN_GUARDS.to_string(),
            record_type: crate::zero_dns::ZeroDnsType::A,
            value: "1.2.3.4".to_string(),
            ttl: 3600,
            owner_pubkey: sk.verifying_key().to_bytes(),
            timestamp: now,
            signature: [0u8; 64],
        };
        r.sign(&sk);

        let mut store = crate::zero_dns::DhtValueStore::new();
        assert!(
            matches!(
                store.try_store(r),
                crate::zero_dns::StoreResult::Rejected(_)
            ),
            "A record must be rejected on infrastructure domain"
        );
    }

    #[test]
    fn user_domain_rejects_node_ad() {
        let sk = make_sk();
        let ad = make_ad("guard", "89.167.84.13:9001", &sk);
        // Manually construct a NodeAd record pointing to a user domain
        let spk: [u8; 32] = sk.verifying_key().to_bytes();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut r = crate::zero_dns::ZeroDnsRecord {
            version: 1,
            domain: "myguard.zero".to_string(),
            record_type: crate::zero_dns::ZeroDnsType::NodeAd,
            value: hex::encode(ad.serialize()),
            ttl: NODE_AD_TTL,
            owner_pubkey: spk,
            timestamp: now,
            signature: [0u8; 64],
        };
        r.sign(&sk);

        let mut store = crate::zero_dns::DhtValueStore::new();
        assert!(
            matches!(
                store.try_store(r),
                crate::zero_dns::StoreResult::Rejected(_)
            ),
            "NodeAd must be rejected on non-infrastructure domain"
        );
    }

    #[test]
    fn same_owner_update_replaces_older_entry() {
        let sk = make_sk();
        let ad1 = make_ad("mix", "204.168.177.167:9002", &sk);
        let mut ad2 = make_ad("mix", "204.168.177.168:9002", &sk);
        // Ensure ad2.timestamp > ad1.timestamp
        ad2.timestamp = ad1.timestamp + 10;
        ad2.sign(&sk);

        let mut store = crate::zero_dns::DhtValueStore::new();
        store.try_store(ad1.to_signed_dns_record(&sk).unwrap());
        store.try_store(ad2.to_signed_dns_record(&sk).unwrap());

        let key = crate::zero_dns::dht_key_for_domain(DOMAIN_MIXES);
        let records = store.get(&key);
        assert_eq!(records.len(), 1, "same owner should have one entry");
        // The newer address should be stored
        let stored_ad = NodeAd::from_dns_record(&records[0]).unwrap();
        assert_eq!(stored_ad.address, "204.168.177.168:9002");
    }

    #[test]
    fn constants_sane() {
        assert_eq!(NODE_AD_TTL, 1800);
        assert_eq!(NODE_AD_RENEWAL_SECS, 900);
        assert!(NODE_AD_FRESHNESS_SECS >= NODE_AD_TTL as u64);
        assert_eq!(DOMAIN_GUARDS, "guards.zero");
        assert_eq!(DOMAIN_MIXES, "mixes.zero");
        assert_eq!(DOMAIN_EXITS, "exits.zero");
    }
}
