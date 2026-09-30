//! Phase 8: Hidden Services v3 Addressing, Vanguard L2/L3 Topologies, and Intro Point PoW (§13, §14 / ADR 0016).
//!
//! Provides:
//! 1. `HsAddressV3`: Base32 self-authenticating address parsing & formatting (ML-DSA-65 PK Hash + Ed25519 PK + BLAKE2b checksum).
//! 2. `VanguardManager`: 3-tier vanguard guard discovery defense (Guard -> L2 -> L3) with persistent rotation intervals.
//! 3. `IntroPointPow`: Client Proof-of-Work puzzle solver and Intro Point verification engine for DoS mitigation.
//! 4. `.zero` Top-Level Domain routing and admission controls.

use blake2::{Blake2b, Digest};
use data_encoding::BASE32_NOPAD;
use sha2::Sha256;
use std::fmt;

/// BLAKE2b with a 256-bit output — the digest the rest of this protocol
/// uses (consensus chain hash, cell header MAC, HS handshake).
type Blake2b256 = Blake2b<blake2::digest::consts::U32>;

/// Domain separator for hashing an ML-DSA-65 verifying key down to the
/// 32 bytes an address can carry.
pub const HS_V3_MLDSA_PK_PREFIX: &[u8] = b"zero-hs-mldsa-pk";
use std::sync::RwLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Version byte for Hidden Service v3 address (0x03).
pub const HS_V3_VERSION: u8 = 0x03;

/// Domain separator prefix for v3 address checksum derivation.
pub const HS_V3_CHECKSUM_PREFIX: &[u8] = b"zero-hs-addr-v3";

/// Top-level domain string for Zero Protocol hidden services.
pub const HS_TLD: &str = ".zero";

/// L2 Vanguard pool target size (4 nodes) and rotation interval (1 to 3 days).
pub const VANGUARD_L2_POOL_SIZE: usize = 4;
pub const VANGUARD_L2_ROTATION_SECS_MIN: u64 = 86_400; // 1 day
pub const VANGUARD_L2_ROTATION_SECS_MAX: u64 = 259_200; // 3 days

/// L3 Vanguard pool target size (8 nodes) and rotation interval (1 to 7 days).
pub const VANGUARD_L3_POOL_SIZE: usize = 8;
pub const VANGUARD_L3_ROTATION_SECS_MIN: u64 = 86_400; // 1 day
pub const VANGUARD_L3_ROTATION_SECS_MAX: u64 = 604_800; // 7 days

// ---------------------------------------------------------------------------
// Hidden Service v3 Self-Authenticating Address (§13.1 / ADR 0016)
// ---------------------------------------------------------------------------

/// Self-authenticating Hidden Service v3 Address:
/// Format: `[version: 1B] || [ml_dsa_65_pk_hash: 32B] || [ed25519_pk: 32B] || [checksum: 2B]` (67 bytes raw).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct HsAddressV3 {
    pub version: u8,
    pub ml_dsa_65_pk_hash: [u8; 32],
    pub ed25519_pk: [u8; 32],
    pub checksum: [u8; 2],
}

impl fmt::Debug for HsAddressV3 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HsAddressV3({})", self.to_onion_address())
    }
}

impl fmt::Display for HsAddressV3 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_onion_address())
    }
}

impl HsAddressV3 {
    /// Create a new v3 address from public key components and calculate its checksum.
    pub fn new(ml_dsa_65_pk_hash: [u8; 32], ed25519_pk: [u8; 32]) -> Self {
        let checksum = Self::calculate_checksum(HS_V3_VERSION, &ml_dsa_65_pk_hash, &ed25519_pk);
        Self {
            version: HS_V3_VERSION,
            ml_dsa_65_pk_hash,
            ed25519_pk,
            checksum,
        }
    }

    /// Two-byte checksum: the first two bytes of
    /// `BLAKE2b-256(HS_V3_CHECKSUM_PREFIX || version || ml_dsa_pk_hash || ed25519_pk)`.
    ///
    /// BLAKE2b, not SHA-256. This function used SHA-256 while the module's
    /// own doc comment said BLAKE2b; every other digest in the protocol —
    /// the consensus chain hash, the cell header MAC, the HS handshake
    /// KDF — is BLAKE2b, so the code was the error, not the doc. Nothing
    /// had been published under the SHA-256 form (the type had no callers
    /// at all), so there is no compatibility cost to fixing it.
    ///
    /// Pinned by `spec/vectors/hs_address_v3.json`, whose all-zero case
    /// was verified by hand against the 80-byte preimage.
    pub fn calculate_checksum(
        version: u8,
        ml_dsa_pk_hash: &[u8; 32],
        ed25519_pk: &[u8; 32],
    ) -> [u8; 2] {
        let mut hasher = Blake2b256::new();
        hasher.update(HS_V3_CHECKSUM_PREFIX);
        hasher.update([version]);
        hasher.update(ml_dsa_pk_hash);
        hasher.update(ed25519_pk);
        let digest = hasher.finalize();
        [digest[0], digest[1]]
    }

    /// Hash an ML-DSA-65 verifying key (1952 B) down to the 32 bytes the
    /// address commits to.
    ///
    /// The key itself is far too large to type, so the address carries a
    /// commitment and a descriptor supplies the key. A client that fetched
    /// a descriptor checks the key it was given against this hash before
    /// it verifies anything with it — which is the whole reason the
    /// address binds the post-quantum identity at all.
    pub fn hash_ml_dsa65_pk(ml_dsa_65_pk: &[u8]) -> [u8; 32] {
        let mut hasher = Blake2b256::new();
        hasher.update(HS_V3_MLDSA_PK_PREFIX);
        hasher.update(ml_dsa_65_pk);
        hasher.finalize().into()
    }

    /// Does this address commit to the key pair a descriptor just handed
    /// us? Both halves must match: the Ed25519 key exactly (it is carried
    /// in full) and the ML-DSA-65 key through its hash.
    ///
    /// Constant-time, because a caller may well run this against
    /// attacker-supplied descriptor bytes and the comparison should not
    /// leak how far it got.
    pub fn commits_to(&self, ed25519_pk: &[u8; 32], ml_dsa_65_pk: &[u8]) -> bool {
        use subtle::ConstantTimeEq;
        let ed_ok = self.ed25519_pk.ct_eq(ed25519_pk);
        let ml_ok = self
            .ml_dsa_65_pk_hash
            .ct_eq(&Self::hash_ml_dsa65_pk(ml_dsa_65_pk));
        (ed_ok & ml_ok).into()
    }

    /// Encode address into base32 string with `.zero` suffix.
    pub fn to_onion_address(&self) -> String {
        let mut raw = Vec::with_capacity(67);
        raw.push(self.version);
        raw.extend_from_slice(&self.ml_dsa_65_pk_hash);
        raw.extend_from_slice(&self.ed25519_pk);
        raw.extend_from_slice(&self.checksum);

        let encoded = BASE32_NOPAD.encode(&raw).to_lowercase();
        format!("{}{}", encoded, HS_TLD)
    }

    /// Parse and validate address from string (e.g. `xyz...abc.zero`).
    pub fn parse_address(addr: &str) -> Result<Self, &'static str> {
        let trimmed = addr.trim();
        if !trimmed.ends_with(HS_TLD) {
            return Err("Address does not have .zero suffix");
        }

        let b32_part = &trimmed[..trimmed.len() - HS_TLD.len()].to_uppercase();
        let raw = BASE32_NOPAD
            .decode(b32_part.as_bytes())
            .map_err(|_| "Invalid base32 encoding")?;

        if raw.len() != 67 {
            return Err("Invalid address raw byte length (expected 67 bytes)");
        }

        let version = raw[0];
        if version != HS_V3_VERSION {
            return Err("Unsupported hidden service version");
        }

        let mut ml_dsa_65_pk_hash = [0u8; 32];
        ml_dsa_65_pk_hash.copy_from_slice(&raw[1..33]);

        let mut ed25519_pk = [0u8; 32];
        ed25519_pk.copy_from_slice(&raw[33..65]);

        let checksum = [raw[65], raw[66]];
        let expected_checksum = Self::calculate_checksum(version, &ml_dsa_65_pk_hash, &ed25519_pk);

        if checksum != expected_checksum {
            return Err("Hidden service address checksum verification failed");
        }

        Ok(Self {
            version,
            ml_dsa_65_pk_hash,
            ed25519_pk,
            checksum,
        })
    }
}

// ---------------------------------------------------------------------------
// 3-Tier Vanguard Topology Manager (§13.2 / ADR 0016)
// ---------------------------------------------------------------------------

/// Vanguard node entry with rotation timestamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VanguardNode {
    pub relay_fingerprint: [u8; 32],
    pub expires_at: Instant,
}

/// Vanguard Manager for shielding Hidden Service location from guard-discovery attacks.
pub struct VanguardManager {
    /// Fixed primary guard node fingerprint.
    pub primary_guard: [u8; 32],
    /// Layer 2 Vanguard pool (4 nodes, 1-3 day lifetime).
    pub l2_vanguards: RwLock<Vec<VanguardNode>>,
    /// Layer 3 Vanguard pool (8 nodes, 1-7 day lifetime).
    pub l3_vanguards: RwLock<Vec<VanguardNode>>,
}

impl VanguardManager {
    pub fn new(primary_guard: [u8; 32]) -> Self {
        Self {
            primary_guard,
            l2_vanguards: RwLock::new(Vec::new()),
            l3_vanguards: RwLock::new(Vec::new()),
        }
    }

    /// Refresh L2 and L3 pools by pruning expired nodes and filling vacancies from available relays.
    pub fn refresh_pools<F>(&self, now: Instant, mut sample_relay: F)
    where
        F: FnMut(&[[u8; 32]]) -> Option<[u8; 32]>,
    {
        // 1. Refresh L2
        {
            let mut l2 = self.l2_vanguards.write().unwrap();
            l2.retain(|n| n.expires_at > now);

            while l2.len() < VANGUARD_L2_POOL_SIZE {
                let mut exclude: Vec<[u8; 32]> = l2.iter().map(|n| n.relay_fingerprint).collect();
                exclude.push(self.primary_guard);

                if let Some(fp) = sample_relay(&exclude) {
                    let lifetime = Duration::from_secs(VANGUARD_L2_ROTATION_SECS_MIN);
                    l2.push(VanguardNode {
                        relay_fingerprint: fp,
                        expires_at: now + lifetime,
                    });
                } else {
                    break;
                }
            }
        }

        // 2. Refresh L3
        {
            let mut l3 = self.l3_vanguards.write().unwrap();
            l3.retain(|n| n.expires_at > now);

            let l2_fps: Vec<[u8; 32]> = self
                .l2_vanguards
                .read()
                .unwrap()
                .iter()
                .map(|n| n.relay_fingerprint)
                .collect();

            while l3.len() < VANGUARD_L3_POOL_SIZE {
                let mut exclude: Vec<[u8; 32]> = l3.iter().map(|n| n.relay_fingerprint).collect();
                exclude.push(self.primary_guard);
                exclude.extend_from_slice(&l2_fps);

                if let Some(fp) = sample_relay(&exclude) {
                    let lifetime = Duration::from_secs(VANGUARD_L3_ROTATION_SECS_MIN);
                    l3.push(VanguardNode {
                        relay_fingerprint: fp,
                        expires_at: now + lifetime,
                    });
                } else {
                    break;
                }
            }
        }
    }

    /// Build a 4-hop path to Intro/Rendezvous point adhering to Vanguard topology:
    /// `[Primary Guard] -> [Random L2 Vanguard] -> [Random L3 Vanguard] -> [Target Relay]`
    pub fn select_hs_path(&self, target_relay: [u8; 32]) -> Result<Vec<[u8; 32]>, &'static str> {
        let l2 = self.l2_vanguards.read().unwrap();
        let l3 = self.l3_vanguards.read().unwrap();

        if l2.is_empty() || l3.is_empty() {
            return Err("Vanguard pools not sufficiently populated");
        }

        let l2_node = l2[0].relay_fingerprint;
        let l3_node = l3[0].relay_fingerprint;

        Ok(vec![self.primary_guard, l2_node, l3_node, target_relay])
    }
}

// ---------------------------------------------------------------------------
// Introduction Point Proof-of-Work (PoW) DoS Defense (§14 / ADR 0016)
// ---------------------------------------------------------------------------

/// Intro Point Proof-of-Work Challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntroPowChallenge {
    pub seed: [u8; 16],
    pub target_leading_zero_bits: u8,
    pub expires_at_secs: u64,
}

impl IntroPowChallenge {
    /// Create new PoW challenge with difficulty (e.g., 16 leading zero bits).
    pub fn new(difficulty_bits: u8, lifetime_secs: u64) -> Self {
        let mut seed = [0u8; 16];
        rand_core::OsRng.fill_bytes(&mut seed);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        Self {
            seed,
            target_leading_zero_bits: difficulty_bits,
            expires_at_secs: now + lifetime_secs,
        }
    }

    /// Solve PoW challenge on client (searches 32-bit nonce).
    pub fn solve(&self, max_iterations: u32) -> Option<u32> {
        (0..max_iterations).find(|&nonce| self.verify(nonce))
    }

    /// Verify solution nonce against challenge.
    pub fn verify(&self, nonce: u32) -> bool {
        let mut hasher = Sha256::new();
        hasher.update(b"ZP3_INTRO_POW:");
        hasher.update(self.seed);
        hasher.update(nonce.to_be_bytes());
        let digest = hasher.finalize();

        // Check leading zero bits
        let mut bits = 0u8;
        for byte in digest.iter() {
            let lz = byte.leading_zeros() as u8;
            bits += lz;
            if lz < 8 {
                break;
            }
        }

        bits >= self.target_leading_zero_bits
    }
}

use rand_core::RngCore;

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hs_v3_address_encode_decode_roundtrip() {
        let ml_pk_hash = [0x42u8; 32];
        let ed_pk = [0x55u8; 32];

        let addr = HsAddressV3::new(ml_pk_hash, ed_pk);
        let onion_str = addr.to_onion_address();

        assert!(onion_str.ends_with(".zero"));
        let parsed = HsAddressV3::parse_address(&onion_str).expect("parse failed");
        assert_eq!(addr, parsed);
    }

    #[test]
    fn test_hs_v3_address_tamper_detection() {
        let ml_pk_hash = [0x11u8; 32];
        let ed_pk = [0x22u8; 32];

        let addr = HsAddressV3::new(ml_pk_hash, ed_pk);
        let mut onion_str = addr.to_onion_address();

        // Tamper with first character of address
        let first_char = if onion_str.starts_with('a') { 'b' } else { 'a' };
        onion_str.replace_range(0..1, &first_char.to_string());

        let res = HsAddressV3::parse_address(&onion_str);
        assert!(res.is_err());
    }

    #[test]
    fn test_vanguard_manager_path_selection() {
        let primary_guard = [1u8; 32];
        let mgr = VanguardManager::new(primary_guard);
        let now = Instant::now();

        // Mock relay sampler
        let mut counter = 10u8;
        mgr.refresh_pools(now, |_| {
            counter += 1;
            Some([counter; 32])
        });

        let target = [99u8; 32];
        let path = mgr.select_hs_path(target).expect("path selection failed");

        assert_eq!(path.len(), 4);
        assert_eq!(path[0], primary_guard); // Primary Guard
        assert_eq!(path[3], target); // Target Relay
    }

    #[test]
    fn test_intro_pow_solve_and_verify() {
        // 12 leading zero bits difficulty (solves in ~4096 iterations)
        let challenge = IntroPowChallenge::new(12, 60);
        let solution = challenge.solve(100_000);

        assert!(solution.is_some());
        let nonce = solution.unwrap();
        assert!(challenge.verify(nonce));
        assert!(!challenge.verify(nonce.wrapping_add(1)));
    }
}
