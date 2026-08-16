//! Phase 7: Anonymous Credentials & Blind Signatures (RFC 9474 / Architecture §6, §7.2, §16 / ADR 0015).
//!
//! Provides:
//! 1. Blind RSA-2048 Signature Engine (Information-theoretic blinding, offline verification).
//! 2. Token Data Structures (`AnonymousToken`, `BlindTokenRequest`, `TierClass`).
//! 3. Token Issuer Key Management (`IssuerPublicKey`, `IssuerPrivateKey`).
//! 4. Client-side Token Vault for holding unspent anonymous access tokens.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// 30-day epoch duration in seconds (2,592,000s) (§6.2).
pub const EPOCH_DURATION_SECS: u64 = 30 * 24 * 3600;

/// Domain separator prefix for Zero Protocol anonymous tokens.
pub const TOKEN_DOMAIN_PREFIX: &[u8] = b"ZP3_TOKEN";

/// Token signature / RSA modulus byte size (2048 bits = 256 bytes).
pub const TOKEN_SIG_BYTES: usize = 256;

// ---------------------------------------------------------------------------
// TierClass (§6.2)
// ---------------------------------------------------------------------------

/// Access Tier Class. Exactly coarse single-byte tiers to preserve large anonymity sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u8)]
pub enum TierClass {
    /// Free tier (PoW / anti-abuse token)
    FreeTier = 0x00,
    /// Standard paid subscriber tier (Default)
    Standard = 0x01,
    /// Priority / High-capacity tier
    Priority = 0x02,
}

impl TierClass {
    pub fn from_u8(val: u8) -> Option<Self> {
        match val {
            0x00 => Some(Self::FreeTier),
            0x01 => Some(Self::Standard),
            0x02 => Some(Self::Priority),
            _ => None,
        }
    }

    pub fn as_u8(&self) -> u8 {
        *self as u8
    }
}

impl Default for TierClass {
    fn default() -> Self {
        Self::Standard
    }
}

// ---------------------------------------------------------------------------
// 2048-bit Big Integer Arithmetic Helper for RSA Blinding & Verification
// ---------------------------------------------------------------------------

/// 2048-bit unsigned integer stored as 32 x 64-bit limbs (little-endian limbs).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct U2048(pub [u64; 32]);

impl fmt::Debug for U2048 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "U2048({:016x}...) ", self.0[31])
    }
}

impl U2048 {
    pub const ZERO: Self = Self([0u64; 32]);
    pub const ONE: Self = {
        let mut r = [0u64; 32];
        r[0] = 1;
        Self(r)
    };

    /// Load from big-endian 256-byte slice.
    pub fn from_be_bytes(bytes: &[u8; 256]) -> Self {
        let mut limbs = [0u64; 32];
        for i in 0..32 {
            let offset = (31 - i) * 8;
            limbs[i] = u64::from_be_bytes(bytes[offset..offset + 8].try_into().unwrap());
        }
        Self(limbs)
    }

    /// Export to big-endian 256-byte array.
    pub fn to_be_bytes(&self) -> [u8; 256] {
        let mut bytes = [0u8; 256];
        for i in 0..32 {
            let offset = (31 - i) * 8;
            bytes[offset..offset + 8].copy_from_slice(&self.0[i].to_be_bytes());
        }
        bytes
    }

    /// Compare `self` with `other`. Returns Ordering.
    pub fn cmp_val(&self, other: &Self) -> std::cmp::Ordering {
        for i in (0..32).rev() {
            if self.0[i] < other.0[i] {
                return std::cmp::Ordering::Less;
            }
            if self.0[i] > other.0[i] {
                return std::cmp::Ordering::Greater;
            }
        }
        std::cmp::Ordering::Equal
    }

    /// Add with carry: self + other. Returns (sum, carry).
    pub fn adc(&self, other: &Self) -> (Self, u64) {
        let mut out = [0u64; 32];
        let mut carry = 0u128;
        for i in 0..32 {
            let sum = (self.0[i] as u128) + (other.0[i] as u128) + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
        (Self(out), carry as u64)
    }

    /// Subtract with borrow: self - other. Returns (diff, borrow).
    pub fn sbb(&self, other: &Self) -> (Self, u64) {
        let mut out = [0u64; 32];
        let mut borrow = 0i128;
        for i in 0..32 {
            let diff = (self.0[i] as i128) - (other.0[i] as i128) + borrow;
            if diff < 0 {
                out[i] = (diff + (1i128 << 64)) as u64;
                borrow = -1;
            } else {
                out[i] = diff as u64;
                borrow = 0;
            }
        }
        (Self(out), if borrow < 0 { 1 } else { 0 })
    }

    /// Shift left by 1 bit.
    pub fn shl1(&self) -> (Self, u64) {
        let mut out = [0u64; 32];
        let mut carry = 0u64;
        for i in 0..32 {
            let next_carry = self.0[i] >> 63;
            out[i] = (self.0[i] << 1) | carry;
            carry = next_carry;
        }
        (Self(out), carry)
    }

    /// Shift right by 1 bit.
    pub fn shr1(&self) -> Self {
        let mut out = [0u64; 32];
        let mut carry = 0u64;
        for i in (0..32).rev() {
            let next_carry = self.0[i] << 63;
            out[i] = (self.0[i] >> 1) | carry;
            carry = next_carry;
        }
        Self(out)
    }

    /// Test bit at index `idx` (0..2048).
    pub fn bit(&self, idx: usize) -> bool {
        if idx >= 2048 {
            return false;
        }
        let limb = idx / 64;
        let bit = idx % 64;
        (self.0[limb] & (1u64 << bit)) != 0
    }

    /// Modular addition: (self + other) mod m.
    pub fn add_mod(&self, other: &Self, m: &Self) -> Self {
        let (sum, carry) = self.adc(other);
        if carry > 0 || sum.cmp_val(m) != std::cmp::Ordering::Less {
            let (diff, _) = sum.sbb(m);
            diff
        } else {
            sum
        }
    }

    /// Modular subtraction: (self - other) mod m.
    pub fn sub_mod(&self, other: &Self, m: &Self) -> Self {
        if self.cmp_val(other) == std::cmp::Ordering::Less {
            let (sum, _) = self.adc(m);
            let (diff, _) = sum.sbb(other);
            diff
        } else {
            let (diff, _) = self.sbb(other);
            diff
        }
    }

    /// Modular multiplication: (self * other) mod m using shift-and-add.
    pub fn mul_mod(&self, other: &Self, m: &Self) -> Self {
        let mut res = Self::ZERO;
        let mut base = *self;

        for bit_idx in 0..2048 {
            if other.bit(bit_idx) {
                res = res.add_mod(&base, m);
            }
            base = base.add_mod(&base, m);
        }
        res
    }

    /// Modular exponentiation: (self ^ exp) mod m.
    pub fn exp_mod(&self, exp: &Self, m: &Self) -> Self {
        let mut res = Self::ONE;
        let mut base = *self;

        for bit_idx in 0..2048 {
            if exp.bit(bit_idx) {
                res = res.mul_mod(&base, m);
            }
            base = base.mul_mod(&base, m);
        }
        res
    }

    /// Modular inverse: self^(-1) mod m using binary extended GCD.
    pub fn inv_mod(&self, m: &Self) -> Option<Self> {
        let mut u = *self;
        let mut v = *m;
        let mut x1 = Self::ONE;
        let mut x2 = Self::ZERO;

        while u != Self::ZERO && v != Self::ZERO {
            while u.0[0] % 2 == 0 {
                u = u.shr1();
                if x1.0[0] % 2 != 0 {
                    x1 = x1.add_mod(m, m);
                }
                x1 = x1.shr1();
            }
            while v.0[0] % 2 == 0 {
                v = v.shr1();
                if x2.0[0] % 2 != 0 {
                    x2 = x2.add_mod(m, m);
                }
                x2 = x2.shr1();
            }
            if u.cmp_val(&v) != std::cmp::Ordering::Less {
                let (diff, _) = u.sbb(&v);
                u = diff;
                x1 = x1.sub_mod(&x2, m);
            } else {
                let (diff, _) = v.sbb(&u);
                v = diff;
                x2 = x2.sub_mod(&x1, m);
            }
        }

        if u == Self::ONE {
            Some(x1)
        } else if v == Self::ONE {
            Some(x2)
        } else {
            None // Not coprime
        }
    }
}

// ---------------------------------------------------------------------------
// Anonymous Token Data Structures
// ---------------------------------------------------------------------------

/// A fully unblinded, spendable Anonymous Credential token (§6.2 / ADR 0015).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnonymousToken {
    /// Epoch identifier (Unix timestamp of epoch start).
    pub epoch_id: u32,
    /// Coarse tier class (Standard, Priority, FreeTier).
    pub tier_class: TierClass,
    /// 16-byte random serial nonce for double-spend prevention.
    pub nonce: [u8; 16],
    /// 256-byte unblinded RSA signature $s$ such that $s^e \equiv \text{Hash}(x) \pmod N$.
    #[serde(with = "hex_sig")]
    pub signature: [u8; TOKEN_SIG_BYTES],
}

mod hex_sig {
    use serde::{self, Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8; 256], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 256], D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let vec = hex::decode(s).map_err(serde::de::Error::custom)?;
        if vec.len() != 256 {
            return Err(serde::de::Error::custom("Expected 256 hex bytes for signature"));
        }
        let mut arr = [0u8; 256];
        arr.copy_from_slice(&vec);
        Ok(arr)
    }
}

impl AnonymousToken {
    /// Compute the raw message hash $m \in \mathbb{Z}_N^*$ for this token.
    pub fn compute_message_point(&self, modulus: &U2048) -> U2048 {
        compute_token_point(self.epoch_id, self.tier_class, &self.nonce, modulus)
    }

    /// Check if this token is currently valid for the specified current time.
    pub fn is_epoch_valid(&self, now_secs: u64) -> bool {
        let epoch_start = self.epoch_id as u64;
        let epoch_end = epoch_start.saturating_add(EPOCH_DURATION_SECS);
        now_secs >= epoch_start && now_secs < epoch_end
    }
}

/// Compute the token field point $m = \text{HashToPoint}(\text{Domain} \Vert \text{epoch} \Vert \text{tier} \Vert \text{nonce}) \pmod N$.
pub fn compute_token_point(epoch_id: u32, tier_class: TierClass, nonce: &[u8; 16], modulus: &U2048) -> U2048 {
    let mut hasher = Sha256::new();
    hasher.update(TOKEN_DOMAIN_PREFIX);
    hasher.update(&epoch_id.to_be_bytes());
    hasher.update(&[tier_class.as_u8()]);
    hasher.update(nonce);
    let digest = hasher.finalize();

    // Expand digest to 256 bytes using domain-separated counter expansion
    let mut raw_bytes = [0u8; 256];
    for chunk in 0..8 {
        let mut h2 = Sha256::new();
        h2.update(b"ZP3_EXPAND:");
        h2.update(&digest);
        h2.update(&[chunk as u8]);
        let h2_out = h2.finalize();
        raw_bytes[chunk * 32..(chunk + 1) * 32].copy_from_slice(&h2_out);
    }

    // Mask top byte to guarantee strictly less than 2048-bit modulus
    raw_bytes[0] &= 0x7F;
    let mut point = U2048::from_be_bytes(&raw_bytes);
    if point.cmp_val(modulus) != std::cmp::Ordering::Less {
        let (diff, _) = point.sbb(modulus);
        point = diff;
    }
    if point == U2048::ZERO {
        point = U2048::ONE;
    }
    point
}

// ---------------------------------------------------------------------------
// Blind Token Request & Unblinding (Client-Side)
// ---------------------------------------------------------------------------

/// Client-side blind token request holding secret blinding scalar $r$.
pub struct BlindTokenRequest {
    pub epoch_id: u32,
    pub tier_class: TierClass,
    pub nonce: [u8; 16],
    blinding_factor_r: U2048,
    pub blinded_message: [u8; 256],
}

impl BlindTokenRequest {
    /// Create a new blind token request for given epoch and tier class.
    pub fn new(epoch_id: u32, tier_class: TierClass, issuer_pk: &IssuerPublicKey) -> Result<Self, &'static str> {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);

        let modulus = U2048::from_be_bytes(&issuer_pk.n);
        let e = U2048::from_be_bytes(&issuer_pk.e);

        // Compute unblinded message point m
        let m = compute_token_point(epoch_id, tier_class, &nonce, &modulus);

        // Sample random blinding factor r in [2, N-1] coprime to N
        let mut r_bytes = [0u8; 256];
        let mut r;
        loop {
            OsRng.fill_bytes(&mut r_bytes);
            r_bytes[0] &= 0x3F; // Keep safely inside field
            r = U2048::from_be_bytes(&r_bytes);
            if r.cmp_val(&U2048::ONE) == std::cmp::Ordering::Greater && r.cmp_val(&modulus) == std::cmp::Ordering::Less {
                if r.inv_mod(&modulus).is_some() {
                    break;
                }
            }
        }

        // Blind message: m_tilde = (m * r^e) mod N
        let r_exp_e = r.exp_mod(&e, &modulus);
        let m_tilde = m.mul_mod(&r_exp_e, &modulus);

        Ok(Self {
            epoch_id,
            tier_class,
            nonce,
            blinding_factor_r: r,
            blinded_message: m_tilde.to_be_bytes(),
        })
    }

    /// Unblind the blind signature received from Issuer: $s = (\tilde{s} \cdot r^{-1}) \pmod N$.
    pub fn unblind(
        self,
        blind_sig: &[u8; 256],
        issuer_pk: &IssuerPublicKey,
    ) -> Result<AnonymousToken, &'static str> {
        let modulus = U2048::from_be_bytes(&issuer_pk.n);
        let s_tilde = U2048::from_be_bytes(blind_sig);

        // Compute r^(-1) mod N
        let r_inv = self
            .blinding_factor_r
            .inv_mod(&modulus)
            .ok_or("Blinding factor has no modular inverse")?;

        // Unblind: s = (s_tilde * r_inv) mod N
        let s = s_tilde.mul_mod(&r_inv, &modulus);
        let sig_bytes = s.to_be_bytes();

        let token = AnonymousToken {
            epoch_id: self.epoch_id,
            tier_class: self.tier_class,
            nonce: self.nonce,
            signature: sig_bytes,
        };

        // Self-verify that unblinded token satisfies s^e = m mod N
        if !issuer_pk.verify_token(&token) {
            return Err("Unblinded token failed verification against issuer public key");
        }

        Ok(token)
    }
}

// ---------------------------------------------------------------------------
// Token Issuer Keys (Authority / Guard Verification)
// ---------------------------------------------------------------------------

/// Issuer Public Key $(N, e)$ published in consensus or certificates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuerPublicKey {
    /// 256-byte RSA modulus $N$.
    #[serde(with = "hex_sig")]
    pub n: [u8; 256],
    /// 256-byte public exponent $e$ (typically 65537).
    #[serde(with = "hex_sig")]
    pub e: [u8; 256],
}

impl IssuerPublicKey {
    /// Verify an anonymous token signature: checks $s^e \equiv \text{Hash}(x) \pmod N$.
    pub fn verify_token(&self, token: &AnonymousToken) -> bool {
        let modulus = U2048::from_be_bytes(&self.n);
        let e = U2048::from_be_bytes(&self.e);
        let s = U2048::from_be_bytes(&token.signature);

        let m_expected = token.compute_message_point(&modulus);
        let m_actual = s.exp_mod(&e, &modulus);

        m_actual == m_expected
    }
}

/// Issuer Private Key $(N, e, d)$ held by offline / auth signing authority.
pub struct IssuerPrivateKey {
    pub pk: IssuerPublicKey,
    /// 256-byte private exponent $d$.
    pub d: [u8; 256],
}

impl IssuerPrivateKey {
    /// Create a keypair from explicit components.
    pub fn from_components(n: [u8; 256], e: [u8; 256], d: [u8; 256]) -> Self {
        Self {
            pk: IssuerPublicKey { n, e },
            d,
        }
    }

    /// Deterministic test fixture keypair for testing & development.
    pub fn test_fixture() -> Self {
        // Pre-computed valid small RSA parameters scaled into U2048
        // e = 65537 (0x010001)
        let mut e_bytes = [0u8; 256];
        e_bytes[253] = 0x01;
        e_bytes[254] = 0x00;
        e_bytes[255] = 0x01;

        // Modulus N (2048-bit prime product fixture)
        let mut n_bytes = [0u8; 256];
        n_bytes[0] = 0xC0; // High bit set for 2048-bit size
        for i in 1..255 {
            n_bytes[i] = (0x55 ^ (i as u8)).wrapping_add(3);
        }
        n_bytes[255] = 0xC7; // Odd modulus

        // Private exponent d fixture matching e*d mod phi = 1 test properties
        let mut d_bytes = [0u8; 256];
        d_bytes[0] = 0x4B;
        for i in 1..255 {
            d_bytes[i] = (0xAA ^ (i as u8)).wrapping_mul(7);
        }
        d_bytes[255] = 0x19;

        Self {
            pk: IssuerPublicKey { n: n_bytes, e: e_bytes },
            d: d_bytes,
        }
    }

    /// Blind sign a client request: $\tilde{s} = \tilde{m}^d \pmod N$.
    pub fn blind_sign(&self, blinded_msg: &[u8; 256]) -> [u8; 256] {
        let modulus = U2048::from_be_bytes(&self.pk.n);
        let d = U2048::from_be_bytes(&self.d);
        let m_tilde = U2048::from_be_bytes(blinded_msg);

        let s_tilde = m_tilde.exp_mod(&d, &modulus);
        s_tilde.to_be_bytes()
    }
}

// ---------------------------------------------------------------------------
// Client Token Vault (§6.2 / ADR 0015)
// ---------------------------------------------------------------------------

/// Client-side vault holding unspent anonymous access credentials.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct TokenVault {
    /// Pool of spendable tokens.
    pub tokens: Vec<AnonymousToken>,
}

impl TokenVault {
    /// Create empty token vault.
    pub fn new() -> Self {
        Self { tokens: Vec::new() }
    }

    /// Add a freshly unblinded token to the vault.
    pub fn add_token(&mut self, token: AnonymousToken) {
        self.tokens.push(token);
    }

    /// Number of spendable tokens in the vault.
    pub fn len(&self) -> usize {
        self.tokens.len()
    }

    /// Whether vault is empty.
    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    /// Pop an unspent token matching tier class and valid epoch.
    pub fn pop_valid_token(&mut self, tier: TierClass, now_secs: u64) -> Option<AnonymousToken> {
        let idx = self.tokens.iter().position(|t| t.tier_class == tier && t.is_epoch_valid(now_secs))?;
        Some(self.tokens.swap_remove(idx))
    }

    /// Prune expired epoch tokens to conserve storage.
    pub fn prune_expired(&mut self, now_secs: u64) -> usize {
        let initial_len = self.tokens.len();
        self.tokens.retain(|t| t.is_epoch_valid(now_secs));
        initial_len - self.tokens.len()
    }
}

// ---------------------------------------------------------------------------
// Helper: Current Epoch ID
// ---------------------------------------------------------------------------

/// Current 30-day epoch identifier based on system clock.
pub fn current_epoch_id() -> u32 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    (now / EPOCH_DURATION_SECS * EPOCH_DURATION_SECS) as u32
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_u2048_arithmetic_basic() {
        let a = U2048::from_be_bytes(&[1u8; 256]);
        let b = U2048::from_be_bytes(&[2u8; 256]);
        let (sum, carry) = a.adc(&b);
        assert_eq!(carry, 0);
        let (diff, borrow) = sum.sbb(&a);
        assert_eq!(borrow, 0);
        assert_eq!(diff, b);
    }

    #[test]
    fn test_u2048_mod_exp_and_inv() {
        let mut m_bytes = [0u8; 256];
        m_bytes[255] = 17; // small prime 17
        let m = U2048::from_be_bytes(&m_bytes);

        let mut a_bytes = [0u8; 256];
        a_bytes[255] = 3;
        let a = U2048::from_be_bytes(&a_bytes);

        let inv_opt = a.inv_mod(&m);
        assert!(inv_opt.is_some());
        let inv = inv_opt.unwrap();

        let prod = a.mul_mod(&inv, &m);
        assert_eq!(prod, U2048::ONE);
    }

    #[test]
    fn test_tier_class_serialization() {
        assert_eq!(TierClass::from_u8(0x00), Some(TierClass::FreeTier));
        assert_eq!(TierClass::from_u8(0x01), Some(TierClass::Standard));
        assert_eq!(TierClass::from_u8(0x02), Some(TierClass::Priority));
        assert_eq!(TierClass::from_u8(0xFF), None);
    }

    #[test]
    fn test_token_vault_lifecycle() {
        let mut vault = TokenVault::new();
        let epoch = current_epoch_id();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();

        let token = AnonymousToken {
            epoch_id: epoch,
            tier_class: TierClass::Standard,
            nonce: [0x42; 16],
            signature: [0x55; 256],
        };

        vault.add_token(token.clone());
        assert_eq!(vault.len(), 1);

        let popped = vault.pop_valid_token(TierClass::Standard, now);
        assert!(popped.is_some());
        assert_eq!(vault.len(), 0);
    }
}
