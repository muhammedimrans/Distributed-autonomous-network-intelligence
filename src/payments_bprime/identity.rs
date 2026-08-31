//! Shared dual-key identity handle for the B′ prototype.
//!
//! Reuses `crate::crypto::{dual_sign, dual_verify, DualSignature}` — the
//! same ML-DSA-65 + Ed25519 dual-sign pattern already used elsewhere in
//! the codebase (architecture §5.3) — rather than inventing a new
//! cryptographic primitive, per
//! `PAYMENTS_IMPLEMENTATION_DECISION_MATRIX.md` §2 (P3: "reuse existing
//! mature signing/key primitives").
//!
//! **Trust-root caveat, by design, out of scope for this module:** a
//! `DualPublicKey` here is treated as its own verification key. This
//! module does NOT check that the key is a legitimate, currently-admitted
//! relay/client identity — per CLAUDE.md's relay-key-handling invariant
//! ("Relay public keys come from the verified consensus, never from a
//! handshake message"), that check belongs to the caller (consensus
//! lookup / credential issuance verification), not here.

use crate::crypto::{self, DualSignature};

/// A dual-algorithm public identity: the same key material a Guard or
/// relay already publishes in its descriptor, or a client credential's
/// issuance-bound key.
///
/// Serializes as a single string (`"{hex ml_dsa65}.{hex ed25519}"`, see
/// the manual `Serialize`/`Deserialize` impls below), not a derived JSON
/// object. This is deliberate, not cosmetic: `serde_json` only accepts
/// string or numeric types as object keys, and `GuardId`/`ClientCredentialId`
/// (newtype wrappers around this type, elsewhere in this tree) are used as
/// `BTreeMap` keys in durably-persisted snapshots (e.g.
/// `GuardBalanceLedger`, `GuardPendingIncrementStore`'s nullifier map).
/// Newtype-struct serialization is transparent in `serde_json` — a
/// `#[derive(Serialize)]` wrapper around a type that serializes as a
/// string itself serializes as that same string — so giving this one type
/// a string representation is what makes every wrapper around it
/// automatically map-key-safe, without touching any of those wrapper
/// types or the `BTreeMap`-shaped fields that use them.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DualPublicKey {
    pub ml_dsa65: Vec<u8>,
    pub ed25519: [u8; 32],
}

/// `pub(super)`: reused by `accounting::Nullifier`'s own string
/// serialization, for the identical map-key-safety reason documented on
/// `DualPublicKey` above.
pub(super) fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub(super) fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err(format!("odd-length hex string ({} chars)", s.len()));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16)
                .map_err(|e| format!("invalid hex byte at offset {i}: {e}"))
        })
        .collect()
}

impl serde::Serialize for DualPublicKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let s = format!(
            "{}.{}",
            hex_encode(&self.ml_dsa65),
            hex_encode(&self.ed25519)
        );
        serializer.serialize_str(&s)
    }
}

impl<'de> serde::Deserialize<'de> for DualPublicKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        let (ml_hex, ed_hex) = s
            .split_once('.')
            .ok_or_else(|| serde::de::Error::custom("DualPublicKey: expected \"<hex>.<hex>\""))?;
        let ml_dsa65 = hex_decode(ml_hex).map_err(serde::de::Error::custom)?;
        let ed25519_vec = hex_decode(ed_hex).map_err(serde::de::Error::custom)?;
        let ed25519: [u8; 32] = ed25519_vec.try_into().map_err(|v: Vec<u8>| {
            serde::de::Error::custom(format!("ed25519: expected 32 bytes, got {}", v.len()))
        })?;
        Ok(DualPublicKey { ml_dsa65, ed25519 })
    }
}

/// A dual-key (ML-DSA-65 + Ed25519) keypair bundle. Two constructors:
/// [`Self::generate_dev_test_only`] (random, dev/test only — never call
/// outside a test) and [`Self::derive_guard_scoped`] (real, deterministic
/// per-Guard B′ client credential derivation — ADR 0027 §4). Relay/Guard
/// production identities still come from relay descriptors, not from
/// this type — this bundle is specifically B′'s client-side credential
/// shape.
pub struct DualKeyPair {
    pub public: DualPublicKey,
    ml_dsa65_seed: [u8; crate::crypto::MLDSA65_SEED_LEN],
    ed25519_seed: [u8; 32],
}

impl DualKeyPair {
    pub fn generate_dev_test_only() -> Self {
        let ml = crypto::ml_dsa65_generate_keypair();
        let (ed_pk, ed_seed) = crypto::ed25519_generate_keypair();
        Self {
            public: DualPublicKey {
                ml_dsa65: ml.verifying_key,
                ed25519: ed_pk,
            },
            ml_dsa65_seed: ml.seed,
            ed25519_seed: ed_seed,
        }
    }

    pub fn sign(&self, message: &[u8]) -> DualSignature {
        crypto::dual_sign(&self.ml_dsa65_seed, &self.ed25519_seed, message)
            .expect("dev/test dual_sign must not fail")
    }

    /// Real, non-dev B′ per-Guard-stream credential derivation — ADR 0027
    /// §4. Deterministic in `(root_secret, guard_fingerprint)`: the same
    /// pair always yields the same keypair; a different
    /// `guard_fingerprint` yields a cryptographically unrelated one
    /// (HKDF-Expand's PRF security) — this is what prevents colluding
    /// Guards from correlating a client across simultaneous L3 streams
    /// while still letting one Guard recognize the same client across
    /// reconnects (the accepted, documented tradeoff — ADR 0027 §4/§11).
    ///
    /// No new cryptographic primitive: reuses [`crate::kdf::hkdf_expand_raw`]
    /// (RFC 5869 HMAC-SHA-512 — the same function already deriving
    /// V3SessionKeys' per-label keys) and the existing seed-based
    /// ML-DSA-65/Ed25519 key construction
    /// (`crate::descriptor::ml_dsa65_pk_from_seed`,
    /// `crate::crypto::ed25519_pk_from_seed`) — the identical pattern
    /// [`Self::generate_dev_test_only`] uses, just with derived rather
    /// than randomly-generated seeds.
    ///
    /// `root_secret` MUST NOT be logged, serialized, or transmitted (ADR
    /// 0027 §15 invariant 6) — this function does not store or return it;
    /// the caller owns its lifetime.
    pub fn derive_guard_scoped(root_secret: &[u8; 32], guard_fingerprint: &[u8]) -> Self {
        let mut ml_info = b"zero-bprime-cred-mldsa65-v1".to_vec();
        ml_info.extend_from_slice(guard_fingerprint);
        let ml_dsa65_seed: [u8; crate::crypto::MLDSA65_SEED_LEN] =
            crate::kdf::hkdf_expand_raw(root_secret, &ml_info, crate::crypto::MLDSA65_SEED_LEN)
                .as_slice()
                .try_into()
                .expect("hkdf_expand_raw returns exactly `length` bytes");

        let mut ed_info = b"zero-bprime-cred-ed25519-v1".to_vec();
        ed_info.extend_from_slice(guard_fingerprint);
        let ed25519_seed: [u8; 32] = crate::kdf::hkdf_expand_raw(root_secret, &ed_info, 32)
            .as_slice()
            .try_into()
            .expect("hkdf_expand_raw returns exactly `length` bytes");

        let ml_dsa65_pk = crate::descriptor::ml_dsa65_pk_from_seed(&ml_dsa65_seed);
        let ed25519_pk = crypto::ed25519_pk_from_seed(&ed25519_seed);

        Self {
            public: DualPublicKey {
                ml_dsa65: ml_dsa65_pk,
                ed25519: ed25519_pk,
            },
            ml_dsa65_seed,
            ed25519_seed,
        }
    }
}

pub fn verify(pk: &DualPublicKey, message: &[u8], sig: &DualSignature) -> bool {
    crypto::dual_verify(&pk.ml_dsa65, &pk.ed25519, message, sig)
}
