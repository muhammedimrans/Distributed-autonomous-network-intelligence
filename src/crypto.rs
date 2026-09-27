use x25519_dalek::{PublicKey as X25519Pk, StaticSecret};

// Post-quantum: ML-KEM-768 (NIST FIPS 203)
use ml_kem::kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey};
use ml_kem::{EncodedSizeUser, KemCore, MlKem768};

// ML-KEM-768 sizes
pub const MLKEM768_EK_SIZE: usize = 1184; // encapsulation key (public key)
pub const MLKEM768_CT_SIZE: usize = 1088; // ciphertext
pub const MLKEM768_DK_SIZE: usize = 2400; // decapsulation key (secret key)

/// PQ keypair: (encapsulation_key_bytes, decapsulation_key_bytes)
pub struct PqKeyPair {
    pub ek: Vec<u8>, // 1184 bytes — send to peer
    pub dk: Vec<u8>, // 2400 bytes — keep secret
}

/// Generate an ML-KEM-768 keypair.
pub fn pq_generate_keypair() -> PqKeyPair {
    let mut rng = rand::thread_rng();
    let (dk, ek) = MlKem768::generate(&mut rng);
    PqKeyPair {
        ek: ek.as_bytes().as_slice().to_vec(),
        dk: dk.as_bytes().as_slice().to_vec(),
    }
}

/// Client-side PQ encapsulation.
/// Takes peer's encapsulation key, returns (ciphertext, shared_secret).
#[allow(deprecated)]
pub fn pq_encapsulate(ek_bytes: &[u8]) -> Option<(Vec<u8>, [u8; 32])> {
    let enc =
        ml_kem::Encoded::<EncapsulationKey<ml_kem::MlKem768Params>>::clone_from_slice(ek_bytes);
    let ek = EncapsulationKey::<ml_kem::MlKem768Params>::from_bytes(&enc);
    let mut rng = rand::thread_rng();
    let (ct, ss) = ek.encapsulate(&mut rng).ok()?;
    let mut ss_bytes = [0u8; 32];
    ss_bytes.copy_from_slice(ss.as_slice());
    Some((ct.as_slice().to_vec(), ss_bytes))
}

/// Server-side PQ decapsulation.
/// Takes own decapsulation key + ciphertext, returns shared_secret.
#[allow(deprecated)]
pub fn pq_decapsulate(dk_bytes: &[u8], ct_bytes: &[u8]) -> Option<[u8; 32]> {
    let dk_enc =
        ml_kem::Encoded::<DecapsulationKey<ml_kem::MlKem768Params>>::clone_from_slice(dk_bytes);
    let dk = DecapsulationKey::<ml_kem::MlKem768Params>::from_bytes(&dk_enc);
    let ct_enc = ml_kem::array::Array::clone_from_slice(ct_bytes);
    let ss = dk.decapsulate(&ct_enc).ok()?;
    let mut ss_bytes = [0u8; 32];
    ss_bytes.copy_from_slice(ss.as_slice());
    Some(ss_bytes)
}

pub fn init() {}

// ---------------------------------------------------------------------------
// ML-DSA-65 (FIPS 204) — dual-signing identity alongside Ed25519
// ---------------------------------------------------------------------------

/// ML-DSA-65 verifying-key length (FIPS 204 / architecture §5.3).
pub const MLDSA65_PK_LEN: usize = 1952;
/// ML-DSA-65 signature length.
pub const MLDSA65_SIG_LEN: usize = 3309;
/// ML-DSA-65 seed length (storage form of the signing key).
pub const MLDSA65_SEED_LEN: usize = 32;

/// ML-DSA-65 keypair: verifying key (1952 B) + seed (32 B).
///
/// The seed is the portable secret; expand with [`ml_dsa65_signing_key_from_seed`].
pub struct MlDsa65KeyPair {
    pub verifying_key: Vec<u8>,
    pub seed: [u8; MLDSA65_SEED_LEN],
}

/// Generate a fresh ML-DSA-65 keypair (seed + verifying key).
pub fn ml_dsa65_generate_keypair() -> MlDsa65KeyPair {
    use ml_dsa::{MlDsa65, SigningKey};
    use rand::RngCore;

    let mut seed = [0u8; MLDSA65_SEED_LEN];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let sk = SigningKey::<MlDsa65>::from_seed(
        &ml_dsa::B32::try_from(seed.as_slice()).expect("32-byte seed"),
    );
    use ml_dsa::Keypair;
    let vk = sk.verifying_key().encode();
    MlDsa65KeyPair {
        verifying_key: vk.as_slice().to_vec(),
        seed,
    }
}

/// Reconstruct an ML-DSA-65 signing key from its 32-byte seed.
pub fn ml_dsa65_signing_key_from_seed(
    seed: &[u8; MLDSA65_SEED_LEN],
) -> ml_dsa::SigningKey<ml_dsa::MlDsa65> {
    ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(
        &ml_dsa::B32::try_from(seed.as_slice()).expect("32-byte seed"),
    )
}

/// Sign `message` with an ML-DSA-65 seed (deterministic empty-context form).
pub fn ml_dsa65_sign(seed: &[u8; MLDSA65_SEED_LEN], message: &[u8]) -> Option<Vec<u8>> {
    use ml_dsa::Signer;
    let sk = ml_dsa65_signing_key_from_seed(seed);
    let sig = sk.try_sign(message).ok()?;
    Some(sig.encode().as_slice().to_vec())
}

/// Verify an ML-DSA-65 signature. Returns `false` on any length or crypto failure.
pub fn ml_dsa65_verify(verifying_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use ml_dsa::{
        EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, Verifier, VerifyingKey,
    };

    if verifying_key.len() != MLDSA65_PK_LEN || signature.len() != MLDSA65_SIG_LEN {
        return false;
    }
    let Ok(vk_bytes) = EncodedVerifyingKey::<MlDsa65>::try_from(verifying_key) else {
        return false;
    };
    let vk = VerifyingKey::<MlDsa65>::decode(&vk_bytes);
    let Ok(sig_bytes) = EncodedSignature::<MlDsa65>::try_from(signature) else {
        return false;
    };
    let Some(sig) = Signature::<MlDsa65>::decode(&sig_bytes) else {
        return false;
    };
    vk.verify(message, &sig).is_ok()
}

/// Ed25519 keypair: (verifying_key 32 B, seed 32 B). NEW thin wrapper — does not
/// replace call sites that use `ed25519_dalek` directly.
pub fn ed25519_generate_keypair() -> ([u8; 32], [u8; 32]) {
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    let sk = SigningKey::generate(&mut OsRng);
    (sk.verifying_key().to_bytes(), sk.to_bytes())
}

/// Derives the Ed25519 verifying (public) key deterministically from a
/// 32-byte seed — standard Ed25519 key generation, not a new primitive.
/// Used by B′'s per-Guard credential derivation (ADR 0027 §4), mirroring
/// `descriptor::ml_dsa65_pk_from_seed`'s existing role for ML-DSA-65.
pub fn ed25519_pk_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    use ed25519_dalek::SigningKey;
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// Sign with an Ed25519 seed. NEW wrapper alongside existing dalek call sites.
pub fn ed25519_sign(seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    use ed25519_dalek::{Signer, SigningKey};
    SigningKey::from_bytes(seed).sign(message).to_bytes()
}

/// Verify an Ed25519 signature. NEW wrapper alongside existing dalek call sites.
pub fn ed25519_verify(verifying_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let Ok(vk) = VerifyingKey::from_bytes(verifying_key) else {
        return false;
    };
    let sig = Signature::from_bytes(signature);
    vk.verify(message, &sig).is_ok()
}

/// Dual-signature container: ML-DSA-65 + Ed25519 (architecture §5.3).
///
/// `Serialize`/`Deserialize` (manual, below — not derived) exist only for
/// the B′ payments prototype's durable-persistence use
/// (`payments_bprime::persistence`, feature-gated) — purely additive, no
/// change to how this type is signed, verified, or used anywhere else in
/// the codebase. Manual, not `#[derive(...)]`, because this crate's `serde`
/// version only implements `Serialize`/`Deserialize` for fixed-size arrays
/// up to a small bound, well short of `[u8; 64]`; encoding both fields as
/// hex strings sidesteps that limit without a new dependency and matches
/// the same convention already used for `payments_bprime::identity::DualPublicKey`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DualSignature {
    pub ml_dsa65: Vec<u8>,
    pub ed25519: [u8; 64],
}

impl serde::Serialize for DualSignature {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        fn hex(bytes: &[u8]) -> String {
            bytes.iter().map(|b| format!("{b:02x}")).collect()
        }
        serializer.serialize_str(&format!("{}.{}", hex(&self.ml_dsa65), hex(&self.ed25519)))
    }
}

impl<'de> serde::Deserialize<'de> for DualSignature {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        fn unhex(s: &str) -> Result<Vec<u8>, String> {
            if !s.len().is_multiple_of(2) {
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
        let s = String::deserialize(deserializer)?;
        let (ml_hex, ed_hex) = s
            .split_once('.')
            .ok_or_else(|| serde::de::Error::custom("DualSignature: expected \"<hex>.<hex>\""))?;
        let ml_dsa65 = unhex(ml_hex).map_err(serde::de::Error::custom)?;
        let ed25519_vec = unhex(ed_hex).map_err(serde::de::Error::custom)?;
        let ed25519: [u8; 64] = ed25519_vec.try_into().map_err(|v: Vec<u8>| {
            serde::de::Error::custom(format!("ed25519: expected 64 bytes, got {}", v.len()))
        })?;
        Ok(DualSignature { ml_dsa65, ed25519 })
    }
}

/// Produce both ML-DSA-65 and Ed25519 signatures over the same message.
pub fn dual_sign(
    ml_dsa65_seed: &[u8; MLDSA65_SEED_LEN],
    ed25519_seed: &[u8; 32],
    message: &[u8],
) -> Option<DualSignature> {
    let ml_dsa65 = ml_dsa65_sign(ml_dsa65_seed, message)?;
    let ed25519 = ed25519_sign(ed25519_seed, message);
    Some(DualSignature { ml_dsa65, ed25519 })
}

/// Verify both signatures. Fails closed if either family fails.
pub fn dual_verify(
    ml_dsa65_pk: &[u8],
    ed25519_pk: &[u8; 32],
    message: &[u8],
    sig: &DualSignature,
) -> bool {
    ml_dsa65_verify(ml_dsa65_pk, message, &sig.ml_dsa65)
        && ed25519_verify(ed25519_pk, message, &sig.ed25519)
}

pub fn generate_keypair() -> ([u8; 32], [u8; 32]) {
    let sk = StaticSecret::random_from_rng(rand::thread_rng());
    let pk = X25519Pk::from(&sk);
    (*pk.as_bytes(), sk.to_bytes())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn init() {}

    // ── Key exchange (X25519) ────────────────────────────────────────────────

    #[test]
    fn pq_encapsulate_decapsulate_roundtrip() {
        init();
        let kp = pq_generate_keypair();
        let (ct, ss_client) = pq_encapsulate(&kp.ek).expect("encapsulate failed");
        let ss_server = pq_decapsulate(&kp.dk, &ct).expect("decapsulate failed");
        assert_eq!(
            ss_client, ss_server,
            "ML-KEM-768: client and server shared secrets must match"
        );
    }

    #[test]
    fn pq_different_sessions_different_secrets() {
        init();
        let kp = pq_generate_keypair();
        let (_, ss1) = pq_encapsulate(&kp.ek).expect("encapsulate 1 failed");
        let (_, ss2) = pq_encapsulate(&kp.ek).expect("encapsulate 2 failed");
        assert_ne!(
            ss1, ss2,
            "each ML-KEM encapsulation must produce a fresh shared secret"
        );
    }

    // ── ML-DSA-65 dual-signing ────────────────────────────────────────────────

    #[test]
    fn ml_dsa65_keygen_sign_verify_roundtrip() {
        let kp = ml_dsa65_generate_keypair();
        assert_eq!(kp.verifying_key.len(), MLDSA65_PK_LEN);
        let msg = b"zero-protocol dual-sign roundtrip";
        let sig = ml_dsa65_sign(&kp.seed, msg).expect("sign");
        assert_eq!(sig.len(), MLDSA65_SIG_LEN);
        assert!(ml_dsa65_verify(&kp.verifying_key, msg, &sig));
        assert!(!ml_dsa65_verify(&kp.verifying_key, b"tampered", &sig));
    }

    #[test]
    fn dual_sign_verify_requires_both_families() {
        let ml = ml_dsa65_generate_keypair();
        let (ed_pk, ed_sk) = ed25519_generate_keypair();
        let msg = b"relay identity dual signature";
        let sig = dual_sign(&ml.seed, &ed_sk, msg).expect("dual_sign");
        assert!(dual_verify(&ml.verifying_key, &ed_pk, msg, &sig));

        let mut bad_ed = sig.clone();
        bad_ed.ed25519[0] ^= 0x01;
        assert!(!dual_verify(&ml.verifying_key, &ed_pk, msg, &bad_ed));

        let mut bad_pq = sig.clone();
        bad_pq.ml_dsa65[0] ^= 0x01;
        assert!(!dual_verify(&ml.verifying_key, &ed_pk, msg, &bad_pq));
    }

    #[test]
    fn ml_dsa65_acvp_keygen_tc26_via_crypto_wrapper() {
        // Independent ACVP vector exercised through crypto.rs, not the crate API.
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/spec/vectors/ml_dsa65_keygen_acvp_tc26.json"
        );
        let raw = std::fs::read_to_string(path).expect("vector file");
        let v: serde_json::Value = serde_json::from_str(&raw).expect("json");
        let seed_vec = hex::decode(v["seed"].as_str().unwrap()).unwrap();
        let pk_exp = hex::decode(v["pk"].as_str().unwrap()).unwrap();
        assert_eq!(seed_vec.len(), MLDSA65_SEED_LEN);
        assert_eq!(pk_exp.len(), MLDSA65_PK_LEN);
        let mut seed = [0u8; MLDSA65_SEED_LEN];
        seed.copy_from_slice(&seed_vec);

        let sk = ml_dsa65_signing_key_from_seed(&seed);
        use ml_dsa::Keypair;
        let pk_got = sk.verifying_key().encode();
        assert_eq!(
            pk_got.as_slice(),
            pk_exp.as_slice(),
            "crypto.rs wrapper must match ACVP tc26 pk"
        );

        // Sign/verify through wrappers (not a deterministic ACVP sig vector —
        // confirms the seed reconstructed by our wrapper is live).
        let msg = b"acvp-tc26-wrapper-live";
        let sig = ml_dsa65_sign(&seed, msg).unwrap();
        assert!(ml_dsa65_verify(&pk_exp, msg, &sig));
    }
}
