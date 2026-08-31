use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519Pk, StaticSecret};

// Post-quantum: ML-KEM-768 (NIST FIPS 203)
use ml_kem::kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey};
use ml_kem::{EncodedSizeUser, KemCore, MlKem768};

use crate::packet::Cell;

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
/// Derive a key confirmation MAC.
/// role = "server-confirm" or "client-confirm"
pub fn derive_confirmation_mac(
    shared_secret: &[u8; 32],
    role: &str,
    transcript: &[u8],
) -> [u8; 32] {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    let mut input = Vec::with_capacity(32 + role.len() + transcript.len());
    input.extend_from_slice(shared_secret);
    input.extend_from_slice(role.as_bytes());
    input.extend_from_slice(transcript);
    let mut h = Blake2bVar::new(32).expect("32 is a valid BLAKE2b output size");
    h.update(&input);
    let mut out = [0u8; 32];
    h.finalize_variable(&mut out).expect("output size matches");
    out
}

/// Verify a key confirmation MAC. Uses constant-time comparison.
pub fn verify_confirmation_mac(
    shared_secret: &[u8; 32],
    role: &str,
    transcript: &[u8],
    received_mac: &[u8],
) -> bool {
    if received_mac.len() != 32 {
        return false;
    }
    let expected = derive_confirmation_mac(shared_secret, role, transcript);
    bool::from(expected.ct_eq(received_mac))
}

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

/// Hybrid key derivation: combine X25519 and ML-KEM shared secrets.
/// Result is secure if EITHER primitive is secure.
pub fn hybrid_derive_keys(
    x25519_send: [u8; 32],
    x25519_recv: [u8; 32],
    pq_ss: [u8; 32],
) -> SessionKeys {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };

    // Build combined input: classical circuit key material + PQ shared secret
    let classical = derive_keys(x25519_send, x25519_recv);

    let mut input = Vec::with_capacity(12 + 32 + 32);
    input.extend_from_slice(b"hybrid_key: ");
    input.extend_from_slice(&classical.circuit_key);
    input.extend_from_slice(&pq_ss);

    let mut h = Blake2bVar::new(32).expect("32 is a valid BLAKE2b output size");
    h.update(&input);
    let mut hybrid_circuit_key = [0u8; 32];
    h.finalize_variable(&mut hybrid_circuit_key)
        .expect("output size matches");

    SessionKeys {
        transport_send: classical.transport_send,
        transport_recv: classical.transport_recv,
        circuit_key: hybrid_circuit_key,
    }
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

#[derive(Clone, zeroize::ZeroizeOnDrop)]
pub struct SessionKeys {
    pub transport_send: [u8; 32],
    pub transport_recv: [u8; 32],
    pub circuit_key: [u8; 32],
}

pub fn generate_keypair() -> ([u8; 32], [u8; 32]) {
    let sk = StaticSecret::random_from_rng(rand::thread_rng());
    let pk = X25519Pk::from(&sk);
    (*pk.as_bytes(), sk.to_bytes())
}

/// Returns `None` if `server_pk` is a low-order point (all-zero DH output) —
/// mirrors the Sphinx path's `if dh.as_bytes() == &[0u8; 32] { return Invalid }`
/// style instead of panicking on adversarial input (F5).
pub fn client_session(
    client_pk: &[u8; 32],
    client_sk: &[u8; 32],
    server_pk: &[u8; 32],
) -> Option<SessionKeys> {
    use blake2::{Blake2b512, Digest};
    let sk = StaticSecret::from(*client_sk);
    let dh = sk.diffie_hellman(&X25519Pk::from(*server_pk));
    if dh.as_bytes() == &[0u8; 32] {
        // CF-2: low-order server pk rejected
        return None;
    }
    let mut h = Blake2b512::new();
    h.update(dh.as_bytes()); // dh output first
    h.update(client_pk); // client pk always second (CF-1 invariant)
    h.update(server_pk); // server pk always third
    let r = h.finalize();
    let mut rx = [0u8; 32];
    let mut tx = [0u8; 32];
    rx.copy_from_slice(&r[..32]); // client_rx = h[0..32]
    tx.copy_from_slice(&r[32..]); // client_tx = h[32..64]
    Some(derive_keys(tx, rx)) // transport_send = client_tx, transport_recv = client_rx
}

/// Returns `None` if `client_pk` is a low-order point (all-zero DH output) —
/// see `client_session` above (F5).
pub fn server_session(
    server_pk: &[u8; 32],
    server_sk: &[u8; 32],
    client_pk: &[u8; 32],
) -> Option<SessionKeys> {
    use blake2::{Blake2b512, Digest};
    let sk = StaticSecret::from(*server_sk);
    let dh = sk.diffie_hellman(&X25519Pk::from(*client_pk));
    if dh.as_bytes() == &[0u8; 32] {
        // CF-2: low-order client pk rejected
        return None;
    }
    let mut h = Blake2b512::new();
    h.update(dh.as_bytes()); // dh output first
    h.update(client_pk); // client pk always second (same order as client side)
    h.update(server_pk); // server pk always third
    let r = h.finalize();
    let mut rx = [0u8; 32];
    let mut tx = [0u8; 32];
    rx.copy_from_slice(&r[32..]); // server_rx = h[32..64] = client_tx
    tx.copy_from_slice(&r[..32]); // server_tx = h[0..32]  = client_rx
    Some(derive_keys(tx, rx)) // transport_send = server_tx, transport_recv = server_rx
}

pub fn decrypt_cell(key: &[u8; 32], cell: &Cell) -> Option<Vec<u8>> {
    use chacha20poly1305::{
        aead::{Aead, KeyInit},
        Key, XChaCha20Poly1305, XNonce,
    };
    XChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt(XNonce::from_slice(&cell.nonce), cell.ciphertext.as_ref())
        .ok()
}

// ================================
// Onion Layer Encryption
// ================================

pub fn onion_encrypt(key: &[u8; 32], payload: &[u8], bound_nonce: Option<&[u8; 24]>) -> Vec<u8> {
    use chacha20poly1305::{
        aead::{Aead, KeyInit},
        Key, XChaCha20Poly1305, XNonce,
    };
    let nonce: [u8; 24] = match bound_nonce {
        Some(n) => *n,
        None => rand::random(),
    };
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&nonce), payload)
        .expect("onion_encrypt: infallible with valid key/nonce");
    let mut out = nonce.to_vec(); // prepend 24-byte nonce
    out.extend_from_slice(&ciphertext);
    out
}

pub fn onion_decrypt(key: &[u8; 32], data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 24 {
        return None;
    }
    use chacha20poly1305::{
        aead::{Aead, KeyInit},
        Key, XChaCha20Poly1305, XNonce,
    };
    let nonce: [u8; 24] = data[..24].try_into().ok()?;
    let ciphertext = &data[24..];
    XChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt(XNonce::from_slice(&nonce), ciphertext)
        .ok()
}

// ================================
// Transport cell (client ↔ entry hop only)
// ================================

/// Encrypt payload into a fixed-size transport cell.
/// The nonce is supplied by the caller so it can be bound to any outer layer.
pub fn encrypt_cell_with_nonce(
    key: &[u8; 32],
    circuit_id: u32,
    epoch: u16,
    payload: &[u8],
    nonce: [u8; 24],
) -> Cell {
    use chacha20poly1305::{
        aead::{Aead, KeyInit},
        Key, XChaCha20Poly1305, XNonce,
    };
    // Variable-length cell — payload is already padded by caller if needed.
    let ciphertext = XChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt(XNonce::from_slice(&nonce), payload)
        .expect("encrypt_cell_with_nonce: infallible with valid key/nonce");
    Cell {
        circuit_id,
        epoch,
        nonce,
        ciphertext,
    }
}

// ================================
// Key derivation
// ================================

fn derive_keys(transport_send: [u8; 32], transport_recv: [u8; 32]) -> SessionKeys {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };

    // Both client and server must derive the SAME circuit_key.
    //
    // Problem: client calls derive_keys(client_tx, client_rx)
    //          server calls derive_keys(server_tx, server_rx)
    //          but client_tx == server_rx and client_rx == server_tx
    //          so naively hashing (send || recv) gives different inputs
    //          on each side → different circuit keys → onion decrypt fails.
    //
    // Fix: sort the two keys lexicographically before hashing so both
    //      sides always feed the same bytes to BLAKE2b regardless of role.
    let (first, second) = if transport_send <= transport_recv {
        (transport_send, transport_recv)
    } else {
        (transport_recv, transport_send)
    };

    let mut input = Vec::with_capacity(12 + 64);
    input.extend_from_slice(b"circuit_key:");
    input.extend_from_slice(&first);
    input.extend_from_slice(&second);

    let mut h = Blake2bVar::new(32).expect("32 is a valid BLAKE2b output size");
    h.update(&input);
    let mut circuit_key = [0u8; 32];
    h.finalize_variable(&mut circuit_key)
        .expect("output size matches");

    SessionKeys {
        transport_send,
        transport_recv,
        circuit_key,
    }
}

// ================================
// Forward Secrecy — Key Ratchet
// ================================

/// Number of packets before ratcheting to a new key.
/// Lower = more forward secrecy, higher = less overhead.
pub const RATCHET_INTERVAL: u64 = 100;

/// How many future epochs to cache for desync recovery.
/// If packets are dropped and the receiver falls behind, we can
/// trial-decrypt using any of the cached lookahead keys.
pub const RATCHET_LOOKAHEAD: usize = 8;

/// Per-session ratchet state. Holds the current master secret (MS), a
/// lookahead cache of future MS values, and packet counter.
///
/// Recovery model:
///   - Sender advances epoch freely.
///   - Receiver caches the last RATCHET_LOOKAHEAD derived MS values.
///   - On receipt, if epoch > current, trial-decrypt with cached keys.
///   - If trial succeeds, commit the advance. If gap > RATCHET_LOOKAHEAD,
///     the circuit is declared dead and the caller should rebuild it.
///
/// Key schedule: architecture §9.6 —
///   IKM = HKDF-Expand(MS_e, INFO("ratchet") with epoch=e+1, 32)
///   MS_{e+1} = HKDF-Extract(salt = TH ‖ u16(e+1), IKM)
pub struct RatchetState {
    /// Current 64-byte master secret (architecture §7.5 / §9.6).
    ms: [u8; 64],
    /// Transcript hash bound into every ratchet salt and INFO string.
    th: [u8; 32],
    /// Hop index for INFO("ratchet") domain separation (§6 / §9.6).
    hop_index: u8,
    /// How many packets have been sent/received with the current epoch's MS
    packet_count: u64,
    /// How many times we've ratcheted (used as epoch in packet header)
    pub epoch: u16,
    /// Ring buffer of (epoch, MS) pairs derived ahead of current epoch.
    lookahead: std::collections::VecDeque<(u16, zeroize::Zeroizing<[u8; 64]>)>,
}

impl RatchetState {
    /// Create a new ratchet state seeded from a 64-byte master secret.
    ///
    /// `th` is the circuit transcript hash; `hop_index` is the hop this
    /// ratchet belongs to. Both are fixed for the life of the circuit.
    pub fn new(ms: [u8; 64], th: [u8; 32], hop_index: u8) -> Self {
        Self {
            ms,
            th,
            hop_index,
            packet_count: 0,
            epoch: 0,
            lookahead: std::collections::VecDeque::new(),
        }
    }

    /// Pre-populate the lookahead cache with the next N derived MS values.
    pub fn warm_lookahead(&mut self) {
        while self.lookahead.len() < RATCHET_LOOKAHEAD {
            let from_epoch = self.epoch.wrapping_add(self.lookahead.len() as u16);
            let from_ms = if self.lookahead.is_empty() {
                self.ms
            } else {
                let mut arr = [0u8; 64];
                arr.copy_from_slice(self.lookahead.back().unwrap().1.as_ref());
                arr
            };
            let next_epoch = from_epoch.wrapping_add(1);
            let next_ms = self.derive_next_ms(&from_ms, from_epoch);
            self.lookahead
                .push_back((next_epoch, zeroize::Zeroizing::new(next_ms)));
        }
    }

    /// First 32 bytes of the current MS — temporary AEAD key for the toy
    /// vpn.rs path until per-label re-derive from MS is wired.
    pub fn current_key(&self) -> [u8; 32] {
        let mut k = [0u8; 32];
        k.copy_from_slice(&self.ms[..32]);
        k
    }

    /// Current 64-byte master secret.
    pub fn current_ms(&self) -> &[u8; 64] {
        &self.ms
    }

    /// Advance packet counter. If we've hit RATCHET_INTERVAL, ratchet.
    /// Returns true if the MS was ratcheted.
    pub fn advance(&mut self) -> bool {
        self.packet_count += 1;
        if self.packet_count >= RATCHET_INTERVAL {
            self.ratchet();
            true
        } else {
            false
        }
    }

    /// Try to find a 32-byte working key for a given epoch without committing.
    pub fn try_key_for_epoch(&mut self, target_epoch: u16) -> Option<[u8; 32]> {
        let steps = target_epoch.wrapping_sub(self.epoch);

        if steps == 0 {
            return Some(self.current_key());
        }

        if steps as usize > RATCHET_LOOKAHEAD {
            eprintln!(
                "[ratchet] ✗ epoch gap too large: current={} target={} gap={}                  (max={}) — circuit dead, rebuild required",
                self.epoch, target_epoch, steps, RATCHET_LOOKAHEAD
            );
            return None;
        }

        self.ensure_lookahead(steps as usize);

        for (cached_epoch, cached_ms) in &self.lookahead {
            if *cached_epoch == target_epoch {
                let mut k = [0u8; 32];
                k.copy_from_slice(&cached_ms[..32]);
                return Some(k);
            }
        }

        None
    }

    /// Commit the ratchet to the given epoch after successful trial-decrypt.
    pub fn commit_epoch(&mut self, target_epoch: u16) {
        let steps = target_epoch.wrapping_sub(self.epoch);
        if steps == 0 {
            return;
        }

        for _ in 0..steps {
            for b in self.ms.iter_mut() {
                *b = 0;
            }

            if let Some((_, next_ms)) = self.lookahead.pop_front() {
                self.ms = *next_ms;
                self.epoch = self.epoch.wrapping_add(1);
                self.packet_count = 0;
            } else {
                self.ratchet();
            }
        }

        eprintln!(
            "[ratchet] ✓ synced to epoch {} ({} steps)",
            self.epoch, steps
        );

        self.ensure_lookahead(RATCHET_LOOKAHEAD);
    }

    fn ensure_lookahead(&mut self, n: usize) {
        while self.lookahead.len() < n.max(RATCHET_LOOKAHEAD) {
            let (last_epoch, last_ms) = match self.lookahead.back() {
                Some((e, m)) => {
                    let mut arr = [0u8; 64];
                    arr.copy_from_slice(m.as_ref());
                    (*e, arr)
                }
                None => (self.epoch, self.ms),
            };
            let next_ms = self.derive_next_ms(&last_ms, last_epoch);
            let next_epoch = last_epoch.wrapping_add(1);
            self.lookahead
                .push_back((next_epoch, zeroize::Zeroizing::new(next_ms)));
        }
    }

    /// One §9.6 ratchet step: MS_e → MS_{e+1}.
    ///
    /// `epoch` is the epoch of `ms` (e). INFO and salt use e+1.
    fn derive_next_ms(&self, ms: &[u8; 64], epoch: u16) -> [u8; 64] {
        use crate::kdf::{hkdf_expand_raw, hkdf_extract_raw, make_info};

        let next_epoch = epoch.wrapping_add(1);
        let info = make_info("ratchet", self.hop_index, next_epoch, &self.th);
        let ikm = hkdf_expand_raw(ms, &info, 32);

        let mut salt = [0u8; 34];
        salt[..32].copy_from_slice(&self.th);
        salt[32..34].copy_from_slice(&next_epoch.to_be_bytes());

        let ms_next = hkdf_extract_raw(&salt, &ikm);
        *ms_next
    }

    fn ratchet(&mut self) {
        let new_ms = self.derive_next_ms(&self.ms, self.epoch);

        for b in self.ms.iter_mut() {
            *b = 0;
        }
        self.ms = new_ms;

        self.packet_count = 0;
        self.epoch = self.epoch.wrapping_add(1);
        eprintln!(
            "[ratchet] ▶ key rotated → epoch {} (old key zeroed)",
            self.epoch
        );

        if let Some((front_epoch, _)) = self.lookahead.front() {
            if *front_epoch == self.epoch {
                self.lookahead.pop_front();
            }
        }
        self.ensure_lookahead(RATCHET_LOOKAHEAD);
    }
}

impl Drop for RatchetState {
    fn drop(&mut self) {
        for b in self.ms.iter_mut() {
            *b = 0;
        }
        for (_, key) in self.lookahead.iter_mut() {
            for b in key.iter_mut() {
                *b = 0;
            }
        }
    }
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
    fn client_server_derive_same_circuit_key() {
        init();
        let (cpk, csk) = generate_keypair();
        let (spk, ssk) = generate_keypair();

        let client_keys = client_session(&cpk, &csk, &spk).unwrap();
        let server_keys = server_session(&spk, &ssk, &cpk).unwrap();

        assert_eq!(
            client_keys.circuit_key, server_keys.circuit_key,
            "client and server must derive the same circuit_key"
        );
    }

    #[test]
    fn different_sessions_produce_different_keys() {
        init();
        let (cpk1, csk1) = generate_keypair();
        let (spk1, ssk1) = generate_keypair();
        let (cpk2, csk2) = generate_keypair();
        let (spk2, ssk2) = generate_keypair();

        let k1 = client_session(&cpk1, &csk1, &spk1).unwrap();
        let k2 = client_session(&cpk2, &csk2, &spk2).unwrap();
        let _ = server_session(&spk1, &ssk1, &cpk1).unwrap();
        let _ = server_session(&spk2, &ssk2, &cpk2).unwrap();

        assert_ne!(
            k1.circuit_key, k2.circuit_key,
            "distinct sessions must produce distinct circuit keys"
        );
    }

    // ── onion_encrypt / onion_decrypt ────────────────────────────────────────

    #[test]
    fn onion_encrypt_decrypt_roundtrip() {
        init();
        let key = [0xABu8; 32];
        let payload = b"onion layer test payload";
        let enc = onion_encrypt(&key, payload, None);
        let dec = onion_decrypt(&key, &enc).expect("onion_decrypt failed");
        assert_eq!(dec, payload);
    }

    #[test]
    fn onion_decrypt_wrong_key_fails() {
        init();
        let enc = onion_encrypt(&[0x01u8; 32], b"secret data", None);
        assert!(
            onion_decrypt(&[0x02u8; 32], &enc).is_none(),
            "onion_decrypt with wrong key must fail (AEAD auth failure)"
        );
    }

    #[test]
    fn onion_decrypt_truncated_fails() {
        assert!(onion_decrypt(&[0u8; 32], &[]).is_none());
        assert!(
            onion_decrypt(&[0u8; 32], &[0u8; 23]).is_none(),
            "< 24 bytes must fail"
        );
    }

    #[test]
    fn onion_multiple_layers_roundtrip() {
        // Simulate client-side onion wrapping for a 3-hop circuit,
        // then peel from innermost to outermost as each hop would.
        init();
        let keys = [[0x11u8; 32], [0x22u8; 32], [0x33u8; 32]];
        let plaintext = b"triple-wrapped payload";

        // Wrap outermost first (client wraps for hop0, then hop1, then hop2)
        let mut onion = plaintext.to_vec();
        for key in keys.iter().rev() {
            onion = onion_encrypt(key, &onion, None);
        }

        // Peel (hop0, hop1, hop2)
        for key in &keys {
            onion = onion_decrypt(key, &onion).expect("peel layer failed");
        }
        assert_eq!(
            onion, plaintext,
            "payload must match after all layers peeled"
        );
    }

    // ── encrypt_cell_with_nonce ──────────────────────────────────────────────

    #[test]
    fn cell_encrypt_decrypt_roundtrip() {
        init();
        let key = [0xCCu8; 32];
        let payload = b"transport cell payload";
        let nonce: [u8; 24] = rand::random();
        let cell = encrypt_cell_with_nonce(&key, 0xABCD_1234, 3, payload, nonce);

        assert_eq!(cell.circuit_id, 0xABCD_1234);
        assert_eq!(cell.epoch, 3);

        let decrypted = decrypt_cell(&key, &cell).expect("cell decrypt failed");
        assert_eq!(decrypted, payload);
    }

    #[test]
    fn cell_decrypt_wrong_key_fails() {
        init();
        let cell = encrypt_cell_with_nonce(&[0x01u8; 32], 1, 0, b"data", rand::random());
        assert!(
            decrypt_cell(&[0x02u8; 32], &cell).is_none(),
            "cell decrypt with wrong key must fail"
        );
    }

    // ── RatchetState ─────────────────────────────────────────────────────────

    const TEST_TH: [u8; 32] = [0u8; 32];
    const TEST_HOP: u8 = 0;

    fn test_ms(fill: u8) -> [u8; 64] {
        [fill; 64]
    }

    #[test]
    fn ratchet_initial_epoch_is_zero() {
        init();
        let r = RatchetState::new(test_ms(0x42), TEST_TH, TEST_HOP);
        assert_eq!(r.epoch, 0);
    }

    #[test]
    fn ratchet_advances_key_after_interval() {
        init();
        let mut r = RatchetState::new(test_ms(0x55), TEST_TH, TEST_HOP);
        let key_before = r.current_key();

        // Advance one less than RATCHET_INTERVAL — no rotation yet
        for _ in 0..(RATCHET_INTERVAL - 1) {
            assert!(!r.advance(), "must not ratchet before interval");
        }
        assert_eq!(
            r.current_key(),
            key_before,
            "key must not change before interval"
        );

        // One more — triggers ratchet
        assert!(r.advance(), "must ratchet at RATCHET_INTERVAL");
        assert_ne!(r.current_key(), key_before, "key must change after ratchet");
        assert_eq!(r.epoch, 1);
    }

    #[test]
    fn ratchet_epoch_increments_on_each_rotation() {
        init();
        let mut r = RatchetState::new(test_ms(0x01), TEST_TH, TEST_HOP);
        for expected_epoch in 1u16..=5 {
            for _ in 0..RATCHET_INTERVAL {
                r.advance();
            }
            assert_eq!(
                r.epoch, expected_epoch,
                "epoch must be {} after {} rotations",
                expected_epoch, expected_epoch
            );
        }
    }

    #[test]
    fn ratchet_lookahead_sync_within_window() {
        init();
        let ms = test_ms(0x77);
        let mut sender = RatchetState::new(ms, TEST_TH, TEST_HOP);
        let mut receiver = RatchetState::new(ms, TEST_TH, TEST_HOP);
        receiver.warm_lookahead();

        // Sender advances 3 epochs ahead
        for _ in 0..(RATCHET_INTERVAL * 3) {
            sender.advance();
        }
        assert_eq!(sender.epoch, 3);

        // Receiver should find the key in its lookahead
        let found = receiver.try_key_for_epoch(3);
        assert!(found.is_some(), "receiver must find epoch 3 in lookahead");
        assert_eq!(
            found.unwrap(),
            sender.current_key(),
            "receiver lookahead key for epoch 3 must match sender current key"
        );
    }

    #[test]
    fn ratchet_commit_epoch_advances_receiver() {
        init();
        let ms = test_ms(0x88);
        let mut sender = RatchetState::new(ms, TEST_TH, TEST_HOP);
        let mut receiver = RatchetState::new(ms, TEST_TH, TEST_HOP);
        receiver.warm_lookahead();

        // Advance sender 2 epochs
        for _ in 0..(RATCHET_INTERVAL * 2) {
            sender.advance();
        }

        // Receiver syncs to epoch 2
        assert!(receiver.try_key_for_epoch(2).is_some());
        receiver.commit_epoch(2);
        assert_eq!(
            receiver.epoch, 2,
            "receiver must be at epoch 2 after commit"
        );
        assert_eq!(
            receiver.current_key(),
            sender.current_key(),
            "keys must match after commit_epoch"
        );
    }

    #[test]
    fn ratchet_too_far_ahead_returns_none() {
        init();
        let mut r = RatchetState::new(test_ms(0x99), TEST_TH, TEST_HOP);
        // Try to jump further than RATCHET_LOOKAHEAD
        let far_epoch = (RATCHET_LOOKAHEAD + 10) as u16;
        assert!(
            r.try_key_for_epoch(far_epoch).is_none(),
            "epoch gap > RATCHET_LOOKAHEAD must return None (circuit dead)"
        );
    }

    #[test]
    fn ratchet_deterministic_for_same_seed() {
        init();
        let ms = test_ms(0xF0);
        let mut r1 = RatchetState::new(ms, TEST_TH, TEST_HOP);
        let mut r2 = RatchetState::new(ms, TEST_TH, TEST_HOP);

        for _ in 0..RATCHET_INTERVAL {
            r1.advance();
            r2.advance();
        }
        assert_eq!(r1.epoch, 1);
        assert_eq!(
            r1.current_key(),
            r2.current_key(),
            "two ratchets with same seed must produce same key sequence"
        );
    }

    /// Independent cross-check: one §9.6 step vs spec/vectors/ratchet.json
    /// (generated by tools/gen-ratchet-vectors.py — hashlib/hmac only).
    #[test]
    fn ratchet_one_step_matches_vector() {
        init();
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/spec/vectors/ratchet.json");
        let raw = std::fs::read_to_string(path).expect("ratchet.json missing");
        let v: serde_json::Value = serde_json::from_str(&raw).expect("ratchet.json invalid");

        let ms_e: [u8; 64] = hex::decode(v["MS_e"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let th: [u8; 32] = hex::decode(v["TH"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let hop_index = v["hop_index"].as_u64().unwrap() as u8;
        let epoch = v["epoch"].as_u64().unwrap() as u16;
        assert_eq!(epoch, 0);

        let expected_ikm = hex::decode(v["IKM"].as_str().unwrap()).unwrap();
        let expected_ms: [u8; 64] = hex::decode(v["MS_e_plus_1"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let expected_info = hex::decode(v["INFO"].as_str().unwrap()).unwrap();
        let expected_salt = hex::decode(v["salt"].as_str().unwrap()).unwrap();

        // Recompute INFO / salt the same way derive_next_ms does.
        let info = crate::kdf::make_info("ratchet", hop_index, epoch + 1, &th);
        assert_eq!(info, expected_info, "INFO mismatch");

        let mut salt = [0u8; 34];
        salt[..32].copy_from_slice(&th);
        salt[32..34].copy_from_slice(&(epoch + 1).to_be_bytes());
        assert_eq!(salt.as_slice(), expected_salt.as_slice(), "salt mismatch");

        let ikm = crate::kdf::hkdf_expand_raw(&ms_e, &info, 32);
        assert_eq!(ikm.as_slice(), expected_ikm.as_slice(), "IKM mismatch");

        let mut r = RatchetState::new(ms_e, th, hop_index);
        // Force one ratchet step via derive path used by advance().
        for _ in 0..RATCHET_INTERVAL {
            r.advance();
        }
        assert_eq!(r.epoch, 1);
        assert_eq!(
            r.current_ms(),
            &expected_ms,
            "MS_{{e+1}} mismatch vs independent Python vector"
        );
    }

    // ── Confirmation MAC ─────────────────────────────────────────────────────

    #[test]
    fn confirmation_mac_verify_roundtrip() {
        init();
        let ss = [0xEEu8; 32];
        let transcript = b"handshake transcript bytes";
        let mac = derive_confirmation_mac(&ss, "server-confirm", transcript);
        assert!(
            verify_confirmation_mac(&ss, "server-confirm", transcript, &mac),
            "valid MAC must verify"
        );
    }

    #[test]
    fn confirmation_mac_wrong_role_fails() {
        init();
        let ss = [0xEEu8; 32];
        let mac = derive_confirmation_mac(&ss, "server-confirm", b"transcript");
        assert!(
            !verify_confirmation_mac(&ss, "client-confirm", b"transcript", &mac),
            "MAC with wrong role must not verify"
        );
    }

    #[test]
    fn confirmation_mac_wrong_secret_fails() {
        init();
        let mac = derive_confirmation_mac(&[0x01u8; 32], "server-confirm", b"t");
        assert!(
            !verify_confirmation_mac(&[0x02u8; 32], "server-confirm", b"t", &mac),
            "MAC with wrong secret must not verify"
        );
    }

    // ── Hybrid key derivation (X25519 + ML-KEM) ──────────────────────────────

    #[test]
    fn hybrid_key_derivation_deterministic() {
        init();
        let (cpk, csk) = generate_keypair();
        let (spk, ssk) = generate_keypair();
        let classical_c = client_session(&cpk, &csk, &spk).unwrap();
        let classical_s = server_session(&spk, &ssk, &cpk).unwrap();

        let pq_ss = [0xBBu8; 32];
        let hk_c = hybrid_derive_keys(
            classical_c.transport_send,
            classical_c.transport_recv,
            pq_ss,
        );
        let hk_s = hybrid_derive_keys(
            classical_s.transport_send,
            classical_s.transport_recv,
            pq_ss,
        );
        assert_eq!(
            hk_c.circuit_key, hk_s.circuit_key,
            "hybrid key derivation must produce same circuit_key on both sides"
        );
    }

    // ── PQ key exchange (ML-KEM-768) ─────────────────────────────────────────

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
