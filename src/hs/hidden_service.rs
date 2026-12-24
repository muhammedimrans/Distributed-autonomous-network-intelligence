//! Hidden service lifecycle for Release 4.
#![allow(dead_code)]
#![allow(clippy::type_complexity)]
#![allow(clippy::len_zero)]
#![allow(clippy::needless_borrows_for_generic_args)]

use crate::zero_dns::{
    HiddenServiceDescriptor, IntroductionPoint, RendezvousCookie, MIN_INTRO_POINTS,
};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

/// Configuration for running a hidden service.
#[derive(Clone, Debug)]
pub struct HiddenServiceConfig {
    /// Human-readable service name, e.g. "blog.zero"
    pub domain: String,
    /// Local port the actual service listens on.
    pub local_port: u16,
    /// Maximum concurrent rendezvous sessions.
    pub max_sessions: usize,
}

impl Default for HiddenServiceConfig {
    fn default() -> Self {
        Self {
            domain: String::new(),
            local_port: 8080,
            max_sessions: 200,
        }
    }
}

/// Key material for a hidden service identity.
///
/// Wrapped with `key_protect` at rest. The doc comment here used to claim
/// that and the code did not do it — the file was written raw, with
/// whatever the umask gave it. Both are fixed: the payload is protected
/// and the file is 0600.
///
/// # The post-quantum half
///
/// `ml_dsa_65_*` is new (P5-3). A hidden service identity was Ed25519-only
/// while every other identity in V3 — DirAuth, relay descriptor, bridge —
/// is dual ML-DSA-65 + Ed25519. That gap is why `hs_v3.rs` sat unwired:
/// the v3 address it defines commits to an ML-DSA-65 key, and there was no
/// such key to commit to. An adversary who breaks Ed25519 could mint a
/// service identity indistinguishable from the real one, in a protocol
/// whose entire premise is that classical signatures will not hold.
#[derive(Clone)]
pub struct HsIdentity {
    pub signing_key: ed25519_dalek::SigningKey,
    pub verifying_key: [u8; 32],
    pub dh_secret: x25519_dalek::StaticSecret,
    pub dh_pubkey: [u8; 32],
    /// ML-DSA-65 seed — the portable secret; expand with
    /// `crypto::ml_dsa65_signing_key_from_seed`.
    pub ml_dsa_65_seed: [u8; 32],
    /// ML-DSA-65 verifying key (1952 B), as encoded by `ml_dsa65_generate_keypair`.
    pub ml_dsa_65_pk: Vec<u8>,
}

impl HsIdentity {
    /// Generate a fresh identity. In production, save and reload from disk.
    pub fn generate() -> Self {
        let signing_key = ed25519_dalek::SigningKey::generate(&mut rand::thread_rng());
        let verifying_key = signing_key.verifying_key().to_bytes();
        let dh_secret = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
        let dh_pubkey = x25519_dalek::PublicKey::from(&dh_secret).to_bytes();
        // Independently generated, never derived from the Ed25519 seed.
        // Deriving one from the other would make the post-quantum key's
        // secrecy contingent on classical key material, which is the
        // dependency the post-quantum key exists to remove.
        let ml = crate::crypto::ml_dsa65_generate_keypair();
        Self {
            signing_key,
            verifying_key,
            dh_secret,
            dh_pubkey,
            ml_dsa_65_seed: ml.seed,
            ml_dsa_65_pk: ml.verifying_key,
        }
    }

    /// The keys this identity signs a v4 descriptor with (ADR 0049).
    pub fn signing_keys(&self) -> crate::zero_dns::HsSigningKeys<'_> {
        crate::zero_dns::HsSigningKeys {
            ed25519: &self.signing_key,
            ml_dsa_65_seed: &self.ml_dsa_65_seed,
            ml_dsa_65_pk: &self.ml_dsa_65_pk,
        }
    }

    /// This identity's v3 self-authenticating address (architecture §13.1,
    /// ADR 0016, wired by ADR 0045). Pinned by
    /// `spec/vectors/hs_address_v3.json`.
    pub fn address(&self) -> crate::hs_v3::HsAddressV3 {
        crate::hs_v3::HsAddressV3::new(
            crate::hs_v3::HsAddressV3::hash_ml_dsa65_pk(&self.ml_dsa_65_pk),
            self.verifying_key,
        )
    }

    /// Deterministic identity from a single-byte seed — dev/testnet only, so
    /// a client can be handed the service's DH public key out of band without
    /// a descriptor exchange. Never a production key path.
    #[cfg(any(test, feature = "dev-fixtures"))]
    pub fn from_seed(seed: u8) -> Self {
        use blake2::{Blake2b, Digest};
        type Blake2b32 = Blake2b<blake2::digest::consts::U32>;
        let ed_seed: [u8; 32] = {
            let mut h = Blake2b32::new();
            h.update(b"zero-hs-dev-ed25519");
            h.update([seed]);
            h.finalize().into()
        };
        let dh_seed: [u8; 32] = {
            let mut h = Blake2b32::new();
            h.update(b"zero-hs-dev-x25519");
            h.update([seed]);
            h.finalize().into()
        };
        // Separately domain-separated, like the other two. Derivation from
        // one `seed` byte is what makes this dev-only; what matters here
        // is that the three keys stay independent of each other.
        let ml_seed: [u8; 32] = {
            let mut h = Blake2b32::new();
            h.update(b"zero-hs-dev-mldsa65");
            h.update([seed]);
            h.finalize().into()
        };
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&ed_seed);
        let verifying_key = signing_key.verifying_key().to_bytes();
        let dh_secret = x25519_dalek::StaticSecret::from(dh_seed);
        let dh_pubkey = x25519_dalek::PublicKey::from(&dh_secret).to_bytes();
        let ml_dsa_65_pk = {
            use ml_dsa::{EncodedVerifyingKey, Keypair, MlDsa65};
            let sk = crate::crypto::ml_dsa65_signing_key_from_seed(&ml_seed);
            let vk: EncodedVerifyingKey<MlDsa65> = sk.verifying_key().encode();
            vk.as_slice().to_vec()
        };
        Self {
            signing_key,
            verifying_key,
            dh_secret,
            dh_pubkey,
            ml_dsa_65_seed: ml_seed,
            ml_dsa_65_pk,
        }
    }

    /// Load a persistent hidden service identity from disk, or generate and save a new one.
    ///
    /// Storage: `{data_dir}/hs/<sanitized_domain>.key`, `key_protect`-wrapped, mode 0600.
    ///
    /// Payload (v2, 96 bytes plaintext):
    /// `32 B Ed25519 seed || 32 B X25519 secret || 32 B ML-DSA-65 seed`.
    ///
    /// A v1 file is 64 bytes and has no ML-DSA-65 seed. It is migrated by
    /// generating one and rewriting the file — which **changes the
    /// service's address**, because a v3 address commits to the
    /// post-quantum key. That is unavoidable and is logged loudly rather
    /// than done quietly: a service operator has to republish. The
    /// alternative, deriving the ML-DSA seed from the Ed25519 seed to keep
    /// addresses stable, would tie the post-quantum key's secrecy to
    /// classical key material and defeat the point of having it.
    pub fn load_or_generate(domain: &str) -> Self {
        let home = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .unwrap_or_else(|_| ".".to_string());
        let hs_dir = std::path::PathBuf::from(&home)
            .join(".zero_protocol")
            .join("hs");
        let _ = std::fs::create_dir_all(&hs_dir);

        // Sanitize domain into a safe filename (only alphanum, hyphen, dot, underscore).
        let safe_name: String = domain
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || c == '-' || c == '.' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let key_path = hs_dir.join(format!("{}.key", safe_name));

        if let Ok(raw) = std::fs::read(&key_path) {
            // Files written before this change are unprotected plaintext;
            // files written since are wrapped. Accept both on read, always
            // write the wrapped form, so an existing service is upgraded
            // in place rather than locked out.
            let was_protected = crate::key_protect::is_protected(&raw);
            let bytes = if was_protected {
                match crate::key_protect::unprotect(&raw) {
                    Some(pt) => pt,
                    None => {
                        eprintln!(
                            "[hs_identity] FATAL: identity for {domain} could not be decrypted — \
                             refusing to replace it with a new one, which would silently abandon \
                             the service's identity and change its address"
                        );
                        panic!("hidden service identity decryption failed");
                    }
                }
            } else {
                raw
            };

            match bytes.len() {
                96 => {
                    if let Some(identity) = Self::from_payload_v2(&bytes) {
                        eprintln!(
                            "[hs_identity] loaded identity for {} from {:?}",
                            domain, key_path
                        );
                        if !was_protected {
                            // Plaintext on disk from before this change.
                            Self::write_identity(&identity, &key_path);
                        }
                        return identity;
                    }
                }
                64 => {
                    // v1: Ed25519 + X25519, no post-quantum key. Keep both
                    // existing keys and add the missing one — regenerating
                    // the whole identity would throw away the service's
                    // Ed25519 key, which is a far worse outcome than the
                    // address change.
                    if let Some(identity) = Self::migrate_v1(&bytes) {
                        eprintln!(
                            "[hs_identity] {domain}: identity predates the post-quantum key \
                             (ADR 0045). Kept the Ed25519 and X25519 keys, generated an \
                             ML-DSA-65 key, rewrote the file. THE SERVICE ADDRESS CHANGES — a \
                             v3 address commits to the post-quantum key — so the new address \
                             must be republished. New address: {}",
                            identity.onion_address()
                        );
                        Self::write_identity(&identity, &key_path);
                        return identity;
                    }
                }
                other => {
                    eprintln!(
                        "[hs_identity] {domain}: stored identity is {other} bytes, which is \
                         neither the 64-byte pre-quantum form nor the 96-byte current one — \
                         treating it as absent and generating a new identity"
                    );
                }
            }
        }

        Self::generate_and_save(&key_path)
    }

    /// Rebuild an identity from a v2 (96-byte) payload. `None` if it does
    /// not parse, so the caller decides what to do rather than getting a
    /// half-populated identity.
    fn from_payload_v2(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 96 {
            return None;
        }
        let ed_seed: [u8; 32] = bytes[..32].try_into().ok()?;
        let x25519_secret: [u8; 32] = bytes[32..64].try_into().ok()?;
        let ml_dsa_65_seed: [u8; 32] = bytes[64..96].try_into().ok()?;

        let signing_key = ed25519_dalek::SigningKey::from_bytes(&ed_seed);
        let verifying_key = signing_key.verifying_key().to_bytes();
        let dh_secret = x25519_dalek::StaticSecret::from(x25519_secret);
        let dh_pubkey = x25519_dalek::PublicKey::from(&dh_secret).to_bytes();
        let ml_dsa_65_pk = {
            use ml_dsa::{EncodedVerifyingKey, Keypair, MlDsa65};
            let sk = crate::crypto::ml_dsa65_signing_key_from_seed(&ml_dsa_65_seed);
            let vk: EncodedVerifyingKey<MlDsa65> = sk.verifying_key().encode();
            vk.as_slice().to_vec()
        };
        Some(Self {
            signing_key,
            verifying_key,
            dh_secret,
            dh_pubkey,
            ml_dsa_65_seed,
            ml_dsa_65_pk,
        })
    }

    /// Upgrade a v1 (64-byte) payload: keep its Ed25519 and X25519 keys,
    /// generate the ML-DSA-65 key it never had.
    fn migrate_v1(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 64 {
            return None;
        }
        let ml = crate::crypto::ml_dsa65_generate_keypair();
        let mut payload = bytes.to_vec();
        payload.extend_from_slice(&ml.seed);
        Self::from_payload_v2(&payload)
    }

    /// The 96-byte plaintext payload this identity serialises to.
    fn payload(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(96);
        bytes.extend_from_slice(self.signing_key.as_bytes());
        bytes.extend_from_slice(&self.dh_secret.to_bytes());
        bytes.extend_from_slice(&self.ml_dsa_65_seed);
        bytes
    }

    /// Write an identity to disk: `key_protect`-wrapped, mode 0600.
    fn write_identity(identity: &Self, key_path: &std::path::Path) {
        let plaintext = identity.payload();
        let to_write = crate::key_protect::protect(&plaintext).unwrap_or_else(|| {
            eprintln!(
                "[hs_identity] warning: key protection unavailable — storing the identity \
                 unwrapped, readable by anyone who can read the file"
            );
            plaintext.clone()
        });
        if let Err(e) = std::fs::write(key_path, &to_write) {
            eprintln!(
                "[hs_identity] warning: failed to save identity to {:?}: {}",
                key_path, e
            );
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600));
        }
        eprintln!("[hs_identity] saved identity to {:?}", key_path);
    }

    fn generate_and_save(key_path: &std::path::Path) -> Self {
        let identity = Self::generate();
        Self::write_identity(&identity, key_path);
        identity
    }

    /// Human-readable onion address: the v3 self-authenticating form
    /// (architecture §13.1 / ADR 0016), wired here by ADR 0045.
    ///
    /// This replaces `zero-hs-v1-addr`, which was an 80-bit BLAKE2b
    /// truncation of the Ed25519 key alone. Deleted rather than kept
    /// alongside, per "delete the path you replaced", and it was the
    /// weaker of the two in three separate ways:
    ///
    ///  * It committed to **80 bits**. A v3 address carries a 256-bit key
    ///    and a 256-bit commitment.
    ///  * It committed to **nothing post-quantum**. The ML-DSA-65 identity
    ///    was unbound by the name, so breaking Ed25519 was enough to
    ///    impersonate a service completely.
    ///  * It was **not self-authenticating**: the address held a hash, so
    ///    a client had to be handed the key by the directory and could
    ///    only check it afterwards. A v3 address carries the Ed25519 key
    ///    in full, so a descriptor is verified against a key the client
    ///    already has and the directory is never trusted for authenticity.
    pub fn onion_address(&self) -> String {
        self.address().to_onion_address()
    }
}

/// Maximum number of INTRODUCE2 nonces retained in the replay window.
/// Matches the Sphinx replay window size for consistency.
pub const INTRODUCE2_NONCE_WINDOW: usize = 65_536;

/// Active hidden service state (in-process).
pub struct HiddenService {
    pub config: HiddenServiceConfig,
    pub identity: HsIdentity,
    descriptor: Arc<Mutex<Option<HiddenServiceDescriptor>>>,
    version: Arc<std::sync::atomic::AtomicU64>,
    /// INTRODUCE2 nonce replay window: FIFO deque for ordering + set for O(1) lookup.
    /// Oldest nonce is evicted first when INTRODUCE2_NONCE_WINDOW is exceeded.
    /// Never cleared wholesale — prevents the temporary blind-spot a full clear() creates.
    nonce_seen: Arc<
        Mutex<(
            std::collections::VecDeque<[u8; 32]>,
            std::collections::HashSet<[u8; 32]>,
        )>,
    >,
}

impl HiddenService {
    pub fn new(config: HiddenServiceConfig, identity: HsIdentity) -> Self {
        Self {
            config,
            identity,
            descriptor: Arc::new(Mutex::new(None)),
            version: Arc::new(std::sync::atomic::AtomicU64::new(1)),
            nonce_seen: Arc::new(Mutex::new((
                std::collections::VecDeque::with_capacity(INTRODUCE2_NONCE_WINDOW + 1),
                std::collections::HashSet::with_capacity(INTRODUCE2_NONCE_WINDOW + 1),
            ))),
        }
    }

    /// Build a descriptor with the given intro points and publish to DHT.
    pub async fn publish(
        &self,
        intro_points: &[IntroductionPoint],
        dht: &Arc<crate::dht::DhtNode>,
    ) -> bool {
        if intro_points.len() < MIN_INTRO_POINTS {
            eprintln!(
                "[hs] too few intro points to publish: {}",
                intro_points.len()
            );
            return false;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        // One counter is both the descriptor's sequence and the DHT record's
        // version; the store refuses a record where they differ (ADR 0049 §2.6).
        let ver = self
            .version
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let desc = match HiddenServiceDescriptor::seal_with_sequence(
            intro_points,
            &self.identity.verifying_key,
            &self.identity.dh_pubkey,
            now,
            &self.identity.signing_keys(),
            ver,
        ) {
            Some(d) => d,
            None => {
                eprintln!("[hs] failed to seal descriptor");
                return false;
            }
        };
        *self.descriptor.lock().await = Some(desc.clone());
        if !crate::node_ads::publish_descriptor(dht, &desc, &self.identity.signing_key).await {
            return false;
        }
        eprintln!(
            "[hs] published: domain={} version={}",
            self.config.domain, ver
        );
        true
    }

    /// Process a decrypted INTRODUCE2 message.
    /// Returns the RP address and cookie if valid, so the caller can build a circuit to the RP.
    pub async fn handle_introduce2(&self, encrypted_payload: &[u8]) -> Option<IntroduceDecrypted> {
        use blake2::{digest::VariableOutput, Blake2bVar};
        use blake2::{Blake2b, Digest};
        use chacha20poly1305::{aead::Aead, Key, KeyInit, XChaCha20Poly1305, XNonce};
        use std::io::Write;
        type Blake2b256 = Blake2b<blake2::digest::consts::U32>;

        // The encrypted_payload format:
        // client_eph_pk(32) || xchacha20poly1305_ciphertext
        if encrypted_payload.len() < 32 + 16 {
            return None;
        }
        let client_eph_pk_bytes: [u8; 32] = encrypted_payload[..32].try_into().ok()?;

        // Derive decryption key: X25519(service_dh_secret, client_eph_pk) → BLAKE2b-256("zero-hs-v1-introduce2-enc" || ek)
        let client_eph_pk = x25519_dalek::PublicKey::from(client_eph_pk_bytes);
        let ek = self.identity.dh_secret.diffie_hellman(&client_eph_pk);
        let mut kh = Blake2b256::new();
        kh.update(b"zero-hs-v1-introduce2-enc");
        kh.update(ek.as_bytes());
        let enc_key: [u8; 32] = kh.finalize().into();

        // Derive nonce: BLAKE2b-24 over client_eph_pk alone for the nonce.
        let mut nh = Blake2bVar::new(24).ok()?;
        nh.write_all(b"zero-hs-v1-introduce2-nonce").unwrap();
        nh.write_all(&client_eph_pk_bytes).unwrap();
        let mut nonce_bytes = [0u8; 24];
        nh.finalize_variable(&mut nonce_bytes[..]).ok()?;

        let cipher = XChaCha20Poly1305::new(&Key::from(enc_key));
        let nonce = XNonce::from(nonce_bytes);
        let plain = cipher.decrypt(&nonce, &encrypted_payload[32..]).ok()?;

        // Plaintext layout:
        // rp_addr_len(1) || rp_addr(rp_addr_len) || rp_node_id(32) || cookie(32)
        // || client_eph_pk_again(32) || timestamp:8LE || nonce:32
        if plain.len() < 1 {
            return None;
        }
        let rp_addr_len = plain[0] as usize;
        if plain.len() < 1 + rp_addr_len + 32 + 32 + 32 + 8 + 32 {
            return None;
        }
        let rp_addr = std::str::from_utf8(&plain[1..1 + rp_addr_len])
            .ok()?
            .to_string();
        let pos = 1 + rp_addr_len;
        let rp_node_id: [u8; 32] = plain[pos..pos + 32].try_into().ok()?;
        let cookie = RendezvousCookie(plain[pos + 32..pos + 64].try_into().ok()?);
        let timestamp = u64::from_le_bytes(plain[pos + 96..pos + 104].try_into().ok()?);
        let nonce_val: [u8; 32] = plain[pos + 104..pos + 136].try_into().ok()?;

        // Timestamp check
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if now.saturating_sub(timestamp) > 300 || timestamp.saturating_sub(now) > 300 {
            eprintln!("[hs] INTRODUCE2 timestamp out of window");
            return None;
        }

        // Nonce replay check — FIFO eviction, never full-clear.
        // A full clear() would create a blind spot where all previously-seen
        // nonces are forgotten, allowing any captured INTRODUCE2 to be replayed.
        {
            let mut seen = self.nonce_seen.lock().await;
            let (deque, set) = &mut *seen;
            if set.contains(&nonce_val) {
                eprintln!("[hs] INTRODUCE2 nonce replay detected");
                return None;
            }
            set.insert(nonce_val);
            deque.push_back(nonce_val);
            // Evict oldest entry when window is full (FIFO, not wholesale clear)
            if deque.len() > INTRODUCE2_NONCE_WINDOW {
                if let Some(evicted) = deque.pop_front() {
                    set.remove(&evicted);
                }
            }
        }

        Some(IntroduceDecrypted {
            rp_addr,
            rp_node_id,
            cookie,
            client_eph_pk: client_eph_pk_bytes,
            timestamp,
        })
    }

    /// Insert a nonce directly into the replay window. Returns true if the nonce
    /// was new (accepted), false if it was already present (replay detected).
    /// Used only in tests — production code goes through `handle_introduce2`.
    #[cfg(test)]
    pub async fn test_insert_nonce(&self, nonce: [u8; 32]) -> bool {
        let mut seen = self.nonce_seen.lock().await;
        let (deque, set) = &mut *seen;
        if set.contains(&nonce) {
            return false;
        }
        set.insert(nonce);
        deque.push_back(nonce);
        if deque.len() > INTRODUCE2_NONCE_WINDOW {
            if let Some(evicted) = deque.pop_front() {
                set.remove(&evicted);
            }
        }
        true
    }

    /// Compute the RENDEZVOUS1 auth tag for a given client eph key and cookie.
    /// auth_tag = BLAKE2b-256("zero-hs-v1-rz1-auth" || X25519(svc_eph_sk, client_eph_pk) || cookie)
    pub fn compute_rendezvous1_auth(
        svc_eph_sk: &x25519_dalek::StaticSecret,
        client_eph_pk: &[u8; 32],
        cookie: &RendezvousCookie,
    ) -> [u8; 32] {
        use blake2::{Blake2b, Digest};
        type Blake2b256 = Blake2b<blake2::digest::consts::U32>;
        let pk = x25519_dalek::PublicKey::from(*client_eph_pk);
        let dh2 = svc_eph_sk.diffie_hellman(&pk);
        let mut h = Blake2b256::new();
        h.update(b"zero-hs-v1-rz1-auth");
        h.update(dh2.as_bytes());
        h.update(&cookie.0);
        h.finalize().into()
    }

    /// Derive the shared rendezvous session keys (service perspective):
    /// `dh1 = X25519(service_dh_secret, client_eph_pk)`,
    /// `dh2 = X25519(svc_eph_sk, client_eph_pk)`, then the frozen
    /// `zero-hs-v1-handshake`/`-cs`/`-sc` schedule. Mirrors the client
    /// `derive_session_keys` and produces the identical `(k_cs, k_sc)`.
    pub fn derive_session_keys_service(
        service_dh_secret: &x25519_dalek::StaticSecret,
        svc_eph_sk: &x25519_dalek::StaticSecret,
        client_eph_pk: &[u8; 32],
        cookie: &RendezvousCookie,
    ) -> ([u8; 32], [u8; 32]) {
        use blake2::{Blake2b, Digest};
        type Blake2b256 = Blake2b<blake2::digest::consts::U32>;
        let client_pk = x25519_dalek::PublicKey::from(*client_eph_pk);
        let dh1 = service_dh_secret.diffie_hellman(&client_pk);
        let dh2 = svc_eph_sk.diffie_hellman(&client_pk);
        let mut mh = Blake2b256::new();
        mh.update(b"zero-hs-v1-handshake");
        mh.update(dh1.as_bytes());
        mh.update(dh2.as_bytes());
        mh.update(&cookie.0);
        let master: [u8; 32] = mh.finalize().into();
        let mut ch = Blake2b256::new();
        ch.update(b"zero-hs-v1-cs");
        ch.update(&master);
        let k_cs: [u8; 32] = ch.finalize().into();
        let mut sh = Blake2b256::new();
        sh.update(b"zero-hs-v1-sc");
        sh.update(&master);
        let k_sc: [u8; 32] = sh.finalize().into();
        (k_cs, k_sc)
    }

    /// Derive the shared rendezvous session keys (client perspective).
    /// Returns (k_cs, k_sc) = (client→service key, service→client key)
    pub fn derive_session_keys(
        client_eph_sk: &x25519_dalek::StaticSecret,
        service_static_dh_pk: &[u8; 32],
        service_eph_pk: &[u8; 32],
        cookie: &RendezvousCookie,
    ) -> ([u8; 32], [u8; 32]) {
        use blake2::{Blake2b, Digest};
        type Blake2b256 = Blake2b<blake2::digest::consts::U32>;

        let dh1 =
            client_eph_sk.diffie_hellman(&x25519_dalek::PublicKey::from(*service_static_dh_pk));
        let dh2 = client_eph_sk.diffie_hellman(&x25519_dalek::PublicKey::from(*service_eph_pk));

        let mut mh = Blake2b256::new();
        mh.update(b"zero-hs-v1-handshake");
        mh.update(dh1.as_bytes());
        mh.update(dh2.as_bytes());
        mh.update(&cookie.0);
        let master: [u8; 32] = mh.finalize().into();

        let mut ch = Blake2b256::new();
        ch.update(b"zero-hs-v1-cs");
        ch.update(&master);
        let k_cs: [u8; 32] = ch.finalize().into();

        let mut sh = Blake2b256::new();
        sh.update(b"zero-hs-v1-sc");
        sh.update(&master);
        let k_sc: [u8; 32] = sh.finalize().into();

        (k_cs, k_sc)
    }
}

/// Decrypted contents of an INTRODUCE2 message.
#[derive(Debug)]
pub struct IntroduceDecrypted {
    pub rp_addr: String,
    pub rp_node_id: [u8; 32],
    pub cookie: RendezvousCookie,
    pub client_eph_pk: [u8; 32],
    pub timestamp: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_identity() -> HsIdentity {
        HsIdentity::generate()
    }

    #[test]
    fn identity_onion_address_ends_with_zero() {
        let id = test_identity();
        let addr = id.onion_address();
        assert!(
            addr.ends_with(".zero"),
            "onion address must end with .zero: {}",
            addr
        );
    }

    #[test]
    fn identity_onion_address_is_deterministic() {
        let id = test_identity();
        assert_eq!(id.onion_address(), id.onion_address());
    }

    #[test]
    fn derive_session_keys_symmetric() {
        // Client and service must derive the same keys
        let client_eph_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
        let client_eph_pk = x25519_dalek::PublicKey::from(&client_eph_sk).to_bytes();
        let service_eph_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
        let service_eph_pk = x25519_dalek::PublicKey::from(&service_eph_sk).to_bytes();
        let svc_static_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
        let svc_static_pk = x25519_dalek::PublicKey::from(&svc_static_sk).to_bytes();
        let cookie = RendezvousCookie::generate();

        // Client derives (k_cs, k_sc)
        let (k_cs_c, k_sc_c) = HiddenService::derive_session_keys(
            &client_eph_sk,
            &svc_static_pk,
            &service_eph_pk,
            &cookie,
        );

        // Service derives its side: DH1 = X25519(svc_static_sk, client_eph_pk), DH2 = X25519(svc_eph_sk, client_eph_pk)
        use blake2::{Blake2b, Digest};
        type B256 = Blake2b<blake2::digest::consts::U32>;
        let dh1_s = svc_static_sk.diffie_hellman(&x25519_dalek::PublicKey::from(client_eph_pk));
        let dh2_s = service_eph_sk.diffie_hellman(&x25519_dalek::PublicKey::from(client_eph_pk));
        let mut mh = B256::new();
        mh.update(b"zero-hs-v1-handshake");
        mh.update(dh1_s.as_bytes());
        mh.update(dh2_s.as_bytes());
        mh.update(&cookie.0);
        let master: [u8; 32] = mh.finalize().into();
        let mut ch = B256::new();
        ch.update(b"zero-hs-v1-cs");
        ch.update(&master);
        let k_cs_s: [u8; 32] = ch.finalize().into();
        let mut sh = B256::new();
        sh.update(b"zero-hs-v1-sc");
        sh.update(&master);
        let k_sc_s: [u8; 32] = sh.finalize().into();

        assert_eq!(k_cs_c, k_cs_s, "k_cs must match between client and service");
        assert_eq!(k_sc_c, k_sc_s, "k_sc must match between client and service");
    }

    #[test]
    fn rendezvous1_auth_tag_verifiable() {
        let svc_eph_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
        let svc_eph_pk = x25519_dalek::PublicKey::from(&svc_eph_sk).to_bytes();
        let client_eph_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
        let client_eph_pk = x25519_dalek::PublicKey::from(&client_eph_sk).to_bytes();
        let cookie = RendezvousCookie::generate();

        // Service computes auth_tag with its eph_sk and client's eph_pk
        let tag = HiddenService::compute_rendezvous1_auth(&svc_eph_sk, &client_eph_pk, &cookie);

        // Client verifies: X25519(client_eph_sk, svc_eph_pk) must equal X25519(svc_eph_sk, client_eph_pk)
        use blake2::{Blake2b, Digest};
        type B256 = Blake2b<blake2::digest::consts::U32>;
        let dh2 = client_eph_sk.diffie_hellman(&x25519_dalek::PublicKey::from(svc_eph_pk));
        let mut h = B256::new();
        h.update(b"zero-hs-v1-rz1-auth");
        h.update(dh2.as_bytes());
        h.update(&cookie.0);
        let expected: [u8; 32] = h.finalize().into();

        assert_eq!(tag, expected, "auth tag must be verifiable by client");
    }

    #[test]
    fn session_keys_differ_per_connection() {
        let client_sk1 = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
        let client_sk2 = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
        let svc_static = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
        let svc_pk = x25519_dalek::PublicKey::from(&svc_static).to_bytes();
        let svc_eph_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
        let svc_eph_pk = x25519_dalek::PublicKey::from(&svc_eph_sk).to_bytes();
        let cookie = RendezvousCookie::generate();
        let (k1, _) =
            HiddenService::derive_session_keys(&client_sk1, &svc_pk, &svc_eph_pk, &cookie);
        let (k2, _) =
            HiddenService::derive_session_keys(&client_sk2, &svc_pk, &svc_eph_pk, &cookie);
        assert_ne!(k1, k2);
    }

    // ── A1: INTRODUCE2 nonce replay window — FIFO eviction tests ──────────────

    fn make_test_hs() -> HiddenService {
        let identity = HsIdentity::generate();
        let config = HiddenServiceConfig {
            domain: "test.zero".into(),
            local_port: 8080,
            max_sessions: 10,
        };
        HiddenService::new(config, identity)
    }

    #[test]
    fn a1_window_constant_value() {
        assert_eq!(INTRODUCE2_NONCE_WINDOW, 65_536);
    }

    #[tokio::test]
    async fn a1_replay_rejected() {
        let hs = make_test_hs();
        let n = [0x42u8; 32];
        assert!(hs.test_insert_nonce(n).await, "first insert must succeed");
        assert!(!hs.test_insert_nonce(n).await, "replay must be rejected");
    }

    #[tokio::test]
    async fn a1_all_nonces_below_capacity_retained() {
        let hs = make_test_hs();
        for i in 0u8..100 {
            let mut n = [0u8; 32];
            n[0] = i;
            assert!(hs.test_insert_nonce(n).await, "insert #{i} must succeed");
        }
        for i in 0u8..100 {
            let mut n = [0u8; 32];
            n[0] = i;
            assert!(
                !hs.test_insert_nonce(n).await,
                "nonce #{i} must still be in window"
            );
        }
    }

    #[tokio::test]
    async fn a1_fifo_eviction_oldest_first() {
        let hs = make_test_hs();
        // Fill window to capacity.
        for i in 0..INTRODUCE2_NONCE_WINDOW {
            let mut n = [0u8; 32];
            n[..4].copy_from_slice(&(i as u32).to_le_bytes());
            assert!(hs.test_insert_nonce(n).await);
        }
        // Insert one more → evicts nonce #0 (the oldest).
        let overflow = {
            let mut n = [0u8; 32];
            n[..4].copy_from_slice(&(INTRODUCE2_NONCE_WINDOW as u32).to_le_bytes());
            n
        };
        assert!(
            hs.test_insert_nonce(overflow).await,
            "capacity+1 insert must succeed (evicts oldest)"
        );
        // Check nonce #1 is STILL protected (before we re-insert anything that might evict it).
        let mut n1 = [0u8; 32];
        n1[..4].copy_from_slice(&1u32.to_le_bytes());
        assert!(
            !hs.test_insert_nonce(n1).await,
            "nonce #1 must still be protected after eviction of #0"
        );
        // Nonce #0 was evicted — re-insert must succeed.
        // (Note: this will evict nonce #2, which is the new oldest entry after #1 was tested above.)
        assert!(
            hs.test_insert_nonce([0u8; 32]).await,
            "evicted nonce #0 must be re-insertable"
        );
    }

    #[tokio::test]
    async fn a1_no_bulk_clear_one_eviction_per_insert() {
        // Verify that inserting overflow nonces evicts exactly the oldest entry
        // each time — no bulk clear.
        //
        // Strategy: fill to capacity, then insert 5 overflows without re-inserting
        // evicted nonces (to avoid cascading evictions). After each overflow:
        //   - the oldest nonce (index `extra`) must be evictable (not in window)
        //   - the second-oldest (index `extra+1`) must still be protected
        let hs = make_test_hs();
        for i in 0..INTRODUCE2_NONCE_WINDOW {
            let mut n = [0u8; 32];
            n[..4].copy_from_slice(&(i as u32).to_le_bytes());
            let _ = hs.test_insert_nonce(n).await;
        }
        // We use a second HiddenService to check membership without mutating hs.
        // (test_insert_nonce returns false without mutating when the nonce is present.)
        for extra in 0u32..5 {
            // Insert overflow nonce at position WINDOW+extra → evicts nonce #extra
            let mut overflow = [0u8; 32];
            overflow[..4].copy_from_slice(&(INTRODUCE2_NONCE_WINDOW as u32 + extra).to_le_bytes());
            assert!(
                hs.test_insert_nonce(overflow).await,
                "overflow insert {extra} must succeed"
            );

            // Nonce #(extra+1) must still be in the window (attempt to insert → rejected)
            let mut still = [0u8; 32];
            still[..4].copy_from_slice(&(extra + 1).to_le_bytes());
            assert!(
                !hs.test_insert_nonce(still).await,
                "nonce #{} must still be protected after eviction of #{}",
                extra + 1,
                extra
            );
        }
        // After 5 overflows, nonces #0..#4 have been evicted.
        // Nonce #5 must still be in the window (was never evicted).
        let mut n5 = [0u8; 32];
        n5[..4].copy_from_slice(&5u32.to_le_bytes());
        assert!(
            !hs.test_insert_nonce(n5).await,
            "nonce #5 must still be in window"
        );
    }

    #[tokio::test]
    async fn a1_independent_instances_independent_windows() {
        let hs1 = make_test_hs();
        let hs2 = make_test_hs();
        let n = [0xABu8; 32];
        assert!(hs1.test_insert_nonce(n).await);
        assert!(
            hs2.test_insert_nonce(n).await,
            "different instance must accept same nonce"
        );
        assert!(!hs2.test_insert_nonce(n).await, "hs2 must reject replay");
    }
}
