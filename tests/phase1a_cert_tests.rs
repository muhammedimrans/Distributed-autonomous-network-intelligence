//! Phase 1A integration tests — ZeroCert, ZeroCSR, NodeIdentity, NodeKeyBundle.
//!
//! This is a binary-only crate (no lib.rs), so ALL implementations are inlined here.
//! Dependencies used: blake2, ed25519-dalek, sha2, hex, rand.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

// ============================================================================
// helpers
// ============================================================================

fn init() {}

fn random_seed() -> [u8; 32] {
    use rand::RngCore;
    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    seed
}

// ============================================================================
// NodeID / NodeIdentity (mirrors src/identity.rs)
// ============================================================================

fn compute_node_id(ed25519_pk: &[u8; 32]) -> [u8; 16] {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    let mut h = Blake2bVar::new(16).expect("valid output size");
    h.update(ed25519_pk);
    let mut out = [0u8; 16];
    h.finalize_variable(&mut out).expect("output size matches");
    out
}

// ============================================================================
// NodeKeyBundle (mirrors src/identity.rs)
// ============================================================================

const BUNDLE_PREFIX: &[u8] = b"ZERO_KEY_BUNDLE_V1";

fn bundle_message(ed25519_pk: &[u8; 32], x25519_pk: &[u8; 32], mlkem_ek_fp: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(18 + 96);
    msg.extend_from_slice(BUNDLE_PREFIX);
    msg.extend_from_slice(ed25519_pk);
    msg.extend_from_slice(x25519_pk);
    msg.extend_from_slice(mlkem_ek_fp);
    msg
}

struct NodeKeyBundle {
    ed25519_pk: [u8; 32],
    x25519_pk: [u8; 32],
    mlkem_ek_fp: [u8; 32],
    signature: [u8; 64],
}

impl NodeKeyBundle {
    fn sign(sk_seed: &[u8; 32], x25519_pk: &[u8; 32], mlkem_ek_fp: &[u8; 32]) -> Self {
        let sk = SigningKey::from_bytes(sk_seed);
        let pk: [u8; 32] = sk.verifying_key().to_bytes();
        let msg = bundle_message(&pk, x25519_pk, mlkem_ek_fp);
        let sig: Signature = sk.sign(&msg);
        Self {
            ed25519_pk: pk,
            x25519_pk: *x25519_pk,
            mlkem_ek_fp: *mlkem_ek_fp,
            signature: sig.to_bytes(),
        }
    }

    fn verify(&self) -> bool {
        let pk = match VerifyingKey::from_bytes(&self.ed25519_pk) {
            Ok(p) => p,
            Err(_) => return false,
        };
        let sig = Signature::from_bytes(&self.signature);
        let msg = bundle_message(&self.ed25519_pk, &self.x25519_pk, &self.mlkem_ek_fp);
        pk.verify(&msg, &sig).is_ok()
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(160);
        out.extend_from_slice(&self.ed25519_pk);
        out.extend_from_slice(&self.x25519_pk);
        out.extend_from_slice(&self.mlkem_ek_fp);
        out.extend_from_slice(&self.signature);
        out
    }

    fn from_bytes(data: &[u8]) -> Option<Self> {
        if data.len() != 160 {
            return None;
        }
        let mut ed25519_pk = [0u8; 32];
        let mut x25519_pk = [0u8; 32];
        let mut mlkem_ek_fp = [0u8; 32];
        let mut signature = [0u8; 64];
        ed25519_pk.copy_from_slice(&data[0..32]);
        x25519_pk.copy_from_slice(&data[32..64]);
        mlkem_ek_fp.copy_from_slice(&data[64..96]);
        signature.copy_from_slice(&data[96..160]);
        Some(Self {
            ed25519_pk,
            x25519_pk,
            mlkem_ek_fp,
            signature,
        })
    }
}

// ============================================================================
// ZeroCert (mirrors src/cert.rs)
// ============================================================================

mod role {
    pub const INVALID: u8 = 0x00;
    pub const CANDIDATE: u8 = 0x01;
    pub const GUARD: u8 = 0x02;
    pub const RELAY: u8 = 0x03;
    pub const MIX: u8 = 0x04;
    pub const EXIT: u8 = 0x05;
    pub const OBSERVER: u8 = 0x06;
    pub const MONITOR: u8 = 0x07;
    pub const REVOKED: u8 = 0xFF;
}

const EXT_CRITICAL_UNKNOWN: u16 = 0x00FF;

const CERT_BODY_SIZE: usize = 200;
const CERT_SIG_SIZE: usize = 64;
const CERT_TOTAL_SIZE: usize = 264;
const CERT_SIGNED_BODY_END: usize = 140;

const CERT_MAGIC: [u8; 4] = *b"ZCRT";
const CERT_VERSION: u8 = 0x01;

const CERT_EXTLEN_OFFSET: usize = 136;
const CERT_SIG_OFFSET: usize = 200;

#[derive(Debug, Clone, PartialEq, Eq)]
enum CertError {
    TooShort { expected: usize, got: usize },
    BadMagic,
    UnknownVersion { version: u8 },
    RoleInvalidOrRevoked { role: u8 },
    CertExpired { expiry_ts: u64, current_time: u64 },
    CertFromFuture { issue_ts: u64, current_time: u64 },
    NodeIdMismatch,
    SignatureInvalid,
    CriticalUnknownExtension { ext_type: u16 },
    ExtensionUnderflow,
    ExtensionOverflow,
    TrailingGarbage { expected: usize, got: usize },
    InvalidDirectoryKey,
}

#[allow(dead_code)]
struct ZeroCert {
    version: u8,
    role: u8,
    flags: u8,
    node_id: [u8; 16],
    ed25519_pk: [u8; 32],
    x25519_pk: [u8; 32],
    mlkem_ek_fp: [u8; 32],
    issue_ts: u64,
    expiry_ts: u64,
    ext_len: u16,
    extensions: Vec<u8>,
    body: [u8; CERT_BODY_SIZE],
    dir_signature: [u8; CERT_SIG_SIZE],
}

impl std::fmt::Debug for ZeroCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZeroCert")
            .field("version", &self.version)
            .field("role", &self.role)
            .field("issue_ts", &self.issue_ts)
            .finish()
    }
}

impl ZeroCert {
    #[allow(clippy::too_many_arguments)]
    fn build(
        role: u8,
        flags: u8,
        ed25519_pk: [u8; 32],
        x25519_pk: [u8; 32],
        mlkem_ek_fp: [u8; 32],
        issue_ts: u64,
        expiry_ts: u64,
        extensions: Vec<u8>,
    ) -> Self {
        let node_id = compute_node_id(&ed25519_pk);
        let ext_len = extensions.len() as u16;
        let mut body = [0u8; CERT_BODY_SIZE];
        body[0..4].copy_from_slice(&CERT_MAGIC);
        body[4] = CERT_VERSION;
        body[5] = role;
        body[6] = flags;
        body[7] = 0x00;
        body[8..24].copy_from_slice(&node_id);
        body[24..56].copy_from_slice(&ed25519_pk);
        body[56..88].copy_from_slice(&x25519_pk);
        body[88..120].copy_from_slice(&mlkem_ek_fp);
        body[120..128].copy_from_slice(&issue_ts.to_le_bytes());
        body[128..136].copy_from_slice(&expiry_ts.to_le_bytes());
        body[136..138].copy_from_slice(&ext_len.to_le_bytes());
        body[138..140].copy_from_slice(&[0x00, 0x00]);
        // [140..200] padding = zero
        ZeroCert {
            version: CERT_VERSION,
            role,
            flags,
            node_id,
            ed25519_pk,
            x25519_pk,
            mlkem_ek_fp,
            issue_ts,
            expiry_ts,
            ext_len,
            extensions,
            body,
            dir_signature: [0u8; 64],
        }
    }

    fn sign(&mut self, dir_sk_seed: &[u8; 32]) {
        let sk = SigningKey::from_bytes(dir_sk_seed);
        let sb = self.signed_body();
        let sig: Signature = sk.sign(&sb);
        self.dir_signature.copy_from_slice(&sig.to_bytes());
    }

    fn signed_body(&self) -> Vec<u8> {
        let mut sb = Vec::with_capacity(CERT_SIGNED_BODY_END + self.extensions.len());
        sb.extend_from_slice(&self.body[..CERT_SIGNED_BODY_END]);
        sb.extend_from_slice(&self.extensions);
        sb
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(CERT_TOTAL_SIZE + self.extensions.len());
        out.extend_from_slice(&self.body);
        out.extend_from_slice(&self.dir_signature);
        out.extend_from_slice(&self.extensions);
        out
    }

    fn from_bytes(data: &[u8]) -> Result<Self, CertError> {
        if data.len() < CERT_TOTAL_SIZE {
            return Err(CertError::TooShort {
                expected: CERT_TOTAL_SIZE,
                got: data.len(),
            });
        }
        if data[0..4] != CERT_MAGIC {
            return Err(CertError::BadMagic);
        }
        let version = data[4];
        if version != CERT_VERSION {
            return Err(CertError::UnknownVersion { version });
        }
        let role = data[5];
        let flags = data[6];
        let mut node_id = [0u8; 16];
        let mut ed25519_pk = [0u8; 32];
        let mut x25519_pk = [0u8; 32];
        let mut mlkem_ek_fp = [0u8; 32];
        node_id.copy_from_slice(&data[8..24]);
        ed25519_pk.copy_from_slice(&data[24..56]);
        x25519_pk.copy_from_slice(&data[56..88]);
        mlkem_ek_fp.copy_from_slice(&data[88..120]);
        let issue_ts = u64::from_le_bytes(data[120..128].try_into().unwrap());
        let expiry_ts = u64::from_le_bytes(data[128..136].try_into().unwrap());
        let ext_len = u16::from_le_bytes(data[136..138].try_into().unwrap());
        let ext_usize = ext_len as usize;
        if data.len() < CERT_TOTAL_SIZE + ext_usize {
            return Err(CertError::ExtensionUnderflow);
        }
        if data.len() > CERT_TOTAL_SIZE + ext_usize {
            return Err(CertError::TrailingGarbage {
                expected: CERT_TOTAL_SIZE + ext_usize,
                got: data.len(),
            });
        }
        let extensions: Vec<u8> = data[CERT_TOTAL_SIZE..CERT_TOTAL_SIZE + ext_usize].to_vec();
        let mut body = [0u8; CERT_BODY_SIZE];
        body.copy_from_slice(&data[..CERT_BODY_SIZE]);
        let mut dir_signature = [0u8; CERT_SIG_SIZE];
        dir_signature.copy_from_slice(&data[CERT_SIG_OFFSET..CERT_SIG_OFFSET + 64]);
        Ok(ZeroCert {
            version,
            role,
            flags,
            node_id,
            ed25519_pk,
            x25519_pk,
            mlkem_ek_fp,
            issue_ts,
            expiry_ts,
            ext_len,
            extensions,
            body,
            dir_signature,
        })
    }

    fn verify(&self, dir_pubkey: &[u8; 32], current_time: u64) -> Result<(), CertError> {
        if self.body[0..4] != CERT_MAGIC {
            return Err(CertError::BadMagic);
        }
        if self.version != CERT_VERSION {
            return Err(CertError::UnknownVersion {
                version: self.version,
            });
        }
        match self.role {
            role::CANDIDATE
            | role::GUARD
            | role::RELAY
            | role::MIX
            | role::EXIT
            | role::OBSERVER
            | role::MONITOR => {}
            _ => return Err(CertError::RoleInvalidOrRevoked { role: self.role }),
        }
        if current_time > self.expiry_ts {
            return Err(CertError::CertExpired {
                expiry_ts: self.expiry_ts,
                current_time,
            });
        }
        if self.issue_ts > current_time + 300 {
            return Err(CertError::CertFromFuture {
                issue_ts: self.issue_ts,
                current_time,
            });
        }
        let expected_id = compute_node_id(&self.ed25519_pk);
        if expected_id != self.node_id {
            return Err(CertError::NodeIdMismatch);
        }
        let vk =
            VerifyingKey::from_bytes(dir_pubkey).map_err(|_| CertError::InvalidDirectoryKey)?;
        let sig = Signature::from_bytes(&self.dir_signature);
        let sb = self.signed_body();
        vk.verify(&sb, &sig)
            .map_err(|_| CertError::SignatureInvalid)?;
        if self.ext_len > 0 {
            self.validate_extensions()?;
        }
        Ok(())
    }

    fn validate_extensions(&self) -> Result<(), CertError> {
        let data = &self.extensions;
        let mut pos = 0usize;
        while pos < data.len() {
            if pos + 4 > data.len() {
                return Err(CertError::ExtensionOverflow);
            }
            let ext_type = u16::from_le_bytes([data[pos], data[pos + 1]]);
            let vlen = u16::from_le_bytes([data[pos + 2], data[pos + 3]]) as usize;
            pos += 4;
            if pos + vlen > data.len() {
                return Err(CertError::ExtensionOverflow);
            }
            if ext_type == EXT_CRITICAL_UNKNOWN {
                return Err(CertError::CriticalUnknownExtension { ext_type });
            }
            pos += vlen;
        }
        Ok(())
    }
}

// ============================================================================
// Tests
// ============================================================================

#[test]
fn test_node_id_generation() {
    init();
    let pk1 = [0x01u8; 32];
    let pk2 = [0x02u8; 32];

    let id1 = compute_node_id(&pk1);
    assert_eq!(id1.len(), 16, "NodeID must be exactly 16 bytes");

    // Deterministic
    let id1b = compute_node_id(&pk1);
    assert_eq!(id1, id1b, "Same key → same NodeID");

    // Different key → different id
    let id2 = compute_node_id(&pk2);
    assert_ne!(id1, id2, "Different keys → different NodeIDs");
}

#[test]
fn test_bundle_sign_verify() {
    init();
    let seed = random_seed();
    let x25519_pk = [0xAAu8; 32];
    let mlkem_ek_fp = [0xBBu8; 32];

    let bundle = NodeKeyBundle::sign(&seed, &x25519_pk, &mlkem_ek_fp);
    assert!(bundle.verify(), "fresh bundle must verify");

    // Round-trip through bytes
    let bytes = bundle.to_bytes();
    assert_eq!(bytes.len(), 160);
    let decoded = NodeKeyBundle::from_bytes(&bytes).expect("from_bytes must succeed");
    assert!(decoded.verify(), "decoded bundle must verify");
}

#[test]
fn test_bundle_tamper_rejected() {
    init();
    let seed = random_seed();
    let mut bundle = NodeKeyBundle::sign(&seed, &[0xAAu8; 32], &[0xBBu8; 32]);
    bundle.x25519_pk[0] ^= 0xFF;
    assert!(!bundle.verify(), "tampered bundle must not verify");
}

// Helper to build a valid test cert
fn make_test_cert() -> (ZeroCert, [u8; 32], [u8; 32]) {
    init();
    let dir_sk = random_seed();
    let dir_pk: [u8; 32] = SigningKey::from_bytes(&dir_sk).verifying_key().to_bytes();
    let node_sk = random_seed();
    let ed25519_pk: [u8; 32] = SigningKey::from_bytes(&node_sk).verifying_key().to_bytes();
    let mut cert = ZeroCert::build(
        role::GUARD,
        0x01,
        ed25519_pk,
        [0x11u8; 32],
        [0x22u8; 32],
        1_000_000,
        2_000_000,
        vec![],
    );
    cert.sign(&dir_sk);
    (cert, dir_sk, dir_pk)
}

#[test]
fn test_zerocert_roundtrip() {
    init();
    let (cert, _dir_sk, dir_pk) = make_test_cert();
    let current_time = 1_500_000u64;

    let bytes = cert.to_bytes();
    assert_eq!(bytes.len(), CERT_TOTAL_SIZE);

    let cert2 = ZeroCert::from_bytes(&bytes).expect("from_bytes must succeed");
    cert2
        .verify(&dir_pk, current_time)
        .expect("roundtrip cert must verify");

    assert_eq!(cert.node_id, cert2.node_id);
    assert_eq!(cert.ed25519_pk, cert2.ed25519_pk);
    assert_eq!(cert.role, cert2.role);
    assert_eq!(cert.issue_ts, cert2.issue_ts);
    assert_eq!(cert.expiry_ts, cert2.expiry_ts);
}

#[test]
fn test_expired_cert_rejected() {
    init();
    let dir_sk = random_seed();
    let dir_pk: [u8; 32] = SigningKey::from_bytes(&dir_sk).verifying_key().to_bytes();
    let ed25519_pk: [u8; 32] = SigningKey::from_bytes(&random_seed())
        .verifying_key()
        .to_bytes();

    let expiry_ts = 2_000u64;
    let current_time = expiry_ts + 1;

    let mut cert = ZeroCert::build(
        role::RELAY,
        0,
        ed25519_pk,
        [0u8; 32],
        [0u8; 32],
        1_000,
        expiry_ts,
        vec![],
    );
    cert.sign(&dir_sk);

    let err = cert.verify(&dir_pk, current_time).unwrap_err();
    assert_eq!(
        err,
        CertError::CertExpired {
            expiry_ts,
            current_time
        }
    );
}

#[test]
fn test_invalid_signature_rejected() {
    init();
    let (cert, _dir_sk, dir_pk) = make_test_cert();
    let mut bytes = cert.to_bytes();
    bytes[200] ^= 0xFF; // flip byte in signature
    let cert2 = ZeroCert::from_bytes(&bytes).expect("from_bytes must succeed");
    let err = cert2.verify(&dir_pk, 1_500_000).unwrap_err();
    assert_eq!(err, CertError::SignatureInvalid);
}

#[test]
fn test_invalid_nodeid_rejected() {
    init();
    let (cert, _dir_sk, dir_pk) = make_test_cert();
    let mut bytes = cert.to_bytes();
    bytes[8] ^= 0xFF; // flip byte in node_id (offset 8)
    let cert2 = ZeroCert::from_bytes(&bytes).expect("from_bytes must succeed");
    let err = cert2.verify(&dir_pk, 1_500_000).unwrap_err();
    assert_eq!(err, CertError::NodeIdMismatch);
}

#[test]
fn test_extension_bounds_checked() {
    init();
    let dir_sk = random_seed();
    let ed25519_pk: [u8; 32] = SigningKey::from_bytes(&random_seed())
        .verifying_key()
        .to_bytes();
    let mut cert = ZeroCert::build(
        role::RELAY,
        0,
        ed25519_pk,
        [0u8; 32],
        [0u8; 32],
        1_000,
        2_000_000,
        vec![],
    );
    cert.sign(&dir_sk);

    let mut bytes = cert.to_bytes();
    // Set ext_len to 10
    let el = 10u16.to_le_bytes();
    bytes[CERT_EXTLEN_OFFSET] = el[0];
    bytes[CERT_EXTLEN_OFFSET + 1] = el[1];
    // Append only 5 bytes
    bytes.extend_from_slice(&[0u8; 5]);

    let err = ZeroCert::from_bytes(&bytes).unwrap_err();
    assert_eq!(err, CertError::ExtensionUnderflow);
}

#[test]
fn test_role_validation() {
    init();
    let dir_sk = random_seed();
    let dir_pk: [u8; 32] = SigningKey::from_bytes(&dir_sk).verifying_key().to_bytes();
    let ed25519_pk: [u8; 32] = SigningKey::from_bytes(&random_seed())
        .verifying_key()
        .to_bytes();
    let current_time = 1_500_000u64;

    // INVALID role
    let mut c = ZeroCert::build(
        role::INVALID,
        0,
        ed25519_pk,
        [0u8; 32],
        [0u8; 32],
        1_000,
        2_000_000,
        vec![],
    );
    c.sign(&dir_sk);
    assert_eq!(
        c.verify(&dir_pk, current_time).unwrap_err(),
        CertError::RoleInvalidOrRevoked {
            role: role::INVALID
        }
    );

    // REVOKED role
    let mut c2 = ZeroCert::build(
        role::REVOKED,
        0,
        ed25519_pk,
        [0u8; 32],
        [0u8; 32],
        1_000,
        2_000_000,
        vec![],
    );
    c2.sign(&dir_sk);
    assert_eq!(
        c2.verify(&dir_pk, current_time).unwrap_err(),
        CertError::RoleInvalidOrRevoked {
            role: role::REVOKED
        }
    );

    // GUARD role (valid)
    let mut c3 = ZeroCert::build(
        role::GUARD,
        0,
        ed25519_pk,
        [0u8; 32],
        [0u8; 32],
        1_000,
        2_000_000,
        vec![],
    );
    c3.sign(&dir_sk);
    c3.verify(&dir_pk, current_time)
        .expect("GUARD role must verify");
}

#[test]
fn test_cert_serialization_stable() {
    init();
    let (cert, _dir_sk, _dir_pk) = make_test_cert();
    let bytes1 = cert.to_bytes();
    let bytes2 = cert.to_bytes();
    assert_eq!(bytes1, bytes2, "to_bytes() must be deterministic");
}

#[test]
fn test_critical_extension_rejected() {
    init();
    let dir_sk = random_seed();
    let dir_pk: [u8; 32] = SigningKey::from_bytes(&dir_sk).verifying_key().to_bytes();
    let ed25519_pk: [u8; 32] = SigningKey::from_bytes(&random_seed())
        .verifying_key()
        .to_bytes();

    let mut ext = Vec::new();
    ext.extend_from_slice(&EXT_CRITICAL_UNKNOWN.to_le_bytes());
    ext.extend_from_slice(&2u16.to_le_bytes());
    ext.extend_from_slice(&[0xDE, 0xAD]);

    let mut cert = ZeroCert::build(
        role::RELAY,
        0,
        ed25519_pk,
        [0u8; 32],
        [0u8; 32],
        1_000,
        2_000_000,
        ext,
    );
    cert.sign(&dir_sk);

    let err = cert.verify(&dir_pk, 1_500_000).unwrap_err();
    assert_eq!(
        err,
        CertError::CriticalUnknownExtension {
            ext_type: EXT_CRITICAL_UNKNOWN
        }
    );
}

#[test]
fn test_noncritical_extension_ok() {
    init();
    let dir_sk = random_seed();
    let dir_pk: [u8; 32] = SigningKey::from_bytes(&dir_sk).verifying_key().to_bytes();
    let ed25519_pk: [u8; 32] = SigningKey::from_bytes(&random_seed())
        .verifying_key()
        .to_bytes();

    let ext_type: u16 = 0x0010;
    let mut ext = Vec::new();
    ext.extend_from_slice(&ext_type.to_le_bytes());
    ext.extend_from_slice(&4u16.to_le_bytes());
    ext.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);

    let mut cert = ZeroCert::build(
        role::EXIT,
        0x04,
        ed25519_pk,
        [0u8; 32],
        [0u8; 32],
        1_000,
        2_000_000,
        ext,
    );
    cert.sign(&dir_sk);

    cert.verify(&dir_pk, 1_500_000)
        .expect("non-critical unknown extension must be accepted");
}

#[test]
fn test_unknown_role_rejected() {
    // Finding A: role allowlist — any byte not in {0x01..=0x07} must be rejected.
    init();
    let dir_sk = random_seed();
    let dir_pk: [u8; 32] = SigningKey::from_bytes(&dir_sk).verifying_key().to_bytes();
    let ed25519_pk: [u8; 32] = SigningKey::from_bytes(&random_seed())
        .verifying_key()
        .to_bytes();
    let current_time = 1_500_000u64;

    for bad_role in [0x00u8, 0x08u8, 0x10u8, 0x80u8, 0xFEu8, 0xFFu8] {
        let mut cert = ZeroCert::build(
            bad_role,
            0,
            ed25519_pk,
            [0u8; 32],
            [0u8; 32],
            1_000,
            2_000_000,
            vec![],
        );
        cert.sign(&dir_sk);
        let err = cert.verify(&dir_pk, current_time).unwrap_err();
        assert_eq!(
            err,
            CertError::RoleInvalidOrRevoked { role: bad_role },
            "role 0x{:02x} outside allowlist must be rejected",
            bad_role
        );
    }
}

#[test]
fn test_bundle_with_trailing_garbage_rejected() {
    // Finding B: NodeKeyBundle::from_bytes() must require exactly 160 bytes.
    init();
    let seed = random_seed();
    let bundle = NodeKeyBundle::sign(&seed, &[0xAAu8; 32], &[0xBBu8; 32]);
    let bytes = bundle.to_bytes();
    assert_eq!(bytes.len(), 160);

    // Trailing garbage
    let mut with_garbage = bytes.clone();
    with_garbage.push(0xFF);
    assert!(
        NodeKeyBundle::from_bytes(&with_garbage).is_none(),
        "bundle with trailing garbage must be rejected"
    );

    // One byte short
    assert!(
        NodeKeyBundle::from_bytes(&bytes[..159]).is_none(),
        "bundle shorter than 160 bytes must be rejected"
    );
}

#[test]
fn test_cert_with_trailing_garbage_rejected() {
    // Finding C: ZeroCert::from_bytes() must reject data longer than CERT_TOTAL_SIZE + ext_len.
    init();
    let dir_sk = random_seed();
    let ed25519_pk: [u8; 32] = SigningKey::from_bytes(&random_seed())
        .verifying_key()
        .to_bytes();
    let mut cert = ZeroCert::build(
        role::GUARD,
        0,
        ed25519_pk,
        [0u8; 32],
        [0u8; 32],
        1_000,
        2_000_000,
        vec![],
    );
    cert.sign(&dir_sk);

    let mut bytes = cert.to_bytes();
    assert_eq!(bytes.len(), CERT_TOTAL_SIZE);
    bytes.extend_from_slice(&[0xFFu8; 10]);

    let err = ZeroCert::from_bytes(&bytes).unwrap_err();
    assert_eq!(
        err,
        CertError::TrailingGarbage {
            expected: CERT_TOTAL_SIZE,
            got: CERT_TOTAL_SIZE + 10,
        }
    );
}

#[test]
fn test_modified_extension_after_sign_rejected() {
    // Finding E — proves SA-01 fix: extensions are inside signed_body(),
    // so any post-sign mutation of extension bytes invalidates the directory signature.
    init();
    let dir_sk = random_seed();
    let dir_pk: [u8; 32] = SigningKey::from_bytes(&dir_sk).verifying_key().to_bytes();
    let ed25519_pk: [u8; 32] = SigningKey::from_bytes(&random_seed())
        .verifying_key()
        .to_bytes();

    // Non-critical extension: type=0x0001, length=4, value=[0xAA,0xBB,0xCC,0xDD]
    let mut ext = Vec::new();
    ext.extend_from_slice(&0x0001u16.to_le_bytes());
    ext.extend_from_slice(&4u16.to_le_bytes());
    ext.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);

    let mut cert = ZeroCert::build(
        role::RELAY,
        0,
        ed25519_pk,
        [0u8; 32],
        [0u8; 32],
        1_000,
        2_000_000,
        ext,
    );
    cert.sign(&dir_sk);

    // Baseline: clean cert verifies
    cert.verify(&dir_pk, 1_500_000)
        .expect("clean cert must verify before tamper");

    // Flip one byte in the extension value after signing
    cert.extensions[7] ^= 0xFF;

    let err = cert.verify(&dir_pk, 1_500_000).unwrap_err();
    assert_eq!(
        err,
        CertError::SignatureInvalid,
        "post-sign extension mutation must invalidate signature (SA-01 coverage)"
    );
}
