//! ZeroCert v1 — directory-issued node certificate.
//!
//! Binary layout (264 bytes fixed header, followed by ext_len bytes):
#![allow(dead_code)]
//!
//! ```text
//! Offset  Size  Field
//! 0       4     magic = b"ZCRT"
//! 4       1     version = 0x01
//! 5       1     role
//! 6       1     flags
//! 7       1     _reserved = 0x00
//! 8       16    node_id = BLAKE2b-128(ed25519_pk)
//! 24      32    ed25519_pk
//! 56      32    x25519_pk
//! 88      32    mlkem_ek_fp = SHA-256(mlkem_ek_bytes)
//! 120     8     issue_ts (u64 LE)
//! 128     8     expiry_ts (u64 LE)
//! 136     2     ext_len (u16 LE)
//! 138     2     _reserved2 = 0x0000
//! 140     60    _padding (zeros)
//! 200     64    dir_signature
//! --- extension block (ext_len bytes) ---
//! ```
//!
//! IMPORTANT: signed body = body[0..140] + extension_block
//! (NOT body[0..136] as the raw spec says).

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Role codes
// ---------------------------------------------------------------------------

pub mod role {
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

// ---------------------------------------------------------------------------
// Flags
// ---------------------------------------------------------------------------

pub mod flags {
    pub const TLS_CAPABLE: u8 = 0x01;
    pub const IPV6_CAPABLE: u8 = 0x02;
    pub const EXIT_ALLOWED: u8 = 0x04;
    pub const MONITOR_TRUSTED: u8 = 0x08;
}

// ---------------------------------------------------------------------------
// Extension type constants
// ---------------------------------------------------------------------------

/// Any extension with this type MUST be understood; reject cert if not.
pub const EXT_CRITICAL_UNKNOWN: u16 = 0x00FF;

// ---------------------------------------------------------------------------
// Layout constants
// ---------------------------------------------------------------------------

const CERT_MAGIC_OFFSET: usize = 0;
const CERT_VERSION_OFFSET: usize = 4;
const CERT_ROLE_OFFSET: usize = 5;
const CERT_FLAGS_OFFSET: usize = 6;
// reserved byte at 7
const CERT_NODEID_OFFSET: usize = 8;
const CERT_ED25519_OFFSET: usize = 24;
const CERT_X25519_OFFSET: usize = 56;
const CERT_MLKEM_OFFSET: usize = 88;
const CERT_ISSUE_OFFSET: usize = 120;
const CERT_EXPIRY_OFFSET: usize = 128;
const CERT_EXTLEN_OFFSET: usize = 136;
// _reserved2 at 138..140
// padding at 140..200
const CERT_SIG_OFFSET: usize = 200;

/// The body is the first 200 bytes (everything before the signature).
const CERT_BODY_SIZE: usize = 200;
/// Signature field size.
const CERT_SIG_SIZE: usize = 64;
/// Total fixed-header size (body + signature).
pub const CERT_TOTAL_SIZE: usize = 264;
/// Signed body end offset: covers up through _reserved2 (NOT the padding).
const CERT_SIGNED_BODY_END: usize = 140;

const CERT_MAGIC: [u8; 4] = *b"ZCRT";
const CERT_VERSION: u8 = 0x01;

// ---------------------------------------------------------------------------
// CertError
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertError {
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

impl std::fmt::Display for CertError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CertError::TooShort { expected, got } => write!(
                f,
                "cert too short: expected {} bytes, got {}",
                expected, got
            ),
            CertError::BadMagic => write!(f, "cert magic mismatch: expected ZCRT"),
            CertError::UnknownVersion { version } => {
                write!(f, "cert has unknown version 0x{:02x}", version)
            }
            CertError::RoleInvalidOrRevoked { role } => {
                write!(f, "cert role 0x{:02x} is invalid or revoked", role)
            }
            CertError::CertExpired {
                expiry_ts,
                current_time,
            } => write!(
                f,
                "cert expired at {} (current time {})",
                expiry_ts, current_time
            ),
            CertError::CertFromFuture {
                issue_ts,
                current_time,
            } => write!(
                f,
                "cert issued in future: issue_ts={} current_time={}",
                issue_ts, current_time
            ),
            CertError::NodeIdMismatch => {
                write!(f, "cert node_id does not match BLAKE2b-128(ed25519_pk)")
            }
            CertError::SignatureInvalid => {
                write!(f, "cert directory signature verification failed")
            }
            CertError::CriticalUnknownExtension { ext_type } => write!(
                f,
                "cert contains critical unknown extension type 0x{:04x}",
                ext_type
            ),
            CertError::ExtensionUnderflow => {
                write!(f, "cert ext_len points past end of data (underflow)")
            }
            CertError::ExtensionOverflow => {
                write!(f, "cert extension block exceeds available data (overflow)")
            }
            CertError::TrailingGarbage { expected, got } => write!(
                f,
                "cert has trailing garbage: expected {} bytes, got {}",
                expected, got
            ),
            CertError::InvalidDirectoryKey => write!(f, "directory public key is invalid"),
        }
    }
}

// ---------------------------------------------------------------------------
// ZeroCert
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct ZeroCert {
    pub version: u8,
    pub role: u8,
    pub flags: u8,
    pub node_id: [u8; 16],
    pub ed25519_pk: [u8; 32],
    pub x25519_pk: [u8; 32],
    pub mlkem_ek_fp: [u8; 32],
    pub issue_ts: u64,
    pub expiry_ts: u64,
    pub ext_len: u16,
    pub extensions: Vec<u8>,

    // private storage of raw bytes (body only, 200 bytes)
    body: [u8; CERT_BODY_SIZE],
    dir_signature: [u8; CERT_SIG_SIZE],
}

impl std::fmt::Debug for ZeroCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZeroCert")
            .field("version", &self.version)
            .field("role", &self.role)
            .field("flags", &self.flags)
            .field("node_id", &hex::encode(self.node_id))
            .field("ed25519_pk", &hex::encode(self.ed25519_pk))
            .field("x25519_pk", &hex::encode(self.x25519_pk))
            .field("mlkem_ek_fp", &hex::encode(self.mlkem_ek_fp))
            .field("issue_ts", &self.issue_ts)
            .field("expiry_ts", &self.expiry_ts)
            .field("ext_len", &self.ext_len)
            .finish()
    }
}

impl ZeroCert {
    // ------------------------------------------------------------------
    // Parsing
    // ------------------------------------------------------------------

    /// Parse a `ZeroCert` from raw bytes.
    pub fn from_bytes(data: &[u8]) -> Result<Self, CertError> {
        if data.len() < CERT_TOTAL_SIZE {
            return Err(CertError::TooShort {
                expected: CERT_TOTAL_SIZE,
                got: data.len(),
            });
        }

        // Magic
        if data[CERT_MAGIC_OFFSET..CERT_MAGIC_OFFSET + 4] != CERT_MAGIC {
            return Err(CertError::BadMagic);
        }

        // Version
        let version = data[CERT_VERSION_OFFSET];
        if version != CERT_VERSION {
            return Err(CertError::UnknownVersion { version });
        }

        let role = data[CERT_ROLE_OFFSET];
        let flags = data[CERT_FLAGS_OFFSET];

        let mut node_id = [0u8; 16];
        let mut ed25519_pk = [0u8; 32];
        let mut x25519_pk = [0u8; 32];
        let mut mlkem_ek_fp = [0u8; 32];

        node_id.copy_from_slice(&data[CERT_NODEID_OFFSET..CERT_NODEID_OFFSET + 16]);
        ed25519_pk.copy_from_slice(&data[CERT_ED25519_OFFSET..CERT_ED25519_OFFSET + 32]);
        x25519_pk.copy_from_slice(&data[CERT_X25519_OFFSET..CERT_X25519_OFFSET + 32]);
        mlkem_ek_fp.copy_from_slice(&data[CERT_MLKEM_OFFSET..CERT_MLKEM_OFFSET + 32]);

        let issue_ts = u64::from_le_bytes(
            data[CERT_ISSUE_OFFSET..CERT_ISSUE_OFFSET + 8]
                .try_into()
                .unwrap(),
        );
        let expiry_ts = u64::from_le_bytes(
            data[CERT_EXPIRY_OFFSET..CERT_EXPIRY_OFFSET + 8]
                .try_into()
                .unwrap(),
        );
        let ext_len = u16::from_le_bytes(
            data[CERT_EXTLEN_OFFSET..CERT_EXTLEN_OFFSET + 2]
                .try_into()
                .unwrap(),
        );

        // Extension block bounds check — exact size required (no trailing garbage)
        let ext_len_usize = ext_len as usize;
        if data.len() < CERT_TOTAL_SIZE + ext_len_usize {
            return Err(CertError::ExtensionUnderflow);
        }
        if data.len() > CERT_TOTAL_SIZE + ext_len_usize {
            return Err(CertError::TrailingGarbage {
                expected: CERT_TOTAL_SIZE + ext_len_usize,
                got: data.len(),
            });
        }

        let extensions: Vec<u8> = data[CERT_TOTAL_SIZE..CERT_TOTAL_SIZE + ext_len_usize].to_vec();

        let mut body = [0u8; CERT_BODY_SIZE];
        body.copy_from_slice(&data[..CERT_BODY_SIZE]);

        let mut dir_signature = [0u8; CERT_SIG_SIZE];
        dir_signature.copy_from_slice(&data[CERT_SIG_OFFSET..CERT_SIG_OFFSET + CERT_SIG_SIZE]);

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

    // ------------------------------------------------------------------
    // Serialisation
    // ------------------------------------------------------------------

    /// Serialise to bytes: fixed 264-byte header + extension block.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(CERT_TOTAL_SIZE + self.extensions.len());
        out.extend_from_slice(&self.body);
        out.extend_from_slice(&self.dir_signature);
        out.extend_from_slice(&self.extensions);
        out
    }

    // ------------------------------------------------------------------
    // Signed body
    // ------------------------------------------------------------------

    /// Returns the bytes that the directory signature covers:
    ///   body[0..CERT_SIGNED_BODY_END] (140 bytes) ++ extension_block
    pub fn signed_body(&self) -> Vec<u8> {
        let mut sb = Vec::with_capacity(CERT_SIGNED_BODY_END + self.extensions.len());
        sb.extend_from_slice(&self.body[..CERT_SIGNED_BODY_END]);
        sb.extend_from_slice(&self.extensions);
        sb
    }

    // ------------------------------------------------------------------
    // Verification
    // ------------------------------------------------------------------

    /// Verify the certificate against a directory public key and current time.
    ///
    /// Checks performed in order:
    /// 1. magic == b"ZCRT"
    /// 2. version == 0x01
    /// 3. role != INVALID (0x00) and role != REVOKED (0xFF)
    /// 4. current_time <= expiry_ts
    /// 5. issue_ts <= current_time + 300
    /// 6. BLAKE2b-128(ed25519_pk) == node_id
    /// 7. Ed25519 signature over signed_body() verifies with dir_pubkey
    /// 8. Extension validation
    pub fn verify(&self, dir_pubkey: &[u8; 32], current_time: u64) -> Result<(), CertError> {
        // 1. Magic (already checked in from_bytes, but verify on ZeroCert too)
        if self.body[CERT_MAGIC_OFFSET..CERT_MAGIC_OFFSET + 4] != CERT_MAGIC {
            return Err(CertError::BadMagic);
        }

        // 2. Version
        if self.version != CERT_VERSION {
            return Err(CertError::UnknownVersion {
                version: self.version,
            });
        }

        // 3. Role — explicit allowlist; every byte outside {0x01..=0x07} is rejected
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

        // 4. Expiry
        if current_time > self.expiry_ts {
            return Err(CertError::CertExpired {
                expiry_ts: self.expiry_ts,
                current_time,
            });
        }

        // 5. Issue timestamp (allow 300 s clock skew)
        if self.issue_ts > current_time + 300 {
            return Err(CertError::CertFromFuture {
                issue_ts: self.issue_ts,
                current_time,
            });
        }

        // 6. NodeID integrity
        let expected_id = crate::identity::compute_node_id(&self.ed25519_pk);
        if expected_id != self.node_id {
            return Err(CertError::NodeIdMismatch);
        }

        // 7. Signature
        let vk =
            VerifyingKey::from_bytes(dir_pubkey).map_err(|_| CertError::InvalidDirectoryKey)?;
        let sig = Signature::from_bytes(&self.dir_signature);
        let sb = self.signed_body();
        vk.verify(&sb, &sig)
            .map_err(|_| CertError::SignatureInvalid)?;

        // 8. Extension validation
        if self.ext_len > 0 {
            self.validate_extensions()?;
        }

        Ok(())
    }

    // ------------------------------------------------------------------
    // Extension validation
    // ------------------------------------------------------------------

    fn validate_extensions(&self) -> Result<(), CertError> {
        let data = &self.extensions;
        let mut pos = 0usize;
        while pos < data.len() {
            // Each extension: type(u16 LE) || length(u16 LE) || value(length bytes)
            if pos + 4 > data.len() {
                return Err(CertError::ExtensionOverflow);
            }
            let ext_type = u16::from_le_bytes([data[pos], data[pos + 1]]);
            let ext_value_len = u16::from_le_bytes([data[pos + 2], data[pos + 3]]) as usize;
            pos += 4;
            if pos + ext_value_len > data.len() {
                return Err(CertError::ExtensionOverflow);
            }
            // Any extension with type EXT_CRITICAL_UNKNOWN (0x00FF) is critical
            // and unknown → reject
            if ext_type == EXT_CRITICAL_UNKNOWN {
                return Err(CertError::CriticalUnknownExtension { ext_type });
            }
            pos += ext_value_len;
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // Builder
    // ------------------------------------------------------------------

    /// Build a new (unsigned) ZeroCert.
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        role: u8,
        flags: u8,
        ed25519_pk: [u8; 32],
        x25519_pk: [u8; 32],
        mlkem_ek_fp: [u8; 32],
        issue_ts: u64,
        expiry_ts: u64,
        extensions: Vec<u8>,
    ) -> Self {
        let node_id = crate::identity::compute_node_id(&ed25519_pk);
        assert!(
            extensions.len() <= u16::MAX as usize,
            "extension block too large ({} bytes); maximum is 65535",
            extensions.len()
        );
        let ext_len = extensions.len() as u16;

        let mut body = [0u8; CERT_BODY_SIZE];
        body[0..4].copy_from_slice(&CERT_MAGIC);
        body[4] = CERT_VERSION;
        body[5] = role;
        body[6] = flags;
        body[7] = 0x00; // _reserved
        body[8..24].copy_from_slice(&node_id);
        body[24..56].copy_from_slice(&ed25519_pk);
        body[56..88].copy_from_slice(&x25519_pk);
        body[88..120].copy_from_slice(&mlkem_ek_fp);
        body[120..128].copy_from_slice(&issue_ts.to_le_bytes());
        body[128..136].copy_from_slice(&expiry_ts.to_le_bytes());
        body[136..138].copy_from_slice(&ext_len.to_le_bytes());
        body[138..140].copy_from_slice(&[0x00, 0x00]); // _reserved2
                                                       // body[140..200] is the padding — already zero from array initialisation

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

    // ------------------------------------------------------------------
    // Signing
    // ------------------------------------------------------------------

    /// Sign this certificate with the directory's Ed25519 signing key seed.
    /// Stores the resulting signature in `dir_signature`.
    pub fn sign(&mut self, dir_sk_seed: &[u8; 32]) {
        let signing_key = SigningKey::from_bytes(dir_sk_seed);
        let sb = self.signed_body();
        let sig: Signature = signing_key.sign(&sb);
        self.dir_signature.copy_from_slice(&sig.to_bytes());
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    pub fn role_name(&self) -> &'static str {
        match self.role {
            role::INVALID => "invalid",
            role::CANDIDATE => "candidate",
            role::GUARD => "guard",
            role::RELAY => "relay",
            role::MIX => "mix",
            role::EXIT => "exit",
            role::OBSERVER => "observer",
            role::MONITOR => "monitor",
            role::REVOKED => "revoked",
            _ => "unknown",
        }
    }

    pub fn can_carry_user_traffic(&self) -> bool {
        matches!(
            self.role,
            role::GUARD | role::RELAY | role::MIX | role::EXIT
        )
    }
}

// ---------------------------------------------------------------------------
// Standalone verify function
// ---------------------------------------------------------------------------

/// Verify a `ZeroCert` (convenience wrapper around `ZeroCert::verify`).
pub fn verify_certificate(
    cert: &ZeroCert,
    dir_pubkey: &[u8; 32],
    current_time: u64,
) -> Result<(), CertError> {
    cert.verify(dir_pubkey, current_time)
}

// ---------------------------------------------------------------------------
// ML-KEM fingerprint helper
// ---------------------------------------------------------------------------

/// Compute the ML-KEM encapsulation-key fingerprint: SHA-256(mlkem_ek_bytes).
pub fn compute_mlkem_ek_fp(mlkem_ek_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(mlkem_ek_bytes);
    let result = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn init() {}

    /// Generate a random Ed25519 signing key seed.
    fn random_seed() -> [u8; 32] {
        use rand::RngCore;
        let mut seed = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut seed);
        seed
    }

    /// Build a default valid cert and the directory keypair.
    fn make_cert_and_dir_keys() -> (ZeroCert, [u8; 32], [u8; 32]) {
        init();
        let dir_sk_seed = random_seed();
        let dir_signing = SigningKey::from_bytes(&dir_sk_seed);
        let dir_pk: [u8; 32] = dir_signing.verifying_key().to_bytes();

        let node_sk_seed = random_seed();
        let node_signing = SigningKey::from_bytes(&node_sk_seed);
        let ed25519_pk: [u8; 32] = node_signing.verifying_key().to_bytes();

        let x25519_pk = [0x11u8; 32];
        let mlkem_ek_fp = [0x22u8; 32];
        let issue_ts = 1_000_000u64;
        let expiry_ts = 2_000_000u64;

        let mut cert = ZeroCert::build(
            role::GUARD,
            flags::TLS_CAPABLE,
            ed25519_pk,
            x25519_pk,
            mlkem_ek_fp,
            issue_ts,
            expiry_ts,
            vec![],
        );
        cert.sign(&dir_sk_seed);
        (cert, dir_sk_seed, dir_pk)
    }

    #[test]
    fn test_zerocert_roundtrip() {
        init();
        let (cert, _dir_sk, dir_pk) = make_cert_and_dir_keys();
        let current_time = 1_500_000u64;

        let bytes = cert.to_bytes();
        assert_eq!(
            bytes.len(),
            CERT_TOTAL_SIZE,
            "serialised size must be CERT_TOTAL_SIZE"
        );

        let cert2 = ZeroCert::from_bytes(&bytes).expect("from_bytes must succeed");
        cert2
            .verify(&dir_pk, current_time)
            .expect("roundtrip cert must verify");

        assert_eq!(cert.node_id, cert2.node_id);
        assert_eq!(cert.ed25519_pk, cert2.ed25519_pk);
        assert_eq!(cert.role, cert2.role);
        assert_eq!(cert.flags, cert2.flags);
        assert_eq!(cert.issue_ts, cert2.issue_ts);
        assert_eq!(cert.expiry_ts, cert2.expiry_ts);
    }

    #[test]
    fn test_expired_cert_rejected() {
        init();
        let dir_sk_seed = random_seed();
        let dir_signing = SigningKey::from_bytes(&dir_sk_seed);
        let dir_pk: [u8; 32] = dir_signing.verifying_key().to_bytes();

        let node_sk_seed = random_seed();
        let node_signing = SigningKey::from_bytes(&node_sk_seed);
        let ed25519_pk: [u8; 32] = node_signing.verifying_key().to_bytes();

        let issue_ts = 1_000u64;
        let expiry_ts = 2_000u64;
        let current_time = expiry_ts + 1; // one second past expiry

        let mut cert = ZeroCert::build(
            role::RELAY,
            0,
            ed25519_pk,
            [0u8; 32],
            [0u8; 32],
            issue_ts,
            expiry_ts,
            vec![],
        );
        cert.sign(&dir_sk_seed);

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
        let (cert, _dir_sk, dir_pk) = make_cert_and_dir_keys();
        let mut bytes = cert.to_bytes();

        // Flip one byte in the signature region (offset 200)
        bytes[200] ^= 0xFF;

        let cert2 = ZeroCert::from_bytes(&bytes).expect("from_bytes must succeed");
        let err = cert2.verify(&dir_pk, 1_500_000).unwrap_err();
        assert_eq!(err, CertError::SignatureInvalid);
    }

    #[test]
    fn test_invalid_nodeid_rejected() {
        init();
        let (cert, _dir_sk, dir_pk) = make_cert_and_dir_keys();
        let mut bytes = cert.to_bytes();

        // Flip a byte in the node_id field (offset 8)
        bytes[8] ^= 0xFF;

        let cert2 = ZeroCert::from_bytes(&bytes).expect("from_bytes must succeed");
        let err = cert2.verify(&dir_pk, 1_500_000).unwrap_err();
        // NodeIdMismatch is checked before signature; both are possible here
        // depending on whether the corrupted node_id happens to match.
        // Since we corrupted it, NodeIdMismatch should come first.
        assert_eq!(err, CertError::NodeIdMismatch);
    }

    #[test]
    fn test_extension_bounds_checked() {
        init();
        let dir_sk_seed = random_seed();
        let node_sk_seed = random_seed();
        let node_signing = SigningKey::from_bytes(&node_sk_seed);
        let ed25519_pk: [u8; 32] = node_signing.verifying_key().to_bytes();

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
        cert.sign(&dir_sk_seed);

        // Serialise, then set ext_len=10 but only append 5 extension bytes
        let mut bytes = cert.to_bytes();
        // Set ext_len field to 10
        let el_bytes = 10u16.to_le_bytes();
        bytes[CERT_EXTLEN_OFFSET] = el_bytes[0];
        bytes[CERT_EXTLEN_OFFSET + 1] = el_bytes[1];
        // Append only 5 bytes of extension data
        bytes.extend_from_slice(&[0u8; 5]);

        let err = ZeroCert::from_bytes(&bytes).unwrap_err();
        assert_eq!(err, CertError::ExtensionUnderflow);
    }

    #[test]
    fn test_role_validation() {
        init();
        let dir_sk_seed = random_seed();
        let dir_signing = SigningKey::from_bytes(&dir_sk_seed);
        let dir_pk: [u8; 32] = dir_signing.verifying_key().to_bytes();

        let node_sk_seed = random_seed();
        let node_signing = SigningKey::from_bytes(&node_sk_seed);
        let ed25519_pk: [u8; 32] = node_signing.verifying_key().to_bytes();

        let current_time = 1_500_000u64;

        // role=0x00 → RoleInvalidOrRevoked
        let mut cert_invalid = ZeroCert::build(
            role::INVALID,
            0,
            ed25519_pk,
            [0u8; 32],
            [0u8; 32],
            1_000,
            2_000_000,
            vec![],
        );
        cert_invalid.sign(&dir_sk_seed);
        let err = cert_invalid.verify(&dir_pk, current_time).unwrap_err();
        assert_eq!(
            err,
            CertError::RoleInvalidOrRevoked {
                role: role::INVALID
            }
        );

        // role=0xFF → RoleInvalidOrRevoked
        let mut cert_revoked = ZeroCert::build(
            role::REVOKED,
            0,
            ed25519_pk,
            [0u8; 32],
            [0u8; 32],
            1_000,
            2_000_000,
            vec![],
        );
        cert_revoked.sign(&dir_sk_seed);
        let err2 = cert_revoked.verify(&dir_pk, current_time).unwrap_err();
        assert_eq!(
            err2,
            CertError::RoleInvalidOrRevoked {
                role: role::REVOKED
            }
        );

        // role=0x02 (GUARD) → OK
        let mut cert_guard = ZeroCert::build(
            role::GUARD,
            0,
            ed25519_pk,
            [0u8; 32],
            [0u8; 32],
            1_000,
            2_000_000,
            vec![],
        );
        cert_guard.sign(&dir_sk_seed);
        cert_guard
            .verify(&dir_pk, current_time)
            .expect("GUARD role must verify OK");
    }

    #[test]
    fn test_cert_serialization_stable() {
        init();
        let (cert, _dir_sk, _dir_pk) = make_cert_and_dir_keys();

        let bytes1 = cert.to_bytes();
        let bytes2 = cert.to_bytes();
        assert_eq!(bytes1, bytes2, "to_bytes() must be deterministic");
    }

    #[test]
    fn test_critical_extension_rejected() {
        init();
        let dir_sk_seed = random_seed();
        let dir_signing = SigningKey::from_bytes(&dir_sk_seed);
        let dir_pk: [u8; 32] = dir_signing.verifying_key().to_bytes();

        let node_sk_seed = random_seed();
        let node_signing = SigningKey::from_bytes(&node_sk_seed);
        let ed25519_pk: [u8; 32] = node_signing.verifying_key().to_bytes();

        // Build extension block: type=EXT_CRITICAL_UNKNOWN(0x00FF), len=2, value=[0xDE, 0xAD]
        let mut ext_block = Vec::new();
        ext_block.extend_from_slice(&EXT_CRITICAL_UNKNOWN.to_le_bytes()); // type
        ext_block.extend_from_slice(&2u16.to_le_bytes()); // length
        ext_block.extend_from_slice(&[0xDE, 0xAD]); // value

        let mut cert = ZeroCert::build(
            role::RELAY,
            0,
            ed25519_pk,
            [0u8; 32],
            [0u8; 32],
            1_000,
            2_000_000,
            ext_block,
        );
        cert.sign(&dir_sk_seed);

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
        let dir_sk_seed = random_seed();
        let dir_signing = SigningKey::from_bytes(&dir_sk_seed);
        let dir_pk: [u8; 32] = dir_signing.verifying_key().to_bytes();

        let node_sk_seed = random_seed();
        let node_signing = SigningKey::from_bytes(&node_sk_seed);
        let ed25519_pk: [u8; 32] = node_signing.verifying_key().to_bytes();

        // Unknown ext type 0x0010 is NOT critical → should be silently ignored
        let ext_type: u16 = 0x0010;
        let mut ext_block = Vec::new();
        ext_block.extend_from_slice(&ext_type.to_le_bytes());
        ext_block.extend_from_slice(&4u16.to_le_bytes());
        ext_block.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);

        let mut cert = ZeroCert::build(
            role::EXIT,
            flags::EXIT_ALLOWED,
            ed25519_pk,
            [0u8; 32],
            [0u8; 32],
            1_000,
            2_000_000,
            ext_block,
        );
        cert.sign(&dir_sk_seed);

        cert.verify(&dir_pk, 1_500_000)
            .expect("non-critical unknown extension must be accepted");
    }

    #[test]
    fn test_unknown_role_rejected() {
        // Finding A: any role not in the explicit allowlist {0x01..=0x07} must be rejected.
        init();
        let dir_sk_seed = random_seed();
        let dir_signing = SigningKey::from_bytes(&dir_sk_seed);
        let dir_pk: [u8; 32] = dir_signing.verifying_key().to_bytes();
        let node_sk_seed = random_seed();
        let node_signing = SigningKey::from_bytes(&node_sk_seed);
        let ed25519_pk: [u8; 32] = node_signing.verifying_key().to_bytes();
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
            cert.sign(&dir_sk_seed);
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
    fn test_cert_with_trailing_garbage_rejected() {
        // Finding C: from_bytes() must reject any input longer than CERT_TOTAL_SIZE + ext_len.
        init();
        let dir_sk_seed = random_seed();
        let node_sk_seed = random_seed();
        let node_signing = SigningKey::from_bytes(&node_sk_seed);
        let ed25519_pk: [u8; 32] = node_signing.verifying_key().to_bytes();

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
        cert.sign(&dir_sk_seed);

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
        // Finding E — proves SA-01 fix: signed_body() = body[0..140] || extensions,
        // so any post-sign mutation of extension bytes invalidates the directory signature.
        init();
        let dir_sk_seed = random_seed();
        let dir_signing = SigningKey::from_bytes(&dir_sk_seed);
        let dir_pk: [u8; 32] = dir_signing.verifying_key().to_bytes();
        let node_sk_seed = random_seed();
        let node_signing = SigningKey::from_bytes(&node_sk_seed);
        let ed25519_pk: [u8; 32] = node_signing.verifying_key().to_bytes();

        // Build cert with a non-critical extension (type=0x0001, value=[0xAA,0xBB,0xCC,0xDD])
        let mut ext_block = Vec::new();
        ext_block.extend_from_slice(&0x0001u16.to_le_bytes()); // type
        ext_block.extend_from_slice(&4u16.to_le_bytes()); // length
        ext_block.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]); // value

        let mut cert = ZeroCert::build(
            role::RELAY,
            0,
            ed25519_pk,
            [0u8; 32],
            [0u8; 32],
            1_000,
            2_000_000,
            ext_block,
        );
        cert.sign(&dir_sk_seed);

        // Baseline: clean cert must verify
        cert.verify(&dir_pk, 1_500_000)
            .expect("clean cert with extension must verify");

        // Flip one byte in the extension value after signing
        cert.extensions[7] ^= 0xFF;

        let err = cert.verify(&dir_pk, 1_500_000).unwrap_err();
        assert_eq!(
            err,
            CertError::SignatureInvalid,
            "post-sign extension mutation must be caught by signature (SA-01 coverage proof)"
        );
    }
}
