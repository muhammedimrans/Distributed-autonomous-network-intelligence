//! Release 9 — Release signing and verification.
//!
//! Generates a release manifest (JSON) listing files with SHA-256 hashes,
//! then signs it with an Ed25519 key. Verification checks the signature.
//!
//! Wire format:
//!   release.json  — JSON ReleaseManifest (version, timestamp, signer_pk, files map)
//!   release.sig   — hex-encoded 64-byte Ed25519 signature over canonical_bytes()
//!
//! Signing input (canonical_bytes):
//!   b"zero-release-v1\x00" || version_bytes || 0x00 || timestamp_le8
//!   || for each file (sorted by name): name_bytes || 0x00 || sha256_hex_bytes || 0x00

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

pub const MANIFEST_FILE: &str = "release.json";
pub const SIG_FILE: &str = "release.sig";

#[derive(Debug, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub version: String,
    pub timestamp: u64,
    pub signer_pk: String,              // hex Ed25519 verifying key (64 chars)
    pub files: HashMap<String, String>, // filename → sha256 hex
}

impl ReleaseManifest {
    pub fn new(version: &str, signer_pk: [u8; 32]) -> Self {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Self {
            version: version.to_string(),
            timestamp,
            signer_pk: hex::encode(signer_pk),
            files: HashMap::new(),
        }
    }

    /// Add a file to the manifest with its SHA-256 hash.
    pub fn add_file(&mut self, name: &str, hash: &str) {
        self.files.insert(name.to_string(), hash.to_string());
    }

    /// Canonical bytes for signing.
    ///
    /// Sorted by filename to ensure determinism regardless of HashMap ordering.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut sorted_files: Vec<(&String, &String)> = self.files.iter().collect();
        sorted_files.sort_by_key(|(k, _)| k.as_str());

        let mut out = Vec::new();
        out.extend_from_slice(b"zero-release-v1\x00");
        out.extend_from_slice(self.version.as_bytes());
        out.push(0x00);
        out.extend_from_slice(&self.timestamp.to_le_bytes());

        for (name, hash) in sorted_files {
            out.extend_from_slice(name.as_bytes());
            out.push(0x00);
            out.extend_from_slice(hash.as_bytes());
            out.push(0x00);
        }
        out
    }

    /// Sign the manifest with the given Ed25519 signing key.
    /// Returns a 64-byte signature.
    pub fn sign(&self, sk: &ed25519_dalek::SigningKey) -> [u8; 64] {
        use ed25519_dalek::Signer;
        sk.sign(&self.canonical_bytes()).to_bytes()
    }

    /// Verify the manifest's embedded signer_pk against the given 64-byte signature.
    pub fn verify(&self, signature: &[u8; 64]) -> bool {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        let pk_bytes = match hex::decode(&self.signer_pk) {
            Ok(b) => b,
            Err(_) => return false,
        };
        let pk_arr: [u8; 32] = match pk_bytes.try_into() {
            Ok(a) => a,
            Err(_) => return false,
        };
        let vk = match VerifyingKey::from_bytes(&pk_arr) {
            Ok(k) => k,
            Err(_) => return false,
        };
        let sig = Signature::from_bytes(signature);
        vk.verify(&self.canonical_bytes(), &sig).is_ok()
    }
}

/// Compute SHA-256 of a file's contents.
pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path)?;
    let hash = Sha256::digest(&bytes);
    Ok(hex::encode(hash))
}

/// Build a manifest from a list of file paths.
/// Returns `(manifest, signature)`.
pub fn build_manifest(
    version: &str,
    files: &[&Path],
    sk: &ed25519_dalek::SigningKey,
) -> std::io::Result<(ReleaseManifest, [u8; 64])> {
    let signer_pk = sk.verifying_key().to_bytes();
    let mut manifest = ReleaseManifest::new(version, signer_pk);
    for path in files {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");
        let hash = sha256_file(path)?;
        manifest.add_file(name, &hash);
    }
    let sig = manifest.sign(sk);
    Ok((manifest, sig))
}

/// Save manifest and signature to disk.
pub fn save_release(manifest: &ReleaseManifest, sig: &[u8; 64], dir: &Path) -> std::io::Result<()> {
    let json =
        serde_json::to_string_pretty(manifest).map_err(|e| std::io::Error::other(e.to_string()))?;
    std::fs::write(dir.join(MANIFEST_FILE), json)?;
    std::fs::write(dir.join(SIG_FILE), hex::encode(sig))?;
    Ok(())
}

/// Load and verify a release from disk.
/// Returns the verified manifest on success.
pub fn verify_release(dir: &Path) -> Result<ReleaseManifest, String> {
    let json = std::fs::read_to_string(dir.join(MANIFEST_FILE))
        .map_err(|e| format!("cannot read {}: {}", MANIFEST_FILE, e))?;
    let manifest: ReleaseManifest =
        serde_json::from_str(&json).map_err(|e| format!("invalid {}: {}", MANIFEST_FILE, e))?;

    let sig_hex = std::fs::read_to_string(dir.join(SIG_FILE))
        .map_err(|e| format!("cannot read {}: {}", SIG_FILE, e))?;
    let sig_bytes =
        hex::decode(sig_hex.trim()).map_err(|e| format!("invalid {}: {}", SIG_FILE, e))?;
    let sig: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| format!("{} must be 64 bytes", SIG_FILE))?;

    if manifest.verify(&sig) {
        Ok(manifest)
    } else {
        Err("signature verification FAILED".to_string())
    }
}

#[cfg(any(test, feature = "internals"))]
/// Compute SHA-256 of a byte slice (in-memory, no file I/O).
pub fn sha256_bytes(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(data))
}

#[cfg(any(test, feature = "internals"))]
/// Build a manifest from in-memory file data (for testing, no disk access).
pub fn build_manifest_from_bytes(
    version: &str,
    named_files: &[(&str, &[u8])],
    sk: &ed25519_dalek::SigningKey,
) -> (ReleaseManifest, [u8; 64]) {
    let signer_pk = sk.verifying_key().to_bytes();
    let mut manifest = ReleaseManifest::new(version, signer_pk);
    for (name, data) in named_files {
        let hash = sha256_bytes(data);
        manifest.add_file(name, &hash);
    }
    let sig = manifest.sign(sk);
    (manifest, sig)
}
