//! Relay descriptor self-publication — C3-2.
//!
//! Architecture §3.3's admission pipeline: `zero node install` generates the
//! full identity (Ed25519 + ML-DSA-65 + X25519 + ML-KEM-768), then
//! "publish descriptor to DirAuths + DHT". This module implements the
//! construct-and-sign half of that step for the consensus/DirAuth channel,
//! using a relay's real, persisted [`NodeIdentity`] — never a placeholder,
//! zero-filled, or test key.
//!
//! What this module deliberately does **not** implement: network
//! transmission of the signed descriptor to a DirAuth. No such channel
//! exists anywhere in this repository for *any* descriptor field, not just
//! `ml_kem_768` — confirmed empirically in
//! `docs/migration/CRITICAL3_ARCHITECTURE_DECISIONS.md` Decision 3, whose
//! own conclusion is that this may be separate, out-of-repo operator/DirAuth
//! tooling. Inventing a client→DirAuth submission wire protocol from
//! scratch here would be new, unspecified wire surface (no message type in
//! `spec/wire.md`, no ADR) — exactly what this task's scope excludes
//! ("do not redesign V3", "do not create a new ADR unless unavoidable").
//! Instead, [`write_self_descriptor`] persists the signed descriptor to disk
//! next to `node.toml`, the artifact a submission mechanism would pick up
//! and forward — the same shape Tor-style relays use to hand a descriptor to
//! separate upload tooling.
//!
//! Additive-only module, same pattern as `descriptor.rs`'s own header
//! comment: does not touch `node_ads.rs`'s DHT publication path (out of
//! scope per Decision 2 — DHT is not an authorized V3 relay-discovery
//! channel) or `node_loop.rs`'s runtime handshake-key loading.

use std::path::PathBuf;

use crate::descriptor::{Bandwidth, Endpoint, ExitPolicy, OnionKeys, RelayDescriptor, Stake};
use crate::node_install::{self, NodeIdentity};

/// Filename written alongside `node.toml` in the node's config directory.
pub const SELF_DESCRIPTOR_FILENAME: &str = "descriptor.json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DescriptorPublishError {
    /// `identity.ml_kem_768_pk` is empty — pre-C3-2 identity, or generation
    /// was skipped. Fails closed rather than publishing an absent/placeholder
    /// key (CLAUDE.md: "never downgrade silently").
    MissingMlKem768,
    /// `identity.ml_dsa65_pk`/`ml_dsa65_sk` is empty — descriptor dual-sign
    /// requires both ML-DSA-65 and Ed25519.
    MissingMlDsa65,
    InvalidKeyEncoding(String),
    Sign(String),
    Io(String),
}

impl std::fmt::Display for DescriptorPublishError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingMlKem768 => write!(
                f,
                "identity has no ml_kem_768_pk — cannot publish a V3 descriptor"
            ),
            Self::MissingMlDsa65 => write!(
                f,
                "identity has no ml_dsa65 keypair — cannot dual-sign descriptor"
            ),
            Self::InvalidKeyEncoding(s) => write!(f, "invalid key encoding: {s}"),
            Self::Sign(s) => write!(f, "signing failed: {s}"),
            Self::Io(s) => write!(f, "I/O error: {s}"),
        }
    }
}

impl std::error::Error for DescriptorPublishError {}

/// Split a `host:port` bind address into an `Endpoint`. Best-effort: the
/// descriptor's `endpoints[]` entries are opaque advertisement strings, not
/// wire-parsed by any consumer in this repository — correctness here is
/// about advertising the right value, not a wire-format invariant.
fn endpoint_from_bind_addr(bind_addr: &str, transport: &str) -> Endpoint {
    let (ip, port) = match bind_addr.rsplit_once(':') {
        Some((ip, port_str)) => (ip.to_string(), port_str.parse::<u16>().unwrap_or(0)),
        None => (bind_addr.to_string(), 0),
    };
    let family = if ip.contains(':') { "v6" } else { "v4" };
    Endpoint {
        transport: transport.to_string(),
        ip,
        port,
        family: family.to_string(),
    }
}

/// Default capability bitmap for a freshly-installed identity. Always
/// includes `CAP_PQ_V3` — populating this producer-side is what makes the
/// architecture's own designed V3 discovery signal (§3.2) real for the
/// first time (see `docs/migration/CRITICAL3_ARCHITECTURE_DECISIONS.md`
/// Question 2, ambiguity #2) — this does **not** wire a new consumer of it
/// into path selection; that remains explicitly out of C3-2's scope.
fn default_capabilities(role: &node_install::NodeRole) -> Vec<String> {
    let mut caps = vec!["CAP_PQ_V3".to_string()];
    caps.push(
        match role {
            node_install::NodeRole::Guard => "CAP_GUARD",
            node_install::NodeRole::Mix => "CAP_MIX",
            node_install::NodeRole::Exit => "CAP_EXIT",
        }
        .to_string(),
    );
    caps
}

/// Build and dual-sign this relay's real self-descriptor from its persisted
/// identity. `onion_keys.ml_kem_768` is `identity.ml_kem_768_pk` verbatim —
/// the relay's actual, real ML-KEM-768 encapsulation key, not a stand-in.
#[allow(dead_code)]
pub fn build_self_descriptor(
    identity: &NodeIdentity,
) -> Result<RelayDescriptor, DescriptorPublishError> {
    build_self_descriptor_for(identity, &identity.bind_addr)
}

/// Like [`build_self_descriptor`], advertising `announce_addr` (the externally
/// reachable `ip:port`) instead of the local bind address (ADR 0041).
pub fn build_self_descriptor_for(
    identity: &NodeIdentity,
    announce_addr: &str,
) -> Result<RelayDescriptor, DescriptorPublishError> {
    if identity.ml_kem_768_pk.is_empty() {
        return Err(DescriptorPublishError::MissingMlKem768);
    }
    if identity.ml_dsa65_pk.is_empty() || identity.ml_dsa65_sk.is_empty() {
        return Err(DescriptorPublishError::MissingMlDsa65);
    }

    let ml_dsa65_pk = hex::decode(&identity.ml_dsa65_pk)
        .map_err(|e| DescriptorPublishError::InvalidKeyEncoding(format!("ml_dsa65_pk: {e}")))?;
    let ed25519_pk_bytes = hex::decode(&identity.signing_pk)
        .map_err(|e| DescriptorPublishError::InvalidKeyEncoding(format!("signing_pk: {e}")))?;
    let ed25519_pk: [u8; 32] = ed25519_pk_bytes.try_into().map_err(|_| {
        DescriptorPublishError::InvalidKeyEncoding("signing_pk: expected 32 bytes".to_string())
    })?;

    // Validate the encapsulation key's length before it ever reaches the
    // signed content — a malformed identity must fail closed here, not
    // propagate a wrong-length key into a signed, published artifact.
    let ek_bytes = hex::decode(&identity.ml_kem_768_pk)
        .map_err(|e| DescriptorPublishError::InvalidKeyEncoding(format!("ml_kem_768_pk: {e}")))?;
    if ek_bytes.len() != crate::crypto::MLKEM768_EK_SIZE {
        return Err(DescriptorPublishError::InvalidKeyEncoding(format!(
            "ml_kem_768_pk: expected {} bytes, got {}",
            crate::crypto::MLKEM768_EK_SIZE,
            ek_bytes.len()
        )));
    }

    let published = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    let mut desc = RelayDescriptor::from_parts(
        vec![identity.role.as_str().to_string()],
        &ml_dsa65_pk,
        &ed25519_pk,
        OnionKeys {
            x25519: identity.x25519_pk.clone(),
            ml_kem_768: identity.ml_kem_768_pk.clone(),
        },
        vec![endpoint_from_bind_addr(announce_addr, "raw-udp")],
        default_capabilities(&identity.role),
        ExitPolicy {
            allow: vec![],
            deny: vec![],
        },
        Bandwidth {
            advertised_mbps: 0,
            measured_mbps: 0,
        },
        vec![],
        String::new(),
        Stake::default(),
        "3.0.0".to_string(),
        published,
    );

    let ml_dsa65_seed: [u8; crate::crypto::MLDSA65_SEED_LEN] =
        node_install::decode_node_secret_bytes_hex(&identity.ml_dsa65_sk)
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| {
                DescriptorPublishError::InvalidKeyEncoding("ml_dsa65_sk: decode failed".to_string())
            })?;
    let ed25519_seed: [u8; 32] = node_install::decode_node_secret_key_hex(&identity.signing_sk)
        .ok_or_else(|| {
            DescriptorPublishError::InvalidKeyEncoding("signing_sk: decode failed".to_string())
        })?;

    desc.sign(&ml_dsa65_seed, &ed25519_seed)
        .map_err(DescriptorPublishError::Sign)?;

    Ok(desc)
}

/// Persist a signed descriptor to `config_dir()/descriptor.json`, alongside
/// `node.toml`. This is the self-published artifact; see the module doc
/// comment for why no network submission happens here.
pub fn write_self_descriptor(desc: &RelayDescriptor) -> Result<PathBuf, DescriptorPublishError> {
    let dir = node_install::config_dir();
    std::fs::create_dir_all(&dir).map_err(|e| DescriptorPublishError::Io(e.to_string()))?;
    let path = dir.join(SELF_DESCRIPTOR_FILENAME);
    let json = desc.to_json().map_err(DescriptorPublishError::Sign)?;
    std::fs::write(&path, json).map_err(|e| DescriptorPublishError::Io(e.to_string()))?;
    Ok(path)
}

/// Read back a previously-published self-descriptor, if present.
pub fn read_self_descriptor() -> Option<RelayDescriptor> {
    let path = node_install::config_dir().join(SELF_DESCRIPTOR_FILENAME);
    let s = std::fs::read_to_string(path).ok()?;
    RelayDescriptor::from_json(&s).ok()
}

/// POST `descriptor` to an Admin DA's `POST /submit` endpoint at `addr`, returning
/// the HTTP status code. `token`, when `Some`, is sent as
/// `Authorization: Bearer <token>` (ADR 0034).
///
/// This is the relay-side half of the existing submission wire (same JSON body,
/// same route, same header the Admin DA already parses in
/// `dirauth::dev_pg5_service`). It is deliberately NOT feature-gated: an operator's
/// release binary needs to submit a descriptor without also carrying the Admin DA /
/// Trust Anchor server code (`authority-live`). The token is never logged.
pub async fn submit_descriptor_over_http(
    addr: std::net::SocketAddr,
    descriptor: &RelayDescriptor,
    token: Option<&str>,
) -> std::io::Result<u16> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let body = serde_json::to_vec(descriptor).map_err(std::io::Error::other)?;
    let mut conn = tokio::net::TcpStream::connect(addr).await?;
    let auth_header = match token {
        Some(t) => format!("authorization: Bearer {t}\r\n"),
        None => String::new(),
    };
    let req = format!(
        "POST /submit HTTP/1.1\r\ncontent-length: {}\r\n{auth_header}connection: close\r\n\r\n",
        body.len()
    );
    conn.write_all(req.as_bytes()).await?;
    conn.write_all(&body).await?;
    let mut buf = vec![0u8; 4096];
    let n = conn.read(&mut buf).await?;
    let resp = String::from_utf8_lossy(&buf[..n]);
    Ok(resp
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_install::{generate_identity, NodeRole};

    #[test]
    fn build_self_descriptor_carries_real_ml_kem_768() {
        let identity = generate_identity(NodeRole::Guard, "203.0.113.5:9001".to_string());
        let desc = build_self_descriptor(&identity).expect("build must succeed");
        assert_eq!(
            desc.onion_keys.ml_kem_768, identity.ml_kem_768_pk,
            "descriptor must carry the identity's real ml_kem_768 key, byte for byte"
        );
        assert_ne!(
            desc.onion_keys.ml_kem_768,
            hex::encode(vec![0u8; crate::crypto::MLKEM768_EK_SIZE]),
            "must not be a zero-filled placeholder"
        );
        assert_eq!(
            hex::decode(&desc.onion_keys.ml_kem_768).unwrap().len(),
            crate::crypto::MLKEM768_EK_SIZE
        );
    }

    #[test]
    fn build_self_descriptor_is_dual_signed_and_verifies() {
        let identity = generate_identity(NodeRole::Mix, "203.0.113.6:9002".to_string());
        let desc = build_self_descriptor(&identity).expect("build must succeed");
        assert_eq!(desc.signatures.len(), 2);
        assert!(desc.verify(), "self-published descriptor must dual-verify");
    }

    #[test]
    fn build_self_descriptor_fails_closed_without_ml_kem() {
        let mut identity = generate_identity(NodeRole::Exit, "203.0.113.7:9003".to_string());
        identity.ml_kem_768_pk.clear();
        let err = build_self_descriptor(&identity).unwrap_err();
        assert_eq!(err, DescriptorPublishError::MissingMlKem768);
    }

    // Serializes tests in this module that mutate the process-wide `HOME`
    // env var — same convention as `guard.rs`'s `HOME_MUTEX`, which this
    // mirrors (own static: that one is private to `guard.rs`'s test module).
    static HOME_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn write_and_read_self_descriptor_round_trips() {
        let _guard = HOME_MUTEX.lock().unwrap();
        let tmpdir = tempfile::tempdir().unwrap();
        let prior_home = std::env::var("HOME").ok();
        // SAFETY: serialized via HOME_MUTEX above; no other thread in this
        // test binary reads/writes HOME while the lock is held.
        unsafe {
            std::env::set_var("HOME", tmpdir.path());
        }

        let identity = generate_identity(NodeRole::Guard, "203.0.113.8:9004".to_string());
        let desc = build_self_descriptor(&identity).expect("build");
        let path = write_self_descriptor(&desc).expect("write");
        assert!(path.exists());

        let loaded = read_self_descriptor().expect("read back");
        assert_eq!(loaded, desc);
        assert!(loaded.verify());

        unsafe {
            match prior_home {
                Some(h) => std::env::set_var("HOME", h),
                None => std::env::remove_var("HOME"),
            }
        }
    }
}
