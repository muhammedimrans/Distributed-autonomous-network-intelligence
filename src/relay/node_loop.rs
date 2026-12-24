//! Zero Protocol — relay node.
//!
//! Startup sequence:
//!   1. Bind UDP socket
//!   2. Register with directory server (non-fatal if offline — works standalone)
//!   3. Start heartbeat loop (every 60s)
//!   4. Main packet loop
//!
//! Every cell on the wire is a 1320-byte V3 `WireCell` (`spec/wire.md`): CREATE/EXTEND build a
//! telescoped circuit (ADR 0028), DATA carries traffic, DESTROY tears down.
#![allow(clippy::map_entry)]
#![allow(clippy::too_many_arguments)]

use crate::{
    directory::DirectoryClient,
    packet,
    privacy::{MixPolicy, PrivacyLevel},
};

use crate::mix_local::{flush_mix_queue, QueueEntry};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::RwLock;

/// Runtime-5: upper bound on the shared mix queue's depth attributable to
/// V3 relay-hop forwarding, preventing unbounded memory growth under high
/// V3 relay load. See the call site in the V3 Data-cell intermediate-hop
/// forward arm for the full rationale.
const V3_MIX_QUEUE_MAX: usize = 4096;

/// How long an EXTEND waits for its next hop's CREATED (ADR 0028).
const PENDING_EXTEND_TIMEOUT: Duration = Duration::from_secs(5);
/// EXTENDs awaiting CREATED at once (bounded; oldest dropped first).
const MAX_PENDING_EXTENDS: usize = 1024;

/// Consensus periods are one hour (`period = unix_seconds / 3600`).
const CONSENSUS_PERIOD_SECS: u64 = 3600;
/// Steady-state consensus refetch interval.
const CONSENSUS_POLL_SECS: u64 = 60;
/// Refetch interval while this relay is behind the wall-clock period.
const CONSENSUS_POLL_FAST_SECS: u64 = 5;
/// The fast interval is only used this long after a period boundary, so a
/// directory outage cannot turn every relay into a 5 s poller.
const CONSENSUS_FAST_WINDOW_SECS: u64 = 300;

/// How long a relay waits before its next consensus refetch.
///
/// A client that fetches the new hourly document straight after the boundary
/// binds its handshake transcript to a hash a relay still holding the
/// previous period does not have, so the handshake fails closed (by design)
/// until that relay catches up.
///
/// The window is closed in two parts. While the held period is behind the
/// wall-clock period, and only for the first `CONSENSUS_FAST_WINDOW_SECS` of
/// the new period, poll every `CONSENSUS_POLL_FAST_SECS`. Otherwise poll every
/// `CONSENSUS_POLL_SECS`, but never sleep through a boundary: a relay that is
/// caught up wakes exactly at the next one, so the fast cadence starts at the
/// boundary and not up to a full poll interval after it (2026-12-14 testnet:
/// with the interval chosen before the boundary, three of four relays took
/// 45 to 59 s to fetch the new document and the client's EXTEND to them failed
/// with `AuthTagMismatch` in the meantime).
fn consensus_refresh_delay(now_unix: u64, held_period: Option<u64>) -> Duration {
    let wall_period = now_unix / CONSENSUS_PERIOD_SECS;
    let into_period = now_unix % CONSENSUS_PERIOD_SECS;
    let behind = matches!(held_period, Some(p) if p < wall_period);
    if behind && into_period < CONSENSUS_FAST_WINDOW_SECS {
        return Duration::from_secs(CONSENSUS_POLL_FAST_SECS);
    }
    // 1..=CONSENSUS_PERIOD_SECS: never zero, so the loop cannot spin.
    let to_boundary = CONSENSUS_PERIOD_SECS - into_period;
    Duration::from_secs(CONSENSUS_POLL_SECS.min(to_boundary))
}

#[cfg(test)]
mod consensus_refresh_delay_tests {
    use super::*;

    const BOUNDARY: u64 = 499_180 * 3600; // 2026-12-12 04:00:00 UTC

    #[test]
    fn polls_fast_only_while_behind_and_just_after_the_boundary() {
        // Holding the previous period 10 s after the boundary: fast.
        assert_eq!(
            consensus_refresh_delay(BOUNDARY + 10, Some(499_179)),
            Duration::from_secs(CONSENSUS_POLL_FAST_SECS)
        );
        // Already caught up: steady state.
        assert_eq!(
            consensus_refresh_delay(BOUNDARY + 10, Some(499_180)),
            Duration::from_secs(CONSENSUS_POLL_SECS)
        );
        // Mid-period and holding the previous period (authority outage):
        // bounded, no 5 s polling.
        assert_eq!(
            consensus_refresh_delay(BOUNDARY + 1800, Some(499_179)),
            Duration::from_secs(CONSENSUS_POLL_SECS)
        );
        // Nothing held yet: steady state.
        assert_eq!(
            consensus_refresh_delay(BOUNDARY + 10, None),
            Duration::from_secs(CONSENSUS_POLL_SECS)
        );
    }

    #[test]
    fn a_caught_up_relay_wakes_at_the_boundary_not_after_it() {
        let held = Some(499_179);
        // Caught up, 30 s before the boundary: sleep exactly 30 s.
        assert_eq!(
            consensus_refresh_delay(BOUNDARY - 30, held),
            Duration::from_secs(30)
        );
        // 1 s before: 1 s, never 0 (no spin) and never 60 (no overshoot).
        assert_eq!(
            consensus_refresh_delay(BOUNDARY - 1, held),
            Duration::from_secs(1)
        );
        // 60 s or more before: the ordinary poll interval.
        assert_eq!(
            consensus_refresh_delay(BOUNDARY - 60, held),
            Duration::from_secs(CONSENSUS_POLL_SECS)
        );
        assert_eq!(
            consensus_refresh_delay(BOUNDARY - 61, held),
            Duration::from_secs(CONSENSUS_POLL_SECS)
        );
        // Nothing held yet is treated the same way.
        assert_eq!(
            consensus_refresh_delay(BOUNDARY - 5, None),
            Duration::from_secs(5)
        );
        // The delay is always in 1..=60 s.
        for off in 0..CONSENSUS_PERIOD_SECS {
            for held in [None, Some(499_179), Some(499_180)] {
                let d = consensus_refresh_delay(BOUNDARY + off, held).as_secs();
                assert!((1..=CONSENSUS_POLL_SECS).contains(&d), "off={off} d={d}");
            }
        }
    }

    /// Replays the poll loop against an authority that publishes the new
    /// document `PUBLISH_LAG` s after the boundary, from every phase of the
    /// 60 s poll cycle, and checks the relay holds it within one fast
    /// interval of publication.
    #[test]
    fn catches_up_within_one_fast_interval_of_publication() {
        const PUBLISH_LAG: u64 = 6;
        for start in 0..=(2 * CONSENSUS_POLL_SECS) {
            let mut now = BOUNDARY - 2 * CONSENSUS_POLL_SECS + start;
            let mut held: u64 = 499_179;
            let mut caught_up_at = None;
            while now < BOUNDARY + CONSENSUS_FAST_WINDOW_SECS {
                now += consensus_refresh_delay(now, Some(held)).as_secs();
                // A fetch succeeds in the new period only once published.
                if now >= BOUNDARY + PUBLISH_LAG && held == 499_179 {
                    held = 499_180;
                    caught_up_at = Some(now);
                }
            }
            let at = caught_up_at.expect("relay never caught up");
            assert!(
                at <= BOUNDARY + PUBLISH_LAG + CONSENSUS_POLL_FAST_SECS,
                "start={start}: caught up {} s after the boundary",
                at - BOUNDARY
            );
        }
    }

    #[test]
    fn fast_window_edges() {
        let held = Some(499_179);
        assert_eq!(
            consensus_refresh_delay(BOUNDARY, held),
            Duration::from_secs(CONSENSUS_POLL_FAST_SECS)
        );
        assert_eq!(
            consensus_refresh_delay(BOUNDARY + CONSENSUS_FAST_WINDOW_SECS - 1, held),
            Duration::from_secs(CONSENSUS_POLL_FAST_SECS)
        );
        assert_eq!(
            consensus_refresh_delay(BOUNDARY + CONSENSUS_FAST_WINDOW_SECS, held),
            Duration::from_secs(CONSENSUS_POLL_SECS)
        );
    }
}

/// One EXTEND this relay forwarded as a CREATE and is waiting on.
#[derive(Clone, Debug)]
struct PendingExtend {
    upstream_cid: [u8; 8],
    next_hop_addr: SocketAddr,
    next_hop_fingerprint: [u8; 32],
    next_hop_x25519: [u8; 32],
    epoch: u16,
    bwd_seq: u64,
    deadline: Instant,
}

/// Pending EXTENDs keyed by the downstream CID this relay chose for them.
#[derive(Default)]
struct PendingExtends {
    by_cid: HashMap<[u8; 8], PendingExtend>,
}

impl PendingExtends {
    fn expire(&mut self, now: Instant) {
        self.by_cid.retain(|_, p| now < p.deadline);
    }

    fn insert(&mut self, downstream_cid: [u8; 8], p: PendingExtend, now: Instant) {
        self.expire(now);
        if self.by_cid.len() >= MAX_PENDING_EXTENDS {
            if let Some(oldest) = self
                .by_cid
                .iter()
                .min_by_key(|(_, p)| p.deadline)
                .map(|(k, _)| *k)
            {
                self.by_cid.remove(&oldest);
            }
        }
        self.by_cid.insert(downstream_cid, p);
    }

    /// The pending EXTEND a CREATED on `cid` from `from` completes, if any:
    /// the cid must be one this relay chose, the sender the next hop it
    /// sent the CREATE to, and the entry unexpired.
    fn take(&mut self, cid: &[u8; 8], from: SocketAddr, now: Instant) -> Option<PendingExtend> {
        self.expire(now);
        match self.by_cid.get(cid) {
            Some(p) if p.next_hop_addr == from => self.by_cid.remove(cid),
            _ => None,
        }
    }

    /// A circuit extends one hop at a time: is an EXTEND for `upstream_cid`
    /// already waiting on its CREATED?
    fn in_flight_for(&mut self, upstream_cid: &[u8; 8], now: Instant) -> bool {
        self.expire(now);
        self.by_cid
            .values()
            .any(|p| &p.upstream_cid == upstream_cid)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.by_cid.len()
    }
}

// ---------------------------------------------------------------------------
// run_node
// ---------------------------------------------------------------------------
/// Load or create persistent Ed25519 signing keypair for this node.
/// On first load of a plaintext file, automatically migrates to protected format.
fn load_or_create_keypair(port: u16) -> (String, String) {
    use ed25519_dalek::SigningKey;

    let mut key_dir = dirs_next::home_dir().unwrap_or_else(|| std::path::PathBuf::from("."));
    key_dir.push(".zero_protocol");
    let _ = std::fs::create_dir_all(&key_dir);
    let key_path = key_dir.join(format!("node_{}.key", port));

    if key_path.exists() {
        if let Ok(raw) = std::fs::read(&key_path) {
            // Decrypt if protected; otherwise treat bytes as UTF-8 plaintext (legacy).
            let plaintext_bytes = if crate::key_protect::is_protected(&raw) {
                match crate::key_protect::unprotect(&raw) {
                    Some(pt) => pt,
                    None => {
                        eprintln!(
                            "[node:{}] FATAL: Ed25519 key decryption failed — \
                             is ZERO_KEY_PASSPHRASE correct?",
                            port
                        );
                        #[cfg(not(test))]
                        std::process::exit(1);
                        #[cfg(test)]
                        panic!("Ed25519 key decryption failed — wrong passphrase in test");
                    }
                }
            } else {
                raw.clone()
            };

            let hex_str = String::from_utf8_lossy(&plaintext_bytes);
            let hex_str = hex_str.trim();
            if let Ok(bytes) = hex::decode(hex_str) {
                if bytes.len() == 32 {
                    let arr: [u8; 32] = bytes.try_into().unwrap();
                    let key = SigningKey::from_bytes(&arr);
                    let pub_hex = hex::encode(key.verifying_key().as_bytes());
                    let sec_hex = hex::encode(key.to_bytes());

                    // Migrate plaintext → protected on first load.
                    if !crate::key_protect::is_protected(&raw) {
                        if let Some(protected) = crate::key_protect::protect(sec_hex.as_bytes()) {
                            if std::fs::write(&key_path, &protected).is_ok() {
                                eprintln!(
                                    "[node:{}] ✓ Migrated Ed25519 key to protected format",
                                    port
                                );
                            }
                        }
                    }

                    println!(
                        "[node:{}] ✓ Loaded persistent signing key: {}...",
                        port,
                        &pub_hex[..16]
                    );
                    return (pub_hex, sec_hex);
                }
            }
            eprintln!("[node:{}] ⚠ Key file corrupted — regenerating", port);
        }
    }

    let key = SigningKey::generate(&mut rand::thread_rng());
    let pub_hex = hex::encode(key.verifying_key().as_bytes());
    let sec_hex = hex::encode(key.to_bytes());

    // Prefer protected format; fall back to plaintext when no protection available.
    let to_write = crate::key_protect::protect(sec_hex.as_bytes())
        .unwrap_or_else(|| sec_hex.as_bytes().to_vec());

    if std::fs::write(&key_path, &to_write).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
        }
        println!(
            "[node:{}] ✓ Generated and saved new signing key: {}...",
            port,
            &pub_hex[..16]
        );
    } else {
        eprintln!(
            "[node:{}] ⚠ Could not save key — ephemeral this session",
            port
        );
    }

    (pub_hex, sec_hex)
}

/// Load or create a persistent X25519 (kx) keypair for this node.
/// Stored as "pk_hex:sk_hex" (plaintext) or a ZKP-wrapped blob.
/// On first load of a plaintext file, automatically migrates to protected format.
fn load_or_create_x25519_keypair(port: u16) -> ([u8; 32], [u8; 32]) {
    let mut key_dir = dirs_next::home_dir().unwrap_or_else(|| std::path::PathBuf::from("."));
    key_dir.push(".zero_protocol");
    let _ = std::fs::create_dir_all(&key_dir);
    let key_path = key_dir.join(format!("node_{}_x25519.key", port));

    if key_path.exists() {
        if let Ok(raw) = std::fs::read(&key_path) {
            let plaintext_bytes = if crate::key_protect::is_protected(&raw) {
                match crate::key_protect::unprotect(&raw) {
                    Some(pt) => pt,
                    None => {
                        eprintln!(
                            "[node:{}] FATAL: X25519 key decryption failed — \
                             is ZERO_KEY_PASSPHRASE correct?",
                            port
                        );
                        #[cfg(not(test))]
                        std::process::exit(1);
                        #[cfg(test)]
                        panic!("X25519 key decryption failed — wrong passphrase in test");
                    }
                }
            } else {
                raw.clone()
            };

            let content = String::from_utf8_lossy(&plaintext_bytes);
            let parts: Vec<&str> = content.trim().splitn(2, ':').collect();
            if parts.len() == 2 {
                if let (Ok(pk_b), Ok(sk_b)) = (hex::decode(parts[0]), hex::decode(parts[1])) {
                    if let (Ok(pk), Ok(sk)) = (
                        <[u8; 32]>::try_from(pk_b.as_slice()),
                        <[u8; 32]>::try_from(sk_b.as_slice()),
                    ) {
                        // Migrate plaintext → protected on first load.
                        if !crate::key_protect::is_protected(&raw) {
                            let pair_str = content.trim().to_string();
                            if let Some(protected) =
                                crate::key_protect::protect(pair_str.as_bytes())
                            {
                                if std::fs::write(&key_path, &protected).is_ok() {
                                    eprintln!(
                                        "[node:{}] ✓ Migrated X25519 key to protected format",
                                        port
                                    );
                                }
                            }
                        }

                        println!(
                            "[node:{}] ✓ Loaded persistent X25519 key: {}...",
                            port,
                            &parts[0][..16]
                        );
                        return (pk, sk);
                    }
                }
            }
            eprintln!("[node:{}] ⚠ X25519 key file corrupted — regenerating", port);
        }
    }

    let (pk, sk) = crate::crypto::generate_keypair();
    let content = format!("{}:{}", hex::encode(pk), hex::encode(sk));
    let to_write = crate::key_protect::protect(content.as_bytes())
        .unwrap_or_else(|| content.as_bytes().to_vec());

    if std::fs::write(&key_path, &to_write).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
        }
        println!(
            "[node:{}] ✓ Generated and saved new X25519 key: {}...",
            port,
            &hex::encode(pk)[..16]
        );
    } else {
        eprintln!(
            "[node:{}] ⚠ Could not save X25519 key — ephemeral this session",
            port
        );
    }
    (pk, sk)
}

/// Load or create a persistent ML-KEM-768 keypair for this node.
/// Stored as "ek_hex:dk_hex" (plaintext) or a ZKP-wrapped blob.
fn load_or_create_mlkem_keypair(port: u16) -> (Vec<u8>, Vec<u8>) {
    let mut key_dir = dirs_next::home_dir().unwrap_or_else(|| std::path::PathBuf::from("."));
    key_dir.push(".zero_protocol");
    let _ = std::fs::create_dir_all(&key_dir);
    let key_path = key_dir.join(format!("node_{}_mlkem.key", port));

    if key_path.exists() {
        if let Ok(raw) = std::fs::read(&key_path) {
            let plaintext_bytes = if crate::key_protect::is_protected(&raw) {
                crate::key_protect::unprotect(&raw).unwrap_or(raw.clone())
            } else {
                raw.clone()
            };

            let content = String::from_utf8_lossy(&plaintext_bytes);
            let parts: Vec<&str> = content.trim().splitn(2, ':').collect();
            if parts.len() == 2 {
                if let (Ok(ek), Ok(dk)) = (hex::decode(parts[0]), hex::decode(parts[1])) {
                    if ek.len() == crate::crypto::MLKEM768_EK_SIZE && dk.len() == 2400 {
                        println!(
                            "[node:{}] ✓ Loaded persistent ML-KEM key: {}...",
                            port,
                            &parts[0][..16]
                        );
                        return (ek, dk);
                    }
                }
            }
        }
    }

    let kp = crate::crypto::pq_generate_keypair();
    let content = format!("{}:{}", hex::encode(&kp.ek), hex::encode(&kp.dk));
    let to_write = crate::key_protect::protect(content.as_bytes())
        .unwrap_or_else(|| content.as_bytes().to_vec());

    if std::fs::write(&key_path, &to_write).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
        }
        println!(
            "[node:{}] ✓ Generated and saved new ML-KEM key: {}...",
            port,
            &hex::encode(&kp.ek)[..16]
        );
    }
    (kp.ek, kp.dk)
}

/// Full V3 identity loaded from `~/.zero_protocol/node.toml`, shaped to
/// drop straight into the same `(pub_hex, sec_hex)` / `([u8;32], [u8;32])` /
/// `(Vec<u8>, Vec<u8>)` contracts `load_or_create_keypair`,
/// `load_or_create_x25519_keypair`, and `load_or_create_mlkem_keypair`
/// already return, so the caller needs no second code path downstream.
struct InstalledV3Identity {
    signing_pub_hex: String,
    signing_sec_hex: String,
    x25519_pk: [u8; 32],
    x25519_sk: [u8; 32],
    mlkem_ek: Vec<u8>,
    mlkem_dk: Vec<u8>,
    /// Raw ML-DSA-65 verifying key bytes — the same key
    /// `descriptor::fingerprint_from_ml_dsa65_pk` hashes into the
    /// `fingerprint` this relay's descriptor publishes (and the consensus
    /// carries as `RelayListing.fingerprint`). Kept alongside the other V3
    /// key material so the caller can derive the *same* `relay_fingerprint`
    /// the client reads back off the directory, instead of the
    /// unpublishable `derive_relay_fingerprint(signing_pub, x25519_pk)`
    /// value `run_node_typed_with_monitor` used unconditionally before.
    ml_dsa65_pk: Vec<u8>,
}

/// Prefer the identity `zero node install` already generated (and that
/// `zero node submit-descriptor` publishes) over inventing a brand-new one.
/// Without this, `run_node_typed_with_monitor` unconditionally called
/// `load_or_create_{keypair,x25519_keypair,mlkem_keypair}`, which — keyed
/// only by port, under files distinct from `node.toml` — silently generate a
/// fresh, unrelated identity on first run. The relay then authenticates its
/// V3 handshake with a key the directory never published, so every client's
/// `validate_server_key` fails with "server key mismatch at hop 1" against
/// the descriptor's `onion_keys.x25519` (confirmed reproducible 3/3 via the
/// real multi-process node-environment testnet). Returns `None` — never a
/// partial identity — when `node.toml` is absent, unparseable, records a
/// different `bind_addr`, predates ML-KEM (C3-2) fields, or any secret fails
/// to decode (wrong/missing `ZERO_KEY_PASSPHRASE`); the caller then falls
/// back to the pre-existing per-port generate/persist behavior unchanged, so
/// demo-mode / test invocations that never ran `node install` keep working
/// exactly as before.
fn load_installed_v3_identity(bind: &str) -> Option<InstalledV3Identity> {
    let path = crate::node_install::config_dir().join("node.toml");
    let content = std::fs::read_to_string(path).ok()?;
    let cfg: crate::node_install::NodeConfig = toml::from_str(&content).ok()?;
    let id = cfg.identity;
    if id.bind_addr != bind {
        return None;
    }
    if id.x25519_pk.is_empty() || id.x25519_sk.is_empty() {
        return None;
    }
    if id.ml_kem_768_pk.is_empty() || id.ml_kem_768_sk.is_empty() {
        return None;
    }
    if id.ml_dsa65_pk.is_empty() {
        return None;
    }
    let ml_dsa65_pk = hex::decode(&id.ml_dsa65_pk).ok()?;

    let signing_seed = crate::node_install::decode_node_secret_key_hex(&id.signing_sk)?;
    let signing_pub_hex = id.signing_pk.clone();
    let signing_sec_hex = hex::encode(signing_seed);

    let x25519_pk: [u8; 32] = hex::decode(&id.x25519_pk).ok()?.try_into().ok()?;
    let x25519_sk: [u8; 32] = crate::node_install::decode_node_secret_key_hex(&id.x25519_sk)?;

    let mlkem_ek = hex::decode(&id.ml_kem_768_pk).ok()?;
    let mlkem_dk = crate::node_install::decode_node_secret_bytes_hex(&id.ml_kem_768_sk)?;
    if mlkem_ek.len() != crate::crypto::MLKEM768_EK_SIZE || mlkem_dk.len() != 2400 {
        return None;
    }

    Some(InstalledV3Identity {
        signing_pub_hex,
        signing_sec_hex,
        x25519_pk,
        x25519_sk,
        mlkem_ek,
        mlkem_dk,
        ml_dsa65_pk,
    })
}

/// Resolve the routable address this node should advertise in its NodeAd.
///
/// If `bind` has a specific public IP (not 0.0.0.0 / :: / loopback), that IP is
/// returned as-is.  If it is unspecified or loopback, we attempt STUN discovery
/// on a temporary socket so that CGNAT/NAT peers can reach us.  Falls back to
/// the original bind string if STUN fails — the caller (`announce_self`) will
/// skip publication of unroutable addresses anyway.
async fn resolve_announce_addr(bind: &str) -> String {
    let sa: std::net::SocketAddr = match bind.parse() {
        Ok(a) => a,
        Err(_) => return bind.to_string(),
    };
    let ip = sa.ip();
    let port = sa.port();

    if !ip.is_unspecified() && !ip.is_loopback() {
        // Configured with a specific routable IP — use it directly.
        return bind.to_string();
    }

    // Wildcard or loopback — discover public IP via STUN on a throw-away socket.
    if let Ok(tmp) = tokio::net::UdpSocket::bind("0.0.0.0:0").await {
        for srv in &["stun.l.google.com:19302", "stun1.l.google.com:19302"] {
            if let Some(ext) = crate::stun::discover_on_socket(&tmp, srv).await {
                let ext_ip = ext.ip();
                if !ext_ip.is_unspecified() && !ext_ip.is_loopback() {
                    let resolved = format!("{}:{}", ext_ip, port);
                    eprintln!("[node_ads] resolved announce addr: {} → {}", bind, resolved);
                    return resolved;
                }
            }
        }
    }

    // STUN failed — return the original bind string; announce_self will guard
    // against 0.0.0.0 being broadcast.
    bind.to_string()
}

pub async fn run_node_with_directory(bind: &str, level: PrivacyLevel, dir_url: &str) {
    let node_type = match level {
        PrivacyLevel::L1Direct => "exit",
        PrivacyLevel::L2MultiHop => "relay",
        PrivacyLevel::L3SelectiveMix => "mix",
    };
    run_node_typed(bind, level, dir_url, node_type).await;
}

/// Run a node with an explicit type — used by demo mode which knows each
/// node's position in the circuit (guard/relay/mix/exit).
pub async fn run_node_typed(bind: &str, level: PrivacyLevel, dir_url: &str, node_type: &str) {
    run_node_typed_with_monitor(bind, level, dir_url, node_type, None).await;
}

/// ADR 0028: resolve the correct `header_mac` key for traffic to/from
/// `peer_addr` on a V3 session.
///
/// If `peer_addr` matches a relay in this node's own verified consensus,
/// the two relays authenticate the link with the static-ECDH key from
/// `handshake_runtime::derive_link_hdr_key` — never with the session's own
/// client-shared `hdr` (per ADR 0028's security requirement, an extending
/// relay must never hold the next hop's real session secrets). If
/// `peer_addr` is not a known relay, it is the real end-user client talking
/// directly to hop 0 — `session_hdr` (that session's own key, unchanged
/// from pre-ADR-0028 behavior) is correct as-is.
async fn resolve_hop_hdr_key(
    consensus_index: &RwLock<crate::consensus_index::ConsensusNodeIndex>,
    my_static_x25519_sk: &[u8; 32],
    my_fingerprint: &[u8; 32],
    peer_addr: SocketAddr,
    session_hdr: &[u8; 32],
) -> Option<[u8; 32]> {
    let peer = {
        let idx = consensus_index.read().await;
        idx.resolve_address(&peer_addr).cloned()
    };
    match peer {
        Some(peer) => {
            let peer_x25519: [u8; 32] = hex::decode(&peer.x25519_pk)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())?;
            let peer_fp = crate::consensus_index::fingerprint_string_to_digest(&peer.fingerprint)?;
            crate::handshake_runtime::derive_link_hdr_key(
                my_static_x25519_sk,
                &peer_x25519,
                my_fingerprint,
                &peer_fp,
            )
        }
        None => Some(*session_hdr),
    }
}

/// ADR 0028: `v3_relay_sessions` is keyed only by each session's own
/// upstream-facing CID. A cell arriving on the *downstream* leg of a
/// telescoped circuit (i.e. from a relay this hop itself extended toward)
/// carries the CID this relay chose for that leg — `downstream_cid`, never a
/// key in `v3_relay_sessions` directly. `downstream_cid_index` is the
/// reverse map (downstream_cid -> own cid) populated wherever
/// `sess.downstream_cid` is assigned; this resolves an inbound wire CID to
/// the key `v3_relay_sessions` actually uses, so every packet-type branch
/// finds the same session regardless of which leg the cell arrived on.
fn resolve_relay_session_cid(
    wire_cid: &[u8; 8],
    v3_relay_sessions: &HashMap<[u8; 8], crate::circuit::V3RelaySession>,
    downstream_cid_index: &HashMap<[u8; 8], [u8; 8]>,
) -> [u8; 8] {
    if v3_relay_sessions.contains_key(wire_cid) {
        *wire_cid
    } else {
        downstream_cid_index
            .get(wire_cid)
            .copied()
            .unwrap_or(*wire_cid)
    }
}

const V3_SESSION_IDLE_TIMEOUT_SECS: u64 = 600; // 10 minutes idle
const MAX_V3_SESSIONS: usize = 4096;

/// Remove one V3 relay session and every index entry pointing at it.
pub(crate) fn remove_v3_relay_session(
    cid: &[u8; 8],
    v3_relay_sessions: &mut HashMap<[u8; 8], crate::circuit::V3RelaySession>,
    v3_sessions: &mut HashMap<SocketAddr, std::sync::Arc<crate::handshake_engine::V3SessionKeys>>,
    v3_sessions_cid: &mut HashMap<[u8; 8], std::sync::Arc<crate::handshake_engine::V3SessionKeys>>,
    downstream_cid_index: &mut HashMap<[u8; 8], [u8; 8]>,
) -> Option<crate::circuit::V3RelaySession> {
    let sess = v3_relay_sessions.remove(cid)?;
    v3_sessions.remove(&sess.upstream);
    v3_sessions_cid.remove(cid);
    if let Some(dcid) = sess.downstream_cid {
        downstream_cid_index.remove(&dcid);
    }
    Some(sess)
}

/// ADR 0038 §1: a relay dropping a session for its own reasons sends
/// `DESTROY` on both links, then zeroizes. Never logs the CID or peers.
async fn destroy_evicted_v3_sessions(
    evicted: Vec<crate::circuit::V3RelaySession>,
    socket: &tokio::net::UdpSocket,
    consensus_index: &RwLock<crate::consensus_index::ConsensusNodeIndex>,
    node_sk: &[u8; 32],
    relay_fingerprint: &[u8; 32],
) {
    for mut sess in evicted {
        if let Some((cell, addr)) = sess.destroy_toward_downstream() {
            let _ = socket.send_to(&cell.serialize(), addr).await;
        }
        if let Some(k) = resolve_hop_hdr_key(
            consensus_index,
            node_sk,
            relay_fingerprint,
            sess.upstream,
            &sess.keys.hdr,
        )
        .await
        {
            let cell = sess.destroy_toward_upstream(&k);
            let _ = socket.send_to(&cell.serialize(), sess.upstream).await;
        }
        sess.close();
    }
}

/// Evict idle and over-capacity sessions; returns them so the caller can
/// send `DESTROY` on both links (`destroy_evicted_v3_sessions`).
pub(crate) fn evict_stale_v3_relay_sessions(
    v3_relay_sessions: &mut HashMap<[u8; 8], crate::circuit::V3RelaySession>,
    v3_sessions: &mut HashMap<SocketAddr, std::sync::Arc<crate::handshake_engine::V3SessionKeys>>,
    v3_sessions_cid: &mut HashMap<[u8; 8], std::sync::Arc<crate::handshake_engine::V3SessionKeys>>,
    downstream_cid_index: &mut HashMap<[u8; 8], [u8; 8]>,
    now: Instant,
) -> Vec<crate::circuit::V3RelaySession> {
    let ttl = Duration::from_secs(V3_SESSION_IDLE_TIMEOUT_SECS);
    let mut evicted = Vec::new();

    // 1. Evict idle sessions
    let idle: Vec<[u8; 8]> = v3_relay_sessions
        .iter()
        .filter(|(_, sess)| now.duration_since(sess.last_active) > ttl)
        .map(|(cid, _)| *cid)
        .collect();
    for cid in idle {
        if let Some(sess) = v3_relay_sessions.remove(&cid) {
            v3_sessions.remove(&sess.upstream);
            v3_sessions_cid.remove(&cid);
            evicted.push(sess);
        }
    }
    // Prune reverse-index entries whose owning session no longer exists —
    // otherwise this map grows unbounded across circuit churn (hot-path
    // rule: no unbounded allocation from network input).
    downstream_cid_index.retain(|_, own_cid| v3_relay_sessions.contains_key(own_cid));

    // 2. Bound maximum capacity (LRU by last_active)
    if v3_relay_sessions.len() > MAX_V3_SESSIONS {
        let mut entries: Vec<([u8; 8], Instant, SocketAddr)> = v3_relay_sessions
            .iter()
            .map(|(cid, sess)| (*cid, sess.last_active, sess.upstream))
            .collect();
        entries.sort_by_key(|e| e.1);
        let excess = v3_relay_sessions.len() - MAX_V3_SESSIONS;
        for (cid, _, upstream) in entries.into_iter().take(excess) {
            if let Some(sess) = v3_relay_sessions.remove(&cid) {
                evicted.push(sess);
            }
            v3_sessions.remove(&upstream);
            v3_sessions_cid.remove(&cid);
        }
        downstream_cid_index.retain(|_, own_cid| v3_relay_sessions.contains_key(own_cid));
    }
    evicted
}

pub async fn run_node_typed_with_monitor(
    bind: &str,
    level: PrivacyLevel,
    dir_url: &str,
    node_type: &str,
    monitor_port: Option<u16>,
) {
    // Shared metrics counter — incremented in the Sphinx hot path and served by
    // the optional in-process monitor endpoint.
    let node_metrics = crate::node_monitor::NodeMetrics::new();
    if let Some(port) = monitor_port {
        let m = node_metrics.clone();
        tokio::spawn(async move {
            if let Err(e) = crate::node_monitor::start_monitor(port, m).await {
                eprintln!("[monitor] failed to start on port {}: {}", port, e);
            }
        });
        eprintln!("[monitor] in-process monitor started on port {}", port);
    }

    crate::crypto::init();

    let policy = MixPolicy::for_level(level);
    let is_exit = node_type == "exit";

    let socket = UdpSocket::bind(bind)
        .await
        .unwrap_or_else(|e| panic!("Failed to bind {}: {}", bind, e));

    println!("╔══════════════════════════════════════════════════");
    println!("║ Node  : {} [{}]", bind, node_type);
    println!("║ Level : {}", level);
    println!(
        "║ Mix   : {} (mean ~{:.0}ms exp, batch ≥ {})",
        if policy.mixing_enabled {
            "ON (Poisson)"
        } else {
            "OFF"
        },
        policy.mean_mix_delay_ms(),
        policy.batch_min,
    );
    println!("╚══════════════════════════════════════════════════");

    // Load or create persistent Ed25519 signing keypair
    let bind_port: u16 = bind
        .parse::<std::net::SocketAddr>()
        .map(|a| a.port())
        .unwrap_or(9000);
    let bind_ip: std::net::IpAddr = bind
        .parse::<std::net::SocketAddr>()
        .map(|a| a.ip())
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
    let installed_identity = load_installed_v3_identity(bind);
    let (signing_pub, signing_sec) = match &installed_identity {
        Some(id) => {
            println!(
                "[{}] ✓ Using installed identity from node.toml: {}...",
                bind,
                &id.signing_pub_hex[..16.min(id.signing_pub_hex.len())]
            );
            (id.signing_pub_hex.clone(), id.signing_sec_hex.clone())
        }
        None => load_or_create_keypair(bind_port),
    };

    // Load or create persistent X25519 keypair (used for Sphinx + handshakes).
    // Must be stable across restarts — clients build Sphinx using the public key
    // from the directory; a new key on every restart causes MAC failures.
    let (node_pk, node_sk) = match &installed_identity {
        Some(id) => (id.x25519_pk, id.x25519_sk),
        None => load_or_create_x25519_keypair(bind_port),
    };
    let node_pk_hex = hex::encode(node_pk);
    println!("[{}] Ed25519 signing key: {}…", bind, &signing_pub[..16]);

    // Load or create persistent ML-KEM-768 keypair for V3 handshake
    let (relay_static_mlkem_ek_vec, _relay_static_mlkem_dk_vec) = match &installed_identity {
        Some(id) => (id.mlkem_ek.clone(), id.mlkem_dk.clone()),
        None => load_or_create_mlkem_keypair(bind_port),
    };
    let mut relay_static_mlkem_ek = [0u8; 1184];
    if relay_static_mlkem_ek_vec.len() == 1184 {
        relay_static_mlkem_ek.copy_from_slice(&relay_static_mlkem_ek_vec);
    }
    // The V3 handshake transcript must bind to the SAME relay_fingerprint
    // value a client reads back from the consensus (`hop.fingerprint`,
    // `directory::HopInfo::fingerprint` → `handshake_runtime::extract_hop_v3_keys`),
    // which is `descriptor::fingerprint_from_ml_dsa65_pk(ml_dsa65_pk)` — the
    // same formula `relay_publish::build_self_descriptor` used to compute
    // what got published. `derive_relay_fingerprint(signing_pub, node_pk)`
    // is a different, never-published value that no client can ever
    // reproduce, so using it here made every real V3 handshake fail with
    // AuthTagMismatch (confirmed via the real multi-process node-environment
    // testnet — the two sides were binding to two different fingerprints).
    let relay_fingerprint: [u8; 32] = match &installed_identity {
        Some(id) => {
            let fp_str = crate::descriptor::fingerprint_from_ml_dsa65_pk(&id.ml_dsa65_pk);
            let hex_part = fp_str.strip_prefix("b2:").unwrap_or(&fp_str);
            hex::decode(hex_part)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .unwrap_or_else(|| {
                    crate::handshake_runtime::derive_relay_fingerprint(&signing_pub, &node_pk)
                })
        }
        None => crate::handshake_runtime::derive_relay_fingerprint(&signing_pub, &node_pk),
    };

    // ── Register with directory (non-fatal) ───────────────────────────────
    let dir = DirectoryClient::new(dir_url);
    // ADR 0006: load consensus tip when directory is reachable (non-fatal).
    // ADR 0028: retain the fetched NodeList (previously discarded — `let _
    // = ...`) and index it by fingerprint/address so EXTEND processing can
    // resolve a next-hop fingerprint against this relay's own verified
    // consensus without ever trusting a wire-supplied address (CLAUDE.md:
    // relay keys come from the verified consensus, never from a handshake
    // message). Refreshed periodically below, same cadence class as the
    // existing heartbeat task.
    let consensus_index = Arc::new(RwLock::new(match dir.fetch_nodes().await {
        Ok(list) => crate::consensus_index::ConsensusNodeIndex::build(&list),
        Err(_) => crate::consensus_index::ConsensusNodeIndex::default(),
    }));
    {
        let dir_url = dir_url.to_string();
        let idx = consensus_index.clone();
        tokio::spawn(async move {
            let dir = DirectoryClient::new(&dir_url);
            let mut last_refresh_error: Option<(String, std::time::Instant)> = None;
            loop {
                // Open issue 3 (2026-12-12 testnet): consensus periods are
                // hourly. A client that fetches the new document in the
                // first seconds of a period binds its transcript to a hash
                // this relay does not hold yet, and every handshake through
                // it fails closed until the next poll. Poll fast for a short
                // window after each boundary, and every 60 s otherwise.
                let now_unix = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let held_period = crate::dirauth::live_consensus_freshness()
                    .read()
                    .ok()
                    .and_then(|g| (*g).map(|(p, _, _)| p));
                tokio::time::sleep(consensus_refresh_delay(now_unix, held_period)).await;
                match dir.fetch_nodes().await {
                    Ok(list) => {
                        let built = crate::consensus_index::ConsensusNodeIndex::build(&list);
                        *idx.write().await = built;
                        last_refresh_error = None;
                    }
                    Err(e) => {
                        // A rejected document used to vanish here without a
                        // trace (2026-12-14: no relay logged why it stayed
                        // on period 499232 for two hours). The error is a
                        // verification or transport failure of the directory
                        // document: no client, circuit or key material.
                        // Logged when the text changes, and at most every
                        // 10 minutes otherwise.
                        let msg = e.to_string();
                        let due = match &last_refresh_error {
                            Some((m, at)) => {
                                *m != msg || at.elapsed() >= std::time::Duration::from_secs(600)
                            }
                            None => true,
                        };
                        if due {
                            eprintln!(
                                "[directory] consensus refresh failed, keeping the last verified index: {msg}"
                            );
                            last_refresh_error = Some((msg, std::time::Instant::now()));
                        }
                    }
                }
                // On fetch failure: keep the last-known-good index rather than
                // clearing it — matches this relay's own established
                // authority-outage semantics (an already-verified index
                // survives a transient directory outage; EXTEND processing
                // still fails closed on its own freshness check via
                // fresh_consensus_hash(), independent of this index).
            }
        });
    }
    let consensus_tip = dir.consensus_tip();
    // ── DHT: create self-descriptor on a dedicated socket ───────────────────
    let dht_xpk: [u8; 32] = node_pk;
    let dht_role = match node_type {
        "guard" => crate::dht::NodeRole::Guard,
        "exit" => crate::dht::NodeRole::Exit,
        _ => crate::dht::NodeRole::Mix,
    };
    let dht_sign_sk = ed25519_dalek::SigningKey::generate(&mut rand::thread_rng());
    let dht_spk: [u8; 32] = dht_sign_sk.verifying_key().to_bytes();
    let dht_own_desc = crate::dht::NodeDescriptor::create(
        bind.to_string(),
        dht_spk,
        dht_xpk,
        dht_role,
        &dht_sign_sk,
    );
    // Keep the DHT signing key for periodic descriptor refresh (avoids stale timestamps).
    let dht_sign_sk_arc = std::sync::Arc::new(dht_sign_sk);
    // DHT runs on a dedicated socket (avoids Arc<UdpSocket> restructuring)
    let dht_socket = std::sync::Arc::new(
        tokio::net::UdpSocket::bind("0.0.0.0:0")
            .await
            .expect("dht socket"),
    );
    let dht_node = std::sync::Arc::new(crate::dht::DhtNode::from_socket(
        dht_socket.clone(),
        dht_own_desc.clone(),
    ));
    // Background task: pump DHT socket → handle_packet
    {
        let dht2 = dht_node.clone();
        let sock2 = dht_socket.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 65536];
            loop {
                if let Ok((n, from)) = sock2.recv_from(&mut buf).await {
                    // Strip MSG_DHT prefix if present (sent by remote build_msg)
                    let data = if n > 0 && buf[0] == crate::dht::MSG_DHT {
                        &buf[1..n]
                    } else {
                        &buf[..n]
                    };
                    dht2.handle_packet(data, from).await;
                }
            }
        });
    }
    // G3: Optional startup validation (identity + config + admission check)
    {
        let startup_cfg = crate::config::ZeroConfig::load();
        if startup_cfg.startup_validation {
            let status = crate::node_install::register_node_offline_check();
            if status.success {
                eprintln!("[{}] startup-validation: OK — {}", bind, status.detail);
            } else {
                eprintln!(
                    "[{}] startup-validation: WARN — {} (continuing startup)",
                    bind, status.detail
                );
            }
        }
    }

    // Announce self to known local seeds (non-blocking)
    // G1: uses BootstrapRegistry addresses (operator-configurable via bootstrap.toml)
    // G2: updates PeerHealthTracker with outcome
    {
        let dht3 = dht_node.clone();
        let bind_str = bind.to_string();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;

            // G1: prefer BootstrapRegistry over hardcoded strings
            let registry = crate::bootstrap_registry::BootstrapRegistry::load();
            let seeds = {
                let addrs = registry.all_addresses();
                if !addrs.is_empty() {
                    addrs
                } else {
                    vec![
                        "89.167.84.13:9001".to_string(),
                        "204.168.177.167:9002".to_string(),
                        "204.168.174.147:9003".to_string(),
                        "204.168.195.49:9004".to_string(),
                    ]
                }
            };

            let peers = dht3.bootstrap(&seeds).await;

            // G2: persist bootstrap outcome to PeerHealthTracker
            {
                let mut tracker = crate::bootstrap::PeerHealthTracker::load();
                crate::bootstrap::mark_batch_health(&mut tracker, &seeds, peers > 0);
                tracker.save();
            }

            if peers > 0 {
                eprintln!("[{}] DHT: {} peers discovered", bind_str, peers);
            }
        });
    }
    // Publish this node's NodeAd under guards.zero / mixes.zero / exits.zero.
    // Re-announced every NODE_AD_RENEWAL_SECS so the DHT entry stays fresh.
    // Also refreshes the DhtNode's own descriptor each cycle to prevent Pong
    // responses from carrying a stale timestamp (verify() rejects descriptors
    // older than 2 hours, which breaks bootstrap for long-running nodes).
    {
        let ann_dht = dht_node.clone();
        let ann_addr = resolve_announce_addr(bind).await;
        let ann_role = node_type.to_string();
        let ann_spk: [u8; 32] = hex::decode(&signing_pub)
            .ok()
            .and_then(|b| b.try_into().ok())
            .unwrap_or([0u8; 32]);
        let ann_xpk: [u8; 32] = node_pk;
        // Real ML-KEM-768 capability, so DHT-discovered NodeAds can prove V3
        // eligibility (see docs/migration/DHT_V3_CAPABILITY_ADVERTISEMENT_AND_TESTNET_COMPLETION_REPORT.md).
        let ann_mlkem_pk: [u8; 1184] = relay_static_mlkem_ek;
        let ann_sk_bytes: Option<[u8; 32]> = hex::decode(&signing_sec)
            .ok()
            .and_then(|b| b.try_into().ok());
        let dht_sk_for_refresh = dht_sign_sk_arc.clone();
        let dht_spk_for_refresh = dht_spk;
        let dht_xpk_for_refresh = dht_xpk;
        let dht_role_for_refresh = dht_role;
        let dht_addr_for_refresh = bind.to_string();
        tokio::spawn(async move {
            let Some(sk_arr) = ann_sk_bytes else { return };
            let sk = ed25519_dalek::SigningKey::from_bytes(&sk_arr);
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            // Load admission token from node config if present.
            let admission_token = crate::config::ZeroConfig::load().admission_token.clone();
            crate::node_ads::announce_self(
                &ann_dht,
                ann_spk,
                ann_xpk,
                ann_addr.clone(),
                ann_role.clone(),
                &sk,
                admission_token.as_deref(),
                Some(ann_mlkem_pk),
            )
            .await;
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(
                    crate::node_ads::NODE_AD_RENEWAL_SECS,
                ))
                .await;
                // Re-bootstrap if the routing table is nearly empty so replication
                // continues to work on long-running nodes (e.g. Guard EU-DE whose
                // initial bootstrap only acquired 1 peer whose ACKs time out).
                if ann_dht.routing.read().await.len() < 2 {
                    let registry = crate::bootstrap_registry::BootstrapRegistry::load();
                    let seeds = {
                        let addrs = registry.all_addresses();
                        if !addrs.is_empty() {
                            addrs
                        } else {
                            vec![
                                "89.167.84.13:9001".to_string(),
                                "204.168.177.167:9002".to_string(),
                                "204.168.174.147:9003".to_string(),
                                "204.168.195.49:9004".to_string(),
                            ]
                        }
                    };
                    eprintln!(
                        "[dht] routing table small ({}); re-bootstrapping",
                        ann_dht.routing.read().await.len()
                    );
                    ann_dht.bootstrap(&seeds).await;
                }
                // Refresh the DHT node's own descriptor so Pong responses stay within
                // the 2-hour verify() freshness window even on long-running nodes.
                let refreshed = crate::dht::NodeDescriptor::create(
                    dht_addr_for_refresh.clone(),
                    dht_spk_for_refresh,
                    dht_xpk_for_refresh,
                    dht_role_for_refresh,
                    &dht_sk_for_refresh,
                );
                ann_dht.refresh_own_desc(refreshed).await;
                let admission_token = crate::config::ZeroConfig::load().admission_token.clone();
                crate::node_ads::announce_self(
                    &ann_dht,
                    ann_spk,
                    ann_xpk,
                    ann_addr.clone(),
                    ann_role.clone(),
                    &sk,
                    admission_token.as_deref(),
                    Some(ann_mlkem_pk),
                )
                .await;
            }
        });
    }

    match dir
        .register(
            &node_pk_hex,
            bind,
            node_type,
            100,
            &signing_sec,
            &signing_pub,
        )
        .await
    {
        Ok(_) => println!("[{}] ✓ Registered with directory ({})", bind, dir_url),
        Err(e) => println!("[{}] ⚠ Directory offline — standalone mode ({})", bind, e),
    }

    // ── Heartbeat loop ────────────────────────────────────────────────────
    let circuit_count = Arc::new(AtomicU32::new(0));
    let bytes_forwarded = Arc::new(AtomicU64::new(0));
    {
        let pk = node_pk_hex.clone();
        let sign_pub = signing_pub.clone();
        let sign_sec = signing_sec.clone();
        let dir_url = dir_url.to_string();
        let cc = circuit_count.clone();
        let bf = bytes_forwarded.clone();
        tokio::spawn(async move {
            let dir = DirectoryClient::new(&dir_url);
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            interval.tick().await; // skip first immediate tick

            // Consecutive-failure tracking for quiet-mode suppression.
            // First 3 failures log normally; beyond that, one line every 5 min.
            let mut consecutive_failures: u32 = 0;
            let mut last_quiet_log = Instant::now()
                .checked_sub(Duration::from_secs(300))
                .unwrap_or(Instant::now());

            loop {
                interval.tick().await;
                let circuits = cc.load(Ordering::Relaxed);
                let bytes_fwd = bf.swap(0, Ordering::Relaxed);
                match dir
                    .heartbeat(&pk, circuits, bytes_fwd, &sign_sec, &sign_pub)
                    .await
                {
                    Ok(_) => {
                        if consecutive_failures > 0 {
                            eprintln!(
                                "[heartbeat] recovered after {} consecutive failure(s)",
                                consecutive_failures
                            );
                        }
                        consecutive_failures = 0;
                    }
                    Err(e) => {
                        consecutive_failures += 1;
                        if consecutive_failures <= 3 {
                            // Log the full error for the first few failures
                            eprintln!("[heartbeat] {}", e);
                        } else if last_quiet_log.elapsed() >= Duration::from_secs(300) {
                            // Quiet mode: one reminder every 5 minutes
                            eprintln!(
                                "[heartbeat] still failing ({} consecutive); \
                                directory may be offline or this node is in standalone mode",
                                consecutive_failures
                            );
                            last_quiet_log = Instant::now();
                        }
                    }
                }
            }
        });
    }

    // ── Persistent global replay window ─────────────────────────────────────
    // Loaded from disk on startup so nonces seen before a restart are still
    // rejected. Saved every 60 s in a background task and on clean shutdown.
    let global_replay = Arc::new(tokio::sync::Mutex::new(
        crate::replay::ReplayWindow::load_for_port(bind_port),
    ));
    {
        let gr = global_replay.clone();
        let port = bind_port;
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(60));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                gr.lock().await.save_for_port(port);
            }
        });
    }

    let zero_cfg = crate::config::ZeroConfig::load();

    // ── Real TLS 1.3 guard listener (L3 enforced; L1/L2 opt-in) ─────────────
    // Automatically active for L3SelectiveMix; can also be enabled for lower
    // levels via use_real_tls = true in config.
    let use_real_tls_effective = zero_cfg.use_real_tls || level == PrivacyLevel::L3SelectiveMix;
    if use_real_tls_effective {
        let (cert_der, key_der) = crate::tls_transport::generate_or_load_node_tls_cert(bind_port);
        let fp = crate::tls_transport::cert_fingerprint(&cert_der);
        println!("[{}] TLS cert fingerprint: {}", bind, hex::encode(fp));
        let tls_port = zero_cfg.tls_guard_port;
        let tls_bind = format!("{}:{}", bind_ip, tls_port);
        let main_sock_addr = socket.local_addr().unwrap();
        match crate::tls_transport::GuardTlsListener::bind(&tls_bind, cert_der, key_der).await {
            Ok(mut listener) => {
                println!(
                    "[{}] Real TLS 1.3 guard listener on port {}",
                    bind, tls_port
                );
                tokio::spawn(async move {
                    loop {
                        match listener.accept().await {
                            Ok(session) => {
                                let main_addr = main_sock_addr;
                                tokio::spawn(crate::tls_transport::run_tls_udp_bridge(
                                    session, main_addr,
                                ));
                            }
                            Err(e) => eprintln!("[tls] accept error: {}", e),
                        }
                    }
                });
            }
            Err(e) => eprintln!("[{}] TLS listener failed: {}", bind, e),
        }
    }

    let mut buf = [0u8; 65536];
    let mut v3_sessions: HashMap<
        SocketAddr,
        std::sync::Arc<crate::handshake_engine::V3SessionKeys>,
    > = HashMap::new();
    let mut v3_sessions_cid: HashMap<
        [u8; 8],
        std::sync::Arc<crate::handshake_engine::V3SessionKeys>,
    > = HashMap::new();
    let mut v3_relay_sessions: HashMap<[u8; 8], crate::circuit::V3RelaySession> = HashMap::new();
    // ADR 0028: reverse index (downstream_cid -> own cid) for cells arriving
    // on a telescoped circuit's downstream leg — see resolve_relay_session_cid.
    let mut downstream_cid_index: HashMap<[u8; 8], [u8; 8]> = HashMap::new();
    // ADR 0008 §3: per-peer limit on answering CONSENSUS_REQ.
    let mut consensus_serve_limiter = crate::consensus_fetch::ServeRateLimiter::default();
    // ADR 0028: EXTENDs waiting for their next hop's CREATED (never waited
    // for inline — the loop keeps serving every other circuit).
    let mut pending_extends = PendingExtends::default();
    // ADR 0039: hidden-service terminal-hop state (intro registrations,
    // rendezvous cookies, spliced pairs) when this relay is chosen as an
    // introduction or rendezvous point.
    let mut hs_relay = crate::hs_relay_v3::HsRelayState::new();
    // P2-6 — RETRY stateless DoS defence (spec/handshake.md §8): per-slot
    // relay-local cookie keys and the first-attempt CREATE load gate.
    let mut retry_keys = crate::retry::RetryCookieKeys::new(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    );
    let mut create_gate = crate::retry::CreateLoadGate::default();

    let mut mix_queue: VecDeque<QueueEntry> = VecDeque::new();

    // Exit node forwarder — TCP/UDP connection tracking + IP NAT
    let exit_ip = crate::forwarder::detect_local_ip();
    // Wrap socket in Arc so the forwarder can send replies directly
    let socket = std::sync::Arc::new(socket);
    let acct_metrics = std::sync::Arc::new(crate::accounting::AccountingMetrics::new());
    let forwarder = crate::forwarder::ExitForwarder::new(exit_ip)
        .with_socket(socket.clone())
        .with_acct_metrics(acct_metrics.clone());
    println!("[{}] Exit forwarder ready (local IP: {})", bind, exit_ip);
    // P3-3/P3-6: this relay is V3-only. The classical (pre-V3) plane and the
    // classical exit's direct ZERO_PROXY TCP listener have been removed.
    println!("[{}] V3-only relay (classical plane removed)", bind);
    // Load exit policy so operators get immediate confirmation on boot.
    // Runtime-4: also kept in scope for the rest of this function — the V3
    // TCP/UDP return path enforces the same policy before any outbound
    // connection (Phase 5), the same way the classical/SOCKS5 paths already
    // do; it must not be a fresh, unloaded instance at that call site.
    // Named `exit_policy`, not `policy` — this function already has an
    // unrelated `policy: MixPolicy` in scope (mix-delay/cover-traffic
    // config); reusing the name would silently shadow it.
    let exit_policy = crate::forwarder::ExitPolicy::load();
    {
        println!("[{}] Exit policy active:", bind);
        println!(
            "[{}]   block_bittorrent : {}",
            bind, exit_policy.block_bittorrent
        );
        println!("[{}]   block_smtp       : {}", bind, exit_policy.block_smtp);
        println!(
            "[{}]   block_low_ports  : {}",
            bind, exit_policy.block_low_ports
        );
        println!(
            "[{}]   block_private_ip : {}",
            bind, exit_policy.block_private_ip
        );
        if !exit_policy.blocked_domains.is_empty() {
            println!(
                "[{}]   blocked_domains  : {:?}",
                bind, exit_policy.blocked_domains
            );
        }
    }

    // ── Periodic accounting flush (every 300s) ────────────────────────────────
    {
        let metrics_bg = acct_metrics.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(300));
            interval.tick().await;
            let mut last_relayed: u64 = 0;
            let mut last_circuits: u64 = 0;
            let mut last_exited: u64 = 0;
            loop {
                interval.tick().await;
                let cur_relayed = metrics_bg
                    .total_bytes_relayed
                    .load(std::sync::atomic::Ordering::Relaxed);
                let cur_circuits = metrics_bg
                    .total_circuits_served
                    .load(std::sync::atomic::Ordering::Relaxed);
                let cur_exited = metrics_bg
                    .total_bytes_exited
                    .load(std::sync::atomic::Ordering::Relaxed);
                let delta_relayed = cur_relayed.saturating_sub(last_relayed);
                let delta_circuits = cur_circuits.saturating_sub(last_circuits);
                let delta_exited = cur_exited.saturating_sub(last_exited);
                last_relayed = cur_relayed;
                last_circuits = cur_circuits;
                last_exited = cur_exited;
                if delta_relayed == 0 && delta_circuits == 0 && delta_exited == 0 {
                    continue;
                }
                let mut store = crate::accounting::AccountingStore::load("relay");
                if delta_relayed > 0 {
                    store.record_mix_bytes(delta_relayed, delta_relayed);
                }
                if delta_exited > 0 {
                    store.record_exit_bytes(delta_exited, delta_exited);
                }
                for _ in 0..delta_circuits {
                    store.record_circuit_served();
                }
                store.update_uptime();
                store.refresh_earnings();
                store.save();
            }
        });
    }

    // PACKET-DISPATCH-LOOP — the per-datagram dispatch loop every relay
    // runs. `hot_path_no_client_metadata_logging_tests` anchors its scan on
    // this marker; do not reword it without updating that test. (It used to
    // anchor on the loop's `'packet:` label, which P3-10 left unused when
    // the classical `continue 'packet` arms were deleted.)
    loop {
        let recv_timeout = if policy.mixing_enabled {
            mix_queue
                .iter()
                .map(|e| e.release_at)
                .min()
                .map(|t| t.saturating_duration_since(Instant::now()))
                .unwrap_or(Duration::from_millis(50))
                .max(Duration::from_millis(1))
        } else {
            Duration::from_secs(3600)
        };

        // Err = the timeout above: only the mix queue needs attention.
        let received = tokio::time::timeout(recv_timeout, socket.recv_from(&mut buf)).await;

        if policy.mixing_enabled {
            flush_mix_queue(&mut mix_queue, &socket).await;
        }

        let (len, from) = match received {
            Ok(Ok(r)) if r.0 > 0 => r,
            Ok(Err(e)) => {
                eprintln!("[{}] recv error: {}", bind, e);
                continue;
            }
            _ => continue,
        };

        let msg_type = buf[0];

        // ── ADR 0006 / §2.5: wire 0x04 KEEPALIVE consensus advertise ────────
        // Distinguishable from legacy MSG_HANDSHAKE_WITH_CID (bare 0x04): cells
        // begin with version 0x30. Reply with this relay's tip when held.
        if let Some((_period, _hash)) = crate::wire_cell::try_parse_consensus_keepalive(&buf[..len])
        {
            let reply = consensus_tip
                .read()
                .ok()
                .and_then(|g| *g)
                .filter(|(p, _)| *p != 0);
            if let Some((p, h)) = reply {
                let cell = crate::wire_cell::encode_consensus_keepalive_cell(p, &h);
                let _ = socket.send_to(&cell, from).await;
            }
            continue;
        }

        // ── ADR 0008 / spec/wire.md §5.2–5.3: CONSENSUS_REQ ────────────────
        // Answered only from this relay's own fresh, verified consensus, and
        // only to a peer holding a live V3 session with it (its address was
        // validated by the handshake) at most once per SERVE_INTERVAL — a
        // FULL_DOCUMENT is many cells for one, so answering arbitrary
        // sources would make this a UDP amplifier. Anything else: silence.
        if let Some((held_period, held_hash)) =
            crate::wire_cell::try_parse_consensus_req(&buf[..len])
        {
            if v3_sessions.contains_key(&from)
                && consensus_serve_limiter.allow(from, Instant::now())
            {
                let now_unix = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let cache = crate::directory::fresh_serve_cache(now_unix);
                if let Some(cells) = crate::wire_cell::serve_consensus_req(
                    cache.as_ref(),
                    held_period,
                    &held_hash,
                    rand::random(),
                ) {
                    for cell in cells {
                        let _ = socket.send_to(&cell, from).await;
                    }
                }
            }
            continue;
        }

        // ── Fast-path: drop NAT control + cover packets immediately ────────
        // These must be checked FIRST — before any protocol handler — so that
        // a byte collision (e.g. MSG_PUNCH == 0x10) cannot accidentally reach
        // the Sphinx or DHT branches.
        if msg_type == packet::MSG_PUNCH || msg_type == packet::MSG_KEEPALIVE {
            continue; // NAT hole-punch / keepalive — no processing needed
        }
        // ── Zero Protocol V3 CREATE Handshake ─────────────────────────────
        if len == crate::wire_cell::CELL_TOTAL_LEN && buf[0] == crate::wire_cell::PROTOCOL_VERSION {
            if let Ok(cell) = crate::wire_cell::WireCell::parse(&buf[..len]) {
                if cell.transport.packet_type == crate::wire_cell::WirePacketType::Create {
                    // P2-6 — RETRY (spec/handshake.md §8), strictly before any
                    // asymmetric work. A non-zero retry_cookie is ALWAYS
                    // verified (constant time); a mismatch is a silent
                    // discard. A zero cookie is admitted while the load gate
                    // has capacity, otherwise answered with a RETRY cell and
                    // no state is kept.
                    {
                        let now_unix = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        let mut echoed = [0u8; 16];
                        echoed.copy_from_slice(&cell.payload[1225..1241]);
                        if echoed != [0u8; 16] {
                            if !retry_keys.verify(from, &echoed, now_unix) {
                                crate::obs::event_handshake_failed(crate::obs::HandshakeKind::V3);
                                continue;
                            }
                        } else if consensus_index
                            .read()
                            .await
                            .resolve_address(&from)
                            .is_none()
                            && !create_gate.admit(std::time::Instant::now())
                        {
                            // Consensus relays extending a circuit are never
                            // sent RETRY (§3: RETRY protects the guard before
                            // any circuit exists; relay-originated CREATEs
                            // are part of an EXTEND and do not retry).
                            if let Some(cookie) = retry_keys.issue(from, now_unix) {
                                let retry =
                                    crate::retry::build_retry_cell(cell.routing.cid, cookie);
                                let _ = socket.send_to(&retry.serialize(), from).await;
                            }
                            continue;
                        }
                    }
                    // spec/handshake.md §7 relay step 1 (ADR 0040): an
                    // unsupported `protocol_version` or `suite_id` MAY be
                    // answered with RETRY rather than silently discarded.
                    // ADR 0040 §4: an unlisted bridge MUST NOT expose this
                    // branch on a raw port — it answers deterministically,
                    // so it is a scanning oracle for an address whose
                    // existence is the secret.
                    // RETRY carries no capability information — its only
                    // role here is to tell a legitimate but mismatched
                    // client that the relay is reachable at this address.
                    // Checked from the raw payload bytes (§3 offsets 1..3
                    // and 3..5) strictly before any asymmetric work, so a
                    // mismatched CREATE costs the relay one BLAKE2b-128 and
                    // one 1320-byte reply — 1:1, never an amplifier.
                    {
                        let ver = u16::from_be_bytes([cell.payload[1], cell.payload[2]]);
                        let suite = u16::from_be_bytes([cell.payload[3], cell.payload[4]]);
                        if ver != crate::handshake_codec::PROTOCOL_VERSION_ZP3
                            || suite != crate::handshake_codec::SUITE_ZP3_A
                        {
                            let now_unix = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_secs())
                                .unwrap_or(0);
                            if let Some(cookie) = retry_keys.issue(from, now_unix) {
                                let retry =
                                    crate::retry::build_retry_cell(cell.routing.cid, cookie);
                                let _ = socket.send_to(&retry.serialize(), from).await;
                            }
                            continue;
                        }
                    }
                    // Runtime-2 (relay mirror fix): bind the transcript to a
                    // verified, non-zero, UNEXPIRED consensus hash only. No
                    // zero/default substitution — if this relay's own
                    // consensus is not yet populated OR has passed its own
                    // authorized validity window, fail closed exactly like
                    // any other V3 handshake error (spec §9.7): emit no
                    // response, do not downgrade, do not establish a
                    // session. Consensus freshness fix: fresh_consensus_hash()
                    // is the single authoritative freshness-checked read —
                    // shared with the client-side gate in daemon.rs — reused
                    // here rather than re-deriving expiry logic.
                    let now_unix = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let Some(consensus_hash) = crate::dirauth::fresh_consensus_hash(now_unix)
                    else {
                        crate::obs::event_handshake_failed(crate::obs::HandshakeKind::V3);
                        continue;
                    };
                    let network_id = 1u32;

                    match crate::handshake_runtime::relay_handle_v3_create(
                        &cell,
                        &node_sk,
                        &node_pk,
                        &relay_static_mlkem_ek,
                        &relay_fingerprint,
                        network_id,
                        &consensus_hash,
                    ) {
                        Ok((resp_cell, v3_keys)) => {
                            let resp_bytes = resp_cell.serialize();
                            let _ = socket.send_to(&resp_bytes, from).await;

                            v3_sessions.insert(from, std::sync::Arc::new(v3_keys.clone()));
                            v3_sessions_cid
                                .insert(cell.routing.cid, std::sync::Arc::new(v3_keys.clone()));

                            let hop_idx = (cell.routing.sequence & 0xFF) as u8;
                            let v3_keys_arc = std::sync::Arc::new(v3_keys.clone());
                            let v3_relay_sess = crate::circuit::V3RelaySession {
                                keys: v3_keys_arc.clone(),
                                key_cell: crate::circuit::new_key_cell(v3_keys_arc.clone()),
                                prev_epoch: None,
                                hop_index: hop_idx,
                                cid: cell.routing.cid,
                                upstream: from,
                                downstream: None,
                                downstream_cid: None,
                                downstream_k_hdr: None,
                                replay: crate::replay::SlidingReplayWindow::new(),
                                bwd_replay: crate::replay::SlidingReplayWindow::new(),
                                extended_bwd_replay: crate::replay::BoundedSequenceReplaySet::new(
                                    crate::circuit::EXTENDED_REPLAY_CAPACITY,
                                ),
                                last_active: Instant::now(),
                                // ADR 0028: telescoping means the backward
                                // cells a single upstream relay's own
                                // apply_relay_backward_layer() decrypts can
                                // originate from several independent relay
                                // sessions multiplexed onto one link (this
                                // hop's own EXTENDED reply, a deeper hop's
                                // EXTENDED relayed through it, Exit's Data
                                // traffic) — all under that ONE upstream
                                // relay's fixed (key, hop_index, epoch).
                                // `sequence` is the only remaining tweak
                                // input, so two sessions both starting their
                                // local counter at a fixed 1 can produce a
                                // genuine (key, tweak) collision the moment
                                // both reach position 1 on the same link —
                                // not merely a false replay match, an actual
                                // keystream reuse across two different
                                // plaintexts. Seeding from the same CSPRNG
                                // already used for downstream_cid below
                                // makes an actual collision between two
                                // independently-initialized sessions
                                // negligible, with no wire format or
                                // primitive change — SlidingReplayWindow's
                                // first-insert case accepts any u64 starting
                                // value (see replay.rs).
                                bwd_sequence: std::sync::Arc::new(
                                    std::sync::atomic::AtomicU64::new(rand::random::<u64>()),
                                ),
                                last_backward_sent: None,
                            };
                            v3_relay_sessions.insert(cell.routing.cid, v3_relay_sess);
                            let evicted = evict_stale_v3_relay_sessions(
                                &mut v3_relay_sessions,
                                &mut v3_sessions,
                                &mut v3_sessions_cid,
                                &mut downstream_cid_index,
                                Instant::now(),
                            );
                            // ADR 0039: forget any HS state (registrations,
                            // cookies, splices) an evicted circuit held.
                            for ev in &evicted {
                                hs_relay.on_teardown(&ev.cid);
                            }
                            destroy_evicted_v3_sessions(
                                evicted,
                                &socket,
                                &consensus_index,
                                &node_sk,
                                &relay_fingerprint,
                            )
                            .await;
                            // Aggregate gauge only — never per-circuit data.
                            node_metrics
                                .circuits_active
                                .store(v3_relay_sessions.len() as u64, Ordering::Relaxed);

                            crate::obs::event_handshake_ok(crate::obs::HandshakeKind::V3);
                            continue;
                        }
                        Err(_e) => {
                            // Spec §9.7: fail-closed, emit no response, do not downgrade
                            crate::obs::event_handshake_failed(crate::obs::HandshakeKind::V3);
                            continue;
                        }
                    }
                }

                // ── Zero Protocol V3 EXTEND (ADR 0028: relay-mediated telescoping) ──
                //
                // Two roles depending on this relay's position for the
                // circuit named by `cell.routing.cid`:
                //   - TRANSIT (sess.downstream is Some): peel this hop's own
                //     fwd layer — the exact same call Data cells use — and
                //     forward the cell downstream.
                //   - TERMINAL (sess.downstream is None): the client also
                //     layers the EXTEND under THIS relay's own fwd key
                //     (spec/handshake.md §2, ADR 0047), so the cell is peeled
                //     here first and the EXTEND is never in the clear on the
                //     link that carried it in. This relay IS the
                //     one being asked to extend. Resolve next_hop_fingerprint
                //     against this relay's own verified consensus (never a
                //     wire-supplied address), dumb-proxy the client's own
                //     CreatePayload (unchanged ephemeral keys — this relay
                //     never derives or holds the next hop's session secrets)
                //     to the resolved address as a real CREATE, and return
                //     the CREATED bytes upstream as EXTENDED.
                if cell.transport.packet_type == crate::wire_cell::WirePacketType::Extend {
                    let mut cell = cell.clone();
                    if let Some(sess) = v3_relay_sessions.get_mut(&cell.routing.cid) {
                        let Some(verify_key) = resolve_hop_hdr_key(
                            &consensus_index,
                            &node_sk,
                            &relay_fingerprint,
                            from,
                            &sess.keys.hdr,
                        )
                        .await
                        else {
                            crate::obs::event_discard(crate::obs::DiscardReason::Auth);
                            continue;
                        };
                        if !crate::wire_cell::verify_header_mac(
                            &verify_key,
                            &cell.transport,
                            &cell.routing,
                        ) {
                            crate::obs::event_discard(crate::obs::DiscardReason::Auth);
                            continue;
                        }
                        if !sess.replay.check_and_insert(cell.routing.sequence) {
                            crate::obs::event_discard(crate::obs::DiscardReason::Replay);
                            continue;
                        }
                        sess.last_active = Instant::now();

                        if sess.downstream.is_some() {
                            // TRANSIT.
                            if let Err(e) = crate::onion_fwd::peel_forward_layer(
                                &sess.keys,
                                sess.hop_index,
                                &mut cell,
                            ) {
                                eprintln!(
                                    "[{}] ⚠ V3 EXTEND peel_forward_layer failed: {:?}",
                                    bind, e
                                );
                                continue;
                            }
                            if let (
                                Some(downstream_addr),
                                Some(downstream_cid),
                                Some(downstream_k_hdr),
                            ) = (sess.downstream, sess.downstream_cid, sess.downstream_k_hdr)
                            {
                                cell.routing.cid = downstream_cid;
                                cell.transport.header_mac = crate::wire_cell::compute_header_mac(
                                    &downstream_k_hdr,
                                    &cell.transport,
                                    &cell.routing,
                                );
                                let cell_bytes = cell.serialize();
                                let _ = socket.send_to(&cell_bytes, downstream_addr).await;
                                node_metrics
                                    .relay_cells_forwarded
                                    .fetch_add(1, Ordering::Relaxed);
                                crate::obs::event_forward_relay();
                            }
                            continue;
                        }

                        // TERMINAL — this relay is being asked to extend.
                        // ADR 0047: remove this relay's own forward layer
                        // first. A peel cannot fail authentication (the wide
                        // block cipher has no tag); a cell that was not
                        // layered for this circuit decrypts to noise and is
                        // discarded by the parse below, exactly like any
                        // other malformed EXTEND.
                        if crate::onion_fwd::peel_forward_layer(
                            &sess.keys,
                            sess.hop_index,
                            &mut cell,
                        )
                        .is_err()
                        {
                            crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
                            continue;
                        }
                        let extend_msg = match crate::handshake_codec::parse(&cell.payload) {
                            Ok(crate::handshake_codec::HandshakeMessage::Extend(p)) => p,
                            _ => {
                                crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
                                continue;
                            }
                        };
                        // One EXTEND in flight per circuit: a second one
                        // before the first completes would create duplicate
                        // downstream state. Silent discard.
                        if pending_extends.in_flight_for(&sess.cid, Instant::now()) {
                            crate::obs::event_discard(crate::obs::DiscardReason::Replay);
                            continue;
                        }

                        let now_unix = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        // Freshness CHECK only — this relay never runs the
                        // handshake crypto itself (dumb-proxy, see above), so
                        // the resulting hash value is unused, unlike CREATE's
                        // own gate which feeds it into relay_process_create.
                        if crate::dirauth::fresh_consensus_hash(now_unix).is_none() {
                            crate::obs::event_handshake_failed(crate::obs::HandshakeKind::V3);
                            continue;
                        }

                        // ADR 0028 §10/§12: resolve next_hop_fingerprint
                        // against THIS relay's own verified, locally-retained
                        // consensus. Unknown/revoked/malformed → fail closed.
                        let next_hop = {
                            let idx = consensus_index.read().await;
                            idx.resolve_fingerprint(&extend_msg.next_hop_fingerprint)
                                .cloned()
                        };
                        let Some(next_hop) = next_hop else {
                            crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
                            continue;
                        };
                        if next_hop.revoked {
                            crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
                            continue;
                        }
                        let Ok(next_hop_addr) = next_hop.address.parse::<SocketAddr>() else {
                            crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
                            continue;
                        };
                        let Some(next_hop_x25519) = hex::decode(&next_hop.x25519_pk)
                            .ok()
                            .and_then(|b| <[u8; 32]>::try_from(b).ok())
                        else {
                            crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
                            continue;
                        };

                        // Dumb-proxy the client's own CreatePayload (unchanged
                        // ephemeral keys) toward the resolved next hop as a
                        // real CREATE — this relay never accepts keys
                        // "supplied blindly" for its OWN identity toward that
                        // hop; it forwards exactly the client's own material
                        // so the CLIENT (not this relay) ends up sharing
                        // session secrets with the next hop.
                        let downstream_create = crate::handshake_codec::CreatePayload {
                            next_hop_fingerprint: [0u8; 32], // CREATE requires zero (ADR 0028)
                            ..extend_msg.clone()
                        };
                        let downstream_cid: [u8; 8] = rand::random::<u64>().to_be_bytes();
                        let next_hop_index = sess.hop_index + 1;
                        let epoch = cell.routing.epoch;
                        let sess_cid = sess.cid;
                        let sess_hop_index = sess.hop_index;
                        let bwd_seq = sess.bwd_sequence.fetch_add(1, Ordering::Relaxed);

                        let create_bytes = crate::handshake_codec::serialize(
                            &crate::handshake_codec::HandshakeMessage::Create(downstream_create),
                        );
                        let create_cell = crate::wire_cell::WireCell {
                            transport: crate::wire_cell::TransportHeader {
                                version: crate::wire_cell::PROTOCOL_VERSION,
                                packet_type: crate::wire_cell::WirePacketType::Create,
                                flags: 0,
                                reserved: 0,
                                header_mac: [0u8; 8],
                            },
                            routing: crate::wire_cell::RoutingHeader {
                                cid: downstream_cid,
                                sequence: next_hop_index as u64,
                                epoch,
                                reserved: [0u8; 6],
                            },
                            payload: create_bytes,
                        };

                        // Sent from the same shared socket every other cell on
                        // this relay uses, so the next hop's own recorded
                        // `upstream` (set once, at its CREATE time, to
                        // whichever address the CREATE physically arrived
                        // from) matches every future cell this relay forwards
                        // to it. Known, documented limitation: this relay's
                        // own inbound dispatch is blocked for up to the dial
                        // timeout while awaiting CREATED below — acceptable
                        // for this task's dev/test topology, not a
                        // production concurrency model. See the completion
                        // report.
                        if socket
                            .send_to(&create_cell.serialize(), next_hop_addr)
                            .await
                            .is_err()
                        {
                            crate::obs::event_handshake_failed(crate::obs::HandshakeKind::V3);
                            continue;
                        }

                        // Do NOT wait here: the relay loop must keep serving
                        // every other circuit while the next hop answers.
                        // The CREATED reply completes this EXTEND in the
                        // CREATED branch below (matched by downstream_cid and
                        // the next hop's address); unanswered entries expire.
                        let _ = sess_hop_index;
                        pending_extends.insert(
                            downstream_cid,
                            PendingExtend {
                                upstream_cid: sess_cid,
                                next_hop_addr,
                                next_hop_fingerprint: extend_msg.next_hop_fingerprint,
                                next_hop_x25519,
                                epoch,
                                bwd_seq,
                                deadline: Instant::now() + PENDING_EXTEND_TIMEOUT,
                            },
                            Instant::now(),
                        );
                    }
                    continue;
                }

                // ── ADR 0028: CREATED from a next hop completes a pending EXTEND ──
                // Accepted only for a downstream_cid this relay itself chose,
                // only from the next hop it sent that CREATE to, and only
                // before the entry expires. Anything else: silent discard.
                if cell.transport.packet_type == crate::wire_cell::WirePacketType::Created {
                    let Some(pending) =
                        pending_extends.take(&cell.routing.cid, from, Instant::now())
                    else {
                        crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
                        continue;
                    };
                    let created_payload = match crate::handshake_codec::parse(&cell.payload) {
                        Ok(crate::handshake_codec::HandshakeMessage::Created(p)) => p,
                        _ => {
                            crate::obs::event_handshake_failed(crate::obs::HandshakeKind::V3);
                            continue;
                        }
                    };
                    let extended_payload = crate::handshake_codec::serialize(
                        &crate::handshake_codec::HandshakeMessage::Extended(created_payload),
                    );

                    // Link key: static-ECDH between this relay and the
                    // next hop — never the next hop's client-shared
                    // session secrets (ADR 0028: "Guard never learns
                    // Mix1 session secrets").
                    let Some(downstream_k_hdr) = crate::handshake_runtime::derive_link_hdr_key(
                        &node_sk,
                        &pending.next_hop_x25519,
                        &relay_fingerprint,
                        &pending.next_hop_fingerprint,
                    ) else {
                        crate::obs::event_handshake_failed(crate::obs::HandshakeKind::V3);
                        continue;
                    };

                    // Never MAC with a substitute key: if the session is gone
                    // (evicted while the next hop answered) there is no hdr
                    // key to authenticate EXTENDED with — drop silently.
                    let Some(sess) = v3_relay_sessions.get_mut(&pending.upstream_cid) else {
                        crate::obs::event_discard(crate::obs::DiscardReason::Auth);
                        continue;
                    };
                    sess.downstream = Some(pending.next_hop_addr);
                    sess.downstream_cid = Some(cell.routing.cid);
                    sess.downstream_k_hdr = Some(downstream_k_hdr);
                    let sess_hdr = sess.keys.hdr;
                    let sess_upstream = sess.upstream;
                    // Reverse index: cells this relay later receives from the
                    // next hop on downstream_cid (Data or Extended, backward)
                    // must resolve back to this session's own cid — see
                    // resolve_relay_session_cid.
                    downstream_cid_index.insert(cell.routing.cid, pending.upstream_cid);

                    let Some(upstream_link_key) = resolve_hop_hdr_key(
                        &consensus_index,
                        &node_sk,
                        &relay_fingerprint,
                        sess_upstream,
                        &sess_hdr,
                    )
                    .await
                    else {
                        continue;
                    };
                    let mut extended_cell = crate::onion_bwd::build_extended_return_cell(
                        &upstream_link_key,
                        pending.upstream_cid,
                        pending.epoch,
                        pending.bwd_seq,
                        &extended_payload,
                    );
                    // ADR 0047: the EXTENDED leaves under THIS relay's own
                    // backward layer, whose key the client already holds
                    // (it is the new hop's keys the client derives from the
                    // EXTENDED, not this relay's). Without it the CREATED
                    // bytes would cross this relay unchanged.
                    let layered = match v3_relay_sessions.get(&pending.upstream_cid) {
                        Some(s) => crate::onion_bwd::apply_relay_backward_layer(
                            &s.keys,
                            s.hop_index,
                            &mut extended_cell,
                        )
                        .is_ok(),
                        None => false,
                    };
                    if !layered {
                        crate::obs::event_discard(crate::obs::DiscardReason::Auth);
                        continue;
                    }
                    let _ = socket
                        .send_to(&extended_cell.serialize(), sess_upstream)
                        .await;
                    crate::obs::event_handshake_ok(crate::obs::HandshakeKind::V3);
                    continue;
                }

                // ── Zero Protocol V3 EXTENDED Cell (backward transit only) ──────
                // ADR 0028: an EXTENDED cell is only ever *originated* by the
                // relay that was TERMINAL for the corresponding EXTEND (built
                // and sent directly above via build_extended_return_cell — that
                // send never re-enters this receive loop). Every relay this
                // branch actually sees an Extended packet_type at is by
                // construction an intermediate hop transiting somebody else's
                // reply backward toward the client — mirrors the Data cell's
                // is_backward path (apply this hop's own backward onion layer,
                // rewrite cid to this hop's upstream-facing identity, forward),
                // with no forward-direction case because EXTENDED never travels
                // forward.
                if cell.transport.packet_type == crate::wire_cell::WirePacketType::Extended {
                    let mut cell = cell.clone();
                    let lookup_cid = resolve_relay_session_cid(
                        &cell.routing.cid,
                        &v3_relay_sessions,
                        &downstream_cid_index,
                    );
                    if let Some(sess) = v3_relay_sessions.get_mut(&lookup_cid) {
                        // Only this session's own downstream peer may hand back
                        // an EXTENDED cell — any other source is spoofed.
                        if sess.downstream != Some(from) {
                            crate::obs::event_discard(crate::obs::DiscardReason::Auth);
                            continue;
                        }
                        let Some(verify_key) = resolve_hop_hdr_key(
                            &consensus_index,
                            &node_sk,
                            &relay_fingerprint,
                            from,
                            &sess.keys.hdr,
                        )
                        .await
                        else {
                            crate::obs::event_discard(crate::obs::DiscardReason::Auth);
                            continue;
                        };
                        if !crate::wire_cell::verify_header_mac(
                            &verify_key,
                            &cell.transport,
                            &cell.routing,
                        ) {
                            crate::obs::event_discard(crate::obs::DiscardReason::Auth);
                            continue;
                        }
                        // Always backward-direction (see comment above the
                        // branch) — checked against extended_bwd_replay, a
                        // window dedicated to EXTENDED traffic and kept
                        // separate from bwd_replay's Data-cell space (see
                        // V3RelaySession::extended_bwd_replay doc).
                        if !sess
                            .extended_bwd_replay
                            .check_and_insert(cell.routing.sequence)
                        {
                            crate::obs::event_discard(crate::obs::DiscardReason::Replay);
                            continue;
                        }
                        sess.last_active = Instant::now();

                        if let Err(e) = crate::onion_bwd::apply_relay_backward_layer(
                            &sess.keys,
                            sess.hop_index,
                            &mut cell,
                        ) {
                            eprintln!(
                                "[{}] ⚠ V3 EXTENDED apply_relay_backward_layer failed: {:?}",
                                bind, e
                            );
                            continue;
                        }
                        let Some(send_key) = resolve_hop_hdr_key(
                            &consensus_index,
                            &node_sk,
                            &relay_fingerprint,
                            sess.upstream,
                            &sess.keys.hdr,
                        )
                        .await
                        else {
                            continue;
                        };
                        cell.routing.cid = sess.cid;
                        cell.transport.header_mac = crate::wire_cell::compute_header_mac(
                            &send_key,
                            &cell.transport,
                            &cell.routing,
                        );
                        let cell_bytes = cell.serialize();
                        let _ = socket.send_to(&cell_bytes, sess.upstream).await;
                        node_metrics
                            .relay_cells_forwarded
                            .fetch_add(1, Ordering::Relaxed);
                        crate::obs::event_backward_relay_reply();
                    }
                    continue;
                }

                // ── ADR 0038 §1 / spec/wire.md §5.7 — DESTROY ──────────────────
                // Link-level teardown. Accepted only from this circuit's own
                // upstream or downstream peer, under that link's header key
                // and the cell's epoch; then the session is removed and
                // zeroized and DESTROY goes out on the *other* link only.
                // Every failure is a silent discard.
                if cell.transport.packet_type == crate::wire_cell::WirePacketType::Destroy {
                    let lookup_cid = resolve_relay_session_cid(
                        &cell.routing.cid,
                        &v3_relay_sessions,
                        &downstream_cid_index,
                    );
                    let Some(sess) = v3_relay_sessions.get_mut(&lookup_cid) else {
                        continue;
                    };
                    let from_downstream = sess.downstream == Some(from);
                    if !from_downstream && from != sess.upstream {
                        crate::obs::event_discard(crate::obs::DiscardReason::Auth);
                        continue;
                    }
                    let Some((keys, choice)) =
                        sess.destroy_keys(cell.routing.epoch, !from_downstream, Instant::now())
                    else {
                        crate::obs::event_discard(crate::obs::DiscardReason::Replay);
                        continue;
                    };
                    let Some(verify_key) = resolve_hop_hdr_key(
                        &consensus_index,
                        &node_sk,
                        &relay_fingerprint,
                        from,
                        &keys.hdr,
                    )
                    .await
                    else {
                        crate::obs::event_discard(crate::obs::DiscardReason::Auth);
                        continue;
                    };
                    if !crate::wire_cell::verify_header_mac(
                        &verify_key,
                        &cell.transport,
                        &cell.routing,
                    ) {
                        crate::obs::event_discard(crate::obs::DiscardReason::Auth);
                        continue;
                    }
                    if !sess.accept_destroy_sequence(
                        choice.as_ref(),
                        from_downstream,
                        cell.routing.sequence,
                    ) {
                        crate::obs::event_discard(crate::obs::DiscardReason::Replay);
                        continue;
                    }
                    let Some(mut sess) = remove_v3_relay_session(
                        &lookup_cid,
                        &mut v3_relay_sessions,
                        &mut v3_sessions,
                        &mut v3_sessions_cid,
                        &mut downstream_cid_index,
                    ) else {
                        continue;
                    };
                    if from_downstream {
                        if let Some(k) = resolve_hop_hdr_key(
                            &consensus_index,
                            &node_sk,
                            &relay_fingerprint,
                            sess.upstream,
                            &sess.keys.hdr,
                        )
                        .await
                        {
                            let out = sess.destroy_toward_upstream(&k);
                            let _ = socket.send_to(&out.serialize(), sess.upstream).await;
                        }
                    } else if let Some((out, addr)) = sess.destroy_toward_downstream() {
                        let _ = socket.send_to(&out.serialize(), addr).await;
                    }
                    sess.close();
                    // ADR 0039 §5: if this circuit was a spliced rendezvous
                    // half, forget the pairing and tear the peer half down too.
                    if let Some(peer_cid) = hs_relay.on_teardown(&lookup_cid) {
                        if let Some(mut peer) = remove_v3_relay_session(
                            &peer_cid,
                            &mut v3_relay_sessions,
                            &mut v3_sessions,
                            &mut v3_sessions_cid,
                            &mut downstream_cid_index,
                        ) {
                            if let Some(k) = resolve_hop_hdr_key(
                                &consensus_index,
                                &node_sk,
                                &relay_fingerprint,
                                peer.upstream,
                                &peer.keys.hdr,
                            )
                            .await
                            {
                                let out = peer.destroy_toward_upstream(&k);
                                let _ = socket.send_to(&out.serialize(), peer.upstream).await;
                            }
                            peer.close();
                        }
                    }
                    node_metrics
                        .circuits_active
                        .store(v3_relay_sessions.len() as u64, Ordering::Relaxed);
                    continue;
                }

                // ── Zero Protocol V3 Data Cell (Forward & Backward) ────────────
                if cell.transport.packet_type == crate::wire_cell::WirePacketType::Data {
                    let mut cell = cell.clone();
                    // ADR 0028: a Data cell returning from this relay's own
                    // downstream leg carries the downstream_cid this relay
                    // chose, not its own upstream-facing cid — remap before
                    // lookup so backward-transiting traffic finds the same
                    // session forward traffic uses. See resolve_relay_session_cid.
                    let lookup_cid = resolve_relay_session_cid(
                        &cell.routing.cid,
                        &v3_relay_sessions,
                        &downstream_cid_index,
                    );
                    if let Some(sess) = v3_relay_sessions.get_mut(&lookup_cid) {
                        // Direction first, from the physical peer the cell
                        // arrived from: forward (upstream-originated) and
                        // backward (downstream-leg return traffic) cells use
                        // independent sequence spaces — see
                        // V3RelaySession::bwd_replay.
                        let is_backward = sess.downstream.map(|d| d == from).unwrap_or(false);
                        // 0. ADR 0038 §2: the routing-header epoch selects
                        // current, previous (grace) or next-epoch keys; any
                        // other value is a silent discard.
                        let now = Instant::now();
                        let Some(choice) = sess.choose_epoch(cell.routing.epoch, !is_backward, now)
                        else {
                            crate::obs::event_discard(crate::obs::DiscardReason::Replay);
                            continue;
                        };
                        let (keys, commit, choice) = match choice {
                            crate::circuit::EpochChoice::Next(k) => {
                                let k = Arc::new(*k);
                                (k.clone(), Some(k), crate::circuit::EpochChoice::Current)
                            }
                            c => (sess.keys_for(&c), None, c),
                        };
                        // 1. Verify header MAC (spec §9.2 / §9.4). ADR 0028: on
                        // hop 1+, `from` is a relay peer authenticated via the
                        // static-ECDH link key, not this session's own
                        // client-shared `hdr` (which that relay never holds) —
                        // resolve_hop_hdr_key picks the right one; on hop 0
                        // (real client), it degrades to the selected epoch's
                        // `hdr`, so the guard commits a new epoch only if the
                        // MAC verifies under that epoch's key. MAC is verified
                        // over the cell exactly as received (original wire
                        // cid), matching what the sender computed.
                        let Some(verify_key) = resolve_hop_hdr_key(
                            &consensus_index,
                            &node_sk,
                            &relay_fingerprint,
                            from,
                            &keys.hdr,
                        )
                        .await
                        else {
                            crate::obs::event_discard(crate::obs::DiscardReason::Auth);
                            continue;
                        };
                        if !crate::wire_cell::verify_header_mac(
                            &verify_key,
                            &cell.transport,
                            &cell.routing,
                        ) {
                            crate::obs::event_discard(crate::obs::DiscardReason::Auth);
                            continue;
                        }
                        if let Some(k) = commit {
                            sess.commit_next_epoch(k, now);
                        }
                        // 2. Sliding replay protection (spec §9.5), in the
                        // window matching direction and epoch.
                        let replay_ok = if is_backward {
                            sess.bwd_replay.check_and_insert(cell.routing.sequence)
                        } else {
                            sess.forward_replay_for(&choice)
                                .check_and_insert(cell.routing.sequence)
                        };
                        if !replay_ok {
                            crate::obs::event_discard(crate::obs::DiscardReason::Replay);
                            continue;
                        }
                        sess.last_active = Instant::now();

                        if is_backward {
                            // BACKWARD RETURN PATH: (Exit -> Mix2 -> Mix1 -> Guard -> Client)
                            if let Err(e) = crate::onion_bwd::apply_relay_backward_layer(
                                &keys,
                                sess.hop_index,
                                &mut cell,
                            ) {
                                eprintln!(
                                    "[{}] ⚠ V3 apply_relay_backward_layer failed: {:?}",
                                    bind, e
                                );
                                continue;
                            }
                            let Some(send_key) = resolve_hop_hdr_key(
                                &consensus_index,
                                &node_sk,
                                &relay_fingerprint,
                                sess.upstream,
                                &keys.hdr,
                            )
                            .await
                            else {
                                continue;
                            };
                            // Rewrite to this relay's own upstream-facing cid
                            // (never a bare re-send of the downstream_cid the
                            // wire cell arrived with) — CLAUDE.md: never reuse
                            // a Circuit ID across links.
                            cell.routing.cid = sess.cid;
                            cell.transport.header_mac = crate::wire_cell::compute_header_mac(
                                &send_key,
                                &cell.transport,
                                &cell.routing,
                            );
                            let cell_bytes = cell.serialize();
                            let _ = socket.send_to(&cell_bytes, sess.upstream).await;
                            sess.last_backward_sent = Some(Instant::now());
                            node_metrics
                                .relay_cells_forwarded
                                .fetch_add(1, Ordering::Relaxed);
                            crate::obs::event_backward_relay_reply();
                            continue;
                        }

                        // FORWARD DATA PATH: (Client -> Guard -> Mix1 -> Mix2 -> Exit)
                        // 3. Peel one forward layer
                        if let Err(e) =
                            crate::onion_fwd::peel_forward_layer(&keys, sess.hop_index, &mut cell)
                        {
                            eprintln!("[{}] ⚠ V3 peel_forward_layer failed: {:?}", bind, e);
                            continue;
                        }

                        // 3b. ADR 0038 §4 / spec/wire.md §5.9: link padding
                        // ends at the guard. Recognised only by a keyed check
                        // under this hop's `pad` key; discarded after its
                        // sequence was consumed above. The return direction
                        // is topped up with backward padding unless a real
                        // backward cell already went to the client this slot.
                        // Architecture §12.3: count EVERY forward cell a
                        // client sends us as its guard, padding or data.
                        // That total is what the constant-cell-rate rule
                        // constrains; padding alone dips whenever real
                        // traffic fills the slots, which is the rule
                        // working, not failing.
                        if sess.hop_index == 0 {
                            node_metrics
                                .v3_forward_cells
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        if sess.hop_index == 0
                            && crate::circuit_control::is_forward_padding(&keys, &cell)
                        {
                            node_metrics
                                .link_padding_cells
                                .fetch_add(1, Ordering::Relaxed);
                            let now = Instant::now();
                            if sess.backward_padding_due(now) {
                                let seq = sess.bwd_sequence.fetch_add(1, Ordering::Relaxed);
                                if let Ok(pad) = crate::circuit_control::build_backward_padding_cell(
                                    &keys, &keys.hdr, sess.cid, keys.epoch, seq,
                                ) {
                                    let _ = socket.send_to(&pad.serialize(), sess.upstream).await;
                                    sess.last_backward_sent = Some(now);
                                }
                            }
                            continue;
                        }

                        // 4. Try exit payload recovery
                        match crate::onion_fwd::recover_exit_payload(&keys, sess.hop_index, &cell) {
                            Ok((rhdr, ip_pkt)) => {
                                // ADR 0038 §4 / spec/wire.md §5.10: an L3 loop
                                // cell is echoed to the client as a backward
                                // DATA cell with the loop flag and the same
                                // body. It is NEVER injected into the TUN or
                                // the internet — a malformed one is dropped.
                                if rhdr.flags & crate::onion_fwd::FLAG_LOOP != 0 {
                                    if crate::circuit_control::is_loop(rhdr.flags, &ip_pkt) {
                                        let loop_key = resolve_hop_hdr_key(
                                            &consensus_index,
                                            &node_sk,
                                            &relay_fingerprint,
                                            sess.upstream,
                                            &keys.hdr,
                                        )
                                        .await
                                        .unwrap_or(keys.hdr);
                                        let seq = sess.bwd_sequence.fetch_add(1, Ordering::Relaxed);
                                        if let Ok(echo) =
                                            crate::onion_bwd::build_exit_return_cell_segment(
                                                &keys,
                                                &loop_key,
                                                sess.hop_index,
                                                sess.cid,
                                                keys.epoch,
                                                seq,
                                                &ip_pkt,
                                                crate::onion_fwd::FLAG_LOOP,
                                                0,
                                            )
                                        {
                                            let _ = socket
                                                .send_to(&echo.serialize(), sess.upstream)
                                                .await;
                                        }
                                    }
                                    continue;
                                }
                                // ADR 0039 §3-5: HS control (INTRO/RENDEZVOUS)
                                // and the rendezvous splice. An INTRO/
                                // RENDEZVOUS-flagged cell, or an application
                                // cell on a circuit spliced at this rendezvous
                                // point, is handled here — not sent to the
                                // internet. Backward cells go on the target
                                // circuits (this one, the registered service,
                                // or the spliced peer); the RP never opens the
                                // e2e-sealed application body.
                                let hs_flag = rhdr.flags
                                    & (crate::onion_fwd::FLAG_INTRO
                                        | crate::onion_fwd::FLAG_RENDEZVOUS);
                                if hs_flag != 0 || hs_relay.spliced_peer(&lookup_cid).is_some() {
                                    let now = Instant::now();
                                    let sends = if rhdr.flags & crate::onion_fwd::FLAG_INTRO != 0 {
                                        hs_relay.on_intro(lookup_cid, &ip_pkt, now)
                                    } else if rhdr.flags & crate::onion_fwd::FLAG_RENDEZVOUS != 0 {
                                        hs_relay.on_rendezvous(lookup_cid, &ip_pkt, now)
                                    } else {
                                        hs_relay
                                            .splice_forward(&lookup_cid, &ip_pkt)
                                            .into_iter()
                                            .collect()
                                    };
                                    for send in sends {
                                        let Some(target) = v3_relay_sessions.get(&send.cid) else {
                                            continue;
                                        };
                                        let Some(tkeys) =
                                            crate::circuit::current_keys(&target.key_cell)
                                        else {
                                            continue;
                                        };
                                        let hdr_key = resolve_hop_hdr_key(
                                            &consensus_index,
                                            &node_sk,
                                            &relay_fingerprint,
                                            target.upstream,
                                            &tkeys.hdr,
                                        )
                                        .await
                                        .unwrap_or(tkeys.hdr);
                                        let seq =
                                            target.bwd_sequence.fetch_add(1, Ordering::Relaxed);
                                        if let Some(out) = crate::hs_relay_v3::build_backward(
                                            &tkeys,
                                            &hdr_key,
                                            target.hop_index,
                                            target.cid,
                                            seq,
                                            &send,
                                        ) {
                                            let _ = socket
                                                .send_to(&out.serialize(), target.upstream)
                                                .await;
                                            node_metrics
                                                .relay_cells_forwarded
                                                .fetch_add(1, Ordering::Relaxed);
                                        }
                                    }
                                    continue;
                                }
                                node_metrics
                                    .relay_cells_forwarded
                                    .fetch_add(1, Ordering::Relaxed);
                                let is_icmp_echo = crate::ip_pkt::is_icmp_echo_request(&ip_pkt);
                                if is_icmp_echo {
                                    if let Some(reply) =
                                        crate::ip_pkt::build_icmp_echo_reply(&ip_pkt)
                                    {
                                        if reply.len() <= crate::onion_bwd::MAX_BWD_IP_LEN {
                                            // ADR 0028: header_mac on this leg must use the
                                            // upstream-peer-appropriate key (link key for a
                                            // relay peer, session hdr for the real client at
                                            // hop 0) — same resolution as the Data/Extend
                                            // backward paths, not always sess.keys.hdr.
                                            let icmp_key = resolve_hop_hdr_key(
                                                &consensus_index,
                                                &node_sk,
                                                &relay_fingerprint,
                                                sess.upstream,
                                                &keys.hdr,
                                            )
                                            .await
                                            .unwrap_or(keys.hdr);
                                            // ADR 0028: draw from this session's own
                                            // monotonic bwd_sequence, exactly like the
                                            // TCP/UDP path (V3ReplyCtx::bwd_sequence)
                                            // — never reuse cell.routing.sequence (the
                                            // FORWARD value). Every backward cell this
                                            // session ever sends must share one
                                            // coherent, monotonically-increasing
                                            // sequence space so an upstream relay's
                                            // SlidingReplayWindow (anchored once this
                                            // session's own randomized start value is
                                            // first seen) doesn't fall permanently out
                                            // of range for a later reply that instead
                                            // echoed back a small forward-side number.
                                            let icmp_seq =
                                                sess.bwd_sequence.fetch_add(1, Ordering::Relaxed);
                                            match crate::onion_bwd::build_exit_return_cell(
                                                &keys,
                                                &icmp_key,
                                                sess.hop_index,
                                                sess.cid,
                                                cell.routing.epoch,
                                                icmp_seq,
                                                &reply,
                                            ) {
                                                Ok(ret_cell) => {
                                                    let ret_bytes = ret_cell.serialize();
                                                    let _ = socket
                                                        .send_to(&ret_bytes, sess.upstream)
                                                        .await;
                                                    crate::obs::event_exit_forward(
                                                        crate::obs::ExitTrafficKind::Icmp,
                                                    );
                                                }
                                                Err(_e) => {
                                                    crate::obs::event_discard(
                                                        crate::obs::DiscardReason::Malformed,
                                                    );
                                                }
                                            }
                                        } else {
                                            crate::obs::event_discard(
                                                crate::obs::DiscardReason::Malformed,
                                            );
                                        }
                                    }
                                } else if crate::ip_pkt::is_ip_packet(&ip_pkt) {
                                    // Runtime-4: general TCP/UDP V3 return data plane.
                                    // require_v3 circuits reach this exclusively through
                                    // the real, authenticated V3 forward/backward onion
                                    // layer above — never the classical reply message
                                    // type, never the legacy reverse-route table.
                                    let proto = crate::ip_pkt::ip_protocol(&ip_pkt);
                                    if !is_exit {
                                        // Any hop a client names last can open the
                                        // exit layer; only an operator who chose the
                                        // exit role sends traffic to the internet.
                                        crate::obs::event_discard(
                                            crate::obs::DiscardReason::Malformed,
                                        );
                                    } else if proto == 6 || proto == 17 {
                                        // ADR 0028: sess.upstream is now this
                                        // hop's physical peer, which for hop
                                        // 1+ is another relay authenticated
                                        // via the static-ECDH link key, never
                                        // this session's client-shared hdr —
                                        // same resolution the ICMP-echo reply
                                        // above and the Data/Extended
                                        // backward paths already use. Without
                                        // this, every V3 TCP/UDP return cell
                                        // from a telescoped circuit fails
                                        // header_mac verification at the next
                                        // hop upstream.
                                        let tcp_udp_hdr_key = resolve_hop_hdr_key(
                                            &consensus_index,
                                            &node_sk,
                                            &relay_fingerprint,
                                            sess.upstream,
                                            &keys.hdr,
                                        )
                                        .await
                                        .unwrap_or(keys.hdr);
                                        let v3_ctx = crate::forwarder::V3ReplyCtx {
                                            keys: sess.key_cell.clone(),
                                            hdr_key: tcp_udp_hdr_key,
                                            hop_index: sess.hop_index,
                                            cid: sess.cid,
                                            bwd_sequence: sess.bwd_sequence.clone(),
                                            upstream: sess.upstream,
                                            socket: socket.clone(),
                                        };
                                        let _ = forwarder
                                            .forward_packet_v3(&ip_pkt, &exit_policy, v3_ctx)
                                            .await;
                                        crate::obs::event_exit_forward(if proto == 6 {
                                            crate::obs::ExitTrafficKind::Tcp
                                        } else {
                                            crate::obs::ExitTrafficKind::Udp
                                        });
                                    } else {
                                        crate::obs::event_exit_forward(
                                            crate::obs::ExitTrafficKind::Other,
                                        );
                                    }
                                }
                            }
                            Err(_) => {
                                // Intermediate hop — forward downstream if downstream route exists
                                if let Some(downstream_addr) = sess.downstream {
                                    if let (Some(downstream_cid), Some(downstream_k_hdr)) =
                                        (sess.downstream_cid, sess.downstream_k_hdr)
                                    {
                                        cell.routing.cid = downstream_cid;
                                        cell.transport.header_mac =
                                            crate::wire_cell::compute_header_mac(
                                                &downstream_k_hdr,
                                                &cell.transport,
                                                &cell.routing,
                                            );
                                    }
                                    let cell_bytes = cell.serialize().to_vec();
                                    // Runtime-5: V3 forward relay-hop traffic now goes
                                    // through the same Poisson-mixing mechanism the
                                    // classical L3 path already uses — no second mixing
                                    // system. `reply::forward` (already imported above)
                                    // is payload-agnostic: it queues `cell_bytes` (a
                                    // serialized 1320-byte WireCell, unchanged geometry,
                                    // still ciphertext to every hop but this one) into
                                    // the same `mix_queue`/`MixPolicy` classical traffic
                                    // uses, sampling the identical exponential delay
                                    // (memoryless — timing-correlation resistant) and
                                    // going through the same shuffle-on-flush as any
                                    // other queued packet. When `policy.mixing_enabled`
                                    // is false (L1/L2), `forward()` sends immediately,
                                    // exactly matching this branch's pre-Runtime-5
                                    // behavior for those levels — this only changes L3
                                    // behavior, where mixing was always intended.
                                    //
                                    // Bounded queue: `mix_queue` has no built-in size
                                    // cap (shared with classical traffic, which relies
                                    // on batch_min/periodic-flush cadence alone); V3
                                    // relay-hop volume can exceed classical Sphinx/
                                    // RelayCell volume, so fail closed here rather than
                                    // let a busy relay grow it unbounded — dropped
                                    // cells produce no observable response, matching
                                    // every other bounded structure's failure mode in
                                    // this codebase (e.g. Runtime-4's `MAX_SEGMENTS`,
                                    // the 256-entry `sphinx_reply_keys` window).
                                    if mix_queue.len() >= V3_MIX_QUEUE_MAX {
                                        crate::obs::event_discard(
                                            crate::obs::DiscardReason::Malformed,
                                        );
                                    } else {
                                        crate::reply::forward(
                                            &socket,
                                            &mut mix_queue,
                                            &policy,
                                            cell_bytes,
                                            downstream_addr,
                                        )
                                        .await;
                                        node_metrics
                                            .relay_cells_forwarded
                                            .fetch_add(1, Ordering::Relaxed);
                                        crate::obs::event_forward_relay();
                                    }
                                }
                            }
                        }
                        continue;
                    }
                }
            }
        }

        crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
    }
}

// ---------------------------------------------------------------------------
// Final-audit hot-path logging invariant. Earlier work found and fixed 7
// call sites inside the packet-dispatch loop (the per-datagram dispatch loop
// every relay runs) that logged the sender's socket address, a circuit ID, or a
// per-circuit byte count — all on CLAUDE.md's forbidden-telemetry list,
// despite the payload/protocol content itself never being logged. This test
// asserts the invariant holds going forward: no eprintln!/println! call
// inside the packet loop may pass the identifier `from`, `cid`, or an
// `ip_pkt.len()` call as one of its *value* arguments (as opposed to using
// those words in the human-readable format-string text itself, which is
// fine — e.g. "(known cid)" is not a leak).
// ---------------------------------------------------------------------------
#[cfg(test)]
mod hot_path_no_client_metadata_logging_tests {
    /// Extracts the `{`-delimited block starting at the first occurrence of
    /// `marker`, via real brace counting — same technique as
    /// `bprime_bridge::tests::extract_balanced_fn_body`.
    fn extract_balanced_block<'a>(src: &'a str, marker: &str) -> &'a str {
        let start = src.find(marker).expect("marker must exist in source");
        let from_marker = &src[start..];
        let brace_start = from_marker.find('{').expect("block must have a body");
        let bytes = from_marker.as_bytes();
        let mut depth = 0i32;
        for (i, &b) in bytes.iter().enumerate().skip(brace_start) {
            if b == b'{' {
                depth += 1;
            } else if b == b'}' {
                depth -= 1;
                if depth == 0 {
                    return &from_marker[..=i];
                }
            }
        }
        panic!("unbalanced braces starting at marker");
    }

    /// Returns the full argument-list source text of every `eprintln!`/
    /// `println!` call found in `block`.
    fn extract_log_call_args(block: &str) -> Vec<&str> {
        let mut out = Vec::new();
        for macro_name in ["eprintln!", "println!"] {
            let mut search_from = 0usize;
            while let Some(rel) = block[search_from..].find(macro_name) {
                let pos = search_from + rel;
                let after = &block[pos + macro_name.len()..];
                let paren_start = after.find('(').expect("macro call must have parens");
                let bytes = after.as_bytes();
                let mut depth = 0i32;
                let mut end = None;
                for (i, &b) in bytes.iter().enumerate().skip(paren_start) {
                    if b == b'(' {
                        depth += 1;
                    } else if b == b')' {
                        depth -= 1;
                        if depth == 0 {
                            end = Some(i);
                            break;
                        }
                    }
                }
                let end = end.expect("macro call must have balanced parens");
                out.push(&after[paren_start + 1..end]);
                search_from = pos + macro_name.len() + end + 1;
            }
        }
        out
    }

    /// Splits a macro's argument list into (format-string literal, rest of
    /// the value arguments), tracking `"`-string state (with `\"` escapes)
    /// so a comma inside the format string itself is never mistaken for the
    /// argument separator.
    fn split_format_string_and_value_args(args: &str) -> (&str, &str) {
        let bytes = args.as_bytes();
        let mut in_string = false;
        let mut escaped = false;
        for (i, &b) in bytes.iter().enumerate() {
            if in_string {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_string = false;
                }
            } else if b == b'"' {
                in_string = true;
            } else if b == b',' {
                return (&args[..i], &args[i + 1..]);
            }
        }
        (args, "")
    }

    fn is_ident_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b == b'_'
    }

    /// True if `needle` appears in `haystack` as a standalone identifier
    /// (not as part of a longer identifier), or — for the `ip_pkt.len(`
    /// call-shaped needle — as a plain substring.
    fn contains_identifier(haystack: &str, needle: &str) -> bool {
        if needle.ends_with('(') {
            return haystack.contains(needle);
        }
        let bytes = haystack.as_bytes();
        let mut i = 0usize;
        while let Some(off) = haystack[i..].find(needle) {
            let start = i + off;
            let end = start + needle.len();
            let before_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
            let after_ok = end == bytes.len() || !is_ident_byte(bytes[end]);
            if before_ok && after_ok {
                return true;
            }
            i = start + 1;
        }
        false
    }

    #[test]
    fn packet_dispatch_loop_never_logs_peer_address_circuit_id_or_byte_counts() {
        let src = include_str!("node_loop.rs");
        let block = extract_balanced_block(src, "// PACKET-DISPATCH-LOOP");
        let calls = extract_log_call_args(block);
        assert!(
            calls.len() > 3,
            "sanity check: expected the packet loop to still contain several \
             legitimate (non-forbidden) log calls; got {} — the extraction \
             logic may be broken",
            calls.len()
        );
        for args in calls {
            let (_format_string, value_args) = split_format_string_and_value_args(args);
            for forbidden in ["from", "cid", "ip_pkt.len("] {
                assert!(
                    !contains_identifier(value_args, forbidden),
                    "packet-handling hot path must never log `{forbidden}` as \
                     a value argument — found in a log call's value \
                     arguments: `{value_args}` (full call args: `{args}`)"
                );
            }
        }
    }
}

#[cfg(test)]
mod pending_extend_tests {
    use super::*;

    fn pe(addr: &str, now: Instant) -> PendingExtend {
        PendingExtend {
            upstream_cid: [1; 8],
            next_hop_addr: addr.parse().unwrap(),
            next_hop_fingerprint: [2; 32],
            next_hop_x25519: [3; 32],
            epoch: 0,
            bwd_seq: 9,
            deadline: now + PENDING_EXTEND_TIMEOUT,
        }
    }

    #[test]
    fn created_completes_only_its_own_extend_from_the_right_next_hop() {
        let t = Instant::now();
        let mut p = PendingExtends::default();
        p.insert([7; 8], pe("198.51.100.2:1", t), t);
        p.insert([8; 8], pe("203.0.113.2:1", t), t);
        let wrong_sender: SocketAddr = "203.0.113.2:1".parse().unwrap();
        assert!(p.take(&[7; 8], wrong_sender, t).is_none(), "spoofed sender");
        assert_eq!(p.len(), 2, "a spoofed CREATED does not consume the entry");
        assert!(p.take(&[9; 8], wrong_sender, t).is_none(), "unknown cid");
        let got = p
            .take(&[7; 8], "198.51.100.2:1".parse().unwrap(), t)
            .unwrap();
        assert_eq!(got.bwd_seq, 9);
        assert!(
            p.take(&[7; 8], "198.51.100.2:1".parse().unwrap(), t)
                .is_none(),
            "once only"
        );
        assert!(
            p.take(&[8; 8], wrong_sender, t).is_some(),
            "concurrent EXTENDs are independent"
        );
    }

    #[test]
    fn one_extend_in_flight_per_circuit() {
        let t = Instant::now();
        let mut p = PendingExtends::default();
        assert!(!p.in_flight_for(&[1; 8], t));
        p.insert([7; 8], pe("198.51.100.2:1", t), t);
        assert!(
            p.in_flight_for(&[1; 8], t),
            "same circuit: a second EXTEND is refused"
        );
        assert!(
            !p.in_flight_for(&[2; 8], t),
            "other circuits are unaffected"
        );
        assert!(
            !p.in_flight_for(&[1; 8], t + PENDING_EXTEND_TIMEOUT),
            "until it expires"
        );
    }

    #[test]
    fn unanswered_extends_expire() {
        let t = Instant::now();
        let mut p = PendingExtends::default();
        p.insert([7; 8], pe("198.51.100.2:1", t), t);
        let late = t + PENDING_EXTEND_TIMEOUT;
        assert!(p
            .take(&[7; 8], "198.51.100.2:1".parse().unwrap(), late)
            .is_none());
        assert_eq!(p.len(), 0);
    }

    #[test]
    fn pending_extends_are_bounded() {
        let t = Instant::now();
        let mut p = PendingExtends::default();
        for i in 0..(MAX_PENDING_EXTENDS as u64 + 10) {
            p.insert(i.to_be_bytes(), pe("198.51.100.2:1", t), t);
        }
        assert_eq!(p.len(), MAX_PENDING_EXTENDS);
    }

    #[test]
    fn extend_handler_never_waits_inline_for_created() {
        // Source guard: the relay loop must not block on the next hop.
        let src = include_str!("node_loop.rs");
        let start = src
            .find("if cell.transport.packet_type == crate::wire_cell::WirePacketType::Extend {")
            .unwrap();
        let end = start + src[start..].find("WirePacketType::Created {").unwrap();
        let body = &src[start..end];
        assert!(
            !body.contains("recv_from("),
            "EXTEND must not read the socket itself"
        );
        assert!(body.contains("pending_extends.insert("));
    }
}
