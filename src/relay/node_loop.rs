//! Zero Protocol — relay node.
//!
//! Startup sequence:
//!   1. Bind UDP socket
//!   2. Register with directory server (non-fatal if offline — works standalone)
//!   3. Start heartbeat loop (every 60s)
//!   4. Main packet loop
//!
//! Packet flow — forward:
//!   Client ──MSG_CELL──► Node1 ──MSG_RELAY──► Node2 ──MSG_RELAY──► Exit
#![allow(clippy::map_entry)]
#![allow(clippy::too_many_arguments)]
//!
//! Packet flow — reply:
//!   Client ◄──MSG_RELAY── Node1 ◄──MSG_RELAY── Node2(exit sends MSG_RELAY wrapping MSG_CELL)

use crate::{
    crypto::{self, SessionKeys},
    directory::DirectoryClient,
    gossip::{self, PeerStore},
    packet::{self, Cell, RelayCell},
    privacy::{MixPolicy, PrivacyLevel},
    replay::ReplayWindow,
};

use crate::circuit::{CircuitState, ReplyRoute};
use crate::hs_relay::{handle_relay_payload, HsNodeState};
use crate::mix_local::{flush_mix_queue, QueueEntry};
use crate::obs;
use crate::reply::{forward, send_reply};
use std::collections::{HashMap, HashSet, VecDeque};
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

/// ADR 0027 — 1:1 mapping from the composed acceptance path's outcome to
/// the frozen §5.6 wire status set. `RejectedUnknownStream` has no wire
/// counterpart: it is structurally unreachable through
/// `GuardBridge::accept_closed_increment`, which always calls
/// `ensure_credential_entry` (opening this credential's stream if it
/// doesn't exist yet) before any acceptance check runs — see that
/// function's own doc. Mapped defensively to the closest existing status
/// rather than widening the frozen ADR 0027 §5.6 status set for an outcome
/// this call path cannot produce.
#[cfg(feature = "payments_bprime")]
fn bprime_map_acceptance_outcome(
    outcome: crate::payments_bprime::acceptance::AcceptanceOutcome,
) -> crate::wire_cell::BPrimeAckStatus {
    use crate::payments_bprime::acceptance::AcceptanceOutcome as O;
    use crate::wire_cell::BPrimeAckStatus as S;
    match outcome {
        O::Accepted => S::Accepted,
        O::RejectedOptimisticWindowExhausted => S::RejectedOptimisticWindowExhausted,
        O::RejectedUnknownStream => S::RejectedOptimisticWindowExhausted,
        O::RejectedVersionNotAccepted => S::RejectedVersionNotAccepted,
        O::RejectedSignatureInvalid => S::RejectedSignatureInvalid,
        O::RejectedDuplicateNullifier => S::RejectedDuplicateNullifier,
    }
}

/// ADR 0027 §5.5/§6/§7/§15 — the one Guard-side entry point for
/// `BPRIME_INCREMENT_CLOSE`. Authenticates and reassembles fragments
/// exactly like a Data cell (`verify_header_mac` + sliding replay window
/// on the same per-circuit session), but this message always terminates
/// locally — it is never peeled, never forwarded, never onion-encrypted.
/// On a structurally complete CLOSE, replies with exactly one
/// `BPRIME_INCREMENT_ACK` cell carrying the composed acceptance path's
/// real outcome; an incomplete or malformed-so-far fragment set produces
/// no reply at all (§6: "discarded silently — no error").
#[cfg(feature = "payments_bprime")]
#[allow(clippy::too_many_arguments)]
async fn bprime_handle_increment_close(
    cell: &crate::wire_cell::WireCell,
    raw: &[u8],
    v3_relay_sessions: &mut HashMap<[u8; 8], crate::circuit::V3RelaySession>,
    reassembly: &mut crate::wire_cell::FragmentReassembler<[u8; 8]>,
    credential_by_cid: &mut HashMap<
        [u8; 8],
        crate::payments_bprime::guard_binding::ClientCredentialId,
    >,
    guard_bprime: &mut Option<(
        crate::bprime_bridge::GuardBridge,
        crate::node_install::LoadedNodeIdentity,
    )>,
    socket: &std::sync::Arc<UdpSocket>,
    _bind: &str,
) {
    let Some((guard_bridge, guard_identity)) = guard_bprime.as_mut() else {
        return;
    };

    let cid = cell.routing.cid;
    let Some(sess) = v3_relay_sessions.get_mut(&cid) else {
        return;
    };

    // CLOSE MUST terminate at hop_index==0 and MUST NOT be forwarded (ADR
    // 0027 §15 security invariant) — a relay acting as a non-Guard hop for
    // this circuit silently discards it.
    if sess.hop_index != 0 {
        return;
    }
    if !crate::wire_cell::verify_header_mac(&sess.keys.hdr, &cell.transport, &cell.routing) {
        crate::obs::event_discard(crate::obs::DiscardReason::Auth);
        return;
    }
    if !sess.replay.check_and_insert(cell.routing.sequence) {
        crate::obs::event_discard(crate::obs::DiscardReason::Replay);
        return;
    }
    sess.last_active = Instant::now();

    let Ok(raw_cell) = <[u8; crate::wire_cell::CELL_TOTAL_LEN]>::try_from(raw) else {
        return;
    };

    // §6 fragment reassembly — the shared bounded, expiring reassembler,
    // scoped to this circuit (frag_ids are unique per sender).
    let cells = match reassembly.feed(cid, &raw_cell, Instant::now()) {
        crate::wire_cell::FragFeed::Complete(cells) => cells,
        // Incomplete so far, or dropped as inconsistent: no response
        // either way (§6/§7 fail-closed silence).
        _ => return,
    };
    let fields = match crate::wire_cell::decode_bprime_increment_close_cells(&cells) {
        Ok(f) => f,
        Err(_) => return,
    };

    // First-use CLOSE self-announces the credential; a later
    // credential-omitting CLOSE on the same circuit reuses whatever this
    // Guard already learned (ADR 0027 §5's 2-message design).
    let credential = match fields.credential {
        Some((ml_dsa65, ed25519)) => {
            let cred = crate::payments_bprime::guard_binding::ClientCredentialId(
                crate::payments_bprime::identity::DualPublicKey { ml_dsa65, ed25519 },
            );
            credential_by_cid.insert(cid, cred.clone());
            Some(cred)
        }
        None => credential_by_cid.get(&cid).cloned(),
    };

    let guard_id = crate::payments_bprime::guard_binding::GuardId(guard_identity.dual_public_key());
    let value = guard_bridge.denomination();
    let version = crate::payments_bprime::version::ProtocolVersion(fields.version);

    let status = match credential {
        // No credential ever announced for this circuit and none supplied
        // now — nothing to verify a signature against. Treated the same
        // as an invalid signature, not a silent discard: a structurally
        // complete CLOSE always gets exactly one ACK.
        None => crate::wire_cell::BPrimeAckStatus::RejectedSignatureInvalid,
        Some(credential) => {
            let msg = crate::payments_bprime::guard_binding::binding_message(
                version,
                &guard_id,
                &credential,
                value,
                fields.epoch_id,
                &fields.nonce,
            );
            let client_sig = crate::crypto::DualSignature {
                ml_dsa65: fields.client_sig.0,
                ed25519: fields.client_sig.1,
            };
            if !crate::payments_bprime::identity::verify(&credential.0, &msg, &client_sig) {
                crate::wire_cell::BPrimeAckStatus::RejectedSignatureInvalid
            } else {
                let guard_sig = guard_identity.sign(&msg);
                let increment = crate::payments_bprime::guard_binding::GuardBoundIncrement {
                    guard: guard_id,
                    client_credential: credential.clone(),
                    value,
                    epoch_id: fields.epoch_id,
                    nonce: fields.nonce,
                    version,
                    client_sig,
                    guard_sig,
                };
                let outcome = guard_bridge.accept_closed_increment(credential, increment);
                bprime_map_acceptance_outcome(outcome)
            }
        }
    };

    let mut ack_cell = match crate::wire_cell::WireCell::parse(
        &crate::wire_cell::encode_bprime_increment_ack_cell(&fields.nonce, fields.epoch_id, status),
    ) {
        Ok(c) => c,
        Err(_) => return,
    };
    ack_cell.routing.cid = cid;
    ack_cell.routing.sequence = sess.bwd_sequence.fetch_add(1, Ordering::Relaxed);
    ack_cell.transport.header_mac = crate::wire_cell::compute_header_mac(
        &sess.keys.hdr,
        &ack_cell.transport,
        &ack_cell.routing,
    );
    let _ = socket.send_to(&ack_cell.serialize(), sess.upstream).await;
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

fn load_cert_for_port(port: u16) -> Option<Vec<u8>> {
    let mut dir = dirs_next::home_dir().unwrap_or_else(|| std::path::PathBuf::from("."));
    dir.push(".zero_protocol");
    let path = dir.join(format!("node_{}_cert.bin", port));
    if !path.exists() {
        return None;
    }
    match std::fs::read(&path) {
        Ok(data) if data.len() == crate::packet::ZERO_CERT_LEN => Some(data),
        Ok(data) => {
            eprintln!(
                "[node:{}] cert file wrong length {} (expected {}) — ignoring",
                port,
                data.len(),
                crate::packet::ZERO_CERT_LEN
            );
            None
        }
        Err(e) => {
            eprintln!("[node:{}] failed to read cert: {}", port, e);
            None
        }
    }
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

/// Derive the ZERO_PROXY TCP listener address from the node's bind string.
/// Uses the node's configured bind IP so the listener is not exposed on all
/// interfaces. Falls back to 127.0.0.1 if `bind` cannot be parsed.
fn proxy_bind_addr(bind: &str, proxy_port: u16) -> String {
    let ip = bind
        .parse::<std::net::SocketAddr>()
        .map(|sa| sa.ip().to_string())
        .unwrap_or_else(|_| "127.0.0.1".to_string());
    format!("{}:{}", ip, proxy_port)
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

// F4: bounds on the `pending` half-handshake table (see its declaration for
// why: unauthenticated, spoofable-source inserts otherwise grow unboundedly,
// and the probe-decrypt fallback scans the whole map on every unrecognized
// MSG_RELAY, giving an attacker a size-proportional CPU-amplification knob).
const MAX_PENDING: usize = 4096;
const PENDING_HANDSHAKE_TTL_SECS: u64 = 30;
const PROBE_DECRYPT_SCAN_LIMIT: usize = 256;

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

/// Insert into `pending`, first sweeping TTL-expired entries and evicting the
/// oldest surviving entry if at capacity. `pending_order` may contain
/// addresses already removed via a completed handshake (`pending.remove`) —
/// those are skipped, not double-removed.
fn insert_pending(
    pending: &mut HashMap<SocketAddr, SessionKeys>,
    pending_order: &mut VecDeque<(SocketAddr, Instant)>,
    from: SocketAddr,
    session: SessionKeys,
) {
    let now = Instant::now();
    let ttl = Duration::from_secs(PENDING_HANDSHAKE_TTL_SECS);
    while let Some((_, ts)) = pending_order.front() {
        if now.duration_since(*ts) <= ttl {
            break;
        }
        let (addr, _) = pending_order.pop_front().unwrap();
        pending.remove(&addr);
    }
    while pending.len() >= MAX_PENDING {
        match pending_order.pop_front() {
            Some((addr, _)) => {
                pending.remove(&addr);
            }
            None => break, // pending_order exhausted but map still at cap — bail
        }
    }
    pending.insert(from, session);
    pending_order.push_back((from, now));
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

    crypto::init();

    let policy = MixPolicy::for_level(level);

    let socket = UdpSocket::bind(bind)
        .await
        .unwrap_or_else(|e| panic!("Failed to bind {}: {}", bind, e));

    let peer_store = Arc::new(RwLock::new({
        let mut store = PeerStore::load();
        gossip::seed_bootstrap(&mut store);
        store
    }));
    let gossip_limiter = Arc::new(tokio::sync::Mutex::new(gossip::GossipRateLimiter::new()));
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

    // Load optional ZeroCert for 0x31 authenticated handshake
    let node_cert: Option<Vec<u8>> = load_cert_for_port(bind_port);
    let own_node_id: Option<[u8; 16]> = node_cert.as_deref().map(|c| {
        let mut id = [0u8; 16];
        id.copy_from_slice(&c[8..24]); // CERT_NODEID_OFFSET=8, length 16
        id
    });
    if node_cert.is_some() {
        println!(
            "[{}] ZeroCert loaded — 0x31 authenticated handshake enabled",
            bind
        );
    } else {
        println!("[{}] No ZeroCert found — 0x31 will fall back to 0x30", bind);
    }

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
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            interval.tick().await; // skip first immediate tick (already fetched above)
            loop {
                interval.tick().await;
                if let Ok(list) = dir.fetch_nodes().await {
                    let built = crate::consensus_index::ConsensusNodeIndex::build(&list);
                    *idx.write().await = built;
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

    // ── Gossip task ───────────────────────────────────────────────────────────
    {
        let gsock = Arc::new(
            tokio::net::UdpSocket::bind("0.0.0.0:0")
                .await
                .expect("gossip socket"),
        );
        let gcancel = tokio_util::sync::CancellationToken::new();
        gossip::start_gossip_task(gsock, peer_store.clone(), bind.to_string(), gcancel);
        println!("[gossip] Task started for {}", bind);
    }

    // ── Constant-rate cover traffic task ─────────────────────────────────
    // Fires every cover_interval_ms and sends a RELAY_COVER packet to a
    // random peer. This fills idle gaps so traffic volume stays constant
    // and prevents burst-silence pattern detection by passive observers.
    if policy.constant_cover && policy.cover_interval_ms > 0 {
        let cover_socket = Arc::new(
            tokio::net::UdpSocket::bind("0.0.0.0:0")
                .await
                .expect("cover socket bind"),
        );
        let cover_peers = peer_store.clone();
        let cover_interval = policy.cover_interval_ms;
        let cover_bind = bind.to_string();
        tokio::spawn(async move {
            let mut interval =
                tokio::time::interval(std::time::Duration::from_millis(cover_interval));
            interval.tick().await; // skip first immediate tick
            loop {
                interval.tick().await;
                // Pick a random live peer to send cover to
                let peers = cover_peers.read().await;
                let targets = peers.sample(1, &cover_bind);
                drop(peers);
                if targets.is_empty() {
                    continue;
                }
                // Build cover payload — same size as typical real packet
                // Send cover payload directly (no MSG_GOSSIP prefix —
                // that caused gossip handler to reject as bad packet)
                // Send cover payload directly — RELAY_COVER byte is the first byte
                // Cover packets go through the mix queue like real packets,
                // contributing to batch_min. They are silently dropped at the exit node.
                let payload = crate::packet::build_cover_payload(64);
                for peer in &targets {
                    if let Ok(addr) = peer.address.parse::<std::net::SocketAddr>() {
                        let _ = cover_socket.send_to(&payload, addr).await;
                    }
                }
            }
        });
        println!(
            "[{}] ✓ Cover traffic task started ({}ms interval)",
            bind, policy.cover_interval_ms
        );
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

    // ── Traffic morphing ─────────────────────────────────────────────────────
    let zero_cfg = crate::config::ZeroConfig::load();
    let morph_enabled = zero_cfg.traffic_morphing;
    let morph_port = zero_cfg.morph_port;

    // Track peers that have sent a TLS ClientHello (L3 TLS morph active)
    let mut morphed_peers: HashSet<SocketAddr> = HashSet::new();

    // Track peers using Obfs4-Lite transport (L2).
    // Maps peer address → the obfs4 unwrap key for that peer:
    //   Phase 1 (handshake): null key [0u8; 32]  — session not yet established
    //   Phase 2 (data):      session.transport_recv — updated after handshake
    let mut obfs4_peers: std::collections::HashMap<SocketAddr, [u8; 32]> =
        std::collections::HashMap::new();

    // Channel for packets received on the morphed-port (443) listener
    let (morph_tx, mut morph_rx) = tokio::sync::mpsc::channel::<(Vec<u8>, SocketAddr)>(512);

    if morph_enabled {
        let mt = morph_tx.clone();
        let morph_bind = format!("{}:{}", bind_ip, morph_port);
        match tokio::net::UdpSocket::bind(&morph_bind).await {
            Ok(msock) => {
                println!(
                    "[{}] Morphing listener on port {} (TLS mimic)",
                    bind, morph_port
                );
                tokio::spawn(async move {
                    let mut mbuf = [0u8; 65536];
                    loop {
                        match msock.recv_from(&mut mbuf).await {
                            Ok((n, from)) => {
                                let _ = mt.send((mbuf[..n].to_vec(), from)).await;
                            }
                            Err(e) => {
                                eprintln!("[morph] recv error: {}", e);
                                break;
                            }
                        }
                    }
                });
            }
            Err(e) => eprintln!("[{}] Morphing port {} bind failed: {}", bind, morph_port, e),
        }
    }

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
    let mut circuits: HashMap<u32, CircuitState> = HashMap::new();
    let mut pending: HashMap<SocketAddr, SessionKeys> = HashMap::new();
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

    // ── ADR 0027 §7 — B′ Guard-side bridge + real relay identity ────────────
    // A no-op unless `payments_bprime` is compiled in AND
    // `BPrimeConfig::enabled` (defaults `false`) AND `node.toml` exists with
    // a dual-sign identity already generated — mirrors the exact
    // feature+config gating `daemon.rs`'s client-side establishment already
    // uses (`ClientBridge::establish`), so a default build/run is
    // byte-for-byte unaffected. Loaded once at startup, never re-read or
    // rotated by this loop.
    #[cfg(feature = "payments_bprime")]
    let mut guard_bprime: Option<(
        crate::bprime_bridge::GuardBridge,
        crate::node_install::LoadedNodeIdentity,
    )> = {
        // DEV/TEST ONLY — see `BPrimeConfig::dev_test_from_env`'s own doc:
        // stays disabled (byte-for-byte the prior `dev_test_only()`
        // behavior) unless `ZERO_BPRIME_DEV_TEST` is explicitly set.
        let bprime_config = crate::payments_bprime::config::BPrimeConfig::dev_test_from_env();
        if bprime_config.enabled {
            crate::node_install::load_node_identity_for_bprime().and_then(|identity| {
                let guard_id =
                    crate::payments_bprime::guard_binding::GuardId(identity.dual_public_key());
                match crate::bprime_bridge::GuardBridge::boot(bprime_config, guard_id) {
                    Ok(bridge) => {
                        eprintln!("[{}] [bprime][guard] GuardBridge booted successfully", bind);
                        Some((bridge, identity))
                    }
                    Err(e) => {
                        eprintln!("[{}] [bprime] GuardBridge::boot failed: {}", bind, e);
                        None
                    }
                }
            })
        } else {
            None
        }
    };
    // Per-circuit §6 fragment reassembly for `BPRIME_INCREMENT_CLOSE` only —
    // relays never reassemble any other type (§6: "Only endpoints
    // reassemble"); this Guard is the endpoint for CLOSE specifically,
    // since CLOSE always terminates at hop_index==0 (ADR 0027 §15).
    #[cfg(feature = "payments_bprime")]
    let mut bprime_close_reassembly: crate::wire_cell::FragmentReassembler<[u8; 8]> =
        crate::wire_cell::FragmentReassembler::default();
    // Remembers the credential a client announced on its first CLOSE for a
    // given circuit, so a later credential-omitting CLOSE on the same cid
    // (ADR 0027 §5) can still be attributed. Cleared implicitly by relay
    // restart (never persisted) — matches `per_credential`'s own
    // in-`GuardBridge`, not-durable-across-restart posture for this
    // prototype.
    #[cfg(feature = "payments_bprime")]
    let mut bprime_credential_by_cid: HashMap<
        [u8; 8],
        crate::payments_bprime::guard_binding::ClientCredentialId,
    > = HashMap::new();

    // F4: insertion-ordered index alongside `pending`, used to bound its size
    // (spoofable UDP source -> unlimited half-handshake inserts otherwise) and
    // to TTL-evict abandoned handshakes, without changing `pending`'s value
    // type or any caller's `pending.remove(&from)`/`.get`/`.len()` usage.
    let mut pending_order: VecDeque<(SocketAddr, Instant)> = VecDeque::new();
    // Secondary session index keyed by circuit_id, populated by MSG_HANDSHAKE_WITH_CID.
    // Allows relay-forwarded cells (arriving from upstream node IP, not client IP) to
    // match the session established during direct-connect circuit build.
    let mut pending_cid: HashMap<u32, SessionKeys> = HashMap::new();
    let mut mix_queue: VecDeque<QueueEntry> = VecDeque::new();
    // sphinx_routes: maps the downstream address we forwarded a Sphinx packet TO
    // back to the upstream address it arrived FROM, with per-hop reply key.
    let mut sphinx_routes: HashMap<SocketAddr, ReplyRoute> = HashMap::new();

    // Exit node forwarder — TCP/UDP connection tracking + IP NAT
    let exit_ip = crate::forwarder::detect_local_ip();
    // Wrap socket in Arc so the forwarder can send replies directly
    let socket = std::sync::Arc::new(socket);
    let acct_metrics = std::sync::Arc::new(crate::accounting::AccountingMetrics::new());
    let forwarder = crate::forwarder::ExitForwarder::new(exit_ip)
        .with_socket(socket.clone())
        .with_acct_metrics(acct_metrics.clone());
    let hs_state = HsNodeState::new();
    // Channel for forwarded replies: (circuit_id, ip_packet, upstream_addr)
    let (fwd_reply_tx, mut fwd_reply_rx) =
        tokio::sync::mpsc::channel::<(u32, Vec<u8>, std::net::SocketAddr)>(256);
    println!("[{}] Exit forwarder ready (local IP: {})", bind, exit_ip);
    // P3-3 (D-P3): does this relay serve the classical (pre-V3) plane?
    // Stated at startup either way.
    let accept_classical = crate::config::ZeroConfig::load().relay_accept_classical;
    if accept_classical {
        println!(
            "[{}] classical (pre-V3) plane: ACCEPTED (ZERO_RELAY_ACCEPT_CLASSICAL=0 makes this relay V3-only)",
            bind
        );
    } else {
        println!(
            "[{}] classical (pre-V3) plane: REFUSED — V3-only relay, no ZERO_PROXY listener",
            bind
        );
    }
    // ── ZERO_PROXY TCP listener ───────────────────────────────────────────
    // Accepts direct TCP connections from the SOCKS5 proxy on the client.
    // The SOCKS5 proxy connects here and sends "ZERO_PROXY <host> <port>"
    // We then connect to the real destination and pipe data bidirectionally.
    // Classical plane only: it bypasses the guard and mixes entirely.
    if accept_classical {
        let proxy_port = bind
            .split(':')
            .next_back()
            .unwrap_or("9004")
            .parse::<u16>()
            .unwrap_or(9004)
            + 1000;
        let proxy_addr = proxy_bind_addr(bind, proxy_port);
        match tokio::net::TcpListener::bind(&proxy_addr).await {
            Ok(proxy_listener) => {
                println!("[{}] ZERO_PROXY TCP listener on port {}", bind, proxy_port);
                tokio::spawn(async move {
                    loop {
                        match proxy_listener.accept().await {
                            Ok((stream, _from)) => {
                                tokio::spawn(crate::socks5::handle_proxy_connection(stream));
                            }
                            Err(e) => {
                                eprintln!("[proxy] Accept error: {}", e);
                                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                                continue;
                            }
                        }
                    }
                });
            }
            Err(e) => eprintln!("[{}] ZERO_PROXY listener failed: {}", bind, e),
        }
    }
    // ─────────────────────────────────────────────────────────────────────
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

    'packet: loop {
        // Drain any pending forwarded replies before blocking on recv
        while let Ok((cid, ip_pkt, upstream)) = fwd_reply_rx.try_recv() {
            // Look up the circuit for this reply
            if let Some(state) = circuits.get(&cid) {
                let padded = crate::packet::pad_to_cell(&ip_pkt);
                send_reply(
                    &socket,
                    &mut mix_queue,
                    &policy,
                    &state.session,
                    cid,
                    &padded,
                    upstream,
                    bind,
                    morph_enabled && morphed_peers.contains(&upstream),
                )
                .await;
            }
        }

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

        // ── Receive: main socket OR morph-port channel ────────────────────────
        let (mut len, from) = tokio::select! {
            // Main socket (existing ports)
            result = tokio::time::timeout(recv_timeout, socket.recv_from(&mut buf)) => {
                match result {
                    Ok(Ok(r))  => r,
                    Ok(Err(e)) => { eprintln!("[{}] recv error: {}", bind, e); continue; }
                    Err(_)     => { /* timeout — just flush mix queue below */ (0, "0.0.0.0:0".parse().unwrap()) }
                }
            },
            // Morphed-port (443) packets from background listener
            morph_pkt = morph_rx.recv(), if morph_enabled => {
                match morph_pkt {
                    Some((pkt, from)) => {
                        let n = pkt.len().min(buf.len());
                        buf[..n].copy_from_slice(&pkt[..n]);
                        (n, from)
                    }
                    None => continue, // channel closed
                }
            },
        };

        if policy.mixing_enabled {
            flush_mix_queue(&mut mix_queue, &socket).await;
        }

        if len == 0 {
            continue;
        }

        // ── Transport demux — TLS morphing (L3) ──────────────────────────────
        // Detected by first byte: 0x16 = ClientHello, 0x17 = AppData.
        // These byte values never collide with any Zero Protocol MSG_* constant
        // (0x01–0x05, 0x10–0x11, 0x20, 0x30, 0x50), so detection is always safe
        // regardless of whether cfg.traffic_morphing is set.
        if len > 0
            && (buf[0] == crate::morphing::TLS_RECORD_HANDSHAKE
                || buf[0] == crate::morphing::TLS_RECORD_APP_DATA)
        {
            if buf[0] == crate::morphing::TLS_RECORD_HANDSHAKE {
                // Fake TLS ClientHello — respond with fake ServerHello
                let sid = crate::morphing::extract_session_id(&buf[..len]);
                let sh = crate::morphing::build_server_hello(sid.as_deref());
                let _ = socket.send_to(&sh, from).await;
                morphed_peers.insert(from);
                continue; // no real payload in a ClientHello
            } else {
                // TLS AppData — try morphing record_unwrap first (0x0301 + 4-byte
                // length-prefix envelope, used for client→node morphed traffic),
                // then fall back to transport::tls_unwrap (0x0303, raw payload)
                // which is what inter-node MSG_SPHINX forwarding uses at L3.
                let is_tls_13 = len >= 3 && buf[1] == 0x03 && buf[2] == 0x03;
                let inner_opt = crate::morphing::record_unwrap(&buf[..len]).or_else(|| {
                    if is_tls_13 {
                        crate::transport::tls_unwrap(&buf[..len])
                    } else {
                        None
                    }
                });
                match inner_opt {
                    Some(inner) => {
                        let il = inner.len().min(buf.len());
                        buf[..il].copy_from_slice(&inner[..il]);
                        len = il;
                        morphed_peers.insert(from);
                    }
                    None => {
                        crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
                        continue;
                    }
                }
            }
        }

        // ── Transport demux — Obfs4-Lite (L2) ────────────────────────────────
        // Known obfs4 peers have their session key stored in obfs4_peers.
        // New peers are tried against the null key — this detects the initial
        // handshake packet (sent with null key before the session is set up).
        // obfs4_unwrap returns None immediately if the 4-byte magic doesn't
        // match, so there is negligible cost for non-obfs4 packets.
        if len > 0 {
            let obfs4_key: [u8; 32] = obfs4_peers.get(&from).copied().unwrap_or([0u8; 32]);
            if let Some(inner) = crate::transport::obfs4_unwrap(&buf[..len], &obfs4_key) {
                if !inner.is_empty() {
                    let il = inner.len().min(buf.len());
                    buf[..il].copy_from_slice(&inner[..il]);
                    len = il;
                    // Record peer as obfs4 (null key until handshake upgrades it)
                    obfs4_peers.entry(from).or_insert([0u8; 32]);
                }
            }
        }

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
        if msg_type == packet::RELAY_COVER {
            continue; // Cover traffic — drop silently at every node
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
                                created_at: Instant::now(),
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

                            // Transitional SessionKeys for compatibility with intermediate routing
                            let transitional_session = crypto::SessionKeys {
                                transport_send: v3_keys.fwd,
                                transport_recv: v3_keys.bwd,
                                circuit_key: v3_keys.hdr,
                            };
                            insert_pending(
                                &mut pending,
                                &mut pending_order,
                                from,
                                transitional_session.clone(),
                            );
                            let cid_u32 = u32::from_be_bytes(
                                cell.routing.cid[..4].try_into().unwrap_or([0u8; 4]),
                            );
                            pending_cid.insert(cid_u32, transitional_session);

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
                //     forward the cell downstream. The client never encrypts
                //     a layer for the terminal/extending hop, so nothing is
                //     peeled once the cell reaches it.
                //   - TERMINAL (sess.downstream is None): this relay IS the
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
                        let sess_upstream = sess.upstream;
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
                    let extended_cell = crate::onion_bwd::build_extended_return_cell(
                        &upstream_link_key,
                        pending.upstream_cid,
                        pending.epoch,
                        pending.bwd_seq,
                        &extended_payload,
                    );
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
                    // Cloned, not moved: the B′ `BPrimeIncrementClose` arm
                    // below (payments_bprime feature only) reads the outer
                    // `cell` binding too — a move here would make that arm
                    // unreachable whenever this Data branch's own `if` is
                    // compiled in ahead of it in the same `if`-chain.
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
                                    if proto == 6 || proto == 17 {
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
                                        let morph = morph_enabled
                                            && morphed_peers.contains(&downstream_addr);
                                        crate::reply::forward(
                                            &socket,
                                            &mut mix_queue,
                                            &policy,
                                            cell_bytes,
                                            downstream_addr,
                                            bind,
                                            morph,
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

                // ── ADR 0027 §5.5/§15 — BPRIME_INCREMENT_CLOSE (Guard-terminated) ──
                // Every fragment of a CLOSE message arrives as its own
                // authenticated, session-encrypted-header cell, exactly like a
                // Data cell (same `verify_header_mac` + replay check) — the
                // difference is this message NEVER forwards: it always
                // terminates at hop_index==0 (ADR 0027 §7 security invariant
                // "CLOSE MUST terminate at hop_index==0, MUST NOT be
                // forwarded"), whether or not this relay is actually acting as
                // a Guard for anyone. A non-Guard hop (hop_index != 0)
                // receiving this type silently discards it — no observable
                // response, matching CLAUDE.md's cryptographic invariant 7.
                #[cfg(feature = "payments_bprime")]
                if cell.transport.packet_type
                    == crate::wire_cell::WirePacketType::BPrimeIncrementClose
                {
                    bprime_handle_increment_close(
                        &cell,
                        &buf[..len],
                        &mut v3_relay_sessions,
                        &mut bprime_close_reassembly,
                        &mut bprime_credential_by_cid,
                        &mut guard_bprime,
                        &socket,
                        bind,
                    )
                    .await;
                    continue;
                }
            }
        }

        // ── P3-3: V3-only relay ──────────────────────────────────────────
        // Everything V3 (and consensus/keepalive, NAT control) was handled
        // above; a relay that refuses the classical plane drops each
        // classical message silently here. DHT and gossip continue below.
        if !accept_classical && packet::is_classical_message(msg_type) {
            node_metrics
                .classical_refused
                .fetch_add(1, Ordering::Relaxed);
            continue;
        }

        // ── HANDSHAKE (classical) ────────────────────────────────────────
        if msg_type == packet::MSG_HANDSHAKE {
            let client_pk: [u8; 32] = match buf[1..len].try_into() {
                Ok(k) => k,
                Err(_) => {
                    crate::obs::event_handshake_failed(crate::obs::HandshakeKind::Classical);
                    continue;
                }
            };
            let session = match crypto::server_session(&node_pk, &node_sk, &client_pk) {
                Some(s) => s,
                None => {
                    crate::obs::event_handshake_failed(crate::obs::HandshakeKind::Classical);
                    continue;
                }
            };

            // Append 32-byte server confirmation MAC
            let transcript = {
                let mut tr = Vec::new();
                tr.extend_from_slice(&buf[1..len]); // client X25519 pk
                tr.extend_from_slice(node_pk.as_ref()); // our X25519 pk
                tr
            };
            let confirm = crypto::derive_confirmation_mac(
                &session.circuit_key,
                "server-confirm",
                &transcript,
            );
            let mut resp = vec![packet::MSG_HANDSHAKE];
            resp.extend_from_slice(node_pk.as_ref());
            resp.extend_from_slice(&confirm); // 32-byte confirmation MAC
            if let Err(_e) = socket.send_to(&resp, from).await {
                crate::obs::event_transport_send_failed();
                continue;
            }

            // If this peer is using Obfs4-Lite (L2), upgrade their key from
            // the null key used during the handshake to the real session key.
            // Subsequent data packets from this peer are wrapped with
            // transport_send on the client side ↔ transport_recv on our side.
            if obfs4_peers.contains_key(&from) {
                obfs4_peers.insert(from, session.transport_recv);
            }
            insert_pending(&mut pending, &mut pending_order, from, session);
            crate::obs::event_handshake_ok(crate::obs::HandshakeKind::Classical);
            continue;
        }

        // ── HANDSHAKE_WITH_CID (0x04) — classical handshake with circuit-id hint ──
        // Format: [0x04][client_x25519_pk 32B][circuit_id 4B LE]
        // Response: same as MSG_HANDSHAKE ([0x01][server_pk 32B][confirm 32B])
        // The circuit_id lets the node index the session by both source-IP (for direct
        // MSG_CELL from the client) and by circuit_id (for MSG_RELAY forwarded from an
        // upstream relay node whose IP differs from the client's direct-connect IP).
        if msg_type == packet::MSG_HANDSHAKE_WITH_CID {
            if len != 1 + 32 + 4 {
                crate::obs::event_handshake_failed(crate::obs::HandshakeKind::ClassicalWithCid);
                continue;
            }
            let client_pk: [u8; 32] = match buf[1..33].try_into() {
                Ok(k) => k,
                Err(_) => {
                    crate::obs::event_handshake_failed(crate::obs::HandshakeKind::ClassicalWithCid);
                    continue;
                }
            };
            let cid_hint = u32::from_le_bytes(buf[33..37].try_into().unwrap());
            let session = match crypto::server_session(&node_pk, &node_sk, &client_pk) {
                Some(s) => s,
                None => {
                    crate::obs::event_handshake_failed(crate::obs::HandshakeKind::ClassicalWithCid);
                    continue;
                }
            };
            let transcript = {
                let mut tr = Vec::new();
                tr.extend_from_slice(&buf[1..33]);
                tr.extend_from_slice(node_pk.as_ref());
                tr
            };
            let confirm = crypto::derive_confirmation_mac(
                &session.circuit_key,
                "server-confirm",
                &transcript,
            );
            let mut resp = vec![packet::MSG_HANDSHAKE];
            resp.extend_from_slice(node_pk.as_ref());
            resp.extend_from_slice(&confirm);
            if let Err(_e) = socket.send_to(&resp, from).await {
                crate::obs::event_transport_send_failed();
                continue;
            }
            pending_cid.insert(cid_hint, session.clone());
            insert_pending(&mut pending, &mut pending_order, from, session);
            crate::obs::event_handshake_ok(crate::obs::HandshakeKind::ClassicalWithCid);
            continue;
        }

        // ── HANDSHAKE_PQ (hybrid X25519 + ML-KEM-768) ────────────────────
        if msg_type == packet::MSG_HANDSHAKE_PQ {
            // Expect: [MSG_HANDSHAKE_PQ][X25519_pk 32B][MLKEM_ek 1184B]
            let expected = 1 + 32 + crypto::MLKEM768_EK_SIZE;
            if len != expected {
                crate::obs::event_handshake_failed(crate::obs::HandshakeKind::Pq);
                continue;
            }
            let client_x25519_pk: [u8; 32] = match buf[1..33].try_into() {
                Ok(k) => k,
                Err(_) => {
                    eprintln!("[{}] Bad PQ X25519 key", bind);
                    continue;
                }
            };
            let client_ek = &buf[33..expected];

            // Classical session keys
            let classical = match crypto::server_session(&node_pk, &node_sk, &client_x25519_pk) {
                Some(s) => s,
                None => {
                    crate::obs::event_handshake_failed(crate::obs::HandshakeKind::Pq);
                    continue;
                }
            };

            // PQ: generate our own keypair, encapsulate to client's ek
            // Actually server encapsulates TO client's ek → sends ciphertext
            let (pq_ct, pq_ss) = match crypto::pq_encapsulate(client_ek) {
                Some(r) => r,
                None => {
                    eprintln!("[{}] PQ encap failed", bind);
                    continue;
                }
            };

            // Derive hybrid session
            let session = crypto::hybrid_derive_keys(
                classical.transport_send,
                classical.transport_recv,
                pq_ss,
            );

            // Response: [MSG_HANDSHAKE_PQ][X25519_pk 32B][MLKEM_ct 1088B][confirm 32B]
            // The 32-byte confirmation MAC proves we derived the same shared secret.
            let transcript = {
                let mut t = Vec::new();
                t.extend_from_slice(&buf[1..expected]); // client's X25519+EK
                t.extend_from_slice(node_pk.as_ref()); // our X25519
                t.extend_from_slice(&pq_ct); // our ciphertext
                t
            };
            let confirm = crypto::derive_confirmation_mac(
                &session.circuit_key,
                "server-confirm",
                &transcript,
            );
            let mut resp = vec![packet::MSG_HANDSHAKE_PQ];
            resp.extend_from_slice(node_pk.as_ref());
            resp.extend_from_slice(&pq_ct);
            resp.extend_from_slice(&confirm); // append 32-byte confirmation
            if let Err(_e) = socket.send_to(&resp, from).await {
                crate::obs::event_transport_send_failed();
                continue;
            }

            insert_pending(&mut pending, &mut pending_order, from, session);
            crate::obs::event_handshake_ok(crate::obs::HandshakeKind::Pq);
            continue;
        }

        // ── HANDSHAKE_PQ_AUTH (0x31) — ZeroCert authenticated hybrid handshake ──
        if msg_type == crate::packet::MSG_HANDSHAKE_PQ_AUTH {
            use blake2::{
                digest::{consts::U64, KeyInit, Mac},
                Blake2bMac,
            };
            use x25519_dalek::{PublicKey as X25519Pk, StaticSecret};

            // N-1: exact length check
            if len != crate::packet::HS_AUTH_REQ_LEN {
                crate::obs::event_handshake_failed(crate::obs::HandshakeKind::PqAuth);
                continue;
            }

            // Parse request: [0x31][eph_X25519_pk:32][pq_ek:1184][nonce:16][expected_node_id:16]
            let mut client_eph_pk_bytes = [0u8; 32];
            client_eph_pk_bytes.copy_from_slice(&buf[1..33]);
            let client_pq_ek = &buf[33..1217];
            let mut client_nonce = [0u8; 16];
            client_nonce.copy_from_slice(&buf[1217..1233]);
            let mut expected_id = [0u8; 16];
            expected_id.copy_from_slice(&buf[1233..1249]);

            // N-2: reject all-zero ephemeral key
            if client_eph_pk_bytes == [0u8; 32] {
                crate::obs::event_handshake_failed(crate::obs::HandshakeKind::PqAuth);
                continue;
            }

            // N-3: spot-check pq_ek (first 8 bytes non-zero)
            if client_pq_ek[..8] == [0u8; 8] {
                crate::obs::event_handshake_failed(crate::obs::HandshakeKind::PqAuth);
                continue;
            }

            // Fallback macro: send a 0x30-style response when we can't complete 0x31
            macro_rules! send_fallback_0x30 {
                ($reason:expr) => {{
                    let (pq_ct_fb, pq_ss_fb) = match crate::crypto::pq_encapsulate(client_pq_ek) {
                        Some(r) => r,
                        None => {
                            eprintln!("[{}] 0x31 fallback: PQ encap failed", bind);
                            continue;
                        }
                    };
                    let classical = match crate::crypto::server_session(
                        &node_pk,
                        &node_sk,
                        &client_eph_pk_bytes,
                    ) {
                        Some(s) => s,
                        None => {
                            eprintln!("[{}] Rejected low-order client pk (0x31 fallback)", bind);
                            continue;
                        }
                    };
                    let session = crate::crypto::hybrid_derive_keys(
                        classical.transport_send,
                        classical.transport_recv,
                        pq_ss_fb,
                    );
                    let transcript_fb = {
                        let mut t = Vec::new();
                        t.extend_from_slice(&buf[1..1 + 32 + crate::crypto::MLKEM768_EK_SIZE]);
                        t.extend_from_slice(node_pk.as_ref());
                        t.extend_from_slice(&pq_ct_fb);
                        t
                    };
                    let confirm_fb = crate::crypto::derive_confirmation_mac(
                        &session.circuit_key,
                        "server-confirm",
                        &transcript_fb,
                    );
                    let mut resp_fb = vec![crate::packet::MSG_HANDSHAKE_PQ];
                    resp_fb.extend_from_slice(node_pk.as_ref());
                    resp_fb.extend_from_slice(&pq_ct_fb);
                    resp_fb.extend_from_slice(&confirm_fb);
                    if let Err(e) = socket.send_to(&resp_fb, from).await {
                        eprintln!("[{}] 0x31 fallback send failed: {}", bind, e);
                        continue;
                    }
                    insert_pending(&mut pending, &mut pending_order, from, session);
                    // $reason intentionally not logged — no client-IP/peer logging in this hot path.
                    let _reason: &str = $reason;
                    continue;
                }};
            }

            // N-4: expected_node_id must match our own NodeID
            match &own_node_id {
                None => {
                    // SEC-DOWNGRADE-01: a missing local certificate is a hard
                    // failure for an authenticated (0x31) attempt, not a
                    // reason to silently downgrade to an unauthenticated
                    // (0x30-shaped) session. Discard, no response — matches
                    // the expected_node_id-mismatch pattern immediately below.
                    continue;
                }
                Some(nid) if *nid != expected_id => {
                    continue;
                }
                _ => {}
            }

            // Cert expiry re-check: CERT_EXPIRY_OFFSET=128, u64 LE
            let cert_bytes = match &node_cert {
                Some(c) => c,
                None => {
                    continue;
                } // safety net; already handled above
            };
            let expiry_ts = u64::from_le_bytes(cert_bytes[128..136].try_into().unwrap());
            let now_ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            if now_ts > expiry_ts {
                // SEC-DOWNGRADE-01: same rationale as the missing-certificate
                // branch above — an expired certificate is a hard failure for
                // an authenticated attempt, never a silent downgrade.
                continue;
            }

            // Generate fresh ephemeral X25519 keypair for this handshake
            let mut scalar_bytes = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut scalar_bytes);
            // Clamp scalar per RFC 7748
            scalar_bytes[0] &= 248;
            scalar_bytes[31] &= 127;
            scalar_bytes[31] |= 64;
            // server_eph_pk = scalar * G (base-point multiplication)
            let server_eph_pk = *X25519Pk::from(&StaticSecret::from(scalar_bytes)).as_bytes();

            // X25519 DH: ss_x = server_eph_sk * client_eph_pk
            let dh_ss_x = StaticSecret::from(scalar_bytes)
                .diffie_hellman(&X25519Pk::from(client_eph_pk_bytes));
            if dh_ss_x.as_bytes() == &[0u8; 32] {
                crate::obs::event_handshake_failed(crate::obs::HandshakeKind::PqAuth);
                continue;
            }
            let ss_x: [u8; 32] = *dh_ss_x.as_bytes();

            // ML-KEM-768 encapsulation
            let (pq_ct, ss_pq) = match crate::crypto::pq_encapsulate(client_pq_ek) {
                Some(r) => r,
                None => {
                    crate::obs::event_handshake_failed(crate::obs::HandshakeKind::PqAuth);
                    continue;
                }
            };

            // circuit_key = BLAKE2b-256("zero-pq-v1-ck:" || ss_x || ss_pq) — C04-2 fix
            let circuit_key: [u8; 32] = crate::pq_kdf::pq_auth_derive_circuit_key(&ss_x, &ss_pq);

            // Transcript = client_eph_pk||client_pq_ek||nonce||expected_id||cert||server_eph_pk||pq_ct
            let mut transcript = Vec::with_capacity(2632);
            transcript.extend_from_slice(&client_eph_pk_bytes);
            transcript.extend_from_slice(client_pq_ek);
            transcript.extend_from_slice(&client_nonce);
            transcript.extend_from_slice(&expected_id);
            transcript.extend_from_slice(cert_bytes);
            transcript.extend_from_slice(&server_eph_pk);
            transcript.extend_from_slice(&pq_ct);
            debug_assert_eq!(transcript.len(), 2632);

            // confirm_mac = BLAKE2b-512(key=circuit_key||"server-confirm-v2", input=transcript)
            let confirm_mac: [u8; 64] = {
                let mut key_mat = Vec::with_capacity(49);
                key_mat.extend_from_slice(&circuit_key);
                key_mat.extend_from_slice(b"server-confirm-v2");
                let mut h = <Blake2bMac<U64> as KeyInit>::new_from_slice(&key_mat)
                    .expect("49-byte key is valid for BLAKE2b");
                Mac::update(&mut h, &transcript);
                let result = Mac::finalize(h).into_bytes();
                let mut mac = [0u8; 64];
                mac.copy_from_slice(&result);
                mac
            };

            // Build response: [0x31][cert 264B][server_eph_pk 32B][pq_ct 1088B][mac 64B] = 1449B
            let mut resp = Vec::with_capacity(crate::packet::HS_AUTH_RESP_LEN);
            resp.push(crate::packet::MSG_HANDSHAKE_PQ_AUTH);
            resp.extend_from_slice(cert_bytes);
            resp.extend_from_slice(&server_eph_pk);
            resp.extend_from_slice(&pq_ct);
            resp.extend_from_slice(&confirm_mac);
            debug_assert_eq!(resp.len(), crate::packet::HS_AUTH_RESP_LEN);

            if let Err(e) = socket.send_to(&resp, from).await {
                eprintln!("[{}] 0x31 send failed: {}", bind, e);
                continue;
            }

            // Install session using circuit_key for transport
            let session_0x31 = crate::crypto::SessionKeys {
                transport_send: circuit_key,
                transport_recv: circuit_key,
                circuit_key,
            };
            insert_pending(&mut pending, &mut pending_order, from, session_0x31);
            crate::obs::event_handshake_ok(crate::obs::HandshakeKind::PqAuth);
            continue;
        }

        // ── MSG_CELL (from client) ─────────────────────────────────────────
        if msg_type == packet::MSG_CELL {
            let cell = match Cell::deserialize(&buf[..len]) {
                Some(c) => c,
                None => {
                    crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
                    continue;
                }
            };
            let cid = cell.circuit_id;
            // Drop loop sentinel packets (0xDEAD????) before circuit lookup
            if cid >> 24 == 0xDE {
                continue;
            }

            if !circuits.contains_key(&cid) {
                match pending.remove(&from) {
                    Some(session) => {
                        circuits.insert(
                            cid,
                            CircuitState {
                                session,
                                replay: ReplayWindow::new(),
                                upstream: from,
                                downstream: None,
                            },
                        );
                        circuit_count.fetch_add(1, Ordering::Relaxed);
                    }
                    None => {
                        crate::obs::event_session_miss(crate::obs::SessionMissKind::Cell);
                        continue;
                    }
                }
            }

            // Global cross-restart replay check
            if !global_replay.lock().await.check_and_insert(&cell.nonce) {
                crate::obs::event_discard(crate::obs::DiscardReason::Replay);
                continue;
            }

            let state = circuits.get_mut(&cid).unwrap();
            if !state.replay.check_and_insert(&cell.nonce) {
                crate::obs::event_discard(crate::obs::DiscardReason::Replay);
                continue;
            }

            let onion_blob = match crypto::decrypt_cell(&state.session.transport_recv, &cell) {
                Some(p) => p,
                None => {
                    eprintln!("[{}] Transport decrypt FAILED", bind);
                    continue;
                }
            };

            let relay_bytes = match crypto::onion_decrypt(&state.session.circuit_key, &onion_blob) {
                Some(b) => b,
                None => {
                    eprintln!("[{}] Onion peel FAILED on MSG_CELL", bind);
                    continue;
                }
            };

            bytes_forwarded.fetch_add(len as u64, Ordering::Relaxed);
            acct_metrics
                .total_bytes_relayed
                .fetch_add(len as u64, Ordering::Relaxed);

            // Use the live source of THIS packet, not the address pinned at circuit
            // creation — mirrors the Sphinx Forward branch (node.rs:2049) so reply
            // routing self-heals under CGNAT rebinding. Fixes L2 Sphinx reply walk-back.
            let upstream = from;
            let session_for_handler = state.session.clone();

            let dest_opt = handle_relay_payload(
                bind,
                &socket,
                &mut mix_queue,
                &policy,
                cid,
                &relay_bytes,
                &session_for_handler,
                upstream,
                &forwarder,
                &exit_policy,
                &fwd_reply_tx,
                morph_enabled,
                &mut sphinx_routes,
                &hs_state,
            )
            .await;

            if let Some(dest) = dest_opt {
                circuits.get_mut(&cid).unwrap().downstream = Some(dest);
            }
            continue;
        }

        // ── MSG_RELAY (from another node) ──────────────────────────────────
        if msg_type == packet::MSG_RELAY {
            let relay_cell = match RelayCell::deserialize(&buf[..len]) {
                Some(r) => r,
                None => {
                    crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
                    continue;
                }
            };
            let cid = relay_cell.circuit_id;
            // Drop loop sentinel packets silently
            if cid >> 24 == 0xDE {
                continue;
            }

            // Known circuit?
            if circuits.contains_key(&cid) {
                let state = circuits.get(&cid).unwrap();
                let our_upstream = state.upstream;
                let our_downstream = state.downstream;

                // Reply coming back from downstream → relay upstream.
                // Accept from any source that isn't our upstream: handles NAT/address
                // mismatches between the baked-in next_hop address and mix2's actual
                // UDP source, and the case where downstream hasn't been recorded yet.
                // Mix2 never handshakes with mix1 — it just sends relay blobs back.
                if from != our_upstream {
                    // W0-1 (D-09): The previous log record here emitted the circuit
                    // identifier together with the inbound peer, the stored downstream
                    // peer and the outbound peer in a single line. That reconstructs the
                    // predecessor->successor association INV-ROUTE-02 forbids a relay from
                    // retaining, in a persistent and searchable form, and violates rule O-1
                    // of OBSERVABILITY_AND_DIAGNOSTICS_PLAN.md ("identifiers never cross a
                    // hop boundary").
                    //
                    // Replaced with a category-only counter event. No identifier, no peer
                    // address, no pairing. Diagnosability of *this node's* behaviour is
                    // retained; cross-hop correlation is not reconstructable.
                    obs::event_backward_relay_reply();
                    let fwd = RelayCell {
                        circuit_id: cid,
                        blob: relay_cell.blob,
                    }
                    .serialize();
                    forward(
                        &socket,
                        &mut mix_queue,
                        &policy,
                        fwd,
                        our_upstream,
                        bind,
                        morph_enabled,
                    )
                    .await;
                    bytes_forwarded.fetch_add(len as u64, Ordering::Relaxed);
                    acct_metrics
                        .total_bytes_relayed
                        .fetch_add(len as u64, Ordering::Relaxed);
                    // Record downstream on first reply so future packets can be matched
                    if our_downstream.is_none() {
                        circuits.get_mut(&cid).unwrap().downstream = Some(from);
                    }
                    continue;
                }

                // Forward relay on already-known circuit
                let circuit_key = state.session.circuit_key;
                // Same fix as the MSG_CELL site above: use live `from`, not the
                // address pinned at circuit creation (node.rs:1944).
                let upstream_addr = from;
                let relay_bytes = match crypto::onion_decrypt(&circuit_key, &relay_cell.blob) {
                    Some(b) => b,
                    None => {
                        eprintln!("[{}] Onion peel FAILED (known cid)", bind);
                        continue;
                    }
                };
                let session_for_relay = circuits[&cid].session.clone();
                let dest_opt = handle_relay_payload(
                    bind,
                    &socket,
                    &mut mix_queue,
                    &policy,
                    cid,
                    &relay_bytes,
                    &session_for_relay,
                    upstream_addr,
                    &forwarder,
                    &exit_policy,
                    &fwd_reply_tx,
                    morph_enabled,
                    &mut sphinx_routes,
                    &hs_state,
                )
                .await;
                if let Some(dest) = dest_opt {
                    // Mirror what the MSG_SPHINX Forward branch does: record the
                    // reverse route so that any MSG_SPHINX_REPLY coming back from
                    // `dest` can be relayed upstream.  This is needed when a Sphinx
                    // packet travels the forward leg as MSG_RELAY (classical onion)
                    // rather than being unwrapped as MSG_SPHINX at this node.
                    crate::obs::event_route_installed();
                    sphinx_routes.insert(
                        dest,
                        ReplyRoute {
                            upstream: from,
                            k_reply: [0u8; 32],
                        },
                    );
                    circuits.get_mut(&cid).unwrap().downstream = Some(dest);
                } else {
                    // W0-1 (D-09): previously logged the circuit identifier together with
                    // the inbound peer. Reduced to a category counter — see src/obs.rs.
                    obs::event_discard(obs::DiscardReason::Malformed);
                }
                bytes_forwarded.fetch_add(len as u64, Ordering::Relaxed);
                acct_metrics
                    .total_bytes_relayed
                    .fetch_add(len as u64, Ordering::Relaxed);
                continue;
            }

            // Unknown circuit — first relay packet.
            // Resolution priority (each level only runs if the previous missed):
            //   1. pending.remove(&from)      — direct client connection (guard/hop-1)
            //   2. pending_cid.remove(&cid)   — classical MSG_HANDSHAKE_WITH_CID circuits
            //   3. probe-decrypt over pending — PQ hybrid circuits where MSG_RELAY arrives
            //      from upstream relay IP (guard_IP) rather than the original client IP.
            //      The client handshook directly from client_IP so pending holds the session
            //      under client_IP, but the first forwarded cell arrives from guard_IP.
            //
            // CRYPTO-02 remains protected at priority-3: a session is accepted only when
            // its circuit_key passes XChaCha20-Poly1305 authentication of relay_cell.blob.
            // Forgery probability = 1/2^128. Without the session key an attacker cannot
            // produce a blob that authenticates under any pending session. Subsequent
            // packets on the same circuit use the O(1) circuits-map path and never reach
            // this block again.
            let (session, relay_bytes) = 'resolve: {
                // Priority 1 — exact source-IP match (O(1), common case at hop-1).
                if let Some(s) = pending.remove(&from) {
                    match crypto::onion_decrypt(&s.circuit_key, &relay_cell.blob) {
                        Some(rb) => break 'resolve (s, rb),
                        None => {
                            crate::obs::event_discard(crate::obs::DiscardReason::Auth);
                            continue 'packet;
                        }
                    }
                }

                // Priority 2 — pending_cid: classical MSG_HANDSHAKE_WITH_CID path (O(1)).
                if let Some(s) = pending_cid.remove(&cid) {
                    match crypto::onion_decrypt(&s.circuit_key, &relay_cell.blob) {
                        Some(rb) => break 'resolve (s, rb),
                        None => {
                            crate::obs::event_discard(crate::obs::DiscardReason::Auth);
                            continue 'packet;
                        }
                    }
                }

                // Priority 3 — probe-decrypt: scan pending sessions via AEAD authentication.
                // Fires only at intermediate hops (mix, exit) on PQ hybrid circuits.
                // Each pending session is tried once; the first successful AEAD verification
                // identifies the owner. No double-decrypt: the plaintext is captured in the
                // same pass that locates the session.
                // F4: bounded to the PROBE_DECRYPT_SCAN_LIMIT most-recently-inserted
                // entries (via pending_order, back-to-front) rather than the whole
                // map — caps the AEAD-attempt cost of an unrecognized MSG_RELAY
                // regardless of how large `pending` has grown.
                let found: Option<(std::net::SocketAddr, Vec<u8>)> = {
                    let mut result = None;
                    for (addr, _ts) in pending_order.iter().rev().take(PROBE_DECRYPT_SCAN_LIMIT) {
                        let sess = match pending.get(addr) {
                            Some(s) => s,
                            None => continue, // already resolved/evicted; stale order entry
                        };
                        if let Some(rb) = crypto::onion_decrypt(&sess.circuit_key, &relay_cell.blob)
                        {
                            result = Some((*addr, rb));
                            break;
                        }
                    }
                    result
                };
                // pending is no longer borrowed; safe to mutate.
                match found {
                    Some((found_addr, rb)) => {
                        let sess = pending.remove(&found_addr).unwrap();
                        break 'resolve (sess, rb);
                    }
                    None => {
                        crate::obs::event_session_miss(crate::obs::SessionMissKind::Relay);
                        continue 'packet;
                    }
                }
            };

            // Clone the session keys before inserting into the HashMap.
            // This avoids an unsafe raw pointer dereference — the HashMap
            // could reallocate during handle_relay_payload, invalidating
            // any pointer taken before insertion.
            let session_for_handler = session.clone();

            circuits.insert(
                cid,
                CircuitState {
                    session,
                    replay: ReplayWindow::new(),
                    upstream: from,
                    downstream: None,
                },
            );
            circuit_count.fetch_add(1, Ordering::Relaxed);
            acct_metrics
                .total_circuits_served
                .fetch_add(1, Ordering::Relaxed);

            let dest_opt = handle_relay_payload(
                bind,
                &socket,
                &mut mix_queue,
                &policy,
                cid,
                &relay_bytes,
                &session_for_handler,
                from,
                &forwarder,
                &exit_policy,
                &fwd_reply_tx,
                morph_enabled,
                &mut sphinx_routes,
                &hs_state,
            )
            .await;
            if let Some(dest) = dest_opt {
                // Same as the MSG_SPHINX Forward branch: record the reverse
                // route so MSG_SPHINX_REPLY can be relayed back upstream even
                // when this node processed the forward leg as MSG_RELAY.
                crate::obs::event_route_installed();
                sphinx_routes.insert(
                    dest,
                    ReplyRoute {
                        upstream: from,
                        k_reply: [0u8; 32],
                    },
                );
                circuits.get_mut(&cid).unwrap().downstream = Some(dest);
            } else {
                // W0-1 (D-09): previously logged the circuit identifier together with
                // the inbound peer. Reduced to a category counter — see src/obs.rs.
                obs::event_discard(obs::DiscardReason::Malformed);
            }
            bytes_forwarded.fetch_add(len as u64, Ordering::Relaxed);
            acct_metrics
                .total_bytes_relayed
                .fetch_add(len as u64, Ordering::Relaxed);
            continue;
        }

        // ── MSG_DHT — Kademlia peer discovery ────────────────────────────────
        if msg_type == crate::packet::MSG_DHT {
            dht_node.handle_packet(&buf[1..len], from).await;
            continue;
        }

        // ── MSG_SPHINX ────────────────────────────────────────────────────
        if msg_type == packet::MSG_SPHINX {
            let sphinx_bytes = &buf[1..len];
            let sp = match crate::sphinx::SphinxPacket::deserialize(sphinx_bytes) {
                Some(p) => p,
                None => {
                    crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
                    continue;
                }
            };

            // Process: use our X25519 node key
            let node_sk_bytes: [u8; 32] = node_sk;
            let result = crate::sphinx::process_sphinx_packet(&sp, &node_sk_bytes);

            match result {
                crate::sphinx::SphinxProcessResult::Forward {
                    next_hop,
                    packet: next_sp,
                    k_reply,
                } => {
                    let next_addr: std::net::SocketAddr = match next_hop.parse() {
                        Ok(a) => a,
                        Err(_) => {
                            crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
                            continue;
                        }
                    };
                    // Record reverse route with per-hop k_reply for MSG_SPHINX_REPLY relay.
                    sphinx_routes.insert(
                        next_addr,
                        ReplyRoute {
                            upstream: from,
                            k_reply,
                        },
                    );
                    crate::obs::event_route_installed();
                    let mut out = vec![packet::MSG_SPHINX];
                    out.extend_from_slice(&next_sp.serialize());
                    forward(
                        &socket,
                        &mut mix_queue,
                        &policy,
                        out,
                        next_addr,
                        bind,
                        morph_enabled,
                    )
                    .await;
                    crate::obs::event_forward_relay();
                    node_metrics
                        .relay_cells_forwarded
                        .fetch_add(1, Ordering::Relaxed);
                }
                crate::sphinx::SphinxProcessResult::Exit {
                    payload,
                    k_reply: exit_k_reply,
                } => {
                    // Exit node: unpad the IP packet. Fail closed on bad pad (F-011):
                    // silent discard — do not forward still-padded bytes to IP/exit handling.
                    let Some(ip_pkt) = crate::packet::unpad_cell(&payload) else {
                        continue;
                    };
                    node_metrics
                        .relay_cells_forwarded
                        .fetch_add(1, Ordering::Relaxed);

                    // Build an authenticated MSG_SPHINX_REPLY: [0x08][padded_1024B][mac_32B]
                    let send_reply = |reply: Vec<u8>| {
                        let body = crate::packet::pad_to_cell(&reply);
                        let mac = crate::hs_crypto::compute_reply_mac(&exit_k_reply, &body);
                        let mut out = vec![crate::packet::MSG_SPHINX_REPLY];
                        out.extend_from_slice(&body);
                        out.extend_from_slice(&mac);
                        out
                    };

                    let is_icmp_echo = crate::ip_pkt::is_icmp_echo_request(&ip_pkt);

                    // Always relay reply back to `from` (upstream mix node) so it
                    // travels exit→mix2→mix1→guard→client through sphinx_routes.
                    // Direct STUN-address delivery fails on symmetric NAT (e.g. Jio)
                    // because the reply arrives from a different source IP than the
                    // guard, so the NAT has no mapping for it.  The guard→client leg
                    // always works because the client opened a NAT mapping to the guard.
                    // Always relay reply back to `from` (upstream mix node) — see
                    // comment above for why (NAT mapping asymmetry).
                    let reply_dest = from;

                    if is_icmp_echo {
                        if let Some(reply) = crate::ip_pkt::build_icmp_echo_reply(&ip_pkt) {
                            // Send MSG_SPHINX_REPLY directly to the client's STUN address —
                            // no mix queue, no TLS morphing.  The reply travels node→client
                            // directly; the Jio NAT mapping is already open from outbound traffic.
                            let out = send_reply(reply);
                            let _ = socket.send_to(&out, reply_dest).await;
                            crate::obs::event_exit_forward(crate::obs::ExitTrafficKind::Icmp);
                        }
                    } else if crate::ip_pkt::is_ip_packet(&ip_pkt) {
                        let protocol = crate::ip_pkt::ip_protocol(&ip_pkt);
                        if protocol == 6 || protocol == 17 {
                            let synthetic_cid = reply_dest.port() as u32;
                            let _ = forwarder
                                .forward_packet(
                                    &ip_pkt,
                                    reply_dest,
                                    synthetic_cid,
                                    fwd_reply_tx.clone(),
                                    exit_k_reply,
                                    &exit_policy,
                                )
                                .await;
                            crate::obs::event_exit_forward(if protocol == 6 {
                                crate::obs::ExitTrafficKind::Tcp
                            } else {
                                crate::obs::ExitTrafficKind::Udp
                            });
                        } else {
                            // Other IPv4 (not TCP/UDP/ICMP) — echo back directly
                            let out = send_reply(ip_pkt);
                            let _ = socket.send_to(&out, reply_dest).await;
                            crate::obs::event_exit_forward(crate::obs::ExitTrafficKind::Other);
                        }
                    } else {
                        // Not a parseable IP packet at all — no payload is logged.
                        crate::obs::event_exit_forward(crate::obs::ExitTrafficKind::Other);
                    }
                }
                crate::sphinx::SphinxProcessResult::Invalid => {
                    crate::obs::event_discard(crate::obs::DiscardReason::Auth);
                }
            }
            continue;
        }

        // ── MSG_SPHINX_REPLY ─────────────────────────────────────────────────────
        // Authenticated reply: [0x08][padded_1024B][mac_32B].
        // MAC is verified at the client before TUN injection.
        // Relay just checks length and forwards unchanged toward upstream.
        if msg_type == packet::MSG_SPHINX_REPLY {
            if len < crate::packet::REPLY_MSG_MIN_LEN {
                crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
                continue;
            }
            if let Some(route) = sphinx_routes.get(&from) {
                let out = buf[..len].to_vec();
                let _ = socket.send_to(&out, route.upstream).await;
                crate::obs::event_backward_relay_reply();
            } else {
                crate::obs::event_session_miss(crate::obs::SessionMissKind::SphinxReply);
            }
            continue;
        }

        // MSG_PUNCH / MSG_KEEPALIVE / RELAY_COVER handled at top of loop
        if msg_type == packet::MSG_GOSSIP {
            gossip::handle_gossip(&buf[1..len], from, &peer_store, bind, &gossip_limiter).await;
            continue;
        }
        crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
    }
}

// ---------------------------------------------------------------------------
// Final-audit hot-path logging invariant. Earlier work found and fixed 7
// call sites inside the 'packet: loop (the per-datagram dispatch loop every
// relay runs) that logged the sender's socket address, a circuit ID, or a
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
        let block = extract_balanced_block(src, "'packet: loop {");
        let calls = extract_log_call_args(block);
        assert!(
            calls.len() > 10,
            "sanity check: expected the packet loop to still contain a \
             double-digit number of legitimate (non-forbidden) log calls; \
             got {} — the extraction logic may be broken",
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
mod tests {
    use super::proxy_bind_addr;

    #[test]
    fn proxy_bind_addr_loopback() {
        // Case 1: loopback bind → loopback proxy address
        let addr = proxy_bind_addr("127.0.0.1:9000", 10000);
        assert_eq!(addr, "127.0.0.1:10000");
        assert!(!addr.starts_with("0.0.0.0"));
    }

    #[test]
    fn proxy_bind_addr_private_ip() {
        // Case 2: private IP bind → same IP in proxy address
        let addr = proxy_bind_addr("10.7.0.1:9000", 10000);
        assert_eq!(addr, "10.7.0.1:10000");
        assert!(!addr.starts_with("0.0.0.0"));
    }

    #[test]
    fn proxy_bind_addr_never_wildcard() {
        // Case 3: for any valid bind address, proxy never binds 0.0.0.0
        let cases = &[
            "127.0.0.1:9000",
            "10.7.0.1:9050",
            "192.168.1.1:9004",
            "203.0.113.1:9100",
        ];
        for bind in cases {
            let addr = proxy_bind_addr(bind, 10000);
            assert!(
                !addr.starts_with("0.0.0.0"),
                "wildcard leaked for bind={}: got {}",
                bind,
                addr
            );
        }
    }

    #[test]
    fn proxy_bind_addr_port_is_base_plus_offset() {
        let addr = proxy_bind_addr("10.7.0.1:9050", 10050);
        assert_eq!(addr, "10.7.0.1:10050");
    }

    #[test]
    fn proxy_bind_addr_fallback_is_loopback_not_wildcard() {
        // Malformed bind string must fall back to 127.0.0.1, not 0.0.0.0
        let addr = proxy_bind_addr("not-a-valid-addr", 10000);
        assert_eq!(addr, "127.0.0.1:10000");
        assert!(!addr.starts_with("0.0.0.0"));
    }
}

// =====================================================================
// ADR 0027 — Task D §212/§213: live-wire fail-closed, replay, retry, and
// restart tests for `bprime_handle_increment_close`, the Guard's one entry
// point for `BPRIME_INCREMENT_CLOSE`.
//
// Deliberately not unit tests of the underlying B′ primitives (already
// exhaustive in `payments_bprime::tests` / `bprime_bridge/tests.rs`) and
// not a mock of this function's own decisions: every test here drives real
// `tokio::net::UdpSocket`s over loopback, real `WireCell` bytes, real
// `ClientBridge`/`GuardBridge` production logic, and this exact,
// unmodified `bprime_handle_increment_close` — the same function a live
// relay's packet loop calls. Only the V3 handshake itself is stood in for
// (a hand-built `V3RelaySession` with a fixed symmetric key), since a
// completed handshake is exhaustively covered elsewhere
// (`handshake_engine.rs`) and re-deriving one per test here would add
// nothing but noise. This is the same "found via a real live-wire test,
// not a synthetic direct call" standard that caught the `GuardSetMember`
// identity-key bug this session's first fix addressed.
#[cfg(all(test, feature = "payments_bprime"))]
mod bprime_wire_tests {
    use super::bprime_handle_increment_close;
    use crate::bprime_bridge::{ClientBridge, GuardBridge};
    use crate::circuit::V3RelaySession;
    use crate::handshake_codec::CELL_PAYLOAD_LEN;
    use crate::node_install::{
        generate_identity, load_node_identity_for_bprime_from, LoadedNodeIdentity, NodeConfig,
        NodeRole,
    };
    use crate::payments_bprime::config::BPrimeConfig;
    use crate::payments_bprime::denomination::Denomination;
    use crate::payments_bprime::guard_binding::{binding_message, ClientCredentialId, GuardId};
    use crate::payments_bprime::identity::DualKeyPair;
    use crate::payments_bprime::version::ProtocolVersion;
    use crate::replay::{BoundedSequenceReplaySet, SlidingReplayWindow};
    use crate::wire_cell::{
        compute_header_mac, decode_bprime_increment_ack_payload,
        encode_bprime_increment_close_cells, BPrimeAckStatus, BPrimeIncrementCloseFields, WireCell,
        CELL_TOTAL_LEN,
    };
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use tokio::net::UdpSocket;

    fn temp_dir(label: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "node_loop_bprime_wire_test_{label}_{}_{nanos}",
            std::process::id()
        ))
    }

    fn build_guard_identity(label: &str) -> LoadedNodeIdentity {
        let dir = temp_dir(label);
        std::fs::create_dir_all(&dir).unwrap();
        let identity = generate_identity(NodeRole::Guard, "127.0.0.1:19999".to_string());
        let cfg = NodeConfig {
            identity,
            admission_token: None,
            dir_url: String::new(),
            log_level: "info".to_string(),
        };
        std::fs::write(dir.join("node.toml"), toml::to_string_pretty(&cfg).unwrap()).unwrap();
        load_node_identity_for_bprime_from(&dir).expect("real dual-sign identity must load")
    }

    /// Fast-closing dev config — a 2-cell byte threshold (mirrors
    /// `bprime_bridge/tests.rs`'s own `bprime_dev_config_2_cell_close`) so
    /// tests don't need hundreds of `observe_forward_cell` calls to reach
    /// P2 closure, with a caller-chosen `optimistic_window_k`.
    fn small_config(k: u32) -> BPrimeConfig {
        let mut config = BPrimeConfig::dev_test_enabled();
        config.increment_thresholds.byte_cap = 2 * CELL_PAYLOAD_LEN as u64;
        config.increment_thresholds.time_cap = Duration::from_secs(3600);
        config.optimistic_window_k = k;
        config
    }

    fn make_session(
        hdr: [u8; 32],
        cid: [u8; 8],
        hop_index: u8,
        upstream: SocketAddr,
    ) -> V3RelaySession {
        let keys = crate::handshake_engine::V3SessionKeys {
            fwd: [1u8; 32],
            bwd: [2u8; 32],
            hdr,
            replay: [4u8; 32],
            keepalive: [5u8; 32],
            e2e: [6u8; 32],
            pad: [7u8; 32],
            r#loop: [8u8; 32],
            ratchet: [9u8; 32],
            ms: [0u8; 64],
            th: [0u8; 32],
            hop_index: 0,
            epoch: 0,
        };
        V3RelaySession {
            key_cell: crate::circuit::new_key_cell(Arc::new(keys.clone())),
            prev_epoch: None,
            keys: Arc::new(keys),
            hop_index,
            cid,
            upstream,
            downstream: None,
            downstream_cid: None,
            downstream_k_hdr: None,
            replay: SlidingReplayWindow::new(),
            bwd_replay: SlidingReplayWindow::new(),
            extended_bwd_replay: BoundedSequenceReplaySet::new(
                crate::circuit::EXTENDED_REPLAY_CAPACITY,
            ),
            created_at: Instant::now(),
            last_active: Instant::now(),
            bwd_sequence: Arc::new(AtomicU64::new(1)),
            last_backward_sent: None,
        }
    }

    /// Real two-socket, real-crypto test harness. `guard_socket` is the
    /// exact `Arc<UdpSocket>` `bprime_handle_increment_close` sends `ACK`s
    /// through; `client_socket` is `sess.upstream`'s real bound address —
    /// an ACK genuinely travels over loopback UDP, not an in-process call.
    struct Harness {
        guard_socket: Arc<UdpSocket>,
        client_socket: UdpSocket,
        v3_relay_sessions: HashMap<[u8; 8], V3RelaySession>,
        reassembly: crate::wire_cell::FragmentReassembler<[u8; 8]>,
        credential_by_cid: HashMap<[u8; 8], ClientCredentialId>,
        guard_bprime: Option<(GuardBridge, LoadedNodeIdentity)>,
        cid: [u8; 8],
        hdr_key: [u8; 32],
        fwd_seq: u64,
    }

    impl Harness {
        async fn new(label: &str, k: u32) -> (Self, GuardId) {
            let guard_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let identity = build_guard_identity(label);
            let guard_id = GuardId(identity.dual_public_key());
            let guard_dir = temp_dir(&format!("{label}_guard"));
            let treasury_dir = temp_dir(&format!("{label}_treasury"));
            let intent_dir = temp_dir(&format!("{label}_intent"));
            let bridge = GuardBridge::boot_in(
                &guard_dir,
                &treasury_dir,
                &intent_dir,
                small_config(k),
                guard_id.clone(),
            )
            .expect("GuardBridge::boot_in must succeed against a fresh temp dir");
            let hdr_key = [0x42u8; 32];
            let cid = [0xAAu8; 8];
            let client_addr = client_socket.local_addr().unwrap();
            let mut v3_relay_sessions = HashMap::new();
            v3_relay_sessions.insert(cid, make_session(hdr_key, cid, 0, client_addr));
            let harness = Self {
                guard_socket,
                client_socket,
                v3_relay_sessions,
                reassembly: crate::wire_cell::FragmentReassembler::default(),
                credential_by_cid: HashMap::new(),
                guard_bprime: Some((bridge, identity)),
                cid,
                hdr_key,
                fwd_seq: 1,
            };
            (harness, guard_id)
        }

        fn guard_addr(&self) -> SocketAddr {
            self.guard_socket.local_addr().unwrap()
        }

        /// Finishes one raw CLOSE cell (sets `cid`/`sequence`/`header_mac`
        /// exactly as `daemon.rs`'s own forward-cell send path does), sends
        /// it over real UDP, then immediately drives the real Guard-side
        /// dispatch function on whatever the guard socket receives —
        /// mirroring one iteration of the real relay packet loop.
        async fn send_and_dispatch(&mut self, raw: &[u8; CELL_TOTAL_LEN], cid: [u8; 8]) {
            let mut c = WireCell::parse(raw).unwrap();
            c.routing.cid = cid;
            c.routing.sequence = self.fwd_seq;
            self.fwd_seq += 1;
            c.transport.header_mac = compute_header_mac(&self.hdr_key, &c.transport, &c.routing);
            let bytes = c.serialize();
            self.client_socket
                .send_to(&bytes, self.guard_addr())
                .await
                .unwrap();

            let mut buf = [0u8; CELL_TOTAL_LEN];
            let (n, _from) = self.guard_socket.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, CELL_TOTAL_LEN);
            let cell = WireCell::parse(&buf).unwrap();
            bprime_handle_increment_close(
                &cell,
                &buf,
                &mut self.v3_relay_sessions,
                &mut self.reassembly,
                &mut self.credential_by_cid,
                &mut self.guard_bprime,
                &self.guard_socket,
                "test",
            )
            .await;
        }

        /// Resends the exact same already-finished cell bytes verbatim
        /// (same `cid`/`sequence`/`header_mac`/payload) — a transport-level
        /// duplicate, not a fresh client retry — and drives dispatch once.
        async fn resend_verbatim_and_dispatch(&mut self, bytes: &[u8; CELL_TOTAL_LEN]) {
            self.client_socket
                .send_to(bytes, self.guard_addr())
                .await
                .unwrap();
            let mut buf = [0u8; CELL_TOTAL_LEN];
            let (n, _from) = self.guard_socket.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, CELL_TOTAL_LEN);
            let cell = WireCell::parse(&buf).unwrap();
            bprime_handle_increment_close(
                &cell,
                &buf,
                &mut self.v3_relay_sessions,
                &mut self.reassembly,
                &mut self.credential_by_cid,
                &mut self.guard_bprime,
                &self.guard_socket,
                "test",
            )
            .await;
        }

        /// Finishes and sends every cell of a full CLOSE (fragment set),
        /// dispatching each one, and returns whatever ACK (if any) arrives
        /// within a short bound — a structurally complete CLOSE always
        /// produces exactly one ACK per §6/§7; an incomplete or discarded
        /// one produces none, and this must never hang the test waiting for
        /// something that fail-closed design guarantees never arrives.
        async fn deliver(
            &mut self,
            cells: &[[u8; CELL_TOTAL_LEN]],
            cid: [u8; 8],
        ) -> Option<([u8; 16], u64, BPrimeAckStatus)> {
            for raw in cells {
                self.send_and_dispatch(raw, cid).await;
            }
            self.try_recv_ack().await
        }

        async fn try_recv_ack(&self) -> Option<([u8; 16], u64, BPrimeAckStatus)> {
            let mut buf = [0u8; CELL_TOTAL_LEN];
            match tokio::time::timeout(
                Duration::from_millis(300),
                self.client_socket.recv_from(&mut buf),
            )
            .await
            {
                Ok(Ok((n, _from))) => {
                    assert_eq!(n, CELL_TOTAL_LEN);
                    let cell = WireCell::parse(&buf).unwrap();
                    let (nonce, epoch_id, status) =
                        decode_bprime_increment_ack_payload(&cell.payload).unwrap();
                    Some((nonce, epoch_id, status))
                }
                _ => None,
            }
        }
    }

    fn client_bridge(dir_label: &str, guard: &GuardId, k: u32) -> ClientBridge {
        let dir = temp_dir(dir_label);
        let credential = ClientCredentialId(DualKeyPair::generate_dev_test_only().public);
        ClientBridge::establish_in(
            dir,
            &small_config(k),
            credential,
            crate::privacy::PrivacyLevel::L1Direct,
            &[guard.clone()],
        )
        .expect("ClientBridge::establish_in must succeed against a fresh temp dir")
    }

    /// Drives `bridge.observe_forward_cell` until the P2 threshold fires
    /// (2 calls, given `small_config`'s 2-cell byte cap), returning the
    /// resulting CLOSE cells.
    fn close_via_threshold(
        bridge: &mut ClientBridge,
        guard: &GuardId,
    ) -> Vec<[u8; CELL_TOTAL_LEN]> {
        assert!(bridge.observe_forward_cell(guard).is_none());
        bridge
            .observe_forward_cell(guard)
            .expect("2nd cell must close")
    }

    // =================================================================
    // §212 — negative / fail-closed tests (12)
    // =================================================================

    // N1: B′ disabled on the Guard (guard_bprime = None) — real CLOSE
    // bytes arrive, must produce no ACK and no panic.
    #[tokio::test]
    async fn n1_disabled_guard_never_acks() {
        let (mut h, guard) = Harness::new("n1", 3).await;
        h.guard_bprime = None;
        let mut client = client_bridge("n1_client", &guard, 3);
        client.set_stream_cid(&guard, h.cid);
        let cells = close_via_threshold(&mut client, &guard);
        let ack = h.deliver(&cells, h.cid).await;
        assert!(ack.is_none(), "a disabled Guard must never ACK a CLOSE");
    }

    // N2: unknown circuit id — no v3_relay_sessions entry for this cid.
    #[tokio::test]
    async fn n2_unknown_cid_never_acks() {
        let (mut h, guard) = Harness::new("n2", 3).await;
        let mut client = client_bridge("n2_client", &guard, 3);
        let stray_cid = [0xBBu8; 8];
        client.set_stream_cid(&guard, stray_cid);
        let cells = close_via_threshold(&mut client, &guard);
        // Deliver against a cid this harness never registered a session for.
        let ack = h.deliver(&cells, stray_cid).await;
        assert!(ack.is_none(), "a CLOSE for an unknown cid must never ACK");
    }

    // N3: non-Guard hop (hop_index != 0) — must never process or ACK, per
    // ADR 0027 §15 invariant 3 (also statically checked by
    // `bprime_bridge::tests::test_bprime_23_close_dispatch_never_forwards`).
    #[tokio::test]
    async fn n3_non_guard_hop_never_acks() {
        let (mut h, guard) = Harness::new("n3", 3).await;
        h.v3_relay_sessions.insert(
            h.cid,
            make_session(h.hdr_key, h.cid, 1, h.client_socket.local_addr().unwrap()),
        );
        let mut client = client_bridge("n3_client", &guard, 3);
        client.set_stream_cid(&guard, h.cid);
        let cells = close_via_threshold(&mut client, &guard);
        let ack = h.deliver(&cells, h.cid).await;
        assert!(ack.is_none(), "a non-Guard hop must never ACK a CLOSE");
    }

    // N4: corrupted header_mac — transport-layer authentication must
    // reject before any B′ logic runs.
    #[tokio::test]
    async fn n4_bad_header_mac_never_acks() {
        let (mut h, guard) = Harness::new("n4", 3).await;
        let mut client = client_bridge("n4_client", &guard, 3);
        client.set_stream_cid(&guard, h.cid);
        let cells = close_via_threshold(&mut client, &guard);
        for raw in &cells {
            let mut c = WireCell::parse(raw).unwrap();
            c.routing.cid = h.cid;
            c.routing.sequence = h.fwd_seq;
            h.fwd_seq += 1;
            c.transport.header_mac = compute_header_mac(&h.hdr_key, &c.transport, &c.routing);
            c.transport.header_mac[0] ^= 0xFF; // corrupt after computing correctly
            let bytes = c.serialize();
            h.client_socket
                .send_to(&bytes, h.guard_addr())
                .await
                .unwrap();
            let mut buf = [0u8; CELL_TOTAL_LEN];
            let (n, _) = h.guard_socket.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, CELL_TOTAL_LEN);
            let cell = WireCell::parse(&buf).unwrap();
            bprime_handle_increment_close(
                &cell,
                &buf,
                &mut h.v3_relay_sessions,
                &mut h.reassembly,
                &mut h.credential_by_cid,
                &mut h.guard_bprime,
                &h.guard_socket,
                "test",
            )
            .await;
        }
        assert!(
            h.try_recv_ack().await.is_none(),
            "a corrupted header_mac must never ACK"
        );
    }

    // N5: malformed, non-fragmented CLOSE payload (garbage bytes) — decode
    // must fail closed (§6 silence), never panic.
    #[tokio::test]
    async fn n5_malformed_single_cell_never_acks() {
        let (mut h, _guard) = Harness::new("n5", 3).await;
        let mut payload = [0u8; CELL_PAYLOAD_LEN];
        payload.copy_from_slice(&[0xEE; CELL_PAYLOAD_LEN]);
        let transport = crate::wire_cell::TransportHeader {
            version: crate::wire_cell::PROTOCOL_VERSION,
            packet_type: crate::wire_cell::WirePacketType::BPrimeIncrementClose,
            flags: 0,
            reserved: 0,
            header_mac: [0u8; crate::wire_cell::HEADER_MAC_LEN],
        };
        let routing = crate::wire_cell::RoutingHeader {
            cid: h.cid,
            sequence: h.fwd_seq,
            epoch: 0,
            reserved: [0u8; 6],
        };
        h.fwd_seq += 1;
        let mut cell = WireCell {
            transport,
            routing,
            payload,
        };
        cell.transport.header_mac = compute_header_mac(&h.hdr_key, &cell.transport, &cell.routing);
        let raw = cell.serialize();
        h.client_socket.send_to(&raw, h.guard_addr()).await.unwrap();
        let mut buf = [0u8; CELL_TOTAL_LEN];
        let (n, _) = h.guard_socket.recv_from(&mut buf).await.unwrap();
        assert_eq!(n, CELL_TOTAL_LEN);
        let parsed = WireCell::parse(&buf).unwrap();
        bprime_handle_increment_close(
            &parsed,
            &buf,
            &mut h.v3_relay_sessions,
            &mut h.reassembly,
            &mut h.credential_by_cid,
            &mut h.guard_bprime,
            &h.guard_socket,
            "test",
        )
        .await;
        assert!(
            h.try_recv_ack().await.is_none(),
            "garbage CLOSE payload must never ACK, and must not panic"
        );
    }

    // N6: incomplete fragment set — only the first of a 2-fragment CLOSE
    // arrives. Must wait silently, never ACK on partial data.
    #[tokio::test]
    async fn n6_incomplete_fragment_set_never_acks() {
        let (mut h, guard) = Harness::new("n6", 3).await;
        let mut client = client_bridge("n6_client", &guard, 3);
        client.set_stream_cid(&guard, h.cid);
        assert!(client.observe_forward_cell(&guard).is_none());
        let cells = client
            .observe_forward_cell(&guard)
            .expect("2nd cell closes");
        assert!(cells.len() >= 2, "2-cell config must actually fragment");
        h.send_and_dispatch(&cells[0], h.cid).await;
        assert!(
            h.try_recv_ack().await.is_none(),
            "one of two fragments must never produce an ACK"
        );
    }

    // N7: first-ever CLOSE with credential_present=0 and nothing cached —
    // must be treated as an invalid signature (fails closed with an ACK,
    // not silently accepted, and not a panic).
    #[tokio::test]
    async fn n7_missing_credential_rejected() {
        let (mut h, _guard) = Harness::new("n7", 3).await;
        let identity = &h.guard_bprime.as_ref().unwrap().1;
        let guard_id = GuardId(identity.dual_public_key());
        let signer = DualKeyPair::generate_dev_test_only();
        let value = Denomination::DEV_TEST_ONLY;
        let version = ProtocolVersion::DEV_TEST_V1;
        let nonce = [0x11u8; 16];
        let declared = ClientCredentialId(signer.public.clone());
        let msg = binding_message(version, &guard_id, &declared, value, 7, &nonce);
        let sig = signer.sign(&msg);
        let fields = BPrimeIncrementCloseFields {
            credential: None, // omitted on a first-ever CLOSE
            nonce,
            epoch_id: 7,
            version: version.0,
            client_sig: (sig.ml_dsa65, sig.ed25519),
        };
        let cells = encode_bprime_increment_close_cells(&fields, 0).unwrap();
        let ack = h.deliver(&cells, h.cid).await;
        let (_, _, status) =
            ack.expect("a structurally complete CLOSE always gets exactly one ACK");
        assert_eq!(status, BPrimeAckStatus::RejectedSignatureInvalid);
    }

    // N8: legitimate CLOSE with a bit-flipped signature — must be rejected,
    // never accepted, never panics on malformed-but-well-typed crypto input.
    #[tokio::test]
    async fn n8_tampered_signature_rejected() {
        let (mut h, guard) = Harness::new("n8", 3).await;
        let mut client = client_bridge("n8_client", &guard, 3);
        client.set_stream_cid(&guard, h.cid);
        let cells = close_via_threshold(&mut client, &guard);
        let mut fields = crate::wire_cell::decode_bprime_increment_close_cells(&cells).unwrap();
        fields.client_sig.1[0] ^= 0xFF;
        let tampered = encode_bprime_increment_close_cells(&fields, 1).unwrap();
        let ack = h.deliver(&tampered, h.cid).await;
        let (_, _, status) =
            ack.expect("a structurally complete CLOSE always gets exactly one ACK");
        assert_eq!(status, BPrimeAckStatus::RejectedSignatureInvalid);
    }

    // N9: a CLOSE that declares one credential's pubkey but is signed by a
    // completely different keypair — must be rejected as an invalid
    // signature (never accepted under someone else's declared identity).
    #[tokio::test]
    async fn n9_mismatched_credential_and_signer_rejected() {
        let (mut h, _guard) = Harness::new("n9", 3).await;
        let identity = &h.guard_bprime.as_ref().unwrap().1;
        let guard_id = GuardId(identity.dual_public_key());
        let declared_kp = DualKeyPair::generate_dev_test_only();
        let actual_signer = DualKeyPair::generate_dev_test_only();
        assert_ne!(declared_kp.public, actual_signer.public);
        let value = Denomination::DEV_TEST_ONLY;
        let version = ProtocolVersion::DEV_TEST_V1;
        let nonce = [0x22u8; 16];
        let declared_cred = ClientCredentialId(declared_kp.public.clone());
        let msg = binding_message(version, &guard_id, &declared_cred, value, 9, &nonce);
        let sig = actual_signer.sign(&msg); // signed by the WRONG key
        let fields = BPrimeIncrementCloseFields {
            credential: Some((
                declared_kp.public.ml_dsa65.clone(),
                declared_kp.public.ed25519,
            )),
            nonce,
            epoch_id: 9,
            version: version.0,
            client_sig: (sig.ml_dsa65, sig.ed25519),
        };
        let cells = encode_bprime_increment_close_cells(&fields, 0).unwrap();
        let ack = h.deliver(&cells, h.cid).await;
        let (_, _, status) =
            ack.expect("a structurally complete CLOSE always gets exactly one ACK");
        assert_eq!(status, BPrimeAckStatus::RejectedSignatureInvalid);
    }

    // N10: duplicate nullifier — an already-accepted increment resent
    // byte-identical must be rejected as a duplicate, never double-credited.
    #[tokio::test]
    async fn n10_duplicate_nullifier_rejected_without_double_credit() {
        let (mut h, guard) = Harness::new("n10", 3).await;
        let mut client = client_bridge("n10_client", &guard, 3);
        client.set_stream_cid(&guard, h.cid);
        let cells = close_via_threshold(&mut client, &guard);
        let (_, _, first_status) = h.deliver(&cells, h.cid).await.unwrap();
        assert_eq!(first_status, BPrimeAckStatus::Accepted);
        let pending_after_first = h.guard_bprime.as_ref().unwrap().0.pending_count();

        let (_, _, second_status) = h.deliver(&cells, h.cid).await.unwrap();
        assert_eq!(second_status, BPrimeAckStatus::RejectedDuplicateNullifier);
        assert_eq!(
            h.guard_bprime.as_ref().unwrap().0.pending_count(),
            pending_after_first,
            "a duplicate resend must never create a second pending increment"
        );
    }

    // N11: optimistic window (K) exhausted — a second distinct increment
    // beyond K=1 must be rejected, not silently accepted past the cap.
    #[tokio::test]
    async fn n11_optimistic_window_exhausted_rejected() {
        let (mut h, guard) = Harness::new("n11", 1).await;
        let mut client = client_bridge("n11_client", &guard, 1);
        client.set_stream_cid(&guard, h.cid);

        let first = close_via_threshold(&mut client, &guard);
        let (nonce1, _, status1) = h.deliver(&first, h.cid).await.unwrap();
        assert_eq!(status1, BPrimeAckStatus::Accepted);
        assert!(client.on_ack_received(&guard, nonce1));

        let second = close_via_threshold(&mut client, &guard);
        let (_, _, status2) = h.deliver(&second, h.cid).await.unwrap();
        assert_eq!(status2, BPrimeAckStatus::RejectedOptimisticWindowExhausted);
    }

    // N12: malformed fragment header (frag_count=0 is structurally invalid
    // per `FragHeader::parse`) inside a cell claiming FLAG_FRAGMENT — must
    // fail closed, never panic.
    #[tokio::test]
    async fn n12_malformed_fragment_header_never_acks() {
        let (mut h, _guard) = Harness::new("n12", 3).await;
        let mut payload = [0u8; CELL_PAYLOAD_LEN];
        // frag_id=1, frag_index=0, frag_count=0 (invalid), total_len=0
        payload[0..4].copy_from_slice(&1u32.to_be_bytes());
        payload[4..6].copy_from_slice(&0u16.to_be_bytes());
        payload[6..8].copy_from_slice(&0u16.to_be_bytes());
        payload[8..12].copy_from_slice(&0u32.to_be_bytes());
        let transport = crate::wire_cell::TransportHeader {
            version: crate::wire_cell::PROTOCOL_VERSION,
            packet_type: crate::wire_cell::WirePacketType::BPrimeIncrementClose,
            flags: crate::wire_cell::FLAG_FRAGMENT,
            reserved: 0,
            header_mac: [0u8; crate::wire_cell::HEADER_MAC_LEN],
        };
        let routing = crate::wire_cell::RoutingHeader {
            cid: h.cid,
            sequence: h.fwd_seq,
            epoch: 0,
            reserved: [0u8; 6],
        };
        h.fwd_seq += 1;
        let mut cell = WireCell {
            transport,
            routing,
            payload,
        };
        cell.transport.header_mac = compute_header_mac(&h.hdr_key, &cell.transport, &cell.routing);
        let raw = cell.serialize();
        h.client_socket.send_to(&raw, h.guard_addr()).await.unwrap();
        let mut buf = [0u8; CELL_TOTAL_LEN];
        let (n, _) = h.guard_socket.recv_from(&mut buf).await.unwrap();
        assert_eq!(n, CELL_TOTAL_LEN);
        let parsed = WireCell::parse(&buf).unwrap();
        bprime_handle_increment_close(
            &parsed,
            &buf,
            &mut h.v3_relay_sessions,
            &mut h.reassembly,
            &mut h.credential_by_cid,
            &mut h.guard_bprime,
            &h.guard_socket,
            "test",
        )
        .await;
        assert!(
            h.try_recv_ack().await.is_none(),
            "an invalid FragHeader must never ACK, and must not panic"
        );
    }

    // =================================================================
    // §213 — replay / retry / restart tests (5)
    // =================================================================

    // R1: transport-level replay — an exact duplicate of fragment 0 (same
    // cid/sequence/header_mac/payload) arrives mid-reassembly. Must be
    // absorbed harmlessly by the sliding replay window without corrupting
    // reassembly state; the real close still completes with exactly one
    // ACK once fragment 1 legitimately arrives.
    #[tokio::test]
    async fn r1_transport_replay_absorbed_close_still_completes_once() {
        let (mut h, guard) = Harness::new("r1", 3).await;
        let mut client = client_bridge("r1_client", &guard, 3);
        client.set_stream_cid(&guard, h.cid);
        assert!(client.observe_forward_cell(&guard).is_none());
        let cells = client
            .observe_forward_cell(&guard)
            .expect("2nd cell closes");
        assert!(cells.len() >= 2);

        // Finish + send fragment 0, capture its exact bytes for a verbatim
        // replay, then dispatch it once (real, expected delivery).
        let mut c0 = WireCell::parse(&cells[0]).unwrap();
        c0.routing.cid = h.cid;
        c0.routing.sequence = h.fwd_seq;
        h.fwd_seq += 1;
        c0.transport.header_mac = compute_header_mac(&h.hdr_key, &c0.transport, &c0.routing);
        let bytes0 = c0.serialize();
        h.client_socket
            .send_to(&bytes0, h.guard_addr())
            .await
            .unwrap();
        let mut buf = [0u8; CELL_TOTAL_LEN];
        h.guard_socket.recv_from(&mut buf).await.unwrap();
        let parsed0 = WireCell::parse(&buf).unwrap();
        bprime_handle_increment_close(
            &parsed0,
            &buf,
            &mut h.v3_relay_sessions,
            &mut h.reassembly,
            &mut h.credential_by_cid,
            &mut h.guard_bprime,
            &h.guard_socket,
            "test",
        )
        .await;

        // Replay the exact same fragment-0 bytes (same sequence number) —
        // must be dropped by the replay window, not re-pushed into
        // reassembly.
        h.resend_verbatim_and_dispatch(&bytes0).await;
        assert!(
            h.try_recv_ack().await.is_none(),
            "a replayed fragment alone must never produce an ACK"
        );

        // Now send the remaining fragments for real — the close must
        // complete cleanly, exactly once.
        for raw in &cells[1..] {
            h.send_and_dispatch(raw, h.cid).await;
        }
        let (_, _, status) = h
            .try_recv_ack()
            .await
            .expect("the real fragment set must still close, despite the earlier replay");
        assert_eq!(status, BPrimeAckStatus::Accepted);
    }

    // R2: ACK-loss-equivalent retry — `retry_due_closes` resends the exact
    // same nonce/signature (never re-signed) as a fresh transport-level
    // send after the Guard already accepted it. Per ADR 0027 §9 this must
    // be treated as a successful, terminal duplicate — not an error, and
    // not a double credit.
    #[tokio::test]
    async fn r2_ack_loss_retry_is_terminal_duplicate() {
        let (mut h, guard) = Harness::new("r2", 3).await;
        let mut client = client_bridge("r2_client", &guard, 3);
        client.set_stream_cid(&guard, h.cid);
        let cells = close_via_threshold(&mut client, &guard);
        let (_, _, status) = h.deliver(&cells, h.cid).await.unwrap();
        assert_eq!(status, BPrimeAckStatus::Accepted);
        // Simulate "client never saw the ACK" — do not call on_ack_received.
        // The client's own retry logic resends the byte-identical cells.
        let due = client.retry_due_closes(Duration::from_secs(0));
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].1, cells, "retry must resend byte-identical cells");
        let (_, _, retry_status) = h.deliver(&due[0].1, h.cid).await.unwrap();
        assert_eq!(
            retry_status,
            BPrimeAckStatus::RejectedDuplicateNullifier,
            "ADR 0027 §9: a retry that lands on an already-accepted record is a terminal duplicate"
        );
    }

    // R3: Guard restart — fresh in-memory maps (the real per-cid credential
    // cache is transient, never persisted) plus a `GuardBridge` re-booted
    // from the SAME durable directories. A CLOSE that omits its credential
    // (because the client still believes it was confirmed pre-restart)
    // must NOT be silently accepted — it fails closed exactly like a
    // never-before-seen circuit, per ADR 0027 §10's "Guard restart" row.
    #[tokio::test]
    async fn r3_guard_restart_does_not_silently_accept_stale_trust() {
        let (mut h, guard) = Harness::new("r3", 3).await;
        let mut client = client_bridge("r3_client", &guard, 3);
        client.set_stream_cid(&guard, h.cid);
        let first_cells = close_via_threshold(&mut client, &guard);
        let (nonce1, _, status1) = h.deliver(&first_cells, h.cid).await.unwrap();
        assert_eq!(status1, BPrimeAckStatus::Accepted);
        assert!(client.on_ack_received(&guard, nonce1)); // client now believes credential is confirmed

        // "Restart" the Guard process: the relay's own long-term identity
        // survives a restart unchanged (it's read from disk, not
        // regenerated), so reuse the exact same `LoadedNodeIdentity` —
        // only the in-memory maps and the `GuardBridge` itself are rebuilt.
        let (_, identity) = h.guard_bprime.take().unwrap();
        let guard_dir = temp_dir("r3_restart_guard");
        let treasury_dir = temp_dir("r3_restart_treasury");
        let intent_dir = temp_dir("r3_restart_intent");
        // Independent fresh durable dirs (a real restart keeps the SAME
        // dirs; this test only needs to prove the in-memory-map wipe is
        // what matters, so a fresh GuardBridge boot with the identical
        // identity stands in for "same Guard, memory wiped").
        let restarted_bridge = GuardBridge::boot_in(
            &guard_dir,
            &treasury_dir,
            &intent_dir,
            small_config(3),
            guard.clone(),
        )
        .unwrap();
        h.guard_bprime = Some((restarted_bridge, identity));
        h.reassembly = crate::wire_cell::FragmentReassembler::default();
        h.credential_by_cid.clear(); // the transient per-cid credential cache is wiped

        // Client, still believing it's confirmed, sends the next CLOSE
        // omitting the credential.
        let second_cells = close_via_threshold(&mut client, &guard);
        let decoded = crate::wire_cell::decode_bprime_increment_close_cells(&second_cells).unwrap();
        assert!(
            decoded.credential.is_none(),
            "client believes this Guard already confirmed its credential"
        );
        let ack = h.deliver(&second_cells, h.cid).await;
        let (_, _, status2) =
            ack.expect("a structurally complete CLOSE always gets exactly one ACK");
        assert_eq!(
            status2,
            BPrimeAckStatus::RejectedSignatureInvalid,
            "post-restart, a credential-omitting CLOSE must fail closed, never silently succeed"
        );
    }

    // R4: client reconnect / circuit rebuild — a new cid, same
    // deterministically-derived per-Guard credential (ADR 0027 §4), always
    // re-announced on the new circuit and accepted as a fresh first-use
    // increment (not confused with — or blocked by — the old circuit's
    // state).
    #[tokio::test]
    async fn r4_circuit_rebuild_reannounces_and_is_accepted_fresh() {
        let (mut h, guard) = Harness::new("r4", 3).await;
        let mut client = client_bridge("r4_client", &guard, 3);
        client.set_stream_cid(&guard, h.cid);
        let first_cells = close_via_threshold(&mut client, &guard);
        let first_fields =
            crate::wire_cell::decode_bprime_increment_close_cells(&first_cells).unwrap();
        let (nonce1, _, status1) = h.deliver(&first_cells, h.cid).await.unwrap();
        assert_eq!(status1, BPrimeAckStatus::Accepted);
        assert!(client.on_ack_received(&guard, nonce1));

        // Circuit rebuild: new cid, new V3RelaySession, client-side rebuild
        // hook called exactly as `daemon.rs`'s health monitor would.
        let new_cid = [0xCCu8; 8];
        client.on_circuit_rebuilt(guard.clone(), new_cid);
        h.v3_relay_sessions.insert(
            new_cid,
            make_session(h.hdr_key, new_cid, 0, h.client_socket.local_addr().unwrap()),
        );

        let second_cells = close_via_threshold(&mut client, &guard);
        let second_fields =
            crate::wire_cell::decode_bprime_increment_close_cells(&second_cells).unwrap();
        assert!(
            second_fields.credential.is_some(),
            "a rebuilt circuit must re-announce the credential (new cid ⇒ new Guard-side cache entry)"
        );
        assert_eq!(
            second_fields.credential.as_ref().unwrap(),
            first_fields.credential.as_ref().unwrap(),
            "ADR 0027 §4: same root + same Guard ⇒ identical derived credential"
        );
        assert_ne!(second_fields.nonce, first_fields.nonce);

        let (_, _, status2) = h.deliver(&second_cells, new_cid).await.unwrap();
        assert_eq!(
            status2,
            BPrimeAckStatus::Accepted,
            "the rebuilt circuit's first CLOSE must be accepted as a genuine fresh increment"
        );
    }

    // R5: post-restart recovery — after R3 proved a credential-omitting
    // CLOSE fails closed post-restart, a CLOSE that DOES re-announce the
    // credential on the same post-restart Guard state must succeed. This
    // proves restart is recoverable, not a permanent stuck-rejecting state.
    #[tokio::test]
    async fn r5_post_restart_reannouncement_recovers() {
        let (mut h, _guard) = Harness::new("r5", 3).await;
        let identity = &h.guard_bprime.as_ref().unwrap().1;
        let guard_id = GuardId(identity.dual_public_key());
        let signer = DualKeyPair::generate_dev_test_only();
        let value = Denomination::DEV_TEST_ONLY;
        let version = ProtocolVersion::DEV_TEST_V1;
        let nonce = [0x33u8; 16];
        let declared = ClientCredentialId(signer.public.clone());
        let msg = binding_message(version, &guard_id, &declared, value, 42, &nonce);
        let sig = signer.sign(&msg);
        let fields = BPrimeIncrementCloseFields {
            credential: Some((signer.public.ml_dsa65.clone(), signer.public.ed25519)),
            nonce,
            epoch_id: 42,
            version: version.0,
            client_sig: (sig.ml_dsa65, sig.ed25519),
        };
        let cells = encode_bprime_increment_close_cells(&fields, 0).unwrap();
        let ack = h.deliver(&cells, h.cid).await;
        let (_, _, status) =
            ack.expect("a structurally complete CLOSE always gets exactly one ACK");
        assert_eq!(
            status,
            BPrimeAckStatus::Accepted,
            "re-announcing the credential must recover acceptance on the same Guard state"
        );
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
