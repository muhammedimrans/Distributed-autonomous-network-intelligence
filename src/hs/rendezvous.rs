//! Rendezvous Point logic for Release 4 hidden services.
#![allow(dead_code)]

use crate::replay::ReplayWindow;
use crate::zero_dns::RendezvousCookie;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

pub const RENDEZVOUS_ESTABLISH_RATE: u32 = 3;
pub const RENDEZVOUS_ESTABLISH_WINDOW_SECS: u64 = 60;

/// Hidden-service security hardening (Master Phase, Part 2): per-splice-pair
/// replay-window capacity for the ongoing spliced Data path.
///
/// `RelayCell` (the wire struct the RP actually forwards) carries no
/// sequence/nonce field, and the per-hop AEAD nonce that could serve as one
/// is consumed and discarded by generic, non-hidden-service-specific
/// `MSG_RELAY` dispatch in `node_loop.rs` before any hidden-service code
/// runs (see `docs/migration/RUNTIME-6_HIDDEN_SERVICE_V3_ARCHITECTURE_AUDIT.md`
/// and `docs/migration/HIDDEN_SERVICE_SECURITY_HARDENING_COMPLETION_REPORT.md`).
///
/// What IS available, entirely within hidden-service-specific code: `raw`,
/// the already-AEAD-authenticated plaintext relay payload the RP is about to
/// forward. Its authenticity is guaranteed by the `onion_decrypt` call the
/// generic dispatch already performed before this code ever sees it (an
/// invalid/forged blob never reaches here — AEAD decryption fails first).
/// Because the hidden-service application layer (`hs_client::encrypt_cs`/
/// `decrypt_sc`) derives a fresh XChaCha20-Poly1305 nonce from a
/// monotonically-incrementing, never-reused `msg_nonce` counter for every
/// message, distinct legitimate messages produce distinct ciphertext with
/// overwhelming probability — so a bounded dedup cache keyed on a hash of
/// `raw` detects exact-byte-for-byte replay of an already-forwarded,
/// authenticated payload without requiring any wire-format change, any new
/// sequence field, or any change to shared `node_loop.rs` dispatch code.
///
/// This reuses `ReplayWindow`'s exact existing algorithm (bounded FIFO
/// nonce/hash dedup set) via its new `with_capacity` constructor — a smaller
/// cap than the node-wide classical default, since this instance is one of
/// up to `RENDEZVOUS_TABLE_MAX` (1024) concurrently live per-splice windows,
/// not one shared node-wide window. 4096 matches the bounded-cap precedent
/// already established in this codebase (Runtime-5's `V3_MIX_QUEUE_MAX`).
/// Worst-case memory: ~1024 entries * ~180 KB/entry =~ 185 MB, only reached
/// if every one of the maximum number of concurrent rendezvous circuits is
/// simultaneously fully warmed to capacity — bounded, not unbounded, and
/// automatically freed on entry teardown (`sweep_expired`/`remove`) since
/// the window lives inside the `RendezvousEntry` the `HashMap` owns.
///
/// One direction only, shared across client-origin and service-origin
/// traffic in a splice: the two legs are encrypted under different, distinct
/// `circuit_key`s, so their ciphertexts do not collide in the hash space by
/// chance — a single shared window per entry is sufficient for isolation
/// and halves the memory bound relative to one window per direction.
///
/// This only ever detects EXACT duplicates (no ordering/sequence data is
/// available, so "stale" cannot be distinguished from "merely old" — the
/// same inherent limitation `ReplayWindow` already has for its existing
/// classical-path use; nothing new is introduced here).
pub const SPLICE_REPLAY_WINDOW_CAPACITY: usize = 4096;

/// Domain-separated BLAKE2b-24 hash of a spliced Data payload, used as the
/// dedup key for `RendezvousEntry::splice_replay`. 24 bytes matches
/// `ReplayWindow`'s existing `[u8; 24]` nonce type exactly, so the same
/// primitive is reused unmodified in its check/insert logic.
pub fn splice_content_hash(raw: &[u8]) -> [u8; 24] {
    use blake2::{digest::VariableOutput, Blake2bVar};
    use std::io::Write;
    let mut h = Blake2bVar::new(24).expect("24 is a valid BLAKE2b output length");
    h.write_all(b"zero-hs-v1-splice-replay").unwrap();
    h.write_all(raw).unwrap();
    let mut out = [0u8; 24];
    h.finalize_variable(&mut out)
        .expect("output buffer is exactly 24 bytes");
    out
}

/// Result of `RendezvousTable::check_splice_and_replay`.
#[derive(Debug)]
pub enum SpliceForward {
    /// `circuit_id` is not one side of any currently-joined spliced pair —
    /// caller should fall through to its normal (non-splice) handling.
    NotSpliced,
    /// Part of a spliced pair, payload not previously seen — forward it to
    /// this `CircuitRef`.
    Forward(CircuitRef),
    /// Part of a spliced pair, but this exact payload was already forwarded
    /// — a replay. Caller must discard, not forward and not fall through.
    Replay,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CircuitRef {
    pub addr: std::net::SocketAddr,
    pub circuit_id: u32,
    pub circuit_key: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RendezvousState {
    Waiting,
    Joined { service_circuit: CircuitRef },
    TimedOut,
}

#[derive(Clone, Debug)]
pub struct RendezvousEntry {
    pub client_circuit: CircuitRef,
    pub state: RendezvousState,
    pub arrived_at: Instant,
    /// Splice-replay dedup cache for this entry's spliced Data traffic, in
    /// both directions (see `SPLICE_REPLAY_WINDOW_CAPACITY` doc comment).
    /// Unused (empty) until the entry reaches `Joined`; dropped automatically
    /// with the entry on `sweep_expired`/`remove`.
    splice_replay: ReplayWindow,
}

struct RendezvousTableInner {
    entries: HashMap<RendezvousCookie, RendezvousEntry>,
    rate_buckets: HashMap<CircuitRef, (u32, Instant)>,
}

pub struct RendezvousTable {
    inner: Mutex<RendezvousTableInner>,
}

impl RendezvousTable {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(RendezvousTableInner {
                entries: HashMap::new(),
                rate_buckets: HashMap::new(),
            }),
        }
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn establish(
        &self,
        cookie: RendezvousCookie,
        client_circuit: CircuitRef,
    ) -> Result<(), &'static str> {
        let mut g = self.inner.lock().unwrap();
        let now = Instant::now();
        let bucket = g
            .rate_buckets
            .entry(client_circuit.clone())
            .or_insert((0, now));
        if now.duration_since(bucket.1).as_secs() >= RENDEZVOUS_ESTABLISH_WINDOW_SECS {
            *bucket = (0, now);
        }
        if bucket.0 >= RENDEZVOUS_ESTABLISH_RATE {
            return Err("rate limit");
        }
        bucket.0 += 1;
        if g.entries.len() >= crate::zero_dns::RENDEZVOUS_TABLE_MAX {
            return Err("table full");
        }
        g.entries.insert(
            cookie,
            RendezvousEntry {
                client_circuit,
                state: RendezvousState::Waiting,
                arrived_at: now,
                splice_replay: ReplayWindow::with_capacity(SPLICE_REPLAY_WINDOW_CAPACITY),
            },
        );
        Ok(())
    }

    pub fn join(
        &self,
        cookie: &RendezvousCookie,
        service_circuit: CircuitRef,
    ) -> Result<CircuitRef, &'static str> {
        let mut g = self.inner.lock().unwrap();
        let entry = g.entries.get_mut(cookie).ok_or("not found")?;
        match &entry.state {
            RendezvousState::Waiting => {
                let c = entry.client_circuit.clone();
                entry.state = RendezvousState::Joined { service_circuit };
                Ok(c)
            }
            RendezvousState::Joined { .. } => Err("already consumed"),
            RendezvousState::TimedOut => Err("expired"),
        }
    }

    pub fn get_service_circuit(&self, cookie: &RendezvousCookie) -> Option<CircuitRef> {
        let g = self.inner.lock().unwrap();
        match &g.entries.get(cookie)?.state {
            RendezvousState::Joined { service_circuit } => Some(service_circuit.clone()),
            _ => None,
        }
    }

    pub fn get_client_circuit(&self, cookie: &RendezvousCookie) -> Option<CircuitRef> {
        let g = self.inner.lock().unwrap();
        Some(g.entries.get(cookie)?.client_circuit.clone())
    }

    pub fn sweep_expired(&self) {
        let mut g = self.inner.lock().unwrap();
        let now = Instant::now();
        g.entries.retain(|_, e| {
            now.duration_since(e.arrived_at).as_secs() <= crate::zero_dns::RENDEZVOUS_WAIT_SECS
        });
        g.rate_buckets.retain(|_, (_, start)| {
            now.duration_since(*start).as_secs() < RENDEZVOUS_ESTABLISH_WINDOW_SECS * 2
        });
    }

    /// For spliced rendezvous pairs: given one `circuit_id`, return the `CircuitRef`
    /// for the OTHER side of the splice. Used by the RP relay to forward data cells
    /// between the client circuit and the service circuit after join().
    pub fn get_other_circuit(&self, circuit_id: u32) -> Option<CircuitRef> {
        let g = self.inner.lock().unwrap();
        for entry in g.entries.values() {
            if let RendezvousState::Joined { service_circuit } = &entry.state {
                if entry.client_circuit.circuit_id == circuit_id {
                    return Some(service_circuit.clone());
                }
                if service_circuit.circuit_id == circuit_id {
                    return Some(entry.client_circuit.clone());
                }
            }
        }
        None
    }

    /// Combined lookup + replay check for the spliced Data path (Master
    /// Phase, Part 2 — see `SPLICE_REPLAY_WINDOW_CAPACITY`'s doc comment for
    /// the full design rationale). Finds the entry (if any) that has
    /// `circuit_id` as one side of a joined splice, in the same single
    /// locked pass `get_other_circuit` uses, and — only once a match is
    /// found, so ordinary non-spliced relay traffic never pays the hashing
    /// cost — hashes `raw` and checks/inserts it into that entry's own
    /// `splice_replay` window before returning where to forward it.
    pub fn check_splice_and_replay(&self, circuit_id: u32, raw: &[u8]) -> SpliceForward {
        let mut g = self.inner.lock().unwrap();
        for entry in g.entries.values_mut() {
            let other = if let RendezvousState::Joined { service_circuit } = &entry.state {
                if entry.client_circuit.circuit_id == circuit_id {
                    Some(service_circuit.clone())
                } else if service_circuit.circuit_id == circuit_id {
                    Some(entry.client_circuit.clone())
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(other_cr) = other {
                let hash = splice_content_hash(raw);
                return if entry.splice_replay.check_and_insert(&hash) {
                    SpliceForward::Forward(other_cr)
                } else {
                    SpliceForward::Replay
                };
            }
        }
        SpliceForward::NotSpliced
    }

    pub fn remove(&self, cookie: &RendezvousCookie) {
        self.inner.lock().unwrap().entries.remove(cookie);
    }

    #[cfg(test)]
    fn fill_for_test(&self, n: usize) {
        let mut g = self.inner.lock().unwrap();
        for i in 0..n {
            let mut b = [0u8; 32];
            b[0] = (i & 0xFF) as u8;
            b[1] = ((i >> 8) & 0xFF) as u8;
            b[2] = ((i >> 16) & 0xFF) as u8;
            b[3] = ((i >> 24) & 0xFF) as u8;
            let cookie = RendezvousCookie(b);
            let cr = CircuitRef {
                addr: "127.0.0.1:1".parse().unwrap(),
                circuit_id: i as u32,
                circuit_key: [0u8; 32],
            };
            g.entries.insert(
                cookie,
                RendezvousEntry {
                    client_circuit: cr,
                    state: RendezvousState::Waiting,
                    arrived_at: Instant::now(),
                    splice_replay: ReplayWindow::with_capacity(SPLICE_REPLAY_WINDOW_CAPACITY),
                },
            );
        }
    }
}

impl Default for RendezvousTable {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn cr(id: u32) -> CircuitRef {
        CircuitRef {
            addr: format!("127.0.0.{}:1", id % 250 + 1).parse().unwrap(),
            circuit_id: id,
            circuit_key: [0u8; 32],
        }
    }
    fn cookie() -> RendezvousCookie {
        RendezvousCookie::generate()
    }

    #[test]
    fn establish_stores_entry() {
        let t = RendezvousTable::new();
        assert!(t.establish(cookie(), cr(1)).is_ok());
        assert_eq!(t.len(), 1);
    }
    #[test]
    fn join_returns_client_circuit() {
        let t = RendezvousTable::new();
        let c = cookie();
        t.establish(c, cr(1)).unwrap();
        assert_eq!(t.join(&c, cr(2)).unwrap(), cr(1));
    }
    #[test]
    fn cookie_single_use() {
        let t = RendezvousTable::new();
        let c = cookie();
        t.establish(c, cr(1)).unwrap();
        t.join(&c, cr(2)).unwrap();
        assert!(t.join(&c, cr(3)).is_err());
    }
    #[test]
    fn unknown_cookie_fails() {
        let t = RendezvousTable::new();
        assert!(t.join(&cookie(), cr(1)).is_err());
    }
    #[test]
    fn sweep_keeps_fresh_entries() {
        let t = RendezvousTable::new();
        t.establish(cookie(), cr(1)).unwrap();
        t.sweep_expired();
        assert_eq!(t.len(), 1);
    }
    #[test]
    fn table_full_rejects() {
        let t = RendezvousTable::new();
        t.fill_for_test(crate::zero_dns::RENDEZVOUS_TABLE_MAX);
        assert!(t.establish(cookie(), cr(9999)).is_err());
    }
    #[test]
    fn rate_limit_rejects_excess() {
        let t = RendezvousTable::new();
        let c1 = cr(1);
        for _ in 0..RENDEZVOUS_ESTABLISH_RATE {
            t.establish(cookie(), c1.clone()).unwrap();
        }
        assert!(t.establish(cookie(), c1).is_err());
    }
    #[test]
    fn remove_cleans_entry() {
        let t = RendezvousTable::new();
        let c = cookie();
        t.establish(c, cr(1)).unwrap();
        t.remove(&c);
        assert_eq!(t.len(), 0);
    }
    #[test]
    fn get_circuits_after_join() {
        let t = RendezvousTable::new();
        let c = cookie();
        t.establish(c, cr(10)).unwrap();
        t.join(&c, cr(20)).unwrap();
        assert_eq!(t.get_client_circuit(&c), Some(cr(10)));
        assert_eq!(t.get_service_circuit(&c), Some(cr(20)));
    }
}
