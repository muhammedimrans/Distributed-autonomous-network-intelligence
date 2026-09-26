//! Introduction Point logic for Release 4 hidden services.
#![allow(dead_code)]
#![allow(clippy::needless_borrows_for_generic_args)]

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

pub const INTRO_RATE_PER_MIN: u32 = 5;
pub const INTRO_RATE_WINDOW_SECS: u64 = 60;

/// The intro point stores a registration per service.
/// When INTRODUCE1 arrives for a known service_pubkey, it:
/// 1. Rate-checks the source circuit
/// 2. Computes intro_auth_tag
/// 3. Forwards INTRODUCE2 on the service's registered circuit
#[derive(Clone, Debug)]
pub struct IntroEntry {
    /// The service's intro_auth_privkey for this intro circuit.
    /// Used to compute the auth tag on INTRODUCE2.
    pub intro_auth_privkey: [u8; 32],
    /// Monotonic counter; incremented per forwarded INTRODUCE2.
    pub sequence: u64,
    /// Upstream relay address used for reverse delivery of INTRODUCE2.
    pub service_addr: std::net::SocketAddr,
    pub service_circuit_id: u32,
    /// Circuit key for `send_hs_reply_to()` reverse delivery (R10C).
    pub circuit_key: [u8; 32],
    pub registered_at: Instant,
}

struct IntroRegistryInner {
    entries: HashMap<[u8; 32], IntroEntry>, // keyed by service_pubkey
    rate_buckets: HashMap<u32, (u32, Instant)>, // keyed by source circuit_id
}

pub struct IntroRegistry {
    inner: Mutex<IntroRegistryInner>,
}

impl IntroRegistry {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(IntroRegistryInner {
                entries: HashMap::new(),
                rate_buckets: HashMap::new(),
            }),
        }
    }

    /// Register a service circuit for intro forwarding.
    ///
    /// `upstream` is the relay address used to deliver INTRODUCE2 back via
    /// `send_hs_reply_to()`. `circuit_key` is the shared session key for that
    /// delivery. `service_circuit_id` is the circuit ID on the upstream path.
    pub fn register(
        &self,
        service_pubkey: [u8; 32],
        intro_auth_privkey: [u8; 32],
        upstream: std::net::SocketAddr,
        service_circuit_id: u32,
        circuit_key: [u8; 32],
    ) {
        let mut g = self.inner.lock().unwrap();
        g.entries.insert(
            service_pubkey,
            IntroEntry {
                intro_auth_privkey,
                sequence: 0,
                service_addr: upstream,
                service_circuit_id,
                circuit_key,
                registered_at: Instant::now(),
            },
        );
        // Hidden-service security hardening (Master Phase, Part 3): this line
        // used to log a service-pubkey prefix on every registration — the
        // same class of persistent-identifier telemetry already removed from
        // `hs_relay.rs`'s dispatch-level call site, which already counts this
        // exact event via `obs::event_hs_intro_register()`. Removed rather
        // than duplicated here to avoid double-counting the same event.
    }

    /// Return `(circuit_key, upstream_addr, circuit_id)` for reverse delivery
    /// of INTRODUCE2 back to the service via `send_hs_reply_to()`.
    pub fn get_circuit_info(
        &self,
        service_pubkey: &[u8; 32],
    ) -> Option<([u8; 32], std::net::SocketAddr, u32)> {
        let g = self.inner.lock().unwrap();
        let e = g.entries.get(service_pubkey)?;
        Some((e.circuit_key, e.service_addr, e.service_circuit_id))
    }

    /// Deregister a service (circuit teardown).
    pub fn deregister(&self, service_pubkey: &[u8; 32]) {
        self.inner.lock().unwrap().entries.remove(service_pubkey);
    }

    /// Returns true if a service is registered.
    pub fn is_registered(&self, service_pubkey: &[u8; 32]) -> bool {
        self.inner
            .lock()
            .unwrap()
            .entries
            .contains_key(service_pubkey)
    }

    /// Check rate limit for a source circuit and get the next sequence number.
    /// Returns Err if rate-limited.
    /// On Ok, increments sequence and returns (sequence, service_addr, service_circuit_id, auth_tag_key).
    pub fn prepare_forward(
        &self,
        service_pubkey: &[u8; 32],
        source_circuit_id: u32,
        introduce1_payload: &[u8],
    ) -> Result<(u64, std::net::SocketAddr, u32, [u8; 32]), &'static str> {
        use blake2::{Blake2b, Digest};
        type Blake2b256 = Blake2b<blake2::digest::consts::U32>;

        let mut g = self.inner.lock().unwrap();

        // Rate limit per source circuit
        let now = Instant::now();
        let bucket = g.rate_buckets.entry(source_circuit_id).or_insert((0, now));
        if now.duration_since(bucket.1).as_secs() >= INTRO_RATE_WINDOW_SECS {
            *bucket = (0, now);
        }
        if bucket.0 >= INTRO_RATE_PER_MIN {
            return Err("rate limited");
        }
        bucket.0 += 1;

        let entry = g
            .entries
            .get_mut(service_pubkey)
            .ok_or("service not registered")?;
        let seq = entry.sequence;
        entry.sequence += 1;

        // Compute auth tag: BLAKE2b-256("zero-hs-v1-intro-auth" || intro_auth_privkey || payload || seq:8LE)
        let mut h = Blake2b256::new();
        h.update(b"zero-hs-v1-intro-auth");
        h.update(&entry.intro_auth_privkey);
        h.update(introduce1_payload);
        h.update(&seq.to_le_bytes());
        let auth_tag: [u8; 32] = h.finalize().into();

        Ok((seq, entry.service_addr, entry.service_circuit_id, auth_tag))
    }

    /// Sweep stale registrations (service circuits that haven't re-registered in 2h).
    pub fn sweep_stale(&self) {
        let mut g = self.inner.lock().unwrap();
        let now = Instant::now();
        g.entries
            .retain(|_, e| now.duration_since(e.registered_at).as_secs() < 7200);
        g.rate_buckets.retain(|_, (_, start)| {
            now.duration_since(*start).as_secs() < INTRO_RATE_WINDOW_SECS * 2
        });
    }

    pub fn entry_count(&self) -> usize {
        self.inner.lock().unwrap().entries.len()
    }
}

impl Default for IntroRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const SPKONE: [u8; 32] = [1u8; 32];
    const SPKTWO: [u8; 32] = [2u8; 32];
    const AUTH_KEY: [u8; 32] = [0xAAu8; 32];
    fn addr() -> std::net::SocketAddr {
        "127.0.0.1:9001".parse().unwrap()
    }

    #[test]
    fn register_and_is_registered() {
        let r = IntroRegistry::new();
        assert!(!r.is_registered(&SPKONE));
        r.register(SPKONE, AUTH_KEY, addr(), 1, [0u8; 32]);
        assert!(r.is_registered(&SPKONE));
    }

    #[test]
    fn deregister_removes_entry() {
        let r = IntroRegistry::new();
        r.register(SPKONE, AUTH_KEY, addr(), 1, [0u8; 32]);
        r.deregister(&SPKONE);
        assert!(!r.is_registered(&SPKONE));
    }

    #[test]
    fn prepare_forward_returns_seq_and_addr() {
        let r = IntroRegistry::new();
        r.register(SPKONE, AUTH_KEY, addr(), 42, [0u8; 32]);
        let (seq, a, cid, _tag) = r.prepare_forward(&SPKONE, 100, b"payload").unwrap();
        assert_eq!(seq, 0);
        assert_eq!(cid, 42);
        assert_eq!(a, addr());
    }

    #[test]
    fn sequence_increments() {
        let r = IntroRegistry::new();
        r.register(SPKONE, AUTH_KEY, addr(), 1, [0u8; 32]);
        let (seq0, _, _, _) = r.prepare_forward(&SPKONE, 1, b"a").unwrap();
        let (seq1, _, _, _) = r.prepare_forward(&SPKONE, 2, b"b").unwrap();
        assert_eq!(seq0, 0);
        assert_eq!(seq1, 1);
    }

    #[test]
    fn rate_limit_rejects_excess() {
        let r = IntroRegistry::new();
        r.register(SPKONE, AUTH_KEY, addr(), 1, [0u8; 32]);
        for _ in 0..INTRO_RATE_PER_MIN {
            r.prepare_forward(&SPKONE, 77, b"x").unwrap();
        }
        assert!(r.prepare_forward(&SPKONE, 77, b"x").is_err());
    }

    #[test]
    fn different_circuits_have_independent_rate_limits() {
        let r = IntroRegistry::new();
        r.register(SPKONE, AUTH_KEY, addr(), 1, [0u8; 32]);
        for _ in 0..INTRO_RATE_PER_MIN {
            r.prepare_forward(&SPKONE, 10, b"x").unwrap();
        }
        // circuit 11 not rate-limited yet
        assert!(r.prepare_forward(&SPKONE, 11, b"x").is_ok());
    }

    #[test]
    fn unknown_service_fails() {
        let r = IntroRegistry::new();
        assert!(r.prepare_forward(&SPKONE, 1, b"x").is_err());
    }

    #[test]
    fn auth_tag_is_deterministic() {
        let r = IntroRegistry::new();
        r.register(SPKONE, AUTH_KEY, addr(), 1, [0u8; 32]);
        let (_, _, _, tag1) = r.prepare_forward(&SPKONE, 1, b"payload").unwrap();
        r.deregister(&SPKONE);
        r.register(SPKONE, AUTH_KEY, addr(), 1, [0u8; 32]);
        let (_, _, _, tag2) = r.prepare_forward(&SPKONE, 2, b"payload").unwrap();
        // Same key, same payload, same seq (0) → same tag
        assert_eq!(tag1, tag2);
    }

    #[test]
    fn two_services_independent() {
        let r = IntroRegistry::new();
        r.register(SPKONE, AUTH_KEY, addr(), 1, [0u8; 32]);
        r.register(SPKTWO, [0xBBu8; 32], addr(), 2, [0u8; 32]);
        assert_eq!(r.entry_count(), 2);
        r.deregister(&SPKONE);
        assert_eq!(r.entry_count(), 1);
        assert!(r.is_registered(&SPKTWO));
    }
}
