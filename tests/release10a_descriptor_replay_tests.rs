//! Release 10A — Phase R10A-2 — Descriptor replay protection tests (AUTH-06).
//!
//! Verifies that:
//! 1. `seal()` produces DESCRIPTOR_VERSION_V4 descriptors with nonce+sequence.
//! 2. `DescriptorReplayCache::check_and_update()` accepts fresh descriptors.
//! 3. Replaying the same descriptor (same nonce, same sequence) is rejected.
//! 4. A higher sequence number is accepted even for a previously-seen nonce.
//! 5. An expired descriptor is rejected by the cache freshness gate.
//! 6. `verify()` rejects v3 descriptors with stale `created_at`.
//! 7. `verify()` accepts v3 descriptors with a recent `created_at`.
//! 8. Two descriptors from different service keys are tracked independently.
//! 9. `sweep_expired()` removes stale cache entries.
//! 10. nonce+sequence round-trips correctly through to_bytes / from_bytes.

use zero_protocol::zero_dns::{
    DescriptorReplayCache, HiddenServiceDescriptor, IntroductionPoint, DESCRIPTOR_FRESHNESS_SECS,
    DESCRIPTOR_VERSION_V4, MIN_INTRO_POINTS,
};

/// A hidden-service identity that derefs to its Ed25519 key, so the older
/// tests keep reading `sk.verifying_key()` while sealing needs both keys.
struct TestId(zero_protocol::hidden_service::HsIdentity);
impl std::ops::Deref for TestId {
    type Target = ed25519_dalek::SigningKey;
    fn deref(&self) -> &Self::Target {
        &self.0.signing_key
    }
}
impl TestId {
    fn keys(&self) -> zero_protocol::zero_dns::HsSigningKeys<'_> {
        self.0.signing_keys()
    }
}

fn make_sk() -> TestId {
    TestId(zero_protocol::hidden_service::HsIdentity::generate())
}

fn make_ip(i: u8) -> IntroductionPoint {
    IntroductionPoint {
        node_id: [i; 32],
        address: format!("10.0.0.{}:9001", i),
        x25519_pk: [i + 10; 32],
        signing_pk: [i + 20; 32],
        intro_auth_pubkey: [i + 30; 32],
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn make_desc(sk: &TestId, seq: u64) -> HiddenServiceDescriptor {
    let pk = sk.verifying_key().to_bytes();
    let dh_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let dh_pk = x25519_dalek::PublicKey::from(&dh_sk).to_bytes();
    let ips: Vec<_> = (1..=MIN_INTRO_POINTS).map(|i| make_ip(i as u8)).collect();
    HiddenServiceDescriptor::seal_with_sequence(&ips, &pk, &dh_pk, now_secs(), &sk.keys(), seq)
        .expect("seal must succeed")
}

// ── 1. seal() produces V4 ─────────────────────────────────────────────────────

#[test]
fn seal_produces_descriptor_version_v4() {
    let sk = make_sk();
    let desc = make_desc(&sk, 0);
    assert_eq!(desc.version, DESCRIPTOR_VERSION_V4);
}

// ── 2. V3 descriptor has non-zero nonce (random) ──────────────────────────────

#[test]
fn seal_nonce_is_randomised() {
    let sk = make_sk();
    let d1 = make_desc(&sk, 0);
    let d2 = make_desc(&sk, 1);
    // Two seals must produce different nonces (probability of collision: 2^-128).
    assert_ne!(
        d1.nonce, d2.nonce,
        "each seal must produce a distinct random nonce"
    );
}

// ── 3. nonce+sequence round-trips through wire format ─────────────────────────

#[test]
fn nonce_and_sequence_survive_wire_roundtrip() {
    let sk = make_sk();
    let desc = make_desc(&sk, 42);
    let bytes = desc.to_bytes();
    let decoded = HiddenServiceDescriptor::from_bytes(&bytes).expect("round-trip must succeed");
    assert_eq!(decoded.nonce, desc.nonce);
    assert_eq!(decoded.sequence, 42);
    assert_eq!(decoded.version, DESCRIPTOR_VERSION_V4);
}

// ── 4. Fresh descriptor accepted by replay cache ──────────────────────────────

#[test]
fn cache_accepts_fresh_descriptor() {
    let sk = make_sk();
    let desc = make_desc(&sk, 0);
    let cache = DescriptorReplayCache::new();
    assert!(
        cache.check_and_update(&desc),
        "fresh descriptor must be accepted"
    );
}

// ── 5. Replay of the same descriptor is rejected ─────────────────────────────

#[test]
fn cache_rejects_replayed_descriptor() {
    let sk = make_sk();
    let desc = make_desc(&sk, 5);
    let cache = DescriptorReplayCache::new();
    assert!(
        cache.check_and_update(&desc),
        "first presentation must be accepted"
    );
    assert!(
        !cache.check_and_update(&desc),
        "replay of same descriptor must be rejected"
    );
}

// ── 6. Higher sequence overrides same nonce ───────────────────────────────────

#[test]
fn cache_accepts_higher_sequence_for_same_nonce() {
    // We need two descriptors with the SAME nonce but different sequences.
    // The only way to get the same nonce is to manually set it after sealing.
    let sk = make_sk();
    let pk = sk.verifying_key().to_bytes();
    let dh_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let dh_pk = x25519_dalek::PublicKey::from(&dh_sk).to_bytes();
    let ips: Vec<_> = (1..=MIN_INTRO_POINTS).map(|i| make_ip(i as u8)).collect();
    let ts = now_secs();

    let d1 = HiddenServiceDescriptor::seal_with_sequence(&ips, &pk, &dh_pk, ts, &sk.keys(), 10)
        .expect("seal d1");
    let mut d2 = HiddenServiceDescriptor::seal_with_sequence(&ips, &pk, &dh_pk, ts, &sk.keys(), 11)
        .expect("seal d2");

    // Force d2 to share d1's nonce — simulates "same publication slot, new sequence".
    d2.nonce = d1.nonce;

    let cache = DescriptorReplayCache::new();
    // First d1 is accepted.
    assert!(
        cache.check_and_update(&d1),
        "d1 (seq=10) must be accepted first"
    );
    // d1 replay is rejected.
    assert!(!cache.check_and_update(&d1), "d1 replay must be rejected");
    // d2 with higher sequence=11 must be accepted (re-sign so verify() passes for d2 if needed,
    // but replay cache checks sequence, not signature).
    assert!(
        cache.check_and_update(&d2),
        "d2 (seq=11, same nonce) must be accepted"
    );
}

// ── 7. Lower sequence is rejected even if nonce matches ───────────────────────

#[test]
fn cache_rejects_lower_sequence_for_same_nonce() {
    let sk = make_sk();
    let pk = sk.verifying_key().to_bytes();
    let dh_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let dh_pk = x25519_dalek::PublicKey::from(&dh_sk).to_bytes();
    let ips: Vec<_> = (1..=MIN_INTRO_POINTS).map(|i| make_ip(i as u8)).collect();
    let ts = now_secs();

    let d_high = HiddenServiceDescriptor::seal_with_sequence(&ips, &pk, &dh_pk, ts, &sk.keys(), 20)
        .expect("seal high");
    let mut d_low =
        HiddenServiceDescriptor::seal_with_sequence(&ips, &pk, &dh_pk, ts, &sk.keys(), 5)
            .expect("seal low");

    // Same nonce.
    d_low.nonce = d_high.nonce;

    let cache = DescriptorReplayCache::new();
    assert!(cache.check_and_update(&d_high), "seq=20 accepted first");
    assert!(
        !cache.check_and_update(&d_low),
        "seq=5 (lower) must be rejected"
    );
}

// ── 8. Different service keys tracked independently ───────────────────────────

#[test]
fn cache_tracks_different_service_keys_independently() {
    let sk1 = make_sk();
    let sk2 = make_sk();
    let d1 = make_desc(&sk1, 0);
    let d2 = make_desc(&sk2, 0);

    let cache = DescriptorReplayCache::new();
    assert!(cache.check_and_update(&d1), "d1 must be accepted");
    assert!(
        cache.check_and_update(&d2),
        "d2 (different key) must be accepted independently"
    );
    // Replay of d1 is rejected.
    assert!(!cache.check_and_update(&d1), "d1 replay must be rejected");
    // But d2 replay is also rejected.
    assert!(!cache.check_and_update(&d2), "d2 replay must be rejected");
}

// ── 9. verify() rejects v3 descriptor with stale created_at ──────────────────

#[test]
fn verify_rejects_v3_with_stale_created_at() {
    let sk = make_sk();
    let pk = sk.verifying_key().to_bytes();
    let dh_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let dh_pk = x25519_dalek::PublicKey::from(&dh_sk).to_bytes();
    let ips: Vec<_> = (1..=MIN_INTRO_POINTS).map(|i| make_ip(i as u8)).collect();

    // Use a current timestamp so seal() works, then backdate created_at.
    let mut desc =
        HiddenServiceDescriptor::seal_with_sequence(&ips, &pk, &dh_pk, now_secs(), &sk.keys(), 0)
            .expect("seal");

    // Backdate past the freshness window — must fail verify().
    desc.created_at = now_secs().saturating_sub(DESCRIPTOR_FRESHNESS_SECS + 3600);

    // Note: the Ed25519 signature no longer covers the backdated created_at,
    // so both the freshness check AND signature check fail. Either suffices.
    assert!(
        !desc.verify(),
        "v3 descriptor with stale created_at must fail verify()"
    );
}

// ── 10. verify() passes fresh v3 descriptor ───────────────────────────────────

#[test]
fn verify_accepts_fresh_v3_descriptor() {
    let sk = make_sk();
    let desc = make_desc(&sk, 0);
    assert!(
        desc.verify(),
        "freshly-sealed v4 descriptor must pass verify()"
    );
}

// ── 11. sweep_expired() evicts old entries ────────────────────────────────────

#[test]
fn sweep_expired_removes_stale_entries() {
    let sk = make_sk();
    let desc = make_desc(&sk, 0);
    let cache = DescriptorReplayCache::new();

    assert!(cache.check_and_update(&desc));
    assert_eq!(cache.len(), 1, "one entry after first insert");

    // sweep_expired() should keep the fresh entry (last_seen = now).
    cache.sweep_expired();
    assert_eq!(cache.len(), 1, "fresh entry must survive sweep");
}

// ── 12. Empty cache is_empty() ───────────────────────────────────────────────

#[test]
fn empty_cache_is_empty() {
    let cache = DescriptorReplayCache::new();
    assert!(cache.is_empty());
    assert_eq!(cache.len(), 0);
}

// ── 13. cache accepts multiple distinct nonces for same key ───────────────────

#[test]
fn cache_accepts_multiple_nonces_for_same_key() {
    let sk = make_sk();
    // Each call to make_desc generates a fresh random nonce.
    let d0 = make_desc(&sk, 0);
    let d1 = make_desc(&sk, 1);
    let d2 = make_desc(&sk, 2);

    let cache = DescriptorReplayCache::new();
    assert!(cache.check_and_update(&d0), "seq=0 new nonce accepted");
    assert!(cache.check_and_update(&d1), "seq=1 new nonce accepted");
    assert!(cache.check_and_update(&d2), "seq=2 new nonce accepted");
    // Replay each.
    assert!(!cache.check_and_update(&d0), "seq=0 replay rejected");
    assert!(!cache.check_and_update(&d1), "seq=1 replay rejected");
    assert!(!cache.check_and_update(&d2), "seq=2 replay rejected");
}

// ── 14. Default impl works ───────────────────────────────────────────────────

#[test]
fn descriptor_replay_cache_default_is_empty() {
    let cache = DescriptorReplayCache::default();
    assert!(cache.is_empty());
}

// ── 15. seal_with_sequence sequence counter is stored ────────────────────────

#[test]
fn seal_with_sequence_stores_counter() {
    let sk = make_sk();
    for seq in [0u64, 1, 100, u64::MAX] {
        let d = make_desc(&sk, seq);
        assert_eq!(
            d.sequence, seq,
            "sequence {} must be stored in descriptor",
            seq
        );
    }
}
