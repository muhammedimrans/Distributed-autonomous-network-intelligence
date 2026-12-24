/// Release 4B-A3: HiddenServiceDescriptor PQC forward compatibility tests.
///
/// R10A-2 added nonce + sequence (v3); ADR 0049 made `seal()` produce
/// DESCRIPTOR_VERSION_V4 (dual-signed). Legacy v1/v2 wire parsing is still
/// verified by the v1/v2-specific tests; verify() refuses them.
use zero_protocol::zero_dns::{
    HiddenServiceDescriptor, IntroductionPoint, DESCRIPTOR_VERSION_V1, DESCRIPTOR_VERSION_V2,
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

fn make_signing_key() -> TestId {
    TestId(zero_protocol::hidden_service::HsIdentity::generate())
}

fn make_intro_points(n: usize) -> Vec<IntroductionPoint> {
    (0..n)
        .map(|i| IntroductionPoint {
            node_id: [i as u8; 32],
            address: format!("127.0.0.1:{}", 9000 + i),
            x25519_pk: [i as u8; 32],
            signing_pk: [i as u8; 32],
            intro_auth_pubkey: [i as u8; 32],
        })
        .collect()
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

// ── A3-01: seal() produces version 3 (R10A-2 updated from v2) ─────────────────

#[test]
fn a3_seal_produces_version_v4() {
    let sk = make_signing_key();
    let pk = sk.verifying_key().to_bytes();
    let dh_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let dh_pk = x25519_dalek::PublicKey::from(&dh_sk).to_bytes();
    let intro_points = make_intro_points(MIN_INTRO_POINTS);

    let desc = HiddenServiceDescriptor::seal(&intro_points, &pk, &dh_pk, now_secs(), &sk.keys())
        .expect("seal must succeed");
    assert_eq!(desc.version, DESCRIPTOR_VERSION_V4);
}

// ── A3-02: seal() sets ml_kem_pubkey to None ──────────────────────────────────

#[test]
fn a3_seal_ml_kem_pubkey_is_none() {
    let sk = make_signing_key();
    let pk = sk.verifying_key().to_bytes();
    let dh_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let dh_pk = x25519_dalek::PublicKey::from(&dh_sk).to_bytes();
    let intro_points = make_intro_points(MIN_INTRO_POINTS);

    let desc = HiddenServiceDescriptor::seal(&intro_points, &pk, &dh_pk, now_secs(), &sk.keys())
        .expect("seal must succeed");
    assert!(
        desc.ml_kem_pubkey.is_none(),
        "Release 4 descriptor must not carry ML-KEM key"
    );
}

// ── A3-03: v3 round-trip (seal → to_bytes → from_bytes) ──────────────────────

#[test]
fn a3_v3_round_trip() {
    let sk = make_signing_key();
    let pk = sk.verifying_key().to_bytes();
    let dh_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let dh_pk = x25519_dalek::PublicKey::from(&dh_sk).to_bytes();
    let intro_points = make_intro_points(MIN_INTRO_POINTS);

    let desc = HiddenServiceDescriptor::seal(&intro_points, &pk, &dh_pk, now_secs(), &sk.keys())
        .expect("seal must succeed");

    let bytes = desc.to_bytes();
    let parsed = HiddenServiceDescriptor::from_bytes(&bytes).expect("from_bytes must succeed");

    assert_eq!(parsed.version, DESCRIPTOR_VERSION_V4);
    assert!(parsed.ml_kem_pubkey.is_none());
    assert_eq!(parsed.service_pubkey, desc.service_pubkey);
    assert_eq!(parsed.created_at, desc.created_at);
    assert_eq!(parsed.nonce, desc.nonce);
    assert_eq!(parsed.sequence, desc.sequence);
    assert_eq!(parsed.signature, desc.signature);
}

// ── A3-04: v3 Some ML-KEM round-trip ─────────────────────────────────────────

#[test]
fn a3_v3_some_round_trip() {
    let sk = make_signing_key();
    let pk = sk.verifying_key().to_bytes();
    let dh_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let dh_pk = x25519_dalek::PublicKey::from(&dh_sk).to_bytes();
    let intro_points = make_intro_points(MIN_INTRO_POINTS);

    let mut desc =
        HiddenServiceDescriptor::seal(&intro_points, &pk, &dh_pk, now_secs(), &sk.keys())
            .expect("seal must succeed");

    // Inject a fake 1184-byte ML-KEM key (Release 5 simulation).
    let fake_mlkem: [u8; 1184] = {
        let mut k = [0u8; 1184];
        for (i, b) in k.iter_mut().enumerate() {
            *b = (i & 0xFF) as u8;
        }
        k
    };
    desc.ml_kem_pubkey = Some(fake_mlkem);

    // The signatures are now invalid for the changed body, but this test only
    // covers the serialization/deserialization path, not the signature check.
    let full = desc.to_bytes();

    let parsed = HiddenServiceDescriptor::from_bytes(&full).expect("from_bytes must parse v3 Some");
    assert_eq!(parsed.version, DESCRIPTOR_VERSION_V4);
    let got_key = parsed
        .ml_kem_pubkey
        .expect("ml_kem_pubkey must be Some after round-trip");
    assert_eq!(got_key, fake_mlkem);
}

// ── A3-05: v1 legacy wire → None ──────────────────────────────────────────────

#[test]
fn a3_v1_legacy_wire_maps_to_none() {
    // Build a synthetic v1 wire blob: version=1 || sp[32] || sdh[32] || [0u8;32]
    // || created_at:8LE || lifetime:4LE || enc_len:4LE(=0) || sig:64
    let mut wire = Vec::new();
    wire.push(DESCRIPTOR_VERSION_V1); // version
    wire.extend_from_slice(&[0x01u8; 32]); // service_pubkey (arbitrary)
    wire.extend_from_slice(&[0x02u8; 32]); // service_dh_pubkey
    wire.extend_from_slice(&[0u8; 32]); // legacy ml_kem placeholder (32 zeros)
    wire.extend_from_slice(&1_000_000u64.to_le_bytes()); // created_at
    wire.extend_from_slice(&14400u32.to_le_bytes()); // lifetime
    wire.extend_from_slice(&0u32.to_le_bytes()); // enc_len=0
    wire.extend_from_slice(&[0u8; 64]); // signature (will fail verify, but parses)

    let parsed = HiddenServiceDescriptor::from_bytes(&wire).expect("v1 wire must parse");
    assert_eq!(parsed.version, DESCRIPTOR_VERSION_V1);
    assert!(
        parsed.ml_kem_pubkey.is_none(),
        "v1 legacy placeholder must map to None"
    );
    assert_eq!(parsed.service_pubkey, [0x01u8; 32]);
    // v1 does NOT get nonce/sequence in its wire format; decoded as zeroes.
    assert_eq!(parsed.nonce, [0u8; 16]);
    assert_eq!(parsed.sequence, 0);
}

// ── A3-05b: v2 legacy wire parses without nonce/sequence ──────────────────────

#[test]
fn a3_v2_legacy_wire_parses_ok() {
    // Build a synthetic v2 wire blob without nonce/sequence (legacy).
    let mut wire = Vec::new();
    wire.push(DESCRIPTOR_VERSION_V2);
    wire.extend_from_slice(&[0x11u8; 32]); // service_pubkey
    wire.extend_from_slice(&[0x22u8; 32]); // service_dh_pubkey
    wire.push(0x00); // ml_kem absent
    wire.extend_from_slice(&1_000_000u64.to_le_bytes()); // created_at
    wire.extend_from_slice(&14400u32.to_le_bytes()); // lifetime
    wire.extend_from_slice(&0u32.to_le_bytes()); // enc_len=0
    wire.extend_from_slice(&[0u8; 64]); // signature (invalid, parses only)

    let parsed = HiddenServiceDescriptor::from_bytes(&wire).expect("v2 wire must parse");
    assert_eq!(parsed.version, DESCRIPTOR_VERSION_V2);
    assert!(parsed.ml_kem_pubkey.is_none());
    // v2 wire has no nonce/sequence — decoded as zeroes.
    assert_eq!(parsed.nonce, [0u8; 16]);
    assert_eq!(parsed.sequence, 0);
}

// ── A3-06: Signature still valid after v3 round-trip ──────────────────────────

#[test]
fn a3_signature_valid_after_v3_round_trip() {
    let sk = make_signing_key();
    let pk = sk.verifying_key().to_bytes();
    let dh_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let dh_pk = x25519_dalek::PublicKey::from(&dh_sk).to_bytes();
    let intro_points = make_intro_points(MIN_INTRO_POINTS);

    let desc = HiddenServiceDescriptor::seal(&intro_points, &pk, &dh_pk, now_secs(), &sk.keys())
        .expect("seal must succeed");

    let bytes = desc.to_bytes();
    let parsed = HiddenServiceDescriptor::from_bytes(&bytes).expect("must parse");
    assert!(
        parsed.verify(),
        "Ed25519 signature must verify after v3 round-trip"
    );
}

// ── A3-07: from_bytes rejects truncated v2 Some ───────────────────────────────

#[test]
fn a3_truncated_v2_some_rejected() {
    // Build a v2 Some blob but truncate the key to 100 bytes instead of 1184.
    let mut wire = Vec::new();
    wire.push(DESCRIPTOR_VERSION_V2);
    wire.extend_from_slice(&[0x01u8; 32]); // service_pubkey
    wire.extend_from_slice(&[0x02u8; 32]); // service_dh_pubkey
    wire.push(0x01); // presence flag = Some
    wire.extend_from_slice(&[0xAAu8; 100]); // only 100 bytes of key (should be 1184)
                                            // No further data — from_bytes must return None
    assert!(
        HiddenServiceDescriptor::from_bytes(&wire).is_none(),
        "truncated v2 Some must be rejected"
    );
}

// ── A3-08: from_bytes rejects input shorter than minimum ──────────────────────

#[test]
fn a3_too_short_rejected() {
    let wire = [0u8; 50]; // well below the 146-byte minimum
    assert!(HiddenServiceDescriptor::from_bytes(&wire).is_none());
}
