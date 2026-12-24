//! Release 4 — Anonymous Service Hosting: type tests.
//!
//! Tests covering:
//!  - HiddenService ZeroDnsType (value 8)
//!  - HiddenServiceDescriptor seal/open/verify/serialize roundtrip
//!  - IntroductionPoint serialization roundtrip
//!  - RendezvousCookie generation
//!  - merge_find_value_records dedup for HiddenService records
//!  - HsMessage roundtrips for all eight variants

use std::time::{SystemTime, UNIX_EPOCH};

use zero_protocol::{
    packet::{
        HsMessage, HS_MSG_INTRODUCE1, HS_MSG_INTRODUCE2, HS_MSG_INTRODUCE_REGISTER,
        HS_MSG_INTRODUCE_REGISTER_ACK, HS_MSG_RENDEZVOUS1, HS_MSG_RENDEZVOUS2,
        HS_MSG_RENDEZVOUS_ESTABLISH, HS_MSG_RENDEZVOUS_JOINED,
    },
    zero_dns::{
        merge_find_value_records, HiddenServiceDescriptor, IntroductionPoint, RendezvousCookie,
        ZeroDnsRecord, ZeroDnsType, DESCRIPTOR_LIFETIME_SECS, DESCRIPTOR_ROTATION_SECS,
        MIN_INTRO_POINTS,
    },
};

// ── Helpers ───────────────────────────────────────────────────────────────────

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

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
            address: format!("203.0.113.{}:9000", i + 1),
            x25519_pk: [(i + 10) as u8; 32],
            signing_pk: [(i + 20) as u8; 32],
            intro_auth_pubkey: [(i + 30) as u8; 32],
        })
        .collect()
}

fn make_test_hs_record(
    domain: &str,
    owner: &ed25519_dalek::SigningKey,
    version: u64,
) -> ZeroDnsRecord {
    let now = now_secs();
    let mut r = ZeroDnsRecord {
        version,
        domain: domain.to_string(),
        record_type: ZeroDnsType::HiddenService,
        value: "test-hs-value".to_string(),
        ttl: DESCRIPTOR_LIFETIME_SECS,
        owner_pubkey: owner.verifying_key().to_bytes(),
        timestamp: now,
        signature: [0u8; 64],
    };
    r.sign(owner);
    r
}

// ── Descriptor tests ──────────────────────────────────────────────────────────

#[test]
fn hidden_service_type_value_is_8() {
    assert_eq!(ZeroDnsType::HiddenService as u8, 8);
}

#[test]
fn descriptor_dht_key_is_deterministic() {
    let pk = [42u8; 32];
    let k1 = HiddenServiceDescriptor::dht_key(&pk);
    let k2 = HiddenServiceDescriptor::dht_key(&pk);
    assert_eq!(
        k1, k2,
        "DHT key must be deterministic for the same public key"
    );
}

#[test]
fn descriptor_dht_key_differs_for_different_pubkeys() {
    let pk1 = [1u8; 32];
    let pk2 = [2u8; 32];
    let k1 = HiddenServiceDescriptor::dht_key(&pk1);
    let k2 = HiddenServiceDescriptor::dht_key(&pk2);
    assert_ne!(k1, k2, "DHT keys for different pubkeys must differ");
}

#[test]
fn descriptor_seal_open_roundtrip() {
    let sk = make_signing_key();
    let service_pubkey = sk.verifying_key().to_bytes();
    let service_dh_pk = [0xABu8; 32];
    let created_at = now_secs();
    let intro_points = make_intro_points(3);

    let desc = HiddenServiceDescriptor::seal(
        &intro_points,
        &service_pubkey,
        &service_dh_pk,
        created_at,
        &sk.keys(),
    )
    .expect("seal must succeed with 3 intro points");

    let opened = desc.open().expect("open must succeed");
    assert_eq!(opened.len(), intro_points.len());

    for (a, b) in opened.iter().zip(intro_points.iter()) {
        assert_eq!(a.node_id, b.node_id);
        assert_eq!(a.address, b.address);
        assert_eq!(a.x25519_pk, b.x25519_pk);
        assert_eq!(a.signing_pk, b.signing_pk);
        assert_eq!(a.intro_auth_pubkey, b.intro_auth_pubkey);
    }
}

#[test]
fn descriptor_seal_requires_min_intro_points() {
    let sk = make_signing_key();
    let service_pubkey = sk.verifying_key().to_bytes();
    let service_dh_pk = [0u8; 32];
    let created_at = now_secs();
    let intro_points = make_intro_points(MIN_INTRO_POINTS - 1); // 2 points

    let result = HiddenServiceDescriptor::seal(
        &intro_points,
        &service_pubkey,
        &service_dh_pk,
        created_at,
        &sk.keys(),
    );
    assert!(
        result.is_none(),
        "seal must return None with fewer than MIN_INTRO_POINTS intro points"
    );
}

#[test]
fn descriptor_seal_rejects_max_exceeded() {
    let sk = make_signing_key();
    let service_pubkey = sk.verifying_key().to_bytes();
    let service_dh_pk = [0u8; 32];
    let created_at = now_secs();
    let intro_points = make_intro_points(6); // one more than MAX_INTRO_POINTS (5)

    let result = HiddenServiceDescriptor::seal(
        &intro_points,
        &service_pubkey,
        &service_dh_pk,
        created_at,
        &sk.keys(),
    );
    assert!(
        result.is_none(),
        "seal must return None with more than MAX_INTRO_POINTS intro points"
    );
}

#[test]
fn descriptor_verify_valid_signature() {
    let sk = make_signing_key();
    let service_pubkey = sk.verifying_key().to_bytes();
    let service_dh_pk = [0u8; 32];
    let created_at = now_secs();
    let intro_points = make_intro_points(3);

    let desc = HiddenServiceDescriptor::seal(
        &intro_points,
        &service_pubkey,
        &service_dh_pk,
        created_at,
        &sk.keys(),
    )
    .unwrap();

    assert!(
        desc.verify(),
        "freshly-sealed descriptor must have a valid signature"
    );
}

#[test]
fn descriptor_verify_rejects_tampered_signature() {
    let sk = make_signing_key();
    let service_pubkey = sk.verifying_key().to_bytes();
    let service_dh_pk = [0u8; 32];
    let created_at = now_secs();
    let intro_points = make_intro_points(3);

    let mut desc = HiddenServiceDescriptor::seal(
        &intro_points,
        &service_pubkey,
        &service_dh_pk,
        created_at,
        &sk.keys(),
    )
    .unwrap();

    // Flip bit 0 of the signature
    desc.signature[0] ^= 0x01;
    assert!(
        !desc.verify(),
        "descriptor with tampered signature must fail verification"
    );
}

#[test]
fn descriptor_verify_rejects_tampered_pubkey() {
    let sk = make_signing_key();
    let service_pubkey = sk.verifying_key().to_bytes();
    let service_dh_pk = [0u8; 32];
    let created_at = now_secs();
    let intro_points = make_intro_points(3);

    let mut desc = HiddenServiceDescriptor::seal(
        &intro_points,
        &service_pubkey,
        &service_dh_pk,
        created_at,
        &sk.keys(),
    )
    .unwrap();

    // Flip a bit in the service_pubkey (changes what key is used for verification)
    desc.service_pubkey[0] ^= 0x01;
    assert!(
        !desc.verify(),
        "descriptor with tampered service_pubkey must fail verification"
    );
}

#[test]
fn descriptor_to_bytes_from_bytes_roundtrip() {
    let sk = make_signing_key();
    let service_pubkey = sk.verifying_key().to_bytes();
    let service_dh_pk = [0xBBu8; 32];
    let created_at = now_secs();
    let intro_points = make_intro_points(4);

    let desc = HiddenServiceDescriptor::seal(
        &intro_points,
        &service_pubkey,
        &service_dh_pk,
        created_at,
        &sk.keys(),
    )
    .unwrap();

    let bytes = desc.to_bytes();
    let desc2 = HiddenServiceDescriptor::from_bytes(&bytes)
        .expect("from_bytes must succeed on valid serialized descriptor");

    assert_eq!(desc.version, desc2.version);
    assert_eq!(desc.service_pubkey, desc2.service_pubkey);
    assert_eq!(desc.service_dh_pubkey, desc2.service_dh_pubkey);
    assert_eq!(desc.ml_kem_pubkey, desc2.ml_kem_pubkey);
    assert_eq!(desc.created_at, desc2.created_at);
    assert_eq!(desc.lifetime, desc2.lifetime);
    assert_eq!(desc.encrypted_intro_points, desc2.encrypted_intro_points);
    assert_eq!(desc.signature, desc2.signature);
}

#[test]
fn descriptor_open_fails_wrong_period() {
    let sk = make_signing_key();
    let service_pubkey = sk.verifying_key().to_bytes();
    let service_dh_pk = [0u8; 32];
    // Use created_at from the next period so the derived key differs
    let created_at = now_secs();
    let intro_points = make_intro_points(3);

    let mut desc = HiddenServiceDescriptor::seal(
        &intro_points,
        &service_pubkey,
        &service_dh_pk,
        created_at,
        &sk.keys(),
    )
    .unwrap();

    // Move created_at into the next rotation period — changes the derived enc key
    desc.created_at += DESCRIPTOR_ROTATION_SECS;
    // open() will try to decrypt with the new period key, which differs from the
    // key used to encrypt → decryption must fail.
    let result = desc.open();
    assert!(
        result.is_none(),
        "open() must return None when created_at period has been shifted (wrong key)"
    );
}

#[test]
fn intro_point_serialize_roundtrip() {
    let ip = IntroductionPoint {
        node_id: [0x11u8; 32],
        address: "198.51.100.7:9001".to_string(),
        x25519_pk: [0x22u8; 32],
        signing_pk: [0x33u8; 32],
        intro_auth_pubkey: [0x44u8; 32],
    };
    let bytes = ip.to_bytes();
    let ip2 = IntroductionPoint::from_bytes(&bytes)
        .expect("from_bytes must succeed on valid intro point bytes");

    assert_eq!(ip.node_id, ip2.node_id);
    assert_eq!(ip.address, ip2.address);
    assert_eq!(ip.x25519_pk, ip2.x25519_pk);
    assert_eq!(ip.signing_pk, ip2.signing_pk);
    assert_eq!(ip.intro_auth_pubkey, ip2.intro_auth_pubkey);
}

#[test]
fn rendezvous_cookie_generate_not_zero() {
    let cookie = RendezvousCookie::generate();
    assert_ne!(cookie.0, [0u8; 32], "generated cookie must not be all-zero");
}

#[test]
fn rendezvous_cookie_two_generates_differ() {
    let c1 = RendezvousCookie::generate();
    let c2 = RendezvousCookie::generate();
    // Statistically this collision probability is 1/2^256 — safe to assert
    assert_ne!(c1.0, c2.0, "two generated cookies should differ");
}

#[test]
fn hidden_service_merge_dedup_by_owner() {
    let sk1 = make_signing_key();
    let sk2 = make_signing_key();

    let r1 = make_test_hs_record("service.zero", &sk1, 1);
    let r2 = make_test_hs_record("service.zero", &sk2, 1);

    // Both records have HiddenService type but different owner_pubkeys.
    // merge_find_value_records must keep both (one slot per owner_pubkey).
    let mut best: Vec<ZeroDnsRecord> = vec![r1];
    merge_find_value_records(&mut best, vec![r2]);

    assert_eq!(
        best.len(),
        2,
        "merge must retain one HiddenService record per distinct owner_pubkey"
    );
    assert!(best
        .iter()
        .all(|r| r.record_type == ZeroDnsType::HiddenService));
}

// ── HsMessage tests ───────────────────────────────────────────────────────────

#[test]
fn introduce1_roundtrip() {
    let msg = HsMessage::Introduce1 {
        service_pubkey: [0x11u8; 32],
        encrypted_payload: vec![0xAA, 0xBB, 0xCC],
    };
    let bytes = msg.to_bytes();
    assert_eq!(bytes[0], HS_MSG_INTRODUCE1);
    let msg2 = HsMessage::from_bytes(&bytes).expect("from_bytes must succeed");
    match msg2 {
        HsMessage::Introduce1 {
            service_pubkey,
            encrypted_payload,
        } => {
            assert_eq!(service_pubkey, [0x11u8; 32]);
            assert_eq!(encrypted_payload, vec![0xAA, 0xBB, 0xCC]);
        }
        _ => panic!("expected Introduce1"),
    }
}

#[test]
fn introduce2_roundtrip() {
    let msg = HsMessage::Introduce2 {
        encrypted_payload: vec![0x01, 0x02],
        intro_auth_tag: [0x55u8; 32],
        sequence: 42,
    };
    let bytes = msg.to_bytes();
    assert_eq!(bytes[0], HS_MSG_INTRODUCE2);
    let msg2 = HsMessage::from_bytes(&bytes).expect("from_bytes must succeed");
    match msg2 {
        HsMessage::Introduce2 {
            encrypted_payload,
            intro_auth_tag,
            sequence,
        } => {
            assert_eq!(encrypted_payload, vec![0x01, 0x02]);
            assert_eq!(intro_auth_tag, [0x55u8; 32]);
            assert_eq!(sequence, 42);
        }
        _ => panic!("expected Introduce2"),
    }
}

#[test]
fn rendezvous_establish_roundtrip() {
    let cookie = RendezvousCookie([0x77u8; 32]);
    let msg = HsMessage::RendezvousEstablish { cookie };
    let bytes = msg.to_bytes();
    assert_eq!(bytes[0], HS_MSG_RENDEZVOUS_ESTABLISH);
    let msg2 = HsMessage::from_bytes(&bytes).expect("from_bytes must succeed");
    match msg2 {
        HsMessage::RendezvousEstablish { cookie: c } => assert_eq!(c.0, [0x77u8; 32]),
        _ => panic!("expected RendezvousEstablish"),
    }
}

#[test]
fn rendezvous1_roundtrip() {
    let cookie = RendezvousCookie([0xAAu8; 32]);
    let msg = HsMessage::Rendezvous1 {
        cookie,
        service_eph_pk: [0xBBu8; 32],
        auth_tag: [0xCCu8; 32],
    };
    let bytes = msg.to_bytes();
    assert_eq!(bytes[0], HS_MSG_RENDEZVOUS1);
    let msg2 = HsMessage::from_bytes(&bytes).expect("from_bytes must succeed");
    match msg2 {
        HsMessage::Rendezvous1 {
            cookie: c,
            service_eph_pk,
            auth_tag,
        } => {
            assert_eq!(c.0, [0xAAu8; 32]);
            assert_eq!(service_eph_pk, [0xBBu8; 32]);
            assert_eq!(auth_tag, [0xCCu8; 32]);
        }
        _ => panic!("expected Rendezvous1"),
    }
}

#[test]
fn rendezvous2_roundtrip() {
    let msg = HsMessage::Rendezvous2 {
        service_eph_pk: [0xDDu8; 32],
        auth_tag: [0xEEu8; 32],
    };
    let bytes = msg.to_bytes();
    assert_eq!(bytes[0], HS_MSG_RENDEZVOUS2);
    let msg2 = HsMessage::from_bytes(&bytes).expect("from_bytes must succeed");
    match msg2 {
        HsMessage::Rendezvous2 {
            service_eph_pk,
            auth_tag,
        } => {
            assert_eq!(service_eph_pk, [0xDDu8; 32]);
            assert_eq!(auth_tag, [0xEEu8; 32]);
        }
        _ => panic!("expected Rendezvous2"),
    }
}

#[test]
fn rendezvous_joined_roundtrip() {
    let cookie = RendezvousCookie([0xFFu8; 32]);
    let msg = HsMessage::RendezvousJoined { cookie };
    let bytes = msg.to_bytes();
    assert_eq!(bytes[0], HS_MSG_RENDEZVOUS_JOINED);
    let msg2 = HsMessage::from_bytes(&bytes).expect("from_bytes must succeed");
    match msg2 {
        HsMessage::RendezvousJoined { cookie: c } => assert_eq!(c.0, [0xFFu8; 32]),
        _ => panic!("expected RendezvousJoined"),
    }
}

#[test]
fn introduce_register_roundtrip() {
    let msg = HsMessage::IntroduceRegister {
        service_pubkey: [0x12u8; 32],
        intro_auth_pubkey: [0x34u8; 32],
    };
    let bytes = msg.to_bytes();
    assert_eq!(bytes[0], HS_MSG_INTRODUCE_REGISTER);
    let msg2 = HsMessage::from_bytes(&bytes).expect("from_bytes must succeed");
    match msg2 {
        HsMessage::IntroduceRegister {
            service_pubkey,
            intro_auth_pubkey,
        } => {
            assert_eq!(service_pubkey, [0x12u8; 32]);
            assert_eq!(intro_auth_pubkey, [0x34u8; 32]);
        }
        _ => panic!("expected IntroduceRegister"),
    }
}

#[test]
fn introduce_register_ack_roundtrip() {
    let msg = HsMessage::IntroduceRegisterAck {
        service_pubkey: [0x56u8; 32],
    };
    let bytes = msg.to_bytes();
    assert_eq!(bytes[0], HS_MSG_INTRODUCE_REGISTER_ACK);
    let msg2 = HsMessage::from_bytes(&bytes).expect("from_bytes must succeed");
    match msg2 {
        HsMessage::IntroduceRegisterAck { service_pubkey } => {
            assert_eq!(service_pubkey, [0x56u8; 32]);
        }
        _ => panic!("expected IntroduceRegisterAck"),
    }
}

#[test]
fn from_bytes_empty_returns_none() {
    assert!(
        HsMessage::from_bytes(&[]).is_none(),
        "from_bytes on empty slice must return None"
    );
}

#[test]
fn from_bytes_wrong_discriminator_returns_none() {
    // 0x99 is not a known HS_MSG_* discriminator
    let bytes = vec![0x99u8, 0x00, 0x00, 0x00];
    assert!(
        HsMessage::from_bytes(&bytes).is_none(),
        "from_bytes with unknown discriminator must return None"
    );
}
