use ed25519_dalek::SigningKey;
use zero_protocol::zero_dns::{
    merge_find_value_records, DhtValueStore, HiddenServiceDescriptor, IntroductionPoint,
    StoreResult, ZeroDnsRecord, ZeroDnsType, DESCRIPTOR_LIFETIME_SECS,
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

fn rand_sk() -> TestId {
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

#[test]
fn descriptor_as_dns_record_has_type_8() {
    let sk = rand_sk();
    let vk = sk.verifying_key().to_bytes();
    let dh_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let dh_pk = x25519_dalek::PublicKey::from(&dh_sk).to_bytes();
    let ips: Vec<_> = (1..=3).map(make_ip).collect();
    // Use current time so v3 freshness check passes (created_at must be recent).
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let desc = HiddenServiceDescriptor::seal(&ips, &vk, &dh_pk, now, &sk.keys()).unwrap();
    let rec = ZeroDnsRecord {
        version: 1,
        domain: hex::encode(HiddenServiceDescriptor::dht_key(&vk)),
        record_type: ZeroDnsType::HiddenService,
        value: hex::encode(desc.to_bytes()),
        ttl: DESCRIPTOR_LIFETIME_SECS,
        owner_pubkey: vk,
        timestamp: now,
        signature: [0u8; 64],
    };
    assert_eq!(rec.record_type as u8, 8);
    let raw = hex::decode(&rec.value).unwrap();
    let desc2 = HiddenServiceDescriptor::from_bytes(&raw).unwrap();
    assert!(desc2.verify());
    assert_eq!(desc2.open().unwrap().len(), 3);
}

#[test]
fn descriptor_dht_key_deterministic() {
    let pk = [0xABu8; 32];
    assert_eq!(
        HiddenServiceDescriptor::dht_key(&pk),
        HiddenServiceDescriptor::dht_key(&pk)
    );
}

#[test]
fn descriptor_dht_key_distinct_for_different_pubkeys() {
    let pk1 = [0x01u8; 32];
    let pk2 = [0x02u8; 32];
    assert_ne!(
        HiddenServiceDescriptor::dht_key(&pk1),
        HiddenServiceDescriptor::dht_key(&pk2)
    );
}

#[test]
fn hidden_service_ttl_above_max_rejected() {
    let sk = rand_sk();
    let vk = sk.verifying_key().to_bytes();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut r = ZeroDnsRecord {
        version: 1,
        domain: "blog.zero".into(),
        record_type: ZeroDnsType::HiddenService,
        value: "x".into(),
        ttl: DESCRIPTOR_LIFETIME_SECS + 1,
        owner_pubkey: vk,
        timestamp: ts,
        signature: [0u8; 64],
    };
    r.sign(&sk);
    assert!(matches!(
        DhtValueStore::new().try_store(r),
        StoreResult::Rejected(_)
    ));
}

#[test]
fn hidden_service_ttl_at_max_accepted() {
    let sk = rand_sk();
    let vk = sk.verifying_key().to_bytes();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut r = ZeroDnsRecord {
        version: 1,
        domain: "blog.zero".into(),
        record_type: ZeroDnsType::HiddenService,
        value: "x".into(),
        ttl: DESCRIPTOR_LIFETIME_SECS,
        owner_pubkey: vk,
        timestamp: ts,
        signature: [0u8; 64],
    };
    r.sign(&sk);
    assert!(matches!(
        DhtValueStore::new().try_store(r),
        StoreResult::Accepted
    ));
}

#[test]
fn two_hs_records_different_owners_both_stored() {
    let sk1 = rand_sk();
    let sk2 = rand_sk();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let make_rec = |sk: &SigningKey| {
        let vk = sk.verifying_key().to_bytes();
        let mut r = ZeroDnsRecord {
            version: 1,
            domain: "dir.zero".into(),
            record_type: ZeroDnsType::HiddenService,
            value: hex::encode(vk),
            ttl: 3600,
            owner_pubkey: vk,
            timestamp: ts,
            signature: [0u8; 64],
        };
        r.sign(sk);
        r
    };
    let mut best = vec![make_rec(&sk1)];
    merge_find_value_records(&mut best, vec![make_rec(&sk2)]);
    assert_eq!(
        best.len(),
        2,
        "two different-owner HiddenService records must both survive merge"
    );
}
