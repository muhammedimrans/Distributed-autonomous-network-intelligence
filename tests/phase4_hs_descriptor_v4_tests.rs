//! P4-8 / ADR 0049: dual-signed (ML-DSA-65 + Ed25519) hidden-service
//! descriptors, and the DHT record that carries them.
//!
//! `spec/vectors/hs_descriptor_v4.json` was written before the code; its
//! `no_ml_kem` case was assembled independently in Python and checked by
//! hand, so the layout tests pin an independently derived format. The
//! signature tests then check behaviour the vector cannot hold: that a
//! post-quantum forger who owns the service's Ed25519 key still cannot pass
//! for the service.

use blake2::{Blake2b, Digest};
use serde_json::Value;

use zero_protocol::hidden_service::HsIdentity;
use zero_protocol::hs_v3::HsAddressV3;
use zero_protocol::zero_dns::{
    select_valid_descriptor, validate_hs_descriptor_record, DhtValueStore, HiddenServiceDescriptor,
    HsSigningKeys, IntroductionPoint, StoreResult, ZeroDnsRecord, DESCRIPTOR_VERSION_V3,
    DESCRIPTOR_VERSION_V4, HS_DESC_V4_SIG_LABEL,
};

type Blake2b256 = Blake2b<blake2::digest::consts::U32>;

fn vector() -> Value {
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/spec/vectors/hs_descriptor_v4.json"
    ))
    .expect("read hs_descriptor_v4.json");
    serde_json::from_str(&raw).expect("parse hs_descriptor_v4.json")
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn intro_points() -> Vec<IntroductionPoint> {
    (1..=3u8)
        .map(|i| IntroductionPoint {
            node_id: [i; 32],
            address: format!("10.0.0.{i}:9001"),
            x25519_pk: [i + 10; 32],
            signing_pk: [i + 20; 32],
            intro_auth_pubkey: [i + 30; 32],
        })
        .collect()
}

fn seal(id: &HsIdentity, sequence: u64) -> HiddenServiceDescriptor {
    HiddenServiceDescriptor::seal_with_sequence(
        &intro_points(),
        &id.verifying_key,
        &id.dh_pubkey,
        now(),
        &id.signing_keys(),
        sequence,
    )
    .expect("seal")
}

fn record_for(id: &HsIdentity, d: &HiddenServiceDescriptor) -> ZeroDnsRecord {
    d.to_dht_record(&id.signing_key, now())
}

fn bytes_field(v: &Value) -> Vec<u8> {
    let byte = u8::from_str_radix(v["byte"].as_str().unwrap(), 16).unwrap();
    vec![byte; v["repeat"].as_u64().unwrap() as usize]
}

fn arr<const N: usize>(v: Vec<u8>) -> [u8; N] {
    v.try_into().expect("length")
}

// ── The vector: layout ───────────────────────────────────────────────────────

#[test]
fn every_vector_layout_case_encodes_to_its_published_bytes() {
    let v = vector();
    assert_eq!(
        v["constants"]["sig_label"].as_str().unwrap().as_bytes(),
        HS_DESC_V4_SIG_LABEL
    );
    assert_eq!(
        v["constants"]["sig_label_len"].as_u64().unwrap() as usize,
        HS_DESC_V4_SIG_LABEL.len()
    );
    let cases = v["layout_cases"].as_array().unwrap();
    assert!(!cases.is_empty());

    for c in cases {
        let name = c["name"].as_str().unwrap();
        let f = &c["fields"];
        let ml_kem: Option<[u8; 1184]> = if f["ml_kem_pubkey"].is_null() {
            None
        } else {
            Some(arr(bytes_field(&f["ml_kem_pubkey"])))
        };
        let d = HiddenServiceDescriptor {
            version: DESCRIPTOR_VERSION_V4,
            service_pubkey: arr(bytes_field(&f["service_pubkey"])),
            service_dh_pubkey: arr(bytes_field(&f["service_dh_pubkey"])),
            ml_kem_pubkey: ml_kem,
            nonce: arr(bytes_field(&f["nonce"])),
            sequence: f["sequence"].as_u64().unwrap(),
            created_at: f["created_at"].as_u64().unwrap(),
            lifetime: f["lifetime"].as_u64().unwrap() as u32,
            encrypted_intro_points: hex::decode(f["encrypted_intro_points_hex"].as_str().unwrap())
                .unwrap(),
            ml_dsa_65_pk: bytes_field(&f["ml_dsa_65_pk"]),
            signature: [0u8; 64],
            ml_dsa_65_sig: vec![0u8; 3309],
        };

        let unsigned = d.to_bytes_unsigned();
        assert_eq!(
            unsigned.len() as u64,
            c["unsigned_len"].as_u64().unwrap(),
            "{name}: unsigned length"
        );
        assert_eq!(
            d.to_bytes().len() as u64,
            c["wire_len"].as_u64().unwrap(),
            "{name}: wire length"
        );
        let msg = d.signed_message();
        assert_eq!(
            msg.len() as u64,
            c["signed_message_len"].as_u64().unwrap(),
            "{name}: signed message length"
        );
        assert!(msg.starts_with(HS_DESC_V4_SIG_LABEL), "{name}: label first");

        // Offsets, checked against the field bytes the vector names.
        let o = &c["offsets"];
        let at = |k: &str| o[k].as_u64().unwrap() as usize;
        assert_eq!(unsigned[at("version")], 4, "{name}: version byte");
        assert_eq!(
            &unsigned[at("service_pubkey")..at("service_pubkey") + 32],
            &d.service_pubkey
        );
        assert_eq!(
            &unsigned[at("service_dh_pubkey")..at("service_dh_pubkey") + 32],
            &d.service_dh_pubkey
        );
        assert_eq!(unsigned[at("ml_kem_flag")], d.ml_kem_pubkey.is_some() as u8);
        assert_eq!(&unsigned[at("nonce")..at("nonce") + 16], &d.nonce);
        assert_eq!(
            &unsigned[at("sequence")..at("sequence") + 8],
            &d.sequence.to_le_bytes()
        );
        assert_eq!(
            &unsigned[at("created_at")..at("created_at") + 8],
            &d.created_at.to_le_bytes()
        );
        assert_eq!(
            &unsigned[at("lifetime")..at("lifetime") + 4],
            &d.lifetime.to_le_bytes()
        );
        assert_eq!(
            &unsigned[at("enc_len")..at("enc_len") + 4],
            &(d.encrypted_intro_points.len() as u32).to_le_bytes()
        );
        assert_eq!(
            &unsigned[at("encrypted_intro_points")
                ..at("encrypted_intro_points") + d.encrypted_intro_points.len()],
            &d.encrypted_intro_points[..]
        );
        assert_eq!(&unsigned[at("ml_dsa_65_pk")..], &d.ml_dsa_65_pk[..]);

        // The digests were computed over bytes assembled independently of
        // this code.
        let h = |b: &[u8]| hex::encode(Blake2b256::digest(b));
        assert_eq!(
            h(&unsigned),
            c["unsigned_blake2b256_hex"].as_str().unwrap(),
            "{name}: unsigned digest"
        );
        assert_eq!(
            h(&msg),
            c["signed_message_blake2b256_hex"].as_str().unwrap(),
            "{name}: signed-message digest"
        );
    }
}

// ── Seal, parse, verify ──────────────────────────────────────────────────────

#[test]
fn a_sealed_descriptor_is_v4_round_trips_and_verifies_for_its_own_address() {
    let id = HsIdentity::generate();
    let d = seal(&id, 5);
    assert_eq!(d.version, DESCRIPTOR_VERSION_V4);
    assert_eq!(d.ml_dsa_65_pk, id.ml_dsa_65_pk);
    assert!(d.verify());
    assert!(d.verify_for_address(&id.address()));

    let parsed = HiddenServiceDescriptor::from_bytes(&d.to_bytes()).expect("parse");
    assert_eq!(parsed.to_bytes(), d.to_bytes());
    assert!(parsed.verify_for_address(&id.address()));
    assert_eq!(parsed.address(), id.address());
}

#[test]
fn a_v4_descriptor_has_exactly_one_encoding() {
    let id = HsIdentity::generate();
    let mut wire = seal(&id, 1).to_bytes();
    wire.push(0);
    assert!(
        HiddenServiceDescriptor::from_bytes(&wire).is_none(),
        "a trailing byte must not give the same descriptor a second encoding"
    );
    let short = &seal(&id, 1).to_bytes()[..seal(&id, 1).to_bytes().len() - 1];
    assert!(HiddenServiceDescriptor::from_bytes(short).is_none());
}

#[test]
fn both_signatures_are_required() {
    let id = HsIdentity::generate();
    let good = seal(&id, 1);

    let mut d = good.clone();
    d.signature[0] ^= 1;
    assert!(!d.verify(), "a bad Ed25519 signature must fail");

    let mut d = good.clone();
    d.ml_dsa_65_sig[0] ^= 1;
    assert!(!d.verify(), "a bad ML-DSA-65 signature must fail");

    let mut d = good.clone();
    d.ml_dsa_65_sig.clear();
    assert!(!d.verify(), "a missing ML-DSA-65 signature must fail");

    let mut d = good.clone();
    d.ml_dsa_65_sig.pop();
    assert!(!d.verify(), "a short ML-DSA-65 signature must fail");
}

#[test]
fn every_signed_field_is_covered() {
    let id = HsIdentity::generate();
    let good = seal(&id, 1);
    let mut t = good.clone();
    t.encrypted_intro_points[0] ^= 1;
    assert!(!t.verify(), "intro points are signed");
    let mut t = good.clone();
    t.sequence += 1;
    assert!(!t.verify(), "sequence is signed");
    let mut t = good.clone();
    t.lifetime += 1;
    assert!(!t.verify(), "lifetime is signed");
    let mut t = good.clone();
    t.nonce[0] ^= 1;
    assert!(!t.verify(), "nonce is signed");
    let mut t = good.clone();
    t.ml_dsa_65_pk[0] ^= 1;
    assert!(!t.verify(), "the ML-DSA key is part of the signed body");
}

#[test]
fn an_ed25519_only_descriptor_is_refused() {
    let id = HsIdentity::generate();
    let mut d = seal(&id, 1);
    d.version = DESCRIPTOR_VERSION_V3;
    assert!(
        !d.verify(),
        "a v3 (Ed25519-only) descriptor must not verify"
    );
    d.version = 5;
    assert!(!d.verify(), "an unknown future version must not verify");
}

#[test]
fn a_stale_descriptor_is_refused() {
    let id = HsIdentity::generate();
    let d = HiddenServiceDescriptor::seal_with_sequence(
        &intro_points(),
        &id.verifying_key,
        &id.dh_pubkey,
        now() - 3 * 3600,
        &id.signing_keys(),
        1,
    )
    .unwrap();
    assert!(!d.verify());
}

#[test]
fn seal_refuses_keys_that_are_not_the_services_own() {
    let id = HsIdentity::generate();
    let other = HsIdentity::generate();
    // Ed25519 key of someone else.
    assert!(HiddenServiceDescriptor::seal(
        &intro_points(),
        &id.verifying_key,
        &id.dh_pubkey,
        now(),
        &other.signing_keys()
    )
    .is_none());
    // ML-DSA seed that does not belong to the stated public key.
    let mismatched = HsSigningKeys {
        ed25519: &id.signing_key,
        ml_dsa_65_seed: &other.ml_dsa_65_seed,
        ml_dsa_65_pk: &id.ml_dsa_65_pk,
    };
    assert!(HiddenServiceDescriptor::seal(
        &intro_points(),
        &id.verifying_key,
        &id.dh_pubkey,
        now(),
        &mismatched
    )
    .is_none());
}

// ── The point of the change ──────────────────────────────────────────────────

/// An adversary who can forge Ed25519 holds the service's Ed25519 key but not
/// its ML-DSA-65 seed. It can mint a descriptor that is perfectly consistent
/// under ITS OWN ML-DSA key. `verify()` alone cannot tell; the address can.
fn forged_by_ed25519_holder(victim: &HsIdentity) -> (HsIdentity, HiddenServiceDescriptor) {
    let attacker = HsIdentity::generate();
    let keys = HsSigningKeys {
        ed25519: &victim.signing_key,
        ml_dsa_65_seed: &attacker.ml_dsa_65_seed,
        ml_dsa_65_pk: &attacker.ml_dsa_65_pk,
    };
    let forged = HiddenServiceDescriptor::seal_with_sequence(
        &intro_points(),
        &victim.verifying_key,
        &victim.dh_pubkey,
        now(),
        &keys,
        99,
    )
    .expect("attacker can seal under its own ML-DSA key");
    (attacker, forged)
}

#[test]
fn an_ed25519_forger_cannot_pass_for_the_service() {
    let victim = HsIdentity::generate();
    let (_attacker, forged) = forged_by_ed25519_holder(&victim);
    assert!(
        forged.verify(),
        "the forgery is internally consistent, which is exactly why verify() is not enough"
    );
    assert!(
        !forged.verify_for_address(&victim.address()),
        "the address commits to the victim's ML-DSA key, so the forgery must be refused"
    );
    assert!(seal(&victim, 1).verify_for_address(&victim.address()));
}

// ── The DHT record ───────────────────────────────────────────────────────────

#[test]
fn a_genuine_record_validates_and_is_stored_under_the_address() {
    let id = HsIdentity::generate();
    let d = seal(&id, 3);
    let rec = record_for(&id, &d);
    assert_eq!(rec.domain, id.address().to_onion_address());
    assert_eq!(rec.version, 3);
    assert_eq!(rec.owner_pubkey, id.verifying_key);

    let got = validate_hs_descriptor_record(&rec, &id.address()).expect("valid");
    assert_eq!(got.to_bytes(), d.to_bytes());

    let mut store = DhtValueStore::new();
    assert!(matches!(
        store.try_store(rec.clone()),
        StoreResult::Accepted
    ));
    let key = zero_protocol::zero_dns::dht_key_for_domain(&rec.domain);
    assert_eq!(store.get(&key).len(), 1);
}

/// One mutation per name in the vector's `must_reject` list.
fn mutations() -> Vec<(
    &'static str,
    Box<dyn Fn(&HsIdentity) -> (ZeroDnsRecord, HsAddressV3)>,
)> {
    type Case = (
        &'static str,
        Box<dyn Fn(&HsIdentity) -> (ZeroDnsRecord, HsAddressV3)>,
    );
    let mut v: Vec<Case> = Vec::new();
    v.push((
        "domain_not_canonical",
        Box::new(|id| {
            let mut r = record_for(id, &seal(id, 1));
            r.domain = r.domain.to_uppercase().replace(".ZERO", ".zero");
            (r, id.address())
        }),
    ));
    v.push((
        "value_not_hex",
        Box::new(|id| {
            let mut r = record_for(id, &seal(id, 1));
            r.value = "zz".repeat(10);
            (r, id.address())
        }),
    ));
    v.push((
        "descriptor_version_3",
        Box::new(|id| {
            let mut d = seal(id, 1);
            d.version = DESCRIPTOR_VERSION_V3;
            let r = record_for(id, &d);
            (r, id.address())
        }),
    ));
    v.push((
        "ml_dsa_key_swapped",
        Box::new(|id| {
            // The Ed25519 holder's forgery, wrapped in a record under the
            // victim's address.
            let (_a, forged) = forged_by_ed25519_holder(id);
            let mut r = record_for(id, &forged);
            r.domain = id.address().to_onion_address();
            (r, id.address())
        }),
    ));
    v.push((
        "ed25519_key_swapped",
        Box::new(|id| {
            let other = HsIdentity::generate();
            let d = seal(&other, 1);
            let mut r = record_for(&other, &d);
            r.domain = id.address().to_onion_address();
            (r, id.address())
        }),
    ));
    v.push((
        "owner_not_service_key",
        Box::new(|id| {
            let mut r = record_for(id, &seal(id, 1));
            r.owner_pubkey = [9u8; 32];
            (r, id.address())
        }),
    ));
    v.push((
        "version_not_sequence",
        Box::new(|id| {
            // A replay of the genuine sequence-1 descriptor under a larger
            // record version, to win the "newest record" comparison.
            let mut r = record_for(id, &seal(id, 1));
            r.version = 1_000;
            (r, id.address())
        }),
    ));
    v.push((
        "ttl_exceeds_lifetime",
        Box::new(|id| {
            let mut r = record_for(id, &seal(id, 1));
            r.ttl = 14_400 + 1;
            (r, id.address())
        }),
    ));
    v.push((
        "ml_dsa_signature_tampered",
        Box::new(|id| {
            let mut d = seal(id, 1);
            d.ml_dsa_65_sig[10] ^= 1;
            (record_for(id, &d), id.address())
        }),
    ));
    v.push((
        "ed25519_signature_tampered",
        Box::new(|id| {
            let mut d = seal(id, 1);
            d.signature[10] ^= 1;
            (record_for(id, &d), id.address())
        }),
    ));
    v.push((
        "body_tampered",
        Box::new(|id| {
            let mut d = seal(id, 1);
            d.encrypted_intro_points[0] ^= 1;
            (record_for(id, &d), id.address())
        }),
    ));
    v.push((
        "tombstone",
        Box::new(|id| {
            let mut r = record_for(id, &seal(id, 1));
            r.value = String::new();
            r.ttl = 0;
            (r, id.address())
        }),
    ));
    v
}

#[test]
fn the_mutation_table_covers_exactly_the_vectors_must_reject_list() {
    let v = vector();
    let mut named: Vec<String> = v["record_rules"]["must_reject"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_string())
        .collect();
    let mut have: Vec<String> = mutations().iter().map(|(n, _)| n.to_string()).collect();
    named.sort();
    have.sort();
    assert_eq!(
        named, have,
        "every must_reject name needs a test, and no extra"
    );
}

#[test]
fn every_must_reject_case_is_refused_by_validation_and_by_the_store() {
    let id = HsIdentity::generate();
    for (name, build) in mutations() {
        let (mut rec, addr) = build(&id);
        assert!(
            validate_hs_descriptor_record(&rec, &addr).is_err(),
            "{name}: validate_hs_descriptor_record must refuse"
        );

        // Re-sign the envelope with the service's key, so a stale envelope
        // signature cannot be what rejects it: the store's descriptor rule
        // must be the one saying no. (A record owned by another key cannot be
        // re-signed here, and a non-canonical domain parses as no address, so
        // those three are covered by validation above.)
        rec.sign(&id.signing_key);
        if matches!(
            name,
            "owner_not_service_key" | "domain_not_canonical" | "ed25519_key_swapped"
        ) {
            continue;
        }
        match DhtValueStore::new().try_store(rec) {
            StoreResult::Rejected(why) => assert_ne!(
                why, "invalid signature or stale record",
                "{name}: rejected by the envelope check, not by the descriptor rule"
            ),
            StoreResult::Accepted => panic!("{name}: the store accepted it"),
        }
    }
}

#[test]
fn a_record_forged_with_the_services_ed25519_key_is_rejected_by_a_dht_node() {
    // The squat the old record domain allowed: put a record at the victim's
    // slot, signed (envelope and descriptor) with the victim's Ed25519 key.
    let victim = HsIdentity::generate();
    let (_a, forged) = forged_by_ed25519_holder(&victim);
    let mut rec = forged.to_dht_record(&victim.signing_key, now());
    rec.domain = victim.address().to_onion_address();
    rec.sign(&victim.signing_key); // the envelope signature is VALID
    assert!(rec.verify(), "the classical envelope check alone passes");

    let mut store = DhtValueStore::new();
    assert!(
        matches!(store.try_store(rec), StoreResult::Rejected(_)),
        "the descriptor's keys do not commit to the address, so the node must refuse it"
    );
    // The real service can still publish afterwards: the slot was not squatted.
    let real = record_for(&victim, &seal(&victim, 1));
    assert!(matches!(store.try_store(real), StoreResult::Accepted));
}

#[test]
fn a_tombstone_cannot_delete_a_v3_descriptor() {
    let id = HsIdentity::generate();
    let mut store = DhtValueStore::new();
    assert!(matches!(
        store.try_store(record_for(&id, &seal(&id, 1))),
        StoreResult::Accepted
    ));
    let mut tomb = record_for(&id, &seal(&id, 2));
    tomb.value = String::new();
    tomb.ttl = 0;
    tomb.sign(&id.signing_key);
    assert!(matches!(store.try_store(tomb), StoreResult::Rejected(_)));
}

#[test]
fn a_replayed_old_descriptor_cannot_displace_a_newer_one() {
    let id = HsIdentity::generate();
    let mut store = DhtValueStore::new();
    assert!(matches!(
        store.try_store(record_for(&id, &seal(&id, 5))),
        StoreResult::Accepted
    ));
    // Old genuine descriptor (sequence 2) re-wrapped under version 50.
    let mut replay = record_for(&id, &seal(&id, 2));
    replay.version = 50;
    replay.sign(&id.signing_key);
    assert!(matches!(store.try_store(replay), StoreResult::Rejected(_)));
}

#[test]
fn lookup_takes_the_best_valid_record_not_the_highest_version() {
    let id = HsIdentity::generate();
    let good_old = record_for(&id, &seal(&id, 4));
    let good_new = record_for(&id, &seal(&id, 7));

    // A bad record with a huge version: the replayed-descriptor wrapper.
    let mut bad = record_for(&id, &seal(&id, 1));
    bad.version = 9_999;

    let picked = select_valid_descriptor(&[bad.clone(), good_old.clone()], &id.address())
        .expect("the valid record must win over the bad one with the larger version");
    assert_eq!(picked.sequence, 4);

    let picked = select_valid_descriptor(&[good_old, bad, good_new], &id.address()).unwrap();
    assert_eq!(picked.sequence, 7, "highest sequence among the valid ones");

    assert!(select_valid_descriptor(&[], &id.address()).is_none());
}
