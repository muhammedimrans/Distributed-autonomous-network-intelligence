//! P4-8 / ADR 0046: hidden-service descriptors are dual-signed, and a
//! client binds them to the address it resolved.
//!
//! `spec/vectors/hs_descriptor_v4.json` was written before this code and
//! its layout is pure concatenation, so these tests pin an independently
//! derived byte layout rather than whatever the implementation emits.

use serde_json::Value;

use zero_protocol::crypto::{MLDSA65_PK_LEN, MLDSA65_SIG_LEN};
use zero_protocol::hidden_service::HsIdentity;
use zero_protocol::hs_v3::HsAddressV3;
use zero_protocol::zero_dns::{HiddenServiceDescriptor, IntroductionPoint, DESCRIPTOR_VERSION_V4};

fn vectors() -> Value {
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
    (0..3u8)
        .map(|i| IntroductionPoint {
            node_id: [i + 1; 32],
            address: format!("198.18.0.{}:9000", i + 1),
            x25519_pk: [i + 10; 32],
            signing_pk: [i + 20; 32],
            intro_auth_pubkey: [i + 30; 32],
        })
        .collect()
}

fn sealed_v4(id: &HsIdentity) -> HiddenServiceDescriptor {
    HiddenServiceDescriptor::seal_v4(
        &intro_points(),
        &id.verifying_key,
        &id.dh_pubkey,
        now(),
        &id.signing_key,
        1,
        &id.ml_dsa_65_seed,
        &id.ml_dsa_65_pk,
    )
    .expect("seal a v4 descriptor")
}

#[test]
fn the_vector_pins_the_constants_the_code_uses() {
    let v = vectors();
    let c = &v["constants"];
    assert_eq!(
        c["descriptor_version_v4"].as_u64().unwrap() as u8,
        DESCRIPTOR_VERSION_V4
    );
    assert_eq!(
        c["ml_dsa_65_pk_len"].as_u64().unwrap() as usize,
        MLDSA65_PK_LEN
    );
    assert_eq!(
        c["ml_dsa_65_sig_len"].as_u64().unwrap() as usize,
        MLDSA65_SIG_LEN
    );
}

#[test]
fn the_signed_body_matches_the_vector_layout_byte_for_byte() {
    // The vector's example body is plain concatenation of listed fields,
    // so it can be rebuilt here from the same inputs and compared. If a
    // field ever moves, this fails rather than silently changing what
    // every signature covers.
    let v = vectors();
    let ex = &v["example_unsigned"];
    let inputs = &ex["inputs"];

    let service_pk: [u8; 32] = hex::decode(inputs["service_pubkey_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let dh_pk: [u8; 32] = hex::decode(inputs["service_dh_pubkey_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let nonce: [u8; 16] = hex::decode(inputs["nonce_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let enc = hex::decode(inputs["encrypted_intro_points_hex"].as_str().unwrap()).unwrap();
    let ml_pk: Vec<u8> = (0..MLDSA65_PK_LEN)
        .map(|i| ((i * 7 + 3) & 0xFF) as u8)
        .collect();

    let desc = HiddenServiceDescriptor {
        version: DESCRIPTOR_VERSION_V4,
        service_pubkey: service_pk,
        service_dh_pubkey: dh_pk,
        ml_kem_pubkey: None,
        nonce,
        sequence: inputs["sequence"].as_u64().unwrap(),
        created_at: inputs["created_at"].as_u64().unwrap(),
        lifetime: inputs["lifetime"].as_u64().unwrap() as u32,
        encrypted_intro_points: enc,
        signature: [0u8; 64],
        ml_dsa_65_pk: Some(ml_pk),
        ml_dsa_65_sig: None,
    };

    let body = desc.to_bytes_unsigned();
    assert_eq!(
        body.len(),
        ex["total_len"].as_u64().unwrap() as usize,
        "signed body length must match the vector"
    );
    assert_eq!(
        hex::encode(&body[..32]),
        ex["first_32_bytes_hex"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(&body[body.len() - 32..]),
        ex["last_32_bytes_hex"].as_str().unwrap(),
        "the body must end with the ML-DSA-65 key — if it ends elsewhere, the key is \
         outside the signed region"
    );

    let digest = {
        use blake2::{Blake2b, Digest};
        type B = Blake2b<blake2::digest::consts::U32>;
        let mut h = B::new();
        h.update(&body);
        hex::encode(h.finalize())
    };
    assert_eq!(
        digest,
        ex["blake2b256_hex"].as_str().unwrap(),
        "the whole signed body must hash to the vector's digest"
    );
}

#[test]
fn the_dht_key_matches_the_vector_and_is_not_versioned() {
    let v = vectors();
    let pk: [u8; 32] = hex::decode(v["dht_key"]["service_pubkey_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(
        hex::encode(HiddenServiceDescriptor::dht_key(&pk)),
        v["dht_key"]["key_hex"].as_str().unwrap(),
        "a v4 descriptor must land at the same DHT key as the v3 it replaces"
    );
}

#[test]
fn a_sealed_v4_descriptor_round_trips_and_verifies() {
    let id = HsIdentity::generate();
    let desc = sealed_v4(&id);

    assert_eq!(desc.version, DESCRIPTOR_VERSION_V4);
    assert_eq!(desc.ml_dsa_65_pk.as_ref().unwrap().len(), MLDSA65_PK_LEN);
    assert_eq!(desc.ml_dsa_65_sig.as_ref().unwrap().len(), MLDSA65_SIG_LEN);
    assert!(desc.verify(), "a freshly sealed descriptor must verify");

    let bytes = desc.to_bytes();
    let back = HiddenServiceDescriptor::from_bytes(&bytes).expect("round trip");
    assert_eq!(back.version, DESCRIPTOR_VERSION_V4);
    assert_eq!(back.ml_dsa_65_pk, desc.ml_dsa_65_pk);
    assert_eq!(back.ml_dsa_65_sig, desc.ml_dsa_65_sig);
    assert_eq!(back.service_pubkey, desc.service_pubkey);
    assert!(back.verify(), "a decoded descriptor must verify too");
}

#[test]
fn either_signature_failing_rejects_the_whole_descriptor() {
    // The point of two signatures is that one surviving is not enough.
    // "One of the two held" is exactly the state an adversary who has
    // broken a single primitive wants a verifier to accept.
    let id = HsIdentity::generate();

    let mut ed_broken = sealed_v4(&id);
    ed_broken.signature[0] ^= 0x01;
    assert!(
        !ed_broken.verify(),
        "a corrupted Ed25519 signature must reject even though ML-DSA-65 still verifies"
    );

    let mut pq_broken = sealed_v4(&id);
    if let Some(sig) = pq_broken.ml_dsa_65_sig.as_mut() {
        sig[0] ^= 0x01;
    }
    assert!(
        !pq_broken.verify(),
        "a corrupted ML-DSA-65 signature must reject even though Ed25519 still verifies"
    );
}

#[test]
fn a_v4_descriptor_missing_its_post_quantum_half_is_rejected() {
    let id = HsIdentity::generate();

    let mut no_sig = sealed_v4(&id);
    no_sig.ml_dsa_65_sig = None;
    assert!(
        !no_sig.verify(),
        "v4 without a PQ signature must not verify"
    );

    let mut no_key = sealed_v4(&id);
    no_key.ml_dsa_65_pk = None;
    assert!(!no_key.verify(), "v4 without a PQ key must not verify");
}

#[test]
fn substituting_the_post_quantum_key_breaks_both_signatures() {
    // The key lives inside the signed body precisely so this cannot work:
    // an adversary holding a forged Ed25519 signature still cannot swap in
    // an ML-DSA-65 key of its own.
    let real = HsIdentity::generate();
    let impostor = HsIdentity::generate();

    let mut swapped = sealed_v4(&real);
    swapped.ml_dsa_65_pk = Some(impostor.ml_dsa_65_pk.clone());
    assert!(
        !swapped.verify(),
        "swapping the ML-DSA-65 key must invalidate the descriptor"
    );

    // And even re-signing with the impostor's PQ key does not help: the
    // Ed25519 signature covers the key field too.
    swapped.ml_dsa_65_sig = zero_protocol::crypto::ml_dsa65_sign(
        &impostor.ml_dsa_65_seed,
        &swapped.to_bytes_unsigned(),
    );
    assert!(
        !swapped.verify(),
        "the Ed25519 signature must also cover the ML-DSA-65 key, so re-signing the PQ half \
         alone cannot rescue a substitution"
    );
}

#[test]
fn a_descriptor_verifies_against_the_address_that_commits_to_it() {
    let id = HsIdentity::generate();
    let addr = HsAddressV3::parse_address(&id.onion_address()).unwrap();
    let desc = sealed_v4(&id);

    assert!(
        desc.verify_for_address(&addr),
        "a service's own descriptor must verify against its own address"
    );
}

#[test]
fn a_valid_descriptor_for_a_different_service_is_refused() {
    // This is the check `verify()` alone cannot make. The impostor's
    // descriptor is perfectly well-formed and correctly signed — it is
    // simply not the descriptor for the name the user asked for.
    let real = HsIdentity::generate();
    let impostor = HsIdentity::generate();
    let real_addr = HsAddressV3::parse_address(&real.onion_address()).unwrap();
    let impostor_desc = sealed_v4(&impostor);

    assert!(
        impostor_desc.verify(),
        "precondition: the impostor's descriptor is internally valid"
    );
    assert!(
        !impostor_desc.verify_for_address(&real_addr),
        "a descriptor not committed to by the address must be refused"
    );
}

#[test]
fn an_older_descriptor_version_is_refused_for_an_address_bearing_service() {
    // The downgrade that matters. A v3 descriptor is Ed25519-only; if a
    // client accepted one for a service whose address commits to a
    // post-quantum key, an adversary who broke Ed25519 would just publish
    // v3 and the post-quantum key would protect nothing.
    let id = HsIdentity::generate();
    let addr = HsAddressV3::parse_address(&id.onion_address()).unwrap();

    let v3 = HiddenServiceDescriptor::seal_with_sequence(
        &intro_points(),
        &id.verifying_key,
        &id.dh_pubkey,
        now(),
        &id.signing_key,
        1,
    )
    .expect("seal a v3 descriptor");

    assert!(
        v3.verify(),
        "precondition: the v3 descriptor is valid on its own terms"
    );
    assert!(
        !v3.verify_for_address(&addr),
        "a v3 descriptor must be refused for a service whose address commits to a \
         post-quantum key — accepting it is a silent downgrade"
    );
}

#[test]
fn a_truncated_v4_descriptor_does_not_decode_as_a_shorter_valid_one() {
    // A descriptor missing its post-quantum half must fail to decode, not
    // decode as something weaker.
    let id = HsIdentity::generate();
    let bytes = sealed_v4(&id).to_bytes();

    for cut in [
        bytes.len() - 1,
        bytes.len() - MLDSA65_SIG_LEN,
        bytes.len() - MLDSA65_SIG_LEN - 32,
        bytes.len() - MLDSA65_SIG_LEN - MLDSA65_PK_LEN,
    ] {
        assert!(
            HiddenServiceDescriptor::from_bytes(&bytes[..cut]).is_none(),
            "a v4 descriptor truncated to {cut} bytes must not decode"
        );
    }
}

#[test]
fn v4_is_what_a_hidden_service_actually_publishes() {
    // Guards the wiring, not just the type: whatever `seal_v4` can do is
    // irrelevant if the publishing path still calls `seal`.
    let src = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/hs/hidden_service.rs"
    ))
    .expect("read hidden_service.rs");
    assert!(
        src.contains("HiddenServiceDescriptor::seal_v4("),
        "the publishing path must seal v4 descriptors"
    );
}
