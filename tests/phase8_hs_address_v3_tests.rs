//! P5-3 / ADR 0045: the hidden-service v3 self-authenticating address, and
//! the post-quantum identity half it commits to.
//!
//! The vector (`spec/vectors/hs_address_v3.json`) was written before this
//! code and one of its entries was verified by hand, so these tests pin an
//! independently-derived format rather than whatever the implementation
//! happens to produce.

use serde_json::Value;

use zero_protocol::hidden_service::HsIdentity;
use zero_protocol::hs_v3::{HsAddressV3, HS_TLD, HS_V3_VERSION};

fn vectors() -> Value {
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/spec/vectors/hs_address_v3.json"
    ))
    .expect("read hs_address_v3.json");
    serde_json::from_str(&raw).expect("parse hs_address_v3.json")
}

fn hex32(s: &str) -> [u8; 32] {
    let v = hex::decode(s).expect("hex");
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    out
}

#[test]
fn every_vector_case_encodes_to_its_published_address() {
    let v = vectors();
    let cases = v["cases"].as_array().expect("cases array");
    assert!(!cases.is_empty(), "the vector file must carry cases");

    for c in cases {
        let name = c["name"].as_str().unwrap();
        let ml_hash = hex32(c["ml_dsa_65_pk_hash_hex"].as_str().unwrap());
        let ed_pk = hex32(c["ed25519_pk_hex"].as_str().unwrap());

        let addr = HsAddressV3::new(ml_hash, ed_pk);

        assert_eq!(
            hex::encode(addr.checksum),
            c["checksum_hex"].as_str().unwrap(),
            "[{name}] checksum must match the vector, which was derived independently"
        );
        assert_eq!(
            addr.to_onion_address(),
            c["address"].as_str().unwrap(),
            "[{name}] encoded address must match the vector"
        );
    }
}

#[test]
fn every_vector_case_parses_back_to_its_inputs() {
    let v = vectors();
    for c in v["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let parsed = HsAddressV3::parse_address(c["address"].as_str().unwrap())
            .unwrap_or_else(|e| panic!("[{name}] parse failed: {e}"));
        assert_eq!(parsed.version, HS_V3_VERSION);
        assert_eq!(
            hex::encode(parsed.ml_dsa_65_pk_hash),
            c["ml_dsa_65_pk_hash_hex"].as_str().unwrap(),
            "[{name}] ML-DSA hash round trip"
        );
        assert_eq!(
            hex::encode(parsed.ed25519_pk),
            c["ed25519_pk_hex"].as_str().unwrap(),
            "[{name}] Ed25519 key round trip"
        );
    }
}

#[test]
fn a_single_character_change_anywhere_in_the_address_is_rejected() {
    // The checksum has to actually work as a typo guard, and this is the
    // cheapest way to find out: mutate every position and require every
    // mutation to fail. A 2-byte checksum lets roughly 1 in 65 536 bad
    // addresses through by chance, so a handful of survivors would be
    // expected in a large random sweep — but over one address's ~104
    // characters with one substitution each, none should survive.
    let addr = HsAddressV3::new([0x42; 32], [0x55; 32]).to_onion_address();
    let body_len = addr.len() - HS_TLD.len();
    let mut checked = 0usize;
    for i in 0..body_len {
        let orig = addr.as_bytes()[i] as char;
        let repl = if orig == 'a' { 'b' } else { 'a' };
        let mut m = addr.clone();
        m.replace_range(i..i + 1, &repl.to_string());
        assert!(
            HsAddressV3::parse_address(&m).is_err(),
            "a one-character change at position {i} ({orig} -> {repl}) was accepted"
        );
        checked += 1;
    }
    assert!(
        checked > 100,
        "expected a ~104-character body, checked {checked}"
    );
}

#[test]
fn addresses_without_the_zero_suffix_or_with_a_bad_body_are_rejected() {
    let v = vectors();
    for c in v["reject_cases"].as_array().unwrap() {
        let Some(input) = c["input"].as_str() else {
            continue; // described-only cases are covered by their own tests
        };
        assert!(
            HsAddressV3::parse_address(input).is_err(),
            "[{}] must be rejected: {input}",
            c["name"].as_str().unwrap()
        );
    }
}

#[test]
fn an_unsupported_version_byte_is_refused() {
    // Refused on the version, before the checksum is consulted — so a
    // future version cannot be coaxed through by fixing up two bytes.
    let good = HsAddressV3::new([1u8; 32], [2u8; 32]);
    let mut raw = vec![0x04u8]; // not HS_V3_VERSION
    raw.extend_from_slice(&good.ml_dsa_65_pk_hash);
    raw.extend_from_slice(&good.ed25519_pk);
    // Give it a checksum that is correct *for this version*, so the only
    // thing wrong is the version itself.
    let cs = HsAddressV3::calculate_checksum(0x04, &good.ml_dsa_65_pk_hash, &good.ed25519_pk);
    raw.extend_from_slice(&cs);
    let encoded = data_encoding::BASE32_NOPAD.encode(&raw).to_lowercase() + HS_TLD;

    let err = HsAddressV3::parse_address(&encoded).expect_err("must refuse an unknown version");
    assert!(
        err.contains("version"),
        "the refusal should name the version, got: {err}"
    );
}

#[test]
fn an_identity_address_commits_to_both_of_its_keys() {
    // This is the property the whole format exists for: a client holding
    // only the address can check a descriptor's keys without trusting
    // whoever served the descriptor.
    let id = HsIdentity::generate();
    let addr = HsAddressV3::parse_address(&id.onion_address()).expect("own address must parse");

    assert!(
        addr.commits_to(&id.verifying_key, &id.ml_dsa_65_pk),
        "an identity's own keys must satisfy its own address"
    );
    assert_eq!(
        addr.ed25519_pk, id.verifying_key,
        "the Ed25519 key is carried in full, not hashed — that is what makes \
         the address self-authenticating"
    );
}

#[test]
fn an_address_rejects_a_substituted_key_of_either_kind() {
    let real = HsIdentity::generate();
    let impostor = HsIdentity::generate();
    let addr = HsAddressV3::parse_address(&real.onion_address()).unwrap();

    assert!(
        !addr.commits_to(&impostor.verifying_key, &real.ml_dsa_65_pk),
        "a swapped Ed25519 key must not satisfy the address"
    );
    assert!(
        !addr.commits_to(&real.verifying_key, &impostor.ml_dsa_65_pk),
        "a swapped ML-DSA-65 key must not satisfy the address — this is the \
         check that did not exist before the identity had a post-quantum key"
    );
    assert!(!addr.commits_to(&impostor.verifying_key, &impostor.ml_dsa_65_pk));
}

#[test]
fn an_identity_has_a_real_post_quantum_key() {
    // Guards against the ML-DSA field existing but being a placeholder:
    // the key must be the right length and must actually verify a
    // signature made with its seed.
    let id = HsIdentity::generate();
    assert_eq!(
        id.ml_dsa_65_pk.len(),
        zero_protocol::crypto::MLDSA65_PK_LEN,
        "ML-DSA-65 verifying key length"
    );
    let msg = b"zero hidden service post-quantum identity check";
    let sig = zero_protocol::crypto::ml_dsa65_sign(&id.ml_dsa_65_seed, msg)
        .expect("sign with the identity's own seed");
    assert!(
        zero_protocol::crypto::ml_dsa65_verify(&id.ml_dsa_65_pk, msg, &sig),
        "the stored verifying key must match the stored seed"
    );
    assert!(
        !zero_protocol::crypto::ml_dsa65_verify(&id.ml_dsa_65_pk, b"different message", &sig),
        "and must not verify a different message"
    );
}

#[test]
fn two_identities_get_independent_post_quantum_keys() {
    // If the ML-DSA seed were derived from the Ed25519 seed, this would
    // still pass — but it would also pass if it were a constant, which is
    // the failure worth catching cheaply here.
    let a = HsIdentity::generate();
    let b = HsIdentity::generate();
    assert_ne!(a.ml_dsa_65_seed, b.ml_dsa_65_seed);
    assert_ne!(a.ml_dsa_65_pk, b.ml_dsa_65_pk);
    assert_ne!(a.onion_address(), b.onion_address());
}

#[test]
fn the_address_is_deterministic_for_one_identity() {
    let id = HsIdentity::generate();
    assert_eq!(id.onion_address(), id.onion_address());
    assert!(id.onion_address().ends_with(HS_TLD));
}

#[test]
fn the_pre_quantum_address_form_is_gone() {
    // "Delete the path you replaced." The old address was a 20-hex-char
    // BLAKE2b-80 of the Ed25519 key. If anything still produced that
    // shape, a client could be pointed at a name that commits to no
    // post-quantum key at all.
    let id = HsIdentity::generate();
    let addr = id.onion_address();
    let body = &addr[..addr.len() - HS_TLD.len()];
    assert_ne!(
        body.len(),
        20,
        "a 20-character body is the retired zero-hs-v1-addr form"
    );
    assert!(
        body.len() > 100,
        "a v3 body encodes 67 bytes in base32, so ~107 characters; got {}",
        body.len()
    );
}
