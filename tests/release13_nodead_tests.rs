/// Release 13 — NodeAd pq_routing_supported field tests.
///
/// Exercises: field existence/default, serialize/deserialize roundtrip with
/// pq_routing_supported true and false, canonical_bytes V2 prefix, and
/// Ed25519 signature verification with the new V2 format.
use zero_protocol::node_ads::{NodeAd, NODE_AD_TTL};

// ── Helpers ───────────────────────────────────────────────────────────────────

fn make_signing_key() -> ed25519_dalek::SigningKey {
    let seed = [0x42u8; 32];
    ed25519_dalek::SigningKey::from_bytes(&seed)
}

fn make_node_ad(pq: bool) -> NodeAd {
    let sk = make_signing_key();
    let signing_pk = sk.verifying_key().to_bytes();
    let x25519_pk = [0x33u8; 32];
    let mut ad = NodeAd::create(
        signing_pk,
        x25519_pk,
        "10.0.0.1:9001".to_string(),
        "guard".to_string(),
        &sk,
    );
    ad.pq_routing_supported = pq;
    // Re-sign so the signature matches the pq byte.
    ad.sign(&sk);
    ad
}

// ── R13-5a: Field existence and default ──────────────────────────────────────

#[test]
fn r13_nodead_pq_routing_supported_field_exists() {
    let ad = make_node_ad(false);
    // If the field doesn't exist, this won't compile.
    let _: bool = ad.pq_routing_supported;
}

#[test]
fn r13_nodead_create_pq_routing_defaults_to_false() {
    let sk = make_signing_key();
    let signing_pk = sk.verifying_key().to_bytes();
    let ad = NodeAd::create(
        signing_pk,
        [0u8; 32],
        "10.0.0.1:9001".into(),
        "guard".into(),
        &sk,
    );
    assert!(
        !ad.pq_routing_supported,
        "create() must default pq_routing_supported to false"
    );
}

// ── R13-5b: Serialize/deserialize roundtrip ───────────────────────────────────

#[test]
fn r13_nodead_roundtrip_pq_false() {
    let ad = make_node_ad(false);
    let bytes = ad.serialize();
    let (recovered, _) = NodeAd::deserialize(&bytes).expect("deserialize must succeed");
    assert!(!recovered.pq_routing_supported);
}

#[test]
fn r13_nodead_roundtrip_pq_true() {
    let ad = make_node_ad(true);
    let bytes = ad.serialize();
    let (recovered, _) = NodeAd::deserialize(&bytes).expect("deserialize must succeed");
    assert!(
        recovered.pq_routing_supported,
        "pq_routing_supported=true must survive roundtrip"
    );
}

#[test]
fn r13_nodead_pq_false_and_pq_true_serialize_to_different_bytes() {
    let ad_false = make_node_ad(false);
    let ad_true = make_node_ad(true);
    // They must differ (at minimum in the trailing pq byte and the signature).
    assert_ne!(ad_false.serialize(), ad_true.serialize());
}

#[test]
fn r13_nodead_serialize_pq_false_ends_with_0x00() {
    let ad = make_node_ad(false);
    let bytes = ad.serialize();
    // V3 layout (581a8ff): ... signature ‖ pq ‖ has_ml_kem_768 [‖ ek]. With
    // no ML-KEM key the pq byte is second to last, then the 0x00 marker.
    assert_eq!(
        bytes[bytes.len() - 2],
        0x00,
        "pq byte must be 0x00 for false"
    );
    assert_eq!(*bytes.last().unwrap(), 0x00, "no-ML-KEM marker");
}

#[test]
fn r13_nodead_serialize_pq_true_ends_with_0x01() {
    let ad = make_node_ad(true);
    let bytes = ad.serialize();
    assert_eq!(
        bytes[bytes.len() - 2],
        0x01,
        "pq byte must be 0x01 for true"
    );
    assert_eq!(*bytes.last().unwrap(), 0x00, "no-ML-KEM marker");
}

#[test]
fn r13_nodead_deserialize_without_pq_byte_defaults_to_false() {
    // Build a V2 canonical ad, then drop the final pq byte from wire bytes.
    let ad = make_node_ad(false);
    let mut bytes = ad.serialize();
    bytes.pop(); // remove has_ml_kem_768 marker
    bytes.pop(); // remove pq byte → legacy V1 wire format
    let (recovered, _) = NodeAd::deserialize(&bytes).expect("should still deserialize");
    assert!(
        !recovered.pq_routing_supported,
        "missing pq byte must default to false (backward compat)"
    );
}

// ── R13-5c: Canonical bytes contain V2 prefix ─────────────────────────────────

#[test]
fn r13_nodead_canonical_bytes_use_v3_prefix() {
    // The signed domain moved to v3 when the ML-KEM-768 capability was
    // added to the signed content (581a8ff).
    let ad = make_node_ad(false);
    let canon = ad.canonical_bytes();
    assert!(
        canon.starts_with(b"zero-node-ad-v3"),
        "canonical_bytes must start with 'zero-node-ad-v3'"
    );
    assert!(!canon.starts_with(b"zero-node-ad-v2"));
}

#[test]
fn r13_nodead_canonical_bytes_do_not_use_v1_prefix() {
    let ad = make_node_ad(false);
    let canon = ad.canonical_bytes();
    let v1_prefix = b"zero-node-ad-v1";
    assert!(
        !canon.starts_with(v1_prefix),
        "canonical_bytes must NOT start with 'zero-node-ad-v1'"
    );
}

#[test]
fn r13_nodead_canonical_bytes_pq_byte_differs_true_vs_false() {
    let canon_false = make_node_ad(false).canonical_bytes();
    let canon_true = make_node_ad(true).canonical_bytes();
    // pq byte precedes the has_ml_kem_768 marker (no key in these ads).
    assert_ne!(
        canon_false[canon_false.len() - 2],
        canon_true[canon_true.len() - 2],
        "canonical_bytes must encode pq_routing_supported just before the ML-KEM marker"
    );
}

// ── R13-5d: Signature verification ───────────────────────────────────────────

#[test]
fn r13_nodead_verify_pq_false_passes() {
    let ad = make_node_ad(false);
    assert!(
        ad.verify(),
        "NodeAd with pq_routing_supported=false must verify correctly"
    );
}

#[test]
fn r13_nodead_verify_pq_true_passes() {
    let ad = make_node_ad(true);
    assert!(
        ad.verify(),
        "NodeAd with pq_routing_supported=true must verify correctly"
    );
}

#[test]
fn r13_nodead_tampered_pq_byte_fails_verify() {
    let mut ad = make_node_ad(false);
    // Flip pq byte without re-signing → signature mismatch.
    ad.pq_routing_supported = true;
    assert!(
        !ad.verify(),
        "tampered pq byte without re-signing must fail verify"
    );
}

#[test]
fn r13_nodead_fields_preserved_after_roundtrip() {
    let ad = make_node_ad(true);
    let bytes = ad.serialize();
    let (recovered, consumed) = NodeAd::deserialize(&bytes).unwrap();
    assert_eq!(consumed, bytes.len());
    assert_eq!(recovered.address, "10.0.0.1:9001");
    assert_eq!(recovered.role, "guard");
    assert_eq!(recovered.ttl, NODE_AD_TTL);
    assert!(recovered.pq_routing_supported);
}
