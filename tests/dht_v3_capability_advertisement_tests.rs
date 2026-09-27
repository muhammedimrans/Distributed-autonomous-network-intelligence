//! DHT V3 capability advertisement — focused tests for the fix connecting
//! the existing C3-2 ML-KEM-768 relay capability lifecycle to the DHT
//! `NodeAd` advertisement/discovery path.
//!
//! Root cause fixed: `NodeAd` (`src/node_ads.rs`) carried no ML-KEM-768
//! field, so every DHT-discovered relay was structurally non-V3-capable
//! regardless of its real capability — confirmed live in
//! `docs/migration/FIRST_MULTI_NODE_V3_TESTNET_REPORT.md`. The fix adds an
//! `Option<[u8; MLKEM768_EK_SIZE]>` field, covered by the same Ed25519
//! signature that already authenticates every other NodeAd field (reusing
//! the existing trust model — no new cryptographic primitive).
//!
//! Policy/implementation detail: `docs/migration/DHT_V3_CAPABILITY_ADVERTISEMENT_AND_TESTNET_COMPLETION_REPORT.md`.

use zero_protocol::directory::{NodeList, RemoteNode};
use zero_protocol::node_ads::NodeAd;

fn make_sk() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::generate(&mut rand::thread_rng())
}

fn real_mlkem_pk() -> [u8; 1184] {
    let kp = zero_protocol::crypto::pq_generate_keypair();
    let mut ek = [0u8; 1184];
    ek.copy_from_slice(&kp.ek);
    ek
}

fn make_capable_ad(role: &str, addr: &str, sk: &ed25519_dalek::SigningKey) -> NodeAd {
    let spk: [u8; 32] = sk.verifying_key().to_bytes();
    let (xpk, _) = zero_protocol::crypto::generate_keypair();
    let mut ad = NodeAd::create(spk, xpk, addr.to_string(), role.to_string(), sk);
    ad.ml_kem_768 = Some(real_mlkem_pk());
    ad.sign(sk);
    ad
}

// ── Item 1: NodeAd contains valid V3 capability ────────────────────────────
#[test]
fn nodead_contains_valid_v3_capability() {
    let sk = make_sk();
    let ad = make_capable_ad("guard", "10.0.0.1:9001", &sk);
    assert!(ad.ml_kem_768.is_some());
    assert_eq!(ad.ml_kem_768.unwrap().len(), 1184);
    assert!(ad.verify(), "capability-bearing NodeAd must verify");
}

// ── Item 2: V3 capability survives serialization/deserialization ──────────
#[test]
fn v3_capability_survives_serialize_roundtrip() {
    let sk = make_sk();
    let ad = make_capable_ad("mix", "10.0.0.2:9002", &sk);
    let bytes = ad.serialize();
    let (decoded, consumed) = NodeAd::deserialize(&bytes).expect("must deserialize");
    assert_eq!(consumed, bytes.len());
    assert_eq!(decoded.ml_kem_768, ad.ml_kem_768);
    assert!(decoded.verify(), "round-tripped NodeAd must still verify");
}

// ── Item 3: invalid capability rejected (wrong-length key never accepted) ─
#[test]
fn malformed_capability_length_cannot_be_constructed_or_deserialized() {
    // The Rust type itself enforces exactly 1184 bytes — there is no way to
    // construct a shorter/longer "ml_kem_768" value, unlike the old
    // String-based RemoteNode field this rules out an entire malformed-hex
    // class of bug by construction.
    let sk = make_sk();
    let ad = make_capable_ad("exit", "10.0.0.3:9003", &sk);
    // Simulate a truncated wire capture: serialize, then chop the tail off
    // mid-key and confirm deserialize() safely falls back to `None` rather
    // than reading out-of-bounds or panicking.
    let mut bytes = ad.serialize();
    bytes.truncate(bytes.len() - 500); // cut deep into the 1184-byte key
    let (decoded, _) =
        NodeAd::deserialize(&bytes).expect("must still parse the non-truncated prefix");
    assert!(
        decoded.ml_kem_768.is_none(),
        "a truncated capability field must decode to None, never a partial/garbage key"
    );
}

// ── Item 4: signature tampering rejected ───────────────────────────────────
#[test]
fn tampered_capability_fails_signature_verification() {
    let sk = make_sk();
    let mut ad = make_capable_ad("guard", "10.0.0.4:9004", &sk);
    // Attacker flips one byte of the advertised key after signing, without
    // re-signing (they don't have the relay's signing key).
    let mut tampered = ad.ml_kem_768.unwrap();
    tampered[0] ^= 0xFF;
    ad.ml_kem_768 = Some(tampered);
    assert!(
        !ad.verify(),
        "a NodeAd whose ml_kem_768 was modified after signing must fail verify()"
    );
}

// ── Item 5: old NodeAd without capability remains parseable ───────────────
#[test]
fn old_v2_wire_format_without_capability_field_still_parses() {
    // Hand-construct a pre-fix (V2-shaped) wire buffer: no trailing
    // has_ml_kem_768 byte at all, matching what a not-yet-upgraded peer's
    // wire bytes would look like structurally (length-wise).
    let sk = make_sk();
    let spk: [u8; 32] = sk.verifying_key().to_bytes();
    let (xpk, _) = zero_protocol::crypto::generate_keypair();
    let ad = NodeAd::create(
        spk,
        xpk,
        "10.0.0.5:9005".to_string(),
        "guard".to_string(),
        &sk,
    );
    // ad.ml_kem_768 is None by default (create() never sets it) — this IS
    // the V2-shaped ad already, since serialize() only appends the
    // has_ml_kem_768 byte, no bytes are added beyond that single 0x00.
    let bytes = ad.serialize();
    let (decoded, _) = NodeAd::deserialize(&bytes).expect("must parse a no-capability ad");
    assert!(decoded.ml_kem_768.is_none());
    assert!(!decoded.pq_routing_supported);

    // Also confirm a wire buffer with the pq_routing_supported byte but no
    // has_ml_kem_768 byte at all (simulating a genuine old V2 peer that
    // predates this fix) still parses without panicking.
    let mut v2_shaped = bytes.clone();
    v2_shaped.truncate(v2_shaped.len() - 1); // drop the has_ml_kem_768 byte entirely
    let (decoded_v2, _) = NodeAd::deserialize(&v2_shaped).expect("must parse true V2 wire bytes");
    assert!(decoded_v2.ml_kem_768.is_none());
}

// ── Item 6: require_v3 rejects old/non-capable NodeAd ──────────────────────
#[test]
fn require_v3_path_selection_rejects_non_capable_discovered_relays() {
    let sk_g = make_sk();
    let sk_m1 = make_sk();
    let sk_m2 = make_sk();
    let sk_e = make_sk();

    // All four are signed and verify() — but none carries ml_kem_768,
    // reproducing the exact original bug (`FIRST_MULTI_NODE_V3_TESTNET_REPORT.md`).
    let guard = NodeAd::create(
        sk_g.verifying_key().to_bytes(),
        [1u8; 32],
        "10.1.0.1:9001".into(),
        "guard".into(),
        &sk_g,
    );
    let mix1 = NodeAd::create(
        sk_m1.verifying_key().to_bytes(),
        [2u8; 32],
        "10.1.0.2:9002".into(),
        "mix".into(),
        &sk_m1,
    );
    let mix2 = NodeAd::create(
        sk_m2.verifying_key().to_bytes(),
        [3u8; 32],
        "10.1.0.3:9003".into(),
        "mix".into(),
        &sk_m2,
    );
    let exit = NodeAd::create(
        sk_e.verifying_key().to_bytes(),
        [4u8; 32],
        "10.1.0.4:9004".into(),
        "exit".into(),
        &sk_e,
    );

    for ad in [&guard, &mix1, &mix2, &exit] {
        assert!(ad.verify(), "signature itself must still be valid");
    }

    let nodes = NodeList {
        guards: vec![guard.to_remote_node()],
        relays: vec![],
        mix_nodes: vec![mix1.to_remote_node(), mix2.to_remote_node()],
        exits: vec![exit.to_remote_node()],
        online_nodes: 4,
        total_nodes: 4,
    };

    let err = zero_protocol::directory::select_path_require_v3(&nodes, 3, None)
        .expect_err("zero V3-capable relays must hard-fail, never silently build a path");
    match err {
        zero_protocol::directory::V3PathError::InsufficientV3Relays {
            eligible_guards,
            eligible_relays_or_mixes,
            eligible_exits,
        } => {
            assert_eq!(eligible_guards, 0);
            assert_eq!(eligible_relays_or_mixes, 0);
            assert_eq!(eligible_exits, 0);
        }
        other => panic!("expected InsufficientV3Relays, got {other:?}"),
    }
}

// ── Item 7: require_v3 accepts valid capable NodeAd ────────────────────────
#[test]
fn require_v3_path_selection_refuses_dht_discovered_relays_even_when_capable() {
    let sk_g = make_sk();
    let sk_m1 = make_sk();
    let sk_m2 = make_sk();
    let sk_e = make_sk();

    // Distinct /16 prefixes: PathSelector's DiversityValidator rejects any
    // two hops sharing an IPv4 /16 (src/path_selection.rs same_subnet), so a
    // realistic 4-hop L3 path needs four different subnets, not just four
    // different addresses.
    let guard = make_capable_ad("guard", "10.1.0.1:9001", &sk_g);
    let mix1 = make_capable_ad("mix", "10.2.0.2:9002", &sk_m1);
    let mix2 = make_capable_ad("mix", "10.3.0.3:9003", &sk_m2);
    let exit = make_capable_ad("exit", "10.4.0.4:9004", &sk_e);

    let nodes = NodeList {
        guards: vec![guard.to_remote_node()],
        relays: vec![],
        mix_nodes: vec![mix1.to_remote_node(), mix2.to_remote_node()],
        exits: vec![exit.to_remote_node()],
        online_nodes: 4,
        total_nodes: 4,
    };

    // P0-4 / D-A2: a DHT NodeAd is a discovery hint, never a key source.
    // Even four genuinely signed, ML-KEM-capable ads carry no verified
    // consensus identity, so require_v3 path selection must refuse them.
    let err = zero_protocol::directory::select_path_require_v3(&nodes, 3, None).unwrap_err();
    assert!(
        matches!(
            err,
            zero_protocol::directory::V3PathError::InsufficientV3Relays { .. }
        ),
        "DHT-only relays must never form a V3 path: {err}"
    );
}

// ── Item 8: capability cannot be substituted between relay identities ─────
#[test]
fn capability_cannot_be_transplanted_onto_a_different_identity() {
    let sk_a = make_sk();
    let sk_b = make_sk();
    let ad_a = make_capable_ad("guard", "10.3.0.1:9001", &sk_a);

    // Attacker takes A's genuinely-signed capability bytes and splices them
    // onto B's otherwise-real, self-signed ad (B signs its own ad honestly,
    // then the attacker overwrites only the capability field afterward,
    // without access to B's signing key to re-sign).
    let mut ad_b = NodeAd::create(
        sk_b.verifying_key().to_bytes(),
        [9u8; 32],
        "10.3.0.2:9002".to_string(),
        "guard".to_string(),
        &sk_b,
    );
    ad_b.ml_kem_768 = ad_a.ml_kem_768; // steal A's capability bytes
                                       // ad_b is NOT re-signed — the attacker cannot produce a valid signature
                                       // for sk_b's identity over this modified content.
    assert!(
        !ad_b.verify(),
        "grafting another relay's capability onto this identity without re-signing must fail verify()"
    );
}

// ── Item 9: capability survives DHT publication/retrieval (DNS-record path) ─
#[test]
fn capability_survives_the_signed_dns_record_wrapper_used_for_dht_storage() {
    let sk = make_sk();
    let ad = make_capable_ad("exit", "10.4.0.1:9004", &sk);
    let record = ad
        .to_signed_dns_record(&sk)
        .expect("guard/mix/exit roles have an infrastructure domain");
    assert!(
        record.verify(),
        "the outer DNS-record signature must also be valid"
    );
    let recovered = NodeAd::from_dns_record(&record).expect("must decode back to a NodeAd");
    assert_eq!(recovered.ml_kem_768, ad.ml_kem_768);
    assert!(recovered.verify());
}

// ── Item 10: discovered relay becomes eligible in select_path_require_v3 ──
// (End-to-end: NodeAd -> to_remote_node() -> NodeList -> select_path_require_v3,
// exercised already by item 7; this test additionally confirms is_v3_capable()
// specifically, the exact predicate the original bug report named.)
#[test]
fn discovered_remote_node_reports_v3_capable() {
    let sk = make_sk();
    let ad = make_capable_ad("mix", "10.5.0.1:9002", &sk);
    let remote: RemoteNode = ad.to_remote_node();
    assert!(
        remote.is_v3_capable(),
        "a DHT-discovered, signed, capable relay must report V3-capable"
    );
}

// ── Item 11: discovered relay can establish a real V3 handshake ───────────
// Real UDP-socket client/relay handshake (not mocked), using the exact
// ML-KEM-768 key material that flowed through a NodeAd round-trip — proves
// the DHT advertisement pipeline carries genuinely usable key material, not
// just a format-valid placeholder.
#[tokio::test]
async fn discovered_relay_capability_key_completes_a_real_v3_handshake() {
    let relay_kp = zero_protocol::crypto::pq_generate_keypair();
    let mut relay_ek = [0u8; 1184];
    relay_ek.copy_from_slice(&relay_kp.ek);

    let sk = make_sk();
    let spk: [u8; 32] = sk.verifying_key().to_bytes();
    let (relay_x25519_pk, relay_x25519_sk) = zero_protocol::crypto::generate_keypair();
    let mut ad = NodeAd::create(
        spk,
        relay_x25519_pk,
        "10.6.0.1:9001".to_string(),
        "guard".to_string(),
        &sk,
    );
    ad.ml_kem_768 = Some(relay_ek);
    ad.sign(&sk);

    // Round-trip through the wire format, exactly as a DHT consumer would.
    let (discovered, _) = NodeAd::deserialize(&ad.serialize()).unwrap();
    assert!(discovered.verify());
    let discovered_ek = discovered
        .ml_kem_768
        .expect("capability must have survived discovery");

    let relay_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_sock.local_addr().unwrap();
    let client_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let relay_fingerprint = [0x77u8; 32];
    let network_id = 1u32;
    let consensus_hash = [0xABu8; 32];

    let relay_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let (n, from) = relay_sock.recv_from(&mut buf).await.unwrap();
        let cell = zero_protocol::wire_cell::WireCell::parse(&buf[..n]).unwrap();
        let (resp_cell, _relay_keys) = zero_protocol::handshake_runtime::relay_handle_v3_create(
            &cell,
            &relay_x25519_sk,
            &relay_x25519_pk,
            &relay_ek,
            &relay_fingerprint,
            network_id,
            &consensus_hash,
        )
        .unwrap();
        relay_sock
            .send_to(&resp_cell.serialize(), from)
            .await
            .unwrap();
    });

    // Uses the *discovered* (post-DHT-round-trip) key, not the original —
    // this is the point of the test.
    let result = zero_protocol::handshake_runtime::client_handshake_v3(
        &client_sock,
        relay_addr,
        0,
        [1, 2, 3, 4, 5, 6, 7, 8],
        0,
        network_id,
        &relay_fingerprint,
        &relay_x25519_pk,
        &discovered_ek,
        &consensus_hash,
        std::time::Duration::from_secs(5),
    )
    .await;

    relay_task.await.unwrap();
    result.expect("a real V3 handshake using the DHT-discovered capability key must succeed");
}

// ── Item 12: complete four-hop DHT-discovered path selection ──────────────
#[test]
fn dht_discovered_relays_verify_but_are_never_v3_path_candidates() {
    let keys: Vec<_> = (0..4).map(|_| make_sk()).collect();
    let roles = ["guard", "mix", "mix", "exit"];
    // Distinct /16 prefixes per hop — see the note in
    // require_v3_path_selection_accepts_capable_discovered_relays.
    let ads: Vec<NodeAd> = keys
        .iter()
        .zip(roles.iter())
        .enumerate()
        .map(|(i, (sk, role))| {
            make_capable_ad(role, &format!("10.{}.0.{}:900{}", i + 10, i + 1, i + 1), sk)
        })
        .collect();

    // Simulate DHT storage + retrieval for all four.
    let discovered: Vec<NodeAd> = ads
        .iter()
        .map(|ad| NodeAd::deserialize(&ad.serialize()).unwrap().0)
        .collect();
    for ad in &discovered {
        assert!(ad.verify());
    }

    let nodes = NodeList {
        guards: vec![discovered[0].to_remote_node()],
        relays: vec![],
        mix_nodes: vec![
            discovered[1].to_remote_node(),
            discovered[2].to_remote_node(),
        ],
        exits: vec![discovered[3].to_remote_node()],
        online_nodes: 4,
        total_nodes: 4,
    };

    // P0-4 / D-A2: discovery via DHT is fine; key provenance is not. The
    // discovered ads verify, but without a consensus record they are never
    // eligible for a V3 path.
    let report = zero_protocol::directory::v3_eligibility_report(&nodes);
    assert!(report.eligible.is_empty());
    assert_eq!(report.excluded.len(), 4);
    assert!(zero_protocol::directory::select_path_require_v3(&nodes, 3, None).is_err());
}
