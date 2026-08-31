//! Comprehensive integration tests for Phase 5: Path Selection and Diversity Enforcement (ADR 0013 / Architecture §4).

use zero_protocol::directory::{NetworkAttribution, RemoteNode};
use zero_protocol::guard::{GuardSet, GuardSetMember, GuardSetRole};
use zero_protocol::path_selection::{
    DiversityValidator, GuardManager, PathProfile, PathSelectionError, PathSelector,
    SublinearWeightCalculator,
};

fn mock_node(
    addr: &str,
    role: &str,
    fp: &str,
    family: Vec<String>,
    asn: u32,
    provider: &str,
    country: &str,
) -> RemoteNode {
    RemoteNode {
        address: addr.to_string(),
        public_key: hex::encode([1u8; 32]),
        node_type: role.to_string(),
        bandwidth: 500,
        uptime: 1.0,
        weight: 100,
        online: true,
        ed25519_pk: hex::encode([2u8; 32]),
        ml_dsa65_pk: String::new(),
        x25519_pk: hex::encode([3u8; 32]),
        ml_kem_768: hex::encode([4u8; 1184]),
        fingerprint: fp.to_string(),
        family,
        stake: zero_protocol::descriptor::Stake::default(),
        revoked: false,
        network_attribution: Some(NetworkAttribution {
            as_number: asn,
            provider: provider.to_string(),
            country: country.to_string(),
        }),
    }
}

#[test]
fn test_5point_diversity_fingerprint_collision() {
    let node1 = mock_node(
        "198.51.100.1:9001",
        "guard",
        "b2:aaaa",
        vec![],
        13335,
        "Cloudflare",
        "US",
    );
    let node2 = mock_node(
        "203.0.113.1:9001",
        "exit",
        "b2:aaaa",
        vec![],
        15169,
        "Google",
        "DE",
    );

    let res = DiversityValidator::check_diversity(&node2, &[&node1]);
    assert!(res.is_err());
    assert!(res.unwrap_err().contains("fingerprint collision"));
}

#[test]
fn test_5point_diversity_family_collision() {
    let node1 = mock_node(
        "198.51.100.1:9001",
        "guard",
        "b2:1111",
        vec!["b2:2222".to_string()],
        13335,
        "Cloudflare",
        "US",
    );
    let node2 = mock_node(
        "203.0.113.1:9001",
        "exit",
        "b2:2222",
        vec![],
        15169,
        "Google",
        "DE",
    );

    let res = DiversityValidator::check_diversity(&node2, &[&node1]);
    assert!(res.is_err());
    assert!(res.unwrap_err().contains("family"));
}

#[test]
fn test_5point_diversity_ipv4_16_subnet_collision() {
    let node1 = mock_node(
        "198.51.100.10:9001",
        "guard",
        "b2:1111",
        vec![],
        13335,
        "Cloudflare",
        "US",
    );
    let node2 = mock_node(
        "198.51.200.20:9001",
        "exit",
        "b2:2222",
        vec![],
        15169,
        "Google",
        "DE",
    );

    let res = DiversityValidator::check_diversity(&node2, &[&node1]);
    assert!(res.is_err());
    assert!(res.unwrap_err().contains("subnet collision"));
}

#[test]
fn test_5point_diversity_asn_and_provider_collision() {
    let node1 = mock_node(
        "198.51.100.10:9001",
        "guard",
        "b2:1111",
        vec![],
        13335,
        "Cloudflare",
        "US",
    );
    let node2 = mock_node(
        "203.0.113.20:9001",
        "exit",
        "b2:2222",
        vec![],
        13335,
        "Hetzner",
        "DE",
    );

    let res = DiversityValidator::check_diversity(&node2, &[&node1]);
    assert!(res.is_err());
    assert!(res.unwrap_err().contains("AS collision"));

    let node3 = mock_node(
        "203.0.113.30:9001",
        "exit",
        "b2:3333",
        vec![],
        24940,
        "Cloudflare",
        "DE",
    );
    let res2 = DiversityValidator::check_diversity(&node3, &[&node1]);
    assert!(res2.is_err());
    assert!(res2.unwrap_err().contains("hosting provider collision"));
}

#[test]
fn test_guard_exit_country_separation() {
    let guard = mock_node(
        "198.51.100.10:9001",
        "guard",
        "b2:1111",
        vec![],
        13335,
        "Cloudflare",
        "US",
    );
    let exit_same_country = mock_node(
        "203.0.113.20:9001",
        "exit",
        "b2:2222",
        vec![],
        15169,
        "Google",
        "US",
    );
    let exit_diff_country = mock_node(
        "203.0.113.20:9001",
        "exit",
        "b2:3333",
        vec![],
        15169,
        "Google",
        "CH",
    );

    assert!(
        DiversityValidator::check_guard_exit_isolation(&guard, &exit_same_country, None).is_err()
    );
    assert!(
        DiversityValidator::check_guard_exit_isolation(&guard, &exit_diff_country, None).is_ok()
    );
}

#[test]
fn test_client_asn_isolation() {
    let guard = mock_node(
        "198.51.100.10:9001",
        "guard",
        "b2:1111",
        vec![],
        13335,
        "Cloudflare",
        "US",
    );
    let exit = mock_node(
        "203.0.113.20:9001",
        "exit",
        "b2:2222",
        vec![],
        15169,
        "Google",
        "DE",
    );

    let client_asn = Some(13335); // Client has same AS as guard
    assert!(DiversityValidator::check_guard_exit_isolation(&guard, &exit, client_asn).is_err());
}

#[test]
fn test_sublinear_stake_curve() {
    // doubling stake buys sqrt(2)x weight, capped at 1.0
    let factor_0 = SublinearWeightCalculator::stake_factor("0", "guard");
    assert_eq!(factor_0, 0.0);

    let factor_250 = SublinearWeightCalculator::stake_factor("250", "guard");
    assert!((factor_250 - 0.5).abs() < 0.01);

    let factor_1000 = SublinearWeightCalculator::stake_factor("1000", "guard");
    assert_eq!(factor_1000, 1.0);

    let factor_4000 = SublinearWeightCalculator::stake_factor("4000", "guard");
    assert_eq!(factor_4000, 1.0); // Capped at 1.0
}

#[test]
fn test_l1_l2_l3_path_selection_conformance() {
    let guard = mock_node(
        "198.51.10.1:9001",
        "guard",
        "b2:g1",
        vec![],
        1001,
        "Prov1",
        "US",
    );
    let relay1 = mock_node(
        "198.52.20.1:9001",
        "relay",
        "b2:r1",
        vec![],
        2001,
        "Prov2",
        "CA",
    );
    let mix1 = mock_node(
        "198.53.30.1:9001",
        "mix",
        "b2:m1",
        vec![],
        3001,
        "Prov3",
        "NL",
    );
    let exit = mock_node(
        "198.54.40.1:9001",
        "exit",
        "b2:e1",
        vec![],
        4001,
        "Prov4",
        "DE",
    );

    let guards = vec![guard];
    let relays = vec![relay1];
    let mixes = vec![mix1];
    let exits = vec![exit];

    // L1: 2 hops
    let path_l1 = PathSelector::select_path(
        PathProfile::L1LowLatency,
        &guards,
        &relays,
        &mixes,
        &exits,
        None,
        None,
        None,
        1700000000,
    )
    .expect("L1 path selection failed");
    assert_eq!(path_l1.len(), 2);

    // L2: 3 hops
    let path_l2 = PathSelector::select_path(
        PathProfile::L2Standard,
        &guards,
        &relays,
        &mixes,
        &exits,
        None,
        None,
        None,
        1700000000,
    )
    .expect("L2 path selection failed");
    assert_eq!(path_l2.len(), 3);

    // L3: 4 hops
    let path_l3 = PathSelector::select_path(
        PathProfile::L3HighPrivacy,
        &guards,
        &relays,
        &mixes,
        &exits,
        None,
        None,
        None,
        1700000000,
    )
    .expect("L3 path selection failed");
    assert_eq!(path_l3.len(), 4);
}

#[test]
fn test_guard_manager_mutual_diversity_generation() {
    let candidate1 = mock_node(
        "198.51.10.1:9001",
        "guard",
        "b2:g1",
        vec![],
        1001,
        "Prov1",
        "US",
    );
    let candidate2_colliding = mock_node(
        "198.51.20.1:9001",
        "guard",
        "b2:g2",
        vec![],
        1001,
        "Prov2",
        "CA",
    ); // Same /16
    let candidate2_diverse = mock_node(
        "198.52.20.1:9001",
        "guard",
        "b2:g2",
        vec![],
        2001,
        "Prov2",
        "CA",
    );
    let candidate3_diverse = mock_node(
        "198.53.30.1:9001",
        "guard",
        "b2:g3",
        vec![],
        3001,
        "Prov3",
        "NL",
    );
    let candidate4_diverse = mock_node(
        "198.54.40.1:9001",
        "guard",
        "b2:g4",
        vec![],
        4001,
        "Prov4",
        "DE",
    );

    let candidates = vec![
        candidate1,
        candidate2_colliding,
        candidate2_diverse,
        candidate3_diverse,
        candidate4_diverse,
    ];

    let guard_set = GuardManager::get_or_create_guard_set(&candidates, 1700000000);
    assert_eq!(guard_set.members.len(), 4);
    // Ensure the colliding candidate was rejected and candidate2_diverse was chosen instead
    assert_eq!(guard_set.members[0].fingerprint, "b2:g1");
    assert_eq!(guard_set.members[1].fingerprint, "b2:g2");
    assert_eq!(guard_set.members[1].address, "198.52.20.1:9001");
}

#[test]
fn test_json_vectors_load_and_validate() {
    let json_bytes = include_bytes!("phase5_path_selection_vectors.json");
    let parsed: serde_json::Value = serde_json::from_slice(json_bytes)
        .expect("Failed to parse phase5_path_selection_vectors.json");

    assert_eq!(
        parsed["title"],
        "Phase 5 Path Selection & Diversity Test Vectors"
    );
    assert_eq!(parsed["version"], "3.0.0");
    let test_cases = parsed["test_cases"].as_array().expect("test_cases array");
    assert!(!test_cases.is_empty());
}
