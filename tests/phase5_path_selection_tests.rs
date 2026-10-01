//! Comprehensive integration tests for Phase 5: Path Selection and Diversity Enforcement (ADR 0013 / Architecture §4).

use zero_protocol::directory::{NetworkAttribution, RemoteNode};
use zero_protocol::path_selection::{
    DiversityValidator, GuardManager, PathProfile, PathSelector, SublinearWeightCalculator,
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

// ---------------------------------------------------------------------------
// TESTING ONLY — ZERO_V3_TEST_ALLOW_SAME_SUBNET temporary override
// (src/path_selection.rs `V3_TEST_ALLOW_SAME_SUBNET_ENV`). Remove these
// three tests along with the override itself once Mix2/Exit are re-homed
// to distinct IPv4 /16 networks and the override is deleted.
//
// Serialized on ENV_MUTEX since std::env mutation is process-global and
// `cargo test` runs tests in this binary in parallel by default — without
// the lock, one test's set_var/remove_var could race another's read.
// ---------------------------------------------------------------------------
static ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn test_5point_diversity_same_subnet_override_absent_still_rejects() {
    let _guard = ENV_MUTEX.lock().unwrap();
    std::env::remove_var(DiversityValidator::V3_TEST_ALLOW_SAME_SUBNET_ENV);

    let node1 = mock_node("204.168.177.167:9002", "mix", "b2:1111", vec![], 0, "", "");
    let node2 = mock_node("204.168.174.147:9003", "mix", "b2:2222", vec![], 0, "", "");

    let res = DiversityValidator::check_diversity(&node2, &[&node1]);
    assert!(
        res.is_err(),
        "default behavior (env var absent) must still reject a same-/16 candidate"
    );
    assert!(res.unwrap_err().contains("subnet collision"));
}

#[test]
#[cfg(feature = "testnet-unsafe-diversity")]
fn test_5point_diversity_same_subnet_override_enabled_allows_same_topology() {
    let _guard = ENV_MUTEX.lock().unwrap();
    std::env::set_var(DiversityValidator::V3_TEST_ALLOW_SAME_SUBNET_ENV, "1");

    // Exact live Hetzner topology from the failing L3 test: mix1/mix2 both
    // in 204.168.0.0/16.
    let node1 = mock_node("204.168.177.167:9002", "mix", "b2:1111", vec![], 0, "", "");
    let node2 = mock_node("204.168.174.147:9003", "mix", "b2:2222", vec![], 0, "", "");

    let res = DiversityValidator::check_diversity(&node2, &[&node1]);

    std::env::remove_var(DiversityValidator::V3_TEST_ALLOW_SAME_SUBNET_ENV);

    assert!(
        res.is_ok(),
        "explicitly enabled override must allow a same-/16 candidate: {res:?}"
    );
}

/// ADR 0035 — without the `testnet-unsafe-diversity` feature compiled in,
/// `same_subnet_test_override_enabled()` is a `const false`: the env var
/// is never read, so setting it has no effect and Rule 3 still rejects.
/// This is the load-bearing security property the feature gate exists to
/// guarantee (a non-feature binary cannot be induced into bypassing Rule 3
/// by any runtime configuration) — complement to the `feature`-gated test
/// above, which proves the override DOES work when explicitly compiled in.
#[test]
#[cfg(not(feature = "testnet-unsafe-diversity"))]
fn test_5point_diversity_same_subnet_override_has_no_effect_without_feature() {
    let _guard = ENV_MUTEX.lock().unwrap();
    std::env::set_var(DiversityValidator::V3_TEST_ALLOW_SAME_SUBNET_ENV, "1");

    let node1 = mock_node("204.168.177.167:9002", "mix", "b2:1111", vec![], 0, "", "");
    let node2 = mock_node("204.168.174.147:9003", "mix", "b2:2222", vec![], 0, "", "");

    let res = DiversityValidator::check_diversity(&node2, &[&node1]);

    std::env::remove_var(DiversityValidator::V3_TEST_ALLOW_SAME_SUBNET_ENV);

    assert!(
        res.is_err(),
        "env var must have NO effect in a binary built without \
         testnet-unsafe-diversity — a same-/16 candidate must still be \
         rejected even with ZERO_V3_TEST_ALLOW_SAME_SUBNET=1 set: {res:?}"
    );
    assert!(res.unwrap_err().contains("subnet collision"));
}

/// ADR 0035 — the persisted-guard-set construction path
/// (`guard::construct_set`, reached via `directory::diversity_narrow` /
/// `directory::same_subnet`) is deliberately NOT wired to the
/// `testnet-unsafe-diversity` override at all — confirmed by reading the
/// call graph, not merely by the feature being off. Setting the env var
/// (harmless no-op if the feature isn't compiled in; read-but-ignored-by-
/// this-path if it is) must never let `construct_set` complete a
/// same-subnet-inclusive guard set: given a candidate pool where two of
/// the only four available candidates collide on /16, fewer than
/// `GUARD_SET_SIZE` mutually-diverse candidates are available, so
/// construction must fail closed (`None`), exactly as it would with the
/// feature absent entirely.
#[test]
fn test_guard_set_construction_ignores_override_even_when_set() {
    let _guard = ENV_MUTEX.lock().unwrap();
    std::env::set_var(DiversityValidator::V3_TEST_ALLOW_SAME_SUBNET_ENV, "1");

    let colliding_a = mock_node(
        "198.51.100.10:9001",
        "guard",
        "b2:a1",
        vec![],
        1001,
        "P1",
        "US",
    );
    let colliding_b = mock_node(
        "198.51.100.20:9001",
        "guard",
        "b2:a2",
        vec![],
        2002,
        "P2",
        "CA",
    );
    let diverse_c = mock_node(
        "198.52.30.1:9001",
        "guard",
        "b2:a3",
        vec![],
        3003,
        "P3",
        "NL",
    );
    let diverse_d = mock_node(
        "198.53.40.1:9001",
        "guard",
        "b2:a4",
        vec![],
        4004,
        "P4",
        "DE",
    );

    let candidates = vec![colliding_a, colliding_b, diverse_c, diverse_d];
    let excluded = std::collections::HashSet::new();

    let result = zero_protocol::guard::construct_set(&candidates, &excluded, None);

    std::env::remove_var(DiversityValidator::V3_TEST_ALLOW_SAME_SUBNET_ENV);

    assert!(
        result.is_none(),
        "guard-set construction must fail closed on a /16 collision \
         regardless of the test override — chain #3 (guard.rs::construct_set) \
         is not wired to it by design (ADR 0035): {result:?}"
    );
}

#[test]
#[cfg(feature = "testnet-unsafe-diversity")]
fn test_5point_diversity_same_subnet_override_does_not_weaken_other_rules() {
    let _guard = ENV_MUTEX.lock().unwrap();
    std::env::set_var(DiversityValidator::V3_TEST_ALLOW_SAME_SUBNET_ENV, "1");

    // Fingerprint collision, same /16 too — override must still let the
    // fingerprint-uniqueness rejection through untouched.
    let node1 = mock_node("204.168.177.167:9002", "mix", "b2:1111", vec![], 0, "", "");
    let fp_collision = mock_node("204.168.174.147:9003", "mix", "b2:1111", vec![], 0, "", "");
    let fp_res = DiversityValidator::check_diversity(&fp_collision, &[&node1]);
    assert!(
        fp_res.is_err()
            && fp_res
                .as_ref()
                .unwrap_err()
                .contains("fingerprint collision"),
        "override must not weaken fingerprint-uniqueness rule: {fp_res:?}"
    );

    // Family collision, same /16 too — override must still let the
    // operator-family rejection through untouched.
    let family_node = mock_node(
        "198.51.100.1:9001",
        "guard",
        "b2:3333",
        vec!["b2:4444".to_string()],
        0,
        "",
        "",
    );
    let family_collision = mock_node("198.51.200.1:9001", "exit", "b2:4444", vec![], 0, "", "");
    let family_res = DiversityValidator::check_diversity(&family_collision, &[&family_node]);
    assert!(
        family_res.is_err() && family_res.as_ref().unwrap_err().contains("family"),
        "override must not weaken operator-family rule: {family_res:?}"
    );

    // AS collision, distinct /16 — override must still let the AS-isolation
    // rejection through untouched (it never even reaches Rule 3 for this pair).
    let as_node1 = mock_node(
        "198.51.100.10:9001",
        "guard",
        "b2:5555",
        vec![],
        13335,
        "Cloudflare",
        "US",
    );
    let as_collision = mock_node(
        "203.0.113.20:9001",
        "exit",
        "b2:6666",
        vec![],
        13335,
        "Hetzner",
        "DE",
    );
    let as_res = DiversityValidator::check_diversity(&as_collision, &[&as_node1]);
    assert!(
        as_res.is_err() && as_res.as_ref().unwrap_err().contains("AS collision"),
        "override must not weaken AS-isolation rule: {as_res:?}"
    );

    // Hosting-provider collision, distinct /16 — override must still let
    // this rejection through untouched.
    let provider_collision = mock_node(
        "203.0.113.30:9001",
        "exit",
        "b2:7777",
        vec![],
        24940,
        "Cloudflare",
        "DE",
    );
    let provider_res = DiversityValidator::check_diversity(&provider_collision, &[&as_node1]);
    assert!(
        provider_res.is_err()
            && provider_res
                .as_ref()
                .unwrap_err()
                .contains("hosting provider collision"),
        "override must not weaken hosting-provider rule: {provider_res:?}"
    );

    std::env::remove_var(DiversityValidator::V3_TEST_ALLOW_SAME_SUBNET_ENV);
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
    // weight = min(1, sqrt(stake / s_min)): quartering stake halves weight,
    // meeting s_min gives full weight, anything above is capped (§4.2).
    // s_min comes from the consensus parameter (guard default 300 = 3x
    // base, §16.3), not a hard-coded constant.
    let s_min = zero_protocol::consensus_params::min_stake_guard() as f64;
    let factor_0 = SublinearWeightCalculator::stake_factor("0", "guard");
    assert_eq!(factor_0, 0.0);

    let quarter = format!("{}", s_min / 4.0);
    let factor_quarter = SublinearWeightCalculator::stake_factor(&quarter, "guard");
    assert!((factor_quarter - 0.5).abs() < 0.01, "got {factor_quarter}");

    let full = format!("{s_min}");
    assert_eq!(SublinearWeightCalculator::stake_factor(&full, "guard"), 1.0);

    let four_x = format!("{}", s_min * 4.0);
    assert_eq!(
        SublinearWeightCalculator::stake_factor(&four_x, "guard"),
        1.0,
        "capped at 1.0"
    );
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

    // Isolated HOME: get_or_create_guard_set() returns any guard set already
    // persisted under $HOME, so a set left by another test or a real run
    // would otherwise be returned instead of the freshly built one.
    let _env = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let tmp_home = tempfile::tempdir().unwrap();
    let prior_home = std::env::var("HOME").ok();
    std::env::set_var("HOME", tmp_home.path());
    let guard_set = GuardManager::get_or_create_guard_set(&candidates, None, 1700000000);
    match prior_home {
        Some(h) => std::env::set_var("HOME", h),
        None => std::env::remove_var("HOME"),
    }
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

// ---------------------------------------------------------------------------
// TESTING ONLY — per-rule node-placement switches (DiversityTestOverride).
// Serialized on ENV_MUTEX (process-global env).
// ---------------------------------------------------------------------------

fn clear_override_env() {
    for r in zero_protocol::path_selection::DiversityTestOverride::ALL {
        std::env::remove_var(r.env());
    }
    std::env::remove_var(zero_protocol::path_selection::DiversityTestOverride::ALL_ENV);
}

/// Two relays on the same Hetzner-like network: same /16, AS, provider and
/// country, different fingerprints.
fn same_network_pair() -> (RemoteNode, RemoteNode) {
    (
        mock_node(
            "204.168.177.167:9002",
            "mix",
            "b2:m1",
            vec![],
            24940,
            "Hetzner",
            "FI",
        ),
        mock_node(
            "204.168.195.49:9004",
            "exit",
            "b2:ex",
            vec![],
            24940,
            "Hetzner",
            "FI",
        ),
    )
}

/// Same AS/provider/country but distinct /16s.
fn same_operator_distinct_subnets() -> (RemoteNode, RemoteNode) {
    (
        mock_node(
            "204.168.177.167:9002",
            "mix",
            "b2:m1",
            vec![],
            24940,
            "Hetzner",
            "FI",
        ),
        mock_node(
            "89.167.84.13:9001",
            "guard",
            "b2:g1",
            vec![],
            24940,
            "Hetzner",
            "FI",
        ),
    )
}

#[test]
fn node_rule_switches_have_no_effect_without_the_build_feature_or_when_unset() {
    let _g = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    clear_override_env();
    let (a, b) = same_operator_distinct_subnets();
    assert!(
        DiversityValidator::check_diversity(&a, &[&b]).is_err(),
        "same AS/provider must be rejected by default"
    );
    #[cfg(not(feature = "testnet-unsafe-diversity"))]
    {
        std::env::set_var(
            zero_protocol::path_selection::DiversityTestOverride::ALL_ENV,
            "1",
        );
        for r in zero_protocol::path_selection::DiversityTestOverride::ALL {
            std::env::set_var(r.env(), "1");
            assert!(!r.enabled(), "{r:?} must be inert in a production build");
        }
        assert!(DiversityValidator::check_diversity(&a, &[&b]).is_err());
        clear_override_env();
    }
}

#[cfg(feature = "testnet-unsafe-diversity")]
mod node_rule_switches {
    use super::*;
    use zero_protocol::path_selection::DiversityTestOverride as O;

    #[test]
    fn as_and_provider_rules_need_both_switches() {
        let _g = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        clear_override_env();
        let (a, b) = same_operator_distinct_subnets();

        std::env::set_var(O::SameAs.env(), "1");
        let err = DiversityValidator::check_diversity(&a, &[&b]).unwrap_err();
        assert!(
            err.contains("provider"),
            "AS relaxed, provider still enforced: {err}"
        );

        std::env::set_var(O::SameProvider.env(), "1");
        assert!(DiversityValidator::check_diversity(&a, &[&b]).is_ok());

        std::env::set_var(O::SameAs.env(), "0");
        assert!(DiversityValidator::check_diversity(&a, &[&b])
            .unwrap_err()
            .contains("AS"));
        clear_override_env();
    }

    #[test]
    fn master_switch_relaxes_all_rules_for_the_same_network_testnet() {
        let _g = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        clear_override_env();
        let (a, b) = same_network_pair();
        assert!(DiversityValidator::check_diversity(&a, &[&b]).is_err());

        std::env::set_var(O::ALL_ENV, "1");
        for r in O::ALL {
            assert!(r.enabled(), "{r:?} relaxed by the master switch");
        }
        assert!(DiversityValidator::check_diversity(&a, &[&b]).is_ok());
        clear_override_env();
    }

    #[test]
    fn a_rule_set_to_zero_stays_enforced_under_the_master_switch() {
        let _g = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        clear_override_env();
        std::env::set_var(O::ALL_ENV, "1");
        std::env::set_var(O::SameSubnet.env(), "0");
        assert!(!O::SameSubnet.enabled());
        let (a, b) = same_network_pair();
        assert!(DiversityValidator::check_diversity(&a, &[&b])
            .unwrap_err()
            .contains("subnet"));
        clear_override_env();
    }

    #[test]
    fn guard_exit_country_rule_has_its_own_switch() {
        let _g = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        clear_override_env();
        let (exit, guard) = same_operator_distinct_subnets();
        assert!(DiversityValidator::check_guard_exit_isolation(&guard, &exit, None).is_err());
        std::env::set_var(O::SameCountry.env(), "1");
        assert!(DiversityValidator::check_guard_exit_isolation(&guard, &exit, None).is_ok());
        clear_override_env();
    }

    #[test]
    fn fingerprint_and_family_rules_can_never_be_relaxed() {
        let _g = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        clear_override_env();
        std::env::set_var(O::ALL_ENV, "1");
        let a = mock_node("1.1.0.1:1", "mix", "b2:same", vec![], 1, "A", "DE");
        let b = mock_node("2.2.0.1:1", "mix", "b2:same", vec![], 2, "B", "NL");
        assert!(DiversityValidator::check_diversity(&a, &[&b]).is_err());
        let c = mock_node(
            "3.3.0.1:1",
            "mix",
            "b2:c",
            vec!["b2:d".into()],
            3,
            "C",
            "SE",
        );
        let d = mock_node("4.4.0.1:1", "mix", "b2:d", vec![], 4, "D", "PL");
        assert!(DiversityValidator::check_diversity(&d, &[&c]).is_err());
        clear_override_env();
    }
}

// ---------------------------------------------------------------------------
// ADR 0013 §4 step 1 — the guard reputation floor, on both halves.
//
// Regression cover for the defect this suite's sibling
// `beta_phase1_tests::m01_reputation_weighted_path_excludes_blacklisted_node`
// caught: guard pinning used to override the reputation blacklist outright.
// A node already scored into the ground was pinned as Primary purely for
// being first in the candidate list, and `select_path` then took the first
// member of the pinned set unconditionally — so a blacklisted guard stayed
// the client's guard for the life of the set.
// ---------------------------------------------------------------------------

/// Build a pinned set directly, bypassing construction, so the *selection*
/// half is what is under test.
fn pinned_set(
    members: Vec<zero_protocol::guard::GuardSetMember>,
) -> zero_protocol::guard::GuardSet {
    zero_protocol::guard::GuardSet { members }
}

fn primary_member(n: &RemoteNode, now: i64) -> zero_protocol::guard::GuardSetMember {
    zero_protocol::guard::GuardSetMember {
        address: n.address.clone(),
        public_key: n.public_key.clone(),
        node_type: n.node_type.clone(),
        fingerprint: n.fingerprint.clone(),
        family: n.family.clone(),
        network_attribution: n.network_attribution.clone(),
        ml_kem_768: n.ml_kem_768.clone(),
        ml_dsa65_pk: n.ml_dsa65_pk.clone(),
        ed25519_pk: n.ed25519_pk.clone(),
        chosen_at: now,
        last_seen: now,
        role: zero_protocol::guard::GuardSetRole::Primary,
        settle_until: None,
    }
}

#[test]
fn pinned_guard_below_the_reputation_floor_is_skipped_for_a_healthy_one() {
    let now = 1_700_000_000;
    let bad = mock_node(
        "198.51.10.1:9001",
        "guard",
        "b2:g1",
        vec![],
        1001,
        "P1",
        "US",
    );
    let good = mock_node(
        "198.55.10.1:9001",
        "guard",
        "b2:g2",
        vec![],
        1002,
        "P2",
        "US",
    );
    let relay = mock_node(
        "198.52.20.1:9001",
        "relay",
        "b2:r1",
        vec![],
        2001,
        "P3",
        "CA",
    );
    let exit = mock_node(
        "198.54.40.1:9001",
        "exit",
        "b2:e1",
        vec![],
        4001,
        "P4",
        "DE",
    );

    let mut rep = zero_protocol::reputation::ReputationStore::default();
    for _ in 0..5 {
        rep.record_circuit_failure(&bad.address);
    }

    let set = pinned_set(vec![primary_member(&bad, now), primary_member(&good, now)]);
    let path = PathSelector::select_path(
        PathProfile::L2Standard,
        &[],
        &[relay],
        &[],
        &[exit],
        Some(&set),
        Some(&rep),
        None,
        now,
    )
    .expect("a healthy pinned member is still available");

    assert_eq!(
        path[0].address.to_string(),
        good.address,
        "selection must skip the pinned member below the floor, not use it"
    );
    assert_eq!(
        set.members.len(),
        2,
        "skipping is not eviction — the member stays pinned for check_and_rotate"
    );
}

#[test]
fn pinned_guard_set_entirely_below_the_floor_fails_closed() {
    let now = 1_700_000_000;
    let bad = mock_node(
        "198.51.10.1:9001",
        "guard",
        "b2:g1",
        vec![],
        1001,
        "P1",
        "US",
    );
    let relay = mock_node(
        "198.52.20.1:9001",
        "relay",
        "b2:r1",
        vec![],
        2001,
        "P3",
        "CA",
    );
    let exit = mock_node(
        "198.54.40.1:9001",
        "exit",
        "b2:e1",
        vec![],
        4001,
        "P4",
        "DE",
    );

    let mut rep = zero_protocol::reputation::ReputationStore::default();
    for _ in 0..5 {
        rep.record_circuit_failure(&bad.address);
    }

    let set = pinned_set(vec![primary_member(&bad, now)]);
    let result = PathSelector::select_path(
        PathProfile::L2Standard,
        &[],
        &[relay],
        &[],
        &[exit],
        Some(&set),
        Some(&rep),
        None,
        now,
    );

    // ADR 0013 §3: a guard constraint that cannot be met is a hard failure,
    // not a relaxation — same rule `pick_candidate_from_pool` already
    // applies when every candidate in a pool is blacklisted.
    assert!(
        result.is_err(),
        "using a blacklisted guard anyway would defeat blacklisting entirely"
    );
}

#[test]
fn pinned_guard_is_used_normally_when_no_reputation_store_is_supplied() {
    let now = 1_700_000_000;
    let guard = mock_node(
        "198.51.10.1:9001",
        "guard",
        "b2:g1",
        vec![],
        1001,
        "P1",
        "US",
    );
    let relay = mock_node(
        "198.52.20.1:9001",
        "relay",
        "b2:r1",
        vec![],
        2001,
        "P3",
        "CA",
    );
    let exit = mock_node(
        "198.54.40.1:9001",
        "exit",
        "b2:e1",
        vec![],
        4001,
        "P4",
        "DE",
    );

    let set = pinned_set(vec![primary_member(&guard, now)]);
    let path = PathSelector::select_path(
        PathProfile::L2Standard,
        &[],
        &[relay],
        &[],
        &[exit],
        Some(&set),
        None,
        None,
        now,
    )
    .expect("no reputation data must not refuse a pinned guard");
    assert_eq!(path[0].address.to_string(), guard.address);
}

// ── D-A6: what Rule 2 actually guarantees ───────────────────────────────

/// Rule 2 (operator-family exclusion) is an honesty check, not Sybil
/// resistance, and this test pins that so nobody counts it as the latter.
///
/// `family` is self-declared — it arrives verbatim from the relay's own
/// submitted descriptor (`dirauth/intake.rs`). Two relays run by the same
/// hostile operator who simply declares nothing are, to this rule,
/// unrelated. That is the long-known Tor `MyFamily` weakness, and it is
/// why D-A6 accepted ADRs 0029/0031/0033: a verifiable operator identity
/// is the only thing that closes it.
///
/// Written as a test rather than only a comment because an executable
/// statement of a limitation cannot quietly stop being true.
#[test]
fn rule_2_does_not_catch_an_operator_who_declares_no_family() {
    use zero_protocol::path_selection::DiversityValidator;

    // Same operator, two relays, no family declared by either — and
    // deliberately diverse on every other axis so Rules 3–5 cannot be
    // what rejects or accepts them.
    let a = mock_node(
        "192.0.2.10:9001",
        "guard",
        "fp-operator-a-node-1",
        vec![],
        64500,
        "HosterOne",
        "DE",
    );
    let b = mock_node(
        "198.51.100.10:9001",
        "mix",
        "fp-operator-a-node-2",
        vec![],
        64501,
        "HosterTwo",
        "FR",
    );

    assert!(
        DiversityValidator::check_diversity(&b, &[&a]).is_ok(),
        "two relays of one undeclared operator pass every diversity rule — \
         this is the gap ADRs 0029/0031/0033 exist to close, not a bug in \
         this function"
    );
}

/// The other half of the same statement: when an operator *is* honest and
/// declares the relationship, Rule 2 does its job. Both directions are
/// checked, because the rule is written as a mutual test and a one-sided
/// implementation would pass a naive test.
#[test]
fn rule_2_does_catch_an_operator_who_declares_their_family() {
    use zero_protocol::path_selection::DiversityValidator;

    let a = mock_node(
        "192.0.2.10:9001",
        "guard",
        "fp-honest-node-1",
        vec!["fp-honest-node-2".to_string()],
        64500,
        "HosterOne",
        "DE",
    );
    let b = mock_node(
        "198.51.100.10:9001",
        "mix",
        "fp-honest-node-2",
        vec![],
        64501,
        "HosterTwo",
        "FR",
    );

    assert!(
        DiversityValidator::check_diversity(&b, &[&a]).is_err(),
        "a declared family member must be refused"
    );
    assert!(
        DiversityValidator::check_diversity(&a, &[&b]).is_err(),
        "and the exclusion must be mutual — declared on either side is enough"
    );
}
