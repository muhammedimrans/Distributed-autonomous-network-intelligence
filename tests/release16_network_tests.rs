//! Release 16 — Public Alpha Network Deployment test suite (25 tests).
//!
//! Tests cover: BootstrapRegistry, PeerHealthTracker, network validation,
//! alpha metrics, release status, node registration, and doctor count.

use zero_protocol::{
    bootstrap::{PeerDiscoveryConfig, PeerHealthTracker},
    bootstrap_registry::{
        BootstrapHealthReport, BootstrapNode, BootstrapRegistry, NodeRegistrationStatus,
        BOOTSTRAP_CONFIG_FILE, HEALTH_CHECK_INTERVAL_SECS, MAX_CONSECUTIVE_FAILURES,
    },
    network_validation::{
        collect_alpha_metrics, run_network_validation, validate_circuit_topology,
        validate_dht_replication, validate_directory_propagation, validate_dns_resolution,
        ValidationStatus,
    },
    node_ops::run_doctor,
    release_manager::build_release_status_report,
};

// ── BootstrapRegistry tests ───────────────────────────────────────────────────

#[test]
fn r16_bootstrap_registry_defaults_has_nodes() {
    let reg = BootstrapRegistry::defaults();
    assert!(!reg.primary.is_empty(), "defaults must have primary nodes");
    assert!(
        !reg.fallback.is_empty(),
        "defaults must have fallback nodes"
    );
}

#[test]
fn r16_bootstrap_node_is_valid_address_valid() {
    assert!(BootstrapNode::is_valid_address("1.2.3.4:9001"));
    assert!(BootstrapNode::is_valid_address("localhost:9001"));
}

#[test]
fn r16_bootstrap_node_is_valid_address_invalid() {
    assert!(!BootstrapNode::is_valid_address("nocolon"));
    assert!(!BootstrapNode::is_valid_address("1.2.3.4:0"));
    assert!(!BootstrapNode::is_valid_address(":9001"));
    assert!(!BootstrapNode::is_valid_address("1.2.3.4:99999"));
}

#[test]
fn r16_bootstrap_registry_mark_failed_increments() {
    let mut reg = BootstrapRegistry::defaults();
    let addr = reg.primary[0].address.clone();
    reg.mark_failed(&addr);
    assert_eq!(reg.primary[0].consecutive_failures, 1);
    assert!(reg.primary[0].healthy);
}

#[test]
fn r16_bootstrap_registry_max_failures_marks_unhealthy() {
    let mut reg = BootstrapRegistry::defaults();
    let addr = reg.primary[0].address.clone();
    for _ in 0..MAX_CONSECUTIVE_FAILURES {
        reg.mark_failed(&addr);
    }
    assert!(!reg.primary[0].healthy);
}

#[test]
fn r16_bootstrap_registry_mark_healthy_resets() {
    let mut reg = BootstrapRegistry::defaults();
    let addr = reg.primary[0].address.clone();
    for _ in 0..MAX_CONSECUTIVE_FAILURES {
        reg.mark_failed(&addr);
    }
    reg.mark_healthy(&addr);
    assert!(reg.primary[0].healthy);
    assert_eq!(reg.primary[0].consecutive_failures, 0);
}

#[test]
fn r16_bootstrap_registry_rotate_primary() {
    let mut reg = BootstrapRegistry::defaults();
    let first = reg.primary[0].address.clone();
    let second = reg.primary[1].address.clone();
    reg.rotate_primary();
    assert_eq!(reg.primary[0].address, second);
    assert_eq!(reg.primary.last().unwrap().address, first);
}

#[test]
fn r16_bootstrap_registry_all_addresses_primary_first() {
    let reg = BootstrapRegistry::defaults();
    let all = reg.all_addresses();
    assert!(!all.is_empty());
    // First address should be a primary node
    let primary_addrs: std::collections::HashSet<String> =
        reg.primary.iter().map(|n| n.address.clone()).collect();
    assert!(primary_addrs.contains(&all[0]));
}

#[test]
fn r16_bootstrap_health_report_from_defaults() {
    let reg = BootstrapRegistry::defaults();
    let report = BootstrapHealthReport::from_registry(&reg);
    assert_eq!(report.total_primary, reg.primary.len());
    assert_eq!(report.healthy_primary, reg.primary.len());
    assert!(report.is_healthy());
}

#[test]
fn r16_node_registration_status_ok_fail() {
    let ok = NodeRegistrationStatus::ok("all clear");
    assert!(ok.success);
    assert!(ok.identity_valid);
    let fail = NodeRegistrationStatus::fail("missing key");
    assert!(!fail.success);
}

#[test]
fn r16_bootstrap_registry_toml_round_trip() {
    let reg = BootstrapRegistry::defaults();
    let s = toml::to_string_pretty(&reg).unwrap();
    let loaded: BootstrapRegistry = toml::from_str(&s).unwrap();
    assert_eq!(loaded.primary.len(), reg.primary.len());
    assert_eq!(loaded.primary[0].address, reg.primary[0].address);
}

#[test]
fn r16_bootstrap_config_file_constant() {
    assert_eq!(BOOTSTRAP_CONFIG_FILE, "bootstrap.toml");
}

#[test]
fn r16_health_check_interval_constant() {
    assert_eq!(HEALTH_CHECK_INTERVAL_SECS, 300);
}

// ── PeerHealthTracker tests ───────────────────────────────────────────────────

#[test]
fn r16_peer_health_tracker_mark_healthy() {
    let mut tracker = PeerHealthTracker::default();
    tracker.mark_healthy("1.2.3.4:9001");
    let healthy = tracker.healthy_peers();
    assert_eq!(healthy.len(), 1);
    assert_eq!(healthy[0], "1.2.3.4:9001");
}

#[test]
fn r16_peer_health_tracker_mark_failed_three_times() {
    let mut tracker = PeerHealthTracker::default();
    let addr = "1.2.3.4:9001";
    tracker.mark_healthy(addr);
    tracker.mark_failed(addr);
    tracker.mark_failed(addr);
    tracker.mark_failed(addr);
    assert!(
        tracker.healthy_peers().is_empty(),
        "3 failures must mark unhealthy"
    );
}

#[test]
fn r16_peer_health_tracker_evict_stale() {
    let mut tracker = PeerHealthTracker::default();
    tracker.mark_healthy("1.2.3.4:9001");
    // Evict with 0-second timeout — everything is stale
    tracker.evict_stale(0);
    assert!(tracker.peers.is_empty());
}

#[test]
fn r16_peer_discovery_config_defaults() {
    let cfg = PeerDiscoveryConfig::default();
    assert_eq!(cfg.refresh_interval_secs, 300);
    assert_eq!(cfg.eviction_timeout_secs, 86_400);
    assert!(cfg.max_peers > 0);
}

// ── Network validation tests ──────────────────────────────────────────────────

#[test]
fn r16_validate_circuit_topology_four_healthy_nodes_passes() {
    let make = |addr: &str| BootstrapNode {
        address: addr.to_string(),
        pubkey: None,
        region: None,
        healthy: true,
        last_checked: 0,
        consecutive_failures: 0,
    };
    let reg = BootstrapRegistry {
        primary: vec![make("1.2.3.4:9001"), make("1.2.3.4:9002")],
        fallback: vec![make("1.2.3.4:9003"), make("1.2.3.4:9004")],
    };
    let check = validate_circuit_topology(&reg);
    assert_eq!(check.status, ValidationStatus::Pass);
}

#[test]
fn r16_validate_dht_replication_passes_with_enough_peers() {
    let peers: Vec<String> = (0..4).map(|i| format!("10.0.0.{}:9001", i)).collect();
    let check = validate_dht_replication(&peers);
    assert_eq!(check.status, ValidationStatus::Pass);
}

#[test]
fn r16_validate_dns_resolution_https_only_passes() {
    let urls = &["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"];
    let check = validate_dns_resolution(urls);
    assert_eq!(check.status, ValidationStatus::Pass);
}

#[test]
fn r16_validate_directory_propagation_loopback_passes() {
    let check = validate_directory_propagation("http://127.0.0.1:8080");
    assert_eq!(check.status, ValidationStatus::Pass);
}

#[test]
fn r16_run_network_validation_does_not_panic() {
    let cfg = zero_protocol::config::ZeroConfig::default();
    let report = run_network_validation(&cfg);
    assert!(!report.checks.is_empty());
    // At minimum: CircuitTopology, DHT, DNS, Directory, HS, Reputation
    assert_eq!(report.checks.len(), 6);
}

// ── Alpha metrics tests ───────────────────────────────────────────────────────

#[test]
fn r16_collect_alpha_metrics_does_not_panic() {
    let m = collect_alpha_metrics();
    let _ = m.network_size;
    let _ = m.bootstrap_success_rate;
    let _ = m.directory_sync_rate;
}

#[test]
fn r16_alpha_metrics_directory_sync_rate_100_for_valid_url() {
    let m = collect_alpha_metrics();
    // DEFAULT_DIRECTORY_URL is loopback — always passes url_validation
    assert_eq!(m.directory_sync_rate, 100);
}

// ── Release status tests ──────────────────────────────────────────────────────

#[test]
fn r16_release_status_does_not_panic() {
    let s = build_release_status_report();
    // Channel must always be one of stable/beta/dev
    let ch = s.channel.as_str();
    assert!(
        ch == "stable" || ch == "beta" || ch == "dev",
        "unexpected channel: {}",
        ch
    );
}

// ── Doctor count tests ────────────────────────────────────────────────────────

#[test]
fn r16_doctor_returns_seventeen_checks() {
    let checks = run_doctor();
    assert_eq!(
        checks.len(),
        17,
        "R16 extended doctor to 17 checks (Bootstrap, Peer Discovery, Network Validation)"
    );
}

#[test]
fn r16_doctor_has_bootstrap_peer_discovery_network_checks() {
    let checks = run_doctor();
    let names: Vec<&str> = checks.iter().map(|c| c.name.as_str()).collect();
    for expected in &["Bootstrap", "Peer Discovery", "Network Validation"] {
        assert!(
            names.contains(expected),
            "doctor must include '{}' check; got: {:?}",
            expected,
            names
        );
    }
}
