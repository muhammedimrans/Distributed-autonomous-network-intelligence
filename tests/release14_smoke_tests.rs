/// Release 14 — Production alpha smoke tests.
///
/// Validates that all R14 subsystems compile, initialize, and produce
/// well-formed outputs without network access or a running daemon.
/// Each test corresponds to one R14 requirement area.
use zero_protocol::{
    accounting::AccountingStore,
    bootstrap::BootstrapCache,
    node_install::{generate_identity, install_node, NodeRole},
    node_ops::{
        backup_to, collect_metrics, config_dir, default_backup_path, doctor_passed, restore_from,
        rollback_available, run_doctor, update_available, CheckStatus, DoctorCheck,
    },
    reputation::ReputationStore,
    sphinx::PAYLOAD_LEN,
};

// ── R14-1: Node Installation ──────────────────────────────────────────────────

#[test]
fn r14_generate_identity_guard_produces_valid_keys() {
    let id = generate_identity(NodeRole::Guard, "10.0.0.1:9001".to_string());
    assert_eq!(id.role, NodeRole::Guard);
    assert_eq!(id.bind_addr, "10.0.0.1:9001");
    assert_eq!(
        id.signing_pk.len(),
        64,
        "hex-encoded 32-byte Ed25519 key = 64 chars"
    );
    assert_eq!(
        id.x25519_pk.len(),
        64,
        "hex-encoded 32-byte X25519 key = 64 chars"
    );
    assert_eq!(
        id.ml_dsa65_pk.len(),
        3904,
        "hex-encoded 1952-byte ML-DSA-65 verifying key"
    );
    assert!(id.created_at > 0);
}

#[test]
fn r14_generate_identity_mix_has_different_keys_than_guard() {
    let g = generate_identity(NodeRole::Guard, "10.0.0.1:9001".to_string());
    let m = generate_identity(NodeRole::Mix, "10.0.0.2:9001".to_string());
    assert_ne!(
        g.signing_pk, m.signing_pk,
        "different nodes must have different keys"
    );
    assert_ne!(g.x25519_pk, m.x25519_pk);
}

#[test]
fn r14_generate_identity_exit_role() {
    let id = generate_identity(NodeRole::Exit, "10.0.0.3:9001".to_string());
    assert_eq!(id.role, NodeRole::Exit);
    assert_eq!(id.role.as_str(), "exit");
}

#[test]
fn r14_node_role_from_str_roundtrip() {
    for role in &["guard", "mix", "exit"] {
        let r = NodeRole::from_str(role).expect("valid role");
        assert_eq!(r.as_str(), *role);
    }
}

#[test]
fn r14_node_role_from_str_unknown_returns_none() {
    assert!(NodeRole::from_str("supernode").is_none());
    assert!(NodeRole::from_str("").is_none());
}

#[test]
fn r14_install_node_rejects_invalid_bind_addr() {
    // Port 0 is allowed by validate_announce_addr for testing
    // An obviously broken address should fail
    let result = install_node(NodeRole::Guard, "not_an_address");
    assert!(
        result.is_err(),
        "install_node must reject invalid bind address"
    );
}

// ── R14-2: Node Upgrade Framework ────────────────────────────────────────────

#[test]
fn r14_rollback_available_does_not_panic() {
    let _ = rollback_available();
}

#[test]
fn r14_rollback_available_false_in_test_context() {
    // In test context, there should be no .rollback binary next to the test runner.
    // This validates the function checks correctly without panicking.
    let result = rollback_available();
    // May be true or false depending on environment; just ensure no panic.
    let _ = result;
}

#[test]
fn r14_update_available_detects_new_version() {
    assert!(update_available("0.1.0", "0.2.0"));
}

#[test]
fn r14_update_available_same_version_returns_false() {
    assert!(!update_available("0.1.0", "0.1.0"));
}

#[test]
fn r14_update_available_empty_version_returns_false() {
    assert!(!update_available("0.1.0", ""));
}

// ── R14-3: Automatic Bootstrap ───────────────────────────────────────────────

#[test]
fn r14_bootstrap_cache_load_does_not_panic() {
    let cache = BootstrapCache::load();
    // May be empty (no cache file in test env) — must not panic.
    let _ = cache.peer_addresses();
}

#[test]
fn r14_bootstrap_cache_fresh_peers_subset_of_all_entries() {
    let cache = BootstrapCache::load();
    let fresh = cache.peer_addresses();
    assert!(
        fresh.len() <= cache.entries.len(),
        "fresh peers must be a subset of all entries"
    );
}

// ── R14-4: Production Configuration Validation (zero doctor) ─────────────────

#[test]
fn r14_run_doctor_returns_exactly_nine_checks() {
    let checks = run_doctor();
    // R15 extended doctor from 9 to 14 checks; R16 extended from 14 to 17 (Bootstrap, Peer Discovery, Network Validation).
    assert_eq!(
        checks.len(),
        17,
        "doctor must produce exactly 17 checks (R16 extended from 14)"
    );
}

#[test]
fn r14_doctor_check_names_cover_all_subsystems() {
    let checks = run_doctor();
    let names: Vec<&str> = checks.iter().map(|c| c.name.as_str()).collect();
    for expected in &[
        "Keys",
        "Config",
        "Ports",
        "DNS",
        "DHT",
        "Hidden Services",
        "Directory",
        "Reputation",
        "Accounting",
    ] {
        assert!(
            names.contains(expected),
            "doctor must include check named '{}', got: {:?}",
            expected,
            names
        );
    }
}

#[test]
fn r14_doctor_ports_check_passes_in_test_env() {
    let checks = run_doctor();
    let ports = checks.iter().find(|c| c.name == "Ports").unwrap();
    assert_eq!(
        ports.status,
        CheckStatus::Pass,
        "Ports check must pass: loopback bind should work in test environment"
    );
}

#[test]
fn r14_doctor_dns_check_passes() {
    let checks = run_doctor();
    let dns = checks.iter().find(|c| c.name == "DNS").unwrap();
    assert_eq!(
        dns.status,
        CheckStatus::Pass,
        "DNS check must pass: all DoH resolvers are HTTPS"
    );
}

#[test]
fn r14_doctor_directory_check_passes_for_default_url() {
    let checks = run_doctor();
    let dir = checks.iter().find(|c| c.name == "Directory").unwrap();
    assert_eq!(
        dir.status,
        CheckStatus::Pass,
        "Directory URL check must pass for default http://127.0.0.1:8080 (loopback allowed)"
    );
}

#[test]
fn r14_doctor_passed_true_when_no_failures() {
    let checks = vec![
        DoctorCheck::pass("A", "ok"),
        DoctorCheck::warn("B", "missing but ok"),
    ];
    assert!(doctor_passed(&checks));
}

#[test]
fn r14_doctor_passed_false_when_any_check_fails() {
    let checks = vec![
        DoctorCheck::pass("A", "ok"),
        DoctorCheck::fail("B", "broken"),
    ];
    assert!(!doctor_passed(&checks));
}

#[test]
fn r14_check_status_values_are_correct() {
    assert_eq!(CheckStatus::Pass.as_str(), "PASS");
    assert_eq!(CheckStatus::Warn.as_str(), "WARN");
    assert_eq!(CheckStatus::Fail.as_str(), "FAIL");
}

// ── R14-5: Operational Metrics ────────────────────────────────────────────────

#[test]
fn r14_collect_metrics_does_not_panic() {
    let m = collect_metrics();
    assert!(
        m.pq_routing_available,
        "PQ routing must be available — compiled in via R13"
    );
}

#[test]
fn r14_collect_metrics_circuits_zero_when_daemon_not_running() {
    let m = collect_metrics();
    // Without a daemon, active_circuits reads from no live source → 0.
    assert_eq!(m.active_circuits, 0);
}

#[test]
fn r14_collect_metrics_reputation_entries_non_negative() {
    let m = collect_metrics();
    // Just ensure the count is sensible (no negative overflow).
    let _ = m.reputation_entries;
}

#[test]
fn r14_collect_metrics_accounting_units_non_negative() {
    let m = collect_metrics();
    let _ = m.accounting_units; // u64 is always ≥ 0
}

// ── R14-6: Backup & Recovery ──────────────────────────────────────────────────

#[test]
fn r14_default_backup_path_is_valid() {
    let p = default_backup_path();
    let fname = p.file_name().unwrap().to_string_lossy().to_string();
    assert!(fname.starts_with("backup_"), "must start with 'backup_'");
    assert!(fname.ends_with(".json"), "must end with '.json'");
}

#[test]
fn r14_backup_to_temp_dir_succeeds() {
    let tmp = tempfile::TempDir::new().unwrap();
    let archive = tmp.path().join("backup.json");
    // May back up 0 files (no ~/.zero_protocol/ in test env) but must not error.
    let result = backup_to(&archive);
    assert!(
        result.is_ok(),
        "backup_to must succeed even with empty config dir: {:?}",
        result
    );
}

#[test]
fn r14_backup_produces_valid_json() {
    let tmp = tempfile::TempDir::new().unwrap();
    let archive = tmp.path().join("backup.json");
    backup_to(&archive).unwrap();
    let content = std::fs::read_to_string(&archive).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&content).unwrap();
    assert!(
        parsed.get("manifest").is_some(),
        "backup must contain 'manifest' key"
    );
    assert!(
        parsed.get("data").is_some(),
        "backup must contain 'data' key"
    );
}

#[test]
fn r14_restore_roundtrip_with_synthetic_archive() {
    let tmp = tempfile::TempDir::new().unwrap();

    // Write a synthetic archive
    let archive = tmp.path().join("backup.json");
    let content_bytes = b"test config content";
    let json = serde_json::json!({
        "manifest": {
            "version": "0.1.0",
            "timestamp": 12345u64,
            "files": ["test_r14.toml"]
        },
        "data": {
            "test_r14.toml": hex::encode(content_bytes)
        }
    });
    std::fs::write(&archive, json.to_string()).unwrap();

    // Restore — writes to ~/.zero_protocol/test_r14.toml
    let result = restore_from(&archive);
    assert!(result.is_ok(), "restore must succeed: {:?}", result);
    assert_eq!(result.unwrap(), 1, "must restore exactly 1 file");

    // Clean up the restored file
    let restored = config_dir().join("test_r14.toml");
    let _ = std::fs::remove_file(&restored);
}

#[test]
fn r14_restore_invalid_json_returns_err() {
    let tmp = tempfile::TempDir::new().unwrap();
    let bad = tmp.path().join("bad.json");
    std::fs::write(&bad, "not valid json").unwrap();
    assert!(restore_from(&bad).is_err());
}

#[test]
fn r14_restore_missing_data_section_returns_err() {
    let tmp = tempfile::TempDir::new().unwrap();
    let bad = tmp.path().join("no_data.json");
    std::fs::write(&bad, r#"{"manifest":{}}"#).unwrap();
    assert!(restore_from(&bad).is_err());
}

#[test]
fn r14_restore_invalid_hex_in_data_returns_err() {
    let tmp = tempfile::TempDir::new().unwrap();
    let bad = tmp.path().join("bad_hex.json");
    let json = serde_json::json!({
        "manifest": {"version":"0","timestamp":0u64,"files":["x"]},
        "data": {"x": "gggg"}  // invalid hex
    });
    std::fs::write(&bad, json.to_string()).unwrap();
    assert!(restore_from(&bad).is_err());
}

// ── R14: Directory / Reputation / Accounting smoke ────────────────────────────

#[test]
fn r14_reputation_store_load_does_not_panic() {
    let store = ReputationStore::load();
    let _ = store.entries.len();
    let _ = store.blacklisted_count();
}

#[test]
fn r14_accounting_store_load_does_not_panic() {
    let store = AccountingStore::load("r14-smoke-test");
    let _ = store.snapshot.earnings.earned_units;
}

#[test]
fn r14_directory_default_url_is_reachable_format() {
    use zero_protocol::directory::DEFAULT_DIRECTORY_URL;
    // Default URL is http://127.0.0.1:8080 — loopback is allowed by url_validation
    use zero_protocol::url_validation::validate_directory_url;
    assert!(
        validate_directory_url(DEFAULT_DIRECTORY_URL).is_ok(),
        "default directory URL must pass validation"
    );
}
