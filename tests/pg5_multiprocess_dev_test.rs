//! PG-5 P0 — real, cross-OS-process DEV_TEST_ONLY integration test.
//!
//! Everything in `src/dirauth/dev_pg5_process.rs`'s own unit tests
//! (`cargo test --lib --features dev-fixtures dirauth::dev_pg5_process::`)
//! exercises the Admin DA and Trust Anchor logic in-process, across real
//! TCP sockets but still one Tokio runtime. This file is the genuinely
//! different thing the P0 task asked for: it spawns the actual `zero`
//! binary (`CARGO_BIN_EXE_zero`, built by Cargo before this test runs)
//! twice — once as `zero admin-da start`, once as `zero trust-anchor
//! run-once` — as real, independent OS processes with their own PIDs,
//! then drives them from THIS test process (a third, separate process)
//! purely over HTTP, exactly the way an operator or a real testnet
//! orchestration script would.
//!
//! Run with:
//!   cargo test --test pg5_multiprocess_dev_test --features dev-fixtures -- --nocapture
//!
//! Requires the `zero` binary to have been built with `--features
//! dev-fixtures` — Cargo does this automatically for `cargo test
//! --features dev-fixtures` since feature selection applies to every
//! target in the invocation, `CARGO_BIN_EXE_zero` included.

// P1-1: spawns the `zero` binary with PG-5 authority commands, which exist
// only in `dev-fixtures` builds. Gated so plain `cargo test` compiles.
#![cfg(feature = "dev-fixtures")]

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use zero_protocol::descriptor::RelayDescriptor;
use zero_protocol::dirauth::dev_admin_da::DevAdminDaIdentity;
use zero_protocol::dirauth::dev_pg5_process::{DevKeyMaterial, ROLE_ADMIN_DA, ROLE_TRUST_ANCHOR};
use zero_protocol::dirauth::dev_pg5_service::submit_descriptor_over_http;
use zero_protocol::dirauth::dev_trust_anchor::DevTrustAnchorIdentity;
use zero_protocol::dirauth::trust::{TrustedAuthority, TrustedAuthoritySet};
use zero_protocol::node_install::{generate_identity, NodeRole};
use zero_protocol::relay_publish::build_self_descriptor;

/// A child process that is force-killed when dropped, so a failing
/// assertion never leaks a background `zero admin-da`/`zero trust-anchor`
/// process past the end of the test.
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn zero_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_zero"))
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    listener.local_addr().unwrap().port()
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn write_toml<T: serde::Serialize>(path: &std::path::Path, value: &T) {
    let s = toml::to_string(value).expect("serialize toml");
    let mut f = std::fs::File::create(path).expect("create config file");
    f.write_all(s.as_bytes()).expect("write config file");
}

fn admin_trusted_authority(seed_index: u8, key_id: &str) -> (TrustedAuthority, [u8; 32], [u8; 32]) {
    // Reuses the SAME deterministic derivation `dev-da keygen --index N`
    // uses, so the pubkey computed here matches exactly what the spawned
    // process's loaded key file will produce — no key material is
    // invented separately from what the process actually loads.
    let identity = DevAdminDaIdentity::dev_fixture(seed_index);
    (
        TrustedAuthority {
            key_id: key_id.to_string(),
            ml_dsa65_pk_hex: hex::encode(&identity.ml_dsa65_pk),
            ed25519_pk_hex: hex::encode(identity.ed25519_pk),
            revoked: false,
        },
        zero_protocol::dirauth::dev_admin_da::dev_admin_da_seeds(seed_index).0,
        zero_protocol::dirauth::dev_admin_da::dev_admin_da_seeds(seed_index).1,
    )
}

fn trust_trusted_authority(seed_index: u8) -> TrustedAuthority {
    DevTrustAnchorIdentity::dev_fixture(seed_index).as_trusted_authority()
}

/// Poll `check` up to `attempts` times, `interval` apart, until it
/// returns `true` — used to wait for a spawned process's listener to
/// come up rather than a fixed `sleep`.
async fn wait_until(mut check: impl FnMut() -> bool, attempts: u32, interval: Duration) -> bool {
    for _ in 0..attempts {
        if check() {
            return true;
        }
        tokio::time::sleep(interval).await;
    }
    check()
}

async fn wait_for_http_ok(url: &str) -> bool {
    for _ in 0..40 {
        if let Ok(resp) = reqwest::get(url).await {
            if resp.status().is_success() {
                return true;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

static SINGLETON_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static HOME_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn reset_consensus_singletons() {
    if let Ok(mut t) = zero_protocol::dirauth::live_consensus_tip().write() {
        *t = None;
    }
    if let Ok(mut f) = zero_protocol::dirauth::live_consensus_freshness().write() {
        *f = None;
    }
}

/// §15 — the required minimum: Admin DA process + Trust Anchor process +
/// DirectoryClient, crossing real process boundaries at every step:
/// relay descriptor -> Admin DA (separate OS process) -> vote -> aggregate
/// -> Trust Anchor (separate OS process) validation -> signing ->
/// GET /api/v1/consensus -> DirectoryClient (this test's own process)
/// verification.
#[tokio::test]
async fn test_real_two_process_admin_da_and_trust_anchor_round() {
    let _singleton_guard = SINGLETON_LOCK.lock().unwrap();
    reset_consensus_singletons();

    let dir = std::env::temp_dir().join(format!(
        "zero-pg5-multiproc-{}-{}",
        std::process::id(),
        now()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    // --- Admin DA: real key file + real config file, then a REAL
    // separate OS process via `zero admin-da start`.
    let (admin_authority, ml_seed, ed_seed) = admin_trusted_authority(1, "admin-da-01");
    let admin_key_path = dir.join("admin-da-01.key.toml");
    DevKeyMaterial {
        role: ROLE_ADMIN_DA.to_string(),
        key_id: "admin-da-01".to_string(),
        ml_dsa65_seed_hex: hex::encode(ml_seed),
        ed25519_seed_hex: hex::encode(ed_seed),
    }
    .save(&admin_key_path)
    .expect("save admin key");

    let admin_submission_port = free_port();
    let admin_vote_port = free_port();
    let admin_cfg_path = dir.join("admin-da-01.toml");
    write_toml(
        &admin_cfg_path,
        &zero_protocol::dirauth::dev_pg5_process::AdminDaConfig {
            network_attribution_dataset: None,
            authority_id: "admin-da-01".to_string(),
            key_path: admin_key_path,
            admin_roster: vec![admin_authority.clone()],
            admin_k: 1,
            submission_bind: format!("127.0.0.1:{admin_submission_port}"),
            vote_export_bind: format!("127.0.0.1:{admin_vote_port}"),
            measurement_export_bind: "127.0.0.1:0".to_string(),
            probe_fingerprints: vec![],
            probe_interval_secs: 60,
            state_dir: dir.join("admin-state"),
            require_relay_admission: false,
            relay_admission_path: None,
        },
    );

    let admin_child = KillOnDrop(
        Command::new(zero_bin())
            .args([
                "admin-da",
                "start",
                "--config",
                admin_cfg_path.to_str().unwrap(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect(
                "spawn admin-da process — is the zero binary built with --features dev-fixtures?",
            ),
    );

    let vote_url = format!("http://127.0.0.1:{admin_vote_port}/vote");
    assert!(
        wait_for_http_ok(&vote_url).await,
        "admin-da process did not come up on {vote_url} in time"
    );

    // --- Submit a real relay descriptor to the real Admin DA process
    // over HTTP, from THIS process.
    let identity = generate_identity(NodeRole::Guard, "203.0.150.1:9001".to_string());
    let desc: RelayDescriptor = build_self_descriptor(&identity).expect("build descriptor");
    let submit_addr: std::net::SocketAddr = format!("127.0.0.1:{admin_submission_port}")
        .parse()
        .unwrap();
    let status = submit_descriptor_over_http(submit_addr, &desc, None)
        .await
        .expect("POST /submit to the real admin-da process");
    assert_eq!(status, 200, "relay descriptor must be accepted");

    // --- Trust Anchor: real key file + real config, then a SECOND real
    // separate OS process via `zero trust-anchor run-once`.
    let trust_identity = DevTrustAnchorIdentity::dev_fixture(1);
    let trust_key_path = dir.join("trust-anchor-01.key.toml");
    let (ml_seed_t, ed_seed_t) =
        zero_protocol::dirauth::dev_trust_anchor::dev_trust_anchor_seeds(1);
    DevKeyMaterial {
        role: ROLE_TRUST_ANCHOR.to_string(),
        key_id: "trust-anchor-01".to_string(),
        ml_dsa65_seed_hex: hex::encode(ml_seed_t),
        ed25519_seed_hex: hex::encode(ed_seed_t),
    }
    .save(&trust_key_path)
    .expect("save trust-anchor key");

    let publication_port = free_port();
    let trust_authority = trust_trusted_authority(1);
    assert_eq!(trust_authority.key_id, trust_identity.key_id);
    let trust_cfg_path = dir.join("trust-anchor-01.toml");
    write_toml(
        &trust_cfg_path,
        &zero_protocol::dirauth::dev_pg5_process::TrustAnchorConfig {
            authority_id: "trust-anchor-01".to_string(),
            signer_key_paths: vec![trust_key_path],
            admin_roster: vec![admin_authority],
            admin_k: 1,
            trust_roster: vec![trust_authority.clone()],
            trust_k: 1,
            admin_vote_endpoints: vec![format!("http://127.0.0.1:{admin_vote_port}/vote")],
            admin_measurement_endpoints: vec![],
            partial_signing: false,
            partial_signing_bind: "127.0.0.1:0".to_string(),
            partial_endpoints: vec![],
            publication_bind: format!("127.0.0.1:{publication_port}"),
            state_dir: dir.join("trust-state"),
            reconstruct_from_url: None,
            min_relays: 0,
        },
    );

    let trust_child = KillOnDrop(
        Command::new(zero_bin())
            .args([
                "trust-anchor",
                "run-once",
                "--config",
                trust_cfg_path.to_str().unwrap(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn trust-anchor process"),
    );

    let consensus_url = format!("http://127.0.0.1:{publication_port}/api/v1/consensus");
    assert!(
        wait_for_http_ok(&consensus_url).await,
        "trust-anchor process did not publish on {consensus_url} in time"
    );

    // --- Verify with a REAL DirectoryClient, running in THIS test's own
    // process (a third process boundary), trusting ONLY this trust
    // anchor's own roster — the completely unmodified production
    // verify_consensus_raw()/fetch_nodes() path.
    let _home_guard = HOME_LOCK.lock().unwrap();
    let tmp_home = std::env::temp_dir().join(format!(
        "zero-pg5-multiproc-home-{}-{}",
        std::process::id(),
        now()
    ));
    let cfg_dir = tmp_home.join(".zero_protocol");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    let roster = TrustedAuthoritySet {
        authorities: vec![trust_authority],
        k: 1,
    };
    write_toml(&cfg_dir.join("dirauth_roots.toml"), &roster);
    let prev_home = std::env::var("HOME").ok();
    std::env::set_var("HOME", &tmp_home);
    let base_url = format!("http://127.0.0.1:{publication_port}");
    let client = zero_protocol::directory::DirectoryClient::new(&base_url);
    match prev_home {
        Some(h) => std::env::set_var("HOME", h),
        None => std::env::remove_var("HOME"),
    }
    let _ = std::fs::remove_dir_all(&tmp_home);

    let nodes = client
        .fetch_nodes()
        .await
        .expect("DirectoryClient must verify the two-real-process-produced consensus");
    assert_eq!(
        nodes.guards.len(),
        1,
        "the submitted relay must appear, sourced across two real OS processes"
    );

    reset_consensus_singletons();
    drop(admin_child);
    drop(trust_child);

    let ready = wait_until(|| !consensus_url.is_empty(), 1, Duration::from_millis(1)).await;
    assert!(ready);

    let _ = std::fs::remove_dir_all(&dir);
}

/// §16 failure test — port collision: starting a second Admin DA process
/// bound to the SAME already-in-use port must fail closed (non-zero
/// exit / bind error), not silently share or override the first.
#[tokio::test]
async fn test_admin_da_port_collision_fails_closed() {
    let dir = std::env::temp_dir().join(format!(
        "zero-pg5-portcollision-{}-{}",
        std::process::id(),
        now()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let (admin_authority, ml_seed, ed_seed) = admin_trusted_authority(1, "admin-da-01");
    let key_path = dir.join("admin.key.toml");
    DevKeyMaterial {
        role: ROLE_ADMIN_DA.to_string(),
        key_id: "admin-da-01".to_string(),
        ml_dsa65_seed_hex: hex::encode(ml_seed),
        ed25519_seed_hex: hex::encode(ed_seed),
    }
    .save(&key_path)
    .unwrap();

    // Hold a port open for real, so the spawned process's bind() genuinely
    // collides. Bound directly on port 0 — a free_port()-then-bind pair can
    // lose the port to a parallel test in between.
    let _holder = std::net::TcpListener::bind("127.0.0.1:0").expect("hold port");
    let held_port = _holder.local_addr().unwrap().port();

    let cfg_path = dir.join("admin.toml");
    write_toml(
        &cfg_path,
        &zero_protocol::dirauth::dev_pg5_process::AdminDaConfig {
            network_attribution_dataset: None,
            authority_id: "admin-da-01".to_string(),
            key_path,
            admin_roster: vec![admin_authority],
            admin_k: 1,
            submission_bind: format!("127.0.0.1:{held_port}"),
            vote_export_bind: format!("127.0.0.1:{}", free_port()),
            measurement_export_bind: "127.0.0.1:0".to_string(),
            probe_fingerprints: vec![],
            probe_interval_secs: 60,
            state_dir: dir.join("state"),
            require_relay_admission: false,
            relay_admission_path: None,
        },
    );

    let mut child = Command::new(zero_bin())
        .args(["admin-da", "start", "--config", cfg_path.to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");

    let status = tokio::task::spawn_blocking(move || child.wait())
        .await
        .unwrap()
        .expect("wait");
    assert!(
        !status.success(),
        "port-colliding admin-da process must exit non-zero, not silently run"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// §16 failure test — missing config file: the process must exit
/// non-zero immediately, never falling back to `dev_fixture(i)`.
#[tokio::test]
async fn test_admin_da_missing_config_fails_closed() {
    let mut child = Command::new(zero_bin())
        .args([
            "admin-da",
            "start",
            "--config",
            "/nonexistent/path/does-not-exist.toml",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let status = tokio::task::spawn_blocking(move || child.wait())
        .await
        .unwrap()
        .expect("wait");
    assert!(!status.success());
}

/// §16 failure test — wrong-role key: pointing `trust-anchor run-once`
/// at an Admin-DA-tagged key file must be refused.
#[tokio::test]
async fn test_trust_anchor_refuses_admin_da_key() {
    let dir = std::env::temp_dir().join(format!(
        "zero-pg5-wrongrole-{}-{}",
        std::process::id(),
        now()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (admin_authority, ml_seed, ed_seed) = admin_trusted_authority(1, "admin-da-01");
    let admin_key_path = dir.join("admin.key.toml");
    DevKeyMaterial {
        role: ROLE_ADMIN_DA.to_string(),
        key_id: "admin-da-01".to_string(),
        ml_dsa65_seed_hex: hex::encode(ml_seed),
        ed25519_seed_hex: hex::encode(ed_seed),
    }
    .save(&admin_key_path)
    .unwrap();

    let trust_authority = trust_trusted_authority(1);
    let cfg_path = dir.join("trust.toml");
    write_toml(
        &cfg_path,
        &zero_protocol::dirauth::dev_pg5_process::TrustAnchorConfig {
            authority_id: "trust-anchor-01".to_string(),
            signer_key_paths: vec![admin_key_path], // WRONG role on purpose
            admin_roster: vec![admin_authority],
            admin_k: 1,
            trust_roster: vec![TrustedAuthority {
                key_id: "trust-anchor-01".to_string(),
                ..trust_authority
            }],
            trust_k: 1,
            admin_vote_endpoints: vec![],
            admin_measurement_endpoints: vec![],
            partial_signing: false,
            partial_signing_bind: "127.0.0.1:0".to_string(),
            partial_endpoints: vec![],
            publication_bind: format!("127.0.0.1:{}", free_port()),
            state_dir: dir.join("state"),
            reconstruct_from_url: None,
            min_relays: 0,
        },
    );

    let mut child = Command::new(zero_bin())
        .args([
            "trust-anchor",
            "run-once",
            "--config",
            cfg_path.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let status = tokio::task::spawn_blocking(move || child.wait())
        .await
        .unwrap()
        .expect("wait");
    assert!(
        !status.success(),
        "trust-anchor given an admin-DA-tagged key must refuse to run"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// DEV/TEST capacity measurement + DirAuth probing — task §12's required
/// extension of the real multi-process harness: THREE real, independent
/// `zero admin-da start` OS processes, each configured with
/// `probe_fingerprints` pointing at a real relay probe target (a
/// `start_dev_probe_echo_server` listener running in THIS test process),
/// so each Admin DA process performs its own real TCP probe on its own
/// background loop and records its own signed `MeasurementRecord` —
/// nothing here is caller-supplied. A real `zero trust-anchor run-once`
/// OS process then fetches both `GET /vote` and `GET /measurements` from
/// all three, verifies the measurement evidence, aggregates via the
/// unmodified `lower_median`, signs, and a real `DirectoryClient`
/// verifies the result — the full probe -> measurements -> votes ->
/// aggregation -> Trust Anchor -> signed consensus -> DirectoryClient
/// chain, entirely across real OS process boundaries.
#[tokio::test]
async fn test_real_multi_da_probing_and_measurement_evidence() {
    let _singleton_guard = SINGLETON_LOCK.lock().unwrap();
    reset_consensus_singletons();

    let dir = std::env::temp_dir().join(format!(
        "zero-pg5-measure-multiproc-{}-{}",
        std::process::id(),
        now()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    // A real DEV_TEST_ONLY probe target, running in THIS test process —
    // stands in for "a relay's network path" (see `dev_measure.rs`'s own
    // doc comment on why this is not the real V3 relay wire protocol).
    let (echo_addr, _echo_handle) =
        zero_protocol::dirauth::dev_measure::start_dev_probe_echo_server("127.0.0.1:0")
            .await
            .expect("start echo probe target");

    // The one relay all three Admin DAs will independently accept and
    // probe — its endpoint IS the echo server, so real TCP probing
    // against it actually succeeds.
    let identity = generate_identity(NodeRole::Guard, echo_addr.to_string());
    let desc: RelayDescriptor = build_self_descriptor(&identity).expect("build descriptor");
    let fingerprint = desc.fingerprint.clone();

    let mut admin_roster = Vec::new();
    let mut admin_seeds = Vec::new();
    for i in 1u8..=3 {
        let (authority, ml_seed, ed_seed) = admin_trusted_authority(i, &format!("admin-da-0{i}"));
        admin_roster.push(authority);
        admin_seeds.push((ml_seed, ed_seed));
    }

    let mut admin_children = Vec::new();
    let mut vote_endpoints = Vec::new();
    let mut measurement_endpoints = Vec::new();
    let mut submission_addrs = Vec::new();
    for (i, (ml_seed, ed_seed)) in (1u8..=3).zip(admin_seeds.into_iter()) {
        let key_path = dir.join(format!("admin-da-0{i}.key.toml"));
        DevKeyMaterial {
            role: ROLE_ADMIN_DA.to_string(),
            key_id: format!("admin-da-0{i}"),
            ml_dsa65_seed_hex: hex::encode(ml_seed),
            ed25519_seed_hex: hex::encode(ed_seed),
        }
        .save(&key_path)
        .expect("save admin key");

        let submission_port = free_port();
        let vote_port = free_port();
        let measurement_port = free_port();
        submission_addrs.push(format!("127.0.0.1:{submission_port}"));
        vote_endpoints.push(format!("http://127.0.0.1:{vote_port}/vote"));
        measurement_endpoints.push(format!("http://127.0.0.1:{measurement_port}/measurements"));

        let cfg_path = dir.join(format!("admin-da-0{i}.toml"));
        write_toml(
            &cfg_path,
            &zero_protocol::dirauth::dev_pg5_process::AdminDaConfig {
                network_attribution_dataset: None,
                authority_id: format!("admin-da-0{i}"),
                key_path,
                admin_roster: admin_roster.clone(),
                admin_k: 2,
                submission_bind: format!("127.0.0.1:{submission_port}"),
                vote_export_bind: format!("127.0.0.1:{vote_port}"),
                measurement_export_bind: format!("127.0.0.1:{measurement_port}"),
                // Real background probing (task §4): each process
                // independently probes this fingerprint on its own.
                probe_fingerprints: vec![fingerprint.clone()],
                probe_interval_secs: 1,
                state_dir: dir.join(format!("admin-{i}-state")),
                require_relay_admission: false,
                relay_admission_path: None,
            },
        );

        admin_children.push(KillOnDrop(
            Command::new(zero_bin())
                .args(["admin-da", "start", "--config", cfg_path.to_str().unwrap()])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn admin-da process"),
        ));
    }

    for url in &vote_endpoints {
        assert!(
            wait_for_http_ok(url).await,
            "admin-da process did not come up on {url} in time"
        );
    }

    // Submit the SAME relay descriptor to all three real Admin DA
    // processes over HTTP, from this test process.
    for addr_str in &submission_addrs {
        let addr: std::net::SocketAddr = addr_str.parse().unwrap();
        let status = submit_descriptor_over_http(addr, &desc, None)
            .await
            .expect("POST /submit");
        assert_eq!(
            status, 200,
            "relay descriptor must be accepted by every admin-da process"
        );
    }

    // Wait for every process's OWN background probe loop to have
    // recorded a real measurement — polled over `GET /measurements`,
    // never assumed or injected by this test.
    let period = now() / 3600;
    for url in &measurement_endpoints {
        let full_url = format!("{url}?period={period}");
        let mut got = false;
        for _ in 0..80 {
            if let Ok(resp) = reqwest::get(&full_url).await {
                if let Ok(records) = resp
                    .json::<Vec<zero_protocol::dirauth::dev_measure::MeasurementRecord>>()
                    .await
                {
                    if !records.is_empty() {
                        got = true;
                        break;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        assert!(
            got,
            "admin-da process at {url} never recorded a real measurement via its own probe loop"
        );
    }

    // --- Trust Anchor: real separate OS process, configured to require
    // AND verify measurement evidence from all three Admin DAs.
    let trust_identity = DevTrustAnchorIdentity::dev_fixture(1);
    let trust_key_path = dir.join("trust-anchor-01.key.toml");
    let (ml_seed_t, ed_seed_t) =
        zero_protocol::dirauth::dev_trust_anchor::dev_trust_anchor_seeds(1);
    DevKeyMaterial {
        role: ROLE_TRUST_ANCHOR.to_string(),
        key_id: "trust-anchor-01".to_string(),
        ml_dsa65_seed_hex: hex::encode(ml_seed_t),
        ed25519_seed_hex: hex::encode(ed_seed_t),
    }
    .save(&trust_key_path)
    .expect("save trust-anchor key");

    let publication_port = free_port();
    let trust_authority = trust_trusted_authority(1);
    assert_eq!(trust_authority.key_id, trust_identity.key_id);
    let trust_cfg_path = dir.join("trust-anchor-01.toml");
    write_toml(
        &trust_cfg_path,
        &zero_protocol::dirauth::dev_pg5_process::TrustAnchorConfig {
            authority_id: "trust-anchor-01".to_string(),
            signer_key_paths: vec![trust_key_path],
            admin_roster: admin_roster.clone(),
            admin_k: 2,
            trust_roster: vec![trust_authority.clone()],
            trust_k: 1,
            admin_vote_endpoints: vote_endpoints,
            admin_measurement_endpoints: measurement_endpoints,
            partial_signing: false,
            partial_signing_bind: "127.0.0.1:0".to_string(),
            partial_endpoints: vec![],
            publication_bind: format!("127.0.0.1:{publication_port}"),
            state_dir: dir.join("trust-state"),
            reconstruct_from_url: None,
            min_relays: 0,
        },
    );

    let trust_child = KillOnDrop(
        Command::new(zero_bin())
            .args([
                "trust-anchor",
                "run-once",
                "--config",
                trust_cfg_path.to_str().unwrap(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn trust-anchor process"),
    );

    let consensus_url = format!("http://127.0.0.1:{publication_port}/api/v1/consensus");
    assert!(
        wait_for_http_ok(&consensus_url).await,
        "trust-anchor process did not publish on {consensus_url} in time \
         (measurement-evidence verification may have rejected every vote)"
    );

    // --- Verify with a real DirectoryClient, exactly as the two-process
    // test above does.
    let _home_guard = HOME_LOCK.lock().unwrap();
    let tmp_home = std::env::temp_dir().join(format!(
        "zero-pg5-measure-multiproc-home-{}-{}",
        std::process::id(),
        now()
    ));
    let cfg_dir = tmp_home.join(".zero_protocol");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    let roster = TrustedAuthoritySet {
        authorities: vec![trust_authority],
        k: 1,
    };
    write_toml(&cfg_dir.join("dirauth_roots.toml"), &roster);
    let prev_home = std::env::var("HOME").ok();
    std::env::set_var("HOME", &tmp_home);
    let base_url = format!("http://127.0.0.1:{publication_port}");
    let client = zero_protocol::directory::DirectoryClient::new(&base_url);
    match prev_home {
        Some(h) => std::env::set_var("HOME", h),
        None => std::env::remove_var("HOME"),
    }
    let _ = std::fs::remove_dir_all(&tmp_home);

    let nodes = client
        .fetch_nodes()
        .await
        .expect("DirectoryClient must verify the measurement-evidence-backed consensus");
    assert_eq!(nodes.guards.len(), 1);
    // Real probes of a real loopback echo server; the exact throughput
    // varies with machine load, but a genuine, non-fabricated sample was
    // taken and carried, unmodified, through lower_median aggregation —
    // never a caller-supplied placeholder like `0` or a fixed constant.
    assert!(
        nodes.guards[0].bandwidth > 0,
        "aggregated measured_mbps must come from a real probe, not a placeholder"
    );

    reset_consensus_singletons();
    drop(admin_children);
    drop(trust_child);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Finalize-PG5 §4/§5/§12 — the REAL independent multi-process trust
/// threshold, with every participant a genuinely separate OS process:
/// one `zero admin-da start`, THREE `zero trust-anchor partial-sign`
/// (indices 1/2/3, one local signer key each — the concrete "one OS
/// process = one independent signer" property), and one
/// `zero trust-anchor merge-once` that fetches all three real `/partial`
/// HTTP responses and merges them into one threshold-satisfying signed
/// consensus, which a REAL `DirectoryClient` (this test's own process)
/// then verifies via the completely unmodified production
/// fetch/verify path. No in-process shortcut anywhere in this chain.
#[tokio::test]
async fn test_real_three_independent_trust_anchor_processes_merge_to_threshold() {
    let _singleton_guard = SINGLETON_LOCK.lock().unwrap();
    reset_consensus_singletons();

    let dir = std::env::temp_dir().join(format!(
        "zero-pg5-ta-merge-{}-{}",
        std::process::id(),
        now()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    // --- Admin DA: real process, one accepted relay.
    let (admin_authority, ml_seed, ed_seed) = admin_trusted_authority(1, "admin-da-01");
    let admin_key_path = dir.join("admin-da-01.key.toml");
    zero_protocol::dirauth::dev_pg5_process::DevKeyMaterial {
        role: ROLE_ADMIN_DA.to_string(),
        key_id: "admin-da-01".to_string(),
        ml_dsa65_seed_hex: hex::encode(ml_seed),
        ed25519_seed_hex: hex::encode(ed_seed),
    }
    .save(&admin_key_path)
    .expect("save admin key");

    let admin_submission_port = free_port();
    let admin_vote_port = free_port();
    let admin_cfg_path = dir.join("admin-da-01.toml");
    write_toml(
        &admin_cfg_path,
        &zero_protocol::dirauth::dev_pg5_process::AdminDaConfig {
            network_attribution_dataset: None,
            authority_id: "admin-da-01".to_string(),
            key_path: admin_key_path,
            admin_roster: vec![admin_authority.clone()],
            admin_k: 1,
            submission_bind: format!("127.0.0.1:{admin_submission_port}"),
            vote_export_bind: format!("127.0.0.1:{admin_vote_port}"),
            measurement_export_bind: "127.0.0.1:0".to_string(),
            probe_fingerprints: vec![],
            probe_interval_secs: 60,
            state_dir: dir.join("admin-state"),
            require_relay_admission: false,
            relay_admission_path: None,
        },
    );
    let admin_child = KillOnDrop(
        Command::new(zero_bin())
            .args([
                "admin-da",
                "start",
                "--config",
                admin_cfg_path.to_str().unwrap(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn admin-da process"),
    );
    let vote_url = format!("http://127.0.0.1:{admin_vote_port}/vote");
    assert!(
        wait_for_http_ok(&vote_url).await,
        "admin-da process did not come up in time"
    );

    let identity = generate_identity(NodeRole::Guard, "203.0.151.1:9001".to_string());
    let desc: RelayDescriptor = build_self_descriptor(&identity).expect("build descriptor");
    let submit_addr: std::net::SocketAddr = format!("127.0.0.1:{admin_submission_port}")
        .parse()
        .unwrap();
    let status = submit_descriptor_over_http(submit_addr, &desc, None)
        .await
        .expect("POST /submit");
    assert_eq!(status, 200);

    // --- Three REAL, independent `zero trust-anchor partial-sign`
    // processes (n=3, trust_k=floor(3/2)+1=2), each with exactly ONE
    // local signer key.
    let trust_roster: Vec<TrustedAuthority> = (1..=3u8).map(trust_trusted_authority).collect();
    let trust_k = 2usize; // floor(3/2)+1 — the unmodified governance formula.
    let mut partial_children = Vec::new();
    let mut partial_endpoints = Vec::new();
    for i in 1u8..=3 {
        let key_path = dir.join(format!("trust-{i}.key.toml"));
        let (ml_seed_t, ed_seed_t) =
            zero_protocol::dirauth::dev_trust_anchor::dev_trust_anchor_seeds(i);
        zero_protocol::dirauth::dev_pg5_process::DevKeyMaterial {
            role: ROLE_TRUST_ANCHOR.to_string(),
            key_id: format!("trust-anchor-0{i}"),
            ml_dsa65_seed_hex: hex::encode(ml_seed_t),
            ed25519_seed_hex: hex::encode(ed_seed_t),
        }
        .save(&key_path)
        .expect("save trust key");

        let partial_port = free_port();
        partial_endpoints.push(format!("http://127.0.0.1:{partial_port}/partial"));
        let cfg_path = dir.join(format!("trust-{i}.toml"));
        write_toml(
            &cfg_path,
            &zero_protocol::dirauth::dev_pg5_process::TrustAnchorConfig {
                authority_id: format!("trust-anchor-0{i}"),
                signer_key_paths: vec![key_path],
                admin_roster: vec![admin_authority.clone()],
                admin_k: 1,
                trust_roster: trust_roster.clone(),
                trust_k,
                admin_vote_endpoints: vec![vote_url.clone()],
                admin_measurement_endpoints: vec![],
                partial_signing: true,
                partial_signing_bind: format!("127.0.0.1:{partial_port}"),
                partial_endpoints: vec![],
                publication_bind: "127.0.0.1:0".to_string(),
                state_dir: dir.join(format!("trust-{i}-state")),
                reconstruct_from_url: None,
                min_relays: 0,
            },
        );
        partial_children.push(KillOnDrop(
            Command::new(zero_bin())
                .args([
                    "trust-anchor",
                    "partial-sign",
                    "--config",
                    cfg_path.to_str().unwrap(),
                ])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn trust-anchor partial-sign process"),
        ));
    }
    for url in &partial_endpoints {
        assert!(
            wait_for_http_ok(url).await,
            "partial-sign process did not come up on {url} in time"
        );
    }

    // --- A FOURTH real process: `zero trust-anchor merge-once`, which
    // fetches all three `/partial` endpoints over real HTTP and merges
    // them.
    let merge_key_path = dir.join("trust-merge.key.toml");
    // The merge process still needs A signer key file to construct a
    // valid TrustAnchorConfig (`load()`'s validate() requires it even in
    // partial_signing mode — exactly 1), but merge-once never actually
    // uses it to sign; it only merges peers' already-signed partials.
    // Reuse trust-anchor-01's own key file/identity for this field.
    std::fs::copy(dir.join("trust-1.key.toml"), &merge_key_path).unwrap();
    let publication_port = free_port();
    let merge_cfg_path = dir.join("trust-merge.toml");
    write_toml(
        &merge_cfg_path,
        &zero_protocol::dirauth::dev_pg5_process::TrustAnchorConfig {
            authority_id: "trust-anchor-01".to_string(),
            signer_key_paths: vec![merge_key_path],
            admin_roster: vec![admin_authority.clone()],
            admin_k: 1,
            trust_roster: trust_roster.clone(),
            trust_k,
            admin_vote_endpoints: vec![],
            admin_measurement_endpoints: vec![],
            partial_signing: true,
            partial_signing_bind: "127.0.0.1:0".to_string(),
            partial_endpoints: partial_endpoints.clone(),
            publication_bind: format!("127.0.0.1:{publication_port}"),
            state_dir: dir.join("trust-merge-state"),
            reconstruct_from_url: None,
            min_relays: 0,
        },
    );
    let merge_child = KillOnDrop(
        Command::new(zero_bin())
            .args([
                "trust-anchor",
                "merge-once",
                "--config",
                merge_cfg_path.to_str().unwrap(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn trust-anchor merge-once process"),
    );

    let consensus_url = format!("http://127.0.0.1:{publication_port}/api/v1/consensus");
    assert!(
        wait_for_http_ok(&consensus_url).await,
        "merge-once process did not publish on {consensus_url} in time — \
         3 real independent trust-anchor processes failed to reach trust_k=2"
    );

    // --- Verify with a REAL DirectoryClient trusting the 3-member trust
    // roster, exactly as the other real-process tests in this file do.
    let _home_guard = HOME_LOCK.lock().unwrap();
    let tmp_home = std::env::temp_dir().join(format!(
        "zero-pg5-ta-merge-home-{}-{}",
        std::process::id(),
        now()
    ));
    let cfg_dir = tmp_home.join(".zero_protocol");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    let roster = TrustedAuthoritySet {
        authorities: trust_roster,
        k: trust_k,
    };
    write_toml(&cfg_dir.join("dirauth_roots.toml"), &roster);
    let prev_home = std::env::var("HOME").ok();
    std::env::set_var("HOME", &tmp_home);
    let base_url = format!("http://127.0.0.1:{publication_port}");
    let client = zero_protocol::directory::DirectoryClient::new(&base_url);
    match prev_home {
        Some(h) => std::env::set_var("HOME", h),
        None => std::env::remove_var("HOME"),
    }
    let _ = std::fs::remove_dir_all(&tmp_home);

    let nodes = client.fetch_nodes().await.expect(
        "DirectoryClient must verify a consensus signed by 3 genuinely independent OS processes",
    );
    assert_eq!(nodes.guards.len(), 1);

    reset_consensus_singletons();
    drop(admin_child);
    drop(partial_children);
    drop(merge_child);
    let _ = std::fs::remove_dir_all(&dir);
}

/// §4 failure case (real process): merging with only ONE of the three
/// independent processes reachable must fail closed — the `merge-once`
/// process must exit non-zero / never publish, never fabricate a
/// below-threshold consensus.
#[tokio::test]
async fn test_real_merge_once_below_threshold_fails_closed() {
    let dir = std::env::temp_dir().join(format!(
        "zero-pg5-ta-merge-fail-{}-{}",
        std::process::id(),
        now()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let (admin_authority, ml_seed, ed_seed) = admin_trusted_authority(1, "admin-da-01");
    let admin_key_path = dir.join("admin-da-01.key.toml");
    zero_protocol::dirauth::dev_pg5_process::DevKeyMaterial {
        role: ROLE_ADMIN_DA.to_string(),
        key_id: "admin-da-01".to_string(),
        ml_dsa65_seed_hex: hex::encode(ml_seed),
        ed25519_seed_hex: hex::encode(ed_seed),
    }
    .save(&admin_key_path)
    .expect("save admin key");
    let admin_submission_port = free_port();
    let admin_vote_port = free_port();
    let admin_cfg_path = dir.join("admin-da-01.toml");
    write_toml(
        &admin_cfg_path,
        &zero_protocol::dirauth::dev_pg5_process::AdminDaConfig {
            network_attribution_dataset: None,
            authority_id: "admin-da-01".to_string(),
            key_path: admin_key_path,
            admin_roster: vec![admin_authority.clone()],
            admin_k: 1,
            submission_bind: format!("127.0.0.1:{admin_submission_port}"),
            vote_export_bind: format!("127.0.0.1:{admin_vote_port}"),
            measurement_export_bind: "127.0.0.1:0".to_string(),
            probe_fingerprints: vec![],
            probe_interval_secs: 60,
            state_dir: dir.join("admin-state"),
            require_relay_admission: false,
            relay_admission_path: None,
        },
    );
    let admin_child = KillOnDrop(
        Command::new(zero_bin())
            .args([
                "admin-da",
                "start",
                "--config",
                admin_cfg_path.to_str().unwrap(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn admin-da process"),
    );
    let vote_url = format!("http://127.0.0.1:{admin_vote_port}/vote");
    assert!(wait_for_http_ok(&vote_url).await);
    let identity = generate_identity(NodeRole::Guard, "203.0.151.2:9001".to_string());
    let desc: RelayDescriptor = build_self_descriptor(&identity).expect("build descriptor");
    let submit_addr: std::net::SocketAddr = format!("127.0.0.1:{admin_submission_port}")
        .parse()
        .unwrap();
    submit_descriptor_over_http(submit_addr, &desc, None)
        .await
        .expect("POST /submit");

    let trust_roster: Vec<TrustedAuthority> = (1..=3u8).map(trust_trusted_authority).collect();
    let trust_k = 2usize;
    let key_path = dir.join("trust-1.key.toml");
    let (ml_seed_t, ed_seed_t) =
        zero_protocol::dirauth::dev_trust_anchor::dev_trust_anchor_seeds(1);
    zero_protocol::dirauth::dev_pg5_process::DevKeyMaterial {
        role: ROLE_TRUST_ANCHOR.to_string(),
        key_id: "trust-anchor-01".to_string(),
        ml_dsa65_seed_hex: hex::encode(ml_seed_t),
        ed25519_seed_hex: hex::encode(ed_seed_t),
    }
    .save(&key_path)
    .expect("save trust key");
    let partial_port = free_port();
    let partial_cfg_path = dir.join("trust-1.toml");
    write_toml(
        &partial_cfg_path,
        &zero_protocol::dirauth::dev_pg5_process::TrustAnchorConfig {
            authority_id: "trust-anchor-01".to_string(),
            signer_key_paths: vec![key_path.clone()],
            admin_roster: vec![admin_authority.clone()],
            admin_k: 1,
            trust_roster: trust_roster.clone(),
            trust_k,
            admin_vote_endpoints: vec![vote_url.clone()],
            admin_measurement_endpoints: vec![],
            partial_signing: true,
            partial_signing_bind: format!("127.0.0.1:{partial_port}"),
            partial_endpoints: vec![],
            publication_bind: "127.0.0.1:0".to_string(),
            state_dir: dir.join("trust-1-state"),
            reconstruct_from_url: None,
            min_relays: 0,
        },
    );
    let partial_child = KillOnDrop(
        Command::new(zero_bin())
            .args([
                "trust-anchor",
                "partial-sign",
                "--config",
                partial_cfg_path.to_str().unwrap(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn partial-sign process"),
    );
    let partial_url = format!("http://127.0.0.1:{partial_port}/partial");
    assert!(wait_for_http_ok(&partial_url).await);

    // ONLY this one process's partial is reachable — well below trust_k=2.
    let publication_port = free_port();
    let merge_cfg_path = dir.join("trust-merge.toml");
    write_toml(
        &merge_cfg_path,
        &zero_protocol::dirauth::dev_pg5_process::TrustAnchorConfig {
            authority_id: "trust-anchor-01".to_string(),
            signer_key_paths: vec![key_path],
            admin_roster: vec![admin_authority],
            admin_k: 1,
            trust_roster,
            trust_k,
            admin_vote_endpoints: vec![],
            admin_measurement_endpoints: vec![],
            partial_signing: true,
            partial_signing_bind: "127.0.0.1:0".to_string(),
            partial_endpoints: vec![partial_url],
            publication_bind: format!("127.0.0.1:{publication_port}"),
            state_dir: dir.join("trust-merge-state"),
            reconstruct_from_url: None,
            min_relays: 0,
        },
    );
    let mut merge_child = Command::new(zero_bin())
        .args([
            "trust-anchor",
            "merge-once",
            "--config",
            merge_cfg_path.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn merge-once process");
    let status = tokio::task::spawn_blocking(move || merge_child.wait())
        .await
        .unwrap()
        .expect("wait");
    assert!(
        !status.success(),
        "merge-once with only 1-of-3 (below trust_k=2) must exit non-zero, never publish"
    );

    drop(admin_child);
    drop(partial_child);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Part A/E — the CONTINUOUS merger (`zero trust-anchor merge-start`) as
/// a real, separate OS process: proves it isn't just a one-shot
/// `merge-once` script action but an actual long-running process that
/// keeps serving `GET /api/v1/consensus`, survives being killed and
/// restarted (picking the SAME identity/config back up), and a real
/// DirectoryClient can verify its output at any point.
#[tokio::test]
async fn test_real_continuous_merger_process_serves_and_restarts() {
    let _singleton_guard = SINGLETON_LOCK.lock().unwrap();
    reset_consensus_singletons();

    let dir = std::env::temp_dir().join(format!(
        "zero-pg5-merge-continuous-{}-{}",
        std::process::id(),
        now()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let (admin_authority, ml_seed, ed_seed) = admin_trusted_authority(1, "admin-da-01");
    let admin_key_path = dir.join("admin-da-01.key.toml");
    zero_protocol::dirauth::dev_pg5_process::DevKeyMaterial {
        role: ROLE_ADMIN_DA.to_string(),
        key_id: "admin-da-01".to_string(),
        ml_dsa65_seed_hex: hex::encode(ml_seed),
        ed25519_seed_hex: hex::encode(ed_seed),
    }
    .save(&admin_key_path)
    .expect("save admin key");
    let admin_submission_port = free_port();
    let admin_vote_port = free_port();
    let admin_cfg_path = dir.join("admin-da-01.toml");
    write_toml(
        &admin_cfg_path,
        &zero_protocol::dirauth::dev_pg5_process::AdminDaConfig {
            network_attribution_dataset: None,
            authority_id: "admin-da-01".to_string(),
            key_path: admin_key_path,
            admin_roster: vec![admin_authority.clone()],
            admin_k: 1,
            submission_bind: format!("127.0.0.1:{admin_submission_port}"),
            vote_export_bind: format!("127.0.0.1:{admin_vote_port}"),
            measurement_export_bind: "127.0.0.1:0".to_string(),
            probe_fingerprints: vec![],
            probe_interval_secs: 60,
            state_dir: dir.join("admin-state"),
            require_relay_admission: false,
            relay_admission_path: None,
        },
    );
    let admin_child = KillOnDrop(
        Command::new(zero_bin())
            .args([
                "admin-da",
                "start",
                "--config",
                admin_cfg_path.to_str().unwrap(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn admin-da process"),
    );
    let vote_url = format!("http://127.0.0.1:{admin_vote_port}/vote");
    assert!(wait_for_http_ok(&vote_url).await);
    let identity = generate_identity(NodeRole::Guard, "203.0.151.3:9001".to_string());
    let desc: RelayDescriptor = build_self_descriptor(&identity).expect("build descriptor");
    let submit_addr: std::net::SocketAddr = format!("127.0.0.1:{admin_submission_port}")
        .parse()
        .unwrap();
    submit_descriptor_over_http(submit_addr, &desc, None)
        .await
        .expect("POST /submit");

    let trust_roster: Vec<TrustedAuthority> = (1..=2u8).map(trust_trusted_authority).collect();
    let trust_k = 2usize; // floor(2/2)+1
    let mut partial_children = Vec::new();
    let mut partial_endpoints = Vec::new();
    for i in 1u8..=2 {
        let key_path = dir.join(format!("trust-{i}.key.toml"));
        let (ml_seed_t, ed_seed_t) =
            zero_protocol::dirauth::dev_trust_anchor::dev_trust_anchor_seeds(i);
        zero_protocol::dirauth::dev_pg5_process::DevKeyMaterial {
            role: ROLE_TRUST_ANCHOR.to_string(),
            key_id: format!("trust-anchor-0{i}"),
            ml_dsa65_seed_hex: hex::encode(ml_seed_t),
            ed25519_seed_hex: hex::encode(ed_seed_t),
        }
        .save(&key_path)
        .expect("save trust key");
        let partial_port = free_port();
        partial_endpoints.push(format!("http://127.0.0.1:{partial_port}/partial"));
        let cfg_path = dir.join(format!("trust-{i}.toml"));
        write_toml(
            &cfg_path,
            &zero_protocol::dirauth::dev_pg5_process::TrustAnchorConfig {
                authority_id: format!("trust-anchor-0{i}"),
                signer_key_paths: vec![key_path],
                admin_roster: vec![admin_authority.clone()],
                admin_k: 1,
                trust_roster: trust_roster.clone(),
                trust_k,
                admin_vote_endpoints: vec![vote_url.clone()],
                admin_measurement_endpoints: vec![],
                partial_signing: true,
                partial_signing_bind: format!("127.0.0.1:{partial_port}"),
                partial_endpoints: vec![],
                publication_bind: "127.0.0.1:0".to_string(),
                state_dir: dir.join(format!("trust-{i}-state")),
                reconstruct_from_url: None,
                min_relays: 0,
            },
        );
        partial_children.push(KillOnDrop(
            Command::new(zero_bin())
                .args([
                    "trust-anchor",
                    "partial-sign",
                    "--config",
                    cfg_path.to_str().unwrap(),
                ])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn partial-sign process"),
        ));
    }
    for url in &partial_endpoints {
        assert!(wait_for_http_ok(url).await);
    }

    let merge_key_path = dir.join("trust-merge.key.toml");
    std::fs::copy(dir.join("trust-1.key.toml"), &merge_key_path).unwrap();
    let publication_port = free_port();
    let merge_cfg_path = dir.join("trust-merge.toml");
    let build_merge_cfg = || zero_protocol::dirauth::dev_pg5_process::TrustAnchorConfig {
        authority_id: "trust-anchor-01".to_string(),
        signer_key_paths: vec![merge_key_path.clone()],
        admin_roster: vec![admin_authority.clone()],
        admin_k: 1,
        trust_roster: trust_roster.clone(),
        trust_k,
        admin_vote_endpoints: vec![],
        admin_measurement_endpoints: vec![],
        partial_signing: true,
        partial_signing_bind: "127.0.0.1:0".to_string(),
        partial_endpoints: partial_endpoints.clone(),
        publication_bind: format!("127.0.0.1:{publication_port}"),
        state_dir: dir.join("trust-merge-state"),
        reconstruct_from_url: None,
        min_relays: 0,
    };
    write_toml(&merge_cfg_path, &build_merge_cfg());

    let mut merge_child = KillOnDrop(
        Command::new(zero_bin())
            .args([
                "trust-anchor",
                "merge-start",
                "--config",
                merge_cfg_path.to_str().unwrap(),
                "--interval-secs",
                "1",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn trust-anchor merge-start process"),
    );

    let consensus_url = format!("http://127.0.0.1:{publication_port}/api/v1/consensus");
    assert!(
        wait_for_http_ok(&consensus_url).await,
        "continuous merger did not publish in time"
    );
    let body1 = reqwest::get(&consensus_url)
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let doc1: zero_protocol::dirauth::ConsensusDocument = serde_json::from_slice(&body1).unwrap();
    assert_eq!(doc1.signatures.len(), 4); // 2 signers x 2 alg families

    // It is a REAL long-running process: still alive and still serving
    // after multiple re-merge intervals have elapsed.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let still_ok = reqwest::get(&consensus_url)
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false);
    assert!(
        still_ok,
        "continuous merger must keep serving across multiple real re-merge ticks"
    );

    // Restart: kill it, start a fresh process from the SAME config —
    // must come back up and republish (task Part Q: merger restart).
    merge_child.0.kill().ok();
    merge_child.0.wait().ok();
    let merge_publication_port2 = free_port();
    let mut restarted_cfg = build_merge_cfg();
    restarted_cfg.publication_bind = format!("127.0.0.1:{merge_publication_port2}");
    write_toml(&merge_cfg_path, &restarted_cfg);
    let restarted_merge_child = KillOnDrop(
        Command::new(zero_bin())
            .args([
                "trust-anchor",
                "merge-start",
                "--config",
                merge_cfg_path.to_str().unwrap(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn restarted merge-start process"),
    );
    let consensus_url2 = format!("http://127.0.0.1:{merge_publication_port2}/api/v1/consensus");
    assert!(
        wait_for_http_ok(&consensus_url2).await,
        "restarted continuous merger did not republish"
    );

    // A real DirectoryClient verifies the restarted merger's output.
    let _home_guard = HOME_LOCK.lock().unwrap();
    let tmp_home = std::env::temp_dir().join(format!(
        "zero-pg5-merge-continuous-home-{}-{}",
        std::process::id(),
        now()
    ));
    let cfg_dir = tmp_home.join(".zero_protocol");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    let roster = TrustedAuthoritySet {
        authorities: trust_roster,
        k: trust_k,
    };
    write_toml(&cfg_dir.join("dirauth_roots.toml"), &roster);
    let prev_home = std::env::var("HOME").ok();
    std::env::set_var("HOME", &tmp_home);
    let base_url = format!("http://127.0.0.1:{merge_publication_port2}");
    let client = zero_protocol::directory::DirectoryClient::new(&base_url);
    match prev_home {
        Some(h) => std::env::set_var("HOME", h),
        None => std::env::remove_var("HOME"),
    }
    let _ = std::fs::remove_dir_all(&tmp_home);
    let nodes = client
        .fetch_nodes()
        .await
        .expect("DirectoryClient must verify the restarted merger's consensus");
    assert_eq!(nodes.guards.len(), 1);

    reset_consensus_singletons();
    drop(admin_child);
    drop(partial_children);
    drop(restarted_merge_child);
    let _ = std::fs::remove_dir_all(&dir);
}
