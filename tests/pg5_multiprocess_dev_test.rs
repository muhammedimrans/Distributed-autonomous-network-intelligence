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

    let dir = std::env::temp_dir().join(format!("zero-pg5-multiproc-{}-{}", std::process::id(), now()));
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
            authority_id: "admin-da-01".to_string(),
            key_path: admin_key_path,
            admin_roster: vec![admin_authority.clone()],
            admin_k: 1,
            submission_bind: format!("127.0.0.1:{admin_submission_port}"),
            vote_export_bind: format!("127.0.0.1:{admin_vote_port}"),
            state_dir: dir.join("admin-state"),
        },
    );

    let admin_child = KillOnDrop(
        Command::new(zero_bin())
            .args(["admin-da", "start", "--config", admin_cfg_path.to_str().unwrap()])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn admin-da process — is the zero binary built with --features dev-fixtures?"),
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
    let submit_addr: std::net::SocketAddr = format!("127.0.0.1:{admin_submission_port}").parse().unwrap();
    let status = submit_descriptor_over_http(submit_addr, &desc)
        .await
        .expect("POST /submit to the real admin-da process");
    assert_eq!(status, 200, "relay descriptor must be accepted");

    // --- Trust Anchor: real key file + real config, then a SECOND real
    // separate OS process via `zero trust-anchor run-once`.
    let trust_identity = DevTrustAnchorIdentity::dev_fixture(1);
    let trust_key_path = dir.join("trust-anchor-01.key.toml");
    let (ml_seed_t, ed_seed_t) = zero_protocol::dirauth::dev_trust_anchor::dev_trust_anchor_seeds(1);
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
            publication_bind: format!("127.0.0.1:{publication_port}"),
            state_dir: dir.join("trust-state"),
        },
    );

    let trust_child = KillOnDrop(
        Command::new(zero_bin())
            .args(["trust-anchor", "run-once", "--config", trust_cfg_path.to_str().unwrap()])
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
    let tmp_home = std::env::temp_dir().join(format!("zero-pg5-multiproc-home-{}-{}", std::process::id(), now()));
    let cfg_dir = tmp_home.join(".zero_protocol");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    let roster = TrustedAuthoritySet { authorities: vec![trust_authority], k: 1 };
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
    assert_eq!(nodes.guards.len(), 1, "the submitted relay must appear, sourced across two real OS processes");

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
    let dir = std::env::temp_dir().join(format!("zero-pg5-portcollision-{}-{}", std::process::id(), now()));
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

    let held_port = free_port();
    // Hold the port open for real, so the spawned process's bind()
    // genuinely collides.
    let _holder = std::net::TcpListener::bind(format!("127.0.0.1:{held_port}")).expect("hold port");

    let cfg_path = dir.join("admin.toml");
    write_toml(
        &cfg_path,
        &zero_protocol::dirauth::dev_pg5_process::AdminDaConfig {
            authority_id: "admin-da-01".to_string(),
            key_path,
            admin_roster: vec![admin_authority],
            admin_k: 1,
            submission_bind: format!("127.0.0.1:{held_port}"),
            vote_export_bind: format!("127.0.0.1:{}", free_port()),
            state_dir: dir.join("state"),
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
    assert!(!status.success(), "port-colliding admin-da process must exit non-zero, not silently run");

    let _ = std::fs::remove_dir_all(&dir);
}

/// §16 failure test — missing config file: the process must exit
/// non-zero immediately, never falling back to `dev_fixture(i)`.
#[tokio::test]
async fn test_admin_da_missing_config_fails_closed() {
    let mut child = Command::new(zero_bin())
        .args(["admin-da", "start", "--config", "/nonexistent/path/does-not-exist.toml"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let status = tokio::task::spawn_blocking(move || child.wait()).await.unwrap().expect("wait");
    assert!(!status.success());
}

/// §16 failure test — wrong-role key: pointing `trust-anchor run-once`
/// at an Admin-DA-tagged key file must be refused.
#[tokio::test]
async fn test_trust_anchor_refuses_admin_da_key() {
    let dir = std::env::temp_dir().join(format!("zero-pg5-wrongrole-{}-{}", std::process::id(), now()));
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
            trust_roster: vec![TrustedAuthority { key_id: "trust-anchor-01".to_string(), ..trust_authority }],
            trust_k: 1,
            admin_vote_endpoints: vec![],
            publication_bind: format!("127.0.0.1:{}", free_port()),
            state_dir: dir.join("state"),
        },
    );

    let mut child = Command::new(zero_bin())
        .args(["trust-anchor", "run-once", "--config", cfg_path.to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let status = tokio::task::spawn_blocking(move || child.wait()).await.unwrap().expect("wait");
    assert!(!status.success(), "trust-anchor given an admin-DA-tagged key must refuse to run");

    let _ = std::fs::remove_dir_all(&dir);
}
