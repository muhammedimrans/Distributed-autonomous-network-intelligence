//! Section 10 validation: does the `GuardSetMember` → `ml_kem_768` fix
//! (guard.rs) let a real client build a working V3 circuit through the
//! ordinary, non-`require_v3` guard-pinning path — i.e., WITHOUT
//! `ZERO_REQUIRE_V3=1`?
//!
//! Before the fix: `GuardSetMember::to_hop()` always synthesized
//! `ml_kem_768: String::new()`, so a pinned guard (circuit hop 0) always
//! looked V3-incapable to the classical circuit builder even when the
//! real relay published a real ML-KEM-768 key — hop 1 silently downgraded
//! to the classical 0x30 handshake while hop 2/3 (freshly re-selected
//! from the live directory, never pinned) used the real V3 handshake, an
//! inconsistent mix that always fails (`AuthTagMismatch`). After the fix,
//! `GuardSetMember` carries `ml_kem_768` through from the source
//! `RemoteNode`, so a pinned guard's V3 capability is visible and all
//! hops use the real V3 handshake consistently — no `ZERO_REQUIRE_V3`
//! workaround needed.
//!
//! Same real bring-up as `pg5_v3_node_environment_test.rs` (real PG-5
//! authority chain, real installed relay identities, real Guard/Mix1/
//! Mix2/Exit processes, real client daemon) — the ONLY difference is this
//! test explicitly sets `ZERO_REQUIRE_V3=0` (since ADR 0037 flipped
//! `require_v3`'s config default to true, the "ordinary, non-require_v3"
//! path this test targets is no longer merely "the env var unset" — it
//! must be pinned explicitly, or this test would silently start
//! exercising the same require_v3=true path as
//! `pg5_v3_node_environment_test.rs`).

// P1-1: spawns the `zero` binary with PG-5 authority commands, which exist
// only in `dev-fixtures` builds. Gated so plain `cargo test` compiles.
#![cfg(feature = "dev-fixtures")]

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use zero_protocol::dirauth::dev_admin_da::DevAdminDaIdentity;
use zero_protocol::dirauth::dev_pg5_process::{DevKeyMaterial, ROLE_ADMIN_DA, ROLE_TRUST_ANCHOR};
use zero_protocol::dirauth::dev_trust_anchor::DevTrustAnchorIdentity;
use zero_protocol::dirauth::trust::{TrustedAuthority, TrustedAuthoritySet};

struct KillOnDrop(Child);
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Last `max` bytes of `s`, moved forward to a char boundary so a
/// multi-byte character (the logs contain ✓/⚠) is never split.
fn log_tail(s: &str, max: usize) -> &str {
    let mut start = s.len().saturating_sub(max);
    while !s.is_char_boundary(start) {
        start += 1;
    }
    &s[start..]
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

async fn wait_for_http_ok(url: &str) -> bool {
    for _ in 0..80 {
        if let Ok(resp) = reqwest::get(url).await {
            if resp.status().is_success() {
                return true;
            }
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    false
}

async fn wait_for_log_line(path: &std::path::Path, needle: &str, attempts: u32) -> bool {
    for _ in 0..attempts {
        if let Ok(content) = std::fs::read_to_string(path) {
            if content.contains(needle) {
                return true;
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    false
}

fn spawn_logged(
    bin: &std::path::Path,
    args: &[&str],
    log_path: &std::path::Path,
    home: Option<&std::path::Path>,
) -> Child {
    let out = std::fs::File::create(log_path).expect("create log file");
    let err = out.try_clone().expect("clone log fd");
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err));
    if let Some(h) = home {
        cmd.env("HOME", h);
    }
    cmd.spawn().expect("spawn process")
}

static SINGLETON_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

const ROLES: [(&str, &str, &str); 4] = [
    ("guard", "192.0.2.2:19001", "guard"),
    ("mix", "198.51.100.2:19002", "mix1"),
    ("mix", "203.0.113.2:19003", "mix2"),
    ("exit", "198.18.0.2:19004", "exit"),
];

#[tokio::test]
async fn test_guard_pinning_alone_builds_v3_circuit_without_require_v3_workaround() {
    let _guard = SINGLETON_LOCK.lock().unwrap();

    let base =
        std::env::temp_dir().join(format!("zero-v3-guardpin-{}-{}", std::process::id(), now()));
    let homes = base.join("homes");
    let logs = base.join("logs");
    let cfg = base.join("cfg");
    std::fs::create_dir_all(&homes).unwrap();
    std::fs::create_dir_all(&logs).unwrap();
    std::fs::create_dir_all(&cfg).unwrap();
    let bin = zero_bin();

    let (admin_authority, admin_ml_seed, admin_ed_seed) = admin_trusted_authority(1, "admin-da-01");
    let admin_key_path = cfg.join("admin.key.toml");
    DevKeyMaterial {
        role: ROLE_ADMIN_DA.to_string(),
        key_id: "admin-da-01".to_string(),
        ml_dsa65_seed_hex: hex::encode(admin_ml_seed),
        ed25519_seed_hex: hex::encode(admin_ed_seed),
    }
    .save(&admin_key_path)
    .unwrap();

    let admin_submission_port = free_port();
    let admin_vote_port = free_port();
    let admin_cfg_path = cfg.join("admin.toml");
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
            state_dir: base.join("admin-state"),
            require_relay_admission: false,
            relay_admission_path: None,
        },
    );
    let _admin_child = KillOnDrop(spawn_logged(
        &bin,
        &[
            "admin-da",
            "start",
            "--config",
            admin_cfg_path.to_str().unwrap(),
        ],
        &logs.join("admin-da.log"),
        None,
    ));
    let admin_vote_url = format!("http://127.0.0.1:{admin_vote_port}/vote");
    assert!(
        wait_for_http_ok(&admin_vote_url).await,
        "Admin DA did not come up"
    );

    for ip in ["192.0.2.2", "198.51.100.2", "203.0.113.2", "198.18.0.2"] {
        let _ = Command::new("ip")
            .args(["addr", "add", &format!("{ip}/32"), "dev", "lo"])
            .output();
    }
    let trust_roster: Vec<TrustedAuthority> = (1..=2u8).map(trust_trusted_authority).collect();
    let trust_k = 2usize;
    let roster_toml = TrustedAuthoritySet {
        authorities: trust_roster.clone(),
        k: trust_k,
    };

    for (role, addr, name) in ROLES {
        let home = homes.join(name);
        std::fs::create_dir_all(home.join(".zero_protocol")).unwrap();
        write_toml(
            &home.join(".zero_protocol").join("dirauth_roots.toml"),
            &roster_toml,
        );

        let install_out = Command::new(&bin)
            .args(["node", "install", "--type", role, "--bind", addr])
            .env("HOME", &home)
            .output()
            .expect("run node install");
        assert!(
            install_out.status.success(),
            "node install failed for {name}: {}",
            String::from_utf8_lossy(&install_out.stderr)
        );

        let submit_out = Command::new(&bin)
            .args([
                "node",
                "submit-descriptor",
                "--admin-da",
                &format!("http://127.0.0.1:{admin_submission_port}/submit"),
            ])
            .env("HOME", &home)
            .output()
            .expect("run submit-descriptor");
        assert!(
            submit_out.status.success(),
            "submit-descriptor failed for {name}: {}",
            String::from_utf8_lossy(&submit_out.stderr)
        );
    }

    let mut ta_children = Vec::new();
    let mut partial_endpoints = Vec::new();
    for i in 1u8..=2 {
        let key_path = cfg.join(format!("ta{i}.key.toml"));
        let (ml_seed, ed_seed) =
            zero_protocol::dirauth::dev_trust_anchor::dev_trust_anchor_seeds(i);
        DevKeyMaterial {
            role: ROLE_TRUST_ANCHOR.to_string(),
            key_id: format!("trust-anchor-0{i}"),
            ml_dsa65_seed_hex: hex::encode(ml_seed),
            ed25519_seed_hex: hex::encode(ed_seed),
        }
        .save(&key_path)
        .unwrap();
        let partial_port = free_port();
        partial_endpoints.push(format!("http://127.0.0.1:{partial_port}/partial"));
        let ta_cfg_path = cfg.join(format!("ta{i}.toml"));
        write_toml(
            &ta_cfg_path,
            &zero_protocol::dirauth::dev_pg5_process::TrustAnchorConfig {
                authority_id: format!("trust-anchor-0{i}"),
                signer_key_paths: vec![key_path],
                admin_roster: vec![admin_authority.clone()],
                admin_k: 1,
                trust_roster: trust_roster.clone(),
                trust_k,
                admin_vote_endpoints: vec![admin_vote_url.clone()],
                admin_measurement_endpoints: vec![],
                partial_signing: true,
                partial_signing_bind: format!("127.0.0.1:{partial_port}"),
                partial_endpoints: vec![],
                publication_bind: "127.0.0.1:0".to_string(),
                state_dir: base.join(format!("ta{i}-state")),
                reconstruct_from_url: None,
            },
        );
        ta_children.push(KillOnDrop(spawn_logged(
            &bin,
            &[
                "trust-anchor",
                "partial-sign",
                "--config",
                ta_cfg_path.to_str().unwrap(),
            ],
            &logs.join(format!("ta{i}.log")),
            None,
        )));
    }
    for url in &partial_endpoints {
        assert!(
            wait_for_http_ok(url).await,
            "Trust Anchor partial-sign process did not come up on {url}"
        );
    }

    let merge_key_path = cfg.join("ta1.key.toml");
    let merger_pub_port = free_port();
    let merge_cfg_path = cfg.join("merge.toml");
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
            publication_bind: format!("127.0.0.1:{merger_pub_port}"),
            state_dir: base.join("merge-state"),
            reconstruct_from_url: None,
        },
    );
    let _merge_child = KillOnDrop(spawn_logged(
        &bin,
        &[
            "trust-anchor",
            "merge-start",
            "--config",
            merge_cfg_path.to_str().unwrap(),
            "--interval-secs",
            "2",
        ],
        &logs.join("merger.log"),
        None,
    ));
    let dir_url = format!("http://127.0.0.1:{merger_pub_port}");
    let consensus_url = format!("{dir_url}/api/v1/consensus");
    assert!(
        wait_for_http_ok(&consensus_url).await,
        "continuous merger did not publish a consensus in time"
    );

    let mut relays_seen = 0usize;
    for _ in 0..40 {
        if let Ok(resp) = reqwest::get(&consensus_url).await {
            if let Ok(body) = resp.bytes().await {
                if let Ok(doc) =
                    serde_json::from_slice::<zero_protocol::dirauth::ConsensusDocument>(&body)
                {
                    relays_seen = doc.relays.len();
                    if relays_seen == 4 {
                        break;
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(
        relays_seen, 4,
        "authority-published consensus must contain all 4 real submitted relay descriptors"
    );

    let mut node_children = Vec::new();
    for (role, addr, name) in ROLES {
        let home = homes.join(name);
        let child = spawn_logged(
            &bin,
            &["node", addr, "2", "--type", role, "--dir", &dir_url],
            &logs.join(format!("{name}.log")),
            Some(&home),
        );
        node_children.push(KillOnDrop(child));
    }
    for (_, _, name) in ROLES {
        let ok = wait_for_log_line(
            &logs.join(format!("{name}.log")),
            "Registered with directory",
            60,
        )
        .await;
        assert!(
            ok,
            "{name} process log must show a successful directory registration"
        );
    }

    // Client daemon — ADR 0037 flipped require_v3's config default to
    // true, so exercising the "ordinary, non-require_v3" path (as
    // distinct from `pg5_v3_node_environment_test.rs`'s explicit
    // ZERO_REQUIRE_V3=1) now needs an explicit ZERO_REQUIRE_V3=0, not
    // merely the env var's absence. Guard pinning
    // (`crate::guard::load_or_construct_set`) is exercised via the
    // ordinary, non-require_v3 circuit-build path (`daemon.rs`'s
    // `else` branch at the `zero_cfg.require_v3` check).
    let client_home = homes.join("client");
    std::fs::create_dir_all(client_home.join(".zero_protocol")).unwrap();
    write_toml(
        &client_home
            .join(".zero_protocol")
            .join("dirauth_roots.toml"),
        &roster_toml,
    );
    let client_log = logs.join("client.log");
    let client_out = std::fs::File::create(&client_log).expect("create client log file");
    let client_err = client_out.try_clone().expect("clone client log fd");
    let _client_child = KillOnDrop(
        Command::new(&bin)
            .args(["daemon", "--no-local-nodes", "--dir", &dir_url, "2"])
            .env("HOME", &client_home)
            .env("ZERO_REQUIRE_V3", "0")
            .stdout(Stdio::from(client_out))
            .stderr(Stdio::from(client_err))
            .spawn()
            .expect("spawn client daemon"),
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    let connect_out = Command::new(&bin)
        .args(["daemon", "--connect", "2"])
        .env("HOME", &client_home)
        .output();
    if let Ok(out) = connect_out {
        eprintln!(
            "[test] daemon --connect: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let circuit_built = wait_for_log_line(&logs.join("client.log"), "Circuit[0] built", 80).await;
    let vpn_connected = wait_for_log_line(&logs.join("client.log"), "VPN connected", 20).await;

    if let Ok(content) = std::fs::read_to_string(logs.join("client.log")) {
        let tail = log_tail(&content, 4000);
        eprintln!("=== client.log (last 4000 bytes) ===\n{tail}");
    }
    eprintln!(
        "[test] ZERO_REQUIRE_V3=0 (explicit, ADR 0037) — guard-pinning path only: circuit_built={circuit_built} vpn_connected={vpn_connected} \
         (evidence dir: {})",
        logs.display()
    );

    let _ = std::fs::remove_dir_all(&base);
    assert!(circuit_built && vpn_connected, "guard-pinning alone (ZERO_REQUIRE_V3=0) must now build a real V3 circuit after the GuardSetMember ml_kem_768 fix");
}
