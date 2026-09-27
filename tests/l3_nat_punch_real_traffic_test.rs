//! Real application traffic over a real V3 circuit AT PRIVACY LEVEL 3 —
//! Client -> Guard -> Mix1 -> Mix2 -> Exit -> target, against a real PG-5
//! authority-published consensus, with `needs_stun = true` so the client
//! actually exercises `daemon.rs::build_one_circuit_v3`'s NAT hole-punch
//! path (`nat::punch_circuit`).
//!
//! This is the real-multi-process validation for the NAT-punch-scope
//! remediation: prior to the fix, `build_one_circuit_v3` punched every hop
//! in the path (Guard AND Mix1 AND Mix2 AND Exit) from the client's own
//! socket — a real transport-layer IP-visibility leak to non-Guard hops,
//! found and documented in `zero_features/06-circuit-construction-and-
//! extend.md`. The fix (`daemon::nat_punch_targets_v3`) scopes the punch
//! target list to the Guard's address only. `src/daemon.rs`'s own
//! `nat_punch_scope_tests` module proves the client's send behavior
//! directly with real sockets; this file proves the fix doesn't regress
//! real circuit establishment or real forward/return traffic at the one
//! privacy level (L3) where the punch path is actually exercised
//! (`needs_stun = level_u8 >= 3`).
//!
//! Structurally identical to `pg5_v3_real_traffic_test.rs` (same real PG-5
//! bring-up, same real Guard/Mix1/Mix2/Exit processes, same real SOCKS5
//! round trip against a real local HTTP target) — the only behavioral
//! difference is the client daemon level (3, not 2), which is what turns
//! on STUN/NAT-punch. This also stands as the real 4-hop (Guard, Mix1,
//! Mix2, Exit), real-process, real-traffic testnet evidence for task #156.
//!
//! DEV_TEST_ONLY. No fixture consensus, no fake relay identities, no
//! in-process circuit simulation — every hop is a genuinely separate OS
//! process communicating only over real loopback sockets.

// P1-1: spawns the `zero` binary with PG-5 authority commands, which exist
// only in `dev-fixtures` builds. Gated so plain `cargo test` compiles.
#![cfg(feature = "dev-fixtures")]

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
    env_extra: &[(&str, &str)],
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
    for (k, v) in env_extra {
        cmd.env(k, v);
    }
    cmd.spawn().expect("spawn process")
}

static SINGLETON_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

const ROLES: [(&str, &str, &str); 4] = [
    ("guard", "192.0.2.6:19011", "guard"),
    ("mix", "198.51.100.6:19012", "mix1"),
    ("mix", "203.0.113.6:19013", "mix2"),
    ("exit", "198.18.0.6:19014", "exit"),
];

const RESPONSE_MARKER: &str = "ZERO-V3-L3-NATPUNCH-TESTNET-REAL-TRAFFIC-4b7e1a9c";

async fn start_test_target(bind_addr: &str) -> u16 {
    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .expect("bind test target");
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = match listener.accept().await {
                Ok(x) => x,
                Err(_) => continue,
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = tokio::time::timeout(Duration::from_secs(5), sock.read(&mut buf)).await;
                let body = format!("hello from the real L3 exit-side target: {RESPONSE_MARKER}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    port
}

async fn socks5_connect_and_roundtrip(
    target_ip: [u8; 4],
    target_port: u16,
    send: &[u8],
) -> std::io::Result<Vec<u8>> {
    let mut s = tokio::net::TcpStream::connect("127.0.0.1:1080").await?;
    s.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut greet = [0u8; 2];
    s.read_exact(&mut greet).await?;
    if greet != [0x05, 0x00] {
        return Err(std::io::Error::other(format!(
            "bad SOCKS5 greeting reply: {greet:?}"
        )));
    }
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&target_ip);
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req).await?;
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).await?;
    if reply[1] != 0x00 {
        return Err(std::io::Error::other(format!(
            "SOCKS5 CONNECT failed, REP=0x{:02x}",
            reply[1]
        )));
    }
    s.write_all(send).await?;
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(8), s.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
            Ok(Err(e)) => return Err(e),
            Err(_) => break,
        }
    }
    Ok(out)
}

/// One full run at privacy level 3 (`needs_stun = true`): bring up the real
/// PG-5 authority chain + real Guard/Mix1/Mix2/Exit + a real client daemon
/// against the real published consensus, build a real 4-hop V3 circuit
/// (client dials only the Guard; STUN/NAT-punch fires and — per the fix —
/// must target the Guard only), then drive real forward and return traffic
/// through it via the client's real SOCKS5 proxy.
async fn run_l3_traffic_pass(run_label: &str) -> (bool, bool, bool, bool) {
    let base = std::env::temp_dir().join(format!(
        "zero-v3-l3-natpunch-{run_label}-{}-{}",
        std::process::id(),
        now()
    ));
    let homes = base.join("homes");
    let logs = base.join("logs");
    let cfg = base.join("cfg");
    std::fs::create_dir_all(&homes).unwrap();
    std::fs::create_dir_all(&logs).unwrap();
    std::fs::create_dir_all(&cfg).unwrap();
    let bin = zero_bin();

    // 1. Admin DA — real process.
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
        &[],
    ));
    let admin_vote_url = format!("http://127.0.0.1:{admin_vote_port}/vote");
    assert!(
        wait_for_http_ok(&admin_vote_url).await,
        "[{run_label}] Admin DA did not come up"
    );

    // 2. Real identities + real descriptor submission, before any TA round.
    for ip in [
        "192.0.2.6",
        "198.51.100.6",
        "203.0.113.6",
        "198.18.0.6",
        "198.18.0.7",
    ] {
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
            "[{run_label}] node install failed for {name}: {}",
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
            "[{run_label}] submit-descriptor failed for {name}: {}",
            String::from_utf8_lossy(&submit_out.stderr)
        );
    }

    // 3. Two Trust Anchor partial-signers + a continuous merger.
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
            &[],
        )));
    }
    for url in &partial_endpoints {
        assert!(
            wait_for_http_ok(url).await,
            "[{run_label}] Trust Anchor partial-sign process did not come up on {url}"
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
        &[],
    ));
    let dir_url = format!("http://127.0.0.1:{merger_pub_port}");
    let consensus_url = format!("{dir_url}/api/v1/consensus");
    assert!(
        wait_for_http_ok(&consensus_url).await,
        "[{run_label}] continuous merger did not publish a consensus in time"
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
    assert_eq!(relays_seen, 4, "[{run_label}] authority-published consensus must contain all 4 real submitted relay descriptors");

    // 4. Real Guard/Mix1/Mix2/Exit `zero node` processes.
    let mut node_children = Vec::new();
    for (role, addr, name) in ROLES {
        let home = homes.join(name);
        let child = spawn_logged(
            &bin,
            &["node", addr, "2", "--type", role, "--dir", &dir_url],
            &logs.join(format!("{name}.log")),
            Some(&home),
            &[],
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
            "[{run_label}] {name} process log must show a successful directory registration"
        );
    }

    // 4b. The real local test target — RFC 2544 address, not blocked by the
    // Exit's default exit policy.
    let target_port = start_test_target("198.18.0.7:0").await;

    // 5. Real client daemon at PRIVACY LEVEL 3 — this is the level that
    // sets `needs_stun = true` (daemon.rs: `level_u8 >= 3`), so the client
    // actually calls `nat::punch_circuit` via the fixed
    // `nat_punch_targets_v3`. require_v3=1 forces build_one_circuit_v3
    // (never the legacy direct-dial builders) regardless of `use_tls`.
    let client_home = homes.join("client");
    std::fs::create_dir_all(client_home.join(".zero_protocol")).unwrap();
    write_toml(
        &client_home
            .join(".zero_protocol")
            .join("dirauth_roots.toml"),
        &roster_toml,
    );
    let _client_child = KillOnDrop(spawn_logged(
        &bin,
        &["daemon", "--no-local-nodes", "--dir", &dir_url, "3"],
        &logs.join("client.log"),
        Some(&client_home),
        &[("ZERO_REQUIRE_V3", "1")],
    ));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let connect_out = Command::new(&bin)
        .args(["daemon", "--connect", "3"])
        .env("HOME", &client_home)
        .output();
    if let Ok(out) = connect_out {
        eprintln!(
            "[{run_label}] daemon --connect: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let circuit_built = wait_for_log_line(&logs.join("client.log"), "Circuit[0] built", 100).await;
    let vpn_connected = wait_for_log_line(&logs.join("client.log"), "VPN connected", 20).await;

    // 6. Real forward + return traffic through the real 4-hop circuit.
    let mut http_ok = false;
    let mut response_contains_marker = false;
    if circuit_built && vpn_connected {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let request =
            b"GET / HTTP/1.1\r\nHost: zero-v3-l3-natpunch-test-target\r\nConnection: close\r\n\r\n";
        match socks5_connect_and_roundtrip([198, 18, 0, 7], target_port, request).await {
            Ok(resp_bytes) => {
                let resp = String::from_utf8_lossy(&resp_bytes);
                http_ok = resp.starts_with("HTTP/1.1 200 OK");
                response_contains_marker = resp.contains(RESPONSE_MARKER);
                eprintln!(
                    "[{run_label}] SOCKS5 response ({} bytes): {}",
                    resp_bytes.len(),
                    if resp.len() > 300 {
                        &resp[..300]
                    } else {
                        &resp
                    }
                );
            }
            Err(e) => {
                eprintln!("[{run_label}] SOCKS5 CONNECT/roundtrip failed: {e}");
            }
        }
    }

    if let Ok(content) = std::fs::read_to_string(logs.join("client.log")) {
        let tail = log_tail(&content, 4000);
        eprintln!("[{run_label}] === client.log (last 4000 bytes) ===\n{tail}");
    }
    if let Ok(content) = std::fs::read_to_string(logs.join("exit.log")) {
        let tail = log_tail(&content, 3000);
        eprintln!("[{run_label}] === exit.log (last 3000 bytes) ===\n{tail}");
    }

    eprintln!(
        "[{run_label}] SUMMARY (L3, needs_stun=true) circuit_built={circuit_built} \
         vpn_connected={vpn_connected} http_ok={http_ok} \
         response_contains_marker={response_contains_marker} (evidence dir: {})",
        logs.display()
    );

    let _ = std::fs::remove_dir_all(&base);
    (
        circuit_built,
        vpn_connected,
        http_ok,
        response_contains_marker,
    )
}

/// Real 4-hop (Guard, Mix1, Mix2, Exit) V3 circuit build and real
/// forward/return traffic AT PRIVACY LEVEL 3, proving the NAT-punch-scope
/// fix does not regress circuit establishment or application traffic —
/// and, since this exercises the full real telescoped topology end to end,
/// stands as the real testnet evidence for task #156.
#[tokio::test]
async fn test_l3_circuit_and_traffic_survive_nat_punch_scope_fix() {
    let _guard = SINGLETON_LOCK.lock().unwrap();
    let (circuit_built, vpn_connected, http_ok, marker_ok) =
        run_l3_traffic_pass("l3-natpunch").await;
    eprintln!(
        "[test] FINAL: REAL 4-HOP L3 CIRCUIT={} FORWARD/RETURN TRAFFIC={}",
        if circuit_built && vpn_connected {
            "PASS"
        } else {
            "FAIL"
        },
        if http_ok && marker_ok { "PASS" } else { "FAIL" }
    );
    assert!(
        circuit_built && vpn_connected,
        "real 4-hop V3 circuit must build and VPN must connect at L3, with the NAT-punch fix applied"
    );
    assert!(
        http_ok && marker_ok,
        "real forward/return SOCKS5 traffic through the real 4-hop circuit must succeed at L3"
    );
}
