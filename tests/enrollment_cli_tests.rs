//! ADR 0041 — end-to-end node enrollment through the real `zero` binary.
//!
//! Every operator and reviewer step is a separate child process with a clean
//! `HOME`; the Admin DA submission endpoint and the signed consensus are served
//! in-process so the flow needs no external infrastructure. Requires
//! `dev-fixtures` (fixture DirAuth keys sign the test consensus).
#![cfg(feature = "dev-fixtures")]

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use zero_protocol::descriptor::RelayDescriptor;
use zero_protocol::dirauth::consensus::{aggregate, AggregateContext};
use zero_protocol::dirauth::dev_admin_da::{DevAdminDaIdentity, DevAdminDaState};
use zero_protocol::dirauth::dev_pg5_config::AuthorityPoolConfig;
use zero_protocol::dirauth::dev_pg5_service::{start_publication_server, AdminDaSubmissionServer};
use zero_protocol::dirauth::dev_trust_anchor::{
    sign, validate_candidate, DevTrustAnchorIdentity, RawCandidate, TrustAnchorHeldState,
};
use zero_protocol::dirauth::relay_admission::RelayAdmissionRoster;
use zero_protocol::dirauth::trust::{TrustedAuthority, TrustedAuthoritySet};
use zero_protocol::dirauth::ConsensusDocument;
use zero_protocol::enrollment::{roots_fingerprint, EnrollmentRequest, NetworkProfile};

const PASSPHRASE: &str = "correct-horse-battery-staple-test-only";

fn zero_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_zero"))
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Out {
    fn all(&self) -> String {
        format!("{}\n{}", self.stdout, self.stderr)
    }
}

/// Run `zero` with a scrubbed environment: only PATH, HOME and the key
/// passphrase (via the environment, never argv). `stdin` is piped when given.
fn run(home: &Path, args: &[&str], stdin: Option<&str>) -> Out {
    let mut cmd = Command::new(zero_bin());
    cmd.args(args)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("ZERO_KEY_PASSPHRASE", PASSPHRASE)
        .env("RUST_BACKTRACE", "0")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    let mut child = cmd.spawn().expect("spawn zero");
    if let Some(s) = stdin {
        let mut si = child.stdin.take().unwrap();
        si.write_all(s.as_bytes()).unwrap();
        si.write_all(b"\n").unwrap();
    }
    let o = child.wait_with_output().expect("wait");
    Out {
        code: o.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&o.stdout).to_string(),
        stderr: String::from_utf8_lossy(&o.stderr).to_string(),
    }
}

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "zero_enroll_cli_{tag}_{}_{}",
        std::process::id(),
        now()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn trust_roots() -> TrustedAuthoritySet {
    TrustedAuthoritySet {
        authorities: (1u8..=5)
            .map(|i| DevTrustAnchorIdentity::dev_fixture(i).as_trusted_authority())
            .collect(),
        k: AuthorityPoolConfig::new(5).unwrap().k,
    }
}

/// A signed consensus listing `descs`, produced by the fixture Admin DAs / Trust
/// Anchors through the same aggregate -> validate -> sign pipeline the PG-5 harness uses.
fn signed_consensus(descs: &[RelayDescriptor], period: u64) -> ConsensusDocument {
    let admin_pool = AuthorityPoolConfig::new(5).unwrap();
    let trust_pool = AuthorityPoolConfig::new(5).unwrap();
    let now_unix = now();
    let mut votes = Vec::new();
    let mut voters = std::collections::BTreeSet::new();
    let mut admin_entries = Vec::new();
    for i in 1u8..=5 {
        let id = DevAdminDaIdentity::dev_fixture(i);
        voters.insert(id.key_id.clone());
        admin_entries.push(TrustedAuthority {
            key_id: id.key_id.clone(),
            ml_dsa65_pk_hex: hex::encode(&id.ml_dsa65_pk),
            ed25519_pk_hex: hex::encode(id.ed25519_pk),
            revoked: false,
        });
        let mut da = DevAdminDaState::new(id);
        for d in descs {
            let _ = da.submit_descriptor(d, now_unix);
        }
        votes.push(da.produce_vote(period, vec!["3.0".into()], "3.0.0".into(), None, None));
    }
    let ctx = AggregateContext {
        period,
        k: admin_pool.k,
        previous_min_client_version: None,
        prev_hash: String::new(),
        previous_shared_random: None,
        trusted_voters: voters.clone(),
        prior_period_commits: BTreeMap::new(),
        previous_revocations: Vec::new(),
    };
    let unsigned = aggregate(&votes, &ctx).expect("aggregate");
    let roster = TrustedAuthoritySet {
        authorities: admin_entries,
        k: admin_pool.k,
    };
    let held = TrustAnchorHeldState {
        period,
        prev_hash: String::new(),
        previous_min_client_version: None,
        previous_shared_random: None,
        previous_revocations: Vec::new(),
        trusted_voters: voters,
        prior_period_commits: BTreeMap::new(),
        admin_k: admin_pool.k,
    };
    let validated = validate_candidate(
        RawCandidate {
            unsigned_document: unsigned,
            vote_set: votes,
        },
        &roster,
        &held,
        now_unix,
        |_| Ok(()),
    )
    .expect("validate");
    let signers: Vec<DevTrustAnchorIdentity> = (1u8..=trust_pool.k as u8)
        .map(DevTrustAnchorIdentity::dev_fixture)
        .collect();
    let refs: Vec<&DevTrustAnchorIdentity> = signers.iter().collect();
    sign(validated, &refs).expect("sign")
}

fn other_descriptor(ip: &str) -> RelayDescriptor {
    let id = zero_protocol::node_install::generate_identity(
        zero_protocol::node_install::NodeRole::Guard,
        format!("{ip}:9001"),
    );
    zero_protocol::relay_publish::build_self_descriptor_for(&id, &format!("{ip}:9001")).unwrap()
}

fn write_profile(base: &Path, dir_url: &str, submit_url: &str) -> (PathBuf, String) {
    let roots = trust_roots();
    let fp = roots_fingerprint(&roots);
    let profile = NetworkProfile {
        name: "cli-test".into(),
        dir_url: dir_url.into(),
        admin_da_submit_url: submit_url.into(),
        roots,
    };
    let path = base.join("profile.toml");
    std::fs::write(&path, toml::to_string_pretty(&profile).unwrap()).unwrap();
    (path, fp)
}

fn read_secrets(home: &Path) -> Vec<String> {
    let raw = std::fs::read_to_string(home.join(".zero_protocol/node.toml")).unwrap();
    let v: toml::Value = toml::from_str(&raw).unwrap();
    let id = &v["identity"];
    let mut out = Vec::new();
    for k in ["signing_sk", "ml_dsa65_sk", "x25519_sk", "ml_kem_768_sk"] {
        let s = id[k].as_str().unwrap().to_string();
        assert!(s.len() >= 32, "{k} should be non-trivial");
        out.push(s);
    }
    out.push(PASSPHRASE.to_string());
    out
}

fn assert_no_secret(label: &str, haystack: &str, secrets: &[String]) {
    for s in secrets {
        assert!(
            !haystack.contains(s.as_str()),
            "{label} leaked a secret ({} chars)",
            s.len()
        );
    }
}

fn init_args<'a>(profile: &'a str, fp: &'a str) -> Vec<&'a str> {
    vec![
        "node",
        "enroll",
        "init",
        "--role",
        "guard",
        "--bind",
        "0.0.0.0:9001",
        "--announce",
        "203.0.113.77:9001",
        "--network",
        profile,
        "--roots-fingerprint",
        fp,
        "--contact",
        "ops@example.net",
        "--provider",
        "TestHost",
        "--region",
        "XX",
        "--no-service",
    ]
}

#[test]
fn fingerprint_command_matches_the_library_and_detects_tampering() {
    let base = tmp("fp");
    let home = base.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let (profile, fp) = write_profile(&base, "http://127.0.0.1:1", "http://127.0.0.1:2/submit");
    let o = run(
        &home,
        &[
            "node",
            "enroll",
            "fingerprint",
            "--network",
            profile.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(o.code, 0, "{}", o.all());
    assert!(o.stdout.contains(&fp), "{}", o.all());
    // changing one authority key changes the fingerprint
    let mut p: NetworkProfile =
        toml::from_str(&std::fs::read_to_string(&profile).unwrap()).unwrap();
    p.roots.authorities[0].ed25519_pk_hex = "11".repeat(32);
    std::fs::write(&profile, toml::to_string_pretty(&p).unwrap()).unwrap();
    let o = run(
        &home,
        &[
            "node",
            "enroll",
            "fingerprint",
            "--network",
            profile.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(o.code, 0);
    assert!(!o.stdout.contains(&fp));
    // and `init` with the original fingerprint now refuses the modified profile
    let o = run(&home, &init_args(profile.to_str().unwrap(), &fp), None);
    assert_ne!(o.code, 0);
    assert!(!home.join(".zero_protocol/dirauth_roots.toml").exists());
}

#[test]
fn init_refuses_bad_inputs_and_writes_nothing() {
    let base = tmp("bad");
    let home = base.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let (profile, fp) = write_profile(&base, "http://127.0.0.1:1", "http://127.0.0.1:2/submit");
    let profile_s = profile.to_str().unwrap();

    // wrong roots fingerprint: refused before any key or root is written
    let bad_fp = "0".repeat(64);
    let o = run(&home, &init_args(profile_s, &bad_fp), None);
    assert_ne!(o.code, 0);
    assert!(o.all().contains("mismatch"), "{}", o.all());
    assert!(!home.join(".zero_protocol/dirauth_roots.toml").exists());
    assert!(!home.join(".zero_protocol/node.toml").exists());

    // secrets on the command line are refused
    for flag in ["--passphrase", "--token", "--access-code"] {
        let mut a = init_args(profile_s, &fp);
        a.extend([flag, "hunter2"]);
        let o = run(&home, &a, None);
        assert_eq!(o.code, 2, "{flag}: {}", o.all());
        assert!(o.all().contains("refusing"));
        assert!(!home.join(".zero_protocol/node.toml").exists());
    }

    // missing announce
    let a: Vec<&str> = init_args(profile_s, &fp)
        .into_iter()
        .filter(|s| *s != "--announce" && *s != "203.0.113.77:9001")
        .collect();
    let o = run(&home, &a, None);
    assert_ne!(o.code, 0);
    assert!(o.all().contains("--announce"));

    // unroutable announce
    let mut a = init_args(profile_s, &fp);
    let i = a.iter().position(|s| *s == "203.0.113.77:9001").unwrap();
    a[i] = "10.0.0.5:9001";
    assert_ne!(run(&home, &a, None).code, 0);

    // legacy install: a wildcard bind with no --announce is refused with guidance
    let o = run(
        &home,
        &[
            "node",
            "install",
            "--type",
            "guard",
            "--bind",
            "0.0.0.0:9001",
            "--no-service",
        ],
        None,
    );
    assert_ne!(o.code, 0);
    assert!(o.all().contains("--announce"), "{}", o.all());
    assert!(!home.join(".zero_protocol/node.toml").exists());
}

#[test]
fn init_creates_identity_and_secret_free_request() {
    let base = tmp("init");
    let home = base.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let (profile, fp) = write_profile(&base, "http://127.0.0.1:1", "http://127.0.0.1:2/submit");
    let a = init_args(profile.to_str().unwrap(), &fp);
    let o = run(&home, &a, None);
    assert_eq!(o.code, 0, "{}", o.all());

    let cfg = home.join(".zero_protocol");
    for f in [
        "node.toml",
        "descriptor.json",
        "dirauth_roots.toml",
        "network_profile.toml",
        "enrollment_state.json",
        "enrollment/enrollment-request.json",
    ] {
        assert!(cfg.join(f).exists(), "{f} missing");
    }
    let req =
        EnrollmentRequest::from_file(&cfg.join("enrollment/enrollment-request.json")).unwrap();
    assert_eq!(req.role, "guard");
    assert_eq!(
        req.bind_addr, "0.0.0.0:9001",
        "local listen address is kept separately"
    );
    assert_eq!(req.announce_endpoint, "203.0.113.77:9001");
    assert_eq!(req.descriptor.endpoints[0].ip, "203.0.113.77");
    assert!(req.fingerprint().starts_with("b2:"));
    let stored: RelayDescriptor =
        serde_json::from_str(&std::fs::read_to_string(cfg.join("descriptor.json")).unwrap())
            .unwrap();
    assert_eq!(
        stored, req.descriptor,
        "request carries the exact signed descriptor on disk"
    );

    // the trust roots that were installed are the ones whose fingerprint was confirmed
    let roots: TrustedAuthoritySet =
        toml::from_str(&std::fs::read_to_string(cfg.join("dirauth_roots.toml")).unwrap()).unwrap();
    assert_eq!(roots_fingerprint(&roots), fp);

    // no secret reaches the request, state, profile, or any output
    let secrets = read_secrets(&home);
    for f in [
        "enrollment/enrollment-request.json",
        "enrollment_state.json",
        "network_profile.toml",
        "dirauth_roots.toml",
        "descriptor.json",
    ] {
        assert_no_secret(f, &std::fs::read_to_string(cfg.join(f)).unwrap(), &secrets);
    }
    assert_no_secret("init output", &o.all(), &secrets);
    // private keys are never in plaintext in node.toml when a passphrase is set
    let node_toml = std::fs::read_to_string(cfg.join("node.toml")).unwrap();
    assert!(!node_toml.contains(PASSPHRASE));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(cfg.join("enrollment_state.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        // node.toml holds the identity secret keys: owner-only
        let nm = std::fs::metadata(cfg.join("node.toml"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(nm, 0o600, "node.toml must not be group/world readable");
    }

    // re-running init reuses the identity (never silently re-keys)
    let o2 = run(&home, &a, None);
    assert_eq!(o2.code, 0, "{}", o2.all());
    let req2 =
        EnrollmentRequest::from_file(&cfg.join("enrollment/enrollment-request.json")).unwrap();
    assert_eq!(req2.fingerprint(), req.fingerprint());
    // and a different role on the same identity is refused
    let mut wrong = init_args(profile.to_str().unwrap(), &fp);
    let r = wrong.iter().position(|s| *s == "guard").unwrap();
    wrong[r] = "exit";
    assert_ne!(run(&home, &wrong, None).code, 0);
}

#[test]
fn all_three_roles_can_enroll() {
    for (role, port) in [("guard", "9001"), ("mix", "9002"), ("exit", "9004")] {
        let base = tmp(role);
        let home = base.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let (profile, fp) = write_profile(&base, "http://127.0.0.1:1", "http://127.0.0.1:2/submit");
        let announce = format!("203.0.113.78:{port}");
        let o = run(
            &home,
            &[
                "node",
                "enroll",
                "init",
                "--role",
                role,
                "--announce",
                &announce,
                "--network",
                profile.to_str().unwrap(),
                "--roots-fingerprint",
                &fp,
                "--contact",
                "ops@example.net",
                "--no-service",
            ],
            None,
        );
        assert_eq!(o.code, 0, "{role}: {}", o.all());
        let req = EnrollmentRequest::from_file(
            &home.join(".zero_protocol/enrollment/enrollment-request.json"),
        )
        .unwrap();
        assert_eq!(req.role, role);
        assert_eq!(
            req.bind_addr,
            format!("0.0.0.0:{port}"),
            "default bind for {role}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_flow_reaches_active_only_through_verified_consensus() {
    let base = tmp("flow");
    let home = base.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let reqs = base.join("requests");
    let roster_path = base.join("relay_admission.toml");
    let cfg = home.join(".zero_protocol");

    // Authority side: Admin DA with mandatory relay admission, and a directory
    // serving a signed consensus that does NOT yet list the node.
    let admin_state = Arc::new(Mutex::new(DevAdminDaState::new(
        DevAdminDaIdentity::dev_fixture(1),
    )));
    let (admin_addr, _h1) = AdminDaSubmissionServer::start(
        "127.0.0.1:0",
        admin_state.clone(),
        None,
        Some(roster_path.clone()),
    )
    .await
    .unwrap();
    let period = now() / 3600;
    let bystander = other_descriptor("203.0.140.1");
    let (dir_addr, publication, _h2) = start_publication_server(
        "127.0.0.1:0",
        signed_consensus(std::slice::from_ref(&bystander), period - 1),
    )
    .await
    .unwrap();

    let (profile, fp) = write_profile(
        &base,
        &format!("http://{dir_addr}"),
        &format!("http://{admin_addr}/submit"),
    );
    let reqs_s = reqs.to_str().unwrap();
    let roster_s = roster_path.to_str().unwrap();
    let rev_home = base.join("reviewer_home");
    std::fs::create_dir_all(&rev_home).unwrap();
    // reviewer / admin commands run as separate processes with their own HOME
    let rev = |args: &[&str]| -> Out {
        let mut v: Vec<&str> = args.to_vec();
        v.extend(["--requests-dir", reqs_s, "--roster", roster_s]);
        run(&rev_home, &v, None)
    };

    // 1-5. operator: identity first, then the request
    let o = run(&home, &init_args(profile.to_str().unwrap(), &fp), None);
    assert_eq!(o.code, 0, "{}", o.all());
    let req_file = cfg.join("enrollment/enrollment-request.json");
    let req = EnrollmentRequest::from_file(&req_file).unwrap();
    let secrets = read_secrets(&home);

    // activating before any approval/code exists must fail and change nothing
    let o = run(
        &home,
        &["node", "enroll", "activate", "--access-code-stdin"],
        Some("not-a-code"),
    );
    assert_ne!(o.code, 0);
    assert_eq!(admin_state.lock().unwrap().accepted_count(), 0);

    // 6-7. developer: import, list, show, review, approve
    let id = req.request_id.clone();
    let o = rev(&[
        "relay-admission",
        "request",
        "import",
        req_file.to_str().unwrap(),
    ]);
    assert_eq!(o.code, 0, "{}", o.all());
    let o = rev(&["relay-admission", "request", "list"]);
    assert!(
        o.stdout.contains(&id[..12]) && o.stdout.contains("PENDING_REVIEW"),
        "{}",
        o.all()
    );
    let o = rev(&["relay-admission", "request", "show", &id]);
    assert!(o.stdout.contains(req.fingerprint()));

    // cannot approve, and no code can be issued, before a review
    let o = rev(&[
        "relay-admission",
        "request",
        "approve",
        &id,
        "--reviewer",
        "dev-a",
    ]);
    assert_ne!(o.code, 0);
    let code_file = base.join("code.txt");
    let cf = code_file.to_str().unwrap();
    let o = rev(&[
        "relay-admission",
        "issue",
        &id,
        "--ttl",
        "30m",
        "--code-file",
        cf,
    ]);
    assert_ne!(o.code, 0, "issuing requires APPROVED");
    assert!(!code_file.exists());

    let o = rev(&[
        "relay-admission",
        "request",
        "review",
        &id,
        "--skip-reachability",
    ]);
    assert_eq!(o.code, 0, "{}", o.all());
    assert!(o.stdout.contains("request-valid") && o.stdout.contains("PASS"));
    let o = rev(&[
        "relay-admission",
        "request",
        "approve",
        &id,
        "--reviewer",
        "dev-a",
    ]);
    assert_eq!(o.code, 0, "{}", o.all());

    // 8. admin: short-lived one-time code, written to a 0600 file (not printed)
    let o = rev(&[
        "relay-admission",
        "issue",
        &id,
        "--ttl",
        "30m",
        "--code-file",
        cf,
    ]);
    assert_eq!(o.code, 0, "{}", o.all());
    let code = std::fs::read_to_string(&code_file)
        .unwrap()
        .trim()
        .to_string();
    assert!(code.starts_with("zpa1."));
    assert!(
        !o.all().contains(&code),
        "the code must not be printed when --code-file is used"
    );
    let token = code.rsplit('.').next().unwrap().to_string();
    let roster_raw = std::fs::read_to_string(&roster_path).unwrap();
    assert!(
        !roster_raw.contains(&token),
        "the roster stores only a hash"
    );
    assert!(roster_raw.contains(&id) && roster_raw.contains("approved_role"));

    // 9-10. operator: secrets never on argv; wrong inputs fail without burning the code
    let o = run(
        &home,
        &["node", "enroll", "activate", "--access-code", &code],
        None,
    );
    assert_eq!(o.code, 2);
    assert!(o.all().contains("refusing"));
    let other_req = format!("zpa1.{}.{}.{}", "ab".repeat(32), now() + 1800, token);
    assert_ne!(
        run(
            &home,
            &["node", "enroll", "activate", "--access-code-stdin"],
            Some(&other_req)
        )
        .code,
        0
    );
    let expired = format!("zpa1.{}.{}.{}", id, now() - 5, token);
    assert_ne!(
        run(
            &home,
            &["node", "enroll", "activate", "--access-code-stdin"],
            Some(&expired)
        )
        .code,
        0
    );
    let bad_token = format!("zpa1.{}.{}.{}", id, now() + 1800, "0".repeat(64));
    let o = run(
        &home,
        &["node", "enroll", "activate", "--access-code-stdin"],
        Some(&bad_token),
    );
    assert_ne!(o.code, 0, "the Authority must reject an invalid token");
    assert_eq!(admin_state.lock().unwrap().accepted_count(), 0);
    assert!(RelayAdmissionRoster::load(&roster_path).unwrap().entries[0]
        .redeemed_at
        .is_none());

    // a world-readable code file is refused
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let loose = base.join("loose.txt");
        std::fs::write(&loose, &code).unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o644)).unwrap();
        let o = run(
            &home,
            &[
                "node",
                "enroll",
                "activate",
                "--access-code-file",
                loose.to_str().unwrap(),
            ],
            None,
        );
        assert_ne!(o.code, 0);
        assert!(o.all().contains("chmod 600"));
    }

    // 11-12. the right code, over stdin: descriptor submitted and accepted
    let state_before = std::fs::read_to_string(cfg.join("enrollment_state.json")).unwrap();
    let o = run(
        &home,
        &["node", "enroll", "activate", "--access-code-stdin"],
        Some(&code),
    );
    assert_eq!(o.code, 0, "{}", o.all());
    assert!(o.stdout.contains("NOT active yet"), "{}", o.all());
    assert_eq!(admin_state.lock().unwrap().accepted_count(), 1);
    assert_no_secret("activate output", &o.all(), &[token.clone(), code.clone()]);
    assert_no_secret("activate output", &o.all(), &secrets);
    let st = std::fs::read_to_string(cfg.join("enrollment_state.json")).unwrap();
    assert!(st.contains("authority_accepted"));
    assert_no_secret("state", &st, &[token.clone(), code.clone()]);
    assert!(RelayAdmissionRoster::load(&roster_path).unwrap().entries[0]
        .redeemed_at
        .is_some());

    // the code is one-time on the Authority even if a second machine replays it
    std::fs::write(cfg.join("enrollment_state.json"), state_before).unwrap();
    let o = run(
        &home,
        &["node", "enroll", "activate", "--access-code-stdin"],
        Some(&code),
    );
    assert_ne!(o.code, 0, "a redeemed code must be refused");
    assert_eq!(admin_state.lock().unwrap().accepted_count(), 1);
    std::fs::write(cfg.join("enrollment_state.json"), st).unwrap();

    // 13-14. accepted by the Authority is NOT active: consensus does not list it yet
    let o = run(&home, &["node", "enroll", "status"], None);
    assert_eq!(o.code, 0, "{}", o.all());
    assert!(o.stdout.contains("WAITING_FOR_CONSENSUS"), "{}", o.all());
    assert!(!o.stdout.contains("Status       : ACTIVE"));

    // the next consensus publication includes the node -> ACTIVE, verified
    let doc2 = signed_consensus(&[bystander.clone(), req.descriptor.clone()], period);
    publication.update(doc2).expect("publish newer consensus");
    let o = run(&home, &["node", "enroll", "status"], None);
    assert_eq!(o.code, 0, "{}", o.all());
    assert!(o.stdout.contains("Status       : ACTIVE"), "{}", o.all());
    assert!(std::fs::read_to_string(cfg.join("enrollment_state.json"))
        .unwrap()
        .contains("\"active\""));
    assert_no_secret("status output", &o.all(), &secrets);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn status_never_claims_active_for_unverifiable_or_tampered_consensus() {
    let base = tmp("tamper");
    let home = base.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let cfg = home.join(".zero_protocol");

    // Start with the directory unreachable.
    let (profile, fp) = write_profile(&base, "http://127.0.0.1:1", "http://127.0.0.1:2/submit");
    let o = run(&home, &init_args(profile.to_str().unwrap(), &fp), None);
    assert_eq!(o.code, 0, "{}", o.all());
    let req =
        EnrollmentRequest::from_file(&cfg.join("enrollment/enrollment-request.json")).unwrap();

    // Pretend the Authority accepted it (local state only).
    let mut st: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(cfg.join("enrollment_state.json")).unwrap())
            .unwrap();
    st["stage"] = "authority_accepted".into();
    std::fs::write(cfg.join("enrollment_state.json"), st.to_string()).unwrap();

    let o = run(&home, &["node", "enroll", "status"], None);
    assert_eq!(o.code, 3, "{}", o.all());
    assert!(o.stdout.contains("UNVERIFIABLE") && !o.stdout.contains("Status       : ACTIVE"));

    // A directory serving a document that lists the node but was tampered with
    // after signing: verification fails, so ACTIVE is never claimed.
    let period = now() / 3600;
    let mut forged = signed_consensus(std::slice::from_ref(&req.descriptor), period);
    forged.valid_until = "2999-01-01T00:00:00Z".into();
    let (dir_addr, _p, _h) = start_publication_server("127.0.0.1:0", forged)
        .await
        .unwrap();
    let mut prof: toml::Value =
        toml::from_str(&std::fs::read_to_string(cfg.join("network_profile.toml")).unwrap())
            .unwrap();
    prof["dir_url"] = toml::Value::String(format!("http://{dir_addr}"));
    std::fs::write(
        cfg.join("network_profile.toml"),
        toml::to_string(&prof).unwrap(),
    )
    .unwrap();
    let o = run(&home, &["node", "enroll", "status"], None);
    assert_eq!(o.code, 3, "{}", o.all());
    assert!(o.stdout.contains("UNVERIFIABLE"), "{}", o.all());
    assert!(!std::fs::read_to_string(cfg.join("enrollment_state.json"))
        .unwrap()
        .contains("\"active\""));
}

#[test]
fn rejected_requests_never_get_a_code() {
    let base = tmp("reject");
    let home = base.join("home");
    let rev = base.join("rev");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&rev).unwrap();
    let (profile, fp) = write_profile(&base, "http://127.0.0.1:1", "http://127.0.0.1:2/submit");
    assert_eq!(
        run(&home, &init_args(profile.to_str().unwrap(), &fp), None).code,
        0
    );
    let req_file = home.join(".zero_protocol/enrollment/enrollment-request.json");
    let req = EnrollmentRequest::from_file(&req_file).unwrap();
    let reqs = base.join("requests");
    let roster = base.join("roster.toml");
    let (reqs_s, roster_s) = (reqs.to_str().unwrap(), roster.to_str().unwrap());
    let go = |args: &[&str]| -> Out {
        let mut v: Vec<&str> = args.to_vec();
        v.extend(["--requests-dir", reqs_s, "--roster", roster_s]);
        run(&rev, &v, None)
    };
    assert_eq!(
        go(&[
            "relay-admission",
            "request",
            "import",
            req_file.to_str().unwrap()
        ])
        .code,
        0
    );
    let id = req.request_id.clone();
    let o = go(&[
        "relay-admission",
        "request",
        "reject",
        &id,
        "--reviewer",
        "dev-a",
        "--reason",
        "endpoint not reachable",
    ]);
    assert_eq!(o.code, 0, "{}", o.all());
    let o = go(&["relay-admission", "request", "show", &id]);
    assert!(o.stdout.contains("REJECTED") && o.stdout.contains("endpoint not reachable"));
    // cannot approve or issue a rejected request
    let o = go(&[
        "relay-admission",
        "request",
        "approve",
        &id,
        "--reviewer",
        "dev-a",
    ]);
    assert_ne!(o.code, 0);
    let o = go(&["relay-admission", "issue", &id, "--ttl", "30m"]);
    assert_ne!(o.code, 0, "{}", o.all());
    assert!(
        !roster.exists(),
        "no roster entry may be created for a rejected request"
    );
}

/// Regression: the roster is written by several independent processes (the Admin DA
/// serving submissions, and the operator running `admit` / `issue` / `revoke`).
/// Atomic file replacement alone prevents torn files but NOT lost updates: two
/// read-modify-write cycles that overlap both start from the same snapshot and the
/// last rename wins. A burst of concurrent CLI processes must keep every entry.
#[test]
fn concurrent_roster_writers_do_not_lose_updates() {
    let base = tmp("conc_admit");
    let home = base.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let roster = base.join("relay_admission.toml");
    let roster_s = roster.to_str().unwrap().to_string();
    const N: usize = 24;

    let mut children = Vec::new();
    for i in 0..N {
        let fp = format!("b2:{:064x}", i + 1);
        let child = Command::new(zero_bin())
            .args([
                "relay-admission",
                "admit",
                "--fingerprint",
                &fp,
                "--label",
                "conc",
                "--roster",
                &roster_s,
            ])
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HOME", &home)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn");
        children.push(child);
    }
    for c in children {
        let o = c.wait_with_output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
    let r = RelayAdmissionRoster::load(&roster).unwrap();
    assert_eq!(
        r.entries.len(),
        N,
        "lost {} roster update(s) to concurrent writers",
        N - r.entries.len()
    );
    for i in 0..N {
        let fp = format!("b2:{:064x}", i + 1);
        assert!(
            r.entries.iter().any(|e| e.fingerprint == fp),
            "missing {fp}"
        );
    }
}

#[test]
fn init_refuses_a_profile_that_would_send_the_code_over_cleartext_http() {
    let base = tmp("cleartext");
    let home = base.join("home");
    std::fs::create_dir_all(&home).unwrap();
    for bad in [
        "http://203.0.113.9:8091/submit",
        "http://admin.example.net/submit",
    ] {
        let (profile, fp) = write_profile(&base, "http://127.0.0.1:1", bad);
        let o = run(&home, &init_args(profile.to_str().unwrap(), &fp), None);
        assert_ne!(o.code, 0, "{bad}: {}", o.all());
        assert!(o.all().contains("refused"), "{}", o.all());
        assert!(
            !home.join(".zero_protocol/node.toml").exists(),
            "nothing may be created"
        );
        assert!(!home.join(".zero_protocol/dirauth_roots.toml").exists());
    }
}

/// The access code must not leave the machine unless it travels inside TLS that
/// validates the server. Point an `https://` profile at a listener that is not a
/// trusted TLS server and record every byte it receives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn access_code_never_reaches_an_untrusted_https_endpoint_in_cleartext() {
    use zero_protocol::dirauth::enrollment_review as er;

    let base = tmp("tls_untrusted");
    let home = base.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let cfg = home.join(".zero_protocol");

    // A TCP listener that speaks no valid TLS: records what the client sends, then closes.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
    let cap = captured.clone();
    listener.set_nonblocking(true).unwrap();
    let srv = std::thread::spawn(move || {
        use std::io::{Read, Write};
        // Bounded: accept for at most 12 s, then exit (never block a test forever).
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(12);
        while std::time::Instant::now() < deadline {
            match listener.accept() {
                Ok((mut c, _)) => {
                    c.set_nonblocking(false).ok();
                    c.set_read_timeout(Some(std::time::Duration::from_millis(800)))
                        .ok();
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = c.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        cap.lock().unwrap().extend_from_slice(&buf[..n]);
                        // answer with plaintext HTTP to tempt a lenient client
                        let _ =
                            c.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 8\r\n\r\naccepted");
                    }
                }
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(50)),
            }
        }
    });

    let (profile, fp) = write_profile(
        &base,
        "http://127.0.0.1:1",
        &format!("https://127.0.0.1:{port}/submit"),
    );
    let o = run(&home, &init_args(profile.to_str().unwrap(), &fp), None);
    assert_eq!(o.code, 0, "{}", o.all());
    let req =
        EnrollmentRequest::from_file(&cfg.join("enrollment/enrollment-request.json")).unwrap();

    // Authority side (library calls): import -> review -> approve -> issue a real code.
    let reqs = base.join("requests");
    let roster = base.join("roster.toml");
    er::import_request(
        &reqs,
        &cfg.join("enrollment/enrollment-request.json"),
        now(),
    )
    .unwrap();
    er::review_request(&reqs, &req.request_id, &roster, None, true, now())
        .await
        .unwrap();
    er::approve_request(&reqs, &req.request_id, &roster, "dev", now()).unwrap();
    let (code, _) = er::issue_access_code(&reqs, &req.request_id, &roster, 1800, now()).unwrap();
    let token = code.rsplit('.').next().unwrap().to_string();

    let o = run(
        &home,
        &["node", "enroll", "activate", "--access-code-stdin"],
        Some(&code),
    );
    assert_ne!(
        o.code,
        0,
        "activation must fail against an untrusted HTTPS endpoint: {}",
        o.all()
    );
    assert!(
        !o.all().contains(&token) && !o.all().contains(&code),
        "the code must not be echoed"
    );

    // nothing that reached the wire contains the token or a plaintext HTTP request
    let _ = srv.join();
    let bytes = captured.lock().unwrap().clone();
    let text = String::from_utf8_lossy(&bytes).to_string();
    assert!(
        !text.contains(&token),
        "the access code reached the wire in cleartext"
    );
    assert!(!text.contains("POST /submit") && !text.to_lowercase().contains("authorization"));
    // and the Authority never saw it: the one-time code is still unredeemed
    let r = RelayAdmissionRoster::load(&roster).unwrap();
    assert!(r.entries[0].redeemed_at.is_none());
    // local state did not advance
    assert!(std::fs::read_to_string(cfg.join("enrollment_state.json"))
        .unwrap()
        .contains("request_created"));

    // the legacy dev command applies the same rule: no cleartext token to a remote host
    let o = run(
        &home,
        &[
            "node",
            "submit-descriptor",
            "--admin-da",
            "http://203.0.113.9:8091/submit",
        ],
        None,
    );
    assert_ne!(o.code, 0);
    assert!(o.all().contains("refused"), "{}", o.all());
}

/// A tiny directory stand-in: answers every request with a fixed status and body, and
/// stops on its own after 90 s so a test can never hang on it.
fn serve_static_http(status: u16, body: &'static [u8]) -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
        while std::time::Instant::now() < deadline {
            match listener.accept() {
                Ok((mut c, _)) => {
                    c.set_nonblocking(false).ok();
                    c.set_read_timeout(Some(std::time::Duration::from_millis(500)))
                        .ok();
                    let mut buf = [0u8; 2048];
                    let _ = c.read(&mut buf);
                    let head = format!(
                        "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = c.write_all(head.as_bytes());
                    let _ = c.write_all(body);
                }
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(30)),
            }
        }
    });
    port
}

fn set_dir_url(cfg: &Path, url: &str) {
    let path = cfg.join("network_profile.toml");
    let mut prof: toml::Value = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    prof["dir_url"] = toml::Value::String(url.to_string());
    std::fs::write(&path, toml::to_string(&prof).unwrap()).unwrap();
}

fn status_view(home: &Path) -> (i32, String) {
    let o = run(home, &["node", "enroll", "status"], None);
    (o.code, o.all())
}

/// `zero node enroll status` from a fresh HOME, before the node has any consensus:
/// every situation must give a specific, non-ACTIVE answer - never a crash or an
/// ambiguous failure - and ACTIVE only ever comes from a verified consensus.
#[test]
fn cold_start_status_is_specific_and_never_active_without_verified_consensus() {
    let base = tmp("cold");
    let home = base.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let cfg = home.join(".zero_protocol");

    // 0. nothing enrolled at all
    let (code, out) = status_view(&home);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("NOT_ENROLLED"), "{out}");

    let (profile, fp) = write_profile(&base, "http://127.0.0.1:1", "http://127.0.0.1:2/submit");
    assert_eq!(
        run(&home, &init_args(profile.to_str().unwrap(), &fp), None).code,
        0
    );

    // 1. request created, not yet activated: no network needed, clear next step
    let (code, out) = status_view(&home);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("REQUEST_CREATED") && out.contains("access code"),
        "{out}"
    );

    // Pretend the Authority accepted the descriptor (local state only).
    let mut st: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(cfg.join("enrollment_state.json")).unwrap())
            .unwrap();
    st["stage"] = "authority_accepted".into();
    std::fs::write(cfg.join("enrollment_state.json"), st.to_string()).unwrap();

    let not_active = |out: &str| {
        assert!(
            !out.contains("Status       : ACTIVE"),
            "must not claim ACTIVE:\n{out}"
        );
    };

    // 2. directory up but nothing published yet (404 / 503): WAITING, not an error
    for status in [404u16, 503] {
        let port = serve_static_http(status, b"no consensus yet");
        set_dir_url(&cfg, &format!("http://127.0.0.1:{port}"));
        let (code, out) = status_view(&home);
        assert_eq!(code, 0, "HTTP {status}: {out}");
        assert!(
            out.contains("WAITING_FOR_CONSENSUS"),
            "HTTP {status}: {out}"
        );
        assert!(out.contains("has not published a consensus yet"), "{out}");
        not_active(&out);
    }

    // 3. directory broken (500): unverifiable, says so
    let port = serve_static_http(500, b"boom");
    set_dir_url(&cfg, &format!("http://127.0.0.1:{port}"));
    let (code, out) = status_view(&home);
    assert_eq!(code, 3, "{out}");
    assert!(
        out.contains("UNVERIFIABLE") && out.contains("HTTP 500"),
        "{out}"
    );
    not_active(&out);

    // 4. directory serves garbage with 200: a document that fails verification
    let port = serve_static_http(200, b"{\"not\":\"a consensus\"}");
    set_dir_url(&cfg, &format!("http://127.0.0.1:{port}"));
    let (code, out) = status_view(&home);
    assert_eq!(code, 3, "{out}");
    assert!(
        out.contains("UNVERIFIABLE") && out.contains("FAILED verification"),
        "{out}"
    );
    assert!(out.contains("Do NOT trust"), "{out}");
    not_active(&out);

    // 5. directory unreachable
    set_dir_url(&cfg, "http://127.0.0.1:1");
    let (code, out) = status_view(&home);
    assert_eq!(code, 3, "{out}");
    assert!(
        out.contains("UNVERIFIABLE") && out.contains("unreachable"),
        "{out}"
    );
    not_active(&out);

    // 6. trust roots missing: local configuration problem, with the fix
    std::fs::remove_file(cfg.join("dirauth_roots.toml")).unwrap();
    let (code, out) = status_view(&home);
    assert_eq!(code, 3, "{out}");
    assert!(
        out.contains("not configured") && out.contains("enroll init"),
        "{out}"
    );
    not_active(&out);

    // through all of that the local state never advanced to active
    let st = std::fs::read_to_string(cfg.join("enrollment_state.json")).unwrap();
    assert!(st.contains("authority_accepted") && !st.contains("\"active\""));
}

struct KillOnDrop(std::process::Child);
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The reviewer's reachability check against a REAL `zero node` process. Needs the
/// loopback aliases from `scripts/setup_test_ip_aliases.sh` (plus 203.0.113.10/11);
/// without them the test reports itself skipped rather than failing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_reachability_is_tied_to_the_requested_endpoint_and_is_not_identity() {
    use zero_protocol::dirauth::enrollment_review as er;
    use zero_protocol::enrollment::RequestMeta;
    use zero_protocol::node_install::{generate_identity, NodeRole};

    // Both addresses must be locally bindable (aliases on lo).
    let a = "203.0.113.10";
    let b = "203.0.113.11";
    if std::net::UdpSocket::bind((a, 0)).is_err() || std::net::UdpSocket::bind((b, 0)).is_err() {
        eprintln!("SKIPPED: loopback aliases {a}/{b} are not configured on this host");
        return;
    }

    let base = tmp("reach");
    let node_home = base.join("node_home");
    std::fs::create_dir_all(node_home.join(".zero_protocol")).unwrap();
    // A relay refuses to run without DirAuth trust roots (it panics at startup:
    // "DirAuth trust roots required"), so the node gets the roots `enroll init` would install.
    std::fs::write(
        node_home.join(".zero_protocol/dirauth_roots.toml"),
        toml::to_string_pretty(&trust_roots()).unwrap(),
    )
    .unwrap();
    let port: u16 = 19_100 + (std::process::id() % 700) as u16;

    // A real node process bound to ONE specific address (not the wildcard), so a probe
    // to any other address must not be answered by it.
    let log = std::fs::File::create(base.join("node.log")).unwrap();
    let log2 = log.try_clone().unwrap();
    let mut node = KillOnDrop(
        Command::new(zero_bin())
            .args([
                "node",
                &format!("{a}:{port}"),
                "--type",
                "guard",
                "--dir",
                "http://127.0.0.1:1",
            ])
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HOME", &node_home)
            .env("ZERO_KEY_PASSPHRASE", PASSPHRASE)
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log2))
            .spawn()
            .expect("spawn node"),
    );
    // wait (bounded, fail fast if the process exits) until the node answers the probe
    let target = format!("{a}:{port}");
    let mut up = false;
    for _ in 0..30 {
        if let Ok(Some(status)) = node.0.try_wait() {
            panic!(
                "the node process exited early ({status}); log:\n{}",
                std::fs::read_to_string(base.join("node.log")).unwrap_or_default()
            );
        }
        if zero_protocol::guard::is_reachable(&target).await {
            up = true;
            break;
        }
    }
    assert!(
        up,
        "the real node never answered the probe; log:\n{}",
        std::fs::read_to_string(base.join("node.log")).unwrap_or_default()
    );

    // Each request has its OWN freshly generated identity: none of them is the node's.
    let make = |announce: &str| -> EnrollmentRequest {
        let id = generate_identity(NodeRole::Guard, "0.0.0.0:9001".into());
        let desc = zero_protocol::relay_publish::build_self_descriptor_for(&id, announce).unwrap();
        EnrollmentRequest::build(
            &NodeRole::Guard,
            "0.0.0.0:9001",
            announce,
            RequestMeta {
                contact: "ops@example.net".into(),
                ..Default::default()
            },
            desc,
            now(),
        )
        .unwrap()
    };
    let reqs = base.join("requests");
    let roster = base.join("roster.toml");
    let reach = |req: EnrollmentRequest| {
        let reqs = reqs.clone();
        let roster = roster.clone();
        let base = base.clone();
        async move {
            let f = base.join(format!("{}.json", &req.request_id[..8]));
            std::fs::write(&f, req.to_json_pretty().unwrap()).unwrap();
            er::import_request(&reqs, &f, now()).unwrap();
            let s = er::review_request(&reqs, &req.request_id, &roster, None, false, now())
                .await
                .unwrap();
            s.checks
                .into_iter()
                .find(|c| c.name == "reachability")
                .expect("reachability check present")
        }
    };
    use er::CheckStatus::{Fail, Pass};

    // (a) the announced endpoint IS where the node listens -> reachable
    let c = reach(make(&format!("{a}:{port}"))).await;
    assert_eq!(c.status, Pass, "{}", c.detail);
    // and the result says it proves reachability only
    assert!(c.detail.contains("not identity"), "{}", c.detail);

    // (b) same host, a port where nothing listens -> unreachable
    let c = reach(make(&format!("{a}:{}", port + 1))).await;
    assert_eq!(c.status, Fail, "{}", c.detail);

    // (c) the node is up on {a}, but the request announces {b}: the result follows the
    //     REQUESTED endpoint, so it fails even though a node is running on this machine
    let c = reach(make(&format!("{b}:{port}"))).await;
    assert_eq!(c.status, Fail, "{}", c.detail);

    // (d) a reachable endpoint is not proof of identity: a request whose keys are NOT the
    //     running node's still passes the probe at (a); admission therefore rests on the
    //     descriptor signature (proof of key possession), the roster and the token, and
    //     the consensus - not on this check. Assert the review labels it accordingly.
    let same_endpoint_other_key = reach(make(&format!("{a}:{port}"))).await;
    assert_eq!(same_endpoint_other_key.status, Pass);
    assert!(same_endpoint_other_key
        .detail
        .contains("proves reachability, not identity"));
}

/// Not a test: writes a fixture network profile for hand-run installer validation
/// (`ZERO_DUMP_PROFILE_DIR=/some/dir cargo test --features dev-fixtures --test
/// enrollment_cli_tests -- --ignored dump_profile`). Prints the roots fingerprint.
#[test]
#[ignore]
fn dump_profile_for_installer_validation() {
    let dir = PathBuf::from(std::env::var("ZERO_DUMP_PROFILE_DIR").expect("ZERO_DUMP_PROFILE_DIR"));
    std::fs::create_dir_all(&dir).unwrap();
    let (path, fp) = write_profile(
        &dir,
        "https://dir.example.invalid",
        "https://admin.example.invalid:8443/submit",
    );
    println!("PROFILE={} FINGERPRINT={fp}", path.display());
}
