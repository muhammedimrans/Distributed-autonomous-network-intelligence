//! ADR 0034 — authenticated relay descriptor publication: contract,
//! admission-enforcement, and multi-round chain tests, run under
//! `authority-live` alone (no `dev-fixtures`).
//!
//! Deliberately uses NO fixture-seed shortcut anywhere (`dev_fixture()`,
//! `TrustedAuthoritySet::dev_fixture()`, index-derived seeds are all
//! unavailable here by construction — see ADR 0034's feature-gating
//! decision) — every identity in this file is `OsRng`-generated via
//! `DevKeyMaterial::generate(.., None)`, exactly the code path a real
//! `authority-live` deployment uses. This is the point: proving the
//! production path works without leaning on any dev/test convenience.
//!
//! Run with:
//!   cargo test --test authority_live_relay_admission_test --features authority-live
#![cfg(feature = "authority-live")]

use std::path::PathBuf;

use zero_protocol::crypto::MLDSA65_SEED_LEN;
use zero_protocol::descriptor::RelayDescriptor;
use zero_protocol::dirauth::dev_admin_da::DevAdminDaIdentity;
use zero_protocol::dirauth::dev_pg5_process::{
    run_admin_da_process, run_trust_anchor_round, AdminDaConfig, DevKeyMaterial, ProcessError,
    TrustAnchorConfig, ROLE_ADMIN_DA, ROLE_TRUST_ANCHOR,
};
use zero_protocol::dirauth::dev_pg5_service::submit_descriptor_over_http;
use zero_protocol::dirauth::dev_trust_anchor::DevTrustAnchorIdentity;
use zero_protocol::dirauth::relay_admission::RelayAdmissionRoster;
use zero_protocol::dirauth::trust::{TrustedAuthority, TrustedAuthoritySet};
use zero_protocol::dirauth::verify::verify_consensus_raw;
use zero_protocol::node_install::{generate_identity, NodeRole};
use zero_protocol::relay_publish::build_self_descriptor;

fn tmp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "zero_authority_live_test_{name}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Raw seed bytes back out of a `DevKeyMaterial`'s own `pub` hex fields —
/// `DevKeyMaterial`'s `ml_dsa65_seed()`/`ed25519_seed()` accessor methods
/// are crate-private, so an external integration test (this file) goes
/// through the same `pub` hex fields `toml::from_str`/`to_string` already
/// round-trips through the key file on disk.
fn seed_pair(m: &DevKeyMaterial) -> ([u8; MLDSA65_SEED_LEN], [u8; 32]) {
    let ml: [u8; MLDSA65_SEED_LEN] = hex::decode(&m.ml_dsa65_seed_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let ed: [u8; 32] = hex::decode(&m.ed25519_seed_hex)
        .unwrap()
        .try_into()
        .unwrap();
    (ml, ed)
}

/// Generates a real (`OsRng`, non-fixture) Admin DA identity, writes its
/// key file, and returns everything needed to build both an
/// `AdminDaConfig` and the matching roster entry a Trust Anchor needs to
/// verify this Admin DA's votes.
fn new_admin_da(dir: &std::path::Path, key_id: &str) -> (PathBuf, TrustedAuthority) {
    let material = DevKeyMaterial::generate(ROLE_ADMIN_DA, key_id.to_string(), None).unwrap();
    let key_path = dir.join(format!("{key_id}.key.toml"));
    material.save(&key_path).unwrap();
    let (ml_seed, ed_seed) = seed_pair(&material);
    let identity = DevAdminDaIdentity::from_seeds(key_id.to_string(), ml_seed, ed_seed);
    let authority = TrustedAuthority {
        key_id: key_id.to_string(),
        ml_dsa65_pk_hex: hex::encode(&identity.ml_dsa65_pk),
        ed25519_pk_hex: hex::encode(identity.ed25519_pk),
        revoked: false,
    };
    (key_path, authority)
}

fn new_trust_anchor(dir: &std::path::Path, key_id: &str) -> (PathBuf, TrustedAuthority) {
    let material = DevKeyMaterial::generate(ROLE_TRUST_ANCHOR, key_id.to_string(), None).unwrap();
    let key_path = dir.join(format!("{key_id}.key.toml"));
    material.save(&key_path).unwrap();
    let (ml_seed, ed_seed) = seed_pair(&material);
    let identity = DevTrustAnchorIdentity::from_seeds(key_id.to_string(), ml_seed, ed_seed);
    (key_path, identity.as_trusted_authority())
}

fn one_relay_desc(ip_port: &str, role: NodeRole) -> RelayDescriptor {
    let identity = generate_identity(role, ip_port.to_string());
    build_self_descriptor(&identity).expect("build_self_descriptor")
}

#[allow(clippy::too_many_arguments)]
fn admin_da_config(
    dir: &std::path::Path,
    key_id: &str,
    key_path: PathBuf,
    admin_roster: Vec<TrustedAuthority>,
    require_relay_admission: bool,
    relay_admission_path: Option<PathBuf>,
    submission_bind: &str,
) -> AdminDaConfig {
    AdminDaConfig {
        authority_id: key_id.to_string(),
        key_path,
        admin_roster,
        admin_k: 1,
        submission_bind: submission_bind.to_string(),
        vote_export_bind: "127.0.0.1:0".to_string(),
        measurement_export_bind: "127.0.0.1:0".to_string(),
        probe_fingerprints: vec![],
        probe_interval_secs: 60,
        state_dir: dir.join("admin-state"),
        require_relay_admission,
        relay_admission_path,
        network_attribution_dataset: None,
    }
}

// ---------------------------------------------------------------------------
// Contract test + multi-round chain (Steps 11/12 of the ADR 0034 task)
// ---------------------------------------------------------------------------

/// The single most important invariant this ADR establishes: a descriptor
/// generated by the actual node-side implementation, submitted with a
/// real admission token over real HTTP to a real (non-dev-fixtures)
/// Admin DA, flows through unmodified vote/aggregate/sign machinery into
/// a `ConsensusDocument` that the actual, unmodified `verify_consensus_raw`
/// accepts — then proves the same holds across three chained rounds.
#[tokio::test]
async fn contract_end_to_end_and_multi_round_chain_verified() {
    let dir = tmp_dir("contract");

    let (admin_key_path, admin_authority) = new_admin_da(&dir, "admin-da-01");
    let (ta_key_path, trust_authority) = new_trust_anchor(&dir, "trust-anchor-01");

    // A REAL relay descriptor, built by the actual node-side code path
    // (`node_install::generate_identity` + `relay_publish::build_self_descriptor`)
    // — not a hand-built test fixture.
    let desc = one_relay_desc("203.0.113.60:9001", NodeRole::Guard);

    let roster_path = dir.join("relay_admission.toml");
    let mut roster = RelayAdmissionRoster::default();
    let token = roster.admit(desc.fingerprint.clone(), "guard-01".to_string());
    roster.save(&roster_path).unwrap();

    let admin_cfg = admin_da_config(
        &dir,
        "admin-da-01",
        admin_key_path,
        vec![admin_authority.clone()],
        true,
        Some(roster_path.clone()),
        "127.0.0.1:0",
    );
    let admin_handle = run_admin_da_process(admin_cfg)
        .await
        .expect("admin-da starts");

    // Submission with the correct admission token — accepted.
    let status = submit_descriptor_over_http(admin_handle.submission_addr, &desc, Some(&token))
        .await
        .expect("POST /submit");
    assert_eq!(status, 200, "admitted relay's descriptor must be accepted");

    let ta_cfg = TrustAnchorConfig {
        authority_id: "trust-anchor-01".to_string(),
        signer_key_paths: vec![ta_key_path],
        admin_roster: vec![admin_authority],
        admin_k: 1,
        trust_roster: vec![trust_authority.clone()],
        trust_k: 1,
        admin_vote_endpoints: vec![format!("http://{}/vote", admin_handle.vote_export_addr)],
        admin_measurement_endpoints: vec![],
        publication_bind: "127.0.0.1:0".to_string(),
        partial_signing: false,
        partial_signing_bind: "127.0.0.1:0".to_string(),
        partial_endpoints: vec![],
        state_dir: dir.join("ta-state"),
        reconstruct_from_url: None,
        min_relays: 0,
    };
    let trusted = TrustedAuthoritySet {
        authorities: vec![trust_authority],
        k: 1,
    };

    // --- Round 1 (genesis: no prev_hash) ---
    let period1 = now_unix() / 3600;
    let now1 = now_unix();
    let doc1 = run_trust_anchor_round(&ta_cfg, period1, now1, None)
        .await
        .expect("round 1 must reach threshold and sign");
    assert_eq!(
        doc1.relays.len(),
        1,
        "the submitted descriptor must be in consensus"
    );
    assert_eq!(doc1.relays[0].fingerprint, desc.fingerprint);

    // `current_period` is "the period the verifying client already
    // holds" — for a first-ever fetch that is the bootstrap case
    // (`current_period == 0 && prev_hash.is_none()`), not `doc1.period`
    // itself (`verify_consensus` rejects `doc.period <= current_period`
    // as a rollback, so passing the doc's own period here would always
    // fail — this mirrors how a real client calls it on first bootstrap).
    let raw1 = serde_json::to_vec(&doc1).unwrap();
    let verified1 = verify_consensus_raw(&raw1, &trusted, 0, None, now1)
        .expect("actual verify_consensus_raw must accept round 1 (CONTRACT TEST)");
    assert_eq!(verified1.period, period1);

    // --- Round 2: prev_hash chained from round 1's real chain hash ---
    let period2 = period1 + 1;
    let now2 = now1 + 3600;
    let doc2 = run_trust_anchor_round(&ta_cfg, period2, now2, Some(&doc1))
        .await
        .expect("round 2 must sign");
    let prev_hash_1 = doc1.chain_hash_bytes().expect("round 1 chain hash");
    assert_eq!(
        doc2.prev_hash,
        doc1.chain_hash_string().unwrap(),
        "round 2 must carry round 1's real chain hash forward"
    );
    let raw2 = serde_json::to_vec(&doc2).unwrap();
    verify_consensus_raw(&raw2, &trusted, period1, Some(&prev_hash_1), now2)
        .expect("actual verify_consensus_raw must accept round 2 with chained prev_hash");

    // --- Round 3: prev_hash chained from round 2 ---
    let period3 = period2 + 1;
    let now3 = now2 + 3600;
    let doc3 = run_trust_anchor_round(&ta_cfg, period3, now3, Some(&doc2))
        .await
        .expect("round 3 must sign");
    let prev_hash_2 = doc2.chain_hash_bytes().expect("round 2 chain hash");
    assert_eq!(doc3.prev_hash, doc2.chain_hash_string().unwrap());
    let raw3 = serde_json::to_vec(&doc3).unwrap();
    verify_consensus_raw(&raw3, &trusted, period2, Some(&prev_hash_2), now3)
        .expect("actual verify_consensus_raw must accept round 3 with chained prev_hash");
}

// ---------------------------------------------------------------------------
// Admission enforcement
// ---------------------------------------------------------------------------

async fn start_admission_required_admin_da(
    dir: &std::path::Path,
    roster_path: PathBuf,
) -> zero_protocol::dirauth::dev_pg5_process::AdminDaProcessHandle {
    let (key_path, authority) = new_admin_da(dir, "admin-da-01");
    let cfg = admin_da_config(
        dir,
        "admin-da-01",
        key_path,
        vec![authority],
        true,
        Some(roster_path),
        "127.0.0.1:0",
    );
    run_admin_da_process(cfg).await.expect("admin-da starts")
}

#[tokio::test]
async fn submission_rejected_without_token_when_admission_required() {
    let dir = tmp_dir("no_token");
    let desc = one_relay_desc("203.0.113.61:9001", NodeRole::Guard);
    let roster_path = dir.join("relay_admission.toml");
    let mut roster = RelayAdmissionRoster::default();
    roster.admit(desc.fingerprint.clone(), "guard".to_string());
    roster.save(&roster_path).unwrap();

    let handle = start_admission_required_admin_da(&dir, roster_path).await;
    let status = submit_descriptor_over_http(handle.submission_addr, &desc, None)
        .await
        .expect("POST /submit");
    assert_eq!(status, 403, "no admission token presented must be rejected");
}

#[tokio::test]
async fn submission_rejected_with_wrong_token() {
    let dir = tmp_dir("wrong_token");
    let desc = one_relay_desc("203.0.113.62:9001", NodeRole::Guard);
    let roster_path = dir.join("relay_admission.toml");
    let mut roster = RelayAdmissionRoster::default();
    roster.admit(desc.fingerprint.clone(), "guard".to_string());
    roster.save(&roster_path).unwrap();

    let handle = start_admission_required_admin_da(&dir, roster_path).await;
    let status =
        submit_descriptor_over_http(handle.submission_addr, &desc, Some("totally-wrong-token"))
            .await
            .expect("POST /submit");
    assert_eq!(status, 403, "wrong admission token must be rejected");
}

#[tokio::test]
async fn submission_rejected_for_unknown_fingerprint() {
    let dir = tmp_dir("unknown_fp");
    // Roster is provisioned for a DIFFERENT relay, never this one.
    let admitted_desc = one_relay_desc("203.0.113.63:9001", NodeRole::Guard);
    let unadmitted_desc = one_relay_desc("203.0.113.64:9001", NodeRole::Mix);
    let roster_path = dir.join("relay_admission.toml");
    let mut roster = RelayAdmissionRoster::default();
    let unrelated_token = roster.admit(admitted_desc.fingerprint.clone(), "guard".to_string());
    roster.save(&roster_path).unwrap();

    let handle = start_admission_required_admin_da(&dir, roster_path).await;
    let status = submit_descriptor_over_http(
        handle.submission_addr,
        &unadmitted_desc,
        Some(&unrelated_token),
    )
    .await
    .expect("POST /submit");
    assert_eq!(
        status, 403,
        "a token valid for one fingerprint must not admit a different fingerprint"
    );
}

#[tokio::test]
async fn submission_rejected_for_revoked_relay() {
    let dir = tmp_dir("revoked");
    let desc = one_relay_desc("203.0.113.65:9001", NodeRole::Exit);
    let roster_path = dir.join("relay_admission.toml");
    let mut roster = RelayAdmissionRoster::default();
    let token = roster.admit(desc.fingerprint.clone(), "exit".to_string());
    roster.revoke(&desc.fingerprint);
    roster.save(&roster_path).unwrap();

    let handle = start_admission_required_admin_da(&dir, roster_path).await;
    let status = submit_descriptor_over_http(handle.submission_addr, &desc, Some(&token))
        .await
        .expect("POST /submit");
    assert_eq!(
        status, 403,
        "a revoked relay must be rejected even with the correct token"
    );
}

/// Compatibility (ADR 0034): admission left disabled behaves exactly as
/// before this ADR — no token required.
#[tokio::test]
async fn submission_succeeds_without_token_when_admission_disabled() {
    let dir = tmp_dir("disabled");
    let (key_path, authority) = new_admin_da(&dir, "admin-da-01");
    let desc = one_relay_desc("203.0.113.66:9001", NodeRole::Guard);
    let cfg = admin_da_config(
        &dir,
        "admin-da-01",
        key_path,
        vec![authority],
        false,
        None,
        "127.0.0.1:0",
    );
    let handle = run_admin_da_process(cfg).await.expect("admin-da starts");

    let status = submit_descriptor_over_http(handle.submission_addr, &desc, None)
        .await
        .expect("POST /submit");
    assert_eq!(
        status, 200,
        "pre-ADR-0034 behavior must be unchanged when admission is disabled"
    );
}

// ---------------------------------------------------------------------------
// Fail-closed startup guard
// ---------------------------------------------------------------------------

#[tokio::test]
async fn refuses_non_loopback_bind_when_admission_disabled() {
    let dir = tmp_dir("insecure_bind");
    let (key_path, authority) = new_admin_da(&dir, "admin-da-01");
    let cfg = admin_da_config(
        &dir,
        "admin-da-01",
        key_path,
        vec![authority],
        false,
        None,
        "0.0.0.0:18099",
    );
    let err = match run_admin_da_process(cfg).await {
        Ok(_) => panic!("expected run_admin_da_process to refuse this config"),
        Err(e) => e,
    };
    assert!(
        matches!(err, ProcessError::InsecureBinding { .. }),
        "a non-loopback bind with admission disabled must be refused at startup, got {err:?}"
    );
}

#[tokio::test]
async fn starts_with_non_loopback_bind_when_admission_enabled() {
    let dir = tmp_dir("insecure_bind_ok");
    let (key_path, authority) = new_admin_da(&dir, "admin-da-01");
    let roster_path = dir.join("relay_admission.toml");
    RelayAdmissionRoster::default().save(&roster_path).unwrap();
    let cfg = admin_da_config(
        &dir,
        "admin-da-01",
        key_path,
        vec![authority],
        true,
        Some(roster_path),
        "0.0.0.0:0",
    );
    run_admin_da_process(cfg)
        .await
        .expect("a non-loopback bind with admission enabled must be allowed to start");
}

#[tokio::test]
async fn refuses_to_start_when_admission_required_but_no_roster_path() {
    let dir = tmp_dir("no_roster_path");
    let (key_path, authority) = new_admin_da(&dir, "admin-da-01");
    let cfg = admin_da_config(
        &dir,
        "admin-da-01",
        key_path,
        vec![authority],
        true,
        None,
        "127.0.0.1:0",
    );
    let err = match run_admin_da_process(cfg).await {
        Ok(_) => panic!("expected run_admin_da_process to refuse this config"),
        Err(e) => e,
    };
    assert!(matches!(err, ProcessError::InsecureBinding { .. }));
}

// ---------------------------------------------------------------------------
// Revocation reconciliation (post-launch ADR 0034 addendum)
//
// The gap: `RelayAdmissionRoster` was checked only at submission time.
// Once accepted, a descriptor lived in `DevAdminDaState.accepted` forever
// and kept flowing into every subsequent vote/consensus even after being
// revoked — proven live by a since-revoked placeholder relay that never
// left the real published consensus. These tests exercise the fix
// (`resolve_active_fingerprints` + `produce_vote`'s new
// `active_fingerprints` filter, applied at the `/vote` export boundary
// every `run_trust_anchor_round` fetches through) via the REAL,
// unmodified end-to-end pipeline — no direct calls into
// `DevAdminDaState`/`RelayAdmissionRoster` internals, same spirit as
// `contract_end_to_end_and_multi_round_chain_verified` above.
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn trust_anchor_config(
    dir: &std::path::Path,
    ta_key_path: PathBuf,
    admin_authority: TrustedAuthority,
    trust_authority: TrustedAuthority,
    vote_export_addr: std::net::SocketAddr,
) -> TrustAnchorConfig {
    TrustAnchorConfig {
        authority_id: "trust-anchor-01".to_string(),
        signer_key_paths: vec![ta_key_path],
        admin_roster: vec![admin_authority],
        admin_k: 1,
        trust_roster: vec![trust_authority],
        trust_k: 1,
        admin_vote_endpoints: vec![format!("http://{vote_export_addr}/vote")],
        admin_measurement_endpoints: vec![],
        publication_bind: "127.0.0.1:0".to_string(),
        partial_signing: false,
        partial_signing_bind: "127.0.0.1:0".to_string(),
        partial_endpoints: vec![],
        state_dir: dir.join("ta-state"),
        reconstruct_from_url: None,
        min_relays: 0,
    }
}

/// THE most important regression test for this fix, matching the exact
/// lifecycle the live bug demonstrated: submit -> accept -> revoke ->
/// produce_vote (via a real `run_trust_anchor_round`) -> revoked relay
/// absent from the published consensus. Also proves durable accepted
/// history is NOT destroyed by revocation — only the active/publication
/// view changes.
#[tokio::test]
async fn revoked_relay_excluded_from_next_consensus_after_previously_accepted() {
    let dir = tmp_dir("revoke_then_consensus");
    let (admin_key_path, admin_authority) = new_admin_da(&dir, "admin-da-01");
    let (ta_key_path, trust_authority) = new_trust_anchor(&dir, "trust-anchor-01");

    let desc = one_relay_desc("203.0.113.70:9001", NodeRole::Guard);
    let roster_path = dir.join("relay_admission.toml");
    let mut roster = RelayAdmissionRoster::default();
    let token = roster.admit(desc.fingerprint.clone(), "guard-01".to_string());
    roster.save(&roster_path).unwrap();

    let admin_cfg = admin_da_config(
        &dir,
        "admin-da-01",
        admin_key_path,
        vec![admin_authority.clone()],
        true,
        Some(roster_path.clone()),
        "127.0.0.1:0",
    );
    let admin_handle = run_admin_da_process(admin_cfg)
        .await
        .expect("admin-da starts");

    // submit -> accept
    let status = submit_descriptor_over_http(admin_handle.submission_addr, &desc, Some(&token))
        .await
        .expect("POST /submit");
    assert_eq!(status, 200, "admitted relay's descriptor must be accepted");

    let ta_cfg = trust_anchor_config(
        &dir,
        ta_key_path,
        admin_authority,
        trust_authority,
        admin_handle.vote_export_addr,
    );

    // Round 1: the relay IS in consensus — proves the roster/pipeline
    // work at all, before revocation enters the picture.
    let period1 = now_unix() / 3600;
    let now1 = now_unix();
    let doc1 = run_trust_anchor_round(&ta_cfg, period1, now1, None)
        .await
        .expect("round 1 signs");
    assert_eq!(
        doc1.relays.len(),
        1,
        "accepted relay must appear in the first vote/consensus"
    );
    assert_eq!(doc1.relays[0].fingerprint, desc.fingerprint);

    // revoke fingerprint
    let mut roster = RelayAdmissionRoster::load(&roster_path).unwrap();
    assert!(
        roster.revoke(&desc.fingerprint),
        "revoke must find the entry"
    );
    roster.save(&roster_path).unwrap();

    // produce_vote (via the real round pipeline) -> revoked relay absent
    let period2 = period1 + 1;
    let now2 = now1 + 3600;
    let doc2 = run_trust_anchor_round(&ta_cfg, period2, now2, Some(&doc1))
        .await
        .expect("round 2 signs");
    assert!(
        doc2.relays.is_empty(),
        "a revoked relay must not appear in the next published consensus — got {:?}",
        doc2.relays
    );

    // Durable accepted-descriptor history must survive the revocation —
    // this fix filters what gets PUBLISHED, it never deletes history.
    assert_eq!(
        admin_handle.state.lock().unwrap().accepted_count(),
        1,
        "revocation must not destroy the relay's durable accepted-descriptor history"
    );
}

/// Reproduces the exact real-world scenario this task described: Guard
/// admitted and submitted, a second (placeholder-like) relay admitted,
/// submitted, and then revoked before ever appearing in a consensus —
/// only Guard may appear in the next active vote/consensus.
#[tokio::test]
async fn two_relays_only_unrevoked_remains_in_next_consensus() {
    let dir = tmp_dir("two_relays");
    let (admin_key_path, admin_authority) = new_admin_da(&dir, "admin-da-01");
    let (ta_key_path, trust_authority) = new_trust_anchor(&dir, "trust-anchor-01");

    let guard_desc = one_relay_desc("203.0.113.71:9001", NodeRole::Guard);
    let placeholder_desc = one_relay_desc("203.0.113.200:9001", NodeRole::Guard);

    let roster_path = dir.join("relay_admission.toml");
    let mut roster = RelayAdmissionRoster::default();
    let guard_token = roster.admit(guard_desc.fingerprint.clone(), "guard-01".to_string());
    let placeholder_token = roster.admit(
        placeholder_desc.fingerprint.clone(),
        "placeholder".to_string(),
    );
    roster.save(&roster_path).unwrap();

    let admin_cfg = admin_da_config(
        &dir,
        "admin-da-01",
        admin_key_path,
        vec![admin_authority.clone()],
        true,
        Some(roster_path.clone()),
        "127.0.0.1:0",
    );
    let admin_handle = run_admin_da_process(admin_cfg)
        .await
        .expect("admin-da starts");

    assert_eq!(
        submit_descriptor_over_http(
            admin_handle.submission_addr,
            &guard_desc,
            Some(&guard_token)
        )
        .await
        .unwrap(),
        200
    );
    assert_eq!(
        submit_descriptor_over_http(
            admin_handle.submission_addr,
            &placeholder_desc,
            Some(&placeholder_token)
        )
        .await
        .unwrap(),
        200
    );
    assert_eq!(admin_handle.state.lock().unwrap().accepted_count(), 2);

    // Revoke only the placeholder — Guard is never touched.
    let mut roster = RelayAdmissionRoster::load(&roster_path).unwrap();
    assert!(roster.revoke(&placeholder_desc.fingerprint));
    roster.save(&roster_path).unwrap();

    let ta_cfg = trust_anchor_config(
        &dir,
        ta_key_path,
        admin_authority,
        trust_authority,
        admin_handle.vote_export_addr,
    );
    let period = now_unix() / 3600;
    let doc = run_trust_anchor_round(&ta_cfg, period, now_unix(), None)
        .await
        .expect("round signs");

    assert_eq!(
        doc.relays.len(),
        1,
        "exactly the unrevoked relay must remain active, got {:?}",
        doc.relays
    );
    assert_eq!(
        doc.relays[0].fingerprint, guard_desc.fingerprint,
        "the unrevoked (Guard) relay must remain eligible"
    );
    assert!(
        doc.relays
            .iter()
            .all(|r| r.fingerprint != placeholder_desc.fingerprint),
        "the revoked placeholder must never appear in the new consensus"
    );

    // Both descriptors remain in durable history — only the ACTIVE
    // publication set was filtered.
    assert_eq!(admin_handle.state.lock().unwrap().accepted_count(), 2);
}

/// A relay revoked after its descriptor was already accepted must not be
/// able to use its old admission token to push a newer descriptor either
/// — revocation closes the submission path, not just the publication
/// path.
#[tokio::test]
async fn revoked_relay_cannot_submit_newer_descriptor() {
    let dir = tmp_dir("revoke_then_resubmit");
    let identity = generate_identity(NodeRole::Exit, "203.0.113.72:9004".to_string());
    let desc_v1 = build_self_descriptor(&identity).expect("build v1");

    let roster_path = dir.join("relay_admission.toml");
    let mut roster = RelayAdmissionRoster::default();
    let token = roster.admit(desc_v1.fingerprint.clone(), "exit-01".to_string());
    roster.save(&roster_path).unwrap();

    let handle = start_admission_required_admin_da(&dir, roster_path.clone()).await;
    assert_eq!(
        submit_descriptor_over_http(handle.submission_addr, &desc_v1, Some(&token))
            .await
            .unwrap(),
        200,
        "first submission with a valid token must be accepted"
    );

    let mut roster = RelayAdmissionRoster::load(&roster_path).unwrap();
    assert!(roster.revoke(&desc_v1.fingerprint));
    roster.save(&roster_path).unwrap();

    // Same identity, a strictly later `published` — the freshness check
    // alone (unrelated to admission) would otherwise happily accept this.
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let desc_v2 = build_self_descriptor(&identity).expect("build v2");
    assert_ne!(
        desc_v1.published, desc_v2.published,
        "test precondition: v2 must be strictly fresher than v1"
    );

    let status = submit_descriptor_over_http(handle.submission_addr, &desc_v2, Some(&token))
        .await
        .expect("POST /submit");
    assert_eq!(
        status, 403,
        "a revoked relay must not be able to submit a newer descriptor using its old token"
    );
}

/// Fail-closed: if the admission roster becomes unreadable (deleted,
/// corrupted, filesystem hiccup) AFTER a relay was legitimately accepted,
/// the next vote/consensus must exclude EVERY relay rather than silently
/// reverting to "admission not enforced." Durable history still survives.
#[tokio::test]
async fn missing_roster_at_vote_time_fails_closed_and_excludes_everyone() {
    let dir = tmp_dir("roster_vanishes");
    let (admin_key_path, admin_authority) = new_admin_da(&dir, "admin-da-01");
    let (ta_key_path, trust_authority) = new_trust_anchor(&dir, "trust-anchor-01");

    let desc = one_relay_desc("203.0.113.73:9002", NodeRole::Mix);
    let roster_path = dir.join("relay_admission.toml");
    let mut roster = RelayAdmissionRoster::default();
    let token = roster.admit(desc.fingerprint.clone(), "mix-01".to_string());
    roster.save(&roster_path).unwrap();

    let admin_cfg = admin_da_config(
        &dir,
        "admin-da-01",
        admin_key_path,
        vec![admin_authority.clone()],
        true,
        Some(roster_path.clone()),
        "127.0.0.1:0",
    );
    let admin_handle = run_admin_da_process(admin_cfg)
        .await
        .expect("admin-da starts");

    assert_eq!(
        submit_descriptor_over_http(admin_handle.submission_addr, &desc, Some(&token))
            .await
            .unwrap(),
        200
    );

    // Simulate the roster becoming unreadable after a legitimate accept.
    std::fs::remove_file(&roster_path).unwrap();

    let ta_cfg = trust_anchor_config(
        &dir,
        ta_key_path,
        admin_authority,
        trust_authority,
        admin_handle.vote_export_addr,
    );
    let period = now_unix() / 3600;
    let doc = run_trust_anchor_round(&ta_cfg, period, now_unix(), None)
        .await
        .expect("round must still sign — an empty relay set is a valid, if unhelpful, consensus");

    assert!(
        doc.relays.is_empty(),
        "an unreadable admission roster must exclude every relay (fail closed), \
         never fall back to publishing everyone — got {:?}",
        doc.relays
    );
    assert_eq!(
        admin_handle.state.lock().unwrap().accepted_count(),
        1,
        "durable accepted history must survive an unreadable roster"
    );
}

/// Restart-safety: revocation reconciliation is re-derived from the
/// on-disk roster on every vote, so it must not depend on any in-memory
/// state that a restart could reset. Accepted history restores from disk
/// (existing behavior); the revoked relay must STILL be excluded
/// afterward.
#[tokio::test]
async fn admin_da_restart_preserves_revocation_exclusion() {
    let dir = tmp_dir("restart_after_revoke");
    let (admin_key_path, admin_authority) = new_admin_da(&dir, "admin-da-01");
    let (ta_key_path, trust_authority) = new_trust_anchor(&dir, "trust-anchor-01");

    let desc = one_relay_desc("203.0.113.74:9001", NodeRole::Guard);
    let roster_path = dir.join("relay_admission.toml");
    let mut roster = RelayAdmissionRoster::default();
    let token = roster.admit(desc.fingerprint.clone(), "guard-01".to_string());
    roster.save(&roster_path).unwrap();

    let state_dir = dir.join("admin-state");
    let cfg1 = admin_da_config(
        &dir,
        "admin-da-01",
        admin_key_path.clone(),
        vec![admin_authority.clone()],
        true,
        Some(roster_path.clone()),
        "127.0.0.1:0",
    );
    assert_eq!(cfg1.state_dir, state_dir, "test precondition");
    let handle1 = run_admin_da_process(cfg1).await.expect("admin-da starts");
    assert_eq!(
        submit_descriptor_over_http(handle1.submission_addr, &desc, Some(&token))
            .await
            .unwrap(),
        200
    );
    assert_eq!(handle1.state.lock().unwrap().accepted_count(), 1);

    // Revoke, then "restart" — a fresh process against the same
    // key/state_dir/roster, the only continuity a real restart has.
    let mut roster = RelayAdmissionRoster::load(&roster_path).unwrap();
    assert!(roster.revoke(&desc.fingerprint));
    roster.save(&roster_path).unwrap();
    handle1.abort();
    // `abort()` cancels the tasks; the durable write already happened
    // synchronously before the 200 OK above, so no race to guard here
    // (same reasoning as the pre-existing
    // `test_admin_da_restart_preserves_state_and_rejects_stale_resubmission`
    // in `dev_pg5_process.rs`).

    let cfg2 = admin_da_config(
        &dir,
        "admin-da-01",
        admin_key_path,
        vec![admin_authority.clone()],
        true,
        Some(roster_path),
        "127.0.0.1:0",
    );
    let handle2 = run_admin_da_process(cfg2).await.expect("admin-da restarts");
    assert_eq!(
        handle2.state.lock().unwrap().accepted_count(),
        1,
        "restart must restore the previously accepted descriptor from durable state"
    );

    let ta_cfg = trust_anchor_config(
        &dir,
        ta_key_path,
        admin_authority,
        trust_authority,
        handle2.vote_export_addr,
    );
    let period = now_unix() / 3600;
    let doc = run_trust_anchor_round(&ta_cfg, period, now_unix(), None)
        .await
        .expect("round signs after restart");
    assert!(
        doc.relays.is_empty(),
        "a restart must not silently re-admit a relay that was revoked before the restart — got {:?}",
        doc.relays
    );
}
