//! C3-5/C3-6/C3-7 — client-side V3 capability validation, path eligibility,
//! and `require_v3` enforcement.
//!
//! Covers `docs/migration/C3-5_6_7_V3_ELIGIBILITY_AND_NO_DOWNGRADE_COMPLETION_REPORT.md`.
//!
//! Functional tests (items 1-10, this file's `#[test]` functions) exercise
//! the crate's real public API: `RemoteNode::is_v3_capable`,
//! `HopInfo::is_v3_capable`, `directory::v3_eligibility_report`,
//! `directory::select_path_require_v3`, `config::ZeroConfig`.
//!
//! Items 11-16, the no-downgrade audit (Step 10), and the runtime call
//! graph (Step 11) all concern `daemon.rs` — declared only in
//! `src/main.rs` (the `zero` binary crate root), not `src/lib.rs` — so
//! they are covered by source-text assertions against that file, the same
//! precedented technique `tests/regression_anchors.rs`,
//! `tests/sec_downgrade_01_handshake_tests.rs`, and
//! `tests/c3_1_l4_retirement_tests.rs` already established for this
//! codebase.

#[path = "common/src_path.rs"]
mod src_path;

use std::fs;
use std::path::PathBuf;

use zero_protocol::config::ZeroConfig;
use zero_protocol::descriptor::Stake;
use zero_protocol::directory::{
    select_path_require_v3, v3_eligibility_report, HopInfo, NodeList, RemoteNode,
    V3ExclusionReason, V3PathError,
};

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_src(name: &str) -> String {
    src_path::read_src_file(name)
}

fn real_ek_hex() -> String {
    // A real ML-KEM-768 ek is 1184 bytes — this is a structurally valid
    // (correct length, correct hex encoding) stand-in, not a claim it
    // decodes to a usable key; is_v3_capable() only checks shape, exactly
    // as directory::ml_kem_768_hex_is_valid documents.
    hex::encode(vec![0xABu8; 1184])
}

/// Consensus-form fingerprint (`b2:` + 64 hex) derived deterministically
/// from a readable test label. P0-4: `select_path_require_v3` only accepts
/// nodes with a consensus identity, exactly as `nodelist_from_consensus`
/// produces them.
fn cfp(label: &str) -> String {
    let mut b = [0u8; 32];
    for (i, c) in label.bytes().enumerate().take(32) {
        b[i] = c;
    }
    format!("b2:{}", hex::encode(b))
}

fn node(fingerprint: &str, addr: &str, node_type: &str, ml_kem_768: &str) -> RemoteNode {
    let fingerprint = &cfp(fingerprint);
    RemoteNode {
        public_key: format!("pk-{fingerprint}"),
        address: addr.to_string(),
        node_type: node_type.to_string(),
        bandwidth: 500,
        uptime: 1.0,
        weight: 100,
        online: true,
        ed25519_pk: "aa".repeat(32),
        ml_dsa65_pk: String::new(),
        x25519_pk: "bb".repeat(32),
        ml_kem_768: ml_kem_768.to_string(),
        fingerprint: fingerprint.to_string(),
        family: vec![],
        stake: Stake::default(),
        revoked: false,
        network_attribution: None,
    }
}

fn empty_node_list() -> NodeList {
    NodeList {
        guards: vec![],
        relays: vec![],
        mix_nodes: vec![],
        exits: vec![],
        online_nodes: 0,
        total_nodes: 0,
    }
}

/// L1 pool: one V3-capable guard, one V3-capable exit — the minimum
/// PathProfile::L1LowLatency (2-hop) needs.
fn l1_all_v3_capable() -> NodeList {
    let mut nl = empty_node_list();
    nl.guards.push(node(
        "fp:guard1",
        "203.0.113.10:9001",
        "guard",
        &real_ek_hex(),
    ));
    nl.exits.push(node(
        "fp:exit1",
        "198.51.100.10:9004",
        "exit",
        &real_ek_hex(),
    ));
    nl
}

// ─────────────────────────────────────────────────────────────────────────────
// 1-4: capability predicate — recognized / missing / malformed / wrong length
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn item1_v3_capable_relay_is_recognized() {
    let n = node("fp:a", "203.0.113.1:9001", "guard", &real_ek_hex());
    assert!(n.is_v3_capable());
}

#[test]
fn item2_missing_capability_is_rejected() {
    let n = node("fp:b", "203.0.113.2:9001", "guard", "");
    assert!(!n.is_v3_capable());
}

#[test]
fn item3_malformed_capability_is_rejected() {
    // Not valid hex at all.
    let n = node("fp:c", "203.0.113.3:9001", "guard", "not-hex-zzzz");
    assert!(!n.is_v3_capable());
}

#[test]
fn item4_invalid_length_capability_is_rejected() {
    // Valid hex, wrong length (100 bytes, not 1184).
    let n = node(
        "fp:d",
        "203.0.113.4:9001",
        "guard",
        &hex::encode(vec![0x11u8; 100]),
    );
    assert!(!n.is_v3_capable());
    // HopInfo shares the same predicate (no duplicated logic) — verify it
    // independently agrees.
    let hop = HopInfo {
        address: "203.0.113.4:9001".parse().unwrap(),
        public_key: String::new(),
        node_type: "guard".to_string(),
        ed25519_pk: String::new(),
        ml_dsa65_pk: String::new(),
        x25519_pk: String::new(),
        ml_kem_768: hex::encode(vec![0x11u8; 100]),
        fingerprint: "fp:d".to_string(),
    };
    assert!(!hop.is_v3_capable());
}

// ─────────────────────────────────────────────────────────────────────────────
// 5: tampered/unauthenticated capability rejected (via the eligibility
// report's exclusion-reason classification — mirrors what a tampered wire
// value would look like once it reaches this layer: present but invalid).
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn item5_tampered_capability_excluded_with_reason() {
    let mut nl = empty_node_list();
    nl.guards.push(node(
        "fp:tampered",
        "203.0.113.5:9001",
        "guard",
        &hex::encode(vec![0x99u8; 3]),
    ));
    let report = v3_eligibility_report(&nl);
    assert!(report.eligible.is_empty());
    assert_eq!(report.excluded.len(), 1);
    assert_eq!(report.excluded[0].0, cfp("fp:tampered"));
    assert_eq!(report.excluded[0].1, V3ExclusionReason::MalformedCapability);
}

// ─────────────────────────────────────────────────────────────────────────────
// 6/9 (independent verification, Step 9): mixed pool — eligible fingerprints,
// excluded fingerprints, and exclusion reasons, not just a boolean.
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn item6_and_step9_mixed_pool_produces_exact_eligible_and_excluded_sets() {
    let mut nl = empty_node_list();
    nl.guards.push(node(
        "fp:v3-guard",
        "203.0.113.20:9001",
        "guard",
        &real_ek_hex(),
    ));
    nl.relays
        .push(node("fp:non-v3-relay", "203.0.113.21:9002", "relay", ""));
    nl.mix_nodes.push(node(
        "fp:malformed-mix",
        "203.0.113.22:9003",
        "mix",
        "zz-not-hex",
    ));
    nl.exits.push(node(
        "fp:v3-exit",
        "203.0.113.23:9004",
        "exit",
        &real_ek_hex(),
    ));

    let report = v3_eligibility_report(&nl);

    let mut eligible = report.eligible.clone();
    eligible.sort();
    assert_eq!(eligible, {
        let mut v = vec![cfp("fp:v3-exit"), cfp("fp:v3-guard")];
        v.sort();
        v
    });

    let excluded: std::collections::HashMap<String, V3ExclusionReason> =
        report.excluded.into_iter().collect();
    assert_eq!(
        excluded.get(&cfp("fp:non-v3-relay")),
        Some(&V3ExclusionReason::MissingCapability)
    );
    assert_eq!(
        excluded.get(&cfp("fp:malformed-mix")),
        Some(&V3ExclusionReason::MalformedCapability)
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 7: require_v3=true is the config default (ADR 0037 — flipped from the
// original compatibility default of false; classical require_v3=false
// remains fully supported via an explicit config.toml/env override, see
// the require_v3=false regression test below).
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn item7_require_v3_defaults_to_true() {
    let cfg = ZeroConfig::default();
    assert!(cfg.require_v3, "ADR 0037: require_v3 must default to true");
}

#[test]
fn item7b_pre_c3_5_config_toml_without_require_v3_still_loads() {
    // A config.toml written before this task has no `require_v3` key at
    // all — #[serde(default)] must let it still parse, same backward-
    // compat treatment every prior ZeroConfig field addition got. Since
    // ADR 0037, a missing key now defaults to true, same as the struct
    // default above.
    let legacy_toml = r#"
default_level = 3
kill_switch = true
doh_servers = ["https://cloudflare-dns.com/dns-query"]

[nodes]
guard = "203.0.113.1:9001"
mix1 = "203.0.113.2:9002"
mix2 = "203.0.113.3:9003"
exit = "203.0.113.4:9004"
"#;
    let cfg: ZeroConfig = toml::from_str(legacy_toml).expect("legacy config.toml must still parse");
    assert!(
        cfg.require_v3,
        "missing field must default to true (ADR 0037), not fail"
    );
}

#[test]
fn item7c_explicit_require_v3_false_in_config_toml_still_loads_as_false() {
    // ADR 0037: the classical path is still a fully supported opt-out, not
    // merely dead code — an operator who explicitly writes `require_v3 =
    // false` must get exactly that value back, not the new default.
    let toml_with_explicit_false = r#"
require_v3 = false

[nodes]
guard = "203.0.113.1:9001"
mix1 = "203.0.113.2:9002"
mix2 = "203.0.113.3:9003"
exit = "203.0.113.4:9004"
"#;
    let cfg: ZeroConfig = toml::from_str(toml_with_explicit_false).expect("config.toml must parse");
    assert!(
        !cfg.require_v3,
        "an explicit require_v3 = false in config.toml must be honored, not overridden by the new default"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 8/10: require_v3=true selects only V3-capable relays; any non-V3 hop
// causes path rejection (never silently selected).
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn item8_require_v3_selects_only_v3_capable_hops_l1() {
    let nl = l1_all_v3_capable();
    let path = select_path_require_v3(&nl, 1, None).expect("must select a path");
    assert_eq!(path.hops.len(), 2);
    for hop in &path.hops {
        assert!(hop.is_v3_capable(), "every selected hop must be V3-capable");
    }
}

#[test]
fn item10_non_v3_hop_in_pool_is_never_selected() {
    let mut nl = l1_all_v3_capable();
    // Add a second, non-V3 exit candidate alongside the real one — if
    // capability filtering were broken, PathSelector's own weighting could
    // legitimately pick either.
    nl.exits
        .push(node("fp:non-v3-exit", "198.51.100.11:9005", "exit", ""));

    for _ in 0..25 {
        let path = select_path_require_v3(&nl, 1, None).expect("must select a path");
        for hop in &path.hops {
            assert_ne!(
                hop.fingerprint,
                cfp("fp:non-v3-exit"),
                "the non-V3 exit must never be selected under require_v3, across repeated draws"
            );
            assert!(hop.is_v3_capable());
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// 9: require_v3=true fails if insufficient V3 relays exist — hard error,
// not a silent None/fallback.
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn item9_require_v3_fails_closed_when_insufficient_v3_relays() {
    let mut nl = empty_node_list();
    // Guard is V3-capable; exit is not — no eligible exit at all.
    nl.guards
        .push(node("fp:g", "203.0.113.30:9001", "guard", &real_ek_hex()));
    nl.exits.push(node("fp:e", "203.0.113.31:9004", "exit", ""));

    let err = select_path_require_v3(&nl, 1, None).unwrap_err();
    match err {
        V3PathError::InsufficientV3Relays {
            eligible_guards,
            eligible_exits,
            ..
        } => {
            assert_eq!(eligible_guards, 1);
            assert_eq!(eligible_exits, 0);
        }
        other => panic!("expected InsufficientV3Relays, got {other:?}"),
    }
}

#[test]
fn item9b_require_v3_fails_closed_on_completely_empty_pool() {
    let nl = empty_node_list();
    let err = select_path_require_v3(&nl, 3, None).unwrap_err();
    assert!(matches!(err, V3PathError::InsufficientV3Relays { .. }));
}

// ─────────────────────────────────────────────────────────────────────────────
// L3 (4-hop) — a fuller, more realistic pool, still capability-filtered.
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn require_v3_l3_selects_a_full_four_hop_v3_only_path() {
    let mut nl = empty_node_list();
    // Distinct /16s per hop — the 5-point diversity validator rejects two
    // hops sharing an IPv4 /16, so realistic fixtures need genuinely
    // different ranges, not just different host octets.
    nl.guards.push(node(
        "fp:l3-guard",
        "203.0.113.40:9001",
        "guard",
        &real_ek_hex(),
    ));
    nl.mix_nodes.push(node(
        "fp:l3-mix1",
        "198.51.100.41:9002",
        "mix",
        &real_ek_hex(),
    ));
    nl.relays.push(node(
        "fp:l3-mix2",
        "192.0.2.42:9003",
        "relay",
        &real_ek_hex(),
    ));
    nl.exits.push(node(
        "fp:l3-exit",
        "172.16.9.43:9004",
        "exit",
        &real_ek_hex(),
    ));
    // Non-V3 decoy, same /16 as nothing chosen — must never be selected.
    nl.relays
        .push(node("fp:l3-decoy", "203.0.113.99:9005", "relay", ""));

    let path = select_path_require_v3(&nl, 3, None).expect("L3 must select a 4-hop path");
    assert_eq!(path.hops.len(), 4);
    let fps: Vec<&str> = path.hops.iter().map(|h| h.fingerprint.as_str()).collect();
    assert!(!fps.contains(&cfp("fp:l3-decoy").as_str()));
    for hop in &path.hops {
        assert!(hop.is_v3_capable());
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Integration: authenticated consensus -> V3-capable RemoteNodes ->
// path selection -> (would feed) the V3 circuit builder. Uses the same
// nodelist_from_consensus-shaped RemoteNode a real DirectoryClient::fetch_nodes
// call would hand to select_path_require_v3 — proven end-to-end from real
// key material through to path selection in directory.rs's own
// c3_2_relay_publish_to_consensus_tests / this file's L3 test above; this
// test is the "path selection" segment specifically.
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn integration_authenticated_pool_to_eligible_v3_path() {
    let mut nl = empty_node_list();
    nl.guards.push(node(
        "fp:int-guard",
        "203.0.113.50:9001",
        "guard",
        &real_ek_hex(),
    ));
    nl.exits.push(node(
        "fp:int-exit",
        "198.51.100.50:9004",
        "exit",
        &real_ek_hex(),
    ));

    // Step 1: independent classification.
    let report = v3_eligibility_report(&nl);
    assert_eq!(report.eligible.len(), 2);
    assert!(report.excluded.is_empty());

    // Step 2: path selection consumes the same authenticated pool.
    let path = select_path_require_v3(&nl, 1, None).expect("select");
    assert_eq!(path.hops.len(), 2);
    assert_eq!(path.hops[0].fingerprint, cfp("fp:int-guard"));
    assert_eq!(path.hops[1].fingerprint, cfp("fp:int-exit"));
}

// ─────────────────────────────────────────────────────────────────────────────
// Items 11-16 + Step 10 (no-downgrade audit) + Step 11 (runtime trace
// evidence) — daemon.rs is bin-only; verified structurally.
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn item11_and_12_require_v3_circuit_dispatches_to_v3_builder_only() {
    let src = read_src("daemon.rs");
    // P3-6: the classical builders are gone; the per-circuit dispatch is
    // unconditionally the V3 builder. It now names the `_over` form, which
    // takes the Guard leg's transport (UDP or TLS) as a parameter — that is
    // a transport choice, not a protocol one: both arms run the same
    // telescoped V3 handshake through the same `GuardLink`, and there is
    // still no second builder to dispatch to.
    assert!(
        src.contains("build_one_circuit_v3_over(p.clone(), &mut r, needs_stun, tls_params).await;"),
        "the per-circuit builder must call build_one_circuit_v3 unconditionally"
    );
    assert!(
        !src.contains("build_one_circuit_tls") && !src.contains("async fn build_one_circuit("),
        "the classical circuit builders must be gone (P3-6)"
    );
}

#[test]
fn item13_v3_handshake_failure_cannot_downgrade() {
    let src = read_src("daemon.rs");
    // Inside build_one_circuit_v3 itself: a handshake Err returns
    // immediately — no fallback to a different builder from within it.
    //
    // Searches to the start of the next function (not a fixed byte count)
    // so this assertion stays correct as build_one_circuit_v3 grows —
    // e.g. Runtime-2's consensus-hash fail-closed fetch, which pushed the
    // target string past a previous fixed 3000-byte window. Same technique
    // item15 already uses below for select_path_require_v3.
    let boc_v3_start = src.find("pub async fn build_one_circuit_v3").unwrap();
    let boc_v3_end = src[boc_v3_start..]
        .find("\nasync fn disconnect_vpn")
        .map(|i| boc_v3_start + i)
        .unwrap_or(src.len());
    let boc_v3_body = &src[boc_v3_start..boc_v3_end];
    assert!(
        boc_v3_body.contains("return Err(format!(\"V3 handshake failed for hop"),
        "a per-hop V3 handshake failure must return Err directly, not fall through to \
         a different code path"
    );
    assert!(
        !boc_v3_body.contains("build_one_circuit_tls")
            && !boc_v3_body.contains("build_sphinx_packet"),
        "build_one_circuit_v3 must never itself call the TLS or Sphinx builders on failure"
    );
    // At the call site: any circuit index failing under require_v3 is a
    // hard `return Err`, not `continuing`.
    assert!(
        src.contains("return Err(format!(\"Circuit[{}] failed: {}\", idx, e));"),
        "any circuit failing must hard-fail the whole start_vpn call (V3-only, no \
         continue-with-fewer-circuits path)"
    );
}

#[test]
fn item14_circuit_rotation_preserves_require_v3_semantics() {
    let src = read_src("daemon.rs");
    // The rebuild carries the circuit's own transport across (so a TLS
    // circuit is not silently rebuilt as a UDP one), but the builder it
    // reaches is the same single V3 one.
    assert!(
        src.contains("crate::daemon::build_one_circuit_v3_over(")
            && src.contains("let rebuild_result = crate::daemon::build_one_circuit_v3_over("),
        "the health-monitor circuit-rebuild path must use the V3 builder"
    );
    // P3-6: the classical in-place rekey rotation task and session-key
    // rotation are removed entirely, not merely gated off.
    assert!(
        !src.contains("const ROTATE_SECS")
            && !src.contains("spawn_session_key_rotation")
            && !src.contains("rekey_circuit_sessions"),
        "the classical rotation/rekey tasks must be gone (P3-6)"
    );
}

#[test]
fn item15_require_v3_reuses_only_v3_consensus_guards_from_the_persisted_set() {
    // P0-5 (supersedes the original "never consult the guard set" rule,
    // written when GuardSetMember had no ml_kem_768 field). The persisted
    // set is now reused, but only through `v3_guard_set_from`, which keeps
    // members that are V3-capable guards in the current verified consensus
    // and re-binds their keys from it. Behaviour is unit-tested in
    // directory.rs `p0_4_p0_5_consensus_binding_tests`.
    let src = read_src("directory.rs");
    let fn_start = src.find("pub fn select_path_require_v3").unwrap();
    let fn_end = src[fn_start..]
        .find("\npub(crate) fn select_path_require_v3_with_guard_set")
        .map(|i| fn_start + i)
        .unwrap();
    let body = &src[fn_start..fn_end];
    assert!(body.contains("v3_guard_set_from(crate::guard::load_set(), &v3_guards, now_ts)"));
    assert!(body.contains("let v3_guards = v3_pool(&nodes.guards);"));
}

#[test]
fn item16_vanguard_selection_has_no_authenticated_capability_to_respect() {
    // Step 7 (C3-5/6/7): "apply the same authoritative capability rules to
    // Vanguard selection where required by the existing architecture." At
    // the time C3-5/6/7 was written, Vanguard selection (hs_vanguard.rs)
    // was sourced entirely from DHT NodeAd data
    // (`VanguardEntry::from_node_ads`), which structurally carried no
    // ml_kem_768 field, so there was no authenticated capability signal
    // for Vanguard selection to consult.
    //
    // The later DHT-V3-capability-advertisement task (see
    // docs/migration/DHT_V3_CAPABILITY_ADVERTISEMENT_AND_TESTNET_COMPLETION_REPORT.md)
    // explicitly superseded that boundary by adding an authenticated,
    // Ed25519-signature-covered `ml_kem_768` field to `NodeAd` itself —
    // that field's existence is now the intended, in-scope design, not a
    // violation of this file's original scope note. What this test still
    // guards is narrower and still true: `hs_vanguard.rs` was left
    // untouched by that later task and still does not consume the new
    // field, so Vanguard selection still has no capability signal to
    // respect today, even though one now exists on `NodeAd` for path
    // selection to use.
    let vanguard_src = read_src("hs_vanguard.rs");
    assert!(
        !vanguard_src.contains("ml_kem") && !vanguard_src.contains("RemoteNode"),
        "hs_vanguard.rs must have no ml_kem_768/RemoteNode reference — confirms Vanguard \
         selection still does not consume the (now-existing) NodeAd capability field"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Step 10 — no-downgrade audit: no path from require_v3=true to legacy
// circuit establishment. Grep the exact terms the task lists, restricted to
// the require_v3-gated regions this task added.
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn step10_no_downgrade_terms_absent_from_require_v3_dispatch_branch() {
    let src = read_src("daemon.rs");
    // P3-6: the per-circuit dispatch is unconditionally the V3 builder — there
    // is no classical `else` arm to downgrade into.
    let marker = "build_one_circuit_v3_over(p.clone(), &mut r, needs_stun, tls_params).await;";
    assert!(
        src.contains(marker),
        "per-circuit build must be unconditionally build_one_circuit_v3"
    );
    for forbidden in ["build_one_circuit_tls", "async fn build_one_circuit("] {
        assert!(
            !src.contains(forbidden),
            "the classical builder {forbidden} must be gone (P3-6)"
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Step 11 — runtime call graph evidence: every named link is a real,
// grep-verifiable source reference, not asserted from memory.
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn step11_runtime_call_graph_links_exist_in_source() {
    let config_src = read_src("config.rs");
    assert!(config_src.contains("pub require_v3: bool"));

    let daemon_src = read_src("daemon.rs");
    assert!(daemon_src.contains("crate::directory::select_path_require_v3"));
    assert!(daemon_src.contains("build_one_circuit_v3"));
    assert!(daemon_src.contains("crate::handshake_runtime::client_handshake_v3"));

    let directory_src = read_src("directory.rs");
    assert!(directory_src.contains("pub fn select_path_require_v3"));
    assert!(directory_src.contains("crate::path_selection::PathSelector::select_path"));

    let handshake_runtime_src = read_src("handshake_runtime.rs");
    assert!(handshake_runtime_src.contains("pub async fn client_handshake_v3"));
    assert!(
        handshake_runtime_src.contains("V3SessionKeys")
            || read_src("handshake_engine.rs").contains("pub struct V3SessionKeys")
    );
}

#[test]
fn p0_4_v3_capable_node_without_consensus_identity_is_excluded_with_reason() {
    let mut nl = empty_node_list();
    let mut n = node("fp:dht-only", "203.0.113.60:9001", "guard", &real_ek_hex());
    n.fingerprint.clear();
    n.x25519_pk.clear();
    nl.guards.push(n);
    let report = v3_eligibility_report(&nl);
    assert!(report.eligible.is_empty());
    assert_eq!(report.excluded[0].1, V3ExclusionReason::NoConsensusIdentity);
}
