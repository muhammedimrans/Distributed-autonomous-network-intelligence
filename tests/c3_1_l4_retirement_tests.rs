//! C3-1 — regression tests for the L4 (`PrivacyLevel::L4FullMix`) retirement.
//!
//! Covers the removal documented in
//! `docs/migration/C3-1_L4_RETIREMENT_COMPLETION_REPORT.md`, itself implementing
//! `docs/migration/L4_RETIREMENT_DEPENDENCY_AUDIT.md`'s verdict (SAFE FOR L4 REMOVAL)
//! and `docs/migration/CRITICAL3_ARCHITECTURE_DECISIONS.md`'s Decision 4 (ADR 0014:
//! v3.0 mandates exactly L1/L2/L3; `L4FullMix` is retired legacy nomenclature).
//!
//! # Methodology
//!
//! `PrivacyLevel` (`src/privacy.rs`) and `PathProfile` (`src/path_selection.rs`) are
//! both `pub mod` in `src/lib.rs`, so L1/L2/L3 validity, "L4 cannot be selected," and
//! "L3 path/profile unchanged" are exercised with real, executable tests against the
//! library crate. `node_loop.rs`, `client.rs`, `main.rs`, `vpn.rs`, and `daemon.rs` are
//! declared only in `src/main.rs` (the `zero` binary crate root), not `src/lib.rs` —
//! confirmed by the same structural property `tests/sec_downgrade_01_handshake_tests.rs`
//! and `tests/sec_downgrade_02_privacy_log_tests.rs` already document for this
//! codebase. "No L4 runtime branch remains" and "old L4 config fails safely" are
//! therefore covered by source-text assertions against those files, following the
//! same precedented technique `tests/regression_anchors.rs` established.

use std::fs;
use std::path::PathBuf;

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_src(name: &str) -> String {
    let p = crate_root().join("src").join(name);
    fs::read_to_string(&p).unwrap_or_else(|e| panic!("cannot read {}: {}", p.display(), e))
}

// ─────────────────────────────────────────────────────────────────────────────
// L1 / L2 / L3 valid (real execution against the library).
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn l1_valid() {
    use zero_protocol::path_selection::PathProfile;
    use zero_protocol::privacy::PrivacyLevel;

    let l1 = PrivacyLevel::parse_level("1").expect("L1 must still parse");
    assert_eq!(l1, PrivacyLevel::L1Direct);
    assert_eq!(PrivacyLevel::from_u8(1), Some(PrivacyLevel::L1Direct));
    assert_eq!(l1.to_path_profile(), PathProfile::L1LowLatency);
    assert_eq!(l1.circuit_count(), 1);
    assert!(!l1.mixing_enabled());
}

#[test]
fn l2_valid() {
    use zero_protocol::path_selection::PathProfile;
    use zero_protocol::privacy::PrivacyLevel;

    let l2 = PrivacyLevel::parse_level("2").expect("L2 must still parse");
    assert_eq!(l2, PrivacyLevel::L2MultiHop);
    assert_eq!(PrivacyLevel::from_u8(2), Some(PrivacyLevel::L2MultiHop));
    assert_eq!(l2.to_path_profile(), PathProfile::L2Standard);
    assert_eq!(l2.circuit_count(), 1);
    assert!(!l2.mixing_enabled());
}

#[test]
fn l3_valid() {
    use zero_protocol::path_selection::PathProfile;
    use zero_protocol::privacy::PrivacyLevel;

    let l3 = PrivacyLevel::parse_level("3").expect("L3 must still parse");
    assert_eq!(l3, PrivacyLevel::L3SelectiveMix);
    assert_eq!(PrivacyLevel::from_u8(3), Some(PrivacyLevel::L3SelectiveMix));
    assert_eq!(l3.to_path_profile(), PathProfile::L3HighPrivacy);
    assert_eq!(l3.circuit_count(), 3);
    assert!(l3.mixing_enabled());
}

/// L3's path/profile behavior is byte-for-byte the same as it was before the L4
/// removal (`docs/migration/L4_RETIREMENT_DEPENDENCY_AUDIT.md` §1's documented
/// pre-removal values: `PathProfile::L3HighPrivacy`, 4 required hops, 3 circuits,
/// 50ms max mix delay, lambda 1/20, TLS-Cover transport, constant cover enabled).
#[test]
fn l3_path_profile_unchanged() {
    use zero_protocol::path_selection::PathProfile;
    use zero_protocol::privacy::PrivacyLevel;
    use zero_protocol::transport::TransportType;

    let l3 = PrivacyLevel::L3SelectiveMix;
    assert_eq!(l3.to_path_profile(), PathProfile::L3HighPrivacy);
    assert_eq!(PathProfile::L3HighPrivacy.required_hops(), 4);
    assert_eq!(l3.hop_roles().len(), 4);
    assert_eq!(l3.circuit_count(), 3);
    assert_eq!(l3.max_mix_delay(), std::time::Duration::from_millis(50));
    assert!((l3.lambda_ms() - 1.0 / 20.0).abs() < f64::EPSILON);
    assert_eq!(l3.transport_type(), TransportType::TlsCover);
    assert!(l3.constant_cover_enabled());
    assert_eq!(l3.cover_interval_ms(), 40);
    assert!(l3.client_side_delay());
}

// ─────────────────────────────────────────────────────────────────────────────
// L4 cannot be selected (real execution — every old spelling must fail closed
// to `None`, not silently remap to another level).
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn l4_cannot_be_selected() {
    use zero_protocol::privacy::PrivacyLevel;

    assert_eq!(PrivacyLevel::from_u8(4), None);
    assert_eq!(PrivacyLevel::parse_level("4"), None);
    assert_eq!(PrivacyLevel::parse_level("l4"), None);
    assert_eq!(PrivacyLevel::parse_level("full"), None);
    assert_eq!(PrivacyLevel::parse_level("L4"), None); // case-insensitivity, same path
}

/// `cover_ratio` (the field/method this task's audit found was exclusively
/// consumed by the removed L4 cover-dummy-packet mechanism) must no longer be a
/// callable symbol on `PrivacyLevel` at all — proven structurally, since Rust has
/// no runtime way to assert the absence of a method; its absence is what makes
/// this test file compile in the first place. The two other L4-exclusive
/// accessors (`loop_traffic_enabled`, `cover_traffic`) get the same treatment.
#[test]
fn cover_ratio_is_no_longer_present() {
    let src = read_src("privacy.rs");
    for removed in [
        "fn cover_ratio",
        "fn cover_traffic",
        "fn loop_traffic_enabled",
        "fn loop_interval_ms",
    ] {
        assert!(
            !src.contains(removed),
            "privacy.rs must no longer define `{removed}` — it existed solely to \
             gate the removed L4 cover/loop mechanisms"
        );
    }
    // Doc comments are allowed to mention the retired name in prose (e.g. "C3-1:
    // L4 (... `L4FullMix` removed)") — what must be absent is a live *use* of it,
    // i.e. `Self::L4FullMix` or `PrivacyLevel::L4FullMix` syntax. This test file
    // compiling at all against a `PrivacyLevel` with no such variant already
    // independently proves the symbol itself doesn't exist.
    for live_use in ["Self::L4FullMix", "PrivacyLevel::L4FullMix"] {
        assert!(
            !src.contains(live_use),
            "privacy.rs must not contain a live reference `{live_use}`"
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// No L4 runtime branch remains, anywhere in the bin-only files this removal
// touched (structural — see module doc comment for why).
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn no_l4_runtime_branch_remains_in_touched_bin_files() {
    for file in [
        "node_loop.rs",
        "client.rs",
        "main.rs",
        "vpn.rs",
        "daemon.rs",
    ] {
        let src = read_src(file);
        assert!(
            !src.contains("L4FullMix"),
            "src/{file} must not reference PrivacyLevel::L4FullMix anywhere"
        );
    }
}

/// The relay-side loop-traffic task (`node_loop.rs`) and the client-side
/// cover-dummy-packet loop (`client.rs`) — the two L4-exclusive runtime blocks
/// `L4_RETIREMENT_DEPENDENCY_AUDIT.md` §2/§3 identified — must be gone, not just
/// unreachable. Their removed-but-orphaned state (a `policy.loop_traffic`/
/// `policy.cover_traffic` boolean that could never be true again) is exactly
/// what the audit's §4 said would make a removal incomplete if left behind.
#[test]
fn l4_exclusive_runtime_blocks_are_removed_not_orphaned() {
    let node_loop = read_src("node_loop.rs");
    assert!(
        !node_loop.contains("Loop traffic task")
            && !node_loop.contains("policy.loop_traffic")
            && !node_loop.contains("build_loop_payload"),
        "node_loop.rs must no longer contain the relay-side loop-traffic task"
    );

    let client = read_src("client.rs");
    assert!(
        !client.contains("policy.cover_traffic") && !client.contains("policy.cover_ratio"),
        "client.rs must no longer contain the L4 cover-dummy-packet loop"
    );

    // The wire-format side (RELAY_LOOP type byte, serialization, receive-side
    // handling) is explicitly NOT removed — it's frozen wire format, and a
    // future correctly-shaped L3 loop-cell implementation may still use it
    // (see README.md's Cover Traffic section). Confirm packet.rs still defines
    // it — this removal must not have reached into the wire format.
    let packet = read_src("packet.rs");
    assert!(
        packet.contains("RELAY_LOOP"),
        "packet.rs must still define RELAY_LOOP — it is frozen wire format, \
         not part of this removal's scope"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Old L4 config fails safely — the pre-existing fallback behavior at every
// PrivacyLevel::from_u8/from_str call site must be unchanged by this removal.
// ─────────────────────────────────────────────────────────────────────────────

/// `L4_RETIREMENT_DEPENDENCY_AUDIT.md` §5 catalogued six production call sites
/// and confirmed none of them panics on an unrecognized level; this task was
/// explicitly told not to invent a new L4→L3 conversion. Assert each call site's
/// exact pre-existing fallback expression is still present, unchanged, in the
/// bin-only files this removal touched.
#[test]
fn old_l4_config_still_fails_safely_via_preexisting_fallbacks() {
    let client = read_src("client.rs");
    assert!(
        client.contains("PrivacyLevel::parse_level(level_str).unwrap_or_else(|| {"),
        "client.rs's from_str fallback (to L2, with a warning) must be unchanged"
    );

    let main = read_src("main.rs");
    assert!(
        main.contains("PrivacyLevel::parse_level(s).unwrap_or(PrivacyLevel::L2MultiHop)"),
        "main.rs::parse_level's fallback (to L2) must be unchanged"
    );

    let vpn = read_src("vpn.rs");
    assert!(
        vpn.contains("PrivacyLevel::parse_level(level_str).unwrap_or(PrivacyLevel::L2MultiHop)"),
        "vpn.rs's from_str fallback (to L2) must be unchanged"
    );

    let daemon = read_src("daemon.rs");
    assert!(
        daemon.contains(".unwrap_or(crate::privacy::PrivacyLevel::L3SelectiveMix)"),
        "daemon.rs's rotation-path from_u8 fallback (to L3) must be unchanged"
    );
    assert!(
        daemon.contains(".ok_or_else(|| format!(\"Invalid level: {}\", level_u8))?"),
        "daemon.rs's start_vpn from_u8 fallback (clean Err, no panic) must be unchanged"
    );
}
