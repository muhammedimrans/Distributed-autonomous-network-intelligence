/// Deep unit test suite for Zero Protocol.
///
/// Covers: crypto (X25519, PQ ML-KEM-768, onion layers, hybrid KDF),
/// packet encoding/decoding, relay payload serialization, replay protection,
/// reputation scoring, directory path selection, config defaults, Sphinx
/// wire format, privacy policy enforcement, and STUN/DHT gating invariants.
#[cfg(test)]
mod crypto_tests {
    use crate::crypto::*;

    fn init() {}

    // P3-10: the X25519 session-derivation and classical onion-layer tests
    // are gone with the code they covered. V3's key schedule and onion
    // layers are vector-pinned in `src/v3/kdf.rs`, `src/v3/onion_fwd.rs`
    // and `src/v3/onion_bwd.rs` against `spec/vectors/`.

    // ── PQ ML-KEM-768 ─────────────────────────────────────────────────────────

    #[test]
    fn mlkem768_encap_decap_same_secret() {
        let kp = pq_generate_keypair();
        let (ct, ss_enc) = pq_encapsulate(&kp.ek).expect("encapsulate failed");
        let ss_dec = pq_decapsulate(&kp.dk[..], &ct).expect("decapsulate failed");
        assert_eq!(
            ss_enc, ss_dec,
            "ML-KEM-768: encapsulator and decapsulator must share same secret"
        );
    }

    #[test]
    fn mlkem768_different_keypairs_different_secrets() {
        let kp1 = pq_generate_keypair();
        let kp2 = pq_generate_keypair();
        let (ct1, ss1) = pq_encapsulate(&kp1.ek).unwrap();
        let (_ct2, ss2) = pq_encapsulate(&kp2.ek).unwrap();
        assert_ne!(
            ss1, ss2,
            "different keypairs must produce different secrets"
        );
        // Wrong dk should fail or produce wrong secret
        let wrong = pq_decapsulate(&kp2.dk[..], &ct1);
        // May return None or wrong bytes — either is safe; must not equal ss1
        if let Some(s) = wrong {
            assert_ne!(s, ss1);
        }
    }

    // ── Hybrid key derivation ─────────────────────────────────────────────────

    // P3-10: the hybrid-KDF and confirmation-MAC tests covered the
    // classical PQ handshake, deleted with the classical plane. The V3
    // handshake's transcript and auth_tag are covered in
    // `src/v3/handshake_engine.rs` / `src/v3/transcript.rs`.
}

// ── Packet encoding / decoding ──────────────────────────────────────────────

#[cfg(test)]
mod packet_tests {
    use crate::packet::*;

    // P3-10: `RelayPayload` and the classical outer `MSG_*` framing are
    // deleted. The V3 cell's own type byte and layout are vector-pinned in
    // `src/v3/wire_cell.rs` against `spec/vectors/`.
}

// ── Replay protection ───────────────────────────────────────────────────────

#[cfg(test)]
mod replay_tests {

    fn nonce(b: [u8; 24]) -> [u8; 24] {
        b
    }

    fn init() {}
}

// ── Reputation system ───────────────────────────────────────────────────────

#[cfg(test)]
mod reputation_tests {
    use crate::reputation::ReputationStore;

    fn store() -> ReputationStore {
        // Use load() but override path to /dev/null equivalent via fresh default
        ReputationStore::default()
    }

    #[test]
    fn unknown_node_has_initial_score() {
        let rep = store();
        assert_eq!(
            rep.score("192.168.1.1:9001"),
            crate::reputation::SCORE_INITIAL,
            "unknown node must start at SCORE_INITIAL"
        );
    }

    #[test]
    fn unknown_node_not_blacklisted() {
        let rep = store();
        assert!(!rep.is_blacklisted("10.0.0.1:9001"));
    }

    #[test]
    fn handshake_ok_increases_score() {
        let mut rep = store();
        let id = "10.0.0.1:9001";
        let before = rep.score(id);
        rep.record_handshake_ok(id);
        assert!(rep.score(id) > before, "handshake_ok must increase score");
    }

    #[test]
    fn circuit_failure_decreases_score() {
        let mut rep = store();
        let id = "10.0.0.2:9002";
        let before = rep.score(id);
        rep.record_circuit_failure(id);
        assert!(
            rep.score(id) < before,
            "circuit_failure must decrease score"
        );
    }

    #[test]
    fn timeout_decreases_score() {
        let mut rep = store();
        let id = "10.0.0.3:9003";
        let before = rep.score(id);
        rep.record_timeout(id);
        assert!(rep.score(id) < before, "timeout must decrease score");
    }

    #[test]
    fn many_failures_trigger_blacklist() {
        let mut rep = store();
        let id = "10.0.0.4:9004";
        // Apply enough circuit failures to drive score below blacklist threshold (10.0)
        for _ in 0..6 {
            rep.record_circuit_failure(id);
        }
        assert!(
            rep.is_blacklisted(id),
            "node with score < 10.0 must be blacklisted"
        );
    }

    #[test]
    fn score_clamped_to_100_max() {
        let mut rep = store();
        let id = "10.0.0.6:9006";
        // Record many successful handshakes — score must not exceed 100
        for _ in 0..100 {
            rep.record_handshake_ok(id);
        }
        assert!(
            rep.score(id) <= 100.0,
            "score must never exceed SCORE_MAX=100"
        );
    }

    #[test]
    fn score_clamped_to_0_min() {
        let mut rep = store();
        let id = "10.0.0.7:9007";
        for _ in 0..100 {
            rep.record_circuit_failure(id);
        }
        assert!(
            rep.score(id) >= 0.0,
            "score must never go below SCORE_MIN=0"
        );
    }

    #[test]
    fn decay_moves_score_toward_50() {
        let mut rep = store();
        let id = "10.0.0.8:9008";
        // Drive score high with handshakes
        for _ in 0..40 {
            rep.record_handshake_ok(id);
        }
        let high = rep.score(id);
        rep.decay_all();
        let after_decay = rep.score(id);
        assert!(after_decay < high, "decay must move high score toward 50");

        // Drive score low with failures
        let mut rep2 = store();
        rep2.record_circuit_failure(id);
        rep2.record_circuit_failure(id);
        let low = rep2.score(id);
        rep2.decay_all();
        let after_decay2 = rep2.score(id);
        assert!(after_decay2 > low, "decay must move low score toward 50");
    }
}

// ── Directory path selection ────────────────────────────────────────────────

#[cfg(test)]
mod directory_tests {

    use crate::directory::NodeList;
    use crate::directory::RemoteNode;
    fn node(addr: &str, kind: &str) -> RemoteNode {
        RemoteNode {
            public_key: "a".repeat(64),
            address: addr.to_string(),
            node_type: kind.to_string(),
            bandwidth: 100,
            uptime: 1.0,
            weight: 100,
            online: true,
            ed25519_pk: String::new(),
            ml_dsa65_pk: String::new(),
            x25519_pk: String::new(),
            ml_kem_768: String::new(),
            // Empty fingerprint/family never trigger a diversity match —
            // existing tests below don't exercise that axis.
            fingerprint: String::new(),
            family: Vec::new(),
            stake: crate::descriptor::Stake::default(),
            revoked: false,
            network_attribution: None,
        }
    }

    /// Like `node()` but with an explicit fingerprint/family for the new
    /// §4.1 diversity tests — the two axes `node()` deliberately leaves inert.
    fn node_with_identity(
        addr: &str,
        kind: &str,
        fingerprint: &str,
        family: &[&str],
    ) -> RemoteNode {
        let mut n = node(addr, kind);
        n.fingerprint = fingerprint.to_string();
        n.family = family.iter().map(|s| s.to_string()).collect();
        n
    }

    /// Like `node_with_identity` but also sets `network_attribution` — for
    /// F-045 clauses (a)/(b)'s guard/exit-positional country and AS tests.
    fn node_with_na(
        addr: &str,
        kind: &str,
        fingerprint: &str,
        as_number: u32,
        provider: &str,
        country: &str,
    ) -> RemoteNode {
        let mut n = node_with_identity(addr, kind, fingerprint, &[]);
        n.network_attribution = Some(crate::directory::NetworkAttribution {
            as_number,
            provider: provider.to_string(),
            country: country.to_string(),
        });
        n
    }

    // `select_path()` for level >= 2 consults `crate::guard::load_set()`,
    // a real file at $HOME/.zero/guard_set.json — guard.rs's own tests use
    // this identical HOME_MUTEX + tempdir pattern for the same reason: a
    // guard set persisted by an earlier test (or a prior real run) would
    // silently override the `NodeList` a test constructs here, defeating
    // exactly the diversity invariant being tested. Only needed by tests
    // whose assertion depends on *which* guard was actually used.
    static HOME_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Runs `f` with `HOME` pointed at a fresh, empty temp directory, so
    /// `select_path()`'s guard-set persistence starts from nothing and is
    /// built strictly from the `NodeList` `f` constructs.
    fn with_isolated_guard_state<T>(f: impl FnOnce() -> T) -> T {
        let _guard = HOME_MUTEX.lock().unwrap();
        let tmpdir = tempfile::tempdir().unwrap();
        let prior_home = std::env::var("HOME").ok();
        std::env::set_var("HOME", tmpdir.path());
        let result = f();
        match prior_home {
            Some(h) => std::env::set_var("HOME", h),
            None => std::env::remove_var("HOME"),
        }
        result
    }

    fn full_nodelist() -> NodeList {
        NodeList {
            // Distinct /16 per node (F-034/Phase 3 Part 1 subnet-diversity
            // check) — same-/16 nodes used to be fine to combine into one
            // path; that's exactly what this phase makes fail closed.
            guards: vec![node("1.0.0.1:9001", "guard")],
            relays: vec![node("2.0.0.2:9002", "relay")],
            mix_nodes: vec![node("3.0.0.3:9003", "mix"), node("4.0.0.4:9004", "mix")],
            exits: vec![node("5.0.0.5:9005", "exit")],
            online_nodes: 5,
            total_nodes: 5,
        }
    }

    // ── §4.1 diversity (F-034 / Phase 3 Part 1) ─────────────────────────

    // ── F-045 clauses (a)/(b): guard/exit-positional country and AS ─────
    //
    // Architecture §4.1's trailing sentence: "guard and exit MUST NOT be
    // in the same country ... and MUST NOT be in the same AS as each
    // other or as the client's own AS where the client can determine
    // it." Clause (b) (guard/exit same-AS-as-each-other) is claimed to
    // already be covered by the general same-AS rule (rule 4) landed in
    // violates_diversity; clause (a) (guard/exit same-country) is NOT
    // general — it applies only to the guard/exit roles specifically,
    // and is implemented as its own positional check in select_path().
    // Clause (c) (client's own AS) is F-046, out of scope here.

    // ── §4.2 bandwidth weighting (F-034 / Phase 3 Part 1) ───────────────

    #[test]
    fn bandwidth_factor_scales_and_caps() {
        use crate::path_selection::SublinearWeightCalculator as W;
        assert_eq!(
            W::bandwidth_factor(0),
            0.05,
            "zero measured bandwidth floors at 0.05, isn't zeroed out"
        );
        assert!(
            (W::bandwidth_factor(500) - 0.5).abs() < 1e-9,
            "500/1000 ceiling = 0.5"
        );
        assert_eq!(
            W::bandwidth_factor(1000),
            1.0,
            "at the ceiling, factor is 1.0"
        );
        assert_eq!(
            W::bandwidth_factor(5_000),
            1.0,
            "above the ceiling, factor caps at 1.0, doesn't exceed it"
        );
    }

    #[test]
    fn rep_filter_bandwidth_differentiates_weight_without_rep_store() {
        use crate::path_selection::SublinearWeightCalculator as W;
        let low = RemoteNode {
            bandwidth: 0,
            ..node("1.0.0.1:9001", "guard")
        };
        let high = RemoteNode {
            bandwidth: 1000,
            ..node("2.0.0.2:9002", "guard")
        };
        let low_weight = W::calculate_weight(&low, None);
        let high_weight = W::calculate_weight(&high, None);
        assert!(
            low_weight < high_weight,
            "higher measured bandwidth must yield higher weight even with no rep store: {} vs {}",
            low_weight,
            high_weight
        );
    }
}

// ── Config defaults ─────────────────────────────────────────────────────────

#[cfg(test)]
mod config_tests {
    use crate::config::ZeroConfig;

    #[test]
    fn default_config_level_is_3() {
        let cfg = ZeroConfig::default();
        assert_eq!(
            cfg.default_level, 3,
            "default privacy level must be L3 (selective mix)"
        );
    }

    #[test]
    fn default_kill_switch_enabled() {
        let cfg = ZeroConfig::default();
        assert!(cfg.kill_switch, "kill switch must be on by default");
    }

    #[test]
    fn default_doh_servers_nonempty() {
        let cfg = ZeroConfig::default();
        assert!(
            !cfg.doh_servers.is_empty(),
            "DoH server list must not be empty"
        );
    }

    #[test]
    fn default_doh_servers_are_valid_urls() {
        let cfg = ZeroConfig::default();
        for url in &cfg.doh_servers {
            assert!(
                url.starts_with("https://"),
                "DoH server {} must use HTTPS",
                url
            );
        }
    }
}

// ── Privacy level — deep policy invariants ──────────────────────────────────

#[cfg(test)]
mod privacy_invariants {
    use crate::privacy::PrivacyLevel;
    use std::time::Duration;

    #[test]
    fn higher_level_never_less_delay_than_lower() {
        let levels = [
            PrivacyLevel::L1Direct,
            PrivacyLevel::L2MultiHop,
            PrivacyLevel::L3SelectiveMix,
        ];
        for window in levels.windows(2) {
            let (lo, hi) = (window[0], window[1]);
            assert!(
                hi.max_mix_delay() >= lo.max_mix_delay(),
                "L{} max_mix_delay must be >= L{}",
                hi as u8,
                lo as u8
            );
        }
    }

    #[test]
    fn mix_batch_min_is_always_one() {
        for lvl in [
            PrivacyLevel::L1Direct,
            PrivacyLevel::L2MultiHop,
            PrivacyLevel::L3SelectiveMix,
        ] {
            assert_eq!(lvl.mix_batch_min(), 1);
        }
    }

    /// C3-1: level 4 (formerly `L4FullMix`) is no longer selectable through
    /// any parsing path — see `docs/migration/L4_RETIREMENT_DEPENDENCY_AUDIT.md`.
    #[test]
    fn l4_cannot_be_selected() {
        assert_eq!(PrivacyLevel::from_u8(4), None);
        assert_eq!(PrivacyLevel::parse_level("4"), None);
        assert_eq!(PrivacyLevel::parse_level("l4"), None);
        assert_eq!(PrivacyLevel::parse_level("full"), None);
    }
}

// ── STUN module (pure-logic tests, no network) ──────────────────────────────

#[cfg(test)]
mod stun_tests {}
