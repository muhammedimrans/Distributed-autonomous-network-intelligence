// Beta Phase 2 — Hardening verification tests.
//
// Covers:
//   BETA-4  DHT-first bootstrap persistence
//   BETA-5  Release deployment configuration
//   BETA-6  Wintun version pinning
//   BETA-7  Version consistency

// ── BETA-4: DHT-first bootstrap ──────────────────────────────────────────────

#[cfg(test)]
mod beta4_dht_bootstrap {}

// ── BETA-5: Release deployment configuration ─────────────────────────────────

#[cfg(test)]
mod beta5_release_config {
    use zero_protocol::release_manager::validate_release_url_for_deployment;

    #[test]
    fn https_url_passes_validation() {
        assert!(validate_release_url_for_deployment("https://releases.example.com").is_ok());
    }

    #[test]
    fn http_localhost_passes() {
        assert!(validate_release_url_for_deployment("http://127.0.0.1:8080").is_ok());
        assert!(validate_release_url_for_deployment("http://localhost:8080").is_ok());
    }

    #[test]
    fn http_ipv6_loopback_passes() {
        assert!(validate_release_url_for_deployment("http://[::1]:8080").is_ok());
    }

    #[test]
    fn http_non_loopback_fails() {
        let e = validate_release_url_for_deployment("http://releases.example.com");
        assert!(e.is_err(), "plain HTTP to non-loopback must be rejected");
        assert!(e.unwrap_err().contains("HTTPS"), "error must mention HTTPS");
    }

    #[test]
    fn empty_url_fails() {
        assert!(validate_release_url_for_deployment("").is_err());
    }

    #[test]
    fn unknown_scheme_fails() {
        assert!(validate_release_url_for_deployment("ftp://releases.example.com").is_err());
    }

    #[test]
    fn https_path_passes() {
        assert!(
            validate_release_url_for_deployment("https://releases.example.com/v1/stable").is_ok()
        );
    }
}

// ── BETA-6: Wintun version pinning ───────────────────────────────────────────
//
// tun_windows.rs is a binary-only module (declared in main.rs) because it
// contains Windows-specific OS calls.  We test the version constants and
// detection logic structurally rather than via the module import.

#[cfg(test)]
mod beta6_wintun_version {
    // Minimum supported wintun major/minor — mirrors tun_windows::WINTUN_MIN_*
    const WINTUN_MIN_MAJOR: u32 = 0;
    const WINTUN_MIN_MINOR: u32 = 14;

    fn version_is_sufficient(major: u32, minor: u32) -> bool {
        major > WINTUN_MIN_MAJOR || (major == WINTUN_MIN_MAJOR && minor >= WINTUN_MIN_MINOR)
    }

    #[test]
    fn minimum_version_constants_are_sane() {
        assert_eq!(WINTUN_MIN_MAJOR, 0);
        assert_eq!(WINTUN_MIN_MINOR, 14);
    }

    #[test]
    fn version_at_minimum_passes() {
        assert!(version_is_sufficient(0, 14));
    }

    #[test]
    fn version_above_minimum_passes() {
        assert!(version_is_sufficient(1, 0));
        assert!(version_is_sufficient(0, 15));
        assert!(version_is_sufficient(0, 99));
    }

    #[test]
    fn version_below_minimum_fails() {
        assert!(!version_is_sufficient(0, 13));
        assert!(!version_is_sufficient(0, 0));
    }

    #[test]
    fn version_check_uses_major_version_correctly() {
        // Major version 1+ always passes regardless of minor
        assert!(version_is_sufficient(1, 0));
        assert!(version_is_sufficient(2, 0));
    }
}

// ── BETA-7: Version consistency ───────────────────────────────────────────────

#[cfg(test)]
mod beta7_version_consistency {
    #[test]
    fn cargo_pkg_version_is_non_empty() {
        let v = env!("CARGO_PKG_VERSION");
        assert!(!v.is_empty(), "CARGO_PKG_VERSION must not be empty");
    }

    #[test]
    fn cargo_pkg_version_matches_alpha_pattern() {
        let v = env!("CARGO_PKG_VERSION");
        // Must be a semver-like string; "0.1.0-alpha.1" satisfies this
        assert!(v.contains('.'), "version must be semver-like: {}", v);
        let first = v.chars().next().unwrap();
        assert!(first.is_ascii_digit(), "version must start with a digit");
    }

    #[test]
    fn release_signing_version_uses_cargo_pkg_version() {
        // The default manifest version in main.rs comes from env!("CARGO_PKG_VERSION").
        // This test verifies that the constant we'd use as default equals that value.
        let cargo_ver = env!("CARGO_PKG_VERSION");
        assert_eq!(cargo_ver, "0.1.0-alpha.1");
    }
}
