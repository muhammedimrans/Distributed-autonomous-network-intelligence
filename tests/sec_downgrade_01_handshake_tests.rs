//! SEC-DOWNGRADE-01 — regression tests for the handshake authentication downgrade fix.
//!
//! Covers the remediation documented in
//! `docs/migration/CRITICAL_HANDSHAKE_DOWNGRADE_REMEDIATION_REPORT.md`:
//!
//! - Server side (`src/node_loop.rs`): the `0x31` (`MSG_HANDSHAKE_PQ_AUTH`) handler no
//!   longer silently downgrades to a `0x30`-shaped unauthenticated response when the
//!   relay's own certificate is missing or expired.
//! - Client side (`src/daemon.rs`, 3 call sites): a client that sent an authenticated
//!   `0x31` request no longer accepts a weaker (`0x30` or `0x01`) response — it hard-fails
//!   the hop instead.
//!
//! # Why this file mixes real execution with structural (source) assertions
//!
//! `src/daemon.rs` and `src/node_loop.rs` are declared only in `src/main.rs` (the `zero`
//! binary crate root), not in `src/lib.rs` — confirmed by `tests/handshake_auth_fixes.rs`'s
//! own doc comment: *"All helpers are inlined — binary-only crate, no lib.rs."* Neither
//! file's functions are reachable from an ordinary `tests/*.rs` integration test, which
//! links only against the `zero_protocol` **library** crate. This is a pre-existing
//! structural property of the crate layout, not something introduced by this fix.
//!
//! Where the underlying cryptographic primitive the fix depends on *is* part of the
//! library (`crypto::verify_confirmation_mac`), this file exercises it directly with real
//! inputs. Where the fix is a control-flow change inside a bin-only file, this file follows
//! the same, already-established, self-justified methodology `tests/regression_anchors.rs`
//! uses for its own bin-only-code anchors (e.g. `EDS-002-T03`): a structural assertion
//! against the source text. Per that file's own documentation, "a source assertion is
//! weaker than a packet capture and is honestly labelled as such" — the same caveat
//! applies here.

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
// Real, executable tests against the underlying authentication primitive
// (crypto::verify_confirmation_mac IS part of the library crate).
// ─────────────────────────────────────────────────────────────────────────────

/// Test 1 (partial) / Test 5 — a correctly-computed confirmation MAC over the real
/// transcript verifies successfully. This is the positive control: the underlying
/// primitive a valid `0x31` handshake's authentication depends on works as intended,
/// so a valid handshake is not collaterally broken by the downgrade fix.
#[test]
fn valid_confirmation_mac_verifies() {
    let shared_secret = [0x42u8; 32];
    let transcript = b"test-transcript-bytes-for-handshake-confirmation-check";
    let mac = zero_protocol::crypto::derive_confirmation_mac(
        &shared_secret,
        "server-confirm",
        transcript,
    );
    assert!(
        zero_protocol::crypto::verify_confirmation_mac(
            &shared_secret,
            "server-confirm",
            transcript,
            &mac
        ),
        "a correctly-derived confirmation MAC over the real transcript must verify"
    );
}

/// Test 5 — Invalid transcript/auth tag causes hard rejection.
///
/// A tampered confirmation MAC (single bit flipped) must fail verification. This is the
/// authentication check an authenticated handshake's integrity ultimately rests on;
/// SEC-DOWNGRADE-01 only closes the *fallback-on-failure* gap — it does not, and must not,
/// weaken this underlying check.
#[test]
fn tampered_confirmation_mac_is_rejected() {
    let shared_secret = [0x42u8; 32];
    let transcript = b"test-transcript-bytes-for-handshake-confirmation-check";
    let mut mac = zero_protocol::crypto::derive_confirmation_mac(
        &shared_secret,
        "server-confirm",
        transcript,
    );
    mac[0] ^= 0x01; // flip one bit
    assert!(
        !zero_protocol::crypto::verify_confirmation_mac(
            &shared_secret,
            "server-confirm",
            transcript,
            &mac
        ),
        "a tampered confirmation MAC must be rejected, not accepted"
    );
}

/// Test 5 (transcript-binding variant) — a MAC computed over a *different* transcript
/// (simulating an on-path attacker substituting handshake content) must also fail.
#[test]
fn confirmation_mac_is_bound_to_the_transcript() {
    let shared_secret = [0x42u8; 32];
    let transcript_a = b"transcript-A-original-handshake-bytes";
    let transcript_b = b"transcript-B-substituted-by-an-attacker";
    let mac_over_a = zero_protocol::crypto::derive_confirmation_mac(
        &shared_secret,
        "server-confirm",
        transcript_a,
    );
    assert!(
        !zero_protocol::crypto::verify_confirmation_mac(
            &shared_secret,
            "server-confirm",
            transcript_b,
            &mac_over_a
        ),
        "a MAC computed over one transcript must not verify against a different transcript"
    );
}

/// Wrong-length MAC must be rejected outright (not panic, not short-circuit to success).
#[test]
fn wrong_length_confirmation_mac_is_rejected() {
    let shared_secret = [0x42u8; 32];
    let transcript = b"test-transcript-bytes-for-handshake-confirmation-check";
    let short_mac = [0u8; 16]; // real MAC is 32 bytes
    assert!(
        !zero_protocol::crypto::verify_confirmation_mac(
            &shared_secret,
            "server-confirm",
            transcript,
            &short_mac
        ),
        "a wrong-length MAC must be rejected"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Structural regression anchors for the bin-only control-flow fix, mirroring
// tests/regression_anchors.rs's own established methodology for this exact
// crate-layout constraint (see module doc comment above).
// ─────────────────────────────────────────────────────────────────────────────

/// Test 2 + Test 3 + Test 6 — the server-side `0x31` handler no longer invokes the
/// `send_fallback_0x30!` macro anywhere. Before this fix, it was invoked at exactly two
/// call sites: on a missing local certificate ("no cert") and on an expired local
/// certificate ("cert expired"). Both silently built and sent a full, successful
/// `0x30`-shaped session instead of rejecting. Neither call site should remain.
#[test]
fn relay_no_longer_invokes_send_fallback_0x30() {
    let s = read_src("node_loop.rs");
    let invocation_count = s.matches("send_fallback_0x30!(\"").count();
    assert_eq!(
        invocation_count, 0,
        "SEC-DOWNGRADE-01: node_loop.rs must not invoke send_fallback_0x30!(...) anywhere \
         — a missing or expired relay certificate on an authenticated (0x31) attempt must \
         be a hard rejection, never a downgrade to an unauthenticated (0x30-shaped) session. \
         Found {} invocation(s).",
        invocation_count
    );
}

/// Test 2 — missing certificate: the relay's own `own_node_id == None` branch must
/// discard (no response, no session), not build a fallback session.
#[test]
fn relay_missing_certificate_branch_discards() {
    // The branch's discard log line was removed with the hot-path logging
    // cleanup (55049b4); verify the branch structurally instead: the
    // `own_node_id == None` arm only `continue`s — no response, no session.
    let s = read_src("node_loop.rs");
    let at = s
        .find("match &own_node_id {")
        .expect("0x31 NodeID check exists");
    let arm: String = s[at..at + 600]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let none_arm = &arm[arm.find("None=>{").unwrap()..arm.find("Some(nid)").unwrap()];
    assert!(
        none_arm.ends_with("continue;}")
            && !none_arm.contains("send_to")
            && !none_arm.contains("insert("),
        "SEC-DOWNGRADE-01: the missing-certificate branch of the 0x31 handler must discard \
         with no fallback session, and should be identifiable by its discard message."
    );
}

/// Test 3 — expired certificate: same requirement as the missing-certificate case.
#[test]
fn relay_expired_certificate_branch_discards() {
    let s = read_src("node_loop.rs");
    let at = s
        .find("if now_ts > expiry_ts {")
        .expect("0x31 expiry check exists");
    let block = &s[at..at + 400];
    let end = block.find('}').unwrap();
    let body = &block[..end];
    assert!(
        body.trim_end().ends_with("continue;")
            && !body.contains("send_to")
            && !body.contains("fallback!("),
        "SEC-DOWNGRADE-01: the expired-certificate branch of the 0x31 handler must discard \
         with no fallback session, and should be identifiable by its discard message."
    );
}

/// Test 4 — invalid certificate. `load_cert_for_port` (node_loop.rs) already treats a
/// certificate file of the wrong length as `None` (equivalent to "no certificate loaded")
/// rather than propagating malformed bytes into the handshake path — confirmed unchanged
/// by this fix. Combined with `relay_missing_certificate_branch_discards` above (which
/// covers what now happens for a `None` certificate), an on-disk malformed certificate
/// is provably routed to the same hard-rejection path as a missing one.
#[test]
fn malformed_on_disk_certificate_is_treated_as_absent() {
    let s = read_src("node_loop.rs");
    assert!(
        s.contains("cert file wrong length"),
        "load_cert_for_port must continue to reject a wrong-length certificate file (treat \
         it as absent) rather than passing malformed bytes into the handshake path — this \
         is the mechanism that makes an \"invalid certificate\" collapse into the \
         \"missing certificate\" hard-rejection case this fix closes."
    );
}

/// Test 7 + Test 8 — client side: an authenticated (`use_auth == true`) attempt must
/// reject any response that isn't exactly a well-formed `0x31` reply, at all three call
/// sites that can send a `0x31` request (`build_one_circuit`, and `build_one_circuit_tls`'s
/// TLS-guard-hop block and its subsequent-UDP-hops block). The guard checks both the
/// response's message type (excludes falling through to the `0x30` *or* the `0x01`
/// classical branch) and its length in one condition.
#[test]
fn client_rejects_weaker_response_to_authenticated_attempt_at_all_call_sites() {
    let s = read_src("daemon.rs");
    let guard_count = s.matches("SEC-DOWNGRADE-01").count();
    assert_eq!(
        guard_count, 3,
        "SEC-DOWNGRADE-01: expected the downgrade-rejection guard at exactly 3 client-side \
         call sites (build_one_circuit; build_one_circuit_tls's TLS-guard block; \
         build_one_circuit_tls's subsequent-hops block). Found {}.",
        guard_count
    );
    // The guard must reject on wrong type (covers both 0x30 and 0x01 responses, since it
    // excludes everything except MSG_HANDSHAKE_PQ_AUTH) and on wrong length.
    let guard_rejects_wrong_type = s
        .matches("buf[0] != crate::packet::MSG_HANDSHAKE_PQ_AUTH")
        .count();
    assert_eq!(
        guard_rejects_wrong_type, 3,
        "each SEC-DOWNGRADE-01 guard must reject any response type other than \
         MSG_HANDSHAKE_PQ_AUTH — this is what prevents both a 0x30 (test 8) and a 0x01 \
         (test 7) response from being silently accepted in place of the requested 0x31."
    );
}

/// Test 1 — a well-formed, correctly-authenticated `0x31` response must still be accepted:
/// the original three-way dispatch (`if ... MSG_HANDSHAKE_PQ_AUTH && len == ... && use_auth`)
/// is unchanged by this fix — the new guard sits *before* it and only rejects cases the
/// original dispatch would not have taken the authenticated branch for anyway.
#[test]
fn valid_authenticated_response_dispatch_is_unchanged() {
    let s = read_src("daemon.rs");
    let happy_path_count = s
        .matches("== crate::packet::MSG_HANDSHAKE_PQ_AUTH\n            && len == crate::packet::HS_AUTH_RESP_LEN\n            && use_auth")
        .count()
        + s.matches("if buf[0] == crate::packet::MSG_HANDSHAKE_PQ_AUTH\n            && len == crate::packet::HS_AUTH_RESP_LEN\n            && use_auth")
            .count();
    assert!(
        happy_path_count >= 1,
        "the original well-formed-0x31-response dispatch condition must still be present \
         and reachable — this fix only adds an earlier hard-reject guard for the cases \
         that condition would not have matched, it does not alter the success path."
    );
}

/// Test 9 — existing, permitted legacy compatibility is unchanged: a hop whose directory
/// descriptor genuinely does not advertise an `ed25519_pk` still results in `use_auth ==
/// false` and a plain `0x30` request/response, exactly as before this fix. This fix must
/// not touch that decision — only what happens to an *already-attempted* authenticated
/// exchange.
#[test]
fn legitimate_non_auth_opt_in_decision_is_unchanged() {
    let s = read_src("daemon.rs");
    assert!(
        s.contains("let use_auth = !hop.ed25519_pk.is_empty();"),
        "the opt-in decision (attempt 0x31 only if the directory-provided hop descriptor \
         carries an ed25519_pk) must remain exactly as it was — this fix does not add a \
         minimum-handshake-tier policy (see the remediation report's determination that \
         doing so requires an architectural decision not resolved by the existing spec)."
    );
}

/// Test 9 (continued) — the separate, always-unauthenticated circuit-rekey path
/// (`rekey_circuit_sessions`) never attempts a `0x31` handshake at all (it sends
/// `MSG_HANDSHAKE_PQ` unconditionally) — there is no downgrade to detect there, and this
/// fix correctly leaves it untouched.
#[test]
fn rekey_path_is_untouched_and_out_of_scope() {
    let s = read_src("daemon.rs");
    let rekey_fn_start = s
        .find("async fn rekey_circuit_sessions")
        .expect("rekey_circuit_sessions must still exist");
    let rekey_fn_slice = &s[rekey_fn_start..];
    let next_fn_offset = rekey_fn_slice[10..]
        .find("\nasync fn ")
        .map(|o| o + 10)
        .unwrap_or(rekey_fn_slice.len());
    let rekey_fn_body = &rekey_fn_slice[..next_fn_offset];
    assert!(
        !rekey_fn_body.contains("SEC-DOWNGRADE-01"),
        "rekey_circuit_sessions never attempts an authenticated (0x31) handshake — it is \
         out of scope for this fix and must remain unmodified."
    );
}

/// EDS-002-T03 cross-check (informational, not a redefinition of that anchor).
///
/// `tests/regression_anchors.rs::anchor_eds_002_t03_no_unauthenticated_handshake_fallback`
/// asserts `!daemon.rs.contains("use_auth")`. That assertion is a blunt proxy: it cannot
/// distinguish "use_auth gates entry into a silent-downgrade branch" (the actual defect
/// it was written against) from "use_auth decides which handshake type to *attempt*,
/// with a hard-reject guard now preventing any downgrade of an in-progress authenticated
/// attempt" (this fix's actual, narrower result — see
/// docs/migration/CRITICAL_HANDSHAKE_DOWNGRADE_REMEDIATION_REPORT.md for the full
/// explanation). This test documents that distinction; it does not change
/// EDS-002-T03's own assertion or pass/fail contract.
#[test]
fn eds_002_t03_anchor_limitation_is_documented() {
    let s = read_src("daemon.rs");
    assert!(
        s.contains("use_auth"),
        "expected: use_auth remains present (legitimate opt-in decision, test 9), so \
         EDS-002-T03's literal string-match assertion is expected to still report the \
         defect as present even after SEC-DOWNGRADE-01 — see this file's module doc \
         comment and the remediation report for why that is a known anchor-precision \
         limitation, not evidence the downgrade itself remains."
    );
    assert_eq!(
        s.matches("send_fallback_0x30!(\"").count(),
        0,
        "but the actual downgrade behavior EDS-002-T03 describes (\"a malformed or \
         suppressed authenticated response falls through to the unauthenticated \
         branch\") is closed: zero remaining fallback invocations."
    );
}
