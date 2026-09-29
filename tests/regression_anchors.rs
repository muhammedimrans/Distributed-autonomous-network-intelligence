//! Regression anchors for the eleven confirmed Zero Protocol V1.0 defects.
//!
//! Implements blocker **B-2** from
//! `version2/phase-07-implementation/10_PHASE7_READINESS_REPORT.md`.
//!
//! # Contract
//!
//! Each anchor encodes a defect confirmed by the Phase 2.5 ratification sprint or by the
//! Phase 7 implementation audit. Each **must fail against the current implementation** and
//! **must pass once remediated**. An anchor that passes today is mis-specified and is a
//! defect in the anchor, not evidence that the protocol defect is fixed.
//!
//! Anchors are therefore written as `#[ignore]`-free tests that assert the *target*
//! behaviour. Running `cargo test --test regression_anchors` on the current tree is
//! expected to report failures for the defects still open. CI gates on
//! [`anchor_open_defects_match_register`] instead: it checks every anchored defect
//! against [`OPEN_DEFECTS`] (each entry names the progress item that closes it), so a
//! fixed defect that comes back, or a fix that is not recorded, fails the build. CI also
//! runs every anchor whose defect is closed (see `scripts/run_integration_tests.sh`).
//!
//! # Why anchors are structural where they cannot be behavioural
//!
//! Several defects (verbatim reply forwarding, relay linkage state, sequential port
//! allocation) are properties of the source, not of a runtime observation reachable from a
//! unit test without a live multi-node topology. Those anchors assert against the source
//! tree. A source assertion is weaker than a packet capture and is honestly labelled as
//! such in each anchor's documentation; the behavioural form lands with the local test
//! network (backlog S-C1).

#[path = "common/src_path.rs"]
mod src_path;

use std::fs;
use std::path::PathBuf;

/// Locate the crate root regardless of the working directory the harness runs from.
fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_src(name: &str) -> String {
    src_path::read_src_file(name)
}

/// Like `read_src`, but a file that no longer exists reads as empty — a
/// deleted legacy file cannot still hold the defect it was anchored on.
fn read_src_opt(name: &str) -> String {
    let p = crate_root().join("src").join(name);
    fs::read_to_string(p).unwrap_or_default()
}

/// The relay implementation (formerly `node.rs`).
const RELAY: &str = "relay/node_loop.rs";

/// Classical (non-V3) per-session replay windows constructed by the relay.
/// V3's per-circuit `SlidingReplayWindow` is mandated by spec §9.5 and
/// bounded by `MAX_V3_SESSIONS`; it is not this defect.
fn classical_replay_windows(relay_src: &str) -> usize {
    relay_src.matches("ReplayWindow::new").count()
        - relay_src.matches("SlidingReplayWindow::new").count()
}

fn src_files() -> Vec<PathBuf> {
    // Recursive: sources live in subsystem folders (src/v3/, src/relay/, ...).
    fn walk(dir: &std::path::Path, out: &mut Vec<PathBuf>) {
        if let Ok(rd) = fs::read_dir(dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
                    out.push(p);
                }
            }
        }
    }
    let mut out = Vec::new();
    walk(&crate_root().join("src"), &mut out);
    out.sort();
    out
}

fn contains_in_any_src(needle: &str) -> Option<(PathBuf, usize)> {
    for p in src_files() {
        if let Ok(s) = fs::read_to_string(&p) {
            for (i, line) in s.lines().enumerate() {
                if line.contains(needle) {
                    return Some((p.clone(), i + 1));
                }
            }
        }
    }
    None
}

// ─────────────────────────────────────────────────────────────────────────────
// ANCHOR 1 — EDS-001-T01 · INV-WIRE-01 · finding ZP-C-01
// ─────────────────────────────────────────────────────────────────────────────

/// Packet size must be byte-identical at every hop.
///
/// **Defect:** the per-hop payload transform is authenticated encryption, which appends a
/// tag at each layer, so the packet contracts by one tag per hop. Wire length therefore
/// discloses circuit position.
///
/// **Target:** a length-preserving per-hop transform with a single end-to-end integrity
/// tag (ADR-003, ADR-005 Am.01).
///
/// **Form:** structural. The behavioural form requires a live topology (S-C1).
#[test]
fn anchor_eds_001_t01_packet_size_invariant_across_hops() {
    // Classical plane only: V3 uses a length-preserving Adiantum layer per hop
    // and one end-to-end tag (spec/wire.md §9). Closes when legacy Sphinx is
    // deleted (progress P3).
    let s = read_src_opt("legacy/sphinx.rs");
    // A length-preserving construction has no per-layer AEAD tag on the payload.
    let uses_per_hop_aead = s.contains("ChaCha20Poly1305")
        || s.contains("XChaCha20Poly1305")
        || s.contains("Poly1305")
        || s.contains("aead");
    assert!(
        !uses_per_hop_aead,
        "ANCHOR EDS-001-T01 (INV-WIRE-01, ZP-C-01): sphinx.rs still applies per-hop \
         authenticated encryption to the payload, which appends a tag per layer and makes \
         wire length a function of remaining hop count. Replace with a length-preserving \
         transform plus one end-to-end tag."
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// ANCHOR 2 — EDS-002-T03 · INV-AUTH-01/02 · finding ZP-C-15
// ─────────────────────────────────────────────────────────────────────────────

/// Handshake must not fall back to the unauthenticated variant.
///
/// **Defect:** the authenticated handshake is attempted only when the directory record
/// carries an identity key, and a malformed or suppressed authenticated response falls
/// through to the unauthenticated branch. An on-path adversary can therefore strip
/// authentication.
///
/// **Target:** exactly one handshake, no fallback (ADR-007).
#[test]
fn anchor_eds_002_t03_no_unauthenticated_handshake_fallback() {
    let s = read_src("daemon.rs");
    let has_conditional_auth = s.contains("use_auth");
    assert!(
        !has_conditional_auth,
        "ANCHOR EDS-002-T03 (INV-AUTH-01/02, ZP-C-15): daemon.rs still gates authentication \
         on a `use_auth` condition derived from directory contents, so a peer without an \
         advertised identity key — or an adversary suppressing the authenticated response — \
         reaches the unauthenticated path. Delete the fallback; failure must be failure."
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// ANCHOR 3 — EDS-003-T01 · INV-ROUTE-02 · finding ZP-C-07
// ─────────────────────────────────────────────────────────────────────────────

/// Return traffic must be transformed at every hop.
///
/// **Defect:** the relay reply handler copies the received buffer verbatim and forwards it
/// upstream. Identical bytes traverse every return link, so a passive observer on any two
/// return links associates them with certainty.
///
/// **Target:** session-scoped duplex reply header with stateless per-hop processing
/// (ADR-018 Am.01). This is the most severe confirmed defect in the system.
#[test]
fn anchor_eds_003_t01_return_traffic_differs_per_link() {
    // V3 return cells get a fresh ChaCha20 layer at every hop
    // (onion_bwd::apply_relay_backward_layer). The classical MSG_SPHINX_REPLY
    // relay path still forwards replies unchanged; this closes when the relay
    // no longer handles that message (progress P3).
    let s = read_src(RELAY);
    let verbatim_classical_replies = s.contains("MSG_SPHINX_REPLY");
    assert!(
        !verbatim_classical_replies,
        "ANCHOR EDS-003-T01 (INV-ROUTE-02, ZP-C-07): the relay still handles classical \
         MSG_SPHINX_REPLY, which is forwarded verbatim, so identical bytes traverse every \
         return link of a classical circuit."
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// ANCHOR 4 — EDS-006-T01 · INV-COVER-01 · finding ZP-C-28
// ─────────────────────────────────────────────────────────────────────────────

/// Observed emission rate must be independent of real traffic rate.
///
/// **Defect:** cover traffic is emitted on a fixed-period timer unconditionally, so total
/// emission is real traffic plus a constant and the real rate is recoverable by
/// subtraction.
///
/// **Target:** a memoryless schedule where real traffic substitutes into scheduled slots
/// (ADR-013, ADR-021 Am.01).
#[test]
fn anchor_eds_006_t01_emission_rate_independent_of_traffic() {
    let has_ladder =
        contains_in_any_src("rate_ladder").is_some() || contains_in_any_src("RateLadder").is_some();
    assert!(
        has_ladder,
        "ANCHOR EDS-006-T01 (INV-COVER-01, ZP-C-28): no rate ladder exists in the source. \
         Cover emission is a fixed-interval unconditional timer, so observed rate is real \
         rate plus a constant and provides no correlation resistance."
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// ANCHOR 5 — EDS-006-T02 · INV-COVER-01 · finding ZP-C-28
// ─────────────────────────────────────────────────────────────────────────────

/// No code path may lead from traffic arrival to emission.
///
/// **Defect:** real traffic arrival triggers transmission directly rather than being
/// enqueued for the next scheduled slot.
///
/// **Target:** arrival enqueues and does nothing else; only the scheduler emits.
///
/// **Form:** structural, and no longer the strongest evidence available.
/// Closed 2026-09-28 by P2-14. The slot scheduler is
/// `daemon::spawn_emission_scheduler` driving
/// `CircuitCore::v3_emit_slots`, and the behavioural evidence for the
/// §12.3 properties it has to hold — a real cell in every slot that has
/// one queued and PADDING in every slot that does not, a cell rate that
/// does not move with demand, no additive cover, a bounded queue — is
/// `tests/phase6_emission_scheduler_tests.rs`. This anchor is kept as the
/// cheap guard that the mechanism has not been deleted and that arrival
/// has not grown a second, direct path to the wire behind it.
#[test]
fn anchor_eds_006_t02_no_arrival_to_emission_path() {
    let has_scheduler = contains_in_any_src("emission_schedule").is_some()
        || contains_in_any_src("EmissionSchedule").is_some();
    assert!(
        has_scheduler,
        "ANCHOR EDS-006-T02 (INV-COVER-01, ZP-C-28): no emission scheduler exists. Real \
         traffic reaches the wire on arrival rather than through a scheduled slot, which is \
         the direct arrival-to-emission edge the architecture forbids."
    );

    // Arrival's only move, on the scheduled path, is to enqueue. If this
    // disappears the scheduler is still there but nothing feeds it, and
    // real traffic is back on the arrival-to-emission edge.
    let daemon = read_src("client_runtime/daemon.rs");
    assert!(
        daemon.contains("slot_scheduled_emission")
            && daemon.contains("circ.emission.try_enqueue(ip_pkt)"),
        "ANCHOR EDS-006-T02: the TUN arrival path no longer hands packets to the emission \
         queue, so the scheduler cannot be what puts real traffic on the wire."
    );

    // And the scheduler is the only thing that empties the queue.
    assert!(
        daemon.contains("fn spawn_emission_scheduler") && daemon.contains("v3_emit_slots"),
        "ANCHOR EDS-006-T02: the slot scheduler that drains the emission queue is gone; \
         anything enqueued would never reach the wire."
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// ANCHOR 6 — EDS-007-T01 · INV-IMPL-01 · finding ZP-C-68
// ─────────────────────────────────────────────────────────────────────────────

/// Containment must survive abnormal termination of the client.
///
/// **Defect:** containment is established and torn down by the running process, so it does
/// not survive the process dying — which is precisely when it is needed. `ZP-C-18` makes
/// process death remotely inducible.
///
/// **Target:** platform-level enforcement installed outside the process lifetime
/// (ADR-020).
///
/// **Form:** structural, and no longer the strongest evidence available.
/// Closed 2026-09-28 by P2-13. The behavioural proof the original wording
/// called for now exists as
/// `tests/containment_survives_process_death_test.rs`, which installs the
/// real filter, `kill -9`s the installing process, and shows from a
/// different process that the kernel still refuses a non-Guard send with
/// EPERM — with a control probe first, so the assertion cannot pass on an
/// unroutable network. This structural anchor is kept as the cheap guard
/// that the mechanism has not been deleted.
///
/// Re-pointed rather than satisfied: the original grepped for
/// `persistent_containment`/`containment_survives`, names the
/// implementation does not use. Adding those strings to make the anchor
/// pass would have been gaming it, so it now looks for the actual
/// mechanism — the dedicated nftables table, whose lifetime is kernel
/// state rather than process state.
#[test]
fn anchor_eds_007_t01_containment_survives_abnormal_termination() {
    let has_persistent_containment = contains_in_any_src("zero_containment").is_some()
        && contains_in_any_src("fn install").is_some();
    assert!(
        has_persistent_containment,
        "ANCHOR EDS-007-T01 (INV-IMPL-01, ZP-C-68): no containment mechanism exists that is \
         installed outside the process lifetime. Containment maintained by the running \
         process cannot survive that process dying, which is the failure mode that exposes \
         the user's real address."
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// ANCHOR 7 — EDS-008-T01 · INV-ROUTE-02 · finding ZP-H-09
// ─────────────────────────────────────────────────────────────────────────────

/// A relay must retain no predecessor-successor association.
///
/// **Defect:** the relay maintains a reverse-route table keyed by peer, which is exactly
/// the linkage state INV-ROUTE-02 forbids. A relay holding it is a linking oracle for
/// every flow it carries, regardless of the packet format's properties.
///
/// **Target:** stateless forwarding with reverse routing carried in-packet.
#[test]
fn anchor_eds_008_t01_relay_retains_no_linkage_state() {
    let s = read_src(RELAY);
    let route_table_refs = s.matches("sphinx_routes").count();
    assert_eq!(
        route_table_refs, 0,
        "ANCHOR EDS-008-T01 (INV-ROUTE-02, ZP-H-09): the relay references a peer-keyed reverse \
         route table {} times. This is predecessor-successor linkage state held at a relay, \
         which makes the relay a linking oracle for every flow it carries.",
        route_table_refs
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// ANCHOR 8 — EDS-008-T03 · INV-TIME-02 · finding ZP-H-26
// ─────────────────────────────────────────────────────────────────────────────

/// Replay detection memory must not scale with session count.
///
/// **Defect:** a replay window is constructed per session in addition to the node-global
/// instance. Sessions are inexpensive to create and the handshake is unauthenticated
/// (`ZP-C-15`), so the two findings compose into a remote memory-exhaustion vector.
///
/// **Target:** one node-global, epoch-scoped detection structure.
#[test]
fn anchor_eds_008_t03_replay_memory_independent_of_sessions() {
    let s = read_src(RELAY);
    assert!(
        s.contains("MAX_V3_SESSIONS"),
        "V3 relay sessions (and their replay windows) must stay bounded"
    );
    let per_session_windows = classical_replay_windows(&s);
    assert!(
        per_session_windows == 0,
        "ANCHOR EDS-008-T03 (INV-TIME-02, ZP-H-26): the relay constructs a classical per-session replay window {} \
         times. More than one construction site means detection memory scales with session \
         count, and sessions are cheap to create against an unauthenticated handshake.",
        per_session_windows
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// ANCHOR 9 — EDS-009-T01 · INV-EXIT-01 · finding ZP-H-64
// ─────────────────────────────────────────────────────────────────────────────

/// Egress policy must be enforced at exactly one point every path traverses.
///
/// **Defect:** policy is implemented separately per datapath, and the paths have diverged —
/// the port rules are applied on one and not the other. Operators are told restrictions are
/// in force that are not.
///
/// **Target:** a single `check_egress` chokepoint (ADR-014).
#[test]
fn anchor_eds_009_t01_single_egress_enforcement_point() {
    let has_single_point = contains_in_any_src("fn check_egress").is_some();
    assert!(
        has_single_point,
        "ANCHOR EDS-009-T01 (INV-EXIT-01, ZP-H-64): no single egress enforcement function \
         exists. Policy implemented per datapath has already diverged once; a single \
         chokepoint every path traverses is what makes divergence structurally impossible."
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// ANCHOR 10 — EDS-009-T06 · INV-EXIT-02 · finding ZP-M-66
// ─────────────────────────────────────────────────────────────────────────────

/// Exit flow attributes must be allocated uniformly at random.
///
/// **Defect:** the forwarder holds a single monotonically advancing cursor, so flows opened
/// in succession by one client receive adjacent values. An observer of the exit's onward
/// link groups a client's flows by proximity, defeating activity isolation before it exists.
///
/// **Target:** uniform random allocation from a shared pool.
#[test]
fn anchor_eds_009_t06_flow_attributes_randomly_allocated() {
    let s = read_src("forwarder.rs");
    let sequential = s.contains("next_port");
    assert!(
        !sequential,
        "ANCHOR EDS-009-T06 (INV-EXIT-02, ZP-M-66): forwarder.rs allocates flow attributes \
         from a sequential `next_port` cursor. Successive flows from one client receive \
         adjacent values and are groupable by an observer of the exit's onward link."
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// ANCHOR 11 (operational) — OBS-T01 · INV-ROUTE-02 · finding D-09
// ─────────────────────────────────────────────────────────────────────────────

/// No log record may pair two peer references, and none may carry a circuit identifier
/// alongside a peer.
///
/// **Defect (D-09, Phase 7 audit):** `node.rs` emitted a single record containing `cid`,
/// `from`, `stored_downstream` and `upstream`, reconstructing the predecessor-successor
/// association in persistent, searchable form.
///
/// **Status:** remediated in Wave 0 item W0-1. This anchor now guards against recurrence
/// and is the one anchor expected to **pass**.
#[test]
fn anchor_obs_t01_no_log_record_pairs_two_peers() {
    let mut offenders = Vec::new();
    for p in src_files() {
        let s = match fs::read_to_string(&p) {
            Ok(s) => s,
            Err(_) => continue,
        };
        for (i, line) in s.lines().enumerate() {
            let is_log = line.contains("println!") || line.contains("eprintln!");
            if !is_log {
                continue;
            }
            // A record naming an inbound peer and an outbound peer in the same line
            // reconstructs the association INV-ROUTE-02 forbids a relay from retaining.
            let pairs_peers = line.contains("from=") && line.contains("upstream=");
            let cid_with_peer =
                line.contains("cid=") && (line.contains("from=") || line.contains("upstream="));
            if pairs_peers || cid_with_peer {
                offenders.push(format!(
                    "{}:{}",
                    p.file_name().and_then(|s| s.to_str()).unwrap_or("?"),
                    i + 1
                ));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "ANCHOR OBS-T01 (INV-ROUTE-02, OBS-C1, finding D-09): {} log record(s) pair a circuit \
         identifier or two peer references in one line, reconstructing the \
         predecessor-successor association in persistent form: {:?}",
        offenders.len(),
        offenders
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Suite-level guard
// ─────────────────────────────────────────────────────────────────────────────

/// Every anchored defect that is still open, with the progress item that
/// closes it. The guard below fails if this register and the source
/// disagree in either direction: a fixed defect that regresses, or a defect
/// fixed without being taken off the register. CI runs this guard (and
/// OBS-T01); the individual anchors document each defect and are expected
/// to fail while it is open.
/// Anchored defects still present in the source, each paired with the
/// progress item that closes it. Empty: every anchored defect is fixed,
/// and `anchor_open_defects_match_register` now fails the build for any
/// that comes back.
const OPEN_DEFECTS: &[(&str, &str)] = &[];

fn open_defects_in_source() -> Vec<&'static str> {
    let relay = read_src(RELAY);
    let sphinx = read_src_opt("legacy/sphinx.rs");
    let status: Vec<(&str, bool)> = vec![
        (
            "EDS-001-T01",
            sphinx.contains("Poly1305") || sphinx.contains("aead"),
        ),
        ("EDS-002-T03", read_src("daemon.rs").contains("use_auth")),
        ("EDS-003-T01", relay.contains("MSG_SPHINX_REPLY")),
        (
            "EDS-006-T01",
            contains_in_any_src("rate_ladder").is_none()
                && contains_in_any_src("RateLadder").is_none(),
        ),
        (
            "EDS-006-T02",
            contains_in_any_src("emission_schedule").is_none()
                && contains_in_any_src("EmissionSchedule").is_none(),
        ),
        (
            "EDS-007-T01",
            contains_in_any_src("zero_containment").is_none(),
        ),
        ("EDS-008-T01", relay.contains("sphinx_routes")),
        (
            "EDS-008-T03",
            classical_replay_windows(&relay) > 0 || !relay.contains("MAX_V3_SESSIONS"),
        ),
        (
            "EDS-009-T01",
            contains_in_any_src("fn check_egress").is_none(),
        ),
        (
            "EDS-009-T06",
            read_src("relay/forwarder.rs").contains("next_port"),
        ),
    ];
    status
        .into_iter()
        .filter(|(_, open)| *open)
        .map(|(id, _)| id)
        .collect()
}

#[test]
fn anchor_open_defects_match_register() {
    let in_source = open_defects_in_source();
    let registered: Vec<&str> = OPEN_DEFECTS.iter().map(|(id, _)| *id).collect();
    let regressed: Vec<&&str> = in_source
        .iter()
        .filter(|id| !registered.contains(id))
        .collect();
    let fixed: Vec<&&str> = registered
        .iter()
        .filter(|id| !in_source.contains(id))
        .collect();
    assert!(
        regressed.is_empty(),
        "anchored defects present in the source but not on the open register (a fixed defect \
         came back): {regressed:?}"
    );
    assert!(
        fixed.is_empty(),
        "anchored defects no longer present — take them off OPEN_DEFECTS in the same commit: \
         {fixed:?}"
    );
    eprintln!(
        "[anchors] {} of 10 protocol defects still open: {:?}",
        in_source.len(),
        OPEN_DEFECTS
    );
}
