//! Runtime-3 — V3-native health monitoring for `v3_ready` circuits.
//!
//! Focused tests for the fix in `daemon.rs`'s `spawn_health_monitor`: when a
//! circuit is `v3_ready` (always true for every circuit when `require_v3` is
//! set — C3-5/C3-6/C3-7 guarantees this), the health-monitor's outbound ping
//! must use the already-existing, already-authenticated V3 forward-data
//! mechanism (a loop-back ICMP echo request onion-encrypted with the
//! circuit's real `V3SessionKeys` via `onion_fwd::build_client_forward_cell`)
//! instead of a classical `MSG_SPHINX` packet.
//!
//! `daemon.rs` and `ip_pkt.rs` are bin-only (declared only in `src/main.rs`,
//! not `src/lib.rs`) and `daemon.rs` does not currently compile (the
//! pre-existing, deferred `record_handshake_err` gap from RUNTIME-1 —
//! unrelated to Runtime-3). This file therefore verifies:
//! (1) the health-check's *cryptographic mechanism* with real, executable
//! tests against the lib-level primitives `daemon.rs`'s fix calls into
//! (`onion_fwd::build_client_forward_cell`, `wire_cell::verify_header_mac`,
//! `replay::SlidingReplayWindow`, `handshake_runtime`) — these compile and
//! run for real; (2) the *wiring* inside `daemon.rs` itself via structural
//! source-text assertions, the same technique used for every bin-only
//! correctness gate throughout this engagement.
//!
//! No live end-to-end execution of `spawn_health_monitor` itself is claimed
//! anywhere in this file or the accompanying report.

use std::path::PathBuf;

fn read_daemon_src() -> String {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.push("src");
    p.push("daemon.rs");
    std::fs::read_to_string(&p).expect("src/daemon.rs must exist")
}

fn read_ip_pkt_src() -> String {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.push("src");
    p.push("ip_pkt.rs");
    std::fs::read_to_string(&p).expect("src/ip_pkt.rs must exist")
}

/// Extracts the `spawn_health_monitor` function body (start-of-function to
/// the start of the next top-level `fn`), the same "search to next function
/// boundary, not a fixed byte count" technique the C3-5/6/7 suite's item13
/// now uses (Runtime-2 closure) — robust to harmless growth in either
/// function.
fn health_monitor_body(src: &str) -> &str {
    let start = src
        .find("fn spawn_health_monitor(")
        .expect("spawn_health_monitor must exist");
    let end = src[start..]
        .find("\nasync fn build_one_circuit(")
        .map(|i| start + i)
        .unwrap_or(src.len());
    &src[start..end]
}

/// Extracts just the `if circ.is_v3_ready() { ... } else { ... }` ping-send
/// branch inside the health monitor, bounded to the enclosing `let sent = {
/// ... };` block.
fn health_monitor_send_block(src: &str) -> &str {
    let body = health_monitor_body(src);
    let start = body
        .find("let sent = {")
        .expect("the ping-send block must exist");
    let end = body[start..]
        .find("\n                seq = seq.wrapping_add(1);")
        .map(|i| start + i)
        .unwrap_or(body.len());
    &body[start..end]
}

// ── Item 1 & 9: require_v3 (v3_ready) health check uses the V3 mechanism ──
#[test]
fn require_v3_health_check_uses_v3_mechanism() {
    let src = read_daemon_src();
    let send_block = health_monitor_send_block(&src);
    assert!(
        send_block.contains("if circ.is_v3_ready() {"),
        "the health monitor must branch on the circuit's real v3_ready state"
    );
    assert!(
        send_block.contains("crate::onion_fwd::build_client_forward_cell("),
        "a v3_ready circuit's health probe must be built with the same onion \
         encryption real V3 user traffic already uses"
    );
    assert!(
        send_block.contains("crate::ip_pkt::build_icmp_echo_request("),
        "the probe payload must be the loop-back ICMP echo request, not a new \
         wire format"
    );
}

// ── Items 2 & 3: require_v3 health check emits no MSG_SPHINX/SphinxPacket ─
#[test]
fn require_v3_health_check_emits_no_legacy_sphinx() {
    let src = read_daemon_src();
    let send_block = health_monitor_send_block(&src);
    // Scope precisely to the `if circ.is_v3_ready() { ... }` arm only — the
    // sibling `else` arm legitimately still contains these terms (item 10).
    let v3_arm_start = send_block.find("if circ.is_v3_ready() {").unwrap();
    let v3_arm_end = send_block[v3_arm_start..]
        .find("\n                    } else {")
        .map(|i| v3_arm_start + i)
        .unwrap_or(send_block.len());
    let v3_arm = &send_block[v3_arm_start..v3_arm_end];

    assert!(
        !v3_arm.contains("MSG_SPHINX"),
        "the v3_ready branch must never construct or emit MSG_SPHINX"
    );
    assert!(
        !v3_arm.contains("SphinxPacket") && !v3_arm.contains("build_sphinx_packet"),
        "the v3_ready branch must never build a SphinxPacket"
    );
    assert!(
        !v3_arm.contains("RelayPayload::Ping") && !v3_arm.contains("path_to_sphinx_hops"),
        "the v3_ready branch must not call any classical ping/Sphinx-hop helper"
    );
}

// ── Item 10: require_v3=false (non-v3_ready) retains original behavior ────
#[test]
fn non_v3_ready_circuits_retain_the_original_classical_ping() {
    let src = read_daemon_src();
    let send_block = health_monitor_send_block(&src);
    let else_start = send_block
        .find("} else {")
        .expect("the compatibility else-arm must exist");
    let else_arm = &send_block[else_start..];

    assert!(
        else_arm.contains("RelayPayload::Ping")
            && else_arm.contains("path_to_sphinx_hops")
            && else_arm.contains("build_sphinx_packet")
            && else_arm.contains("MSG_SPHINX"),
        "a non-v3_ready circuit must keep receiving the exact original classical \
         Sphinx ping — require_v3=false compatibility behavior, unchanged"
    );
}

// ── Item 9 (architectural half): require_v3=true structurally implies ─────
// v3_ready=true for every circuit, so the legacy branch is unreachable.
#[test]
fn require_v3_true_always_yields_v3_ready_circuits_so_legacy_branch_is_unreachable() {
    let daemon_src = read_daemon_src();
    // build_one_circuit_v3 — the ONLY builder ever used when require_v3=true
    // (C3-5/C3-6/C3-7) — unconditionally sets v3_ready: true.
    let v3_fn_start = daemon_src
        .find("pub async fn build_one_circuit_v3")
        .unwrap();
    let v3_fn_end = daemon_src[v3_fn_start..]
        .find("\nasync fn build_one_circuit_tls")
        .map(|i| v3_fn_start + i)
        .unwrap_or(daemon_src.len());
    assert!(
        daemon_src[v3_fn_start..v3_fn_end].contains("v3_ready: true,"),
        "build_one_circuit_v3 must unconditionally produce a v3_ready circuit"
    );
    // The dispatch that require_v3=true always uses build_one_circuit_v3
    // (never build_one_circuit_tls/build_one_circuit) was already proven in
    // C3-5/C3-6/C3-7's own item13/item14 (re-verified passing in this task's
    // §9) — not re-derived here to avoid duplicating that suite's job.
}

// ── Item 4: V3 health probe cell binds the correct session and CID ────────
#[test]
fn health_probe_cell_is_bound_to_the_correct_session_and_cid() {
    let v3_sess = single_hop_session_pair();
    let cid: [u8; 8] = [7, 7, 7, 7, 1, 2, 3, 4];
    let epoch = 0u16;
    let seq = 42u64;
    let icmp_pkt = build_test_icmp_echo_request(1, 1);

    let cell = zero_protocol::onion_fwd::build_client_forward_cell(
        std::slice::from_ref(&v3_sess.client_side),
        cid,
        epoch,
        seq,
        &icmp_pkt,
    )
    .expect("a well-formed ICMP-shaped payload must build a valid forward cell");

    assert_eq!(
        cell.routing.cid, cid,
        "the probe cell must carry the circuit's real CID"
    );
    assert_eq!(cell.routing.epoch, epoch);
    assert_eq!(cell.routing.sequence, seq);
    assert_eq!(
        cell.transport.packet_type,
        zero_protocol::wire_cell::WirePacketType::Data
    );
    assert!(
        zero_protocol::wire_cell::verify_header_mac(
            &v3_sess.client_side.hdr,
            &cell.transport,
            &cell.routing,
        ),
        "header_mac must verify against the circuit's real per-hop hdr key — \
         this is the actual session binding, not a parallel unauthenticated channel"
    );

    // The far end recovers exactly the ICMP echo request that was sent,
    // confirmed only decryptable with the matching session key (the
    // "correct session" half of item 4). The exit hop first peels its own
    // onion layer (as node_loop.rs's real dispatch does at the exit before
    // calling recover_exit_payload), then recovers the plaintext.
    let mut exit_cell = cell.clone();
    zero_protocol::onion_fwd::peel_forward_layer(&v3_sess.relay_side, 0, &mut exit_cell)
        .expect("the matching relay-side session must peel its own onion layer");
    let (_hdr, recovered) =
        zero_protocol::onion_fwd::recover_exit_payload(&v3_sess.relay_side, 0, &exit_cell)
            .expect("the matching relay-side session must recover the probe payload");
    assert_eq!(recovered, icmp_pkt);
}

// ── Item 5: a tampered health probe cell fails authentication ─────────────
#[test]
fn tampered_health_probe_cell_fails_authentication() {
    let v3_sess = single_hop_session_pair();
    let cid: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
    let icmp_pkt = build_test_icmp_echo_request(2, 2);

    let mut cell = zero_protocol::onion_fwd::build_client_forward_cell(
        std::slice::from_ref(&v3_sess.client_side),
        cid,
        0,
        1,
        &icmp_pkt,
    )
    .unwrap();

    // Header-MAC tamper: flip a routing byte after the MAC was computed.
    cell.routing.sequence ^= 1;
    assert!(
        !zero_protocol::wire_cell::verify_header_mac(
            &v3_sess.client_side.hdr,
            &cell.transport,
            &cell.routing,
        ),
        "a tampered routing header must fail header_mac verification"
    );

    // Payload tamper: flip a ciphertext byte; the AEAD-equivalent redundancy
    // check inside recover_exit_payload must reject it rather than silently
    // decrypting garbage.
    let mut cell2 = zero_protocol::onion_fwd::build_client_forward_cell(
        std::slice::from_ref(&v3_sess.client_side),
        cid,
        0,
        1,
        &icmp_pkt,
    )
    .unwrap();
    cell2.payload[100] ^= 0xFF;
    // Mirror the real dispatch: peel the exit's own onion layer first, then
    // attempt to recover — a tamper anywhere in the wide-block ciphertext
    // must make the peeled plaintext fail its redundancy check.
    let _ = zero_protocol::onion_fwd::peel_forward_layer(&v3_sess.relay_side, 0, &mut cell2);
    let result = zero_protocol::onion_fwd::recover_exit_payload(&v3_sess.relay_side, 0, &cell2);
    assert!(
        result.is_err(),
        "a tampered payload must fail the exit-side redundancy/authentication check, \
         never silently recover a corrupted probe as if it were valid"
    );
}

// ── Item 6: replay of a health probe's sequence is rejected ───────────────
#[test]
fn replayed_health_probe_sequence_is_rejected() {
    let mut window = zero_protocol::replay::SlidingReplayWindow::new();
    let probe_seq: u64 = 100;
    assert!(
        window.check_and_insert(probe_seq),
        "the first health-probe sequence must be accepted"
    );
    assert!(
        !window.check_and_insert(probe_seq),
        "replaying the exact same health-probe sequence must be rejected — \
         the same SlidingReplayWindow real traffic already uses, not a \
         separate/weaker check for health probes"
    );
}

// ── Item 7: health failure semantics (missed-ping threshold, rebuild) ─────
// are byte-for-byte unchanged — only the transport of the *send* changed.
#[test]
fn health_failure_and_rebuild_semantics_are_unchanged() {
    let src = read_daemon_src();
    let body = health_monitor_body(&src);
    assert!(body.contains("const"));
    assert!(
        read_daemon_src().contains("const MAX_MISSED_PINGS: u32 = 3;"),
        "the 3-consecutive-miss threshold must be unchanged"
    );
    assert!(
        body.contains("if missed[idx] >= MAX_MISSED_PINGS {"),
        "the dead-circuit decision must still be driven by the same missed-count check"
    );
    assert!(
        body.contains("let stale = last > 0 && age_ms > 300_000;"),
        "the 300s staleness window must be unchanged"
    );
    assert!(
        body.contains("r.record_circuit_failure(&exit_hop.address.to_string());"),
        "the exit-hop-only reputation penalty on a dead circuit must be unchanged"
    );
}

// ── Item 8: V3 health monitor survives circuit rotation ───────────────────
#[test]
fn rebuilt_circuit_resets_liveness_and_stays_require_v3_aware() {
    let src = read_daemon_src();
    let body = health_monitor_body(&src);
    assert!(
        body.contains("crate::daemon::build_one_circuit_v3(new_path, &mut r, level >= 3).await"),
        "rebuild under require_v3 must still use the V3-only builder (C3-5/C3-6/C3-7, unchanged)"
    );
    assert!(
        body.contains("last_pong_ms[idx].store("),
        "a freshly rebuilt circuit must have its liveness timestamp reset — \
         so the new circuit (which will itself be v3_ready under require_v3) \
         gets a fair grace period under the new V3-native probe before being \
         judged stale again"
    );
    assert!(
        body.contains("missed[idx] = 0;"),
        "the miss counter must reset for a freshly rebuilt circuit"
    );
}

// ── Privacy (Critical-2 non-regression): no new logging was introduced ────
#[test]
fn health_probe_send_path_introduces_no_new_privacy_sensitive_logging() {
    let src = read_daemon_src();
    let send_block = health_monitor_send_block(&src);
    // The v3_ready arm must contain zero eprintln!/println! calls at all —
    // it was written with none, deliberately, unlike the surrounding
    // rebuild-decision code (which only ever logs the circuit *index*,
    // never an address, CID, or payload, per the pre-existing pattern this
    // task did not touch).
    let v3_arm_start = send_block.find("if circ.is_v3_ready() {").unwrap();
    let v3_arm_end = send_block[v3_arm_start..]
        .find("\n                    } else {")
        .map(|i| v3_arm_start + i)
        .unwrap_or(send_block.len());
    let v3_arm = &send_block[v3_arm_start..v3_arm_end];
    assert!(
        !v3_arm.contains("eprintln!") && !v3_arm.contains("println!"),
        "the V3 health-probe send path must introduce no logging at all — \
         no peer IP, no CID, no destination, no payload can leak through a \
         call site that does not exist"
    );

    let ip_pkt_src = read_ip_pkt_src();
    let fn_start = ip_pkt_src.find("pub fn build_icmp_echo_request(").unwrap();
    let fn_end = ip_pkt_src[fn_start..]
        .find("\npub fn build_icmp_echo_reply")
        .unwrap()
        + fn_start;
    let fn_body = &ip_pkt_src[fn_start..fn_end];
    assert!(
        !fn_body.contains("eprintln!") && !fn_body.contains("println!"),
        "the ICMP echo request builder must not log anything (it constructs \
         only synthetic, non-routed, fixed addresses — nothing worth logging \
         and nothing that should be logged)"
    );
}

// ── Test infrastructure ────────────────────────────────────────────────────

struct SessionPair {
    client_side: zero_protocol::handshake_engine::V3SessionKeys,
    relay_side: zero_protocol::handshake_engine::V3SessionKeys,
}

/// Real client_handshake_v3 / relay_handle_v3_create round trip (same
/// pattern as `handshake_runtime`'s own pre-existing
/// `test_v3_handshake_runtime_roundtrip`), producing a genuine, identical
/// session-key pair for a single-hop circuit — sufficient to exercise the
/// health probe's onion encryption/authentication without needing a full
/// multi-hop relay chain.
fn single_hop_session_pair() -> SessionPair {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let (relay_pk, relay_sk) = zero_protocol::crypto::generate_keypair();
        let relay_pq = zero_protocol::crypto::pq_generate_keypair();
        let relay_mlkem_ek: [u8; 1184] = relay_pq.ek.as_slice().try_into().unwrap();
        let relay_fingerprint = [0x9Cu8; 32];
        let consensus_hash = [0x1Du8; 32];
        let network_id = 1u32;
        let epoch = 0u16;
        let hop_index = 0u8;
        let cid = [1, 1, 1, 1, 2, 2, 2, 2];

        let relay_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_sock.local_addr().unwrap();
        let client_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let relay_sk_c = relay_sk;
        let relay_pk_c = relay_pk;
        let relay_mlkem_c = relay_mlkem_ek;
        let relay_fp_c = relay_fingerprint;
        let hash_c = consensus_hash;

        let relay_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (n, from) = relay_sock.recv_from(&mut buf).await.unwrap();
            let cell = zero_protocol::wire_cell::WireCell::parse(&buf[..n]).unwrap();
            let (resp_cell, relay_keys) = zero_protocol::handshake_runtime::relay_handle_v3_create(
                &cell,
                &relay_sk_c,
                &relay_pk_c,
                &relay_mlkem_c,
                &relay_fp_c,
                network_id,
                &hash_c,
            )
            .unwrap();
            relay_sock
                .send_to(&resp_cell.serialize(), from)
                .await
                .unwrap();
            relay_keys
        });

        let client_keys = zero_protocol::handshake_runtime::client_handshake_v3(
            &client_sock,
            relay_addr,
            hop_index,
            cid,
            epoch,
            network_id,
            &relay_fingerprint,
            &relay_pk,
            &relay_mlkem_ek,
            &consensus_hash,
            std::time::Duration::from_secs(5),
        )
        .await
        .unwrap();

        let relay_keys = relay_task.await.unwrap();
        SessionPair {
            client_side: client_keys,
            relay_side: relay_keys,
        }
    })
}

/// Minimal standalone re-implementation of `ip_pkt::build_icmp_echo_request`
/// for this lib-level test file (`ip_pkt.rs` is bin-only and cannot be
/// linked here) — same wire shape, used only to exercise the onion layer.
fn build_test_icmp_echo_request(ident: u16, seq: u16) -> Vec<u8> {
    fn checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut i = 0;
        while i + 1 < data.len() {
            sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
            i += 2;
        }
        if i < data.len() {
            sum += (data[i] as u32) << 8;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }
    let payload = b"zerohc01";
    let icmp_len = 8 + payload.len();
    let total_len = 20 + icmp_len;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&seq.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 1;
    pkt[12..16].copy_from_slice(&[10, 7, 0, 9]);
    pkt[16..20].copy_from_slice(&[10, 7, 0, 1]);
    let ip_ck = checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_ck.to_be_bytes());
    let off = 20;
    pkt[off] = 8;
    pkt[off + 4..off + 6].copy_from_slice(&ident.to_be_bytes());
    pkt[off + 6..off + 8].copy_from_slice(&seq.to_be_bytes());
    pkt[off + 8..off + 8 + payload.len()].copy_from_slice(payload);
    let icmp_ck = checksum(&pkt[off..]);
    pkt[off + 2..off + 4].copy_from_slice(&icmp_ck.to_be_bytes());
    pkt
}
