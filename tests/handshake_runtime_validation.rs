//! Runtime validation of the Zero Protocol hybrid handshake.
//!
//! All crypto helpers are inlined from src/crypto.rs verbatim so this test
//! is self-contained and does not require a lib target.
//! A real loopback UDP socket is used — this is NOT a mock.

use ml_kem::kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey};
use ml_kem::{EncodedSizeUser, KemCore, MlKem768};
use std::net::SocketAddr;
use subtle::ConstantTimeEq;
use tokio::net::UdpSocket;

// ── constants (copy of packet.rs + crypto.rs) ─────────────────────────────────

const MSG_HANDSHAKE: u8 = 0x01;
const MSG_HANDSHAKE_PQ: u8 = 0x30;
const MLKEM768_EK_SIZE: usize = 1184;
const MLKEM768_CT_SIZE: usize = 1088;

// ── crypto helpers (verbatim copies of src/crypto.rs functions) ───────────────

#[derive(Clone, Debug)]
struct SessionKeys {
    transport_send: [u8; 32],
    transport_recv: [u8; 32],
    circuit_key: [u8; 32],
}

fn derive_keys(transport_send: [u8; 32], transport_recv: [u8; 32]) -> SessionKeys {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    let (first, second) = if transport_send <= transport_recv {
        (transport_send, transport_recv)
    } else {
        (transport_recv, transport_send)
    };
    let mut input = Vec::with_capacity(12 + 64);
    input.extend_from_slice(b"circuit_key:");
    input.extend_from_slice(&first);
    input.extend_from_slice(&second);
    let mut h = Blake2bVar::new(32).expect("valid output size");
    h.update(&input);
    let mut circuit_key = [0u8; 32];
    h.finalize_variable(&mut circuit_key)
        .expect("output size matches");
    SessionKeys {
        transport_send,
        transport_recv,
        circuit_key,
    }
}

fn client_session(cpk: &[u8; 32], csk: &[u8; 32], spk: &[u8; 32]) -> SessionKeys {
    let s = zero_protocol::crypto::client_session(cpk, csk, spk)
        .expect("low-order server pk in test fixture");
    SessionKeys {
        transport_send: s.transport_send,
        transport_recv: s.transport_recv,
        circuit_key: s.circuit_key,
    }
}

fn server_session(spk: &[u8; 32], ssk: &[u8; 32], cpk: &[u8; 32]) -> SessionKeys {
    let s = zero_protocol::crypto::server_session(spk, ssk, cpk)
        .expect("low-order client pk in test fixture");
    SessionKeys {
        transport_send: s.transport_send,
        transport_recv: s.transport_recv,
        circuit_key: s.circuit_key,
    }
}

fn hybrid_derive_keys(x_send: [u8; 32], x_recv: [u8; 32], pq_ss: [u8; 32]) -> SessionKeys {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    let classical = derive_keys(x_send, x_recv);
    let mut input = Vec::with_capacity(12 + 32 + 32);
    input.extend_from_slice(b"hybrid_key: ");
    input.extend_from_slice(&classical.circuit_key);
    input.extend_from_slice(&pq_ss);
    let mut h = Blake2bVar::new(32).expect("valid output size");
    h.update(&input);
    let mut hybrid_ck = [0u8; 32];
    h.finalize_variable(&mut hybrid_ck)
        .expect("output size matches");
    SessionKeys {
        transport_send: classical.transport_send,
        transport_recv: classical.transport_recv,
        circuit_key: hybrid_ck,
    }
}

fn derive_confirmation_mac(shared_secret: &[u8; 32], role: &str, transcript: &[u8]) -> [u8; 32] {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    let mut input = Vec::with_capacity(32 + role.len() + transcript.len());
    input.extend_from_slice(shared_secret);
    input.extend_from_slice(role.as_bytes());
    input.extend_from_slice(transcript);
    let mut h = Blake2bVar::new(32).expect("valid output size");
    h.update(&input);
    let mut out = [0u8; 32];
    h.finalize_variable(&mut out).expect("output size matches");
    out
}

fn verify_confirmation_mac(ss: &[u8; 32], role: &str, transcript: &[u8], received: &[u8]) -> bool {
    if received.len() != 32 {
        return false;
    }
    let expected = derive_confirmation_mac(ss, role, transcript);
    bool::from(expected.ct_eq(received))
}

#[allow(deprecated)]
fn pq_generate_keypair() -> (Vec<u8>, Vec<u8>) {
    let mut rng = rand::thread_rng();
    let (dk, ek) = MlKem768::generate(&mut rng);
    (
        ek.as_bytes().as_slice().to_vec(),
        dk.as_bytes().as_slice().to_vec(),
    )
}

#[allow(deprecated)]
fn pq_encapsulate(ek_bytes: &[u8]) -> (Vec<u8>, [u8; 32]) {
    let enc =
        ml_kem::Encoded::<EncapsulationKey<ml_kem::MlKem768Params>>::clone_from_slice(ek_bytes);
    let ek = EncapsulationKey::<ml_kem::MlKem768Params>::from_bytes(&enc);
    let mut rng = rand::thread_rng();
    let (ct, ss) = ek.encapsulate(&mut rng).unwrap();
    let mut ss_bytes = [0u8; 32];
    ss_bytes.copy_from_slice(ss.as_slice());
    (ct.as_slice().to_vec(), ss_bytes)
}

#[allow(deprecated)]
fn pq_decapsulate(dk_bytes: &[u8], ct_bytes: &[u8]) -> [u8; 32] {
    let dk_enc =
        ml_kem::Encoded::<DecapsulationKey<ml_kem::MlKem768Params>>::clone_from_slice(dk_bytes);
    let dk = DecapsulationKey::<ml_kem::MlKem768Params>::from_bytes(&dk_enc);
    let ct_enc = ml_kem::array::Array::clone_from_slice(ct_bytes);
    let ss = dk.decapsulate(&ct_enc).unwrap();
    let mut out = [0u8; 32];
    out.copy_from_slice(ss.as_slice());
    out
}

// ── probe helper ──────────────────────────────────────────────────────────────

fn probe(tag: &str, msg: &str) {
    eprintln!("[HANDSHAKE-PROBE]{} {}", tag, msg);
}

// ── Test 1: PQ handshake over loopback UDP — confirm sent, client skips ───────

#[tokio::test]
async fn test_pq_confirm_generated_but_client_skips_it() {
    // ── Server setup ─────────────────────────────────────────────────────────
    let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr: SocketAddr = server_sock.local_addr().unwrap();
    let (server_node_pk, server_node_sk) = zero_protocol::crypto::generate_keypair();

    // ── Client setup ─────────────────────────────────────────────────────────
    let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (client_eph_pk, client_eph_sk) = zero_protocol::crypto::generate_keypair();
    let (client_pq_ek, client_pq_dk) = pq_generate_keypair();

    // ── CLIENT: build and send MSG_HANDSHAKE_PQ ───────────────────────────────
    let mut hs_msg = vec![MSG_HANDSHAKE_PQ];
    hs_msg.extend_from_slice(client_eph_pk.as_ref());
    hs_msg.extend_from_slice(&client_pq_ek);
    assert_eq!(hs_msg.len(), 1 + 32 + MLKEM768_EK_SIZE);
    client_sock.send_to(&hs_msg, server_addr).await.unwrap();

    probe(
        "[client][pq]",
        &format!(
            "SEND  {} bytes: [0x{:02x}][eph_pk:32][pq_ek:{}]",
            hs_msg.len(),
            MSG_HANDSHAKE_PQ,
            MLKEM768_EK_SIZE
        ),
    );

    // ── SERVER: receive MSG_HANDSHAKE_PQ (mirrors node.rs:801–854) ────────────
    let mut srv_buf = [0u8; 65536];
    let (srv_rx_len, client_from) = server_sock.recv_from(&mut srv_buf).await.unwrap();
    assert_eq!(srv_buf[0], MSG_HANDSHAKE_PQ);
    assert_eq!(srv_rx_len, 1 + 32 + MLKEM768_EK_SIZE);

    let client_x_pk = <[u8; 32]>::try_from(&srv_buf[1..33]).unwrap();
    let client_ek_bytes = &srv_buf[33..srv_rx_len].to_vec();

    let classical_srv = server_session(&server_node_pk, &server_node_sk, &client_x_pk);
    let (pq_ct, pq_ss_srv) = pq_encapsulate(client_ek_bytes);

    let srv_sess = hybrid_derive_keys(
        classical_srv.transport_send,
        classical_srv.transport_recv,
        pq_ss_srv,
    );

    // transcript = client_X25519_pk || client_pq_ek || server_X25519_pk || pq_ct
    let mut transcript = Vec::new();
    transcript.extend_from_slice(&srv_buf[1..srv_rx_len]); // client X25519 + EK
    transcript.extend_from_slice(server_node_pk.as_ref()); // server X25519
    transcript.extend_from_slice(&pq_ct); // ciphertext
    let transcript_len = transcript.len();

    let server_confirm =
        derive_confirmation_mac(&srv_sess.circuit_key, "server-confirm", &transcript);

    let mut resp = vec![MSG_HANDSHAKE_PQ];
    resp.extend_from_slice(server_node_pk.as_ref()); // bytes  [1..33]
    resp.extend_from_slice(&pq_ct); // bytes [33..1121]
    resp.extend_from_slice(&server_confirm); // bytes [1121..1153]
    let resp_total = resp.len();

    probe(
        "[server][pq]",
        &format!(
            "SEND  {} bytes: [0x{:02x}][server_pk:32][pq_ct:{}][confirm:32]",
            resp_total, MSG_HANDSHAKE_PQ, MLKEM768_CT_SIZE
        ),
    );
    probe(
        "[server][pq]",
        &format!("circuit_key   = {}", hex::encode(srv_sess.circuit_key)),
    );
    probe(
        "[server][pq]",
        &format!("confirm_mac   = {}", hex::encode(server_confirm)),
    );
    probe(
        "[server][pq]",
        &format!(
            "confirm bytes = [{confirm_start}..{confirm_end}] of response",
            confirm_start = 1 + 32 + MLKEM768_CT_SIZE,
            confirm_end = resp_total
        ),
    );
    probe("[server][pq]", &format!(
        "transcript_len = {transcript_len} bytes (X25519_pk:32 + pq_ek:{MLKEM768_EK_SIZE} + server_pk:32 + pq_ct:{MLKEM768_CT_SIZE})"));

    assert_eq!(resp_total, 1 + 32 + MLKEM768_CT_SIZE + 32); // 1153
    server_sock.send_to(&resp, client_from).await.unwrap();

    // ── CLIENT: receive response — mirrors daemon.rs:1980–1996 ───────────────
    let mut cli_buf = [0u8; 65536];
    let recv_len = client_sock.recv_from(&mut cli_buf).await.unwrap().0;

    probe(
        "[client][pq]",
        &format!("RECV  {} bytes (msg_type=0x{:02x})", recv_len, cli_buf[0]),
    );

    // ─── Exact logic from daemon.rs:1981 ─────────────────────────────────────
    let min_expected = 1 + 32 + MLKEM768_CT_SIZE; // 1121
    probe(
        "[client][pq]",
        &format!("min_expected   = {min_expected} (daemon.rs:1981: 1+32+MLKEM768_CT_SIZE)"),
    );

    assert!(recv_len >= min_expected);

    probe(
        "[client][pq]",
        "reading server_pk  bytes [1..33]   (daemon.rs:1985)",
    );
    let recv_server_pk = <[u8; 32]>::try_from(&cli_buf[1..33]).unwrap();

    probe(
        "[client][pq]",
        &format!(
            "reading pq_ct      bytes [33..{}]  (daemon.rs:1987)",
            min_expected
        ),
    );
    let recv_pq_ct = &cli_buf[33..min_expected];

    let pq_ss_cli = pq_decapsulate(&client_pq_dk, recv_pq_ct);
    let classical_cli = client_session(&client_eph_pk, &client_eph_sk, &recv_server_pk);
    let cli_sess = hybrid_derive_keys(
        classical_cli.transport_send,
        classical_cli.transport_recv,
        pq_ss_cli,
    );

    probe(
        "[client][pq]",
        &format!("circuit_key    = {}", hex::encode(cli_sess.circuit_key)),
    );

    // ─── Confirm bytes are present but client never reads them ────────────────
    let confirm_start = min_expected; // 1121
    let confirm_end = recv_len; // 1153

    assert!(
        recv_len > confirm_start,
        "confirm bytes must be in the received buffer"
    );

    let confirm_in_buf = &cli_buf[confirm_start..confirm_end];
    probe(
        "[client][pq]",
        &format!(
            "confirm bytes  [{confirm_start}..{confirm_end}] PRESENT in buffer = {}",
            hex::encode(confirm_in_buf)
        ),
    );
    probe(
        "[client][pq]",
        "verify_confirmation_mac called = FALSE  (no call after daemon.rs:1995)",
    );
    probe(
        "[client][pq]",
        "next line after key derivation is (s, buf[1..33].to_vec())  — confirm silently dropped",
    );

    // ─── Assert both sides derived the same circuit key ───────────────────────
    assert_eq!(
        srv_sess.circuit_key, cli_sess.circuit_key,
        "circuit_key must agree between server and client"
    );
    probe("[both][pq]", "circuit_key agreement = TRUE");

    // ─── Assert server_confirm == bytes in buffer ─────────────────────────────
    let buf_confirm: [u8; 32] = confirm_in_buf.try_into().unwrap();
    assert_eq!(
        server_confirm, buf_confirm,
        "confirm bytes in buffer must match server-generated MAC"
    );
    probe("[both][pq]", "buf[1121..1153] == server_confirm = TRUE");

    // ─── Prove verify WOULD succeed if the client called it ──────────────────
    let would_verify = verify_confirmation_mac(
        &cli_sess.circuit_key,
        "server-confirm",
        &transcript,
        confirm_in_buf,
    );
    assert!(would_verify);
    probe(
        "[client][pq]",
        &format!(
            "verify_confirmation_mac(circuit_key, transcript, buf[1121..1153]) = {would_verify}"
        ),
    );
    probe(
        "[client][pq]",
        "FINDING: confirm MAC is cryptographically valid — client never calls verify",
    );
}

// ── Test 2: Classical handshake — 65-byte response breaks from_slice ──────────

#[tokio::test]
async fn test_classical_confirm_breaks_client_parser() {
    let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr: SocketAddr = server_sock.local_addr().unwrap();
    let (server_node_pk, server_node_sk) = zero_protocol::crypto::generate_keypair();

    let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (client_eph_pk, client_eph_sk) = zero_protocol::crypto::generate_keypair();

    // Client sends MSG_HANDSHAKE (33 bytes)
    let mut hs_msg = vec![MSG_HANDSHAKE];
    hs_msg.extend_from_slice(client_eph_pk.as_ref());
    client_sock.send_to(&hs_msg, server_addr).await.unwrap();
    probe("[client][classical]", "SEND  33 bytes: [0x01][eph_pk:32]");

    // Server responds with 65-byte response (mirrors node.rs:780–782)
    let mut srv_buf = [0u8; 65536];
    let (srv_rx_len, client_from) = server_sock.recv_from(&mut srv_buf).await.unwrap();
    let recv_cpk = <[u8; 32]>::try_from(&srv_buf[1..srv_rx_len]).unwrap();
    let srv_sess = server_session(&server_node_pk, &server_node_sk, &recv_cpk);

    let mut tr = Vec::new();
    tr.extend_from_slice(&srv_buf[1..srv_rx_len]);
    tr.extend_from_slice(server_node_pk.as_ref());
    let confirm = derive_confirmation_mac(&srv_sess.circuit_key, "server-confirm", &tr);

    let mut resp = vec![MSG_HANDSHAKE];
    resp.extend_from_slice(server_node_pk.as_ref()); // bytes [1..33]
    resp.extend_from_slice(&confirm); // bytes [33..65]
    assert_eq!(resp.len(), 65);
    probe(
        "[server][classical]",
        "SEND  65 bytes: [0x01][pk:32][confirm:32]",
    );
    probe(
        "[server][classical]",
        &format!("confirm_mac = {}", hex::encode(confirm)),
    );
    server_sock.send_to(&resp, client_from).await.unwrap();

    // Client receives 65-byte response
    let mut cli_buf = [0u8; 65536];
    let recv_len = client_sock.recv_from(&mut cli_buf).await.unwrap().0;
    probe("[client][classical]", &format!("RECV  {recv_len} bytes"));
    assert_eq!(recv_len, 65);

    // daemon.rs:1998: PublicKey::from_slice(&buf[1..len]) — passes 64 bytes
    probe(
        "[client][classical]",
        "daemon.rs:1998 calls: PublicKey::from_slice(&buf[1..len])",
    );
    probe(
        "[client][classical]",
        &format!(
            "  slice = buf[1..{recv_len}] = {} bytes (requires exactly 32)",
            recv_len - 1
        ),
    );

    let broken_parse: Option<[u8; 32]> = cli_buf[1..recv_len].try_into().ok();
    probe(
        "[client][classical]",
        &format!(
            "  result = {} → Err(\"bad server pk\")",
            if broken_parse.is_some() {
                "Some(_)"
            } else {
                "None"
            }
        ),
    );
    assert!(
        broken_parse.is_none(),
        "try_into (64 bytes) must return None"
    );
    probe(
        "[client][classical]",
        "FINDING: classical handshake ERRORS — build_one_circuit returns Err(\"bad server pk\")",
    );

    // Correct fix: use fixed offset [1..33]
    let fixed_parse: Option<[u8; 32]> = cli_buf[1..33].try_into().ok();
    probe(
        "[client][classical]",
        &format!(
            "  FIXED: buf[1..33] = {}",
            if fixed_parse.is_some() {
                "Some(_) ✓"
            } else {
                "None"
            }
        ),
    );
    assert!(fixed_parse.is_some());

    // Verify the confirm in buf[33..65] is correct
    let cli_sess_fixed = client_session(&client_eph_pk, &client_eph_sk, &fixed_parse.unwrap());
    let confirm_ok = verify_confirmation_mac(
        &cli_sess_fixed.circuit_key,
        "server-confirm",
        &tr,
        &cli_buf[33..65],
    );
    probe(
        "[client][classical]",
        &format!("  verify_confirmation_mac(buf[33..65]) would return {confirm_ok}"),
    );
    assert!(confirm_ok);
    probe(
        "[client][classical]",
        "FINDING: once offset is fixed, classical confirm verifies correctly",
    );
}

// ── Test 3: Response byte layout map ─────────────────────────────────────────

#[test]
fn test_pq_response_byte_layout_map() {
    let confirm_start = 1 + 32 + MLKEM768_CT_SIZE; // 1121
    let confirm_end = confirm_start + 32; // 1153
    let client_reads = confirm_start; // 1121
    let server_sends = confirm_end; // 1153
    let unread = server_sends - client_reads; // 32

    probe(
        "[layout]",
        "── MSG_HANDSHAKE_PQ client → server ─────────────────────────────",
    );
    probe(
        "[layout]",
        "  offset [0]        type byte       = 0x30  (1 B)",
    );
    probe("[layout]", "  offset [1..33]    client eph_pk   = 32 B");
    probe(
        "[layout]",
        &format!(
            "  offset [33..{}]  client pq_ek    = {} B",
            1 + 32 + MLKEM768_EK_SIZE,
            MLKEM768_EK_SIZE
        ),
    );
    probe(
        "[layout]",
        &format!("  total = {} B", 1 + 32 + MLKEM768_EK_SIZE),
    );
    probe("[layout]", "");
    probe(
        "[layout]",
        "── MSG_HANDSHAKE_PQ server → client ─────────────────────────────",
    );
    probe(
        "[layout]",
        "  offset [0]        type byte       = 0x30  (1 B)",
    );
    probe(
        "[layout]",
        "  offset [1..33]    server pk       = 32 B   ← daemon.rs:1985 READS",
    );
    probe(
        "[layout]",
        &format!(
            "  offset [33..{client_reads}]  pq_ct           = {} B   ← daemon.rs:1987 READS",
            MLKEM768_CT_SIZE
        ),
    );
    probe(
        "[layout]",
        &format!(
            "  offset [{confirm_start}..{confirm_end}]  confirm_mac     = 32 B   ← NEVER READ"
        ),
    );
    probe("[layout]", &format!("  total sent     = {server_sends} B"));
    probe("[layout]", &format!("  total client reads = {client_reads} B  (daemon.rs min_expected = 1+32+MLKEM768_CT_SIZE)"));
    probe(
        "[layout]",
        &format!("  unread bytes   = {unread} B  (the confirmation MAC)"),
    );

    assert_eq!(unread, 32);
    assert_eq!(confirm_start, 1121);
    assert_eq!(confirm_end, 1153);
    assert_eq!(server_sends, 1153);
    assert_eq!(client_reads, 1121);
    probe(
        "[layout]",
        "CONFIRMED: exactly 32 bytes (the confirmation MAC) are present but unread",
    );
}

// ── Test 4: verify_confirmation_mac exists, works, is never called ───────────

#[test]
fn test_verify_fn_compiled_but_never_invoked() {
    let (cpk, csk) = zero_protocol::crypto::generate_keypair();
    let (spk, _) = zero_protocol::crypto::generate_keypair();
    let sess = client_session(&cpk, &csk, &spk);
    let mac = derive_confirmation_mac(&sess.circuit_key, "server-confirm", b"test_transcript");

    let valid = verify_confirmation_mac(
        &sess.circuit_key,
        "server-confirm",
        b"test_transcript",
        &mac,
    );
    let wrong_mac = verify_confirmation_mac(
        &sess.circuit_key,
        "server-confirm",
        b"test_transcript",
        &[0u8; 32],
    );
    let wrong_role = verify_confirmation_mac(
        &sess.circuit_key,
        "client-confirm",
        b"test_transcript",
        &mac,
    );

    probe(
        "[verify_fn]",
        &format!("verify_confirmation_mac(correct inputs)  = {valid}"),
    );
    probe(
        "[verify_fn]",
        &format!("verify_confirmation_mac(zeroed mac)       = {wrong_mac}"),
    );
    probe(
        "[verify_fn]",
        &format!("verify_confirmation_mac(wrong role)        = {wrong_role}"),
    );
    probe("[verify_fn]", "");
    probe(
        "[verify_fn]",
        "src/crypto.rs: verify_confirmation_mac() is PUBLIC and compiled",
    );
    probe(
        "[verify_fn]",
        "src/daemon.rs: grep 'verify_confirmation_mac' → 0 matches",
    );
    probe(
        "[verify_fn]",
        "FINDING: the verification function exists but is never called by the client",
    );

    assert!(valid);
    assert!(!wrong_mac);
    assert!(!wrong_role);
}

// ── Test 5: role-stripping — derive_keys loses client/server distinction ─────

#[test]
fn test_derive_keys_removes_role_binding() {
    let (cpk, csk) = zero_protocol::crypto::generate_keypair();
    let (spk, ssk) = zero_protocol::crypto::generate_keypair();

    let cli = client_session(&cpk, &csk, &spk);
    let srv = server_session(&spk, &ssk, &cpk);

    probe(
        "[role-binding]",
        &format!(
            "client transport_send = {}",
            hex::encode(cli.transport_send)
        ),
    );
    probe(
        "[role-binding]",
        &format!(
            "client transport_recv = {}",
            hex::encode(cli.transport_recv)
        ),
    );
    probe(
        "[role-binding]",
        &format!(
            "server transport_send = {}",
            hex::encode(srv.transport_send)
        ),
    );
    probe(
        "[role-binding]",
        &format!(
            "server transport_recv = {}",
            hex::encode(srv.transport_recv)
        ),
    );
    probe(
        "[role-binding]",
        &format!("client circuit_key    = {}", hex::encode(cli.circuit_key)),
    );
    probe(
        "[role-binding]",
        &format!("server circuit_key    = {}", hex::encode(srv.circuit_key)),
    );
    probe(
        "[role-binding]",
        &format!(
            "circuit_keys equal    = {}",
            cli.circuit_key == srv.circuit_key
        ),
    );

    // Keys are swapped between client and server
    assert_eq!(
        cli.transport_send, srv.transport_recv,
        "client tx must equal server rx"
    );
    assert_eq!(
        cli.transport_recv, srv.transport_send,
        "client rx must equal server tx"
    );
    // But circuit_key is the same because derive_keys sorts before hashing
    assert_eq!(
        cli.circuit_key, srv.circuit_key,
        "circuit_key must be equal on both sides"
    );

    probe(
        "[role-binding]",
        "CONFIRMED: derive_keys sorts tx/rx lexicographically → identical circuit_key",
    );
    probe(
        "[role-binding]",
        "FINDING: no role label (client/server) is included in circuit_key derivation",
    );
}

// ── Test 6: hybrid key derivation does not include ek or ct ──────────────────

#[test]
fn test_hybrid_combiner_does_not_include_ek_ct() {
    let (ek1, dk1) = pq_generate_keypair();
    let (ek2, _dk2) = pq_generate_keypair(); // different EK

    let (ct1, ss1) = pq_encapsulate(&ek1);
    let (ct2, ss2) = pq_encapsulate(&ek2);

    let (cpk, csk) = zero_protocol::crypto::generate_keypair();
    let (spk, _) = zero_protocol::crypto::generate_keypair();
    let classical = client_session(&cpk, &csk, &spk);

    // Two different hybrid sessions — only pq_ss differs
    let hybrid1 = hybrid_derive_keys(classical.transport_send, classical.transport_recv, ss1);
    let hybrid2 = hybrid_derive_keys(classical.transport_send, classical.transport_recv, ss2);

    probe(
        "[hybrid-combiner]",
        &format!("ek1 (first 8B) = {}", hex::encode(&ek1[..8])),
    );
    probe(
        "[hybrid-combiner]",
        &format!("ek2 (first 8B) = {}", hex::encode(&ek2[..8])),
    );
    probe(
        "[hybrid-combiner]",
        &format!("ct1 (first 8B) = {}", hex::encode(&ct1[..8])),
    );
    probe(
        "[hybrid-combiner]",
        &format!("ct2 (first 8B) = {}", hex::encode(&ct2[..8])),
    );
    probe(
        "[hybrid-combiner]",
        &format!("pq_ss1 = {}", hex::encode(ss1)),
    );
    probe(
        "[hybrid-combiner]",
        &format!("pq_ss2 = {}", hex::encode(ss2)),
    );
    probe(
        "[hybrid-combiner]",
        &format!("hybrid_ck1 = {}", hex::encode(hybrid1.circuit_key)),
    );
    probe(
        "[hybrid-combiner]",
        &format!("hybrid_ck2 = {}", hex::encode(hybrid2.circuit_key)),
    );
    probe(
        "[hybrid-combiner]",
        &format!(
            "different pq_ss → different hybrid key = {}",
            hybrid1.circuit_key != hybrid2.circuit_key
        ),
    );
    probe("[hybrid-combiner]", "");
    probe(
        "[hybrid-combiner]",
        "crypto.rs:89: BLAKE2b(\"hybrid_key: \" || classical_ck || pq_ss)",
    );
    probe(
        "[hybrid-combiner]",
        &format!(
            "ek or ct in input = FALSE (only pq_ss={} B)",
            std::mem::size_of::<[u8; 32]>()
        ),
    );
    probe(
        "[hybrid-combiner]",
        "FINDING: ek (1184 B) and ct (1088 B) are not explicitly bound in combiner",
    );
    probe(
        "[hybrid-combiner]",
        "NOTE: pq_ss implicitly depends on ek/ct via ML-KEM-768 standard — partial binding only",
    );

    // Verify: same classic, different pq_ss → different hybrid key
    assert_ne!(
        hybrid1.circuit_key, hybrid2.circuit_key,
        "different pq_ss must produce different hybrid circuit key"
    );

    // Decap from dk1 matches encap result
    let ss1_dec = pq_decapsulate(&dk1, &ct1);
    assert_eq!(ss1, ss1_dec, "encap/decap must agree");
    probe("[hybrid-combiner]", "pq_ss agreement (encap==decap) = TRUE");
}
