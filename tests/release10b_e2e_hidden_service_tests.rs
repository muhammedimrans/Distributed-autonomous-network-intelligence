//! R10B-8 — End-to-end hidden service privacy wiring tests.
//!
//! Extends the Release 4C E2E test suite to validate the R10B circuit management
//! layer: IntroCircuitManager and RendezvousCircuitPool are properly wired
//! into the full INTRODUCE1 → RENDEZVOUS2 → session-key flow.
//!
//! Validates the complete 10-step hidden service protocol:
//!   1. Service generates identity + publishes descriptor
//!   2. Client looks up descriptor
//!   3. Client builds rendezvous circuit, registers in pool
//!   4. Client builds introduce2 payload
//!   5. Client sends INTRODUCE1 (encoded)
//!   6. Intro point forwards INTRODUCE2 via IntroRegistry
//!   7. Service sends RENDEZVOUS1 (cookie + service_eph_pk + auth_tag)
//!   8. RendezvousTable joins cookie → splices circuits
//!   9. Client receives RENDEZVOUS2, verifies, derives session keys
//!  10. Session key installed in RendezvousCircuit (splice)

use zero_protocol::{
    hidden_service::HsIdentity,
    hs_client::{build_introduce2_payload, verify_rendezvous2_and_derive_keys},
    intro_circuit::{IntroCircuit, IntroCircuitManager, IntroCircuitRequest},
    intro_point::IntroRegistry,
    packet::{HsMessage, HS_MSG_INTRODUCE1, HS_MSG_INTRODUCE2, HS_MSG_RENDEZVOUS2},
    rendezvous::{CircuitRef, RendezvousTable},
    rendezvous_circuit::{RendezvousCircuit, RendezvousCircuitPool, RendezvousCircuitRequest},
    zero_dns::{IntroductionPoint, RendezvousCookie},
};

// ── Helpers ───────────────────────────────────────────────────────────────────

fn make_identity() -> HsIdentity {
    HsIdentity::generate()
}

fn make_intro_point(identity: &HsIdentity, addr: &str) -> IntroductionPoint {
    IntroductionPoint {
        node_id: identity.verifying_key,
        address: addr.to_string(),
        x25519_pk: identity.dh_pubkey,
        signing_pk: identity.verifying_key,
        intro_auth_pubkey: identity.verifying_key,
    }
}

fn compute_rz1_auth_tag(
    client_eph_pk: &[u8; 32],
    svc_eph_sk: &x25519_dalek::StaticSecret,
    cookie: &RendezvousCookie,
) -> [u8; 32] {
    use blake2::{Blake2b, Digest};
    type Blake2b256 = Blake2b<blake2::digest::consts::U32>;
    let eph = x25519_dalek::PublicKey::from(*client_eph_pk);
    let dh = svc_eph_sk.diffie_hellman(&eph);
    let mut h = Blake2b256::new();
    h.update(b"zero-hs-v1-rz1-auth");
    h.update(dh.as_bytes());
    h.update(cookie.0);
    h.finalize().into()
}

// ── Step 1-2: Descriptor publish and lookup ───────────────────────────────────

#[test]
fn r10b_step1_descriptor_seal_and_verify() {
    let identity = make_identity();
    let ip = make_intro_point(&identity, "127.0.0.1:4201");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let desc = zero_protocol::zero_dns::HiddenServiceDescriptor::seal(
        &[ip],
        &identity.verifying_key,
        &identity.dh_pubkey,
        now,
        &identity.signing_key,
    )
    .expect("seal must succeed");
    assert!(desc.verify(), "sealed descriptor must verify");
    let ips = desc.open().unwrap();
    assert_eq!(ips[0].x25519_pk, identity.dh_pubkey);
}

// ── Step 3: Client registers rendezvous circuit in pool ───────────────────────

#[test]
fn r10b_step3_rendezvous_circuit_registered_in_pool() {
    let pool = RendezvousCircuitPool::new();
    let cookie = RendezvousCookie::generate();
    let req = RendezvousCircuitRequest {
        rp_signing_pk: [0x10u8; 32],
        rp_x25519_pk: [0x20u8; 32],
        rp_address: "10.0.0.5:9001".to_string(),
        cookie,
        guard_spec: None,
        mix_spec: None,
        l2_vanguard_spec: None,
        l3_vanguard_spec: None,
    };
    let c = RendezvousCircuit::new_established(1, req);
    pool.register_established(c);
    assert_eq!(pool.len(), 1);
    assert!(pool.find_by_cookie(&cookie).is_some());
}

// ── Step 4: Client builds introduce2 payload ──────────────────────────────────

#[test]
fn r10b_step4_build_introduce2_payload_succeeds() {
    let identity = make_identity();
    let cookie = RendezvousCookie::generate();
    let rp_node_id = [0xCCu8; 32];
    let result =
        build_introduce2_payload("10.0.0.5:9001", &rp_node_id, &cookie, &identity.dh_pubkey);
    assert!(result.is_some(), "build_introduce2_payload must succeed");
}

// ── Step 5: INTRODUCE1 encoding ───────────────────────────────────────────────

#[test]
fn r10b_step5_introduce1_encodes_correctly() {
    let identity = make_identity();
    let cookie = RendezvousCookie::generate();
    let (_, _, payload) =
        build_introduce2_payload("10.0.0.5:9001", &[0u8; 32], &cookie, &identity.dh_pubkey)
            .unwrap();

    let msg = HsMessage::Introduce1 {
        service_pubkey: identity.verifying_key,
        encrypted_payload: payload,
    };
    let bytes = msg.to_bytes();
    assert_eq!(bytes[0], HS_MSG_INTRODUCE1);
    let decoded = HsMessage::from_bytes(&bytes).unwrap();
    match decoded {
        HsMessage::Introduce1 { service_pubkey, .. } => {
            assert_eq!(service_pubkey, identity.verifying_key);
        }
        _ => panic!("expected Introduce1"),
    }
}

// ── Step 6: IntroRegistry forwards INTRODUCE2 ─────────────────────────────────

#[test]
fn r10b_step6_intro_registry_prepare_forward_for_known_service() {
    let identity = make_identity();
    let reg = IntroRegistry::new();
    let svc_addr: std::net::SocketAddr = "127.0.0.1:4201".parse().unwrap();
    reg.register(
        identity.verifying_key,
        [0x11u8; 32],
        svc_addr,
        42,
        [0u8; 32],
    );

    let cookie = RendezvousCookie::generate();
    let (_, _, payload) =
        build_introduce2_payload("10.0.0.5:9001", &[0u8; 32], &cookie, &identity.dh_pubkey)
            .unwrap();

    let result = reg.prepare_forward(&identity.verifying_key, 100, &payload);
    assert!(
        result.is_ok(),
        "prepare_forward must succeed for registered service"
    );
    let (seq, addr, cid, _tag) = result.unwrap();
    assert_eq!(seq, 0);
    assert_eq!(addr, svc_addr);
    assert_eq!(cid, 42);
}

#[test]
fn r10b_step6_introduce2_encodes_forwarded_payload() {
    let identity = make_identity();
    let reg = IntroRegistry::new();
    reg.register(
        identity.verifying_key,
        [0x11u8; 32],
        "127.0.0.1:4201".parse().unwrap(),
        1,
        [0u8; 32],
    );

    let cookie = RendezvousCookie::generate();
    let (_, _, payload) =
        build_introduce2_payload("10.0.0.5:9001", &[0u8; 32], &cookie, &identity.dh_pubkey)
            .unwrap();
    let (seq, _, _, auth_tag) = reg
        .prepare_forward(&identity.verifying_key, 1, &payload)
        .unwrap();

    let msg = HsMessage::Introduce2 {
        encrypted_payload: payload.clone(),
        intro_auth_tag: auth_tag,
        sequence: seq,
    };
    let bytes = msg.to_bytes();
    assert_eq!(bytes[0], HS_MSG_INTRODUCE2);
    let decoded = HsMessage::from_bytes(&bytes).unwrap();
    match decoded {
        HsMessage::Introduce2 {
            encrypted_payload: ep,
            intro_auth_tag,
            sequence,
        } => {
            assert_eq!(ep, payload);
            assert_eq!(intro_auth_tag, auth_tag);
            assert_eq!(sequence, 0);
        }
        _ => panic!("expected Introduce2"),
    }
}

// ── Step 7-8: RENDEZVOUS1 and table join ──────────────────────────────────────

#[test]
fn r10b_step7_rendezvous1_encoded_with_cookie_and_auth_tag() {
    let cookie = RendezvousCookie::generate();
    let svc_eph_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let svc_eph_pk = x25519_dalek::PublicKey::from(&svc_eph_sk).to_bytes();
    let client_eph_pk = [0x99u8; 32]; // fake, just for encoding test
    let auth_tag = compute_rz1_auth_tag(&client_eph_pk, &svc_eph_sk, &cookie);

    let msg = HsMessage::Rendezvous1 {
        cookie,
        service_eph_pk: svc_eph_pk,
        auth_tag,
    };
    let bytes = msg.to_bytes();
    let decoded = HsMessage::from_bytes(&bytes).unwrap();
    match decoded {
        HsMessage::Rendezvous1 {
            cookie: c,
            service_eph_pk: pk,
            auth_tag: t,
        } => {
            assert_eq!(c, cookie);
            assert_eq!(pk, svc_eph_pk);
            assert_eq!(t, auth_tag);
        }
        _ => panic!("expected Rendezvous1"),
    }
}

#[test]
fn r10b_step8_rendezvous_table_join_splices_circuits() {
    let table = RendezvousTable::new();
    let cookie = RendezvousCookie::generate();
    let client_cr = CircuitRef {
        addr: "10.0.0.1:9001".parse().unwrap(),
        circuit_id: 1,
        circuit_key: [0u8; 32],
    };
    let service_cr = CircuitRef {
        addr: "10.0.0.2:9001".parse().unwrap(),
        circuit_id: 2,
        circuit_key: [0u8; 32],
    };

    table.establish(cookie, client_cr.clone()).unwrap();
    let returned_client = table.join(&cookie, service_cr.clone()).unwrap();
    assert_eq!(returned_client, client_cr);
    assert_eq!(table.get_service_circuit(&cookie), Some(service_cr));
    assert_eq!(table.get_client_circuit(&cookie), Some(client_cr));
}

// ── Step 9-10: RENDEZVOUS2 verification and splice ───────────────────────────

#[test]
fn r10b_step9_verify_rendezvous2_derives_session_keys() {
    let identity = make_identity();
    let cookie = RendezvousCookie::generate();

    let (client_eph_sk, client_eph_pk, _payload) =
        build_introduce2_payload("10.0.0.5:9001", &[0u8; 32], &cookie, &identity.dh_pubkey)
            .unwrap();

    let svc_eph_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let svc_eph_pk = x25519_dalek::PublicKey::from(&svc_eph_sk).to_bytes();
    let auth_tag = compute_rz1_auth_tag(&client_eph_pk, &svc_eph_sk, &cookie);

    let session = verify_rendezvous2_and_derive_keys(
        &client_eph_sk,
        &identity.dh_pubkey,
        &svc_eph_pk,
        &auth_tag,
        &cookie,
    )
    .expect("RENDEZVOUS2 verification must succeed");

    assert_ne!(session.k_cs, [0u8; 32]);
    assert_ne!(session.k_sc, [0u8; 32]);
    assert_ne!(session.k_cs, session.k_sc);
    assert_eq!(session.cookie, cookie);
}

#[test]
fn r10b_step10_session_key_installed_in_rendezvous_circuit() {
    let identity = make_identity();
    let cookie = RendezvousCookie::generate();

    let (client_eph_sk, client_eph_pk, _payload) =
        build_introduce2_payload("10.0.0.5:9001", &[0u8; 32], &cookie, &identity.dh_pubkey)
            .unwrap();

    let svc_eph_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let svc_eph_pk = x25519_dalek::PublicKey::from(&svc_eph_sk).to_bytes();
    let auth_tag = compute_rz1_auth_tag(&client_eph_pk, &svc_eph_sk, &cookie);

    let session = verify_rendezvous2_and_derive_keys(
        &client_eph_sk,
        &identity.dh_pubkey,
        &svc_eph_pk,
        &auth_tag,
        &cookie,
    )
    .unwrap();

    // Install session key into the RendezvousCircuit
    let pool = RendezvousCircuitPool::new();
    let req = RendezvousCircuitRequest {
        rp_signing_pk: [0x10u8; 32],
        rp_x25519_pk: [0x20u8; 32],
        rp_address: "10.0.0.5:9001".to_string(),
        cookie,
        guard_spec: None,
        mix_spec: None,
        l2_vanguard_spec: None,
        l3_vanguard_spec: None,
    };
    let cref = pool.register_established(RendezvousCircuit::new_established(1, req));
    {
        let mut c = cref.lock().unwrap();
        c.splice(session.k_cs);
    }
    let locked = cref.lock().unwrap();
    assert!(
        locked.is_spliced(),
        "circuit must be spliced after session key installation"
    );
    assert_eq!(locked.session_key, session.k_cs);
}

// ── Full 10-step walk-through ─────────────────────────────────────────────────

#[test]
fn r10b_full_10_step_hidden_service_protocol() {
    // Step 1: Service generates identity
    let identity = make_identity();

    // Step 2: Descriptor sealed (lookup simulated in-memory)
    let ip = make_intro_point(&identity, "127.0.0.1:4201");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let desc = zero_protocol::zero_dns::HiddenServiceDescriptor::seal(
        &[ip],
        &identity.verifying_key,
        &identity.dh_pubkey,
        now,
        &identity.signing_key,
    )
    .unwrap();
    assert!(desc.verify());
    let ips = desc.open().unwrap();
    let svc_dh_pk = ips[0].x25519_pk;

    // Step 3: Client generates cookie and registers rendezvous circuit
    let cookie = RendezvousCookie::generate();
    let rp_id = [0xCCu8; 32];
    let pool = RendezvousCircuitPool::new();
    let req = RendezvousCircuitRequest {
        rp_signing_pk: rp_id,
        rp_x25519_pk: [0x20u8; 32],
        rp_address: "10.0.0.5:9001".to_string(),
        cookie,
        guard_spec: None,
        mix_spec: None,
        l2_vanguard_spec: None,
        l3_vanguard_spec: None,
    };
    pool.register_established(RendezvousCircuit::new_established(1, req));
    assert_eq!(pool.len(), 1);

    // Step 4-5: Client builds INTRODUCE2 payload and wraps in INTRODUCE1
    let (client_eph_sk, client_eph_pk, enc_payload) =
        build_introduce2_payload("10.0.0.5:9001", &rp_id, &cookie, &svc_dh_pk).unwrap();
    let i1 = HsMessage::Introduce1 {
        service_pubkey: identity.verifying_key,
        encrypted_payload: enc_payload.clone(),
    };
    assert_eq!(i1.to_bytes()[0], HS_MSG_INTRODUCE1);

    // Step 6: Intro point uses IntroRegistry to compute auth tag and sequence
    let reg = IntroRegistry::new();
    let svc_addr: std::net::SocketAddr = "127.0.0.1:4201".parse().unwrap();
    reg.register(
        identity.verifying_key,
        [0x11u8; 32],
        svc_addr,
        42,
        [0u8; 32],
    );
    let (seq, forwarded_to, cid, auth_tag) = reg
        .prepare_forward(&identity.verifying_key, 100, &enc_payload)
        .unwrap();
    assert_eq!(seq, 0);
    assert_eq!(forwarded_to, svc_addr);
    assert_eq!(cid, 42);

    let i2 = HsMessage::Introduce2 {
        encrypted_payload: enc_payload,
        intro_auth_tag: auth_tag,
        sequence: seq,
    };
    assert_eq!(i2.to_bytes()[0], HS_MSG_INTRODUCE2);

    // Step 7: Service sends RENDEZVOUS1 to RP
    let svc_eph_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let svc_eph_pk = x25519_dalek::PublicKey::from(&svc_eph_sk).to_bytes();
    let rz1_auth_tag = compute_rz1_auth_tag(&client_eph_pk, &svc_eph_sk, &cookie);

    // Step 8: RendezvousTable joins circuits
    let table = RendezvousTable::new();
    let client_cr = CircuitRef {
        addr: "10.0.0.1:9001".parse().unwrap(),
        circuit_id: 1,
        circuit_key: [0u8; 32],
    };
    let service_cr = CircuitRef {
        addr: "127.0.0.1:4201".parse().unwrap(),
        circuit_id: 42,
        circuit_key: [0u8; 32],
    };
    table.establish(cookie, client_cr.clone()).unwrap();
    let got_client = table.join(&cookie, service_cr.clone()).unwrap();
    assert_eq!(got_client, client_cr);

    // Step 9: Client receives RENDEZVOUS2 and verifies
    let rz2 = HsMessage::Rendezvous2 {
        service_eph_pk: svc_eph_pk,
        auth_tag: rz1_auth_tag,
    };
    assert_eq!(rz2.to_bytes()[0], HS_MSG_RENDEZVOUS2);
    let session = verify_rendezvous2_and_derive_keys(
        &client_eph_sk,
        &svc_dh_pk,
        &svc_eph_pk,
        &rz1_auth_tag,
        &cookie,
    )
    .expect("RENDEZVOUS2 must verify successfully");
    assert_ne!(session.k_cs, [0u8; 32]);
    assert_ne!(session.k_sc, [0u8; 32]);

    // Step 10: Session key installed in rendezvous circuit pool
    let cref = pool.find_by_cookie(&cookie).unwrap();
    {
        let mut c = cref.lock().unwrap();
        c.splice(session.k_cs);
    }
    let locked = cref.lock().unwrap();
    assert!(
        locked.is_spliced(),
        "circuit must be Spliced after full 10-step handshake"
    );
    assert_eq!(
        locked.session_key, session.k_cs,
        "session key must be installed in circuit"
    );
}

// ── IntroCircuitManager wired into R10B flow ──────────────────────────────────

#[test]
fn r10b_intro_circuit_manager_registers_ready_circuit() {
    let identity = make_identity();
    let mgr = IntroCircuitManager::new(identity.verifying_key);

    let req = IntroCircuitRequest {
        relay_signing_pk: [0x01u8; 32],
        relay_x25519_pk: [0x02u8; 32],
        relay_address: "10.0.0.1:9001".to_string(),
        service_signing_pk: identity.verifying_key,
        intro_auth_pk: [0x04u8; 32],
        guard_spec: None,
        mix_spec: None,
        l2_vanguard_spec: None,
        l3_vanguard_spec: None,
    };
    let c = IntroCircuit::new_ready(1, req);
    mgr.register_ready(c);

    assert_eq!(mgr.len(), 1);
    assert_eq!(mgr.ready_circuits().len(), 1);
}

#[test]
fn r10b_intro_circuit_records_introduce1() {
    let req = IntroCircuitRequest {
        relay_signing_pk: [0x01u8; 32],
        relay_x25519_pk: [0x02u8; 32],
        relay_address: "10.0.0.1:9001".to_string(),
        service_signing_pk: [0x03u8; 32],
        intro_auth_pk: [0x04u8; 32],
        guard_spec: None,
        mix_spec: None,
        l2_vanguard_spec: None,
        l3_vanguard_spec: None,
    };
    let mut c = IntroCircuit::new_ready(1, req);
    assert_eq!(c.introduce1_count, 0);
    c.record_introduce1();
    c.record_introduce1();
    c.record_introduce1();
    assert_eq!(c.introduce1_count, 3);
}

#[test]
fn r10b_pool_and_manager_co_exist_without_conflict() {
    let pool = RendezvousCircuitPool::new();
    let mgr = IntroCircuitManager::new([0u8; 32]);

    // Register 2 rendezvous circuits in pool
    for i in 1u32..=2 {
        let cookie = RendezvousCookie::generate();
        let req = RendezvousCircuitRequest {
            rp_signing_pk: [i as u8; 32],
            rp_x25519_pk: [0x20u8; 32],
            rp_address: format!("10.0.0.{}:9001", i),
            cookie,
            guard_spec: None,
            mix_spec: None,
            l2_vanguard_spec: None,
            l3_vanguard_spec: None,
        };
        pool.register_established(RendezvousCircuit::new_established(i, req));
    }

    // Register 3 intro circuits in manager
    for i in 1u32..=3 {
        let req = IntroCircuitRequest {
            relay_signing_pk: [i as u8; 32],
            relay_x25519_pk: [0x02u8; 32],
            relay_address: format!("10.0.0.{}:9001", i + 10),
            service_signing_pk: [0u8; 32],
            intro_auth_pk: [0u8; 32],
            guard_spec: None,
            mix_spec: None,
            l2_vanguard_spec: None,
            l3_vanguard_spec: None,
        };
        mgr.register_ready(IntroCircuit::new_ready(i + 100, req));
    }

    assert_eq!(pool.len(), 2);
    assert_eq!(mgr.len(), 3);
    assert_eq!(mgr.ready_circuits().len(), 3);
}
