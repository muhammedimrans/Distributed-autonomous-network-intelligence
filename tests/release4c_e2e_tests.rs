//! Release 4C — End-to-end hidden service integration tests.
//!
//! These tests validate the complete client→service path:
//!   publish descriptor → lookup descriptor → INTRODUCE1/2 handshake
//!   → RENDEZVOUS2 → session keys → encrypted data forwarding → teardown.

use zero_protocol::{
    hidden_service::{HiddenService, HiddenServiceConfig, HsIdentity},
    hs_client::{
        build_introduce2_payload, decrypt_sc, encrypt_cs, verify_rendezvous2_and_derive_keys,
    },
    hs_listener::{hs_port_for_domain, read_hs_frame, write_hs_frame},
    packet::HsMessage,
    zero_dns::{HiddenServiceDescriptor, IntroductionPoint, RendezvousCookie},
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

// ── 1. Descriptor publish and lookup (unit, no DHT) ──────────────────────────

#[test]
fn descriptor_seal_and_verify() {
    let identity = make_identity();
    let ip = make_intro_point(&identity, "127.0.0.1:4201");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let desc = HiddenServiceDescriptor::seal(
        std::slice::from_ref(&ip),
        &identity.verifying_key,
        &identity.dh_pubkey,
        now,
        &identity.signing_key,
    )
    .expect("seal must succeed with MIN_INTRO_POINTS=1");

    assert!(desc.verify(), "sealed descriptor must verify");
    let ips = desc.open().expect("open must succeed");
    assert_eq!(ips.len(), 1, "must recover 1 intro point");
    assert_eq!(ips[0].address, "127.0.0.1:4201");
    assert_eq!(ips[0].x25519_pk, identity.dh_pubkey);
}

#[test]
fn descriptor_round_trip_bytes() {
    let identity = make_identity();
    let ip = make_intro_point(&identity, "10.0.0.1:4200");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let desc = HiddenServiceDescriptor::seal(
        &[ip],
        &identity.verifying_key,
        &identity.dh_pubkey,
        now,
        &identity.signing_key,
    )
    .unwrap();

    let bytes = desc.to_bytes();
    let desc2 = HiddenServiceDescriptor::from_bytes(&bytes).expect("round-trip must succeed");
    assert!(desc2.verify());
    assert_eq!(desc.service_pubkey, desc2.service_pubkey);
    assert_eq!(desc.service_dh_pubkey, desc2.service_dh_pubkey);
}

// ── 2. Introduction flow ──────────────────────────────────────────────────────

#[test]
fn introduce2_payload_decrypts_correctly() {
    let identity = make_identity();
    let cookie = RendezvousCookie::generate();
    let rp_node_id = [0xABu8; 32];

    let (_client_eph_sk, _client_eph_pk, enc_payload) =
        build_introduce2_payload("127.0.0.1:9001", &rp_node_id, &cookie, &identity.dh_pubkey)
            .expect("build must succeed");

    // Simulate HS side: create HiddenService and decrypt
    let config = HiddenServiceConfig {
        domain: "test.zero".into(),
        local_port: 8080,
        max_sessions: 10,
    };
    let hs = HiddenService::new(config, identity);

    let rt = tokio::runtime::Runtime::new().unwrap();
    let decrypted = rt
        .block_on(hs.handle_introduce2(&enc_payload))
        .expect("INTRODUCE2 must decrypt successfully");

    assert_eq!(decrypted.rp_addr, "127.0.0.1:9001");
    assert_eq!(decrypted.rp_node_id, rp_node_id);
    assert_eq!(decrypted.cookie.0, cookie.0);
}

#[test]
fn introduce2_replay_rejected() {
    let identity = make_identity();
    let cookie = RendezvousCookie::generate();
    let rp_node_id = [0xBBu8; 32];

    let (_, _, enc_payload) =
        build_introduce2_payload("127.0.0.1:9002", &rp_node_id, &cookie, &identity.dh_pubkey)
            .unwrap();

    let config = HiddenServiceConfig {
        domain: "replay.zero".into(),
        local_port: 8080,
        max_sessions: 10,
    };
    let hs = HiddenService::new(config, identity);

    let rt = tokio::runtime::Runtime::new().unwrap();
    // First decryption succeeds.
    assert!(
        rt.block_on(hs.handle_introduce2(&enc_payload)).is_some(),
        "first decryption must succeed"
    );
    // Second decryption with identical ciphertext (same nonce) must be rejected.
    assert!(
        rt.block_on(hs.handle_introduce2(&enc_payload)).is_none(),
        "replay must be rejected"
    );
}

// ── 3. Rendezvous handshake and session key derivation ───────────────────────

#[test]
fn rendezvous_handshake_derives_matching_keys() {
    let svc_identity = make_identity();
    let cookie = RendezvousCookie::generate();
    let rp_node_id = [0xCCu8; 32];

    // Client builds INTRODUCE2.
    let (client_eph_sk, client_eph_pk_bytes, enc_payload) = build_introduce2_payload(
        "127.0.0.1:9003",
        &rp_node_id,
        &cookie,
        &svc_identity.dh_pubkey,
    )
    .unwrap();

    // Service decrypts INTRODUCE2.
    let config = HiddenServiceConfig {
        domain: "rz.zero".into(),
        local_port: 8080,
        max_sessions: 10,
    };
    let hs = HiddenService::new(config, svc_identity.clone());
    let rt = tokio::runtime::Runtime::new().unwrap();
    let decrypted = rt.block_on(hs.handle_introduce2(&enc_payload)).unwrap();

    // Service generates ephemeral key and computes auth tag.
    let svc_eph_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let svc_eph_pk = x25519_dalek::PublicKey::from(&svc_eph_sk).to_bytes();
    let auth_tag =
        HiddenService::compute_rendezvous1_auth(&svc_eph_sk, &decrypted.client_eph_pk, &cookie);

    // Client verifies auth tag and derives session keys.
    let session = verify_rendezvous2_and_derive_keys(
        &client_eph_sk,
        &svc_identity.dh_pubkey,
        &svc_eph_pk,
        &auth_tag,
        &cookie,
    )
    .expect("auth verification must succeed");

    // Compute session keys manually from the service perspective.
    let client_pk = x25519_dalek::PublicKey::from(client_eph_pk_bytes);
    let dh1_svc = svc_identity.dh_secret.diffie_hellman(&client_pk);
    let dh2_svc = svc_eph_sk.diffie_hellman(&client_pk);
    use blake2::{Blake2b, Digest};
    type B256 = Blake2b<blake2::digest::consts::U32>;
    let mut mh = B256::new();
    mh.update(b"zero-hs-v1-handshake");
    mh.update(dh1_svc.as_bytes());
    mh.update(dh2_svc.as_bytes());
    mh.update(cookie.0);
    let master: [u8; 32] = mh.finalize().into();
    let mut ch = B256::new();
    ch.update(b"zero-hs-v1-cs");
    ch.update(master);
    let k_cs_svc_computed: [u8; 32] = ch.finalize().into();
    let mut sh = B256::new();
    sh.update(b"zero-hs-v1-sc");
    sh.update(master);
    let k_sc_svc_computed: [u8; 32] = sh.finalize().into();

    // Client's k_cs must equal service's k_cs_svc_computed (both are client→service key).
    assert_eq!(
        session.k_cs, k_cs_svc_computed,
        "k_cs must match between client and service"
    );
    assert_eq!(
        session.k_sc, k_sc_svc_computed,
        "k_sc must match between client and service"
    );
}

#[test]
fn bad_auth_tag_rejects_rendezvous2() {
    let client_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let svc_static_pk = [0x55u8; 32];
    let svc_eph_pk = [0x66u8; 32];
    let bad_tag = [0xFFu8; 32];
    let cookie = RendezvousCookie::generate();
    assert!(
        verify_rendezvous2_and_derive_keys(
            &client_sk,
            &svc_static_pk,
            &svc_eph_pk,
            &bad_tag,
            &cookie
        )
        .is_none(),
        "bad auth tag must be rejected"
    );
}

// ── 4. Encrypted data forwarding ─────────────────────────────────────────────

#[test]
fn encrypt_decrypt_roundtrip_cs() {
    let k = [0x11u8; 32];
    let data = b"GET / HTTP/1.1\r\nHost: blog.zero\r\n\r\n";
    let ct = encrypt_cs(&k, 0, data).unwrap();
    let pt = decrypt_sc(&k, 0, &ct).unwrap();
    assert_eq!(pt, data);
}

#[test]
fn encrypt_decrypt_roundtrip_sc() {
    let k = [0x22u8; 32];
    let data = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    let ct = encrypt_cs(&k, 7, data).unwrap();
    let pt = decrypt_sc(&k, 7, &ct).unwrap();
    assert_eq!(pt, data);
}

#[test]
fn sequential_nonces_distinct_ciphertext() {
    let k = [0x33u8; 32];
    let data = b"same plaintext every time";
    let ct0 = encrypt_cs(&k, 0, data).unwrap();
    let ct1 = encrypt_cs(&k, 1, data).unwrap();
    let ct2 = encrypt_cs(&k, 2, data).unwrap();
    assert_ne!(ct0, ct1, "nonce 0 and 1 must produce different ciphertexts");
    assert_ne!(ct1, ct2, "nonce 1 and 2 must produce different ciphertexts");
}

#[test]
fn wrong_nonce_decryption_fails() {
    let k = [0x44u8; 32];
    let ct = encrypt_cs(&k, 3, b"data").unwrap();
    assert!(
        decrypt_sc(&k, 4, &ct).is_none(),
        "wrong nonce must fail decryption"
    );
}

#[test]
fn wrong_key_decryption_fails() {
    let k1 = [0x55u8; 32];
    let k2 = [0x56u8; 32];
    let ct = encrypt_cs(&k1, 0, b"secret").unwrap();
    assert!(
        decrypt_sc(&k2, 0, &ct).is_none(),
        "wrong key must fail decryption"
    );
}

// ── 5. Full TCP hidden service handshake over loopback ───────────────────────

#[tokio::test]
async fn e2e_hs_tcp_handshake_and_proxy() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    // Bind a fake "local service" (echoes data back).
    let local_svc = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_port = local_svc.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut conn, _) = local_svc.accept().await.unwrap();
        let mut buf = vec![0u8; 4096];
        loop {
            let n = conn.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            let _ = conn.write_all(&buf[..n]).await;
        }
    });

    // Bind the HS listener.
    let identity = HsIdentity::generate();
    let hs_listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hs_port = hs_listen.local_addr().unwrap().port();
    let identity_svc = identity.clone();

    tokio::spawn(async move {
        let (stream, _) = hs_listen.accept().await.unwrap();
        let _ = zero_protocol::hs_listener::handle_hs_connection(
            stream,
            identity_svc,
            local_port,
            None,
        )
        .await;
    });

    // Give listener a moment to be ready.
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    // Client side: connect to HS, perform handshake.
    let mut conn = TcpStream::connect(format!("127.0.0.1:{}", hs_port))
        .await
        .unwrap();
    let cookie = RendezvousCookie::generate();
    let rp_node_id = identity.dh_pubkey;

    let (client_eph_sk, _client_eph_pk, enc_payload) =
        build_introduce2_payload("127.0.0.1:0", &rp_node_id, &cookie, &identity.dh_pubkey).unwrap();

    let introduce1 = HsMessage::Introduce1 {
        service_pubkey: identity.verifying_key,
        encrypted_payload: enc_payload,
    };
    write_hs_frame(&mut conn, &introduce1.to_bytes())
        .await
        .unwrap();

    // Read Rendezvous2.
    let frame = read_hs_frame(&mut conn).await.unwrap();
    let msg = HsMessage::from_bytes(&frame).unwrap();
    let (svc_eph_pk, auth_tag) = match msg {
        HsMessage::Rendezvous2 {
            service_eph_pk,
            auth_tag,
        } => (service_eph_pk, auth_tag),
        other => panic!("expected Rendezvous2, got {:?}", other),
    };

    let session = verify_rendezvous2_and_derive_keys(
        &client_eph_sk,
        &identity.dh_pubkey,
        &svc_eph_pk,
        &auth_tag,
        &cookie,
    )
    .expect("rendezvous2 verification must succeed");

    // Send encrypted data.
    let msg_data = b"hello hidden service";
    let ct = encrypt_cs(&session.k_cs, 0, msg_data).unwrap();
    let len_be = (ct.len() as u32).to_be_bytes();
    conn.write_all(&len_be).await.unwrap();
    conn.write_all(&ct).await.unwrap();

    // Read encrypted echo response.
    let mut len_buf = [0u8; 4];
    conn.read_exact(&mut len_buf).await.unwrap();
    let resp_len = u32::from_be_bytes(len_buf) as usize;
    let mut resp_ct = vec![0u8; resp_len];
    conn.read_exact(&mut resp_ct).await.unwrap();

    let resp_plain = decrypt_sc(&session.k_sc, 0, &resp_ct).expect("decrypt must succeed");
    assert_eq!(resp_plain, msg_data, "echo response must match sent data");
}

// ── 6. HS port formula ───────────────────────────────────────────────────────

#[test]
fn hs_port_in_range_for_all_zero_domains() {
    let domains = [
        "blog.zero",
        "wallet.zero",
        "shop.zero",
        "test.zero",
        "x.zero",
    ];
    for d in &domains {
        let p = hs_port_for_domain(d);
        assert!(
            (4200..4400).contains(&p),
            "port {} out of range for {}",
            p,
            d
        );
    }
}

#[test]
fn hs_port_is_deterministic() {
    assert_eq!(
        hs_port_for_domain("myblog.zero"),
        hs_port_for_domain("myblog.zero")
    );
}

// ── 7. Identity persistence ───────────────────────────────────────────────────

#[test]
fn load_or_generate_is_stable() {
    // Load twice — must return the same identity (same keys).
    let id1 = HsIdentity::load_or_generate("test-stability.zero");
    let id2 = HsIdentity::load_or_generate("test-stability.zero");
    assert_eq!(
        id1.verifying_key, id2.verifying_key,
        "verifying key must be stable across loads"
    );
    assert_eq!(
        id1.dh_pubkey, id2.dh_pubkey,
        "dh_pubkey must be stable across loads"
    );
}

#[test]
fn different_domains_get_different_identities() {
    let id1 = HsIdentity::load_or_generate("domain-a-unique-1234.zero");
    let id2 = HsIdentity::load_or_generate("domain-b-unique-5678.zero");
    assert_ne!(
        id1.verifying_key, id2.verifying_key,
        "different domains must have different signing keys"
    );
}
