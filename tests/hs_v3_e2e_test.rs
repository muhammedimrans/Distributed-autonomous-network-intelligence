//! End-to-end V3-native hidden-service flow, in process, with real crypto
//! (ADR 0039; progress P4-2 + P4-4 protocol proof, and P4-7 in-process).
//!
//! Composes the pieces that a live deployment wires across processes —
//! the frozen introduce/rendezvous key agreement (`hs_client`,
//! `hidden_service`), the V3 control framing (`hs_control`), the relay
//! terminal-hop control + splice (`hs_relay_v3`), and the real V3 onion
//! layers (`onion_fwd`/`onion_bwd`) — and drives the whole connection flow:
//!
//!   service registers at the intro point → client introduces → service
//!   joins the rendezvous point → RP splices the two circuits → the client
//!   and service exchange application data, end-to-end sealed, over the
//!   splice, in both directions.
//!
//! Each "circuit" is one hop (the terminal relay is the only hop) so the
//! onion round-trip is exercised for real without a full telescoped build;
//! the multi-hop build is the existing telescoping V3 builder (ADR 0028),
//! unchanged. Proves the relay never sees the e2e plaintext.
//!
//! Gated on dev-fixtures only because it is a heavy composed test, not
//! because it needs fixtures.
#![cfg(feature = "dev-fixtures")]

use zero_protocol::handshake_engine::V3SessionKeys;
use zero_protocol::hidden_service::{HiddenService, HiddenServiceConfig, HsIdentity};
use zero_protocol::hs_control::{IntroControl, RendezvousControl};
use zero_protocol::hs_relay_v3::{build_backward, HsRelayState};
use zero_protocol::zero_dns::RendezvousCookie;
use zero_protocol::{hs_client, onion_bwd, onion_fwd};

/// One-hop circuit: the client's exit-layer keys are also the terminal
/// relay's session keys (the relay is the only hop).
fn circuit_keys(seed: u8) -> V3SessionKeys {
    V3SessionKeys::derive(&[seed; 64], &[seed ^ 0x33; 32], 0, 0)
}

/// Client sends `body` (with `flags`) as a forward DATA cell; the terminal
/// relay peels its layer and recovers the exit inner `(flags, body)`.
fn client_to_relay(
    keys: &V3SessionKeys,
    cid: [u8; 8],
    seq: u64,
    flags: u16,
    body: &[u8],
) -> (u16, Vec<u8>) {
    let payload = onion_fwd::build_client_forward_payload_with_flags(
        std::slice::from_ref(keys),
        0,
        seq,
        body,
        flags,
    )
    .unwrap();
    let cell = onion_fwd::build_forward_data_cell(keys, cid, 0, seq, payload);
    let mut cell = cell;
    onion_fwd::peel_forward_layer(keys, 0, &mut cell).unwrap();
    let (hdr, inner) = onion_fwd::recover_exit_payload(keys, 0, &cell).unwrap();
    (hdr.flags, inner)
}

/// The relay builds a backward cell for `send` and the circuit's client
/// opens it, yielding `(flags, body)`.
fn relay_to_client(
    keys: &V3SessionKeys,
    cid: [u8; 8],
    seq: u64,
    send: &zero_protocol::hs_relay_v3::BackwardSend,
) -> (u16, Vec<u8>) {
    let cell = build_backward(keys, &keys.hdr, 0, cid, seq, send).unwrap();
    let (hdr, body) =
        onion_bwd::client_peel_and_open_return_cell(std::slice::from_ref(keys), &cell).unwrap();
    (hdr.flags, body)
}

#[tokio::test]
async fn v3_hidden_service_full_flow_end_to_end() {
    // ── Actors ────────────────────────────────────────────────────────────
    let service = HiddenService::new(
        HiddenServiceConfig {
            domain: "secret.zero".into(),
            local_port: 8080,
            max_sessions: 16,
        },
        HsIdentity::generate(),
    );
    let svc_dh_pubkey = service.identity.dh_pubkey;

    // One-hop circuits: client↔IP, service↔IP, client↔RP, service↔RP.
    let k_client_ip = circuit_keys(0x11);
    let k_service_ip = circuit_keys(0x22);
    let k_client_rp = circuit_keys(0x33);
    let k_service_rp = circuit_keys(0x44);
    let (client_ip_cid, service_ip_cid) = ([1u8; 8], [2u8; 8]);
    let (client_rp_cid, service_rp_cid) = ([3u8; 8], [4u8; 8]);

    let mut ip = HsRelayState::new(); // introduction point
    let mut rp = HsRelayState::new(); // rendezvous point
    let now = std::time::Instant::now();

    // ── 1. Service registers at the intro point (forward INTRO cell) ────────
    let (flags, body) = client_to_relay(
        &k_service_ip,
        service_ip_cid,
        1,
        onion_fwd::FLAG_INTRO,
        &IntroControl::Register {
            service_pubkey: svc_dh_pubkey,
            intro_auth_pubkey: [0x9; 32],
        }
        .encode(),
    );
    assert_eq!(flags, onion_fwd::FLAG_INTRO);
    let acks = ip.on_intro(service_ip_cid, &body, now);
    assert_eq!(acks.len(), 1, "RegisterAck");
    let (aflags, abody) = relay_to_client(&k_service_ip, service_ip_cid, 1, &acks[0]);
    assert_eq!(aflags, onion_fwd::FLAG_INTRO);
    assert!(matches!(
        IntroControl::decode(&abody),
        Some(IntroControl::RegisterAck { .. })
    ));

    // ── 2. Client deposits its rendezvous cookie at the RP ──────────────────
    let cookie = RendezvousCookie::generate();
    let rp_addr = "203.0.113.7:9000";
    let rp_node_id = [0xEE; 32];
    let (_f, ebody) = client_to_relay(
        &k_client_rp,
        client_rp_cid,
        1,
        onion_fwd::FLAG_RENDEZVOUS,
        &RendezvousControl::Establish { cookie: cookie.0 }.encode(),
    );
    let est = rp.on_rendezvous(client_rp_cid, &ebody, now);
    assert!(matches!(
        RendezvousControl::decode(&est[0].body),
        Some(RendezvousControl::Established { .. })
    ));

    // ── 3. Client introduces (forward INTRO cell to the IP) ─────────────────
    let (client_eph_sk, _client_eph_pk, introduce_payload) =
        hs_client::build_introduce2_payload(rp_addr, &rp_node_id, &cookie, &svc_dh_pubkey).unwrap();
    let (_f, ibody) = client_to_relay(
        &k_client_ip,
        client_ip_cid,
        2,
        onion_fwd::FLAG_INTRO,
        &IntroControl::Introduce {
            service_pubkey: svc_dh_pubkey,
            payload: introduce_payload,
        }
        .encode(),
    );
    // IP forwards INTRODUCE to the registered service circuit (backward).
    let fwd = ip.on_intro(client_ip_cid, &ibody, now);
    assert_eq!(fwd.len(), 1);
    assert_eq!(fwd[0].cid, service_ip_cid, "forwarded to the service");
    let (fflags, fbody) = relay_to_client(&k_service_ip, service_ip_cid, 2, &fwd[0]);
    assert_eq!(fflags, onion_fwd::FLAG_INTRO);
    let Some(IntroControl::Introduce { payload, .. }) = IntroControl::decode(&fbody) else {
        panic!("service must receive INTRODUCE");
    };

    // ── 4. Service processes the introduction, agrees keys ──────────────────
    let decrypted = service.handle_introduce2(&payload).await.unwrap();
    assert_eq!(decrypted.cookie.0, cookie.0);
    assert_eq!(decrypted.rp_addr, rp_addr);
    let svc_eph_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let svc_eph_pk = x25519_dalek::PublicKey::from(&svc_eph_sk).to_bytes();
    let auth_tag = HiddenService::compute_rendezvous1_auth(
        &svc_eph_sk,
        &decrypted.client_eph_pk,
        &decrypted.cookie,
    );
    let (svc_k_cs, svc_k_sc) = HiddenService::derive_session_keys_service(
        &service.identity.dh_secret,
        &svc_eph_sk,
        &decrypted.client_eph_pk,
        &decrypted.cookie,
    );

    // ── 5. Service joins the rendezvous point (forward RENDEZVOUS cell) ─────
    let (_f, jbody) = client_to_relay(
        &k_service_rp,
        service_rp_cid,
        1,
        onion_fwd::FLAG_RENDEZVOUS,
        &RendezvousControl::Join {
            cookie: cookie.0,
            service_eph_pk: svc_eph_pk,
            auth_tag,
        }
        .encode(),
    );
    let joins = rp.on_rendezvous(service_rp_cid, &jbody, now);
    assert_eq!(joins.len(), 2, "Deliver→client and Joined→service");
    // RP is now splicing the two circuits.
    assert_eq!(rp.spliced_peer(&client_rp_cid), Some(service_rp_cid));

    // ── 6. Client receives RV_DELIVER, verifies, agrees the same keys ───────
    let deliver = joins.iter().find(|a| a.cid == client_rp_cid).unwrap();
    let (dflags, dbody) = relay_to_client(&k_client_rp, client_rp_cid, 2, deliver);
    assert_eq!(dflags, onion_fwd::FLAG_RENDEZVOUS);
    let Some(RendezvousControl::Deliver {
        service_eph_pk: got_eph,
        auth_tag: got_tag,
    }) = RendezvousControl::decode(&dbody)
    else {
        panic!("client must receive RV_DELIVER");
    };
    let session = hs_client::verify_rendezvous2_and_derive_keys(
        &client_eph_sk,
        &svc_dh_pubkey,
        &got_eph,
        &got_tag,
        &cookie,
    )
    .expect("client verifies the service's auth tag");
    assert_eq!(session.k_cs, svc_k_cs, "both sides agree on k_cs");
    assert_eq!(session.k_sc, svc_k_sc, "both sides agree on k_sc");

    // ── 7. Application data, end-to-end sealed, over the splice ─────────────
    // Client → service.
    let request = b"GET / HTTP/1.1\r\nHost: secret.zero\r\n\r\n";
    let sealed = hs_client::encrypt_cs(&session.k_cs, 1, request).unwrap();
    let (fflags, at_rp) = client_to_relay(&k_client_rp, client_rp_cid, 3, 0, &sealed);
    assert_eq!(fflags, 0, "application data carries no HS flag");
    assert_ne!(at_rp, request, "the RP holds only e2e ciphertext");
    let cross = rp.splice_forward(&client_rp_cid, &at_rp).unwrap();
    assert_eq!(cross.cid, service_rp_cid);
    let (_bf, at_service) = relay_to_client(&k_service_rp, service_rp_cid, 2, &cross);
    let got = hs_client::decrypt_cs(&svc_k_cs, 1, &at_service).unwrap();
    assert_eq!(
        got, request,
        "service recovers the exact request end to end"
    );

    // Service → client.
    let response = b"HTTP/1.1 200 OK\r\n\r\nhello from a v3 hidden service";
    let sealed_r = hs_client::encrypt_sc(&svc_k_sc, 1, response).unwrap();
    let (_f, at_rp2) = client_to_relay(&k_service_rp, service_rp_cid, 3, 0, &sealed_r);
    assert_ne!(at_rp2, response, "RP never sees the response plaintext");
    let cross_r = rp.splice_forward(&service_rp_cid, &at_rp2).unwrap();
    assert_eq!(cross_r.cid, client_rp_cid);
    let (_bf, at_client) = relay_to_client(&k_client_rp, client_rp_cid, 4, &cross_r);
    let got_r = hs_client::decrypt_sc(&session.k_sc, 1, &at_client).unwrap();
    assert_eq!(
        got_r, response,
        "client recovers the exact response end to end"
    );
}
