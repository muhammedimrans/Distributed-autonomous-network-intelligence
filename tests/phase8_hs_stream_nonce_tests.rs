//! P4-5: the nonce discipline a duplex hidden-service stream needs.
//!
//! The single request/response exchange this replaces sealed its reply
//! under the *client's* message nonce, taken off the wire. With two
//! messages that is survivable. With a stream it is not — and it was
//! already unsafe, because the client chose the value.

use zero_protocol::hs_client::{open_msg, seal_msg, StreamCounters, MAX_STREAM_CHUNK};

#[test]
fn send_nonces_are_strictly_increasing_and_start_at_one() {
    let mut c = StreamCounters::new();
    let seq: Vec<u64> = (0..5).map(|_| c.next_send().unwrap()).collect();
    assert_eq!(seq, vec![1, 2, 3, 4, 5]);
}

#[test]
fn a_send_counter_never_derives_from_what_the_peer_sent() {
    // The bug this type exists to prevent: the reply used to reuse the
    // inbound nonce. Accepting inbound traffic must not move the send
    // counter at all, or a peer could steer it onto a value already used.
    let mut c = StreamCounters::new();
    assert!(c.accept_recv(9_000));
    assert!(c.accept_recv(9_001));
    assert_eq!(
        c.next_send(),
        Some(1),
        "inbound nonces must not influence the outbound counter"
    );
}

#[test]
fn a_repeated_receive_nonce_is_rejected() {
    let mut c = StreamCounters::new();
    assert!(c.accept_recv(1));
    assert!(!c.accept_recv(1), "an exact repeat is a replay");
    assert!(c.accept_recv(2));
    assert!(!c.accept_recv(2));
}

#[test]
fn an_out_of_order_receive_nonce_is_rejected() {
    let mut c = StreamCounters::new();
    assert!(c.accept_recv(10));
    assert!(!c.accept_recv(9), "a lower nonce is a reorder or a replay");
    assert!(!c.accept_recv(1));
    assert!(c.accept_recv(11));
    assert_eq!(c.last_accepted(), Some(11));
}

#[test]
fn gaps_are_allowed_because_a_dropped_cell_is_not_an_attack() {
    // Cells can be lost; the rule is "strictly newer", not "exactly the
    // next one". Requiring contiguity would turn one lost cell into a
    // permanently stuck stream.
    let mut c = StreamCounters::new();
    assert!(c.accept_recv(1));
    assert!(c.accept_recv(50));
    assert!(c.accept_recv(51));
}

#[test]
fn the_send_counter_stops_rather_than_wrapping() {
    // Wrapping would restart at a nonce already used under this key,
    // which is the exact failure the type exists to prevent. The last
    // nonce is handed out, and then the counter refuses forever rather
    // than returning to 0.
    let mut c = StreamCounters::at_nonce_limit();
    assert_eq!(c.next_send(), Some(u64::MAX), "the final nonce is usable");
    assert_eq!(c.next_send(), None, "and then the stream must stop");
    assert_eq!(c.next_send(), None, "exhaustion is permanent, not a blip");
}

#[test]
fn a_message_opens_only_under_its_own_key_and_nonce() {
    let key_a = [0x11u8; 32];
    let key_b = [0x22u8; 32];
    let msg = b"hidden service application data";

    let ct = seal_msg(&key_a, 7, msg).expect("seal");
    assert_eq!(open_msg(&key_a, 7, &ct).as_deref(), Some(&msg[..]));
    assert!(
        open_msg(&key_a, 8, &ct).is_none(),
        "a different nonce must not open it"
    );
    assert!(
        open_msg(&key_b, 7, &ct).is_none(),
        "a different key must not open it"
    );
}

#[test]
fn the_two_directions_use_different_keys_so_counters_may_coincide() {
    // Each direction has its own key, so both counting from 1 is safe —
    // (k_cs, 1) and (k_sc, 1) are different (key, nonce) pairs. This test
    // pins that reading, because it is the reason per-direction counters
    // are correct rather than merely convenient.
    let k_cs = [0xAAu8; 32];
    let k_sc = [0xBBu8; 32];
    let up = seal_msg(&k_cs, 1, b"client to service").unwrap();
    let down = seal_msg(&k_sc, 1, b"service to client").unwrap();

    assert_ne!(up, down);
    assert!(open_msg(&k_sc, 1, &up).is_none());
    assert!(open_msg(&k_cs, 1, &down).is_none());
    assert_eq!(
        open_msg(&k_cs, 1, &up).as_deref(),
        Some(&b"client to service"[..])
    );
}

#[test]
fn a_sealed_chunk_fits_in_one_control_cell() {
    // MAX_STREAM_CHUNK plus the 8-byte frame nonce and the 16-byte AEAD
    // tag has to fit a control-cell body, or the relay would fail at run
    // time on full-size reads only — the worst kind of bug to find late.
    let key = [0x5Au8; 32];
    let ct = seal_msg(&key, 1, &vec![0u8; MAX_STREAM_CHUNK]).expect("seal a full chunk");
    let framed = 8 + ct.len();
    assert!(
        framed <= zero_protocol::onion_fwd::MAX_IP_PACKET_LEN,
        "a framed full-size chunk is {framed} bytes, over the {} byte cell body limit",
        zero_protocol::onion_fwd::MAX_IP_PACKET_LEN
    );
}

#[test]
fn an_empty_message_still_seals_and_opens() {
    // A zero-length read is EOF at the socket layer, but an empty
    // application message must not be a crypto error if one ever arrives.
    let key = [0x33u8; 32];
    let ct = seal_msg(&key, 1, b"").expect("seal empty");
    assert_eq!(open_msg(&key, 1, &ct).as_deref(), Some(&b""[..]));
}

#[test]
fn a_tampered_ciphertext_does_not_open() {
    let key = [0x44u8; 32];
    let mut ct = seal_msg(&key, 3, b"payload").unwrap();
    ct[0] ^= 0x01;
    assert!(open_msg(&key, 3, &ct).is_none());
}
