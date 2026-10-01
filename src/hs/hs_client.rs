//! Client-side hidden service connection for Release 4.
#![allow(dead_code)]
#![allow(clippy::needless_borrows_for_generic_args)]

use crate::zero_dns::RendezvousCookie;
use subtle::ConstantTimeEq;

/// Session keys for an established rendezvous connection.
#[derive(Clone)]
pub struct HsSession {
    pub k_cs: [u8; 32], // client → service encryption key
    pub k_sc: [u8; 32], // service → client encryption key
    pub cookie: RendezvousCookie,
}

/// Build the INTRODUCE2 encrypted payload that the intro point will forward to the service.
///
/// Returns (client_eph_sk, client_eph_pk, encrypted_payload) where encrypted_payload is
/// client_eph_pk(32) || xchacha20poly1305_ciphertext(plaintext || tag).
/// The caller must retain client_eph_sk to pass to verify_rendezvous2_and_derive_keys later.
///
/// Plaintext layout:
///   rp_addr_len(1) || rp_addr || rp_node_id(32) || cookie(32)
///   || client_eph_pk(32) || timestamp:8LE || nonce:32
pub fn build_introduce2_payload(
    rp_addr: &str,
    rp_node_id: &[u8; 32],
    cookie: &RendezvousCookie,
    service_dh_pubkey: &[u8; 32],
) -> Option<(x25519_dalek::StaticSecret, [u8; 32], Vec<u8>)> {
    use blake2::{digest::VariableOutput, Blake2bVar};
    use blake2::{Blake2b, Digest};
    use chacha20poly1305::{aead::Aead, Key, KeyInit, XChaCha20Poly1305, XNonce};
    use rand::RngCore;
    use std::io::Write;
    type Blake2b256 = Blake2b<blake2::digest::consts::U32>;

    let client_eph_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let client_eph_pk = x25519_dalek::PublicKey::from(&client_eph_sk).to_bytes();

    // Derive encryption key
    let svc_pk = x25519_dalek::PublicKey::from(*service_dh_pubkey);
    let ek = client_eph_sk.diffie_hellman(&svc_pk);
    let mut kh = Blake2b256::new();
    kh.update(b"zero-hs-v1-introduce2-enc");
    kh.update(ek.as_bytes());
    let enc_key: [u8; 32] = kh.finalize().into();

    // Derive nonce
    let mut nh = Blake2bVar::new(24).ok()?;
    nh.write_all(b"zero-hs-v1-introduce2-nonce").unwrap();
    nh.write_all(&client_eph_pk).unwrap();
    let mut nonce_bytes = [0u8; 24];
    nh.finalize_variable(&mut nonce_bytes[..]).ok()?;

    // Build plaintext
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut nonce_rand = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut nonce_rand);
    let rp_bytes = rp_addr.as_bytes();
    let mut plain = Vec::new();
    plain.push(rp_bytes.len() as u8);
    plain.extend_from_slice(rp_bytes);
    plain.extend_from_slice(rp_node_id);
    plain.extend_from_slice(&cookie.0);
    plain.extend_from_slice(&client_eph_pk);
    plain.extend_from_slice(&ts.to_le_bytes());
    plain.extend_from_slice(&nonce_rand);

    let cipher = XChaCha20Poly1305::new(&Key::from(enc_key));
    let nonce = XNonce::from(nonce_bytes);
    let ciphertext = cipher.encrypt(&nonce, plain.as_slice()).ok()?;

    // Prepend client_eph_pk to encrypted payload (so service can do ECDH)
    let mut payload = Vec::with_capacity(32 + ciphertext.len());
    payload.extend_from_slice(&client_eph_pk);
    payload.extend_from_slice(&ciphertext);

    Some((client_eph_sk, client_eph_pk, payload))
}

/// Verify the RENDEZVOUS2 auth tag from the service.
/// Returns the derived session keys on success.
pub fn verify_rendezvous2_and_derive_keys(
    client_eph_sk: &x25519_dalek::StaticSecret,
    service_static_dh_pk: &[u8; 32],
    service_eph_pk: &[u8; 32],
    auth_tag: &[u8; 32],
    cookie: &RendezvousCookie,
) -> Option<HsSession> {
    use blake2::{Blake2b, Digest};
    type Blake2b256 = Blake2b<blake2::digest::consts::U32>;

    // Verify auth_tag
    let dh2 = client_eph_sk.diffie_hellman(&x25519_dalek::PublicKey::from(*service_eph_pk));
    let mut ah = Blake2b256::new();
    ah.update(b"zero-hs-v1-rz1-auth");
    ah.update(dh2.as_bytes());
    ah.update(&cookie.0);
    let expected: [u8; 32] = ah.finalize().into();
    if !bool::from(auth_tag.ct_eq(&expected)) {
        eprintln!("[hs_client] RENDEZVOUS2 auth tag mismatch");
        return None;
    }

    // Derive session keys
    let dh1 = client_eph_sk.diffie_hellman(&x25519_dalek::PublicKey::from(*service_static_dh_pk));
    let mut mh = Blake2b256::new();
    mh.update(b"zero-hs-v1-handshake");
    mh.update(dh1.as_bytes());
    mh.update(dh2.as_bytes());
    mh.update(&cookie.0);
    let master: [u8; 32] = mh.finalize().into();

    let mut ch = Blake2b256::new();
    ch.update(b"zero-hs-v1-cs");
    ch.update(&master);
    let k_cs: [u8; 32] = ch.finalize().into();
    let mut sh = Blake2b256::new();
    sh.update(b"zero-hs-v1-sc");
    sh.update(&master);
    let k_sc: [u8; 32] = sh.finalize().into();

    Some(HsSession {
        k_cs,
        k_sc,
        cookie: *cookie,
    })
}

/// Largest plaintext chunk a stream relay puts in one cell.
///
/// A control cell body is at most `onion_fwd::MAX_IP_PACKET_LEN` (1264 B);
/// a frame costs 8 bytes of message nonce and the AEAD costs a 16-byte
/// tag, leaving 1240. 1024 is the round number under that, with headroom
/// so a future framing field cannot silently push a chunk over the edge
/// and start failing at run time.
pub const MAX_STREAM_CHUNK: usize = 1024;

/// Seal one application message under `key` at `msg_nonce`.
///
/// Direction-agnostic. The four `encrypt_cs`/`decrypt_cs`/`encrypt_sc`/
/// `decrypt_sc` helpers differ only in which key they are handed — the
/// nonce derivation and cipher are identical — so they all delegate here
/// rather than repeating it four times.
pub fn seal_msg(key: &[u8; 32], msg_nonce: u64, data: &[u8]) -> Option<Vec<u8>> {
    use chacha20poly1305::{aead::Aead, Key, KeyInit, XChaCha20Poly1305, XNonce};
    let nb = msg_nonce_bytes(key, msg_nonce)?;
    let cipher = XChaCha20Poly1305::new(&Key::from(*key));
    cipher.encrypt(&XNonce::from(nb), data).ok()
}

/// Open one application message sealed by [`seal_msg`].
pub fn open_msg(key: &[u8; 32], msg_nonce: u64, data: &[u8]) -> Option<Vec<u8>> {
    use chacha20poly1305::{aead::Aead, Key, KeyInit, XChaCha20Poly1305, XNonce};
    let nb = msg_nonce_bytes(key, msg_nonce)?;
    let cipher = XChaCha20Poly1305::new(&Key::from(*key));
    cipher.decrypt(&XNonce::from(nb), data).ok()
}

fn msg_nonce_bytes(key: &[u8; 32], msg_nonce: u64) -> Option<[u8; 24]> {
    use blake2::{digest::VariableOutput, Blake2bVar};
    use std::io::Write;
    let mut nh = Blake2bVar::new(24).ok()?;
    nh.write_all(b"zero-hs-v1-msg-nonce").ok()?;
    nh.write_all(key).ok()?;
    nh.write_all(&msg_nonce.to_le_bytes()).ok()?;
    let mut nb = [0u8; 24];
    nh.finalize_variable(&mut nb).ok()?;
    Some(nb)
}

/// Per-direction message counters for a duplex hidden-service stream.
///
/// # Why this type exists rather than a bare `u64`
///
/// The single request/response exchange this replaces answered the client
/// by re-using the **client's** message nonce for the service→client
/// direction. With two messages that is survivable; with a stream it is
/// not, and it was already unsafe: the nonce came off the wire, so a
/// client could send two frames carrying the same `n` and make the
/// service encrypt twice under `(k_sc, n)`. XChaCha20-Poly1305 under a
/// repeated nonce leaks the XOR of the plaintexts and the Poly1305 key —
/// a total loss of confidentiality and integrity for that key, and a
/// direct breach of "never reuse a `(key, nonce)` pair".
///
/// So each direction counts for itself, with a counter that is never
/// derived from anything the peer sent, and the receive side refuses
/// anything that is not strictly newer than the last message accepted.
#[derive(Debug, Default)]
pub struct StreamCounters {
    next_send: u64,
    last_recv: Option<u64>,
    /// Set once the final nonce has been handed out. Tracked separately
    /// rather than inferred from `next_send`, so the last usable nonce is
    /// actually usable — deriving exhaustion from `checked_add` alone
    /// burns it.
    exhausted: bool,
}

impl StreamCounters {
    pub fn new() -> Self {
        Self {
            next_send: 1,
            last_recv: None,
            exhausted: false,
        }
    }

    /// The nonce for the next outbound message, or `None` once the
    /// counter is exhausted.
    ///
    /// Exhaustion returns `None` instead of wrapping. Wrapping would
    /// restart at a nonce already used under this key, which is the exact
    /// failure the type exists to prevent — a stream that has run out of
    /// nonces must stop, not start over.
    pub fn next_send(&mut self) -> Option<u64> {
        if self.exhausted {
            return None;
        }
        let n = self.next_send;
        match self.next_send.checked_add(1) {
            Some(next) => self.next_send = next,
            None => self.exhausted = true,
        }
        Some(n)
    }

    /// Accept an inbound message nonce, or reject it.
    ///
    /// Strictly increasing: a repeat is a replay and a lower value is a
    /// reorder, and neither can be distinguished from an attacker
    /// splicing an old frame back into the stream. Rejecting both is the
    /// only safe reading, and it also means an accepted nonce can never
    /// be accepted twice.
    pub fn accept_recv(&mut self, n: u64) -> bool {
        if self.last_recv.is_some_and(|last| n <= last) {
            return false;
        }
        self.last_recv = Some(n);
        true
    }

    /// The highest inbound nonce accepted so far, for diagnostics.
    pub fn last_accepted(&self) -> Option<u64> {
        self.last_recv
    }

    /// A counter whose send side is one message from exhaustion.
    ///
    /// Exists so the exhaustion path can be tested without counting to
    /// 2^64. Deliberately not a general "start at n" constructor: the
    /// only safe value to hand a caller is the one that proves the
    /// counter stops, and anything else would be a way to set a send
    /// nonce by hand.
    #[doc(hidden)]
    pub fn at_nonce_limit() -> Self {
        Self {
            next_send: u64::MAX,
            last_recv: None,
            exhausted: false,
        }
    }
}

/// Encrypt application data from client to service using k_cs.
/// Format: xchacha20poly1305(k_cs, per-message-nonce, data).
pub fn encrypt_cs(k_cs: &[u8; 32], msg_nonce: u64, data: &[u8]) -> Option<Vec<u8>> {
    seal_msg(k_cs, msg_nonce, data)
}

/// Decrypt application data from service to client using k_sc.
pub fn decrypt_sc(k_sc: &[u8; 32], msg_nonce: u64, data: &[u8]) -> Option<Vec<u8>> {
    open_msg(k_sc, msg_nonce, data)
}

/// Decrypt client→service application data using `k_cs` (the service side
/// of `encrypt_cs`).
pub fn decrypt_cs(k_cs: &[u8; 32], msg_nonce: u64, data: &[u8]) -> Option<Vec<u8>> {
    open_msg(k_cs, msg_nonce, data)
}

/// Encrypt service→client application data using `k_sc` (the service side
/// of `decrypt_sc`).
pub fn encrypt_sc(k_sc: &[u8; 32], msg_nonce: u64, data: &[u8]) -> Option<Vec<u8>> {
    seal_msg(k_sc, msg_nonce, data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hidden_service::HiddenService;

    #[test]
    fn build_introduce2_roundtrip_with_handle() {
        let svc_dh_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
        let svc_dh_pk = x25519_dalek::PublicKey::from(&svc_dh_sk).to_bytes();
        let cookie = RendezvousCookie::generate();
        let rp_node_id = [0xCCu8; 32];
        let (_eph_sk, eph_pk, payload) =
            build_introduce2_payload("10.0.0.1:9001", &rp_node_id, &cookie, &svc_dh_pk).unwrap();
        assert_eq!(&payload[..32], &eph_pk);
    }

    #[test]
    fn verify_rendezvous2_derives_matching_keys() {
        let client_eph_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
        let client_eph_pk = x25519_dalek::PublicKey::from(&client_eph_sk).to_bytes();
        let svc_static_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
        let svc_static_pk = x25519_dalek::PublicKey::from(&svc_static_sk).to_bytes();
        let svc_eph_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
        let svc_eph_pk = x25519_dalek::PublicKey::from(&svc_eph_sk).to_bytes();
        let cookie = RendezvousCookie::generate();

        // Service computes auth_tag
        let auth_tag =
            HiddenService::compute_rendezvous1_auth(&svc_eph_sk, &client_eph_pk, &cookie);

        // Client verifies and derives keys
        let session = verify_rendezvous2_and_derive_keys(
            &client_eph_sk,
            &svc_static_pk,
            &svc_eph_pk,
            &auth_tag,
            &cookie,
        )
        .unwrap();

        // Verify from service side
        use blake2::{Blake2b, Digest};
        type B256 = Blake2b<blake2::digest::consts::U32>;
        let dh1 = svc_static_sk.diffie_hellman(&x25519_dalek::PublicKey::from(client_eph_pk));
        let dh2 = svc_eph_sk.diffie_hellman(&x25519_dalek::PublicKey::from(client_eph_pk));
        let mut mh = B256::new();
        mh.update(b"zero-hs-v1-handshake");
        mh.update(dh1.as_bytes());
        mh.update(dh2.as_bytes());
        mh.update(&cookie.0);
        let master: [u8; 32] = mh.finalize().into();
        let mut ch = B256::new();
        ch.update(b"zero-hs-v1-cs");
        ch.update(&master);
        let k_cs_s: [u8; 32] = ch.finalize().into();
        let mut sh = B256::new();
        sh.update(b"zero-hs-v1-sc");
        sh.update(&master);
        let k_sc_s: [u8; 32] = sh.finalize().into();

        assert_eq!(session.k_cs, k_cs_s);
        assert_eq!(session.k_sc, k_sc_s);
    }

    #[test]
    fn bad_auth_tag_rejected() {
        let client_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
        let svc_pk = [0xAAu8; 32];
        let svc_eph = [0xBBu8; 32];
        let bad_tag = [0xFFu8; 32];
        let cookie = RendezvousCookie::generate();
        assert!(verify_rendezvous2_and_derive_keys(
            &client_sk, &svc_pk, &svc_eph, &bad_tag, &cookie
        )
        .is_none());
    }

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let k = [0x42u8; 32];
        let data = b"hello hidden service";
        let ct = encrypt_cs(&k, 0, data).unwrap();
        let pt = decrypt_sc(&k, 0, &ct).unwrap();
        assert_eq!(pt, data);
    }

    #[test]
    fn different_nonces_produce_different_ciphertext() {
        let k = [0x42u8; 32];
        let data = b"same plaintext";
        let ct0 = encrypt_cs(&k, 0, data).unwrap();
        let ct1 = encrypt_cs(&k, 1, data).unwrap();
        assert_ne!(ct0, ct1);
    }

    #[test]
    fn wrong_nonce_decrypt_fails() {
        let k = [0x42u8; 32];
        let ct = encrypt_cs(&k, 0, b"data").unwrap();
        assert!(decrypt_sc(&k, 1, &ct).is_none());
    }
}
