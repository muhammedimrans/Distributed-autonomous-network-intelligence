//! Client-side hidden service connection for Release 4.
#![allow(clippy::needless_borrows_for_generic_args)]

use subtle::ConstantTimeEq;

/// Names one pending rendezvous. Random, single use.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct RendezvousCookie(pub [u8; 32]);

impl RendezvousCookie {
    pub fn generate() -> Self {
        use rand::RngCore;
        let mut b = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut b);
        Self(b)
    }
}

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

/// Encrypt application data from client to service using k_cs.
/// Format: xchacha20poly1305(k_cs, per-message-nonce, data).
pub fn encrypt_cs(k_cs: &[u8; 32], msg_nonce: u64, data: &[u8]) -> Option<Vec<u8>> {
    use blake2::{digest::VariableOutput, Blake2bVar};
    use chacha20poly1305::{aead::Aead, Key, KeyInit, XChaCha20Poly1305, XNonce};
    use std::io::Write;
    let mut nh = Blake2bVar::new(24).ok()?;
    nh.write_all(b"zero-hs-v1-msg-nonce").unwrap();
    nh.write_all(k_cs).unwrap();
    nh.write_all(&msg_nonce.to_le_bytes()).unwrap();
    let mut nb = [0u8; 24];
    nh.finalize_variable(&mut nb).ok()?;
    let cipher = XChaCha20Poly1305::new(&Key::from(*k_cs));
    cipher.encrypt(&XNonce::from(nb), data).ok()
}

/// Decrypt application data from service to client using k_sc.
pub fn decrypt_sc(k_sc: &[u8; 32], msg_nonce: u64, data: &[u8]) -> Option<Vec<u8>> {
    use blake2::{digest::VariableOutput, Blake2bVar};
    use chacha20poly1305::{aead::Aead, Key, KeyInit, XChaCha20Poly1305, XNonce};
    use std::io::Write;
    let mut nh = Blake2bVar::new(24).ok()?;
    nh.write_all(b"zero-hs-v1-msg-nonce").unwrap();
    nh.write_all(k_sc).unwrap();
    nh.write_all(&msg_nonce.to_le_bytes()).unwrap();
    let mut nb = [0u8; 24];
    nh.finalize_variable(&mut nb).ok()?;
    let cipher = XChaCha20Poly1305::new(&Key::from(*k_sc));
    cipher.decrypt(&XNonce::from(nb), data).ok()
}

/// Decrypt client→service application data using `k_cs` (the service side
/// of `encrypt_cs`).
pub fn decrypt_cs(k_cs: &[u8; 32], msg_nonce: u64, data: &[u8]) -> Option<Vec<u8>> {
    use blake2::{digest::VariableOutput, Blake2bVar};
    use chacha20poly1305::{aead::Aead, Key, KeyInit, XChaCha20Poly1305, XNonce};
    use std::io::Write;
    let mut nh = Blake2bVar::new(24).ok()?;
    nh.write_all(b"zero-hs-v1-msg-nonce").unwrap();
    nh.write_all(k_cs).unwrap();
    nh.write_all(&msg_nonce.to_le_bytes()).unwrap();
    let mut nb = [0u8; 24];
    nh.finalize_variable(&mut nb).ok()?;
    let cipher = XChaCha20Poly1305::new(&Key::from(*k_cs));
    cipher.decrypt(&XNonce::from(nb), data).ok()
}

/// Encrypt service→client application data using `k_sc` (the service side
/// of `decrypt_sc`).
pub fn encrypt_sc(k_sc: &[u8; 32], msg_nonce: u64, data: &[u8]) -> Option<Vec<u8>> {
    use blake2::{digest::VariableOutput, Blake2bVar};
    use chacha20poly1305::{aead::Aead, Key, KeyInit, XChaCha20Poly1305, XNonce};
    use std::io::Write;
    let mut nh = Blake2bVar::new(24).ok()?;
    nh.write_all(b"zero-hs-v1-msg-nonce").unwrap();
    nh.write_all(k_sc).unwrap();
    nh.write_all(&msg_nonce.to_le_bytes()).unwrap();
    let mut nb = [0u8; 24];
    nh.finalize_variable(&mut nb).ok()?;
    let cipher = XChaCha20Poly1305::new(&Key::from(*k_sc));
    cipher.encrypt(&XNonce::from(nb), data).ok()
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
