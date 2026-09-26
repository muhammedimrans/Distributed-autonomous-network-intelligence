use hmac::{Hmac, Mac};
use sha2::Sha512;
use zeroize::Zeroizing;

type HmacSha512 = Hmac<Sha512>;

/// HKDF-Extract per RFC 5869 §2.2, HMAC-SHA-512.
///
/// Returns the 64-byte master secret (MS). `salt` is TH (32 bytes, spec §5);
/// `ikm` is SS_ec ‖ SS_pq (96 bytes in the full protocol — 64-byte X25519
/// double-DH output followed by the 32-byte ML-KEM-768 shared secret).
pub fn hkdf_extract(salt: &[u8; 32], ikm: &[u8]) -> Zeroizing<[u8; 64]> {
    let mut mac = HmacSha512::new_from_slice(salt).expect("HMAC-SHA-512 accepts any key length");
    mac.update(ikm);
    let result = mac.finalize().into_bytes();
    let mut ms = Zeroizing::new([0u8; 64]);
    ms.copy_from_slice(&result);
    ms
}

/// HKDF-Extract with unrestricted salt length (RFC 5869 §2.2).
///
/// Needed by architecture §9.6, where salt = TH ‖ u16(e+1) is 34 bytes.
/// Handshake callers keep [`hkdf_extract`] for the compile-time 32-byte TH salt.
pub fn hkdf_extract_raw(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 64]> {
    let mut mac = HmacSha512::new_from_slice(salt).expect("HMAC-SHA-512 accepts any key length");
    mac.update(ikm);
    let result = mac.finalize().into_bytes();
    let mut ms = Zeroizing::new([0u8; 64]);
    ms.copy_from_slice(&result);
    ms
}

/// HKDF-Expand per RFC 5869 §2.3, HMAC-SHA-512.
///
/// `length` must be ≤ 255 × 64 bytes; all Zero Protocol uses pass 32.
/// Intermediate chaining values are zeroed before being overwritten.
pub fn hkdf_expand(prk: &[u8; 64], info: &[u8], length: usize) -> Zeroizing<Vec<u8>> {
    assert!(
        length <= 255 * 64,
        "HKDF-Expand: length {} exceeds RFC 5869 maximum",
        length
    );
    let hash_len = 64usize;
    let n = length.div_ceil(hash_len);

    let mut okm = Zeroizing::new(Vec::with_capacity(n * hash_len));
    let mut t_prev = Zeroizing::new(Vec::<u8>::with_capacity(hash_len));

    for i in 1..=n {
        let mut mac = HmacSha512::new_from_slice(prk).expect("HMAC-SHA-512 accepts any key length");
        mac.update(t_prev.as_slice());
        mac.update(info);
        mac.update(&[i as u8]);
        let t_i = mac.finalize().into_bytes();
        okm.extend_from_slice(&t_i);
        // Zero old t_prev bytes before overwriting.
        for b in t_prev.iter_mut() {
            *b = 0;
        }
        t_prev.clear();
        t_prev.extend_from_slice(&t_i);
    }

    okm.truncate(length);
    okm
}

/// HKDF-Expand with unrestricted PRK length (RFC 5869 §2.3).
///
/// Same counter mode as [`hkdf_expand`], but accepts any PRK slice so §9.6
/// can feed the 32-byte ratchet IKM into a subsequent Extract without forcing
/// every caller through the 64-byte PRK type. `length` must be ≤ 255 × 64.
pub fn hkdf_expand_raw(prk: &[u8], info: &[u8], length: usize) -> Zeroizing<Vec<u8>> {
    assert!(
        length <= 255 * 64,
        "HKDF-Expand: length {} exceeds RFC 5869 maximum",
        length
    );
    let hash_len = 64usize;
    let n = length.div_ceil(hash_len);

    let mut okm = Zeroizing::new(Vec::with_capacity(n * hash_len));
    let mut t_prev = Zeroizing::new(Vec::<u8>::with_capacity(hash_len));

    for i in 1..=n {
        let mut mac = HmacSha512::new_from_slice(prk).expect("HMAC-SHA-512 accepts any key length");
        mac.update(t_prev.as_slice());
        mac.update(info);
        mac.update(&[i as u8]);
        let t_i = mac.finalize().into_bytes();
        okm.extend_from_slice(&t_i);
        for b in t_prev.iter_mut() {
            *b = 0;
        }
        t_prev.clear();
        t_prev.extend_from_slice(&t_i);
    }

    okm.truncate(length);
    okm
}

/// Constructs INFO(label) per spec/handshake.md §6:
///   "zero/v3.0/" ‖ label ‖ 0x00 ‖ u8(hop_index) ‖ u16(epoch, BE) ‖ TH
///
/// TH is appended directly (fixed 32 bytes); it is NOT length-prefixed.
pub fn make_info(label: &str, hop_index: u8, epoch: u16, th: &[u8; 32]) -> Vec<u8> {
    let mut info = Vec::with_capacity(10 + label.len() + 1 + 1 + 2 + 32);
    info.extend_from_slice(b"zero/v3.0/");
    info.extend_from_slice(label.as_bytes());
    info.push(0x00);
    info.push(hop_index);
    info.extend_from_slice(&epoch.to_be_bytes());
    info.extend_from_slice(th);
    info
}

/// spec/handshake.md §6.1 epoch ratchet (ADR 0038):
/// `MS_{e+1} = HKDF-Extract(salt = TH ‖ u16(e+1),
///                          IKM  = HKDF-Expand(MS_e, INFO("ratchet", e+1), 32))`.
/// `next_epoch` is `e+1` — the epoch being derived, used in both INFO and salt.
pub fn ratchet_master_secret(
    ms_e: &[u8; 64],
    th: &[u8; 32],
    hop_index: u8,
    next_epoch: u16,
) -> Zeroizing<[u8; 64]> {
    let ikm = derive_key(ms_e, "ratchet", hop_index, next_epoch, th);
    let mut salt = [0u8; 34];
    salt[..32].copy_from_slice(th);
    salt[32..].copy_from_slice(&next_epoch.to_be_bytes());
    hkdf_extract_raw(&salt, &*ikm)
}

/// Derives one 32-byte session key from MS for the given label.
///
/// Returns a Zeroizing wrapper that wipes the key bytes on drop.
pub fn derive_key(
    ms: &[u8; 64],
    label: &str,
    hop_index: u8,
    epoch: u16,
    th: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let info = make_info(label, hop_index, epoch, th);
    let expanded = hkdf_expand(ms, &info, 32);
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&expanded);
    key
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn hex_decode(s: &str) -> Vec<u8> {
        hex::decode(s).expect("invalid hex in vector file")
    }

    fn to_array<const N: usize>(v: Vec<u8>) -> [u8; N] {
        v.try_into()
            .unwrap_or_else(|v: Vec<u8>| panic!("expected {} bytes, got {}", N, v.len()))
    }

    /// Loads spec/vectors/kdf.json and verifies HKDF-Extract (MS), all 10
    /// derived keys, and the cross-hop proof against committed, independently
    /// hand-verified vectors.
    ///
    /// Scope note: the IKM in this vector is 64 bytes of random data, NOT the
    /// protocol's real 96-byte SS_ec ‖ SS_pq (64-byte X25519 double-DH output
    /// concatenated with the 32-byte ML-KEM-768 shared secret). This tests the
    /// HKDF derivation and INFO() serialization paths; it does not exercise key
    /// agreement. TH is echoed from spec/vectors/transcript.json (network_id=1)
    /// so the KDF vector chains from the transcript vector.
    #[test]
    fn test_kdf_against_vectors() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/spec/vectors/kdf.json");
        let raw =
            std::fs::read_to_string(path).unwrap_or_else(|e| panic!("cannot read {}: {}", path, e));
        let v: Value = serde_json::from_str(&raw).expect("kdf.json is not valid JSON");

        let th: [u8; 32] = to_array(hex_decode(v["TH"].as_str().unwrap()));
        let ikm = hex_decode(v["IKM"].as_str().unwrap());
        let expected_ms: [u8; 64] = to_array(hex_decode(v["MS"].as_str().unwrap()));
        let hop_index = v["hop_index"].as_u64().unwrap() as u8;
        let epoch = v["epoch"].as_u64().unwrap() as u16;

        let ms = hkdf_extract(&th, &ikm);
        assert_eq!(
            *ms,
            expected_ms,
            "MS mismatch:\n  got:      {}\n  expected: {}",
            hex::encode(*ms),
            hex::encode(expected_ms),
        );

        for label in [
            "auth",
            "fwd",
            "bwd",
            "hdr",
            "replay",
            "keepalive",
            "e2e",
            "pad",
            "loop",
            "ratchet",
        ] {
            let expected: [u8; 32] = to_array(hex_decode(v["derived"][label].as_str().unwrap()));
            let got = derive_key(&ms, label, hop_index, epoch, &th);
            assert_eq!(
                *got,
                expected,
                "K_{} mismatch:\n  got:      {}\n  expected: {}",
                label,
                hex::encode(*got),
                hex::encode(expected),
            );
        }

        // Cross-hop proof: fwd at hop_index=1 must match the vector value and
        // must differ from fwd at hop_index=0 — spec §6 no-collision guarantee.
        let cross = &v["cross_hop_proof"];
        let hop_1 = cross["hop_index"].as_u64().unwrap() as u8;
        let expected_fwd_1: [u8; 32] =
            to_array(hex_decode(cross["fwd@hop_index=1"].as_str().unwrap()));
        let fwd_1 = derive_key(&ms, "fwd", hop_1, epoch, &th);
        assert_eq!(
            *fwd_1,
            expected_fwd_1,
            "fwd@hop_index=1 mismatch:\n  got:      {}\n  expected: {}",
            hex::encode(*fwd_1),
            hex::encode(expected_fwd_1),
        );

        let fwd_0 = derive_key(&ms, "fwd", hop_index, epoch, &th);
        assert_ne!(
            *fwd_0, *fwd_1,
            "fwd@hop_index=0 and fwd@hop_index=1 must differ (spec §6 no-collision guarantee)"
        );
    }
}
