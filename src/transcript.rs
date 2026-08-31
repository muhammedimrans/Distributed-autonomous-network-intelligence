use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};

type Blake2b256 = Blake2b<U32>;

/// Computes the handshake transcript hash TH per spec/handshake.md §5.
///
/// TH = BLAKE2b-256(
///        "zero/v3.0/transcript"       ||
///        u32(network_id)              ||  // ADR 0001: first field after label
///        u16(protocol_version)        ||
///        u16(suite_id)                ||
///        u32(caps_requested)          ||
///        u32(caps_granted)            ||
///        u8(hop_index)                ||
///        lp(relay_fingerprint)        ||  // from VERIFIED CONSENSUS — never from wire
///        lp(relay_static_x25519_pk)   ||  // from VERIFIED CONSENSUS — never from wire
///        lp(relay_static_mlkem_ek)    ||  // from VERIFIED CONSENSUS — never from wire
///        lp(client_x25519_pk)         ||  // from CREATE/EXTEND §3
///        lp(relay_x25519_pk)          ||  // from CREATED/EXTENDED §4
///        lp(client_mlkem_ek)          ||  // from CREATE/EXTEND §3
///        lp(relay_mlkem_ct)           ||  // from CREATED/EXTENDED §4
///        lp(consensus_hash)               // client's loaded consensus hash
///      )
///
/// All integers are big-endian (spec §0 global convention).
/// lp(x) = u16(len(x)) || x, big-endian (spec §0).
/// Field order is mandatory and must not vary between implementations.
#[allow(clippy::too_many_arguments)] // each param is a spec-mandated transcript field in a fixed order (spec §0); a param struct would obscure that order without reducing risk
pub fn compute_th(
    network_id: u32,
    protocol_version: u16,
    suite_id: u16,
    caps_requested: u32,
    caps_granted: u32,
    hop_index: u8,
    relay_fingerprint: &[u8; 32],
    relay_static_x25519_pk: &[u8; 32],
    relay_static_mlkem_ek: &[u8; 1184],
    client_x25519_pk: &[u8; 32],
    relay_x25519_pk: &[u8; 32],
    client_mlkem_ek: &[u8; 1184],
    relay_mlkem_ct: &[u8; 1088],
    consensus_hash: &[u8; 32],
) -> [u8; 32] {
    let mut h = Blake2b256::new();

    h.update(b"zero/v3.0/transcript");
    h.update(network_id.to_be_bytes());
    h.update(protocol_version.to_be_bytes());
    h.update(suite_id.to_be_bytes());
    h.update(caps_requested.to_be_bytes());
    h.update(caps_granted.to_be_bytes());
    h.update(hop_index.to_be_bytes());
    lp_update(&mut h, relay_fingerprint);
    lp_update(&mut h, relay_static_x25519_pk);
    lp_update(&mut h, relay_static_mlkem_ek);
    lp_update(&mut h, client_x25519_pk);
    lp_update(&mut h, relay_x25519_pk);
    lp_update(&mut h, client_mlkem_ek);
    lp_update(&mut h, relay_mlkem_ct);
    lp_update(&mut h, consensus_hash);

    h.finalize().into()
}

/// Feeds u16(len(data)) || data into the hasher — spec §0 lp() construction.
/// All lengths in this protocol fit in u16; the arrays are compile-time-bounded.
fn lp_update(h: &mut Blake2b256, data: &[u8]) {
    h.update((data.len() as u16).to_be_bytes());
    h.update(data);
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

    /// Loads spec/vectors/transcript.json and asserts byte-for-byte equality
    /// against the committed, independently hand-verified vectors.
    ///
    /// Tests both entries (network_id=1 and network_id=2) and asserts their
    /// TH values differ from each other — per ADR 0001 §Consequences item 3.
    ///
    /// Note: the vector inputs (relay keys, client keys) are synthetic random
    /// values generated at vector-creation time. These tests prove TH
    /// serialization and BLAKE2b-256 are correct; they do not exercise real
    /// key agreement or consensus lookup.
    #[test]
    fn test_compute_th_against_vectors() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/spec/vectors/transcript.json");
        let raw =
            std::fs::read_to_string(path).unwrap_or_else(|e| panic!("cannot read {}: {}", path, e));
        let vectors: Vec<Value> =
            serde_json::from_str(&raw).expect("transcript.json is not valid JSON");

        assert_eq!(
            vectors.len(),
            2,
            "expected exactly 2 entries in transcript.json"
        );

        let mut computed_ths: Vec<[u8; 32]> = Vec::new();

        for entry in &vectors {
            let network_id = entry["network_id"].as_u64().unwrap() as u32;
            let protocol_version = entry["protocol_version"].as_u64().unwrap() as u16;
            let suite_id = entry["suite_id"].as_u64().unwrap() as u16;
            let caps_requested = entry["caps_requested"].as_u64().unwrap() as u32;
            let caps_granted = entry["caps_granted"].as_u64().unwrap() as u32;
            let hop_index = entry["hop_index"].as_u64().unwrap() as u8;

            let relay_fingerprint: [u8; 32] =
                to_array(hex_decode(entry["relay_fingerprint"].as_str().unwrap()));
            let relay_static_x25519_pk: [u8; 32] = to_array(hex_decode(
                entry["relay_static_x25519_pk"].as_str().unwrap(),
            ));
            let relay_static_mlkem_ek: [u8; 1184] =
                to_array(hex_decode(entry["relay_static_mlkem_ek"].as_str().unwrap()));
            let client_x25519_pk: [u8; 32] =
                to_array(hex_decode(entry["client_x25519_pk"].as_str().unwrap()));
            let relay_x25519_pk: [u8; 32] =
                to_array(hex_decode(entry["relay_x25519_pk"].as_str().unwrap()));
            let client_mlkem_ek: [u8; 1184] =
                to_array(hex_decode(entry["client_mlkem_ek"].as_str().unwrap()));
            let relay_mlkem_ct: [u8; 1088] =
                to_array(hex_decode(entry["relay_mlkem_ct"].as_str().unwrap()));
            let consensus_hash: [u8; 32] =
                to_array(hex_decode(entry["consensus_hash"].as_str().unwrap()));

            let expected_th: [u8; 32] = to_array(hex_decode(entry["TH"].as_str().unwrap()));

            let th = compute_th(
                network_id,
                protocol_version,
                suite_id,
                caps_requested,
                caps_granted,
                hop_index,
                &relay_fingerprint,
                &relay_static_x25519_pk,
                &relay_static_mlkem_ek,
                &client_x25519_pk,
                &relay_x25519_pk,
                &client_mlkem_ek,
                &relay_mlkem_ct,
                &consensus_hash,
            );

            assert_eq!(
                th,
                expected_th,
                "TH mismatch for network_id={}:\n  got:      {}\n  expected: {}",
                network_id,
                hex::encode(th),
                hex::encode(expected_th),
            );

            computed_ths.push(th);
        }

        // ADR 0001: same inputs with only network_id differing MUST produce different TH.
        assert_ne!(
            computed_ths[0], computed_ths[1],
            "TH for network_id=1 and network_id=2 must differ (ADR 0001)"
        );
    }
}
