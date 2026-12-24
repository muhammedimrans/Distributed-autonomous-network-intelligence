use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519Pk, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{generate_keypair, pq_decapsulate, pq_encapsulate, pq_generate_keypair};
use crate::handshake_codec::{CreatePayload, CreatedPayload};
use crate::kdf::{derive_key, hkdf_extract};
use crate::transcript::compute_th;

// ---------------------------------------------------------------------------
// Capability constant
// ---------------------------------------------------------------------------

/// Placeholder bitmask of relay-supported capabilities.
///
/// Exact bit assignments are out of scope (Phase 1 scope boundary 2).
/// Replace with the real bitmask when capability semantics are frozen in spec.
/// Capability negotiation is opportunistic (spec §3: "Unrecognised bits are a
/// request, not an error") — a zero-grant intersection is not an error.
pub const SUPPORTED_CAPS: u32 = 0x0000_0003;

// ---------------------------------------------------------------------------
// HandshakeError
// ---------------------------------------------------------------------------

/// Failures in the Zero Protocol v3 handshake engine.
///
/// Per spec §9.7: all variants produce identical caller behaviour — tear down
/// the circuit, zeroize partial key material, emit no distinguishable response
/// (no error cell, no ICMP, no timing difference).  These variants are for
/// internal diagnostics only; never branch on them in network-facing code.
#[derive(Debug)]
pub enum HandshakeError {
    /// ML-KEM-768 encapsulation against client_mlkem_ek returned None
    /// (malformed or adversarial encapsulation key). Relay side only.
    EncapsulationFailed,
    /// X25519 DH output was all-zero (low-order point or adversarial pk).
    /// Checked independently for each DH term on both sides.
    LowOrderPoint,
    /// ML-KEM-768 decapsulation returned None (malformed ciphertext or
    /// mismatched key). Client side only.
    DecapsulationFailed,
    /// Relay echoed a protocol_version or suite_id that does not match what
    /// the client sent in CreatePayload (spec §7 steps 1-2). Client side only.
    EchoMismatch,
    /// Relay granted a capability bit the client never requested: spec §4
    /// "MUST NOT grant a capability it was not asked for." Client side only.
    CapabilityViolation,
    /// Auth tag in CreatedPayload does not match the client's recomputed value
    /// (constant-time comparison). Client side only.
    AuthTagMismatch,
}

// ---------------------------------------------------------------------------
// V3SessionKeys
// ---------------------------------------------------------------------------

/// Session key material derived from the Zero Protocol v3 handshake.
///
/// Field names match spec/handshake.md §6 label table exactly.
/// `auth_tag` is not a field here — it is a handshake-verification value
/// consumed during the handshake and not retained as session key material.
/// `r#loop` uses a raw identifier because `loop` is a Rust reserved word;
/// the semantic field name is `loop`.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct V3SessionKeys {
    pub fwd: [u8; 32],
    pub bwd: [u8; 32],
    pub hdr: [u8; 32],
    pub replay: [u8; 32],
    pub keepalive: [u8; 32],
    pub e2e: [u8; 32],
    pub pad: [u8; 32],
    pub r#loop: [u8; 32],
    pub ratchet: [u8; 32],
    /// `MS` for this epoch — retained only to feed the §6.1 ratchet
    /// (HKDF-Expand), zeroized with the struct (ADR 0038).
    pub ms: [u8; 64],
    /// Transcript hash — salt/INFO input of every derivation.
    pub th: [u8; 32],
    /// Hop this session belongs to (0 = guard).
    pub hop_index: u8,
    /// Epoch these keys belong to.
    pub epoch: u16,
}

/// Never print key material.
impl std::fmt::Debug for V3SessionKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("V3SessionKeys")
            .field("hop_index", &self.hop_index)
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

impl V3SessionKeys {
    /// All spec/handshake.md §6 session keys for `(MS, TH, hop, epoch)`.
    pub fn derive(ms: &[u8; 64], th: &[u8; 32], hop_index: u8, epoch: u16) -> Self {
        let k = |label: &str| *derive_key(ms, label, hop_index, epoch, th);
        Self {
            fwd: k("fwd"),
            bwd: k("bwd"),
            hdr: k("hdr"),
            replay: k("replay"),
            keepalive: k("keepalive"),
            e2e: k("e2e"),
            pad: k("pad"),
            r#loop: k("loop"),
            ratchet: k("ratchet"),
            ms: *ms,
            th: *th,
            hop_index,
            epoch,
        }
    }

    /// §6.1 epoch ratchet: the session keys for `epoch + 1`.
    ///
    /// `IKM = HKDF-Expand(MS_e, INFO("ratchet", epoch = e+1), 32)`,
    /// `MS_{e+1} = HKDF-Extract(salt = TH ‖ u16(e+1), IKM)`. `None` when the
    /// epoch counter would wrap (the circuit must be destroyed, never reuse
    /// an epoch).
    pub fn next_epoch(&self) -> Option<Self> {
        let next = self.epoch.checked_add(1)?;
        let ms_next = crate::kdf::ratchet_master_secret(&self.ms, &self.th, self.hop_index, next);
        Some(Self::derive(&ms_next, &self.th, self.hop_index, next))
    }
}

// ---------------------------------------------------------------------------
// ClientPendingHandshake
// ---------------------------------------------------------------------------

/// State held by the client between client_initiate and client_complete.
///
/// Contains the client's ephemeral secret material and the parameters the
/// client originally sent, which are needed to verify the relay's echo and
/// to recompute TH during client_complete.
///
/// Derives ZeroizeOnDrop: on any exit path (success, auth failure, timeout,
/// or caller simply dropping the value) all fields are zeroed.  The two
/// Zeroizing<…> fields self-zeroize on drop regardless, but ZeroizeOnDrop
/// on the struct also wipes the non-secret fields (client_x25519_pk,
/// client_mlkem_ek, network_id, etc.) which carry session-identity
/// information that should not persist after handshake completion.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ClientPendingHandshake {
    pub(crate) client_eph_x25519_sk: Zeroizing<[u8; 32]>,
    pub(crate) client_x25519_pk: [u8; 32],
    pub(crate) client_mlkem_ek: [u8; 1184],
    pub(crate) client_mlkem_dk: Zeroizing<[u8; 2400]>,
    pub(crate) network_id: u32,
    pub(crate) protocol_version: u16,
    pub(crate) suite_id: u16,
    pub(crate) caps_requested: u32,
    pub(crate) hop_index: u8,
    pub(crate) epoch: u16,
}

// ---------------------------------------------------------------------------
// client_initiate — build CreatePayload, return pending state
// ---------------------------------------------------------------------------

/// Generates ephemeral key material and constructs the CREATE payload for the
/// client side of the Zero Protocol v3 handshake.
///
/// Does not return a Result — key generation does not fail.  The caller sends
/// the returned CreatePayload to the relay and holds ClientPendingHandshake
/// until the CREATED response arrives, then passes it to client_complete.
pub fn client_initiate(
    network_id: u32,
    protocol_version: u16,
    suite_id: u16,
    caps_requested: u32,
    hop_index: u8,
    epoch: u16,
) -> (CreatePayload, ClientPendingHandshake) {
    // Fresh ephemeral X25519 keypair.  generate_keypair() returns (pk, sk).
    let (client_x25519_pk, client_eph_x25519_sk_bytes) = generate_keypair();
    let client_eph_x25519_sk = Zeroizing::new(client_eph_x25519_sk_bytes);

    // Fresh ML-KEM-768 keypair.  Copy dk into a fixed-size Zeroizing wrapper
    // so the size invariant is type-level (2400 is the ML-KEM-768 constant).
    // PqKeyPair does not implement ZeroizeOnDrop, so the source Vec must be
    // explicitly zeroized before drop to avoid leaving the dk in freed heap.
    let mut pq_kp = pq_generate_keypair();
    let client_mlkem_ek: [u8; 1184] = pq_kp
        .ek
        .as_slice()
        .try_into()
        .expect("pq_generate_keypair always produces 1184-byte ek");
    let mut client_mlkem_dk = Zeroizing::new([0u8; 2400]);
    client_mlkem_dk.copy_from_slice(&pq_kp.dk);
    pq_kp.dk.zeroize(); // zero source heap bytes before drop — PqKeyPair has no ZeroizeOnDrop
    drop(pq_kp);

    let create = CreatePayload {
        protocol_version,
        suite_id,
        capability_bitmap: caps_requested,
        client_x25519_pk,
        client_mlkem_ek,
        retry_cookie: [0u8; 16], // zero for fresh initiation (not a retry)
        // ADR 0028: zero here (CREATE-shaped default); callers building an
        // EXTEND overwrite this with the resolved next-hop fingerprint
        // before serializing as HandshakeMessage::Extend.
        next_hop_fingerprint: [0u8; 32],
    };

    let pending = ClientPendingHandshake {
        client_eph_x25519_sk,
        client_x25519_pk,
        client_mlkem_ek,
        client_mlkem_dk,
        network_id,
        protocol_version,
        suite_id,
        caps_requested,
        hop_index,
        epoch,
    };

    (create, pending)
}

// ---------------------------------------------------------------------------
// client_complete — verify CREATED, derive session keys
// ---------------------------------------------------------------------------

/// Processes the relay's CREATED payload, verifies the auth tag, and derives
/// the session keys for the client side of the Zero Protocol v3 handshake.
///
/// `pending` is consumed by value.  Its `ZeroizeOnDrop` impl fires on every
/// return path — `Ok`, `EchoMismatch`, `CapabilityViolation`, `LowOrderPoint`,
/// `DecapsulationFailed`, and `AuthTagMismatch`.  Fields are accessed by
/// deref-copy or reference and are never moved out of the struct, so the
/// struct remains whole through all paths and the drop impl covers everything.
///
/// `relay_fingerprint`, `relay_static_x25519_pk`, `relay_static_mlkem_ek`,
/// and `consensus_hash` MUST come from the verified consensus, never from the
/// wire.  If the caller supplies values that differ from those used during
/// relay-side TH construction, auth tag verification will fail — which is the
/// correct, self-enforcing security outcome.
pub fn client_complete(
    pending: ClientPendingHandshake,
    created: &CreatedPayload,
    relay_fingerprint: &[u8; 32],
    relay_static_x25519_pk: &[u8; 32],
    relay_static_mlkem_ek: &[u8; 1184],
    consensus_hash: &[u8; 32],
) -> Result<V3SessionKeys, HandshakeError> {
    // spec §7 client validation steps 1-2: verify relay echoed our
    // protocol_version and suite_id.
    // Checking only against hardcoded constants would NOT be a true echo check
    // — it would accept any relay advertising a valid version, not specifically
    // the one we sent.  Comparing against pending.{protocol_version,suite_id}
    // (stored from what the client originally sent) is the only correct
    // implementation of the spec §7 echo requirement.
    if created.protocol_version != pending.protocol_version {
        return Err(HandshakeError::EchoMismatch);
    }
    if created.suite_id != pending.suite_id {
        return Err(HandshakeError::EchoMismatch);
    }

    // spec §4: caps_granted MUST be ⊆ caps_requested — relay MUST NOT grant
    // a capability it was not asked for.  Any bit in caps_granted absent from
    // caps_requested is a protocol violation.
    if (created.capability_bitmap & !pending.caps_requested) != 0 {
        return Err(HandshakeError::CapabilityViolation);
    }

    // X25519 DH term 1: client_eph_sk × relay_eph_pk  (spec §6, SS_ec first 32 bytes)
    // Symmetric with relay DH1: relay_eph_sk × client_eph_pk.
    let dh1 = {
        let sk = StaticSecret::from(*pending.client_eph_x25519_sk);
        let pk = X25519Pk::from(created.relay_x25519_pk);
        let out = sk.diffie_hellman(&pk);
        if out.as_bytes() == &[0u8; 32] {
            return Err(HandshakeError::LowOrderPoint);
        }
        Zeroizing::new(*out.as_bytes())
    };

    // X25519 DH term 2: client_eph_sk × relay_static_pk  (spec §6, SS_ec second 32 bytes)
    // Symmetric with relay DH2: relay_static_sk × client_eph_pk.
    // Separate check — the same adversarial pk can yield all-zero against a
    // different private key.
    let dh2 = {
        let sk = StaticSecret::from(*pending.client_eph_x25519_sk);
        let pk = X25519Pk::from(*relay_static_x25519_pk);
        let out = sk.diffie_hellman(&pk);
        if out.as_bytes() == &[0u8; 32] {
            return Err(HandshakeError::LowOrderPoint);
        }
        Zeroizing::new(*out.as_bytes())
    };

    // ML-KEM-768 decapsulation: recover ss_pq from relay's ciphertext.
    let ss_pq_raw = pq_decapsulate(&pending.client_mlkem_dk[..], &created.relay_mlkem_ct)
        .ok_or(HandshakeError::DecapsulationFailed)?;
    let ss_pq = Zeroizing::new(ss_pq_raw);

    // IKM = SS_ec || SS_pq = (dh1 || dh2) || ss_pq  —  96 bytes, spec §6.
    let mut ikm = Zeroizing::new([0u8; 96]);
    ikm[..32].copy_from_slice(&*dh1);
    ikm[32..64].copy_from_slice(&*dh2);
    ikm[64..].copy_from_slice(&*ss_pq);
    drop(dh1);
    drop(dh2);

    // TH — spec §5 field order exactly.  Uses pending.caps_requested (what we
    // sent) for caps_requested, and created.capability_bitmap for caps_granted.
    let th = compute_th(
        pending.network_id,
        created.protocol_version,
        created.suite_id,
        pending.caps_requested,
        created.capability_bitmap,
        pending.hop_index,
        relay_fingerprint,
        relay_static_x25519_pk,
        relay_static_mlkem_ek,
        &pending.client_x25519_pk,
        &created.relay_x25519_pk,
        &pending.client_mlkem_ek,
        &created.relay_mlkem_ct,
        consensus_hash,
    );

    // MS = HKDF-Extract(salt=TH, IKM)  —  spec §6.
    let ms = hkdf_extract(&th, &*ikm);
    drop(ikm);

    // Verify auth tag — constant-time comparison (spec §7 auth step).
    // This is the single most security-critical line: a non-constant-time
    // comparison here would leak the master secret via timing.
    let expected_auth = derive_key(&ms, "auth", pending.hop_index, pending.epoch, &th);
    if !bool::from(created.auth_tag.ct_eq(&*expected_auth)) {
        return Err(HandshakeError::AuthTagMismatch);
    }

    // Auth tag verified — derive all session keys (spec §6 label table).
    let session_keys = V3SessionKeys::derive(&ms, &th, pending.hop_index, pending.epoch);

    Ok(session_keys)
}

// ---------------------------------------------------------------------------
// relay_process_create — public entry point
// ---------------------------------------------------------------------------

/// Processes a parsed CREATE message on the relay side: performs ML-KEM
/// encapsulation, X25519 key agreement, transcript hashing, and key
/// derivation, returning the CREATED payload and derived session keys.
///
/// `create.protocol_version` and `create.suite_id` are NOT re-validated here.
/// `handshake_codec::parse()` already guarantees that a successfully-parsed
/// `CreatePayload` carries only values recognised by the codec — specifically
/// `PROTOCOL_VERSION_ZP3` and `SUITE_ZP3_A`.  Re-checking here would imply
/// the codec's guarantee is insufficient; it is not.  This is a documented
/// cross-module invariant, not an oversight.
///
/// On any error, the caller MUST tear down the circuit, zeroize all partial
/// key material, and produce no distinguishable response (spec §9.7).
#[allow(clippy::too_many_arguments)] // each param is a distinct handshake input mandated by spec §9.7; restructuring the protocol hot path is out of scope for a lint-only pass
pub fn relay_process_create(
    create: &CreatePayload,
    relay_static_x25519_sk: &[u8; 32],
    relay_static_x25519_pk: &[u8; 32],
    relay_static_mlkem_ek: &[u8; 1184],
    relay_fingerprint: &[u8; 32],
    network_id: u32,
    consensus_hash: &[u8; 32],
    hop_index: u8,
    epoch: u16,
) -> Result<(CreatedPayload, V3SessionKeys), HandshakeError> {
    // Fresh relay ephemeral X25519 keypair — generate_keypair() returns (pk, sk).
    let (relay_eph_pk_bytes, relay_eph_sk_bytes) = generate_keypair();

    // Encapsulate against the client's ephemeral ML-KEM ek (spec §4, §6).
    // relay_static_mlkem_ek is bound into TH but is NOT the encapsulation target.
    let (ct_vec, ss_pq_raw) =
        pq_encapsulate(&create.client_mlkem_ek).ok_or(HandshakeError::EncapsulationFailed)?;
    let relay_mlkem_ct: [u8; 1088] = ct_vec
        .try_into()
        .map_err(|_| HandshakeError::EncapsulationFailed)?;

    // Wrap ss_pq before passing so no unguarded stack copy escapes this frame.
    let ss_pq = Zeroizing::new(ss_pq_raw);

    relay_process_create_inner(
        create,
        relay_static_x25519_sk,
        relay_static_x25519_pk,
        relay_static_mlkem_ek,
        relay_fingerprint,
        network_id,
        consensus_hash,
        hop_index,
        epoch,
        &relay_eph_sk_bytes,
        relay_eph_pk_bytes,
        relay_mlkem_ct,
        &ss_pq,
    )
}

// ---------------------------------------------------------------------------
// relay_process_create_inner — deterministic core (ephemeral material injected)
// ---------------------------------------------------------------------------

/// Deterministic core of `relay_process_create`.
///
/// Accepts pre-generated ephemeral material (`relay_eph_sk_bytes`,
/// `relay_eph_pk_bytes`, `relay_mlkem_ct`, `ss_pq`) so that test vectors can
/// reproduce the full computation exactly.  Production code calls
/// `relay_process_create`, which generates fresh ephemerals and invokes this.
#[allow(clippy::too_many_arguments)] // mirrors relay_process_create's spec-mandated inputs plus test-only ephemeral overrides; restructuring the protocol hot path is out of scope for a lint-only pass
pub(crate) fn relay_process_create_inner(
    create: &CreatePayload,
    relay_static_x25519_sk: &[u8; 32],
    relay_static_x25519_pk: &[u8; 32],
    relay_static_mlkem_ek: &[u8; 1184],
    relay_fingerprint: &[u8; 32],
    network_id: u32,
    consensus_hash: &[u8; 32],
    hop_index: u8,
    epoch: u16,
    relay_eph_sk_bytes: &[u8; 32],
    relay_eph_pk_bytes: [u8; 32],
    relay_mlkem_ct: [u8; 1088],
    ss_pq: &[u8; 32],
) -> Result<(CreatedPayload, V3SessionKeys), HandshakeError> {
    // Capability negotiation: grant the intersection of requested and supported.
    // A zero-grant result is not an error (spec §3 opportunistic negotiation).
    let caps_granted = create.capability_bitmap & SUPPORTED_CAPS;

    // X25519 DH term 1: relay_eph_sk × client_x25519_pk  (spec §6, SS_ec first 32 bytes)
    // All-zero output indicates a low-order-point pk — reject immediately.
    let dh1 = {
        let sk = StaticSecret::from(*relay_eph_sk_bytes);
        let pk = X25519Pk::from(create.client_x25519_pk);
        let out = sk.diffie_hellman(&pk);
        if out.as_bytes() == &[0u8; 32] {
            return Err(HandshakeError::LowOrderPoint);
        }
        Zeroizing::new(*out.as_bytes())
    };

    // X25519 DH term 2: relay_static_sk × client_x25519_pk  (spec §6, SS_ec second 32 bytes)
    // Separate check — a different key can still yield all-zero against the same
    // adversarial pk.
    let dh2 = {
        let sk = StaticSecret::from(*relay_static_x25519_sk);
        let pk = X25519Pk::from(create.client_x25519_pk);
        let out = sk.diffie_hellman(&pk);
        if out.as_bytes() == &[0u8; 32] {
            return Err(HandshakeError::LowOrderPoint);
        }
        Zeroizing::new(*out.as_bytes())
    };

    // IKM = SS_ec || SS_pq = (dh1 || dh2) || ss_pq  —  96 bytes, spec §6.
    let mut ikm = Zeroizing::new([0u8; 96]);
    ikm[..32].copy_from_slice(&*dh1);
    ikm[32..64].copy_from_slice(&*dh2);
    ikm[64..].copy_from_slice(ss_pq);
    drop(dh1);
    drop(dh2);

    // TH — spec §5 field order exactly.  relay_mlkem_ct and relay_eph_pk_bytes
    // are the values committed to in this handshake.
    let th = compute_th(
        network_id,
        create.protocol_version,
        create.suite_id,
        create.capability_bitmap,
        caps_granted,
        hop_index,
        relay_fingerprint,
        relay_static_x25519_pk,
        relay_static_mlkem_ek,
        &create.client_x25519_pk,
        &relay_eph_pk_bytes,
        &create.client_mlkem_ek,
        &relay_mlkem_ct,
        consensus_hash,
    );

    // MS = HKDF-Extract(salt=TH, IKM)  —  spec §6.
    let ms = hkdf_extract(&th, &*ikm);
    drop(ikm);

    // auth_tag — sent in CREATED; NOT retained in V3SessionKeys.
    let auth_tag = derive_key(&ms, "auth", hop_index, epoch, &th);

    // Derive all V3SessionKeys fields — spec §6 label table, minus auth.
    let session_keys = V3SessionKeys::derive(&ms, &th, hop_index, epoch);

    let created = CreatedPayload {
        protocol_version: create.protocol_version,
        suite_id: create.suite_id,
        capability_bitmap: caps_granted,
        relay_x25519_pk: relay_eph_pk_bytes,
        relay_mlkem_ct,
        auth_tag: *auth_tag,
    };

    Ok((created, session_keys))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake_codec::CreatePayload;

    fn hex_decode(s: &str) -> Vec<u8> {
        hex::decode(s).expect("invalid hex in vector file")
    }

    fn to_array<const N: usize>(v: Vec<u8>) -> [u8; N] {
        v.try_into()
            .unwrap_or_else(|v: Vec<u8>| panic!("expected {} bytes, got {}", N, v.len()))
    }

    /// Reproduces the relay-side handshake computation from
    /// spec/vectors/handshake_full.json and session_keys.json exactly.
    ///
    /// relay_process_create_inner is used with the vector's pre-generated
    /// ephemeral material so the computation is deterministic and every output
    /// can be compared byte-for-byte against independently-verified values.
    #[test]
    fn test_relay_process_create_against_vectors() {
        let hf_path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/spec/vectors/handshake_full.json"
        );
        let hf_raw = std::fs::read_to_string(hf_path)
            .unwrap_or_else(|e| panic!("cannot read {}: {}", hf_path, e));
        let hf: serde_json::Value =
            serde_json::from_str(&hf_raw).expect("handshake_full.json is not valid JSON");

        let sk_path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/spec/vectors/session_keys.json"
        );
        let sk_raw = std::fs::read_to_string(sk_path)
            .unwrap_or_else(|e| panic!("cannot read {}: {}", sk_path, e));
        let sk: serde_json::Value =
            serde_json::from_str(&sk_raw).expect("session_keys.json is not valid JSON");

        // Protocol parameters
        let network_id = hf["network_id"].as_u64().unwrap() as u32;
        let hop_index = hf["hop_index"].as_u64().unwrap() as u8;
        let epoch = hf["epoch"].as_u64().unwrap() as u16;

        // Relay identity material (consensus-sourced in production)
        let relay_fingerprint: [u8; 32] =
            to_array(hex_decode(hf["relay_fingerprint"].as_str().unwrap()));
        let relay_static_x25519_sk: [u8; 32] =
            to_array(hex_decode(hf["relay_static_x25519_sk"].as_str().unwrap()));
        let relay_static_x25519_pk: [u8; 32] =
            to_array(hex_decode(hf["relay_static_x25519_pk"].as_str().unwrap()));
        let relay_static_mlkem_ek: [u8; 1184] =
            to_array(hex_decode(hf["relay_static_mlkem_ek"].as_str().unwrap()));
        let consensus_hash: [u8; 32] = to_array(hex_decode(hf["consensus_hash"].as_str().unwrap()));

        // CreatePayload from the vector's client ephemeral fields
        let create = CreatePayload {
            protocol_version: hf["protocol_version"].as_u64().unwrap() as u16,
            suite_id: hf["suite_id"].as_u64().unwrap() as u16,
            capability_bitmap: hf["caps_requested"].as_u64().unwrap() as u32,
            client_x25519_pk: to_array(hex_decode(hf["client_x25519_pk"].as_str().unwrap())),
            client_mlkem_ek: to_array(hex_decode(hf["client_mlkem_ek"].as_str().unwrap())),
            retry_cookie: [0u8; 16],
            next_hop_fingerprint: [0u8; 32],
        };

        // Relay ephemeral material from the vector (pre-generated, deterministic)
        let relay_eph_sk_bytes: [u8; 32] =
            to_array(hex_decode(hf["relay_eph_x25519_sk"].as_str().unwrap()));
        let relay_eph_pk_bytes: [u8; 32] =
            to_array(hex_decode(hf["relay_x25519_pk"].as_str().unwrap()));
        let relay_mlkem_ct: [u8; 1088] =
            to_array(hex_decode(hf["relay_mlkem_ct"].as_str().unwrap()));
        let ss_pq: [u8; 32] = to_array(hex_decode(hf["ss_pq"].as_str().unwrap()));

        // Expected outputs
        let expected_auth_tag: [u8; 32] = to_array(hex_decode(hf["auth_tag"].as_str().unwrap()));
        let expected_relay_mlkem_ct: [u8; 1088] =
            to_array(hex_decode(hf["relay_mlkem_ct"].as_str().unwrap()));

        let (created, keys) = relay_process_create_inner(
            &create,
            &relay_static_x25519_sk,
            &relay_static_x25519_pk,
            &relay_static_mlkem_ek,
            &relay_fingerprint,
            network_id,
            &consensus_hash,
            hop_index,
            epoch,
            &relay_eph_sk_bytes,
            relay_eph_pk_bytes,
            relay_mlkem_ct,
            &ss_pq,
        )
        .expect("relay_process_create_inner failed on valid vector inputs");

        // CreatedPayload assertions
        assert_eq!(
            created.relay_mlkem_ct, expected_relay_mlkem_ct,
            "relay_mlkem_ct mismatch"
        );
        assert_eq!(
            created.relay_x25519_pk, relay_eph_pk_bytes,
            "relay_x25519_pk mismatch"
        );
        assert_eq!(
            created.capability_bitmap,
            create.capability_bitmap & SUPPORTED_CAPS,
            "caps_granted mismatch"
        );
        assert_eq!(
            created.auth_tag,
            expected_auth_tag,
            "auth_tag mismatch:\n  got:      {}\n  expected: {}",
            hex::encode(created.auth_tag),
            hex::encode(expected_auth_tag),
        );

        // V3SessionKeys assertions against session_keys.json
        let skeys = &sk["session_keys"];
        macro_rules! assert_key {
            ($field:ident, $label:expr) => {{
                let expected: [u8; 32] = to_array(hex_decode(skeys[$label].as_str().unwrap()));
                assert_eq!(
                    keys.$field,
                    expected,
                    "session key '{}' mismatch:\n  got:      {}\n  expected: {}",
                    $label,
                    hex::encode(keys.$field),
                    hex::encode(expected),
                );
            }};
        }

        assert_key!(fwd, "fwd");
        assert_key!(bwd, "bwd");
        assert_key!(hdr, "hdr");
        assert_key!(replay, "replay");
        assert_key!(keepalive, "keepalive");
        assert_key!(e2e, "e2e");
        assert_key!(pad, "pad");
        assert_key!(r#loop, "loop");
        assert_key!(ratchet, "ratchet");
    }

    /// ADR 0050 / spec/handshake.md §5.1 — `spec/vectors/handshake_consensus_skew.json`.
    ///
    /// Every handshake input comes from `handshake_full.json`; only the
    /// consensus hash changes per case. For each case the relay-side path is
    /// run once under the relay's hash and once under the client's hash (the
    /// construction is symmetric — the client side is covered by the round-trip
    /// tests), and the two tags must agree exactly when the vector says they do.
    /// Also pins the chain relation the fallback relies on: a document's
    /// `prev_hash` is `"b2:" + hex(BLAKE2b-256 of the previous document's body)`.
    #[test]
    fn test_consensus_skew_vectors() {
        use blake2::{
            digest::{Update, VariableOutput},
            Blake2bVar,
        };
        let root = env!("CARGO_MANIFEST_DIR");
        let read = |name: &str| -> serde_json::Value {
            let p = format!("{root}/spec/vectors/{name}");
            serde_json::from_str(
                &std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("cannot read {p}: {e}")),
            )
            .unwrap_or_else(|e| panic!("{p} is not valid JSON: {e}"))
        };
        let hf = read("handshake_full.json");
        let skew = read("handshake_consensus_skew.json");

        // The stand-in documents: chain hash and prev_hash relation.
        let blake2b_256 = |data: &[u8]| -> [u8; 32] {
            let mut h = Blake2bVar::new(32).expect("32 is a valid blake2b output length");
            h.update(data);
            let mut out = [0u8; 32];
            h.finalize_variable(&mut out)
                .expect("output buffer has the requested length");
            out
        };
        let docs = skew["documents"].as_array().expect("documents array");
        let chain: Vec<[u8; 32]> = docs
            .iter()
            .map(|d| {
                let h = blake2b_256(d["body"].as_str().expect("body").as_bytes());
                assert_eq!(
                    hex::encode(h),
                    d["chain_hash"].as_str().expect("chain_hash"),
                    "chain_hash of period {} does not match its body",
                    d["period"]
                );
                h
            })
            .collect();
        for i in 1..docs.len() {
            let prev = format!("b2:{}", hex::encode(chain[i - 1]));
            assert!(
                docs[i]["body"]
                    .as_str()
                    .expect("body")
                    .contains(&format!("\"prev_hash\":\"{prev}\"")),
                "document {i} must carry the previous document's chain hash as prev_hash"
            );
        }
        let newest_prev = docs[2]["prev_hash"].as_str().expect("prev_hash");
        let fallback: [u8; 32] = to_array(hex_decode(
            newest_prev
                .strip_prefix("b2:")
                .expect("prev_hash starts with b2:"),
        ));
        assert_eq!(
            fallback, chain[1],
            "fallback hash is the previous chain hash"
        );
        assert_eq!(
            hex::encode(fallback),
            skew["fallback_hash_of_period_499235"]
                .as_str()
                .expect("fallback")
        );

        // The handshake inputs, unchanged from handshake_full.json.
        let network_id = hf["network_id"].as_u64().expect("network_id") as u32;
        let hop_index = hf["hop_index"].as_u64().expect("hop_index") as u8;
        let epoch = hf["epoch"].as_u64().expect("epoch") as u16;
        let relay_fingerprint: [u8; 32] =
            to_array(hex_decode(hf["relay_fingerprint"].as_str().unwrap()));
        let relay_static_sk: [u8; 32] =
            to_array(hex_decode(hf["relay_static_x25519_sk"].as_str().unwrap()));
        let relay_static_pk: [u8; 32] =
            to_array(hex_decode(hf["relay_static_x25519_pk"].as_str().unwrap()));
        let relay_static_ek: [u8; 1184] =
            to_array(hex_decode(hf["relay_static_mlkem_ek"].as_str().unwrap()));
        let create = CreatePayload {
            protocol_version: hf["protocol_version"].as_u64().unwrap() as u16,
            suite_id: hf["suite_id"].as_u64().unwrap() as u16,
            capability_bitmap: hf["caps_requested"].as_u64().unwrap() as u32,
            client_x25519_pk: to_array(hex_decode(hf["client_x25519_pk"].as_str().unwrap())),
            client_mlkem_ek: to_array(hex_decode(hf["client_mlkem_ek"].as_str().unwrap())),
            retry_cookie: [0u8; 16],
            next_hop_fingerprint: [0u8; 32],
        };
        let relay_eph_sk: [u8; 32] =
            to_array(hex_decode(hf["relay_eph_x25519_sk"].as_str().unwrap()));
        let relay_eph_pk: [u8; 32] = to_array(hex_decode(hf["relay_x25519_pk"].as_str().unwrap()));
        let relay_mlkem_ct: [u8; 1088] =
            to_array(hex_decode(hf["relay_mlkem_ct"].as_str().unwrap()));
        let ss_pq: [u8; 32] = to_array(hex_decode(hf["ss_pq"].as_str().unwrap()));

        let tag_under = |hash: &[u8; 32]| -> [u8; 32] {
            relay_process_create_inner(
                &create,
                &relay_static_sk,
                &relay_static_pk,
                &relay_static_ek,
                &relay_fingerprint,
                network_id,
                hash,
                hop_index,
                epoch,
                &relay_eph_sk,
                relay_eph_pk,
                relay_mlkem_ct,
                &ss_pq,
            )
            .expect("relay_process_create_inner failed on valid vector inputs")
            .0
            .auth_tag
        };

        let cases = skew["cases"].as_array().expect("cases array");
        assert_eq!(cases.len(), 5, "expected the five ADR 0050 cases");
        for c in cases {
            let id = c["id"].as_str().expect("id");
            let client_hash: [u8; 32] =
                to_array(hex_decode(c["client_consensus_hash"].as_str().unwrap()));
            let relay_hash: [u8; 32] =
                to_array(hex_decode(c["relay_consensus_hash"].as_str().unwrap()));
            let tag_c = tag_under(&client_hash);
            let tag_r = tag_under(&relay_hash);
            assert_eq!(
                hex::encode(tag_c),
                c["auth_tag_client"].as_str().unwrap(),
                "{id}: client tag"
            );
            assert_eq!(
                hex::encode(tag_r),
                c["auth_tag_relay"].as_str().unwrap(),
                "{id}: relay tag"
            );
            let agree: bool = tag_c.ct_eq(&tag_r).into();
            assert_eq!(
                agree,
                c["auth_tag_matches"].as_bool().expect("auth_tag_matches"),
                "{id}: agreement"
            );
        }
    }

    /// Smoke test for the public relay_process_create entry point.
    ///
    /// Calls relay_process_create twice with identical static inputs and asserts:
    ///   - both calls succeed (Ok)
    ///   - relay_x25519_pk differs between calls (fresh ephemeral key each time)
    ///   - relay_mlkem_ct differs between calls (fresh encapsulation each time)
    ///
    /// PARTIAL SMOKE TEST ONLY. This confirms fresh ephemeral generation is
    /// exercised on every call but does NOT verify that the resulting
    /// CreatedPayload and V3SessionKeys are cryptographically correct. Full
    /// correctness coverage requires a two-sided round-trip test: the client
    /// processes the CreatedPayload and derives matching session keys. That
    /// round-trip test is a MANDATORY requirement of Step 3 (client-side
    /// implementation), not optional.
    #[test]
    fn test_relay_process_create_produces_fresh_ephemerals() {
        // Fresh client ephemeral X25519 pk — generate_keypair() returns (pk, sk).
        let (client_x25519_pk, _) = crate::crypto::generate_keypair();

        // Fresh relay static X25519 keypair.
        let (relay_static_x25519_pk, relay_static_x25519_sk) = crate::crypto::generate_keypair();

        // Valid client ML-KEM-768 encapsulation key for successful pq_encapsulate.
        let pq_kp = crate::crypto::pq_generate_keypair();
        let client_mlkem_ek: [u8; 1184] = pq_kp
            .ek
            .try_into()
            .expect("ML-KEM-768 ek must be 1184 bytes");

        // relay_static_mlkem_ek is only a TH input, not an encapsulation target;
        // any 1184-byte value is sufficient for this smoke test.
        let relay_static_mlkem_ek = [0u8; 1184];
        let relay_fingerprint = [0u8; 32];
        let consensus_hash = [0u8; 32];

        let create = CreatePayload {
            protocol_version: 0x0300,
            suite_id: 0x0001,
            capability_bitmap: 0x0003,
            client_x25519_pk,
            client_mlkem_ek,
            retry_cookie: [0u8; 16],
            next_hop_fingerprint: [0u8; 32],
        };

        let result1 = relay_process_create(
            &create,
            &relay_static_x25519_sk,
            &relay_static_x25519_pk,
            &relay_static_mlkem_ek,
            &relay_fingerprint,
            1,
            &consensus_hash,
            0,
            0,
        );
        let result2 = relay_process_create(
            &create,
            &relay_static_x25519_sk,
            &relay_static_x25519_pk,
            &relay_static_mlkem_ek,
            &relay_fingerprint,
            1,
            &consensus_hash,
            0,
            0,
        );

        let (created1, _) = result1.expect("relay_process_create call 1 failed");
        let (created2, _) = result2.expect("relay_process_create call 2 failed");

        assert_ne!(
            created1.relay_x25519_pk, created2.relay_x25519_pk,
            "relay_x25519_pk must differ between calls (fresh ephemeral required)"
        );
        assert_ne!(
            created1.relay_mlkem_ct, created2.relay_mlkem_ct,
            "relay_mlkem_ct must differ between calls (fresh encapsulation required)"
        );
    }

    /// A CREATE with an all-zero client_x25519_pk (low-order point) must be
    /// rejected with LowOrderPoint — no panic, no observable response.
    #[test]
    fn test_relay_rejects_low_order_point() {
        let zero_mlkem = [0u8; 1184];
        let create = CreatePayload {
            protocol_version: 0x0300,
            suite_id: 0x0001,
            capability_bitmap: 0x0003,
            client_x25519_pk: [0u8; 32], // all-zero → low-order point
            client_mlkem_ek: zero_mlkem,
            retry_cookie: [0u8; 16],
            next_hop_fingerprint: [0u8; 32],
        };

        let zero_mlkem_param = [0u8; 1184];
        let ss_pq = [0u8; 32];
        let result = relay_process_create_inner(
            &create,
            &[0u8; 32],        // relay_static_x25519_sk
            &[0u8; 32],        // relay_static_x25519_pk
            &zero_mlkem_param, // relay_static_mlkem_ek
            &[0u8; 32],        // relay_fingerprint
            1,                 // network_id
            &[0u8; 32],        // consensus_hash
            0,                 // hop_index
            0,                 // epoch
            &[0u8; 32],        // relay_eph_sk_bytes
            [0u8; 32],         // relay_eph_pk_bytes
            [0u8; 1088],       // relay_mlkem_ct
            &ss_pq,            // ss_pq
        );

        assert!(
            matches!(result, Err(HandshakeError::LowOrderPoint)),
            "expected Err(HandshakeError::LowOrderPoint)",
        );
    }

    /// Two-sided round-trip: client_initiate → relay_process_create (real,
    /// random-ephemeral function) → client_complete.  Asserts all 9 session
    /// key fields match between relay and client.
    ///
    /// This is the test that proves the two independently-built halves of the
    /// handshake actually interoperate — nothing before this tested that.
    #[test]
    fn test_client_relay_round_trip() {
        let (relay_static_x25519_pk, relay_static_x25519_sk) = crate::crypto::generate_keypair();
        let relay_pq_kp = crate::crypto::pq_generate_keypair();
        let relay_static_mlkem_ek: [u8; 1184] = relay_pq_kp
            .ek
            .as_slice()
            .try_into()
            .expect("pq_generate_keypair always produces 1184-byte ek");
        let relay_fingerprint = [0x42u8; 32];
        let consensus_hash = [0u8; 32];
        let network_id = 1u32;
        let hop_index = 0u8;
        let epoch = 0u16;

        let (create, pending) =
            client_initiate(network_id, 0x0300, 0x0001, 0x0007, hop_index, epoch);

        let (created, relay_keys) = relay_process_create(
            &create,
            &relay_static_x25519_sk,
            &relay_static_x25519_pk,
            &relay_static_mlkem_ek,
            &relay_fingerprint,
            network_id,
            &consensus_hash,
            hop_index,
            epoch,
        )
        .expect("relay_process_create must succeed on valid client material");

        let client_keys = client_complete(
            pending,
            &created,
            &relay_fingerprint,
            &relay_static_x25519_pk,
            &relay_static_mlkem_ek,
            &consensus_hash,
        )
        .expect("client_complete must succeed on valid relay response");

        assert_eq!(client_keys.fwd, relay_keys.fwd, "fwd mismatch");
        assert_eq!(client_keys.bwd, relay_keys.bwd, "bwd mismatch");
        assert_eq!(client_keys.hdr, relay_keys.hdr, "hdr mismatch");
        assert_eq!(client_keys.replay, relay_keys.replay, "replay mismatch");
        assert_eq!(
            client_keys.keepalive, relay_keys.keepalive,
            "keepalive mismatch"
        );
        assert_eq!(client_keys.e2e, relay_keys.e2e, "e2e mismatch");
        assert_eq!(client_keys.pad, relay_keys.pad, "pad mismatch");
        assert_eq!(client_keys.r#loop, relay_keys.r#loop, "loop mismatch");
        assert_eq!(client_keys.ratchet, relay_keys.ratchet, "ratchet mismatch");
    }

    /// Negative round-trip: corrupt one byte of auth_tag before client_complete.
    /// Must return Err(AuthTagMismatch) with no panic.
    #[test]
    fn test_client_rejects_bad_auth_tag() {
        let (relay_static_x25519_pk, relay_static_x25519_sk) = crate::crypto::generate_keypair();
        let relay_pq_kp = crate::crypto::pq_generate_keypair();
        let relay_static_mlkem_ek: [u8; 1184] = relay_pq_kp
            .ek
            .as_slice()
            .try_into()
            .expect("pq_generate_keypair always produces 1184-byte ek");
        let relay_fingerprint = [0x42u8; 32];
        let consensus_hash = [0u8; 32];

        let (create, pending) = client_initiate(1, 0x0300, 0x0001, 0x0007, 0, 0);

        let (mut created, _relay_keys) = relay_process_create(
            &create,
            &relay_static_x25519_sk,
            &relay_static_x25519_pk,
            &relay_static_mlkem_ek,
            &relay_fingerprint,
            1,
            &consensus_hash,
            0,
            0,
        )
        .expect("relay_process_create must succeed");

        created.auth_tag[0] ^= 0xff; // corrupt one byte

        let result = client_complete(
            pending,
            &created,
            &relay_fingerprint,
            &relay_static_x25519_pk,
            &relay_static_mlkem_ek,
            &consensus_hash,
        );

        assert!(
            matches!(result, Err(HandshakeError::AuthTagMismatch)),
            "expected Err(HandshakeError::AuthTagMismatch)",
        );
    }
}

#[cfg(test)]
mod ratchet_tests {
    use super::*;

    fn keys_at(epoch: u16) -> V3SessionKeys {
        V3SessionKeys::derive(&[0x11u8; 64], &[0xA5u8; 32], 2, epoch)
    }

    /// spec/handshake.md §6.1 against spec/vectors/ratchet.json.
    #[test]
    fn ratchet_master_secret_matches_spec_vector() {
        let raw = include_str!("../../spec/vectors/ratchet.json");
        let v: serde_json::Value = serde_json::from_str(raw).unwrap();
        let ms: [u8; 64] = hex::decode(v["MS_e"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let th: [u8; 32] = hex::decode(v["TH"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let hop = v["hop_index"].as_u64().unwrap() as u8;
        let next = v["next_epoch"].as_u64().unwrap() as u16;
        let got = crate::kdf::ratchet_master_secret(&ms, &th, hop, next);
        assert_eq!(hex::encode(*got), v["MS_e_plus_1"].as_str().unwrap());
    }

    #[test]
    fn next_epoch_is_deterministic_on_both_sides_and_changes_every_key() {
        let client = keys_at(0);
        let relay = keys_at(0);
        let c1 = client.next_epoch().unwrap();
        let r1 = relay.next_epoch().unwrap();
        assert_eq!(c1, r1, "client and relay derive identical epoch-1 keys");
        assert_eq!(c1.epoch, 1);
        for (a, b) in [
            (client.fwd, c1.fwd),
            (client.bwd, c1.bwd),
            (client.hdr, c1.hdr),
            (client.e2e, c1.e2e),
            (client.pad, c1.pad),
            (client.r#loop, c1.r#loop),
        ] {
            assert_ne!(a, b, "no key is reused across epochs");
        }
        assert_ne!(client.ms, c1.ms);
    }

    #[test]
    fn next_epoch_equals_ratcheting_the_master_secret_explicitly() {
        let k0 = keys_at(4);
        let ms5 = crate::kdf::ratchet_master_secret(&k0.ms, &k0.th, 2, 5);
        assert_eq!(
            k0.next_epoch().unwrap(),
            V3SessionKeys::derive(&ms5, &k0.th, 2, 5)
        );
    }

    #[test]
    fn epoch_counter_never_wraps() {
        assert!(keys_at(u16::MAX).next_epoch().is_none());
    }

    #[test]
    fn debug_output_never_contains_key_material() {
        let k = keys_at(0);
        let s = format!("{k:?}");
        assert!(!s.contains(&format!("{:?}", k.fwd[0..4].to_vec())));
        assert!(s.contains("hop_index") && !s.contains("fwd"));
    }

    #[test]
    fn handshake_derived_keys_carry_ms_th_and_can_ratchet() {
        let (create, pending) = client_initiate(
            1,
            crate::handshake_codec::PROTOCOL_VERSION_ZP3,
            crate::handshake_codec::SUITE_ZP3_A,
            0,
            1,
            0,
        );
        let (pk, sk) = crate::crypto::generate_keypair();
        let kp = crate::crypto::pq_generate_keypair();
        let ek: [u8; 1184] = kp.ek.clone().try_into().unwrap();
        let (created, relay) =
            relay_process_create(&create, &sk, &pk, &ek, &[7u8; 32], 1, &[9u8; 32], 1, 0).unwrap();
        let client = client_complete(pending, &created, &[7u8; 32], &pk, &ek, &[9u8; 32]).unwrap();
        assert_eq!(client, relay);
        assert_eq!(client.hop_index, 1);
        assert_eq!(client.next_epoch().unwrap(), relay.next_epoch().unwrap());
    }
}
