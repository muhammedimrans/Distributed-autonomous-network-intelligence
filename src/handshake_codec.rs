pub const CELL_PAYLOAD_LEN: usize = 1280;

pub const MSG_CREATE: u8   = 0x01;
pub const MSG_EXTEND: u8   = 0x02;
pub const MSG_RETRY: u8    = 0x08;
pub const MSG_CREATED: u8  = 0x81;
pub const MSG_EXTENDED: u8 = 0x82;

pub const PROTOCOL_VERSION_ZP3: u16 = 0x0300;
pub const SUITE_ZP3_A: u16          = 0x0001;

#[derive(Debug, PartialEq, Clone)]
pub struct CreatePayload {
    pub protocol_version:  u16,
    pub suite_id:          u16,
    pub capability_bitmap: u32,
    pub client_x25519_pk:  [u8; 32],
    pub client_mlkem_ek:   [u8; 1184],
    pub retry_cookie:      [u8; 16],
    /// ADR 0028 — raw 32-byte BLAKE2b-256 digest of the next hop's ML-DSA-65
    /// identity key (same value `descriptor::fingerprint_from_ml_dsa65_pk`
    /// represents, carried raw rather than as the "b2:"+hex display string).
    /// MUST be all-zero for CREATE (msg_type 0x01) — there is no next hop
    /// when establishing the Guard leg. MUST be non-zero for EXTEND
    /// (msg_type 0x02). Occupies the first 32 bytes of what was previously
    /// the fully-reserved 39-byte padding region at offset 1241; the
    /// trailing 7 bytes remain reserved (§3, ADR 0028 §8).
    pub next_hop_fingerprint: [u8; 32],
}

#[derive(Debug, PartialEq, Clone)]
pub struct CreatedPayload {
    pub protocol_version:  u16,
    pub suite_id:          u16,
    pub capability_bitmap: u32,
    pub relay_x25519_pk:   [u8; 32],
    pub relay_mlkem_ct:    [u8; 1088],
    pub auth_tag:          [u8; 32],
}

#[derive(Debug, PartialEq, Clone)]
pub struct RetryPayload {
    pub cookie: [u8; 16],
}

#[derive(Debug, PartialEq, Clone)]
pub enum HandshakeMessage {
    Create(CreatePayload),
    Extend(CreatePayload),
    Created(CreatedPayload),
    Extended(CreatedPayload),
    Retry(RetryPayload),
}

/// Parse error variants.
///
/// **Caller obligation (§9.7 fail-closed):** these variants are for internal
/// test/debug use only. Any caller wiring `parse()` into a network-facing
/// daemon path MUST discard the result silently regardless of which variant is
/// returned and MUST NOT construct a response, log line, or metric whose
/// content or timing differs by variant. Distinguishable per-variant behavior
/// is an oracle — it reveals packet structure information to an active
/// attacker and violates the spec §0 silent-discard guarantee.
#[derive(Debug, PartialEq)]
pub enum ParseError {
    BadLength,
    UnknownMsgType(u8),
    UnknownProtocolVersion(u16),
    UnknownSuiteId(u16),
    /// ADR 0028: CREATE (msg_type 0x01) carried a non-zero
    /// `next_hop_fingerprint` — that field is reserved-zero for CREATE.
    NonZeroNextHopInCreate,
    /// ADR 0028: EXTEND (msg_type 0x02) carried an all-zero
    /// `next_hop_fingerprint` — EXTEND MUST name a next hop.
    ZeroNextHopInExtend,
}

/// Serializes a handshake message into a 1280-byte cell payload.
/// Padding bytes are always zero on send (spec §3, §4, §8).
pub fn serialize(msg: &HandshakeMessage) -> [u8; CELL_PAYLOAD_LEN] {
    let mut buf = [0u8; CELL_PAYLOAD_LEN];
    match msg {
        HandshakeMessage::Create(p)   => write_create_body(&mut buf, MSG_CREATE,   p),
        HandshakeMessage::Extend(p)   => write_create_body(&mut buf, MSG_EXTEND,   p),
        HandshakeMessage::Created(p)  => write_created_body(&mut buf, MSG_CREATED,  p),
        HandshakeMessage::Extended(p) => write_created_body(&mut buf, MSG_EXTENDED, p),
        HandshakeMessage::Retry(p) => {
            buf[0] = MSG_RETRY;
            buf[1..17].copy_from_slice(&p.cookie);
            // buf[17..] is zero (padding, §8)
        }
    }
    buf
}

/// Parses a 1280-byte cell payload into a [`HandshakeMessage`].
///
/// Returns `Err` on any length, type, version, or suite mismatch.
/// Padding and reserved bytes are not checked (spec §0, §3, §4, §8).
/// See [`ParseError`] for the fail-closed caller obligation.
pub fn parse(payload: &[u8]) -> Result<HandshakeMessage, ParseError> {
    if payload.len() != CELL_PAYLOAD_LEN {
        return Err(ParseError::BadLength);
    }
    match payload[0] {
        MSG_CREATE   => parse_create_body(payload, false),
        MSG_EXTEND   => parse_create_body(payload, true),
        MSG_CREATED  => parse_created_body(payload, false),
        MSG_EXTENDED => parse_created_body(payload, true),
        MSG_RETRY => {
            let cookie: [u8; 16] = payload[1..17]
                .try_into()
                .map_err(|_| ParseError::BadLength)?;
            Ok(HandshakeMessage::Retry(RetryPayload { cookie }))
        }
        t => Err(ParseError::UnknownMsgType(t)),
    }
}

fn write_create_body(buf: &mut [u8; CELL_PAYLOAD_LEN], msg_type: u8, p: &CreatePayload) {
    buf[0] = msg_type;
    buf[1..3].copy_from_slice(&p.protocol_version.to_be_bytes());
    buf[3..5].copy_from_slice(&p.suite_id.to_be_bytes());
    buf[5..9].copy_from_slice(&p.capability_bitmap.to_be_bytes());
    buf[9..41].copy_from_slice(&p.client_x25519_pk);
    buf[41..1225].copy_from_slice(&p.client_mlkem_ek);
    buf[1225..1241].copy_from_slice(&p.retry_cookie);
    buf[1241..1273].copy_from_slice(&p.next_hop_fingerprint); // ADR 0028
    // buf[1273..] is zero (still-reserved 7 bytes, ADR 0028 §8)
}

fn write_created_body(buf: &mut [u8; CELL_PAYLOAD_LEN], msg_type: u8, p: &CreatedPayload) {
    buf[0] = msg_type;
    buf[1..3].copy_from_slice(&p.protocol_version.to_be_bytes());
    buf[3..5].copy_from_slice(&p.suite_id.to_be_bytes());
    buf[5..9].copy_from_slice(&p.capability_bitmap.to_be_bytes());
    buf[9..41].copy_from_slice(&p.relay_x25519_pk);
    buf[41..1129].copy_from_slice(&p.relay_mlkem_ct);
    buf[1129..1161].copy_from_slice(&p.auth_tag);
    // buf[1161..] is zero (padding, §4)
}

fn parse_create_body(payload: &[u8], is_extend: bool) -> Result<HandshakeMessage, ParseError> {
    let protocol_version = u16::from_be_bytes(
        payload[1..3].try_into().map_err(|_| ParseError::BadLength)?,
    );
    if protocol_version != PROTOCOL_VERSION_ZP3 {
        return Err(ParseError::UnknownProtocolVersion(protocol_version));
    }
    let suite_id = u16::from_be_bytes(
        payload[3..5].try_into().map_err(|_| ParseError::BadLength)?,
    );
    if suite_id != SUITE_ZP3_A {
        return Err(ParseError::UnknownSuiteId(suite_id));
    }
    let capability_bitmap = u32::from_be_bytes(
        payload[5..9].try_into().map_err(|_| ParseError::BadLength)?,
    );
    let client_x25519_pk: [u8; 32] = payload[9..41]
        .try_into()
        .map_err(|_| ParseError::BadLength)?;
    let client_mlkem_ek: [u8; 1184] = payload[41..1225]
        .try_into()
        .map_err(|_| ParseError::BadLength)?;
    let retry_cookie: [u8; 16] = payload[1225..1241]
        .try_into()
        .map_err(|_| ParseError::BadLength)?;
    let next_hop_fingerprint: [u8; 32] = payload[1241..1273]
        .try_into()
        .map_err(|_| ParseError::BadLength)?;
    // payload[1273..] is still-reserved padding — not checked (ADR 0028 §8)

    // ADR 0028 §7/§14: structural validity of next_hop_fingerprint is
    // checked here, before any asymmetric crypto runs — same fail-fast
    // philosophy as the retry_cookie/version/suite checks above.
    let is_zero = next_hop_fingerprint == [0u8; 32];
    if is_extend && is_zero {
        return Err(ParseError::ZeroNextHopInExtend);
    }
    if !is_extend && !is_zero {
        return Err(ParseError::NonZeroNextHopInCreate);
    }

    let p = CreatePayload {
        protocol_version,
        suite_id,
        capability_bitmap,
        client_x25519_pk,
        client_mlkem_ek,
        retry_cookie,
        next_hop_fingerprint,
    };
    if is_extend {
        Ok(HandshakeMessage::Extend(p))
    } else {
        Ok(HandshakeMessage::Create(p))
    }
}

fn parse_created_body(payload: &[u8], is_extended: bool) -> Result<HandshakeMessage, ParseError> {
    let protocol_version = u16::from_be_bytes(
        payload[1..3].try_into().map_err(|_| ParseError::BadLength)?,
    );
    if protocol_version != PROTOCOL_VERSION_ZP3 {
        return Err(ParseError::UnknownProtocolVersion(protocol_version));
    }
    let suite_id = u16::from_be_bytes(
        payload[3..5].try_into().map_err(|_| ParseError::BadLength)?,
    );
    if suite_id != SUITE_ZP3_A {
        return Err(ParseError::UnknownSuiteId(suite_id));
    }
    let capability_bitmap = u32::from_be_bytes(
        payload[5..9].try_into().map_err(|_| ParseError::BadLength)?,
    );
    let relay_x25519_pk: [u8; 32] = payload[9..41]
        .try_into()
        .map_err(|_| ParseError::BadLength)?;
    let relay_mlkem_ct: [u8; 1088] = payload[41..1129]
        .try_into()
        .map_err(|_| ParseError::BadLength)?;
    let auth_tag: [u8; 32] = payload[1129..1161]
        .try_into()
        .map_err(|_| ParseError::BadLength)?;
    // payload[1161..] is padding — not checked per §4

    let p = CreatedPayload {
        protocol_version,
        suite_id,
        capability_bitmap,
        relay_x25519_pk,
        relay_mlkem_ct,
        auth_tag,
    };
    if is_extended {
        Ok(HandshakeMessage::Extended(p))
    } else {
        Ok(HandshakeMessage::Created(p))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    // --- helpers ---

    fn hex_decode(s: &str) -> Vec<u8> {
        hex::decode(s).expect("invalid hex in vector file")
    }

    fn to_array<const N: usize>(v: Vec<u8>) -> [u8; N] {
        v.try_into().unwrap_or_else(|v: Vec<u8>| {
            panic!("expected {} bytes, got {}", N, v.len())
        })
    }

    fn parse_hex_u16(s: &str) -> u16 {
        u16::from_str_radix(s.trim_start_matches("0x"), 16)
            .expect("invalid hex u16 in vector file")
    }

    fn parse_hex_u32(s: &str) -> u32 {
        u32::from_str_radix(s.trim_start_matches("0x"), 16)
            .expect("invalid hex u32 in vector file")
    }

    fn sample_create() -> CreatePayload {
        CreatePayload {
            protocol_version:  PROTOCOL_VERSION_ZP3,
            suite_id:          SUITE_ZP3_A,
            capability_bitmap: 0xdeadbeef,
            client_x25519_pk:  [0xaa; 32],
            client_mlkem_ek:   [0xbb; 1184],
            retry_cookie:      [0xcc; 16],
            next_hop_fingerprint: [0u8; 32], // CREATE: MUST be zero (ADR 0028)
        }
    }

    fn sample_extend() -> CreatePayload {
        CreatePayload {
            next_hop_fingerprint: [0xee; 32], // EXTEND: MUST be non-zero (ADR 0028)
            ..sample_create()
        }
    }

    fn sample_created() -> CreatedPayload {
        CreatedPayload {
            protocol_version:  PROTOCOL_VERSION_ZP3,
            suite_id:          SUITE_ZP3_A,
            capability_bitmap: 0x00000001,
            relay_x25519_pk:   [0x11; 32],
            relay_mlkem_ct:    [0x22; 1088],
            auth_tag:          [0x33; 32],
        }
    }

    fn sample_retry() -> RetryPayload {
        RetryPayload { cookie: [0x44; 16] }
    }

    fn make_header(msg_type: u8, proto: u16, suite: u16) -> [u8; CELL_PAYLOAD_LEN] {
        let mut buf = [0u8; CELL_PAYLOAD_LEN];
        buf[0] = msg_type;
        buf[1..3].copy_from_slice(&proto.to_be_bytes());
        buf[3..5].copy_from_slice(&suite.to_be_bytes());
        buf
    }

    fn load_vectors() -> Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/spec/vectors/handshake_codec.json"
        );
        let raw = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("cannot read {}: {}", path, e));
        serde_json::from_str(&raw).expect("handshake_codec.json is not valid JSON")
    }

    // --- round-trip tests ---

    #[test]
    fn test_roundtrip_create() {
        let msg = HandshakeMessage::Create(sample_create());
        assert_eq!(parse(&serialize(&msg)).unwrap(), msg);
    }

    #[test]
    fn test_roundtrip_extend() {
        let msg = HandshakeMessage::Extend(sample_extend());
        assert_eq!(parse(&serialize(&msg)).unwrap(), msg);
    }

    #[test]
    fn test_roundtrip_created() {
        let msg = HandshakeMessage::Created(sample_created());
        assert_eq!(parse(&serialize(&msg)).unwrap(), msg);
    }

    #[test]
    fn test_roundtrip_extended() {
        let msg = HandshakeMessage::Extended(sample_created());
        assert_eq!(parse(&serialize(&msg)).unwrap(), msg);
    }

    #[test]
    fn test_roundtrip_retry() {
        let msg = HandshakeMessage::Retry(sample_retry());
        assert_eq!(parse(&serialize(&msg)).unwrap(), msg);
    }

    // --- negative / boundary tests ---

    #[test]
    fn test_parse_empty() {
        assert_eq!(parse(&[]), Err(ParseError::BadLength));
    }

    #[test]
    fn test_parse_too_short() {
        assert_eq!(parse(&[0u8; 100]), Err(ParseError::BadLength));
    }

    // Intentionally redundant with test_parse_too_short: both reach the same
    // BadLength guard at the top of parse(). Kept as a separate case to
    // document that truncation at a mid-field boundary (here, inside
    // client_mlkem_ek) is caught identically to an obviously-short payload.
    #[test]
    fn test_parse_truncated_mlkem_field() {
        assert_eq!(parse(&[0u8; 200]), Err(ParseError::BadLength));
    }

    #[test]
    fn test_parse_too_long() {
        assert_eq!(parse(&[0u8; 1281]), Err(ParseError::BadLength));
    }

    #[test]
    fn test_parse_unknown_msg_type() {
        // 0x09 = KEY_UPDATE per spec/wire.md §5 — a registered wire type this
        // codec does not handle, not a value that is invalid protocol-wide.
        let mut buf = [0u8; CELL_PAYLOAD_LEN];
        buf[0] = 0x09;
        assert_eq!(parse(&buf), Err(ParseError::UnknownMsgType(0x09)));
    }

    #[test]
    fn test_parse_create_unknown_version() {
        let buf = make_header(MSG_CREATE, 0x0200, SUITE_ZP3_A);
        assert_eq!(parse(&buf), Err(ParseError::UnknownProtocolVersion(0x0200)));
    }

    #[test]
    fn test_parse_create_unknown_suite() {
        let buf = make_header(MSG_CREATE, PROTOCOL_VERSION_ZP3, 0x0002);
        assert_eq!(parse(&buf), Err(ParseError::UnknownSuiteId(0x0002)));
    }

    #[test]
    fn test_parse_created_unknown_version() {
        let buf = make_header(MSG_CREATED, 0x0200, SUITE_ZP3_A);
        assert_eq!(parse(&buf), Err(ParseError::UnknownProtocolVersion(0x0200)));
    }

    #[test]
    fn test_parse_created_unknown_suite() {
        let buf = make_header(MSG_CREATED, PROTOCOL_VERSION_ZP3, 0x0002);
        assert_eq!(parse(&buf), Err(ParseError::UnknownSuiteId(0x0002)));
    }

    // --- padding-nonzero-accepted tests ---
    //
    // These prove the spec §3/§4/§8 "MUST NOT be checked on receive" rule is
    // implemented, not merely commented. Each test:
    //   (1) serializes a known payload (padding is zero by construction),
    //   (2) overwrites the entire padding region with 0xFF,
    //   (3) asserts parse() returns Ok — padding is not checked,
    //   (4) asserts the returned struct fields are identical to the original —
    //       padding corruption does not leak into or displace any real field.

    #[test]
    fn test_parse_create_padding_nonzero_accepted() {
        // ADR 0028 narrows the ignored-on-receive region to the trailing 7
        // bytes only [1273..1280) — the first 32 [1241..1273) are now the
        // checked next_hop_fingerprint field (see the dedicated
        // NonZeroNextHopInCreate/ZeroNextHopInExtend tests below).
        let original = sample_create();
        let mut buf = serialize(&HandshakeMessage::Create(original.clone()));
        buf[1273..1280].fill(0xFF); // overwrite still-reserved 7-byte tail
        let result = parse(&buf).expect("parse rejected nonzero CREATE reserved tail");
        match result {
            HandshakeMessage::Create(ref p) => assert_eq!(p, &original),
            _ => panic!("expected Create variant, got {:?}", result),
        }
    }

    #[test]
    fn test_parse_extend_reserved_tail_nonzero_accepted() {
        let original = sample_extend();
        let mut buf = serialize(&HandshakeMessage::Extend(original.clone()));
        buf[1273..1280].fill(0xFF); // still-reserved 7-byte tail
        let result = parse(&buf).expect("parse rejected nonzero EXTEND reserved tail");
        match result {
            HandshakeMessage::Extend(ref p) => assert_eq!(p, &original),
            _ => panic!("expected Extend variant, got {:?}", result),
        }
    }

    #[test]
    fn test_parse_create_nonzero_next_hop_rejected() {
        let mut buf = serialize(&HandshakeMessage::Create(sample_create()));
        buf[1241..1273].fill(0x01); // non-zero next_hop_fingerprint on CREATE
        assert_eq!(parse(&buf), Err(ParseError::NonZeroNextHopInCreate));
    }

    #[test]
    fn test_parse_extend_zero_next_hop_rejected() {
        let mut buf = serialize(&HandshakeMessage::Extend(sample_extend()));
        buf[1241..1273].fill(0x00); // all-zero next_hop_fingerprint on EXTEND
        assert_eq!(parse(&buf), Err(ParseError::ZeroNextHopInExtend));
    }

    #[test]
    fn test_parse_created_padding_nonzero_accepted() {
        let original = sample_created();
        let mut buf = serialize(&HandshakeMessage::Created(original.clone()));
        buf[1161..1280].fill(0xFF); // overwrite 119-byte padding region (§4)
        let result = parse(&buf).expect("parse rejected nonzero CREATED padding");
        match result {
            HandshakeMessage::Created(ref p) => assert_eq!(p, &original),
            _ => panic!("expected Created variant, got {:?}", result),
        }
    }

    #[test]
    fn test_parse_retry_padding_nonzero_accepted() {
        let original = sample_retry();
        let mut buf = serialize(&HandshakeMessage::Retry(original.clone()));
        buf[17..1280].fill(0xFF); // overwrite 1263-byte padding region (§8)
        let result = parse(&buf).expect("parse rejected nonzero RETRY padding");
        match result {
            HandshakeMessage::Retry(ref p) => assert_eq!(p, &original),
            _ => panic!("expected Retry variant, got {:?}", result),
        }
    }

    // --- vector tests (spec/vectors/handshake_codec.json) ---

    #[test]
    fn test_vector_create() {
        let v = load_vectors();
        let cv = &v["create"];
        let f = &cv["fields"];
        let expected_bytes = hex_decode(cv["bytes"].as_str().unwrap());

        // Parse direction: vector bytes → HandshakeMessage → verify fields.
        let msg = parse(&expected_bytes).expect("parse failed on vector bytes");
        let p = match &msg {
            HandshakeMessage::Create(p) => p,
            _ => panic!("expected Create, got {:?}", msg),
        };
        assert_eq!(p.protocol_version,
                   parse_hex_u16(f["protocol_version"].as_str().unwrap()));
        assert_eq!(p.suite_id,
                   parse_hex_u16(f["suite_id"].as_str().unwrap()));
        assert_eq!(p.capability_bitmap,
                   parse_hex_u32(f["capability_bitmap"].as_str().unwrap()));
        assert_eq!(&p.client_x25519_pk[..],
                   hex_decode(f["client_x25519_pk"].as_str().unwrap()).as_slice());
        assert_eq!(&p.client_mlkem_ek[..],
                   hex_decode(f["client_mlkem_ek"].as_str().unwrap()).as_slice());
        assert_eq!(p.retry_cookie,
                   to_array::<16>(hex_decode(f["retry_cookie"].as_str().unwrap())));
        assert_eq!(p.next_hop_fingerprint,
                   to_array::<32>(hex_decode(f["next_hop_fingerprint"].as_str().unwrap())));

        // Serialize direction: struct from field values → bytes must match vector.
        let constructed = HandshakeMessage::Create(CreatePayload {
            protocol_version:  parse_hex_u16(f["protocol_version"].as_str().unwrap()),
            suite_id:          parse_hex_u16(f["suite_id"].as_str().unwrap()),
            capability_bitmap: parse_hex_u32(f["capability_bitmap"].as_str().unwrap()),
            client_x25519_pk:  to_array::<32>(
                                   hex_decode(f["client_x25519_pk"].as_str().unwrap())),
            client_mlkem_ek:   to_array::<1184>(
                                   hex_decode(f["client_mlkem_ek"].as_str().unwrap())),
            retry_cookie:      to_array::<16>(
                                   hex_decode(f["retry_cookie"].as_str().unwrap())),
            next_hop_fingerprint: to_array::<32>(
                                   hex_decode(f["next_hop_fingerprint"].as_str().unwrap())),
        });
        assert_eq!(&serialize(&constructed)[..], expected_bytes.as_slice(),
            "serialize direction: output does not match vector bytes");
    }

    #[test]
    fn test_vector_extend() {
        let v = load_vectors();
        let cv = &v["extend"];
        let f = &cv["fields"];
        let expected_bytes = hex_decode(cv["bytes"].as_str().unwrap());

        let msg = parse(&expected_bytes).expect("parse failed on extend vector bytes");
        let p = match &msg {
            HandshakeMessage::Extend(p) => p,
            _ => panic!("expected Extend, got {:?}", msg),
        };
        assert_eq!(p.protocol_version,
                   parse_hex_u16(f["protocol_version"].as_str().unwrap()));
        assert_eq!(p.suite_id,
                   parse_hex_u16(f["suite_id"].as_str().unwrap()));
        assert_eq!(p.capability_bitmap,
                   parse_hex_u32(f["capability_bitmap"].as_str().unwrap()));
        assert_eq!(&p.client_x25519_pk[..],
                   hex_decode(f["client_x25519_pk"].as_str().unwrap()).as_slice());
        assert_eq!(&p.client_mlkem_ek[..],
                   hex_decode(f["client_mlkem_ek"].as_str().unwrap()).as_slice());
        assert_eq!(p.retry_cookie,
                   to_array::<16>(hex_decode(f["retry_cookie"].as_str().unwrap())));
        assert_eq!(p.next_hop_fingerprint,
                   to_array::<32>(hex_decode(f["next_hop_fingerprint"].as_str().unwrap())));

        let constructed = HandshakeMessage::Extend(CreatePayload {
            protocol_version:  parse_hex_u16(f["protocol_version"].as_str().unwrap()),
            suite_id:          parse_hex_u16(f["suite_id"].as_str().unwrap()),
            capability_bitmap: parse_hex_u32(f["capability_bitmap"].as_str().unwrap()),
            client_x25519_pk:  to_array::<32>(
                                   hex_decode(f["client_x25519_pk"].as_str().unwrap())),
            client_mlkem_ek:   to_array::<1184>(
                                   hex_decode(f["client_mlkem_ek"].as_str().unwrap())),
            retry_cookie:      to_array::<16>(
                                   hex_decode(f["retry_cookie"].as_str().unwrap())),
            next_hop_fingerprint: to_array::<32>(
                                   hex_decode(f["next_hop_fingerprint"].as_str().unwrap())),
        });
        assert_eq!(&serialize(&constructed)[..], expected_bytes.as_slice(),
            "serialize direction: output does not match extend vector bytes");
    }

    #[test]
    fn test_vector_created() {
        let v = load_vectors();
        let cv = &v["created"];
        let f = &cv["fields"];
        let expected_bytes = hex_decode(cv["bytes"].as_str().unwrap());

        // Parse direction.
        let msg = parse(&expected_bytes).expect("parse failed on vector bytes");
        let p = match &msg {
            HandshakeMessage::Created(p) => p,
            _ => panic!("expected Created, got {:?}", msg),
        };
        assert_eq!(p.protocol_version,
                   parse_hex_u16(f["protocol_version"].as_str().unwrap()));
        assert_eq!(p.suite_id,
                   parse_hex_u16(f["suite_id"].as_str().unwrap()));
        assert_eq!(p.capability_bitmap,
                   parse_hex_u32(f["capability_bitmap"].as_str().unwrap()));
        assert_eq!(&p.relay_x25519_pk[..],
                   hex_decode(f["relay_x25519_pk"].as_str().unwrap()).as_slice());
        assert_eq!(&p.relay_mlkem_ct[..],
                   hex_decode(f["relay_mlkem_ct"].as_str().unwrap()).as_slice());
        assert_eq!(p.auth_tag,
                   to_array::<32>(hex_decode(f["auth_tag"].as_str().unwrap())));

        // Serialize direction.
        let constructed = HandshakeMessage::Created(CreatedPayload {
            protocol_version:  parse_hex_u16(f["protocol_version"].as_str().unwrap()),
            suite_id:          parse_hex_u16(f["suite_id"].as_str().unwrap()),
            capability_bitmap: parse_hex_u32(f["capability_bitmap"].as_str().unwrap()),
            relay_x25519_pk:   to_array::<32>(
                                   hex_decode(f["relay_x25519_pk"].as_str().unwrap())),
            relay_mlkem_ct:    to_array::<1088>(
                                   hex_decode(f["relay_mlkem_ct"].as_str().unwrap())),
            auth_tag:          to_array::<32>(
                                   hex_decode(f["auth_tag"].as_str().unwrap())),
        });
        assert_eq!(&serialize(&constructed)[..], expected_bytes.as_slice(),
            "serialize direction: output does not match vector bytes");
    }

    #[test]
    fn test_vector_extended() {
        let v = load_vectors();
        let cv = &v["extended"];
        let f = &cv["fields"];
        let expected_bytes = hex_decode(cv["bytes"].as_str().unwrap());

        let msg = parse(&expected_bytes).expect("parse failed on extended vector bytes");
        let p = match &msg {
            HandshakeMessage::Extended(p) => p,
            _ => panic!("expected Extended, got {:?}", msg),
        };
        assert_eq!(p.protocol_version,
                   parse_hex_u16(f["protocol_version"].as_str().unwrap()));
        assert_eq!(p.suite_id,
                   parse_hex_u16(f["suite_id"].as_str().unwrap()));
        assert_eq!(p.capability_bitmap,
                   parse_hex_u32(f["capability_bitmap"].as_str().unwrap()));
        assert_eq!(&p.relay_x25519_pk[..],
                   hex_decode(f["relay_x25519_pk"].as_str().unwrap()).as_slice());
        assert_eq!(&p.relay_mlkem_ct[..],
                   hex_decode(f["relay_mlkem_ct"].as_str().unwrap()).as_slice());
        assert_eq!(p.auth_tag,
                   to_array::<32>(hex_decode(f["auth_tag"].as_str().unwrap())));

        let constructed = HandshakeMessage::Extended(CreatedPayload {
            protocol_version:  parse_hex_u16(f["protocol_version"].as_str().unwrap()),
            suite_id:          parse_hex_u16(f["suite_id"].as_str().unwrap()),
            capability_bitmap: parse_hex_u32(f["capability_bitmap"].as_str().unwrap()),
            relay_x25519_pk:   to_array::<32>(
                                   hex_decode(f["relay_x25519_pk"].as_str().unwrap())),
            relay_mlkem_ct:    to_array::<1088>(
                                   hex_decode(f["relay_mlkem_ct"].as_str().unwrap())),
            auth_tag:          to_array::<32>(
                                   hex_decode(f["auth_tag"].as_str().unwrap())),
        });
        assert_eq!(&serialize(&constructed)[..], expected_bytes.as_slice(),
            "serialize direction: output does not match extended vector bytes");
    }

    #[test]
    fn test_vector_retry() {
        let v = load_vectors();
        let cv = &v["retry"];
        let f = &cv["fields"];
        let expected_bytes = hex_decode(cv["bytes"].as_str().unwrap());

        // Parse direction.
        let msg = parse(&expected_bytes).expect("parse failed on vector bytes");
        let p = match &msg {
            HandshakeMessage::Retry(p) => p,
            _ => panic!("expected Retry, got {:?}", msg),
        };
        assert_eq!(p.cookie,
                   to_array::<16>(hex_decode(f["cookie"].as_str().unwrap())));

        // Serialize direction.
        let constructed = HandshakeMessage::Retry(RetryPayload {
            cookie: to_array::<16>(hex_decode(f["cookie"].as_str().unwrap())),
        });
        assert_eq!(&serialize(&constructed)[..], expected_bytes.as_slice(),
            "serialize direction: output does not match vector bytes");
    }
}
