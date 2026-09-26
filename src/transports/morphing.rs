//! Traffic morphing — makes Zero Protocol look like TLS 1.3 HTTPS traffic.
#![allow(clippy::doc_overindented_list_items)]
//!
//! This is a **cosmetic framing layer only**.  The real encryption is
//! Sphinx / ChaCha20-Poly1305 underneath.  Morphing adds:
//!
//!  1. TLS record framing — every outbound packet is wrapped in one or more
//!     TLS Application Data records (0x17 0x03 0x01 <len>).
//!
//!  2. Full TLS 1.3 handshake mimic — first contact on each circuit produces
//!     the exact message sequence a real TLS 1.3 connection uses:
//!       ClientHello → ServerHello → EncryptedExtensions → (Finished) → AppData
//!     A post-handshake KeyUpdate is sent once per session to match real
//!     TLS 1.3 behaviour and eliminate its absence as a DPI fingerprint.
//!
//!  3. Packet-size jitter — cells are padded or split across 1–3 records
//!     targeting the HTTPS MTU distribution (~1400 byte records).
//!
//! Wire format for data records (record_wrap):
//! ```text
//!   [0x17][0x03][0x01][record_len u16 BE][envelope ...]
//!                                          └─ [real_payload_len u32 BE][payload][random pad]
//! ```
//! AppData records use legacy_record_version 0x0301 (TLS 1.0) as required
//! by RFC 8446 §5.1 for TLS 1.3 middlebox compatibility.
//! Post-ServerHello records (EncryptedExtensions, KeyUpdate) use 0x0303.
//! The u32 real_payload_len prefix lets record_unwrap strip padding cleanly.
//! Large payloads may be split across 2–3 consecutive TLS records.

/// TLS content type: Handshake (ClientHello / ServerHello)
pub const TLS_RECORD_HANDSHAKE: u8 = 0x16;
/// TLS content type: Application Data (real Zero Protocol packets)
pub const TLS_RECORD_APP_DATA: u8 = 0x17;
/// RFC 8446 §5.1: legacy_record_version for TLS 1.3 Application Data records.
/// MUST be 0x0301 (TLS 1.0) to avoid middlebox interference.
const TLS_APP_DATA_VER: [u8; 2] = [0x03, 0x01];
/// Version bytes used in Handshake records (ServerHello, etc.) — 0x0303 per RFC 8446.
const TLS_HS_VER: [u8; 2] = [0x03, 0x03];
/// Overhead per TLS record header (1 type + 2 version + 2 length)
const TLS_HDR: usize = 5;
/// Inner envelope prefix: 4-byte real payload length
const ENV_PREFIX: usize = 4;
/// Target record body size — matches typical HTTPS MTU record
const TARGET_RECORD_BODY: usize = 1390;

// ---------------------------------------------------------------------------
// Realistic SNI hostnames used in fake ClientHellos
// ---------------------------------------------------------------------------

static SNI_POOL: &[&str] = &[
    "cdn.cloudflare.com",
    "ssl.gstatic.com",
    "static.cloudflareinsights.com",
    "ajax.googleapis.com",
    "www.google.com",
    "clients3.google.com",
    "safebrowsing.googleapis.com",
    "fonts.googleapis.com",
    "apis.google.com",
    "www.gstatic.com",
];

/// Pick a random plausible SNI hostname.
pub fn pick_sni() -> &'static str {
    let i = (rand::random::<u8>() as usize) % SNI_POOL.len();
    SNI_POOL[i]
}

// ---------------------------------------------------------------------------
// TLS record helpers
// ---------------------------------------------------------------------------

/// Append one TLS AppData record to `out`.
/// Uses version 0x0301 per RFC 8446 §5.1 (middlebox compatibility).
fn push_app_data_record(out: &mut Vec<u8>, body: &[u8]) {
    out.push(TLS_RECORD_APP_DATA);
    out.extend_from_slice(&TLS_APP_DATA_VER);
    let len = body.len() as u16;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
}

// ---------------------------------------------------------------------------
// Public: record_wrap / record_unwrap
// ---------------------------------------------------------------------------

/// Wrap `payload` in 1–3 TLS Application Data records with size jitter.
///
/// Envelope layout (inside the TLS records):
/// `[real_len u32 BE][payload][random padding to reach target size]`
pub fn record_wrap(payload: &[u8]) -> Vec<u8> {
    // Build the inner envelope
    let real_len = payload.len() as u32;

    // Choose target padded size based on HTTPS-like distribution
    let rng: u8 = rand::random();
    let target_body: usize = if rng < 153 {
        // ~60%: near-MTU record
        TARGET_RECORD_BODY + (rand::random::<u16>() as usize % 60)
    } else if rng < 230 {
        // ~30%: mid-sized
        400 + (rand::random::<u16>() as usize % 400)
    } else {
        // ~10%: small (headers, acks)
        80 + (rand::random::<u16>() as usize % 100)
    };

    let envelope_len = (ENV_PREFIX + payload.len()).max(target_body);
    let mut envelope = Vec::with_capacity(envelope_len);
    envelope.extend_from_slice(&real_len.to_be_bytes());
    envelope.extend_from_slice(payload);
    // Pad to target size with random bytes
    let pad_needed = envelope_len.saturating_sub(ENV_PREFIX + payload.len());
    envelope.extend((0..pad_needed).map(|_| rand::random::<u8>()));

    // Choose how many TLS records to split into (jitter)
    let split_rng: u8 = rand::random();
    let n_records = if split_rng < 200 {
        1 // ~78%: single record
    } else if split_rng < 245 {
        2 // ~18%: two records
    } else {
        3 // ~4%: three records
    };

    let mut out = Vec::with_capacity(n_records * TLS_HDR + envelope.len());

    if n_records == 1 {
        push_app_data_record(&mut out, &envelope);
    } else if n_records == 2 {
        let split = envelope.len() / 2 + (rand::random::<u8>() as usize % 16).saturating_sub(8);
        let split = split.clamp(1, envelope.len() - 1);
        push_app_data_record(&mut out, &envelope[..split]);
        push_app_data_record(&mut out, &envelope[split..]);
    } else {
        let s1 = envelope.len() / 3;
        let s2 = envelope.len() * 2 / 3;
        push_app_data_record(&mut out, &envelope[..s1]);
        push_app_data_record(&mut out, &envelope[s1..s2]);
        push_app_data_record(&mut out, &envelope[s2..]);
    }

    out
}

/// Unwrap TLS Application Data record(s) and recover the original payload.
///
/// Returns `None` if the data is not valid TLS AppData framing or the
/// envelope is too short.
pub fn record_unwrap(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < TLS_HDR {
        return None;
    }
    if data[0] != TLS_RECORD_APP_DATA {
        return None;
    }

    // Reassemble all consecutive TLS AppData records.
    // Accept any minor version (0x0301 or 0x0303) — both appear in TLS 1.3.
    let mut combined = Vec::new();
    let mut pos = 0;
    while pos + TLS_HDR <= data.len() {
        if data[pos] != TLS_RECORD_APP_DATA {
            break;
        }
        if data[pos + 1] != 0x03 {
            break;
        } // major version must be 3
        let body_len = u16::from_be_bytes([data[pos + 3], data[pos + 4]]) as usize;
        if pos + TLS_HDR + body_len > data.len() {
            break;
        }
        combined.extend_from_slice(&data[pos + TLS_HDR..pos + TLS_HDR + body_len]);
        pos += TLS_HDR + body_len;
    }

    if combined.len() < ENV_PREFIX {
        return None;
    }

    // Read the real payload length prefix
    let real_len =
        u32::from_be_bytes([combined[0], combined[1], combined[2], combined[3]]) as usize;

    if combined.len() < ENV_PREFIX + real_len {
        return None;
    }

    Some(combined[ENV_PREFIX..ENV_PREFIX + real_len].to_vec())
}

// ---------------------------------------------------------------------------
// TLS ClientHello mimic
// ---------------------------------------------------------------------------

/// Build a fake TLS 1.3 ClientHello for the given SNI hostname.
///
/// Includes:
/// - 32-byte random client random
/// - 32-byte random session ID (looks like session resumption)
/// - Cipher suites: TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256,
///                  TLS_AES_128_GCM_SHA256, plus SCSV
/// - Extensions: server_name, supported_versions, supported_groups,
///               signature_algorithms, key_share
pub fn build_client_hello(sni: &str) -> Vec<u8> {
    // ── Extensions ────────────────────────────────────────────────────────

    // server_name (0x0000)
    let sni_bytes = sni.as_bytes();
    let sni_name_len = sni_bytes.len() as u16;
    let sni_list_len = 3 + sni_name_len; // name_type(1) + name_len(2) + name
    let sni_ext_data_len = 2 + sni_list_len; // list_len(2) + list
    let mut ext_sni = Vec::new();
    ext_sni.extend_from_slice(&0x0000u16.to_be_bytes()); // type: server_name
    ext_sni.extend_from_slice(&(sni_ext_data_len).to_be_bytes()); // ext len
    ext_sni.extend_from_slice(&sni_list_len.to_be_bytes()); // server_name_list_len
    ext_sni.push(0x00); // name_type: host_name
    ext_sni.extend_from_slice(&sni_name_len.to_be_bytes()); // name_len
    ext_sni.extend_from_slice(sni_bytes); // name

    // supported_versions (0x002b): TLS 1.3 ONLY.
    // RFC 8446: advertising ONLY 0x0304 is the definitive DPI signal that
    // this is TLS 1.3.  Including 0x0303 here would allow downgrade to 1.2.
    let ext_sv: &[u8] = &[
        0x00, 0x2b, // type: supported_versions
        0x00, 0x03, // ext data len: 3 bytes
        0x02, // versions list len: 2 bytes (one version)
        0x03, 0x04, // TLS 1.3 (0x0304) — only entry
    ];

    // supported_groups (0x000a): x25519, secp256r1
    let ext_sg: &[u8] = &[
        0x00, 0x0a, // type
        0x00, 0x06, // ext len
        0x00, 0x04, // groups list len
        0x00, 0x1d, // x25519
        0x00, 0x17, // secp256r1
    ];

    // signature_algorithms (0x000d)
    let ext_sa: &[u8] = &[
        0x00, 0x0d, // type
        0x00, 0x0a, // ext len
        0x00, 0x08, // algorithms list len
        0x08, 0x04, // rsa_pss_rsae_sha256
        0x04, 0x03, // ecdsa_secp256r1_sha256
        0x08, 0x07, // ed25519
        0x04, 0x01, // rsa_pkcs1_sha256
    ];

    // key_share (0x0033): one fake x25519 public key (32 random bytes)
    let mut ks_pk = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut ks_pk);
    let mut ext_ks = Vec::new();
    ext_ks.extend_from_slice(&0x0033u16.to_be_bytes()); // type
    ext_ks.extend_from_slice(&38u16.to_be_bytes()); // ext len: 2(list_len)+2(group)+2(kex_len)+32
    ext_ks.extend_from_slice(&36u16.to_be_bytes()); // client_shares list len
    ext_ks.extend_from_slice(&0x001du16.to_be_bytes()); // x25519
    ext_ks.extend_from_slice(&32u16.to_be_bytes()); // key_exchange len
    ext_ks.extend_from_slice(&ks_pk); // key_exchange data

    // Assemble all extensions
    let mut all_ext = Vec::new();
    all_ext.extend_from_slice(&ext_sni);
    all_ext.extend_from_slice(ext_sv);
    all_ext.extend_from_slice(ext_sg);
    all_ext.extend_from_slice(ext_sa);
    all_ext.extend_from_slice(&ext_ks);

    // ── ClientHello body ────────────────────────────────────────────────────

    let mut hello = Vec::new();
    // legacy_version: TLS 1.2 (0x0303)
    hello.extend_from_slice(&[0x03, 0x03]);
    // client random: 32 random bytes
    let mut client_random = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut client_random);
    hello.extend_from_slice(&client_random);
    // session_id: 32 random bytes (looks like resumption attempt)
    let mut session_id = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut session_id);
    hello.push(32); // session_id len
    hello.extend_from_slice(&session_id);
    // cipher_suites:
    //   TLS_AES_256_GCM_SHA384    (0x1302)
    //   TLS_CHACHA20_POLY1305_SHA256 (0x1303)
    //   TLS_AES_128_GCM_SHA256    (0x1301)
    //   TLS_EMPTY_RENEGOTIATION_INFO_SCSV (0x00ff)
    let cipher_suites: &[u8] = &[
        0x00, 0x08, // cipher_suites length (4 suites × 2 bytes)
        0x13, 0x02, // TLS_AES_256_GCM_SHA384
        0x13, 0x03, // TLS_CHACHA20_POLY1305_SHA256
        0x13, 0x01, // TLS_AES_128_GCM_SHA256
        0x00, 0xff, // TLS_EMPTY_RENEGOTIATION_INFO_SCSV
    ];
    hello.extend_from_slice(cipher_suites);
    // compression_methods: null only
    hello.extend_from_slice(&[0x01, 0x00]);
    // extensions
    let ext_len = all_ext.len() as u16;
    hello.extend_from_slice(&ext_len.to_be_bytes());
    hello.extend_from_slice(&all_ext);

    // ── Handshake header ────────────────────────────────────────────────────
    let hs_body_len = hello.len();
    let mut handshake = vec![
        0x01, // HandshakeType: client_hello
        // 3-byte length
        ((hs_body_len >> 16) & 0xff) as u8,
        ((hs_body_len >> 8) & 0xff) as u8,
        (hs_body_len & 0xff) as u8,
    ];
    handshake.extend_from_slice(&hello);

    // ── TLS Record ──────────────────────────────────────────────────────────
    // ClientHello record uses TLS 1.0 version (0x0301) in the record layer
    // for maximum compatibility, even though the inner hello says TLS 1.2.
    let rec_len = handshake.len() as u16;
    let mut record = Vec::new();
    record.push(TLS_RECORD_HANDSHAKE); // 0x16
    record.extend_from_slice(&[0x03, 0x01]); // legacy record version: TLS 1.0
    record.extend_from_slice(&rec_len.to_be_bytes());
    record.extend_from_slice(&handshake);

    record
}

/// Build a fake TLS ServerHello in response to a ClientHello.
///
/// Echoes the `session_id` if provided (from the ClientHello).
/// Selects TLS_AES_256_GCM_SHA384 to look like Chrome's preferred suite.
pub fn build_server_hello(session_id: Option<&[u8]>) -> Vec<u8> {
    // server random (32 bytes)
    let mut server_random = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut server_random);

    let sid: &[u8] = session_id.unwrap_or(&[]);
    let sid_len = sid.len().min(32) as u8;

    // Extensions:
    // supported_versions (0x002b): selected version = TLS 1.3 (0x0304).
    // RFC 8446 §4.2.1: the ServerHello supported_versions carries a single
    // selected version, NOT a list — ext data is exactly 2 bytes (the version).
    let ext_sv: &[u8] = &[
        0x00, 0x2b, // type: supported_versions
        0x00, 0x02, // ext data len: 2 bytes (selected version only)
        0x03, 0x04, // selected_version: TLS 1.3 (0x0304)
    ];

    // ServerHello body.
    // legacy_version MUST be 0x0303 per RFC 8446 §4.1.3 — the actual
    // negotiated version is signalled via the supported_versions extension.
    let mut hello = Vec::new();
    hello.extend_from_slice(&[0x03, 0x03]); // legacy_version = TLS 1.2 (required by RFC 8446)
    hello.extend_from_slice(&server_random);
    hello.push(sid_len);
    hello.extend_from_slice(&sid[..sid_len as usize]);
    hello.extend_from_slice(&[0x13, 0x02]); // TLS_AES_256_GCM_SHA384
    hello.push(0x00); // compression: null
    let ext_len = ext_sv.len() as u16;
    hello.extend_from_slice(&ext_len.to_be_bytes());
    hello.extend_from_slice(ext_sv);

    // Handshake header
    let hs_body_len = hello.len();
    let mut handshake = vec![
        0x02, // HandshakeType: server_hello
        ((hs_body_len >> 16) & 0xff) as u8,
        ((hs_body_len >> 8) & 0xff) as u8,
        (hs_body_len & 0xff) as u8,
    ];
    handshake.extend_from_slice(&hello);

    // TLS record — Handshake records use 0x0303 per RFC 8446
    let rec_len = handshake.len() as u16;
    let mut record = Vec::new();
    record.push(TLS_RECORD_HANDSHAKE);
    record.extend_from_slice(&TLS_HS_VER);
    record.extend_from_slice(&rec_len.to_be_bytes());
    record.extend_from_slice(&handshake);

    record
}

/// Build a fake TLS 1.3 EncryptedExtensions message.
///
/// In TLS 1.3 the EncryptedExtensions record immediately follows the
/// ServerHello.  At the record layer it is an Application Data record
/// (content type 0x17, version 0x0303) carrying a TLSInnerPlaintext whose
/// last byte is the real content type (0x16 = Handshake).
///
/// This emits a minimal mimic with an empty extensions list so the
/// handshake sequence seen by Wireshark / DPI is:
///   ClientHello → ServerHello → EncryptedExtensions → (Finished) → AppData
#[cfg(test)]
pub fn build_encrypted_extensions() -> Vec<u8> {
    // EncryptedExtensions body: empty extensions list (2-byte zero field)
    let ee_body: &[u8] = &[0x00, 0x00];
    let ee_body_len = ee_body.len();

    // Handshake framing: [type=0x08][3-byte length][body]
    let mut hs = vec![
        0x08u8, // HandshakeType: encrypted_extensions
        ((ee_body_len >> 16) & 0xff) as u8,
        ((ee_body_len >> 8) & 0xff) as u8,
        (ee_body_len & 0xff) as u8,
    ];
    hs.extend_from_slice(ee_body);

    // TLSInnerPlaintext: [handshake message][inner_content_type=0x16]
    hs.push(0x16); // inner content_type: Handshake

    // Outer TLS record: content_type=0x17, version=0x0303 (per RFC 8446 §5.1
    // post-ServerHello records always carry 0x0303 in the record layer)
    let mut record = Vec::new();
    record.push(TLS_RECORD_APP_DATA); // 0x17
    record.extend_from_slice(&TLS_HS_VER); // 0x0303
    let rec_len = hs.len() as u16;
    record.extend_from_slice(&rec_len.to_be_bytes());
    record.extend_from_slice(&hs);

    record
}

/// Build a fake TLS 1.3 KeyUpdate message.
///
/// Real TLS 1.3 connections send a KeyUpdate once per session to rotate
/// traffic keys; its absence is a detectable fingerprint.  This emits a
/// single KeyUpdate (request_update = 0 = update_not_requested) after the
/// fake handshake sequence to close that gap.
///
/// Like EncryptedExtensions, it is an Application Data record (0x17 / 0x0303)
/// carrying a TLSInnerPlaintext ending with inner content type 0x16.
#[cfg(test)]
pub fn build_key_update() -> Vec<u8> {
    // HandshakeType 0x18 (key_update), body length = 1, request_update = 0
    let hs = vec![
        0x18u8, // HandshakeType: key_update
        0x00, 0x00, 0x01, // length = 1
        0x00, // request_update = update_not_requested
        0x16, // inner content_type: Handshake
    ];
    // Outer TLS record
    let mut record = Vec::new();
    record.push(TLS_RECORD_APP_DATA); // 0x17
    record.extend_from_slice(&TLS_HS_VER); // 0x0303
    let rec_len = hs.len() as u16;
    record.extend_from_slice(&rec_len.to_be_bytes());
    record.extend_from_slice(&hs);

    record
}

/// Try to extract the session ID bytes from a ClientHello record.
/// Returns `None` if the packet is not a recognisable ClientHello.
pub fn extract_session_id(data: &[u8]) -> Option<Vec<u8>> {
    // TLS record header (5) + handshake header (4) + hello version (2) + random (32)
    let base = 5 + 4 + 2 + 32;
    if data.len() < base + 1 {
        return None;
    }
    if data[0] != TLS_RECORD_HANDSHAKE {
        return None;
    }
    if data[5] != 0x01 {
        return None;
    } // HandshakeType: client_hello
    let sid_len = data[base] as usize;
    if data.len() < base + 1 + sid_len {
        return None;
    }
    Some(data[base + 1..base + 1 + sid_len].to_vec())
}

// ---------------------------------------------------------------------------
// Self-test
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_small() {
        let payload = b"hello zero protocol morphing layer";
        let wrapped = record_wrap(payload);
        let unwrapped = record_unwrap(&wrapped).expect("unwrap failed");
        assert_eq!(unwrapped, payload);
    }

    #[test]
    fn roundtrip_large() {
        let payload: Vec<u8> = (0..2048).map(|i| i as u8).collect();
        let wrapped = record_wrap(&payload);
        let unwrapped = record_unwrap(&wrapped).expect("unwrap large failed");
        assert_eq!(unwrapped, payload);
    }

    #[test]
    fn client_hello_supported_versions_tls13_only() {
        let ch = build_client_hello("www.google.com");
        // Scan for supported_versions extension (type 0x002b) in the extensions block.
        // The extensions start after: record(5) + hs_hdr(4) + legacy_ver(2) + random(32)
        // + sid_len(1) + sid(32) + cipher_suites_len(2) + 8 + compression(2) + ext_total_len(2)
        let bytes = ch.as_slice();
        let mut found_sv = false;
        // Walk through the raw bytes looking for the 0x002b marker
        let mut i = 5; // skip record header
        while i + 4 <= bytes.len() {
            if bytes[i] == 0x00 && bytes[i + 1] == 0x2b {
                // Found supported_versions at offset i
                let ext_len = u16::from_be_bytes([bytes[i + 2], bytes[i + 3]]) as usize;
                let ext_data = &bytes[i + 4..i + 4 + ext_len];
                // ext_data: [list_len_byte][versions...]
                let list_len = ext_data[0] as usize;
                let versions = &ext_data[1..1 + list_len];
                // Must contain exactly 0x0304 and nothing else
                assert_eq!(versions.len(), 2, "only one version (TLS 1.3) expected");
                assert_eq!(versions[0], 0x03);
                assert_eq!(
                    versions[1], 0x04,
                    "supported_versions must be TLS 1.3 (0x0304) only"
                );
                // Must NOT contain 0x0303 (TLS 1.2)
                for chunk in versions.chunks(2) {
                    assert!(
                        !(chunk[0] == 0x03 && chunk[1] == 0x03),
                        "TLS 1.2 (0x0303) must NOT appear in supported_versions"
                    );
                }
                found_sv = true;
                break;
            }
            i += 1;
        }
        assert!(
            found_sv,
            "supported_versions extension not found in ClientHello"
        );
    }

    #[test]
    fn app_data_uses_tls10_version() {
        let payload = b"version check";
        let wrapped = record_wrap(payload);
        // First byte: content type 0x17
        assert_eq!(wrapped[0], TLS_RECORD_APP_DATA);
        // Bytes 1-2: legacy_record_version MUST be 0x0301 per RFC 8446 §5.1
        assert_eq!(wrapped[1], 0x03);
        assert_eq!(
            wrapped[2], 0x01,
            "AppData records must use 0x0301 (TLS 1.0) version"
        );
    }

    #[test]
    fn client_hello_starts_correct() {
        let ch = build_client_hello("cdn.cloudflare.com");
        assert_eq!(ch[0], TLS_RECORD_HANDSHAKE);
        assert_eq!(ch[1], 0x03); // TLS 1.0 record version
        assert_eq!(ch[2], 0x01);
        assert_eq!(ch[5], 0x01); // HandshakeType: ClientHello
    }

    #[test]
    fn server_hello_starts_correct() {
        let sh = build_server_hello(None);
        assert_eq!(sh[0], TLS_RECORD_HANDSHAKE);
        assert_eq!(sh[5], 0x02); // HandshakeType: ServerHello
    }

    #[test]
    fn server_hello_rfc8446_version_fields() {
        let sh = build_server_hello(Some(&[0xabu8; 32]));
        // Record layer version must be 0x0303 (RFC 8446 §5.1)
        assert_eq!(sh[1], 0x03);
        assert_eq!(sh[2], 0x03, "ServerHello record layer must use 0x0303");
        // HandshakeType = ServerHello (0x02)
        assert_eq!(sh[5], 0x02);
        // Inside the ServerHello body: legacy_version at offset 9 (5 rec + 4 hs hdr)
        assert_eq!(sh[9], 0x03);
        assert_eq!(
            sh[10], 0x03,
            "ServerHello legacy_version must be 0x0303 per RFC 8446 §4.1.3"
        );
        // Scan for supported_versions extension (0x002b) — must select 0x0304
        let mut found = false;
        let mut i = 5;
        while i + 4 <= sh.len() {
            if sh[i] == 0x00 && sh[i + 1] == 0x2b {
                let ext_len = u16::from_be_bytes([sh[i + 2], sh[i + 3]]) as usize;
                assert_eq!(
                    ext_len, 2,
                    "ServerHello supported_versions ext data is exactly 2 bytes"
                );
                assert_eq!(sh[i + 4], 0x03);
                assert_eq!(sh[i + 5], 0x04, "ServerHello must select TLS 1.3 (0x0304)");
                found = true;
                break;
            }
            i += 1;
        }
        assert!(
            found,
            "supported_versions extension not found in ServerHello"
        );
    }

    #[test]
    fn encrypted_extensions_structure() {
        let ee = build_encrypted_extensions();
        // Outer record: content_type=0x17, version=0x0303 (RFC 8446 §5.1)
        assert_eq!(
            ee[0], TLS_RECORD_APP_DATA,
            "EncryptedExtensions outer content_type must be 0x17 (Application Data)"
        );
        assert_eq!(ee[1], 0x03);
        assert_eq!(
            ee[2], 0x03,
            "EncryptedExtensions record layer version must be 0x0303"
        );
        // TLSInnerPlaintext starts at offset 5
        // Byte 5: HandshakeType = 0x08 (encrypted_extensions)
        assert_eq!(
            ee[5], 0x08,
            "EncryptedExtensions HandshakeType must be 0x08"
        );
        // Body length bytes 6-8: 0x000002 (empty extensions list = 2 bytes)
        assert_eq!(ee[6], 0x00);
        assert_eq!(ee[7], 0x00);
        assert_eq!(
            ee[8], 0x02,
            "EncryptedExtensions body length must be 2 (empty ext list)"
        );
        // Empty extensions list: 0x0000
        assert_eq!(ee[9], 0x00);
        assert_eq!(
            ee[10], 0x00,
            "EncryptedExtensions extensions_length must be 0"
        );
        // Last byte of TLSInnerPlaintext: inner_content_type = 0x16 (Handshake)
        assert_eq!(
            *ee.last().unwrap(),
            0x16,
            "TLSInnerPlaintext must end with inner content_type 0x16 (Handshake)"
        );
    }

    #[test]
    fn key_update_structure() {
        let ku = build_key_update();
        // Outer record: content_type=0x17, version=0x0303
        assert_eq!(
            ku[0], TLS_RECORD_APP_DATA,
            "KeyUpdate outer content_type must be 0x17 (Application Data)"
        );
        assert_eq!(ku[1], 0x03);
        assert_eq!(ku[2], 0x03, "KeyUpdate record layer version must be 0x0303");
        // TLSInnerPlaintext starts at offset 5
        // Byte 5: HandshakeType = 0x18 (key_update)
        assert_eq!(ku[5], 0x18, "KeyUpdate HandshakeType must be 0x18");
        // Length field bytes 6-8: 0x000001
        assert_eq!(ku[6], 0x00);
        assert_eq!(ku[7], 0x00);
        assert_eq!(ku[8], 0x01, "KeyUpdate body length must be 1");
        // request_update = 0 (update_not_requested)
        assert_eq!(
            ku[9], 0x00,
            "KeyUpdate request_update must be 0 (update_not_requested)"
        );
        // Last byte: inner_content_type = 0x16 (Handshake)
        assert_eq!(
            *ku.last().unwrap(),
            0x16,
            "TLSInnerPlaintext must end with inner content_type 0x16 (Handshake)"
        );
    }

    #[test]
    fn tls13_handshake_sequence_types() {
        // Verify the full TLS 1.3 mimic sequence produces the correct
        // outer record content-types in order:
        //   ClientHello   → 0x16 (Handshake)
        //   ServerHello   → 0x16 (Handshake)
        //   EncryptedExts → 0x17 (Application Data, inner type 0x16)
        //   KeyUpdate     → 0x17 (Application Data, inner type 0x16)
        let ch = build_client_hello("www.google.com");
        let sh = build_server_hello(None);
        let ee = build_encrypted_extensions();
        let ku = build_key_update();

        assert_eq!(
            ch[0], TLS_RECORD_HANDSHAKE,
            "ClientHello outer type must be 0x16"
        );
        assert_eq!(
            sh[0], TLS_RECORD_HANDSHAKE,
            "ServerHello outer type must be 0x16"
        );
        assert_eq!(
            ee[0], TLS_RECORD_APP_DATA,
            "EncryptedExtensions outer type must be 0x17"
        );
        assert_eq!(
            ku[0], TLS_RECORD_APP_DATA,
            "KeyUpdate outer type must be 0x17"
        );

        // EncryptedExtensions and KeyUpdate inner content_type must be 0x16
        assert_eq!(*ee.last().unwrap(), 0x16);
        assert_eq!(*ku.last().unwrap(), 0x16);
    }
}
