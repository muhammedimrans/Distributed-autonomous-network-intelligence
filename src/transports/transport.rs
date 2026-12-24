//! Pluggable transport adaptation layer for Zero Protocol v3.0 (ADR 0012).
//!
//! Enforces the Hop-1 transport abstraction invariant (Architecture §11).
//! Operates exclusively on uniform 1320-byte wire cells (`src/wire_cell.rs`),
//! while isolating physical link framing, obfuscation, and carrier protocols.

// ── Constants ────────────────────────────────────────────────────────────────

// ── Transport Identifiers ───────────────────────────────────────────────────

// ── Transport Error (§0 / §9.7 Fail-Closed Discipline) ──────────────────────

// ── Core Transport Traits ────────────────────────────────────────────────────

// ── RAW_UDP Implementation (TransportId: 0x01) ──────────────────────────────

// ── OBFS Implementation (TransportId: 0x02) ─────────────────────────────────

// ══════════════════════════════════════════════════════════════════════════════
// LEGACY V2 ADAPTERS (Tracked in document/migration/PHASE_4_MIGRATION_AND_DEAD_CODE.md)
// ══════════════════════════════════════════════════════════════════════════════

#[doc(hidden)]
#[cfg(test)]
pub fn wrap(payload: &[u8], transport: TransportType, key: &[u8; 32]) -> Vec<u8> {
    match transport {
        TransportType::Raw => payload.to_vec(),
        TransportType::Obfs4Lite => obfs4_wrap(payload, key),
        TransportType::TlsCover => tls_wrap(payload),
        TransportType::HttpCover => http_wrap(payload),
    }
}

#[doc(hidden)]
#[cfg(test)]
pub fn unwrap(data: &[u8], transport: TransportType, key: &[u8; 32]) -> Option<Vec<u8>> {
    match transport {
        TransportType::Raw => Some(data.to_vec()),
        TransportType::Obfs4Lite => obfs4_unwrap(data, key),
        TransportType::TlsCover => tls_unwrap(data),
        TransportType::HttpCover => http_unwrap(data),
    }
}

// ── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // ── Phase 4 v3 ObfsTransport Tests ──────────────────────────────────────

    #[test]
    fn test_obfs_v3_roundtrip_exact_1320() {
        let node_secret = [0x55u8; 32];
        let session_nonce = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let mut sample_cell = [0xAAu8; CELL_TOTAL_LEN];
        sample_cell[0] = 0x30; // Version 3
        sample_cell[1] = 0x03; // Data cell

        let frame = ObfsTransport::wrap_cell(&sample_cell, &node_secret, &session_nonce, 16);
        assert_eq!(frame.len(), OBFS_NONCE_LEN + CELL_TOTAL_LEN + 16);

        let unwrapped =
            ObfsTransport::unwrap_frame(&frame, &node_secret).expect("OBFS v3 frame unwrap failed");
        assert_eq!(unwrapped, sample_cell);
    }

    #[test]
    fn test_obfs_v3_entropy_guarantee() {
        // Worst-case, most-patterned plaintext: an all-zero cell.
        let node_secret = [0x77u8; 32];
        let zero_cell = [0x00u8; CELL_TOTAL_LEN];

        // A single 1360-byte frame cannot mathematically clear 7.95 bits/byte
        // even for a perfect random source: the plug-in (naive/MLE) Shannon
        // entropy estimator this measures has a known finite-sample low bias
        // (Miller-Madow correction) of approximately
        // (K-1) / (2 N ln 2) bits, K=256 byte values, N=sample size. At
        // N=1360 that's ~0.135 bits, capping the *expected* value of this
        // exact measurement at ~7.865 regardless of key/cipher quality — a
        // single-frame ceiling below the 7.95 bar, confirmed both by a
        // Monte Carlo simulation over true uniform bytes (mean 7.859,
        // sd 0.0126, N=500 trials) and by the observed CI failures
        // themselves (7.858–7.860 on both Linux and Windows, every run).
        //
        // Concatenating FRAMES independent samples shrinks that bias
        // ~linearly in FRAMES (same simulation: 5 frames -> mean 7.973,
        // min-of-500 7.965; 10 frames -> mean 7.987, min-of-500 7.983).
        // Each frame here uses a distinct session_nonce, matching real
        // per-session usage (a real observer never sees just one nonce
        // reused) and is essential for independence: wrap_cell's cell
        // ciphertext is a deterministic function of (node_secret,
        // session_nonce, plaintext) — reusing the same nonce across calls
        // would repeat the identical 1320 encrypted-cell bytes each time
        // and only vary the 32 bytes of random padding, defeating the
        // point of a larger sample.
        //
        // 20 frames (27200 bytes) gives mean 7.993 / min-of-500 7.991 in
        // the same simulation — comfortable headroom above 7.95 for a
        // working cipher, while a real regression (e.g. an unencrypted or
        // weakly-mixed cell) collapses entropy far below 7.95 regardless
        // of sample size, so detection power against real regressions is
        // unaffected. The 7.95 bar itself is unchanged.
        const FRAMES: u8 = 20;
        let mut combined = Vec::with_capacity(FRAMES as usize * OBFS_MIN_FRAME_LEN);
        for i in 0..FRAMES {
            let session_nonce = [i, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
            let frame = ObfsTransport::wrap_cell(&zero_cell, &node_secret, &session_nonce, 32);
            combined.extend_from_slice(&frame);
        }
        let entropy = ObfsTransport::shannon_entropy(&combined);
        assert!(
            entropy >= 7.95,
            "OBFS frame entropy {entropy} must be >= 7.95 bits/byte (over {} frames, {} bytes)",
            FRAMES,
            combined.len()
        );
    }

    #[test]
    fn test_obfs_v3_vector_derivation() {
        let node_secret =
            hex::decode("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
                .unwrap();
        let mut secret_arr = [0u8; 32];
        secret_arr.copy_from_slice(&node_secret);

        let nonce = hex::decode("a1b2c3d4e5f60718").unwrap();
        let mut nonce_arr = [0u8; 8];
        nonce_arr.copy_from_slice(&nonce);

        let mask_key = derive_obfs_mask_key(&secret_arr, &nonce_arr);
        assert_eq!(mask_key.len(), 32, "mask key must be 32 bytes");
    }

    // ── Legacy Compatibility Tests ──────────────────────────────────────────

    #[test]
    fn legacy_obfs4_roundtrip() {
        let key = [0x42u8; 32];
        let payload = b"L3 obfs4-lite transport test";
        let wrapped = obfs4_wrap(payload, &key);
        let unwrapped = obfs4_unwrap(&wrapped, &key).expect("obfs4 unwrap failed");
        assert_eq!(unwrapped, payload);
    }

    #[test]
    fn legacy_tls_roundtrip() {
        let payload = b"L4 TLS-cover transport test";
        let wrapped = tls_wrap(payload);
        let unwrapped = tls_unwrap(&wrapped).expect("tls_unwrap failed");
        assert_eq!(unwrapped, payload);
    }

    #[test]
    fn legacy_http_roundtrip() {
        let payload = b"L4 http-cover roundtrip";
        let wrapped = http_wrap(payload);
        let unwrapped = http_unwrap(&wrapped).expect("http_unwrap failed");
        assert_eq!(unwrapped, payload);
    }
}
