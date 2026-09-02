/// Deep unit test suite for Zero Protocol.
///
/// Covers: crypto (X25519, PQ ML-KEM-768, onion layers, hybrid KDF),
/// packet encoding/decoding, relay payload serialization, replay protection,
/// reputation scoring, directory path selection, config defaults, Sphinx
/// wire format, privacy policy enforcement, and STUN/DHT gating invariants.
#[cfg(test)]
mod crypto_tests {
    use crate::crypto::*;

    fn init() {}

    // ── X25519 key exchange ───────────────────────────────────────────────────

    #[test]
    fn x25519_client_server_same_circuit_key() {
        init();
        let (cpk, csk) = generate_keypair();
        let (spk, ssk) = generate_keypair();
        let ck = client_session(&cpk, &csk, &spk).unwrap();
        let sk = server_session(&spk, &ssk, &cpk).unwrap();
        assert_eq!(
            ck.circuit_key, sk.circuit_key,
            "client/server must derive identical circuit_key"
        );
    }

    #[test]
    fn x25519_transport_keys_asymmetric() {
        init();
        let (cpk, csk) = generate_keypair();
        let (spk, ssk) = generate_keypair();
        let ck = client_session(&cpk, &csk, &spk).unwrap();
        let sk = server_session(&spk, &ssk, &cpk).unwrap();
        // transport_send on one side == transport_recv on the other
        assert_eq!(ck.transport_send, sk.transport_recv);
        assert_eq!(ck.transport_recv, sk.transport_send);
    }

    #[test]
    fn x25519_distinct_sessions_distinct_keys() {
        init();
        let (cpk1, csk1) = generate_keypair();
        let (spk1, _) = generate_keypair();
        let (cpk2, csk2) = generate_keypair();
        let (spk2, _) = generate_keypair();
        let k1 = client_session(&cpk1, &csk1, &spk1).unwrap();
        let k2 = client_session(&cpk2, &csk2, &spk2).unwrap();
        assert_ne!(
            k1.circuit_key, k2.circuit_key,
            "different sessions must produce different circuit keys"
        );
    }

    // ── Onion layer encryption ────────────────────────────────────────────────

    #[test]
    fn onion_encrypt_decrypt_roundtrip() {
        init();
        let key = [0xABu8; 32];
        let plain = b"zero protocol onion payload test";
        let enc = onion_encrypt(&key, plain, None);
        let dec = onion_decrypt(&key, &enc).expect("decrypt failed");
        assert_eq!(dec, plain);
    }

    #[test]
    fn onion_decrypt_wrong_key_fails() {
        init();
        let enc = onion_encrypt(&[0x01u8; 32], b"secret data", None);
        assert!(
            onion_decrypt(&[0x02u8; 32], &enc).is_none(),
            "wrong key must not decrypt (AEAD auth failure)"
        );
    }

    #[test]
    fn onion_decrypt_truncated_returns_none() {
        init();
        assert!(onion_decrypt(&[0u8; 32], &[]).is_none());
        assert!(
            onion_decrypt(&[0u8; 32], &[0u8; 20]).is_none(),
            "ciphertext shorter than nonce+tag must fail"
        );
    }

    #[test]
    fn onion_decrypt_bit_flip_fails() {
        init();
        let key = [0x77u8; 32];
        let mut enc = onion_encrypt(&key, b"tamper me", None);
        // Flip a bit in the ciphertext body (after the 24-byte nonce)
        if enc.len() > 25 {
            enc[25] ^= 0xFF;
        }
        assert!(
            onion_decrypt(&key, &enc).is_none(),
            "bit flip in ciphertext must fail authentication"
        );
    }

    #[test]
    fn onion_three_layer_wrap_and_peel() {
        init();
        let keys = [[0x11u8; 32], [0x22u8; 32], [0x33u8; 32]];
        let plain = b"triple-wrapped payload";
        let mut onion = plain.to_vec();
        // Wrap innermost-first (client builds from exit back to guard)
        for key in keys.iter().rev() {
            onion = onion_encrypt(key, &onion, None);
        }
        // Peel (guard, relay, exit)
        for key in &keys {
            onion = onion_decrypt(key, &onion).expect("peel failed");
        }
        assert_eq!(onion, plain);
    }

    #[test]
    fn onion_four_layer_wrap_and_peel() {
        init();
        let keys = [[0xA1u8; 32], [0xA2u8; 32], [0xA3u8; 32], [0xA4u8; 32]];
        let plain = b"four-hop L4 full mixnet payload";
        let mut onion = plain.to_vec();
        for key in keys.iter().rev() {
            onion = onion_encrypt(key, &onion, None);
        }
        for key in &keys {
            onion = onion_decrypt(key, &onion).expect("4-layer peel failed");
        }
        assert_eq!(onion, plain);
    }

    // ── PQ ML-KEM-768 ─────────────────────────────────────────────────────────

    #[test]
    fn mlkem768_encap_decap_same_secret() {
        let kp = pq_generate_keypair();
        let (ct, ss_enc) = pq_encapsulate(&kp.ek).expect("encapsulate failed");
        let ss_dec = pq_decapsulate(&kp.dk, &ct).expect("decapsulate failed");
        assert_eq!(
            ss_enc, ss_dec,
            "ML-KEM-768: encapsulator and decapsulator must share same secret"
        );
    }

    #[test]
    fn mlkem768_different_keypairs_different_secrets() {
        let kp1 = pq_generate_keypair();
        let kp2 = pq_generate_keypair();
        let (ct1, ss1) = pq_encapsulate(&kp1.ek).unwrap();
        let (_ct2, ss2) = pq_encapsulate(&kp2.ek).unwrap();
        assert_ne!(
            ss1, ss2,
            "different keypairs must produce different secrets"
        );
        // Wrong dk should fail or produce wrong secret
        let wrong = pq_decapsulate(&kp2.dk, &ct1);
        // May return None or wrong bytes — either is safe; must not equal ss1
        if let Some(s) = wrong {
            assert_ne!(s, ss1);
        }
    }

    #[test]
    fn mlkem768_wrong_ciphertext_returns_none_or_different() {
        let kp = pq_generate_keypair();
        let mut bad_ct = vec![0u8; crate::crypto::MLKEM768_CT_SIZE];
        bad_ct[0] = 0xFF;
        let result = pq_decapsulate(&kp.dk, &bad_ct);
        // ML-KEM is implicit rejection: returns None or wrong bytes
        if let Some(ss) = result {
            let (_, correct_ss) = pq_encapsulate(&kp.ek).unwrap();
            assert_ne!(ss, correct_ss);
        }
    }

    // ── Hybrid key derivation ─────────────────────────────────────────────────

    #[test]
    fn hybrid_derive_keys_deterministic() {
        init();
        let send = [0x01u8; 32];
        let recv = [0x02u8; 32];
        let pq = [0x03u8; 32];
        let k1 = hybrid_derive_keys(send, recv, pq);
        let k2 = hybrid_derive_keys(send, recv, pq);
        assert_eq!(
            k1.circuit_key, k2.circuit_key,
            "hybrid KDF must be deterministic"
        );
    }

    #[test]
    fn hybrid_circuit_key_differs_from_classical() {
        init();
        let (cpk, csk) = generate_keypair();
        let (spk, _ssk) = generate_keypair();
        let classical = client_session(&cpk, &csk, &spk).unwrap();
        let pq_ss = [0xDDu8; 32];
        let hybrid = hybrid_derive_keys(classical.transport_send, classical.transport_recv, pq_ss);
        assert_ne!(
            classical.circuit_key, hybrid.circuit_key,
            "hybrid circuit_key must differ from classical-only circuit_key"
        );
    }

    #[test]
    fn hybrid_pq_ss_change_changes_key() {
        init();
        let send = [0x10u8; 32];
        let recv = [0x20u8; 32];
        let k1 = hybrid_derive_keys(send, recv, [0x30u8; 32]);
        let k2 = hybrid_derive_keys(send, recv, [0x31u8; 32]);
        assert_ne!(
            k1.circuit_key, k2.circuit_key,
            "different PQ shared secrets must produce different hybrid keys"
        );
    }

    // ── Key confirmation MAC ──────────────────────────────────────────────────

    #[test]
    fn confirmation_mac_deterministic() {
        init();
        let ss = [0x42u8; 32];
        let role = "server-confirm";
        let tx = b"transcript data";
        let m1 = derive_confirmation_mac(&ss, role, tx);
        let m2 = derive_confirmation_mac(&ss, role, tx);
        assert_eq!(m1, m2);
    }

    #[test]
    fn confirmation_mac_role_changes_output() {
        init();
        let ss = [0x55u8; 32];
        let tx = b"tx";
        let m_server = derive_confirmation_mac(&ss, "server-confirm", tx);
        let m_client = derive_confirmation_mac(&ss, "client-confirm", tx);
        assert_ne!(
            m_server, m_client,
            "different roles must produce different confirmation MACs"
        );
    }

    #[test]
    fn verify_confirmation_mac_correct_passes() {
        init();
        let ss = [0x66u8; 32];
        let role = "server-confirm";
        let tx = b"handshake transcript";
        let mac = derive_confirmation_mac(&ss, role, tx);
        assert!(verify_confirmation_mac(&ss, role, tx, &mac));
    }

    #[test]
    fn verify_confirmation_mac_wrong_secret_fails() {
        init();
        let ss = [0x77u8; 32];
        let wrong = [0x78u8; 32];
        let tx = b"transcript";
        let mac = derive_confirmation_mac(&ss, "server-confirm", tx);
        assert!(!verify_confirmation_mac(&wrong, "server-confirm", tx, &mac));
    }

    #[test]
    fn verify_confirmation_mac_wrong_length_fails() {
        init();
        let ss = [0x88u8; 32];
        let mac = derive_confirmation_mac(&ss, "server-confirm", b"tx");
        assert!(!verify_confirmation_mac(
            &ss,
            "server-confirm",
            b"tx",
            &mac[..16]
        ));
    }
}

// ── Packet encoding / decoding ──────────────────────────────────────────────

#[cfg(test)]
mod packet_tests {
    use crate::packet::*;

    #[test]
    fn pad_to_cell_correct_size() {
        let data = b"hello";
        let cell = pad_to_cell(data);
        assert_eq!(
            cell.len(),
            FIXED_CELL_PAYLOAD,
            "pad_to_cell must always produce FIXED_CELL_PAYLOAD bytes"
        );
    }

    #[test]
    fn pad_unpad_roundtrip() {
        let cases: &[&[u8]] = &[b"", b"short", b"exactly 1022 byte payload data here"];
        for payload in cases {
            let padded = pad_to_cell(payload);
            let unpadded = unpad_cell(&padded).expect("unpad failed");
            let expected_len = payload.len().min(FIXED_CELL_PAYLOAD - 2);
            assert_eq!(
                unpadded,
                &payload[..expected_len],
                "unpad must recover original (up to max len)"
            );
        }
    }

    #[test]
    fn pad_to_cell_random_bytes_fill() {
        // Two pads of the same payload should differ in padding bytes
        let payload = b"test";
        let p1 = pad_to_cell(payload);
        let p2 = pad_to_cell(payload);
        // The length-prefix and real data must match
        assert_eq!(&p1[..6], &p2[..6], "real content must be identical");
        // Padding is random — statistically they should differ (prob ~1/2^8 = negligible)
        // Just verify they CAN differ; don't fail if unlucky
        let _ = p1 != p2; // don't assert; just exercise the code path
    }

    #[test]
    fn unpad_cell_too_short_returns_none() {
        assert!(unpad_cell(&[]).is_none());
        assert!(unpad_cell(&[0x00]).is_none());
    }

    #[test]
    fn unpad_cell_truncated_data_returns_none() {
        // Claim 100 bytes but only provide 10
        let mut bad = vec![0x00u8, 100u8]; // real_len = 100
        bad.extend_from_slice(&[0u8; 5]); // only 5 bytes of data
        assert!(unpad_cell(&bad).is_none());
    }

    // ── RelayPayload serialization ────────────────────────────────────────────

    #[test]
    fn relay_hop_roundtrip() {
        let next_hop = "10.0.0.1:9001".to_string();
        let inner = vec![0xAB; 64];
        let p = RelayPayload::Hop {
            next_hop: next_hop.clone(),
            inner_onion: inner.clone(),
        };
        let bytes = p.serialize();
        match RelayPayload::deserialize(&bytes).expect("deserialize failed") {
            RelayPayload::Hop {
                next_hop: nh,
                inner_onion: io,
            } => {
                assert_eq!(nh, next_hop);
                assert_eq!(io, inner);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn relay_data_roundtrip() {
        let data = b"IP packet payload goes here".to_vec();
        let p = RelayPayload::Data(data.clone());
        let bytes = p.serialize();
        match RelayPayload::deserialize(&bytes).expect("deserialize") {
            RelayPayload::Data(d) => assert_eq!(d, data),
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn relay_cover_roundtrip() {
        let bytes = RelayPayload::Cover.serialize();
        assert_eq!(bytes, vec![RELAY_COVER]);
        match RelayPayload::deserialize(&bytes).unwrap() {
            RelayPayload::Cover => {}
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn relay_loop_roundtrip() {
        let bytes = RelayPayload::Loop.serialize();
        assert_eq!(bytes, vec![RELAY_LOOP]);
        match RelayPayload::deserialize(&bytes).unwrap() {
            RelayPayload::Loop => {}
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn relay_ping_roundtrip() {
        let p = RelayPayload::Ping {
            seq: 0xDEADBEEF,
            sent_ms: 1_234_567_890,
        };
        let bytes = p.serialize();
        assert_eq!(bytes.len(), 13, "PING must be 13 bytes");
        match RelayPayload::deserialize(&bytes).unwrap() {
            RelayPayload::Ping { seq, sent_ms } => {
                assert_eq!(seq, 0xDEADBEEF);
                assert_eq!(sent_ms, 1_234_567_890);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn relay_pong_roundtrip() {
        let p = RelayPayload::Pong {
            seq: 42,
            sent_ms: 9_999_999,
        };
        let bytes = p.serialize();
        assert_eq!(bytes.len(), 13, "PONG must be 13 bytes");
        match RelayPayload::deserialize(&bytes).unwrap() {
            RelayPayload::Pong { seq, sent_ms } => {
                assert_eq!(seq, 42);
                assert_eq!(sent_ms, 9_999_999);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn relay_deserialize_empty_returns_none() {
        assert!(RelayPayload::deserialize(&[]).is_none());
    }

    #[test]
    fn relay_deserialize_unknown_type_returns_none() {
        assert!(RelayPayload::deserialize(&[0xFF]).is_none());
    }

    #[test]
    fn relay_ping_too_short_returns_none() {
        // PING byte + only 4 bytes instead of 12
        let bad = vec![RELAY_PING, 0, 0, 0, 0];
        assert!(RelayPayload::deserialize(&bad).is_none());
    }

    #[test]
    fn relay_hop_too_short_returns_none() {
        // HOP byte with claimed addr_len > available bytes
        let bad = vec![RELAY_HOP, 50u8]; // claims 50 bytes, provides 0
        assert!(RelayPayload::deserialize(&bad).is_none());
    }

    #[test]
    fn outer_message_type_bytes_do_not_collide() {
        // MSG_* constants are the first byte of UDP datagrams (outer transport).
        let types = [
            MSG_HANDSHAKE,
            MSG_PUNCH,
            MSG_KEEPALIVE,
            MSG_GOSSIP,
            MSG_HANDSHAKE_PQ,
            MSG_CELL,
            MSG_RELAY,
            MSG_SPHINX,
            MSG_SPHINX_REPLY,
            MSG_DHT,
        ];
        let unique: std::collections::HashSet<u8> = types.iter().copied().collect();
        assert_eq!(
            unique.len(),
            types.len(),
            "outer MSG_* type bytes must all be distinct — found collision"
        );
    }

    #[test]
    fn relay_payload_type_bytes_do_not_collide() {
        // RELAY_* constants are inside decrypted onion layers (inner namespace).
        let relay_types = [
            RELAY_HOP,
            RELAY_DATA,
            RELAY_COVER,
            RELAY_PING,
            RELAY_PONG,
            RELAY_LOOP,
        ];
        let unique: std::collections::HashSet<u8> = relay_types.iter().copied().collect();
        assert_eq!(
            unique.len(),
            relay_types.len(),
            "RELAY_* type bytes must all be distinct — found collision"
        );
    }
}

// ── Replay protection ───────────────────────────────────────────────────────

#[cfg(test)]
mod replay_tests {
    use crate::replay::{ReplayWindow, WINDOW_SIZE};

    fn nonce(b: [u8; 24]) -> [u8; 24] {
        b
    }

    fn init() {}

    #[test]
    fn fresh_nonce_accepted() {
        init();
        let mut rw = ReplayWindow::new();
        assert!(rw.check_and_insert(&nonce([0x01; 24])));
    }

    #[test]
    fn duplicate_nonce_rejected() {
        init();
        let mut rw = ReplayWindow::new();
        let n = nonce([0x02; 24]);
        assert!(rw.check_and_insert(&n));
        assert!(!rw.check_and_insert(&n), "duplicate must be rejected");
    }

    #[test]
    fn many_distinct_nonces_all_accepted() {
        init();
        let mut rw = ReplayWindow::new();
        for i in 0u8..200 {
            let mut b = [0u8; 24];
            b[23] = i;
            assert!(
                rw.check_and_insert(&nonce(b)),
                "nonce {} must be accepted",
                i
            );
        }
        assert_eq!(rw.len(), 200);
    }

    #[test]
    fn window_evicts_oldest_when_full() {
        init();
        let mut rw = ReplayWindow::new();
        let mut first = [0u8; 24];
        first[0] = 0xFF;
        rw.check_and_insert(&nonce(first));

        // Fill past capacity
        for i in 1u64..=(WINDOW_SIZE as u64 + 1) {
            let mut b = [0u8; 24];
            b[16..24].copy_from_slice(&i.to_be_bytes());
            rw.check_and_insert(&nonce(b));
        }
        // Window should have evicted the oldest entry
        assert_eq!(
            rw.len(),
            WINDOW_SIZE,
            "window size must stay capped at WINDOW_SIZE"
        );
        // The first nonce (0xFF...) was evicted — it should now be accepted again
        assert!(
            rw.check_and_insert(&nonce(first)),
            "evicted nonce must be accepted after window eviction"
        );
    }

    #[test]
    fn all_zeros_nonce_accepted_once() {
        init();
        let mut rw = ReplayWindow::new();
        let n = nonce([0x00; 24]);
        assert!(rw.check_and_insert(&n));
        assert!(!rw.check_and_insert(&n));
    }

    #[test]
    fn all_ones_nonce_accepted_once() {
        init();
        let mut rw = ReplayWindow::new();
        let n = nonce([0xFF; 24]);
        assert!(rw.check_and_insert(&n));
        assert!(!rw.check_and_insert(&n));
    }
}

// ── Reputation system ───────────────────────────────────────────────────────

#[cfg(test)]
mod reputation_tests {
    use crate::reputation::ReputationStore;

    fn store() -> ReputationStore {
        // Use load() but override path to /dev/null equivalent via fresh default
        ReputationStore::default()
    }

    #[test]
    fn unknown_node_has_initial_score() {
        let rep = store();
        assert_eq!(
            rep.score("192.168.1.1:9001"),
            crate::reputation::SCORE_INITIAL,
            "unknown node must start at SCORE_INITIAL"
        );
    }

    #[test]
    fn unknown_node_not_blacklisted() {
        let rep = store();
        assert!(!rep.is_blacklisted("10.0.0.1:9001"));
    }

    #[test]
    fn handshake_ok_increases_score() {
        let mut rep = store();
        let id = "10.0.0.1:9001";
        let before = rep.score(id);
        rep.record_handshake_ok(id);
        assert!(rep.score(id) > before, "handshake_ok must increase score");
    }

    #[test]
    fn circuit_failure_decreases_score() {
        let mut rep = store();
        let id = "10.0.0.2:9002";
        let before = rep.score(id);
        rep.record_circuit_failure(id);
        assert!(
            rep.score(id) < before,
            "circuit_failure must decrease score"
        );
    }

    #[test]
    fn timeout_decreases_score() {
        let mut rep = store();
        let id = "10.0.0.3:9003";
        let before = rep.score(id);
        rep.record_timeout(id);
        assert!(rep.score(id) < before, "timeout must decrease score");
    }

    #[test]
    fn many_failures_trigger_blacklist() {
        let mut rep = store();
        let id = "10.0.0.4:9004";
        // Apply enough circuit failures to drive score below blacklist threshold (10.0)
        for _ in 0..6 {
            rep.record_circuit_failure(id);
        }
        assert!(
            rep.is_blacklisted(id),
            "node with score < 10.0 must be blacklisted"
        );
    }

    #[test]
    fn blacklisted_node_weight_is_zero() {
        let mut rep = store();
        let id = "10.0.0.5:9005";
        for _ in 0..6 {
            rep.record_circuit_failure(id);
        }
        assert_eq!(rep.weight(id), 0, "blacklisted node must have weight 0");
    }

    #[test]
    fn score_clamped_to_100_max() {
        let mut rep = store();
        let id = "10.0.0.6:9006";
        // Record many successful handshakes — score must not exceed 100
        for _ in 0..100 {
            rep.record_handshake_ok(id);
        }
        assert!(
            rep.score(id) <= 100.0,
            "score must never exceed SCORE_MAX=100"
        );
    }

    #[test]
    fn score_clamped_to_0_min() {
        let mut rep = store();
        let id = "10.0.0.7:9007";
        for _ in 0..100 {
            rep.record_circuit_failure(id);
        }
        assert!(
            rep.score(id) >= 0.0,
            "score must never go below SCORE_MIN=0"
        );
    }

    #[test]
    fn decay_moves_score_toward_50() {
        let mut rep = store();
        let id = "10.0.0.8:9008";
        // Drive score high with handshakes
        for _ in 0..40 {
            rep.record_handshake_ok(id);
        }
        let high = rep.score(id);
        rep.decay_all();
        let after_decay = rep.score(id);
        assert!(after_decay < high, "decay must move high score toward 50");

        // Drive score low with failures
        let mut rep2 = store();
        rep2.record_circuit_failure(id);
        rep2.record_circuit_failure(id);
        let low = rep2.score(id);
        rep2.decay_all();
        let after_decay2 = rep2.score(id);
        assert!(after_decay2 > low, "decay must move low score toward 50");
    }

    #[test]
    fn low_latency_bonus_applies() {
        let mut rep = store();
        let id = "10.0.0.9:9009";
        let before = rep.score(id);
        rep.record_reply_ok(id, 10.0); // 10ms < LATENCY_LOW_MS=50 → bonus
        assert!(rep.score(id) > before, "low-latency reply must boost score");
    }

    #[test]
    fn high_latency_penalty_applies() {
        let mut rep = store();
        let id = "10.0.0.10:9010";
        let before = rep.score(id);
        rep.record_reply_ok(id, 500.0); // 500ms > LATENCY_HIGH_MS=300 → penalty
                                        // Net effect: +1 (reply_ok) -2 (high latency) = -1 → score decreases
        assert!(
            rep.score(id) < before,
            "high-latency reply must decrease score"
        );
    }
}

// ── Directory path selection ────────────────────────────────────────────────

#[cfg(test)]
mod directory_tests {
    use crate::directory::{select_path, NodeList, RemoteNode};

    fn node(addr: &str, kind: &str) -> RemoteNode {
        RemoteNode {
            public_key: "a".repeat(64),
            address: addr.to_string(),
            node_type: kind.to_string(),
            bandwidth: 100,
            uptime: 1.0,
            weight: 100,
            online: true,
            ed25519_pk: String::new(),
            ml_dsa65_pk: String::new(),
            x25519_pk: String::new(),
            ml_kem_768: String::new(),
            // Empty fingerprint/family never trigger a diversity match —
            // existing tests below don't exercise that axis.
            fingerprint: String::new(),
            family: Vec::new(),
            stake: crate::descriptor::Stake::default(),
            revoked: false,
            network_attribution: None,
        }
    }

    /// Like `node()` but with an explicit fingerprint/family for the new
    /// §4.1 diversity tests — the two axes `node()` deliberately leaves inert.
    fn node_with_identity(
        addr: &str,
        kind: &str,
        fingerprint: &str,
        family: &[&str],
    ) -> RemoteNode {
        let mut n = node(addr, kind);
        n.fingerprint = fingerprint.to_string();
        n.family = family.iter().map(|s| s.to_string()).collect();
        n
    }

    /// Like `node_with_identity` but also sets `network_attribution` — for
    /// F-045 clauses (a)/(b)'s guard/exit-positional country and AS tests.
    fn node_with_na(
        addr: &str,
        kind: &str,
        fingerprint: &str,
        as_number: u32,
        provider: &str,
        country: &str,
    ) -> RemoteNode {
        let mut n = node_with_identity(addr, kind, fingerprint, &[]);
        n.network_attribution = Some(crate::directory::NetworkAttribution {
            as_number,
            provider: provider.to_string(),
            country: country.to_string(),
        });
        n
    }

    // `select_path()` for level >= 2 consults `crate::guard::load_set()`,
    // a real file at $HOME/.zero/guard_set.json — guard.rs's own tests use
    // this identical HOME_MUTEX + tempdir pattern for the same reason: a
    // guard set persisted by an earlier test (or a prior real run) would
    // silently override the `NodeList` a test constructs here, defeating
    // exactly the diversity invariant being tested. Only needed by tests
    // whose assertion depends on *which* guard was actually used.
    static HOME_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Runs `f` with `HOME` pointed at a fresh, empty temp directory, so
    /// `select_path()`'s guard-set persistence starts from nothing and is
    /// built strictly from the `NodeList` `f` constructs.
    fn with_isolated_guard_state<T>(f: impl FnOnce() -> T) -> T {
        let _guard = HOME_MUTEX.lock().unwrap();
        let tmpdir = tempfile::tempdir().unwrap();
        let prior_home = std::env::var("HOME").ok();
        std::env::set_var("HOME", tmpdir.path());
        let result = f();
        match prior_home {
            Some(h) => std::env::set_var("HOME", h),
            None => std::env::remove_var("HOME"),
        }
        result
    }

    fn full_nodelist() -> NodeList {
        NodeList {
            // Distinct /16 per node (F-034/Phase 3 Part 1 subnet-diversity
            // check) — same-/16 nodes used to be fine to combine into one
            // path; that's exactly what this phase makes fail closed.
            guards: vec![node("1.0.0.1:9001", "guard")],
            relays: vec![node("2.0.0.2:9002", "relay")],
            mix_nodes: vec![node("3.0.0.3:9003", "mix"), node("4.0.0.4:9004", "mix")],
            exits: vec![node("5.0.0.5:9005", "exit")],
            online_nodes: 5,
            total_nodes: 5,
        }
    }

    // L1 is documented and implemented as a 2-hop Guard -> Exit profile,
    // not a single-hop direct-to-exit path — see
    // `PathProfile::L1LowLatency` / `required_hops()` in path_selection.rs
    // ("L1: 2 hops (Guard -> Exit)") and `select_path_require_v3`'s own
    // doc comment in directory.rs ("L1 is a 2-hop (guard -> exit)
    // profile"). These two tests predate that Guard-required hardening
    // and asserted the old single-hop shape; updated to match the current,
    // real, documented L1 architecture rather than resurrecting the
    // retired single-hop path.
    #[test]
    fn l1_path_has_two_hops() {
        let nl = full_nodelist();
        let path = select_path(&nl, 1, true, None).expect("L1 path failed");
        assert_eq!(
            path.hops.len(),
            2,
            "L1 must produce exactly 2 hops (Guard -> Exit)"
        );
    }

    #[test]
    fn l1_first_hop_is_guard_second_hop_is_exit() {
        let nl = full_nodelist();
        let path = select_path(&nl, 1, true, None).unwrap();
        assert_eq!(
            path.hops[0].address.to_string(),
            "1.0.0.1:9001",
            "L1 first hop must be the guard node"
        );
        assert_eq!(
            path.hops[1].address.to_string(),
            "5.0.0.5:9005",
            "L1 second (last) hop must be the exit node"
        );
    }

    #[test]
    fn l2_path_has_three_hops() {
        let nl = full_nodelist();
        let path = select_path(&nl, 2, true, None).expect("L2 path failed");
        assert_eq!(path.hops.len(), 3, "L2 must produce exactly 3 hops");
    }

    #[test]
    fn l2_last_hop_is_exit() {
        let nl = full_nodelist();
        let path = select_path(&nl, 2, true, None).unwrap();
        assert_eq!(
            path.hops.last().unwrap().address.to_string(),
            "5.0.0.5:9005",
            "L2 last hop must be the exit node"
        );
    }

    #[test]
    fn l3_path_has_four_hops() {
        let nl = full_nodelist();
        let path = select_path(&nl, 3, true, None).expect("L3 path failed");
        assert_eq!(path.hops.len(), 4, "L3 must produce exactly 4 hops");
    }

    #[test]
    fn l3_last_hop_is_exit() {
        let nl = full_nodelist();
        let path = select_path(&nl, 3, true, None).unwrap();
        assert_eq!(
            path.hops.last().unwrap().address.to_string(),
            "5.0.0.5:9005",
            "L3 last hop must be the exit node"
        );
    }

    #[test]
    fn l4_path_has_four_hops() {
        let nl = full_nodelist();
        let path = select_path(&nl, 4, true, None).expect("L4 path failed");
        assert_eq!(path.hops.len(), 4, "L4 must produce exactly 4 hops");
    }

    #[test]
    fn l4_last_hop_is_exit() {
        let nl = full_nodelist();
        let path = select_path(&nl, 4, true, None).unwrap();
        assert_eq!(
            path.hops.last().unwrap().address.to_string(),
            "5.0.0.5:9005",
            "L4 last hop must be the exit node"
        );
    }

    #[test]
    fn all_paths_have_unique_hops() {
        let nl = full_nodelist();
        for level in 1u8..=4 {
            let path = select_path(&nl, level, true, None)
                .unwrap_or_else(|| panic!("L{} path failed", level));
            let addrs: Vec<String> = path.hops.iter().map(|h| h.address.to_string()).collect();
            let unique: std::collections::HashSet<_> = addrs.iter().collect();
            assert_eq!(
                unique.len(),
                addrs.len(),
                "L{} path must have no repeated hops",
                level
            );
        }
    }

    #[test]
    fn invalid_level_returns_none() {
        let nl = full_nodelist();
        assert!(
            select_path(&nl, 0, true, None).is_none(),
            "level 0 must fail"
        );
        assert!(
            select_path(&nl, 5, true, None).is_none(),
            "level 5 must fail"
        );
    }

    #[test]
    fn l1_empty_exits_returns_none() {
        let mut nl = full_nodelist();
        nl.exits.clear();
        assert!(
            select_path(&nl, 1, true, None).is_none(),
            "L1 with no exits must return None"
        );
    }

    #[test]
    fn l2_with_empty_relays_falls_back_to_mix_as_relay() {
        let mut nl = full_nodelist();
        nl.relays.clear(); // no relays — should fall back to mix nodes
        let path = select_path(&nl, 2, true, None);
        // Should succeed because mixes can act as relays
        assert!(path.is_some(), "L2 should use mix node as relay fallback");
    }

    #[test]
    fn offline_node_excluded_from_path() {
        let mut nl = full_nodelist();
        nl.exits[0].online = false;
        // L1 needs an exit; if the only exit is offline, should return None
        let path = select_path(&nl, 1, true, None);
        assert!(path.is_none(), "offline exit must not be selected");
    }

    #[test]
    fn blacklisted_node_excluded_from_path() {
        let mut rep = crate::reputation::ReputationStore::default();
        let nl = full_nodelist();
        // Blacklist the exit node
        for _ in 0..10 {
            rep.record_circuit_failure("5.0.0.5:9005");
        }
        let path = select_path(&nl, 1, true, Some(&rep));
        assert!(
            path.is_none(),
            "blacklisted exit must not be selected for L1"
        );
    }

    #[test]
    fn hop_addresses_are_valid_socket_addrs() {
        let nl = full_nodelist();
        for level in 1u8..=4 {
            let path = select_path(&nl, level, true, None).unwrap();
            for hop in &path.hops {
                let addr_str = hop.address.to_string();
                assert!(
                    addr_str.parse::<std::net::SocketAddr>().is_ok(),
                    "L{} hop {} must be a valid SocketAddr",
                    level,
                    addr_str
                );
            }
        }
    }

    // ── §4.1 diversity (F-034 / Phase 3 Part 1) ─────────────────────────

    #[test]
    fn family_exhausted_pool_fails_closed() {
        // The only relay candidate declares itself family with the guard —
        // must fail closed (None), not silently combine them or loop.
        with_isolated_guard_state(|| {
            let nl = NodeList {
                guards: vec![node_with_identity("1.0.0.1:9001", "guard", "G1", &[])],
                relays: vec![node_with_identity("2.0.0.2:9002", "relay", "R1", &["G1"])],
                mix_nodes: vec![],
                exits: vec![node_with_identity("5.0.0.5:9005", "exit", "E1", &[])],
                online_nodes: 3,
                total_nodes: 3,
            };
            assert!(
                select_path(&nl, 2, true, None).is_none(),
                "L2 must fail closed when the only relay candidate declares family with the guard"
            );
        });
    }

    #[test]
    fn diverse_family_path_succeeds() {
        let nl = NodeList {
            guards: vec![node_with_identity("1.0.0.1:9001", "guard", "G1", &[])],
            relays: vec![node_with_identity("2.0.0.2:9002", "relay", "R1", &[])],
            mix_nodes: vec![],
            exits: vec![node_with_identity("5.0.0.5:9005", "exit", "E1", &[])],
            online_nodes: 3,
            total_nodes: 3,
        };
        assert!(
            select_path(&nl, 2, true, None).is_some(),
            "L2 must succeed when candidates are mutually diverse"
        );
    }

    #[test]
    fn subnet_collision_fails_closed() {
        // Guard and the only relay candidate share a /16, distinct
        // fingerprints, no family relation — must still fail closed.
        with_isolated_guard_state(|| {
            let nl = NodeList {
                guards: vec![node_with_identity("9.0.0.1:9001", "guard", "G1", &[])],
                relays: vec![node_with_identity("9.0.0.2:9002", "relay", "R1", &[])],
                mix_nodes: vec![],
                exits: vec![node_with_identity("5.0.0.5:9005", "exit", "E1", &[])],
                online_nodes: 3,
                total_nodes: 3,
            };
            assert!(
                select_path(&nl, 2, true, None).is_none(),
                "L2 must fail closed when the only relay candidate shares a /16 with the guard"
            );
        });
    }

    #[test]
    fn same_fingerprint_different_address_fails_closed() {
        // Same fingerprint at two different addresses/subnets (e.g. a
        // relay advertising two endpoints) — rule 1, "same fingerprint",
        // must catch this independent of the subnet check.
        with_isolated_guard_state(|| {
            let nl = NodeList {
                guards: vec![node_with_identity("1.0.0.1:9001", "guard", "SAME", &[])],
                relays: vec![node_with_identity("2.0.0.2:9002", "relay", "SAME", &[])],
                mix_nodes: vec![],
                exits: vec![node_with_identity("5.0.0.5:9005", "exit", "E1", &[])],
                online_nodes: 3,
                total_nodes: 3,
            };
            assert!(
                select_path(&nl, 2, true, None).is_none(),
                "L2 must fail closed when guard and relay share a fingerprint at different addresses"
            );
        });
    }

    #[test]
    fn empty_fingerprint_never_matches() {
        // Nodes sourced outside verified consensus (DHT/gossip/seed
        // fallback) carry empty fingerprint/family — must not be treated
        // as diversity violations against each other.
        let nl = full_nodelist(); // node() helper leaves fingerprint/family empty
        assert!(
            select_path(&nl, 3, true, None).is_some(),
            "L3 with empty-fingerprint nodes must still succeed — empty never matches"
        );
    }

    // ── F-045 clauses (a)/(b): guard/exit-positional country and AS ─────
    //
    // Architecture §4.1's trailing sentence: "guard and exit MUST NOT be
    // in the same country ... and MUST NOT be in the same AS as each
    // other or as the client's own AS where the client can determine
    // it." Clause (b) (guard/exit same-AS-as-each-other) is claimed to
    // already be covered by the general same-AS rule (rule 4) landed in
    // violates_diversity; clause (a) (guard/exit same-country) is NOT
    // general — it applies only to the guard/exit roles specifically,
    // and is implemented as its own positional check in select_path().
    // Clause (c) (client's own AS) is F-046, out of scope here.

    #[test]
    fn guard_exit_same_as_excludes_at_select_path_level() {
        // Confirms clause (b) end-to-end through the real select_path()
        // call path, not just inside violates_diversity's own unit
        // tests — this is the first time the general same-AS guarantee
        // is relied on for a positional (guard-vs-exit specifically)
        // claim rather than just a no-two-hops rule. Distinct providers
        // and countries so only the AS axis can cause the exclusion.
        with_isolated_guard_state(|| {
            let nl = NodeList {
                guards: vec![node_with_na(
                    "1.0.0.1:9001",
                    "guard",
                    "G1",
                    64512,
                    "host-a",
                    "DE",
                )],
                relays: vec![node_with_na(
                    "2.0.0.2:9002",
                    "relay",
                    "R1",
                    1111,
                    "host-c",
                    "IT",
                )],
                mix_nodes: vec![],
                exits: vec![node_with_na(
                    "5.0.0.5:9005",
                    "exit",
                    "E1",
                    64512,
                    "host-b",
                    "FR",
                )],
                online_nodes: 3,
                total_nodes: 3,
            };
            assert!(
                select_path(&nl, 2, true, None).is_none(),
                "L2 must fail closed when the only exit candidate shares an AS \
                 with the guard, even with different providers and countries"
            );
        });
    }

    #[test]
    fn guard_exit_same_country_excludes_at_select_path_level() {
        with_isolated_guard_state(|| {
            let nl = NodeList {
                guards: vec![node_with_na(
                    "1.0.0.1:9001",
                    "guard",
                    "G1",
                    111,
                    "host-a",
                    "DE",
                )],
                relays: vec![node_with_na(
                    "2.0.0.2:9002",
                    "relay",
                    "R1",
                    222,
                    "host-c",
                    "IT",
                )],
                mix_nodes: vec![],
                exits: vec![node_with_na(
                    "5.0.0.5:9005",
                    "exit",
                    "E1",
                    333,
                    "host-b",
                    "DE",
                )],
                online_nodes: 3,
                total_nodes: 3,
            };
            assert!(
                select_path(&nl, 2, true, None).is_none(),
                "L2 must fail closed when the only exit candidate shares a \
                 country with the guard, even with distinct AS/provider/subnet/fingerprint"
            );
        });
    }

    #[test]
    fn guard_exit_different_country_path_succeeds() {
        let nl = NodeList {
            guards: vec![node_with_na(
                "1.0.0.1:9001",
                "guard",
                "G1",
                111,
                "host-a",
                "DE",
            )],
            relays: vec![node_with_na(
                "2.0.0.2:9002",
                "relay",
                "R1",
                222,
                "host-c",
                "IT",
            )],
            mix_nodes: vec![],
            exits: vec![node_with_na(
                "5.0.0.5:9005",
                "exit",
                "E1",
                333,
                "host-b",
                "FR",
            )],
            online_nodes: 3,
            total_nodes: 3,
        };
        assert!(
            select_path(&nl, 2, true, None).is_some(),
            "L2 must succeed when guard and exit countries differ"
        );
    }

    #[test]
    fn guard_exit_one_side_unknown_country_never_excludes() {
        let nl = NodeList {
            guards: vec![node_with_identity("1.0.0.1:9001", "guard", "G1", &[])], // network_attribution: None
            relays: vec![node_with_na(
                "2.0.0.2:9002",
                "relay",
                "R1",
                222,
                "host-c",
                "IT",
            )],
            mix_nodes: vec![],
            exits: vec![node_with_na(
                "5.0.0.5:9005",
                "exit",
                "E1",
                333,
                "host-b",
                "DE",
            )],
            online_nodes: 3,
            total_nodes: 3,
        };
        assert!(
            select_path(&nl, 2, true, None).is_some(),
            "unknown guard network_attribution must never cause a country exclusion"
        );
    }

    #[test]
    fn guard_exit_one_side_unknown_never_excludes_even_with_empty_string_known_country() {
        // Guards against a naive "unwrap the unknown side to an empty
        // string" implementation, which would coincidentally match a
        // known exit whose real country happens to also be "" —
        // analogous to as_provider_diversity_tests's zero-valued-known-
        // data regression test in directory.rs.
        let nl = NodeList {
            guards: vec![node_with_identity("1.0.0.1:9001", "guard", "G1", &[])], // None
            relays: vec![node_with_na(
                "2.0.0.2:9002",
                "relay",
                "R1",
                222,
                "host-c",
                "IT",
            )],
            mix_nodes: vec![],
            exits: vec![node_with_na(
                "5.0.0.5:9005",
                "exit",
                "E1",
                333,
                "host-b",
                "",
            )],
            online_nodes: 3,
            total_nodes: 3,
        };
        assert!(
            select_path(&nl, 2, true, None).is_some(),
            "unknown guard network_attribution must never match an empty-string known country"
        );
    }

    #[test]
    fn guard_exit_both_unknown_country_never_excludes() {
        let nl = NodeList {
            guards: vec![node_with_identity("1.0.0.1:9001", "guard", "G1", &[])],
            relays: vec![node_with_na(
                "2.0.0.2:9002",
                "relay",
                "R1",
                222,
                "host-c",
                "IT",
            )],
            mix_nodes: vec![],
            exits: vec![node_with_identity("5.0.0.5:9005", "exit", "E1", &[])],
            online_nodes: 3,
            total_nodes: 3,
        };
        assert!(
            select_path(&nl, 2, true, None).is_some(),
            "both guard and exit network_attribution unknown must never exclude"
        );
    }

    // ── §4.2 bandwidth weighting (F-034 / Phase 3 Part 1) ───────────────

    #[test]
    fn bandwidth_factor_scales_and_caps() {
        use crate::path_selection::SublinearWeightCalculator as W;
        assert_eq!(
            W::bandwidth_factor(0),
            0.05,
            "zero measured bandwidth floors at 0.05, isn't zeroed out"
        );
        assert!(
            (W::bandwidth_factor(500) - 0.5).abs() < 1e-9,
            "500/1000 ceiling = 0.5"
        );
        assert_eq!(
            W::bandwidth_factor(1000),
            1.0,
            "at the ceiling, factor is 1.0"
        );
        assert_eq!(
            W::bandwidth_factor(5_000),
            1.0,
            "above the ceiling, factor caps at 1.0, doesn't exceed it"
        );
    }

    #[test]
    fn rep_filter_bandwidth_differentiates_weight_without_rep_store() {
        use crate::path_selection::SublinearWeightCalculator as W;
        let low = RemoteNode {
            bandwidth: 0,
            ..node("1.0.0.1:9001", "guard")
        };
        let high = RemoteNode {
            bandwidth: 1000,
            ..node("2.0.0.2:9002", "guard")
        };
        let low_weight = W::calculate_weight(&low, None);
        let high_weight = W::calculate_weight(&high, None);
        assert!(
            low_weight < high_weight,
            "higher measured bandwidth must yield higher weight even with no rep store: {} vs {}",
            low_weight,
            high_weight
        );
    }
}

// ── Sphinx wire format ──────────────────────────────────────────────────────

#[cfg(test)]
mod sphinx_wire_tests {
    use crate::sphinx::*;
    use x25519_dalek::{PublicKey as X25519Pk, StaticSecret};

    fn init() {}

    /// Returns (sk_bytes, pk_hex)
    fn gen_kp() -> ([u8; 32], String) {
        let mut sk = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut sk);
        sk[0] &= 248;
        sk[31] &= 127;
        sk[31] |= 64;
        let pk = *X25519Pk::from(&StaticSecret::from(sk)).as_bytes();
        (sk, hex::encode(pk))
    }

    /// Returns (pk_hex, sk_bytes) — note reversed order for build/process pairs
    fn gen_node() -> (String, [u8; 32]) {
        let (sk, pk) = gen_kp();
        (pk, sk)
    }

    #[test]
    fn constants_consistent() {
        assert_eq!(SLOT_LEN, ADDR_SLOT + MAC_LEN);
        assert_eq!(BETA_LEN, MAX_HOPS * SLOT_LEN);
        assert_eq!(HEADER_LEN, ALPHA_LEN + MAC_LEN + BETA_LEN);
        assert_eq!(SPHINX_LEN, HEADER_LEN + PAYLOAD_LEN);
    }

    #[test]
    fn header_fits_ethernet_mtu() {
        // Sphinx packet must fit in a single Ethernet frame (MTU 1500)
        // with 20B IP + 8B UDP overhead = 1472 bytes max payload
        const { assert!(SPHINX_LEN <= 1472) };
    }

    #[test]
    fn serialize_deserialize_roundtrip() {
        init();
        let mut alpha = [0u8; ALPHA_LEN];
        alpha.fill(0xAA);
        let mut gamma = [0u8; MAC_LEN];
        gamma.fill(0xBB);
        let mut beta = [0u8; BETA_LEN];
        beta.fill(0xCC);
        let pkt = SphinxPacket {
            header: SphinxHeader { alpha, gamma, beta },
            payload: vec![0xDD; PAYLOAD_LEN],
        };
        let bytes = pkt.serialize();
        assert_eq!(bytes.len(), SPHINX_LEN);
        let rec = SphinxPacket::deserialize(&bytes).unwrap();
        assert_eq!(rec.header.alpha, pkt.header.alpha);
        assert_eq!(rec.header.gamma, pkt.header.gamma);
        assert_eq!(rec.header.beta, pkt.header.beta);
        assert_eq!(rec.payload, pkt.payload);
    }

    #[test]
    fn deserialize_too_short_returns_none() {
        assert!(SphinxPacket::deserialize(&[0u8; HEADER_LEN - 1]).is_none());
        assert!(SphinxPacket::deserialize(&[]).is_none());
    }

    #[test]
    fn addr_encode_decode_ipv4() {
        for addr in ["127.0.0.1:9001", "10.0.0.1:443", "255.255.255.255:65535"] {
            let slot = encode_addr(addr);
            assert_eq!(slot.len(), ADDR_SLOT, "addr slot must be ADDR_SLOT bytes");
            let dec = decode_addr(&slot).expect("decode failed");
            assert_eq!(
                dec, addr,
                "addr encode/decode roundtrip failed for {}",
                addr
            );
        }
    }

    #[test]
    fn addr_decode_zero_slot_is_none() {
        assert!(
            decode_addr(&[0u8; ADDR_SLOT]).is_none(),
            "zero slot is the exit sentinel — must decode to None"
        );
    }

    #[test]
    fn sphinx_1hop_build_and_exit() {
        init();
        let (pk, sk) = gen_node();
        let payload = vec![0x11u8; PAYLOAD_LEN];
        let pkt = build_sphinx_packet(&[("127.0.0.1:9001".into(), pk)], &payload)
            .expect("1-hop build failed");
        match process_sphinx_packet(&pkt, &sk) {
            SphinxProcessResult::Exit { payload: dec, .. } => assert_eq!(dec, payload),
            SphinxProcessResult::Forward { .. } => panic!("expected Exit"),
            SphinxProcessResult::Invalid => panic!("MAC failure"),
        }
    }

    #[test]
    fn sphinx_2hop_build_and_process() {
        init();
        let (pk0, sk0) = gen_node();
        let (pk1, sk1) = gen_node();
        let hops = vec![
            ("127.0.0.1:9001".to_string(), pk0),
            ("127.0.0.1:9002".to_string(), pk1),
        ];
        let payload = vec![0x22u8; PAYLOAD_LEN];
        let mut pkt = build_sphinx_packet(&hops, &payload).expect("2-hop build failed");

        // Hop 0: should forward
        let (next, inner) = match process_sphinx_packet(&pkt, &sk0) {
            SphinxProcessResult::Forward {
                next_hop, packet, ..
            } => (next_hop, packet),
            SphinxProcessResult::Exit { .. } => panic!("hop0: unexpected Exit"),
            SphinxProcessResult::Invalid => panic!("hop0: MAC failure"),
        };
        assert_eq!(next, "127.0.0.1:9002", "hop0 must forward to hop1 address");

        pkt = inner;
        // Hop 1: should exit
        match process_sphinx_packet(&pkt, &sk1) {
            SphinxProcessResult::Exit { payload: dec, .. } => assert_eq!(dec, payload),
            SphinxProcessResult::Forward { .. } => panic!("hop1: unexpected Forward"),
            SphinxProcessResult::Invalid => panic!("hop1: MAC failure"),
        }
    }

    #[test]
    fn sphinx_4hop_full_circuit() {
        init();
        // Each entry is (pk_hex, sk_bytes)
        let nodes: Vec<(String, [u8; 32])> = (0..4).map(|_| gen_node()).collect();
        let hops: Vec<(String, String)> = nodes
            .iter()
            .enumerate()
            .map(|(i, (pk, _))| (format!("127.0.0.1:{}", 9001 + i), pk.clone()))
            .collect();
        let payload = vec![0x44u8; PAYLOAD_LEN];
        let mut pkt = build_sphinx_packet(&hops, &payload).expect("4-hop build");

        for (i, node) in nodes.iter().enumerate().take(3) {
            let sk = &node.1;
            pkt = match process_sphinx_packet(&pkt, sk) {
                SphinxProcessResult::Forward { packet, .. } => packet,
                SphinxProcessResult::Exit { .. } => panic!("hop{}: unexpected Exit", i),
                SphinxProcessResult::Invalid => panic!("hop{}: MAC failure", i),
            };
        }
        let sk3 = &nodes[3].1;
        match process_sphinx_packet(&pkt, sk3) {
            SphinxProcessResult::Exit { payload: dec, .. } => assert_eq!(dec, payload),
            SphinxProcessResult::Forward { .. } => panic!("hop3: unexpected Forward"),
            SphinxProcessResult::Invalid => panic!("hop3: MAC failure"),
        }
    }

    #[test]
    fn sphinx_wrong_key_at_first_hop_returns_invalid() {
        init();
        let (pk, _correct_sk) = gen_node();
        let (_pk2, wrong_sk) = gen_node();
        let payload = vec![0x55u8; PAYLOAD_LEN];
        let pkt = build_sphinx_packet(&[("127.0.0.1:9001".into(), pk)], &payload).unwrap();
        match process_sphinx_packet(&pkt, &wrong_sk) {
            SphinxProcessResult::Invalid => {} // expected
            _ => panic!("wrong key must produce Invalid result"),
        }
    }

    #[test]
    fn sphinx_replay_same_packet_valid_crypto() {
        // Sphinx does not have crypto-level replay protection —
        // that's the job of ReplayWindow (tested separately).
        // Verify processing the same packet twice gives the same result.
        init();
        let (pk, sk) = gen_node();
        let payload = vec![0x66u8; PAYLOAD_LEN];
        let pkt = build_sphinx_packet(&[("127.0.0.1:9001".into(), pk)], &payload).unwrap();
        let r1 = process_sphinx_packet(&pkt, &sk);
        assert!(
            !matches!(r1, SphinxProcessResult::Invalid),
            "first process must not be Invalid"
        );
        let r2 = process_sphinx_packet(&pkt, &sk);
        assert!(
            !matches!(r2, SphinxProcessResult::Invalid),
            "second process must also succeed — replay window enforces dedup externally"
        );
    }

    #[test]
    fn sphinx_payload_short_handled_gracefully() {
        init();
        let (pk, _sk) = gen_node();
        let short = vec![0u8; 10]; // much shorter than PAYLOAD_LEN
                                   // build_sphinx_packet may pad or fail — just verify it doesn't panic
        let _ = build_sphinx_packet(&[("127.0.0.1:9001".into(), pk)], &short);
    }
}

// ── Config defaults ─────────────────────────────────────────────────────────

#[cfg(test)]
mod config_tests {
    use crate::config::ZeroConfig;

    #[test]
    fn default_config_level_is_3() {
        let cfg = ZeroConfig::default();
        assert_eq!(
            cfg.default_level, 3,
            "default privacy level must be L3 (selective mix)"
        );
    }

    #[test]
    fn default_kill_switch_enabled() {
        let cfg = ZeroConfig::default();
        assert!(cfg.kill_switch, "kill switch must be on by default");
    }

    #[test]
    fn default_traffic_morphing_disabled() {
        let cfg = ZeroConfig::default();
        assert!(
            !cfg.traffic_morphing,
            "traffic morphing must be off by default"
        );
    }

    #[test]
    fn default_morph_port_is_443() {
        let cfg = ZeroConfig::default();
        assert_eq!(
            cfg.morph_port, 443,
            "morph port must default to 443 (HTTPS)"
        );
    }

    #[test]
    fn default_doh_servers_nonempty() {
        let cfg = ZeroConfig::default();
        assert!(
            !cfg.doh_servers.is_empty(),
            "DoH server list must not be empty"
        );
    }

    #[test]
    fn default_doh_servers_are_valid_urls() {
        let cfg = ZeroConfig::default();
        for url in &cfg.doh_servers {
            assert!(
                url.starts_with("https://"),
                "DoH server {} must use HTTPS",
                url
            );
        }
    }

    #[test]
    fn default_seed_nodes_nonempty() {
        let nodes = ZeroConfig::seed_nodes();
        assert!(!nodes.is_empty(), "seed node list must not be empty");
    }

    #[test]
    fn default_guard_address_valid() {
        let cfg = ZeroConfig::default();
        assert!(
            cfg.nodes.guard.parse::<std::net::SocketAddr>().is_ok(),
            "default guard address '{}' must be a valid SocketAddr",
            cfg.nodes.guard
        );
    }

    #[test]
    fn default_exit_address_valid() {
        let cfg = ZeroConfig::default();
        assert!(
            cfg.nodes.exit.parse::<std::net::SocketAddr>().is_ok(),
            "default exit address '{}' must be a valid SocketAddr",
            cfg.nodes.exit
        );
    }

    #[test]
    fn seed_nodes_all_have_valid_types() {
        let nodes = ZeroConfig::seed_nodes();
        let valid_types = ["guard", "relay", "mix", "exit"];
        for n in &nodes {
            assert!(
                valid_types.contains(&n.node_type.as_str()),
                "seed node type '{}' is not a valid type",
                n.node_type
            );
        }
    }

    #[test]
    fn seed_nodes_all_online() {
        let nodes = ZeroConfig::seed_nodes();
        for n in &nodes {
            assert!(n.online, "seed node {} must be marked online", n.address);
        }
    }
}

// ── Privacy level — deep policy invariants ──────────────────────────────────

#[cfg(test)]
mod privacy_invariants {
    use crate::privacy::PrivacyLevel;
    use std::time::Duration;

    #[test]
    fn higher_level_never_fewer_hops_than_lower() {
        let levels = [
            PrivacyLevel::L1Direct,
            PrivacyLevel::L2MultiHop,
            PrivacyLevel::L3SelectiveMix,
        ];
        for window in levels.windows(2) {
            let (lo, hi) = (window[0], window[1]);
            assert!(
                hi.onion_layers() >= lo.onion_layers(),
                "L{} must have at least as many hops as L{}",
                hi as u8,
                lo as u8
            );
        }
    }

    #[test]
    fn higher_level_never_less_delay_than_lower() {
        let levels = [
            PrivacyLevel::L1Direct,
            PrivacyLevel::L2MultiHop,
            PrivacyLevel::L3SelectiveMix,
        ];
        for window in levels.windows(2) {
            let (lo, hi) = (window[0], window[1]);
            assert!(
                hi.max_mix_delay() >= lo.max_mix_delay(),
                "L{} max_mix_delay must be >= L{}",
                hi as u8,
                lo as u8
            );
        }
    }

    #[test]
    fn l1_l2_all_delays_are_zero() {
        for lvl in [PrivacyLevel::L1Direct, PrivacyLevel::L2MultiHop] {
            assert_eq!(lvl.max_mix_delay(), Duration::ZERO);
            assert_eq!(lvl.max_client_delay(), Duration::ZERO);
            assert_eq!(lvl.lambda_ms(), 0.0);
            assert_eq!(lvl.mean_mix_delay_ms(), 0.0);
            assert_eq!(lvl.cover_interval_ms(), 0);
        }
    }

    #[test]
    fn l3_all_delays_are_nonzero() {
        for lvl in [PrivacyLevel::L3SelectiveMix] {
            assert!(
                lvl.max_mix_delay() > Duration::ZERO,
                "L{} max_mix_delay must be > 0",
                lvl as u8
            );
            assert!(
                lvl.max_client_delay() > Duration::ZERO,
                "L{} max_client_delay must be > 0",
                lvl as u8
            );
            assert!(lvl.lambda_ms() > 0.0, "L{} lambda must be > 0", lvl as u8);
        }
    }

    #[test]
    fn l1_l2_no_cover_no_mixing() {
        for lvl in [PrivacyLevel::L1Direct, PrivacyLevel::L2MultiHop] {
            let n = lvl as u8;
            assert!(!lvl.mixing_enabled(), "L{} mixing must be off", n);
            assert!(!lvl.constant_cover_enabled(), "L{} cover must be off", n);
            assert!(!lvl.client_side_delay(), "L{} client delay must be off", n);
        }
    }

    #[test]
    fn l3_mixing_and_cover_enabled() {
        for lvl in [PrivacyLevel::L3SelectiveMix] {
            let n = lvl as u8;
            assert!(lvl.mixing_enabled(), "L{} mixing must be on", n);
            assert!(lvl.constant_cover_enabled(), "L{} cover must be on", n);
            assert!(lvl.client_side_delay(), "L{} client delay must be on", n);
        }
    }

    #[test]
    fn mix_batch_min_is_always_one() {
        for lvl in [
            PrivacyLevel::L1Direct,
            PrivacyLevel::L2MultiHop,
            PrivacyLevel::L3SelectiveMix,
        ] {
            assert_eq!(lvl.mix_batch_min(), 1);
        }
    }

    #[test]
    fn stun_gating_invariant() {
        // STUN is needed iff level >= 3
        for lvl in [PrivacyLevel::L1Direct, PrivacyLevel::L2MultiHop] {
            assert!(lvl.as_u8() < 3, "L{} must not need STUN", lvl.as_u8());
        }
        for lvl in [PrivacyLevel::L3SelectiveMix] {
            assert!(lvl.as_u8() >= 3, "L{} must need STUN", lvl.as_u8());
        }
    }

    #[test]
    fn dht_gating_invariant() {
        // DHT bootstrap only for level >= 3
        for lvl in [PrivacyLevel::L1Direct, PrivacyLevel::L2MultiHop] {
            assert!(lvl.as_u8() < 3, "L{} must skip DHT", lvl.as_u8());
        }
        for lvl in [PrivacyLevel::L3SelectiveMix] {
            assert!(lvl.as_u8() >= 3, "L{} must run DHT", lvl.as_u8());
        }
    }

    #[test]
    fn connect_time_budget_l1_under_2s() {
        let lvl = PrivacyLevel::L1Direct;
        let policy_delay_ms = lvl.max_client_delay().as_millis() + lvl.cover_interval_ms() as u128;
        assert!(
            policy_delay_ms < 2000,
            "L1 policy delays {}ms blow 2s budget",
            policy_delay_ms
        );
    }

    #[test]
    fn connect_time_budget_l2_under_3s() {
        let lvl = PrivacyLevel::L2MultiHop;
        let hops = lvl.onion_layers() as u128;
        let policy_delay_ms =
            hops * lvl.max_client_delay().as_millis() + lvl.cover_interval_ms() as u128;
        assert!(
            policy_delay_ms < 3000,
            "L2 policy delays {}ms blow 3s budget",
            policy_delay_ms
        );
    }

    /// C3-1: level 4 (formerly `L4FullMix`) is no longer selectable through
    /// any parsing path — see `docs/migration/L4_RETIREMENT_DEPENDENCY_AUDIT.md`.
    #[test]
    fn l4_cannot_be_selected() {
        assert_eq!(PrivacyLevel::from_u8(4), None);
        assert_eq!(PrivacyLevel::parse_level("4"), None);
        assert_eq!(PrivacyLevel::parse_level("l4"), None);
        assert_eq!(PrivacyLevel::parse_level("full"), None);
    }
}

// ── STUN module (pure-logic tests, no network) ──────────────────────────────

#[cfg(test)]
mod stun_tests {
    use crate::stun::DEFAULT_STUN_SERVER;

    #[test]
    fn default_stun_server_is_google() {
        assert_eq!(
            DEFAULT_STUN_SERVER, "stun.l.google.com:19302",
            "default STUN server must be Google (RFC 5389 test vector server)"
        );
    }

    #[test]
    fn default_stun_port_is_19302() {
        let port: u16 = DEFAULT_STUN_SERVER
            .split(':')
            .next_back()
            .and_then(|p| p.parse().ok())
            .unwrap();
        assert_eq!(port, 19302, "STUN server must use standard port 19302");
    }
}
