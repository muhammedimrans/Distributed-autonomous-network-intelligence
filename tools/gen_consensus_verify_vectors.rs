//! Generate spec/vectors/consensus_verify.json — signed consensus docs for
//! §2.3 verify failure modes. Uses crypto::dual_sign + trust fixture seeds;
//! does NOT call verify_consensus (that code does not exist yet when this runs).

use std::collections::BTreeMap;
use std::path::PathBuf;

use zero_protocol::crypto::dual_sign;
use zero_protocol::descriptor::{
    Bandwidth, Endpoint, ExitPolicy, IdentityKey, OnionKeys, SignatureEntry, Stake, ALG_ED25519,
    ALG_ML_DSA65,
};
use zero_protocol::dirauth::consensus::{
    validity_window, ConsensusDocument, SHARED_RANDOM_PLACEHOLDER,
};
use zero_protocol::dirauth::trust::{fixture_seeds, TrustedAuthoritySet};
use zero_protocol::dirauth::vote::RelayListing;

const PERIOD: u64 = 918342;
const PREV_RAW: [u8; 32] = [0x11; 32];

fn prev_hash_str() -> String {
    format!("b2:{}", hex::encode(PREV_RAW))
}

fn unsigned_body(period: u64, prev: &str) -> ConsensusDocument {
    let (vf, vu) = validity_window(period);
    let mut params = BTreeMap::new();
    params.insert("path_len_l2".into(), 3u64);
    params.insert("path_len_l3".into(), 4u64);
    params.insert("link_pad_rate".into(), 200u64);
    params.insert("loop_rate_l3".into(), 4u64);
    params.insert("mix_delay_max_ms".into(), 0u64);
    params.insert("guard_lifetime_days".into(), 60u64);
    params.insert("circuit_max_lifetime_s".into(), 3600u64);
    params.insert("rekey_interval_s".into(), 600u64);
    params.insert("replay_window".into(), 8192u64);

    ConsensusDocument {
        doc_type: "zero-consensus".into(),
        schema: 3,
        protocol_versions: vec!["3.0".into()],
        min_client_version: "3.0.0".into(),
        period,
        valid_from: vf,
        valid_until: vu,
        prev_hash: prev.into(),
        params,
        relays: vec![RelayListing {
            fingerprint: format!("b2:{}", hex::encode([0xAAu8; 32])),
            roles: vec!["mix".into()],
            identity: vec![
                IdentityKey {
                    alg: ALG_ML_DSA65.into(),
                    key: "aa".repeat(8),
                },
                IdentityKey {
                    alg: ALG_ED25519.into(),
                    key: "cc".repeat(32),
                },
            ],
            onion_keys: OnionKeys {
                x25519: "11".repeat(32),
                ml_kem_768: "22".repeat(32),
            },
            endpoints: vec![Endpoint {
                transport: "raw-udp".into(),
                ip: "203.0.113.10".into(),
                port: 9001,
                family: "v4".into(),
            }],
            capabilities: vec!["CAP_MIX".into()],
            exit_policy: ExitPolicy {
                allow: vec!["443".into()],
                deny: vec!["25".into()],
            },
            bandwidth: Bandwidth {
                advertised_mbps: 100,
                measured_mbps: 100,
            },
            family: vec![],
            contact: "op@example.org".into(),
            stake: Stake {
                amount: "1000".into(),
                locked_until: "2027-01-01T00:00:00Z".into(),
                proof: "00".repeat(32),
            },
            version: "3.0.0".into(),
            published: "2026-08-02T09:14:00Z".into(),
        }],
        families: vec![],
        bandwidth_weights: BTreeMap::from([("Wgg".into(), 1u64)]),
        shared_random: SHARED_RANDOM_PLACEHOLDER.into(),
        revocations: vec![],
        // Pre-existing gap unrelated to this session's PG-5 work: ADR
        // 0010/0023 added these two fields after this tool's fixture was
        // written; both already default via `#[serde(default, ...)]` on
        // the struct, so `vec![]`/`None` introduces no new semantics —
        // fixed here only because it otherwise blocks `cargo test
        // --features dev-fixtures` from building at all (this bin is
        // `required-features = ["dev-fixtures"]`).
        network_attribution: vec![],
        merkle_knowledge_root: None,
        signatures: vec![],
    }
}

fn sign_with(ids: &[u8], doc: &mut ConsensusDocument) {
    let msg = doc.canonical_bytes().expect("jcs");
    let mut sigs = Vec::new();
    for &i in ids {
        let (ml_seed, ed_seed) = fixture_seeds(i);
        let dual = dual_sign(&ml_seed, &ed_seed, &msg).expect("dual_sign");
        let key_id = format!("da-0{i}");
        sigs.push(SignatureEntry {
            alg: ALG_ML_DSA65.into(),
            key_id: key_id.clone(),
            sig: hex::encode(&dual.ml_dsa65),
        });
        sigs.push(SignatureEntry {
            alg: ALG_ED25519.into(),
            key_id,
            sig: hex::encode(dual.ed25519),
        });
    }
    doc.signatures = sigs;
}

fn mid_window_now(period: u64) -> u64 {
    period * 3600 + 3600 // one hour into the 3h window
}

fn main() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let out = root.join("spec/vectors/consensus_verify.json");
    let trust = TrustedAuthoritySet::dev_fixture();
    let trust_json = serde_json::to_value(&trust).unwrap();

    let mut cases = Vec::new();

    // --- baseline_pass: da-01,02,03 sign (k=3) ---
    {
        let mut doc = unsigned_body(PERIOD, &prev_hash_str());
        sign_with(&[1, 2, 3], &mut doc);
        cases.push(serde_json::json!({
            "id": "baseline_pass",
            "expect": "ok",
            "current_period": PERIOD - 1,
            "prev_hash_hex": hex::encode(PREV_RAW),
            "now_unix": mid_window_now(PERIOD),
            "document": doc,
            "hand_check": "3-of-5 dual-signed; period advance by 1; prev_hash match; now in window"
        }));
    }

    // --- tamper_ed25519_only: AND fails for that authority ---
    {
        let mut doc = unsigned_body(PERIOD, &prev_hash_str());
        sign_with(&[1, 2, 3], &mut doc);
        let ed = doc
            .signatures
            .iter_mut()
            .find(|s| s.alg == ALG_ED25519 && s.key_id == "da-01")
            .unwrap();
        let mut b = hex::decode(&ed.sig).unwrap();
        b[0] ^= 0x01;
        ed.sig = hex::encode(b);
        // Still have da-02, da-03 valid → 2 < k=3 → InsufficientThreshold
        // OR if we count da-01 as zero: 2 < 3. Same.
        // Make sure we only have 3 signers and tamper one → insufficient.
        cases.push(serde_json::json!({
            "id": "tamper_ed25519_only",
            "expect": "InsufficientThreshold",
            "current_period": PERIOD - 1,
            "prev_hash_hex": hex::encode(PREV_RAW),
            "now_unix": mid_window_now(PERIOD),
            "document": doc,
            "hand_check": "da-01 Ed25519 flipped; ML-DSA intact; da-01 counts 0; only 2 valid < k=3"
        }));
    }

    // --- insufficient_k: only 2 authorities ---
    {
        let mut doc = unsigned_body(PERIOD, &prev_hash_str());
        sign_with(&[1, 2], &mut doc);
        cases.push(serde_json::json!({
            "id": "insufficient_k",
            "expect": "InsufficientThreshold",
            "current_period": PERIOD - 1,
            "prev_hash_hex": hex::encode(PREV_RAW),
            "now_unix": mid_window_now(PERIOD),
            "document": doc,
            "hand_check": "only da-01,da-02 signed; 2 < k=3"
        }));
    }

    // --- period_rollback ---
    {
        let mut doc = unsigned_body(PERIOD, &prev_hash_str());
        sign_with(&[1, 2, 3], &mut doc);
        cases.push(serde_json::json!({
            "id": "period_rollback",
            "expect": "PeriodRollback",
            "current_period": PERIOD, // not strictly greater
            "prev_hash_hex": hex::encode(PREV_RAW),
            "now_unix": mid_window_now(PERIOD),
            "document": doc,
            "hand_check": "doc.period == current_period → reject rollback"
        }));
    }

    // --- period_jump ---
    {
        let mut doc = unsigned_body(PERIOD + 721, &prev_hash_str());
        sign_with(&[1, 2, 3], &mut doc);
        cases.push(serde_json::json!({
            "id": "period_jump",
            "expect": "PeriodJump",
            "current_period": PERIOD,
            "prev_hash_hex": hex::encode(PREV_RAW),
            "now_unix": mid_window_now(PERIOD + 721),
            "document": doc,
            "hand_check": "jump 721 > MAX_PERIOD_JUMP 720"
        }));
    }

    // --- prev_hash_mismatch ---
    {
        let mut doc = unsigned_body(PERIOD, &prev_hash_str());
        sign_with(&[1, 2, 3], &mut doc);
        cases.push(serde_json::json!({
            "id": "prev_hash_mismatch",
            "expect": "PrevHashMismatch",
            "current_period": PERIOD - 1,
            "prev_hash_hex": hex::encode([0x22u8; 32]),
            "now_unix": mid_window_now(PERIOD),
            "document": doc,
            "hand_check": "stored prev_hash != document.prev_hash"
        }));
    }

    // --- expired_window ---
    {
        let mut doc = unsigned_body(PERIOD, &prev_hash_str());
        sign_with(&[1, 2, 3], &mut doc);
        let expired_now = PERIOD * 3600 + 3 * 3600 + 301; // past valid_until + skew
        cases.push(serde_json::json!({
            "id": "expired_window",
            "expect": "ValidityWindow",
            "current_period": PERIOD - 1,
            "prev_hash_hex": hex::encode(PREV_RAW),
            "now_unix": expired_now,
            "document": doc,
            "hand_check": "now > valid_until + MAX_CLOCK_SKEW"
        }));
    }

    // --- forged_keys_under_trusted_key_id: attacker signs as da-01 with own seeds ---
    {
        let mut doc = unsigned_body(PERIOD, &prev_hash_str());
        let msg = doc.canonical_bytes().unwrap();
        // Attacker seeds — not fixture_seeds(1)
        let mut ml = [0xAAu8; 32];
        let mut ed = [0xBBu8; 32];
        ml[0] = 0x42;
        ed[0] = 0x43;
        let dual = dual_sign(&ml, &ed, &msg).unwrap();
        // Also need 2 more real signers so ONLY the forged-key attack is tested?
        // If only forged da-01 + real da-02,03: da-01 fails verify against trust pk → 2 < k.
        // Stronger: forge ALL three key_ids with attacker keys → 0 valid.
        doc.signatures = vec![
            SignatureEntry {
                alg: ALG_ML_DSA65.into(),
                key_id: "da-01".into(),
                sig: hex::encode(&dual.ml_dsa65),
            },
            SignatureEntry {
                alg: ALG_ED25519.into(),
                key_id: "da-01".into(),
                sig: hex::encode(dual.ed25519),
            },
        ];
        // Add real da-02, da-03 so a naive "verify with keys from nowhere" isn't the only issue —
        // the point is da-01's forged material must not count even if sigs are valid under attacker pk.
        let (ml2, ed2) = fixture_seeds(2);
        let (ml3, ed3) = fixture_seeds(3);
        let d2 = dual_sign(&ml2, &ed2, &msg).unwrap();
        let d3 = dual_sign(&ml3, &ed3, &msg).unwrap();
        doc.signatures.push(SignatureEntry {
            alg: ALG_ML_DSA65.into(),
            key_id: "da-02".into(),
            sig: hex::encode(&d2.ml_dsa65),
        });
        doc.signatures.push(SignatureEntry {
            alg: ALG_ED25519.into(),
            key_id: "da-02".into(),
            sig: hex::encode(d2.ed25519),
        });
        doc.signatures.push(SignatureEntry {
            alg: ALG_ML_DSA65.into(),
            key_id: "da-03".into(),
            sig: hex::encode(&d3.ml_dsa65),
        });
        doc.signatures.push(SignatureEntry {
            alg: ALG_ED25519.into(),
            key_id: "da-03".into(),
            sig: hex::encode(d3.ed25519),
        });
        cases.push(serde_json::json!({
            "id": "forged_keys_under_trusted_key_id",
            "expect": "InsufficientThreshold",
            "current_period": PERIOD - 1,
            "prev_hash_hex": hex::encode(PREV_RAW),
            "now_unix": mid_window_now(PERIOD),
            "document": doc,
            "hand_check": "da-01 sigs valid under ATTACKER keys but verified against trust-set da-01 pk → da-01 counts 0; 2 < k. Proves keys never taken from the document."
        }));
    }

    // --- oversized: meta-only (test builds >5MB blob) ---
    cases.push(serde_json::json!({
        "id": "oversized",
        "expect": "TooLarge",
        "hand_check": "raw bytes > MAX_CONSENSUS_BYTES rejected before parse; no document field"
    }));

    let vector = serde_json::json!({
        "comment": "§2.3 verify vectors. Signed with crypto::dual_sign + trust fixture seeds — NOT by verify_consensus. TrustedAuthoritySet::dev_fixture is the sole key source.",
        "trusted_authorities": trust_json,
        "max_consensus_bytes": 5 * 1024 * 1024,
        "max_period_jump": 720,
        "max_clock_skew_secs": 300,
        "cases": cases,
    });

    std::fs::write(&out, serde_json::to_string_pretty(&vector).unwrap() + "\n").unwrap();
    eprintln!(
        "wrote {} ({} cases)",
        out.display(),
        vector["cases"].as_array().unwrap().len()
    );
}
