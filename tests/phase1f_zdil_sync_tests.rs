//! Integration and Conformance Tests for ZDIL Phase 1F:
//! Relay & Client Knowledge Fetch, Verification, and Tier 2 Synchronization.
//!
//! Governed strictly by ADR-0005, ADR-0008, ADR-0021, ADR-0023, and ADR-0026.

use std::sync::Arc;
use std::thread;

use blake2::{
    digest::{Update, VariableOutput},
    Blake2bVar,
};
use serde_json_canonicalizer::to_vec;

use zero_protocol::crypto::{dual_sign, ml_dsa65_generate_keypair, DualSignature};
use zero_protocol::dirauth::consensus::{ConsensusDocument, SignatureEntry};
use zero_protocol::dirauth::trust::{AuthorityIdentity, AuthorityPks, TrustedAuthoritySet};
use zero_protocol::zdil::aggregation::KnowledgeMerkleTree;
use zero_protocol::zdil::memory::{tier3_fallback_state, MultiTierMemoryStore};
use zero_protocol::zdil::sync::*;
use zero_protocol::zdil::types::*;

/// Helper to create a test authority set with 3 authorities and threshold k=2.
fn setup_test_authorities() -> (
    TrustedAuthoritySet,
    Vec<([u8; 32], [u8; 32], String)>, // (ml_seed, ed_seed, key_id)
) {
    let mut auths = Vec::new();
    let mut map = std::collections::BTreeMap::new();

    for i in 1..=3 {
        let key_id = format!("da-{i:02}");
        let ml_seed = [i as u8; 32];
        let ed_seed = [(i + 10) as u8; 32];

        let ml_pk = {
            use ml_dsa::Keypair;
            zero_protocol::crypto::ml_dsa65_signing_key_from_seed(&ml_seed)
                .verifying_key()
                .encode()
                .as_slice()
                .to_vec()
        };
        let ed_pk = {
            use ed25519_dalek::SigningKey;
            SigningKey::from_bytes(&ed_seed).verifying_key().to_bytes()
        };

        map.insert(
            key_id.clone(),
            AuthorityIdentity {
                name: format!("DirAuth {i}"),
                keys: AuthorityPks {
                    ml_dsa65_pk_hex: hex::encode(ml_pk),
                    ed25519_pk_hex: hex::encode(ed_pk),
                },
            },
        );

        auths.push((ml_seed, ed_seed, key_id));
    }

    let trusted = TrustedAuthoritySet {
        k: 2,
        authorities: map,
    };

    (trusted, auths)
}

/// Helper to generate a valid signed ConsensusDocument with an optional merkle_knowledge_root.
fn make_signed_consensus(
    period: u64,
    prev_hash: [u8; 32],
    knowledge_root: Option<String>,
    auths: &[([u8; 32], [u8; 32], String)],
) -> ConsensusDocument {
    let valid_from = "2026-08-16T08:00:00Z".to_string();
    let valid_until = "2026-08-16T10:00:00Z".to_string();

    let mut doc = ConsensusDocument {
        doc_type: "consensus".to_string(),
        version: "3.0.0".to_string(),
        network: "zero-mainnet".to_string(),
        period,
        valid_from,
        valid_until,
        prev_hash: format!("b2:{}", hex::encode(prev_hash)),
        relays: vec![],
        family_groups: vec![],
        shared_random: "sr-fixture".to_string(),
        revocations: vec![],
        network_attribution: vec![],
        merkle_knowledge_root: knowledge_root,
        signatures: vec![],
    };

    let msg = doc.canonical_bytes().expect("canonicalize consensus");

    // Dual-sign with at least 2 authorities (threshold k=2)
    for (ml_seed, ed_seed, key_id) in &auths[0..2] {
        let dual = dual_sign(ml_seed, ed_seed, &msg).expect("dual sign");
        doc.signatures.push(SignatureEntry {
            key_id: key_id.clone(),
            alg: zero_protocol::descriptor::ALG_ML_DSA65.to_string(),
            sig: hex::encode(dual.ml_dsa65),
        });
        doc.signatures.push(SignatureEntry {
            key_id: key_id.clone(),
            alg: zero_protocol::descriptor::ALG_ED25519.to_string(),
            sig: hex::encode(dual.ed25519),
        });
    }

    doc
}

/// Helper to generate valid MerkleKnowledgeState and its raw JSON representation.
fn make_valid_snapshot(
    epoch: u64,
    rankings: Vec<AsnTransportRanking>,
    lambda_inv: u64,
) -> (MerkleKnowledgeState, String, Vec<u8>) {
    let poisson = ConsensusPoissonParams {
        recommended_lambda_inv_ms: lambda_inv,
    };
    let root = KnowledgeMerkleTree::compute_state_merkle_root(&rankings, &poisson).unwrap();

    let state = MerkleKnowledgeState {
        protocol_version: ZDIL_PROTOCOL_VERSION.to_string(),
        epoch,
        timestamp_bucket: epoch * 3600,
        transport_rankings: rankings,
        poisson_parameters: poisson,
        merkle_root: Some(root.clone()),
    };

    let json_bytes = serde_json::to_vec(&state).unwrap();
    (state, root, json_bytes)
}

// ── 1. Basic Synchronization & Verification Tests ───────────────────────────

#[test]
fn test_valid_consensus_and_valid_snapshot_synchronization() {
    let (trusted, auths) = setup_test_authorities();
    let epoch = 100;
    let prev_hash = [0x11u8; 32];

    let rankings = vec![AsnTransportRanking {
        asn: 13335,
        ranking: vec![
            ZdilTransportId::Tls13,
            ZdilTransportId::Quic,
            ZdilTransportId::RawUdp,
        ],
    }];
    let (state, root, raw_snapshot) = make_valid_snapshot(epoch, rankings, 42);

    let consensus = make_signed_consensus(epoch, prev_hash, Some(root.clone()), &auths);
    let store = Arc::new(MultiTierMemoryStore::new_in_memory("relay-sync-node"));
    let synchronizer = KnowledgeStateSynchronizer::new(store.clone());

    let outcome = synchronizer
        .synchronize_from_verified_consensus(&consensus, &raw_snapshot)
        .expect("sync must succeed");

    assert_eq!(
        outcome,
        KnowledgeSyncOutcome::Updated {
            epoch,
            merkle_root: root.clone(),
        }
    );

    let active = store.active_knowledge_state();
    assert_eq!(active.epoch, epoch);
    assert_eq!(active.merkle_root, Some(root));
    assert_eq!(active.poisson_parameters.recommended_lambda_inv_ms, 42);
}

#[test]
fn test_idempotent_duplicate_snapshot_fetch() {
    let (_, auths) = setup_test_authorities();
    let epoch = 100;
    let prev_hash = [0x22u8; 32];

    let rankings = vec![AsnTransportRanking {
        asn: 13335,
        ranking: vec![ZdilTransportId::Quic, ZdilTransportId::Tls13],
    }];
    let (_, root, raw_snapshot) = make_valid_snapshot(epoch, rankings, 38);
    let consensus = make_signed_consensus(epoch, prev_hash, Some(root.clone()), &auths);

    let store = Arc::new(MultiTierMemoryStore::new_in_memory("relay-idempotent-node"));
    let synchronizer = KnowledgeStateSynchronizer::new(store.clone());

    // First synchronization -> Updated
    let first = synchronizer
        .synchronize_from_verified_consensus(&consensus, &raw_snapshot)
        .unwrap();
    assert_eq!(
        first,
        KnowledgeSyncOutcome::Updated {
            epoch,
            merkle_root: root.clone(),
        }
    );

    // Second synchronization with same snapshot -> Unchanged (idempotent)
    let second = synchronizer
        .synchronize_from_verified_consensus(&consensus, &raw_snapshot)
        .unwrap();
    assert_eq!(
        second,
        KnowledgeSyncOutcome::Unchanged {
            epoch,
            merkle_root: root.clone(),
        }
    );
}

// ── 2. Consensus & Signature Failure Tests ──────────────────────────────────

#[test]
fn test_missing_merkle_root_in_consensus() {
    let (_, auths) = setup_test_authorities();
    let epoch = 101;
    let prev_hash = [0x33u8; 32];

    let rankings = vec![AsnTransportRanking {
        asn: 13335,
        ranking: vec![ZdilTransportId::Tls13],
    }];
    let (_, _, raw_snapshot) = make_valid_snapshot(epoch, rankings, 40);

    // Consensus with None as merkle_knowledge_root
    let consensus = make_signed_consensus(epoch, prev_hash, None, &auths);
    let store = Arc::new(MultiTierMemoryStore::new_in_memory("node-missing-root"));
    let synchronizer = KnowledgeStateSynchronizer::new(store.clone());

    let err = synchronizer
        .synchronize_from_verified_consensus(&consensus, &raw_snapshot)
        .unwrap_err();
    assert_eq!(err, KnowledgeSyncError::MissingMerkleRootInConsensus);

    // Memory store remains on Tier 3 fallback
    assert_eq!(store.active_knowledge_state().epoch, 0);
}

#[test]
fn test_invalid_consensus_signature_rejected() {
    let (trusted, auths) = setup_test_authorities();
    let epoch = 102;
    let prev_hash = [0x44u8; 32];

    let rankings = vec![AsnTransportRanking {
        asn: 15169,
        ranking: vec![ZdilTransportId::Tls13],
    }];
    let (_, root, raw_snapshot) = make_valid_snapshot(epoch, rankings, 45);
    let mut consensus = make_signed_consensus(epoch, prev_hash, Some(root), &auths);

    // Tamper with consensus valid_until so signature verification fails
    consensus.valid_until = "2026-08-16T11:00:00Z".to_string();
    let raw_consensus = serde_json::to_vec(&consensus).unwrap();

    let store = Arc::new(MultiTierMemoryStore::new_in_memory(
        "node-bad-consensus-sig",
    ));
    let synchronizer = KnowledgeStateSynchronizer::new(store);

    let err = synchronizer
        .synchronize_from_raw_consensus_and_snapshot(
            &raw_consensus,
            &raw_snapshot,
            &trusted,
            0,
            None,
            1786953600, // now_unix within validity window
        )
        .unwrap_err();

    assert!(matches!(
        err,
        KnowledgeSyncError::ConsensusVerification(
            zero_protocol::dirauth::verify::ConsensusVerifyError::InsufficientThreshold { .. }
        )
    ));
}

// ── 3. Snapshot Tampering & Merkle Mismatch Tests ───────────────────────────

#[test]
fn test_tampered_merkle_root_in_snapshot_rejected() {
    let (_, auths) = setup_test_authorities();
    let epoch = 103;
    let prev_hash = [0x55u8; 32];

    let rankings = vec![AsnTransportRanking {
        asn: 13335,
        ranking: vec![ZdilTransportId::Tls13],
    }];
    let (mut state, root, _) = make_valid_snapshot(epoch, rankings, 40);

    // Consensus signed with legitimate root
    let consensus = make_signed_consensus(epoch, prev_hash, Some(root), &auths);

    // Tamper snapshot: change lambda parameter from 40 to 45 without updating consensus root
    state.poisson_parameters.recommended_lambda_inv_ms = 45;
    let tampered_raw = serde_json::to_vec(&state).unwrap();

    let store = Arc::new(MultiTierMemoryStore::new_in_memory(
        "node-tampered-snapshot",
    ));
    let synchronizer = KnowledgeStateSynchronizer::new(store.clone());

    let err = synchronizer
        .synchronize_from_verified_consensus(&consensus, &tampered_raw)
        .unwrap_err();

    assert!(matches!(err, KnowledgeSyncError::MerkleRootMismatch { .. }));

    // Active state must NOT be updated
    assert_eq!(store.active_knowledge_state().epoch, 0);
}

#[test]
fn test_tampered_transport_rankings_rejected() {
    let (_, auths) = setup_test_authorities();
    let epoch = 104;
    let prev_hash = [0x66u8; 32];

    let rankings = vec![AsnTransportRanking {
        asn: 13335,
        ranking: vec![ZdilTransportId::Tls13, ZdilTransportId::Quic],
    }];
    let (mut state, root, _) = make_valid_snapshot(epoch, rankings, 40);
    let consensus = make_signed_consensus(epoch, prev_hash, Some(root), &auths);

    // Attacker inverts transport preference
    state.transport_rankings[0].ranking.reverse();
    let tampered_raw = serde_json::to_vec(&state).unwrap();

    let store = Arc::new(MultiTierMemoryStore::new_in_memory(
        "node-tamper-transports",
    ));
    let synchronizer = KnowledgeStateSynchronizer::new(store.clone());

    let err = synchronizer
        .synchronize_from_verified_consensus(&consensus, &tampered_raw)
        .unwrap_err();

    assert!(matches!(err, KnowledgeSyncError::MerkleRootMismatch { .. }));
}

// ── 4. Epoch & Freshness Rollback Tests ──────────────────────────────────────

#[test]
fn test_stale_epoch_rollback_rejected() {
    let (_, auths) = setup_test_authorities();
    let store = Arc::new(MultiTierMemoryStore::new_in_memory("node-rollback-test"));
    let synchronizer = KnowledgeStateSynchronizer::new(store.clone());

    // 1. Install epoch 100
    let (state100, root100, raw100) = make_valid_snapshot(100, vec![], 40);
    let consensus100 = make_signed_consensus(100, [0u8; 32], Some(root100), &auths);
    synchronizer
        .synchronize_from_verified_consensus(&consensus100, &raw100)
        .unwrap();
    assert_eq!(store.active_knowledge_state().epoch, 100);

    // 2. Attempt to install older epoch 99 -> must reject
    let (_, root99, raw99) = make_valid_snapshot(99, vec![], 40);
    let consensus99 = make_signed_consensus(99, [0u8; 32], Some(root99), &auths);
    let err = synchronizer
        .synchronize_from_verified_consensus(&consensus99, &raw99)
        .unwrap_err();

    assert_eq!(
        err,
        KnowledgeSyncError::EpochRollback {
            snapshot_epoch: 99,
            active_epoch: 100,
        }
    );

    // Active epoch must remain 100
    assert_eq!(store.active_knowledge_state().epoch, 100);
}

#[test]
fn test_unwarranted_future_epoch_jump_rejected() {
    let (_, auths) = setup_test_authorities();
    let store = Arc::new(MultiTierMemoryStore::new_in_memory("node-jump-test"));
    let synchronizer = KnowledgeStateSynchronizer::new(store.clone());

    // 1. Install epoch 10
    let (_, root10, raw10) = make_valid_snapshot(10, vec![], 40);
    let consensus10 = make_signed_consensus(10, [0u8; 32], Some(root10), &auths);
    synchronizer
        .synchronize_from_verified_consensus(&consensus10, &raw10)
        .unwrap();

    // 2. Attempt to jump to epoch 100 (diff = 90 > MAX_PERIOD_JUMP = 24)
    let (_, root100, raw100) = make_valid_snapshot(100, vec![], 40);
    let consensus100 = make_signed_consensus(100, [0u8; 32], Some(root100), &auths);
    let err = synchronizer
        .synchronize_from_verified_consensus(&consensus100, &raw100)
        .unwrap_err();

    assert_eq!(
        err,
        KnowledgeSyncError::EpochJump {
            snapshot_epoch: 100,
            active_epoch: 10,
            max_jump: 24,
        }
    );
    assert_eq!(store.active_knowledge_state().epoch, 10);
}

// ── 5. Size Limit & Malformed Payload Tests ─────────────────────────────────

#[test]
fn test_maximum_size_limit_enforcement() {
    let (_, auths) = setup_test_authorities();
    let epoch = 105;
    let prev_hash = [0x77u8; 32];
    let (_, root, _) = make_valid_snapshot(epoch, vec![], 40);
    let consensus = make_signed_consensus(epoch, prev_hash, Some(root), &auths);

    let store = Arc::new(MultiTierMemoryStore::new_in_memory("node-oversized"));
    let synchronizer = KnowledgeStateSynchronizer::new(store);

    // Payload exceeding MAX_KNOWLEDGE_SNAPSHOT_BYTES (512 KiB)
    let oversized = vec![b' '; MAX_KNOWLEDGE_SNAPSHOT_BYTES + 10];
    let err = synchronizer
        .synchronize_from_verified_consensus(&consensus, &oversized)
        .unwrap_err();

    assert_eq!(
        err,
        KnowledgeSyncError::SnapshotTooLarge {
            size: MAX_KNOWLEDGE_SNAPSHOT_BYTES + 10,
            limit: MAX_KNOWLEDGE_SNAPSHOT_BYTES,
        }
    );
}

#[test]
fn test_malformed_json_snapshot_rejected() {
    let (_, auths) = setup_test_authorities();
    let epoch = 106;
    let prev_hash = [0x88u8; 32];
    let consensus = make_signed_consensus(epoch, prev_hash, Some("dummy-root".to_string()), &auths);

    let store = Arc::new(MultiTierMemoryStore::new_in_memory("node-malformed"));
    let synchronizer = KnowledgeStateSynchronizer::new(store);

    let malformed = b"{ not valid json ...";
    let err = synchronizer
        .synchronize_from_verified_consensus(&consensus, malformed)
        .unwrap_err();

    assert!(matches!(err, KnowledgeSyncError::SnapshotParse(_)));
}

// ── 6. Startup Integrity & Crash Recovery ───────────────────────────────────

#[test]
fn test_startup_integrity_verification_and_recovery() {
    let store = Arc::new(MultiTierMemoryStore::new_in_memory("node-startup-test"));

    // 1. Commit valid epoch 1
    let (state1, _, _) = make_valid_snapshot(1, vec![], 35);
    store.commit_consensus_state(state1).unwrap();

    // 2. Commit valid epoch 2
    let (state2, _, _) = make_valid_snapshot(2, vec![], 45);
    store.commit_consensus_state(state2).unwrap();

    let synchronizer = KnowledgeStateSynchronizer::new(store.clone());

    // Normal startup: active state is valid
    let active = synchronizer.verify_startup_integrity().unwrap();
    assert_eq!(active.epoch, 2);

    // Simulate disk/memory corruption of active state root in memory store
    {
        let mut snap = store.snapshot.write().unwrap();
        if let Some(st) = snap.epoch_history.get_mut(&2) {
            st.merkle_root = Some("corrupted_root_hash".to_string());
        }
    }

    // Startup integrity detects corruption and automatically rolls back to epoch 1
    let recovered = synchronizer.verify_startup_integrity().unwrap();
    assert_eq!(recovered.epoch, 1);
    assert_eq!(store.active_knowledge_state().epoch, 1);
}

// ── 7. Concurrency Safety ───────────────────────────────────────────────────

#[test]
fn test_concurrent_synchronization_thread_safety() {
    let (_, auths) = setup_test_authorities();
    let store = Arc::new(MultiTierMemoryStore::new_in_memory("node-concurrent-sync"));
    let synchronizer = Arc::new(KnowledgeStateSynchronizer::new(store.clone()));

    let mut handles = Vec::new();

    // Spawn 8 concurrent threads attempting to sync various epochs (10..15)
    for i in 0..8 {
        let syn = Arc::clone(&synchronizer);
        let auths_clone = auths.clone();

        handles.push(thread::spawn(move || {
            let epoch = 10 + (i % 4);
            let (_, root, raw) = make_valid_snapshot(epoch, vec![], 40);
            let consensus = make_signed_consensus(epoch, [i as u8; 32], Some(root), &auths_clone);
            let _ = syn.synchronize_from_verified_consensus(&consensus, &raw);
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    // Active state must be valid and intact (no half-committed or corrupted state)
    let final_state = store.active_knowledge_state();
    assert!(final_state.epoch >= 10);
    KnowledgeMerkleTree::verify_state_root(&final_state).expect("final state Merkle root valid");
}

// ── 8. Independent Verification Vector ──────────────────────────────────────

#[test]
fn test_independent_fetch_verification_vector() {
    // 1. Independently construct rankings and Poisson data
    let rankings = vec![
        AsnTransportRanking {
            asn: 13335,
            ranking: vec![ZdilTransportId::Tls13, ZdilTransportId::Quic],
        },
        AsnTransportRanking {
            asn: 15169,
            ranking: vec![ZdilTransportId::Quic, ZdilTransportId::RawUdp],
        },
    ];
    let poisson = ConsensusPoissonParams {
        recommended_lambda_inv_ms: 44,
    };

    // 2. Independently compute canonical Merkle root outside synchronizer module
    let leaf0_jcs = to_vec(&rankings).unwrap();
    let mut h0 = Blake2bVar::new(32).unwrap();
    h0.update(b"zero-zdil-merkle-leaf-0:");
    h0.update(&leaf0_jcs);
    let mut leaf0 = [0u8; 32];
    h0.finalize_variable(&mut leaf0).unwrap();

    let leaf1_jcs = to_vec(&poisson).unwrap();
    let mut h1 = Blake2bVar::new(32).unwrap();
    h1.update(b"zero-zdil-merkle-leaf-1:");
    h1.update(&leaf1_jcs);
    let mut leaf1 = [0u8; 32];
    h1.finalize_variable(&mut leaf1).unwrap();

    let mut h_root = Blake2bVar::new(32).unwrap();
    h_root.update(b"zero-zdil-merkle-root:");
    let mut combined = [0u8; 64];
    combined[..32].copy_from_slice(&leaf0);
    combined[32..].copy_from_slice(&leaf1);
    h_root.update(&combined);
    let mut root_bytes = [0u8; 32];
    h_root.finalize_variable(&mut root_bytes).unwrap();
    let independent_root_hex = hex::encode(root_bytes);

    // 3. Independently construct raw JSON snapshot
    let snapshot_state = MerkleKnowledgeState {
        protocol_version: "3.0.0".to_string(),
        epoch: 500,
        timestamp_bucket: 500 * 3600,
        transport_rankings: rankings,
        poisson_parameters: poisson,
        merkle_root: Some(independent_root_hex.clone()),
    };
    let raw_snapshot = serde_json::to_vec(&snapshot_state).unwrap();

    // 4. Independently verify snapshot using KnowledgeSnapshotVerifier
    let verified = KnowledgeSnapshotVerifier::verify_snapshot_raw(
        &raw_snapshot,
        &independent_root_hex,
        500,
        0, // bootstrap
    )
    .expect("independent verification must succeed");

    assert_eq!(verified.merkle_root, Some(independent_root_hex));
}
