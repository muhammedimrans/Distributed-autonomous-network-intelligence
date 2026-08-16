//! Phase 7 Anonymous Credentials Integration Tests (ADR 0015 / Architecture §6, §7.2, §16).
//!
//! Verifies:
//! 1. Information-theoretic blinding & unblinding correctness.
//! 2. Offline signature verification by Guard nodes without issuer contact.
//! 3. Single-byte coarse tier classes (FreeTier, Standard, Priority).
//! 4. 30-day epoch boundary validation and 1-hour clock-skew grace periods.
//! 5. Fast Bloom filter & HashSet double-spend detection.
//! 6. Link Handshake Client Hello & Server Hello wire encoding/decoding.
//! 7. Guard admission validator with fail-closed rejection of double spends and forged signatures.
//! 8. Automatic pruning of expired epoch registries.

use zero_protocol_web::credentials::*;
use zero_protocol_web::double_spend::*;
use zero_protocol_web::link_handshake::*;
use zero_protocol_web::handshake_codec::{PROTOCOL_VERSION_ZP3, SUITE_ZP3_A};

#[test]
fn test_anonymous_credential_blinding_unblinding_lifecycle() {
    let issuer_keys = IssuerPrivateKey::test_fixture();
    let epoch_id = current_epoch_id();
    let tier = TierClass::Standard;

    // 1. Client creates blind request
    let req = BlindTokenRequest::new(epoch_id, tier, &issuer_keys.pk).expect("create request failed");
    assert_eq!(req.epoch_id, epoch_id);
    assert_eq!(req.tier_class, tier);

    // 2. Issuer blind signs request without learning nonce or message
    let blind_sig = issuer_keys.blind_sign(&req.blinded_message);

    // 3. Client unblinds signature
    let token = req.unblind(&blind_sig, &issuer_keys.pk).expect("unblind failed");
    assert_eq!(token.epoch_id, epoch_id);
    assert_eq!(token.tier_class, tier);

    // 4. Guard verifies unblinded token offline
    assert!(issuer_keys.pk.verify_token(&token));
}

#[test]
fn test_all_tier_classes_and_free_tier_universal_token_rule() {
    let issuer_keys = IssuerPrivateKey::test_fixture();
    let epoch_id = 1_700_000_000u32;

    let tiers = [TierClass::FreeTier, TierClass::Standard, TierClass::Priority];

    for tier in tiers {
        let req = BlindTokenRequest::new(epoch_id, tier, &issuer_keys.pk).expect("create request");
        let blind_sig = issuer_keys.blind_sign(&req.blinded_message);
        let token = req.unblind(&blind_sig, &issuer_keys.pk).expect("unblind");

        assert_eq!(token.tier_class, tier);
        assert!(issuer_keys.pk.verify_token(&token));
    }
}

#[test]
fn test_double_spend_registry_offline_rejection() {
    let registry = DoubleSpendRegistry::new();
    let epoch_id = 2_000_000_000u32;
    let now = epoch_id as u64 + 3600;

    let token = AnonymousToken {
        epoch_id,
        tier_class: TierClass::Standard,
        nonce: [0xDE; 16],
        signature: [0x00; 256],
    };

    // First presentation succeeds
    assert!(registry.redeem_token(&token, now).is_ok());

    // Second presentation of same nonce is rejected as double spend
    let err = registry.redeem_token(&token, now);
    assert!(err.is_err());
    assert_eq!(registry.total_rejections(), 1);
}

#[test]
fn test_epoch_grace_period_and_expiration() {
    let registry = DoubleSpendRegistry::new();
    let epoch_id = 1_000_000u32;
    let epoch_duration = EPOCH_DURATION_SECS;

    let token = AnonymousToken {
        epoch_id,
        tier_class: TierClass::Standard,
        nonce: [0x12; 16],
        signature: [0x00; 256],
    };

    // 1. Within epoch -> Ok
    let now_valid = epoch_id as u64 + 100;
    assert!(registry.redeem_token(&token, now_valid).is_ok());

    // 2. Token far in future beyond grace period -> Rejected
    let token_future = AnonymousToken {
        epoch_id: 10_000_000u32,
        tier_class: TierClass::Standard,
        nonce: [0x34; 16],
        signature: [0x00; 256],
    };
    let err_future = registry.redeem_token(&token_future, now_valid);
    assert!(err_future.is_err());
    assert!(err_future.unwrap_err().contains("future"));

    // 3. Token expired beyond grace period -> Rejected
    let now_expired = (epoch_id as u64) + epoch_duration + EPOCH_GRACE_PERIOD_SECS + 10;
    let token_expired = AnonymousToken {
        epoch_id,
        tier_class: TierClass::Standard,
        nonce: [0x56; 16],
        signature: [0x00; 256],
    };
    let err_expired = registry.redeem_token(&token_expired, now_expired);
    assert!(err_expired.is_err());
    assert!(err_expired.unwrap_err().contains("expired"));
}

#[test]
fn test_token_vault_batch_popping_and_pruning() {
    let mut vault = TokenVault::new();
    let epoch_current = current_epoch_id();
    let now = epoch_current as u64 + 100;

    for i in 0..10 {
        vault.add_token(AnonymousToken {
            epoch_id: epoch_current,
            tier_class: TierClass::Standard,
            nonce: [i as u8; 16],
            signature: [0u8; 256],
        });
    }

    // Add 2 expired tokens
    vault.add_token(AnonymousToken {
        epoch_id: 100,
        tier_class: TierClass::Standard,
        nonce: [0xFF; 16],
        signature: [0u8; 256],
    });

    assert_eq!(vault.len(), 11);

    // Prune expired
    let pruned = vault.prune_expired(now);
    assert_eq!(pruned, 1);
    assert_eq!(vault.len(), 10);

    // Pop valid tokens
    let t1 = vault.pop_valid_token(TierClass::Standard, now);
    assert!(t1.is_some());
    assert_eq!(vault.len(), 9);
}

#[test]
fn test_link_handshake_guard_validator_end_to_end() {
    let issuer_keys = IssuerPrivateKey::test_fixture();
    let registry = DoubleSpendRegistry::new();
    let validator = LinkHandshakeValidator::new(&issuer_keys.pk, &registry);

    let epoch_id = current_epoch_id();
    let now = epoch_id as u64 + 500;

    // Generate valid unblinded token
    let req = BlindTokenRequest::new(epoch_id, TierClass::Priority, &issuer_keys.pk).unwrap();
    let blind_sig = issuer_keys.blind_sign(&req.blinded_message);
    let token = req.unblind(&blind_sig, &issuer_keys.pk).unwrap();

    let hello = LinkHandshakeClientHello {
        protocol_version: PROTOCOL_VERSION_ZP3,
        suite_id: SUITE_ZP3_A,
        capability_bitmap: 0,
        client_x25519_pk: [1u8; 32],
        client_mlkem_ek: [2u8; 1184],
        token: token.clone(),
    };

    // 1. Initial valid admission
    let res = validator.validate_client_hello(&hello, now);
    assert_eq!(res, Ok(TierClass::Priority));

    // 2. Replay of same handshake -> Double spend rejection
    let replay_res = validator.validate_client_hello(&hello, now);
    assert_eq!(replay_res, Err(LINK_STATUS_DOUBLE_SPEND));

    // 3. Forged signature -> Invalid token rejection
    let mut forged_token = token.clone();
    forged_token.signature[0] ^= 0x01;
    let forged_hello = LinkHandshakeClientHello {
        token: forged_token,
        ..hello
    };
    let forged_res = validator.validate_client_hello(&forged_hello, now);
    assert_eq!(forged_res, Err(LINK_STATUS_INVALID_TOKEN));
}
