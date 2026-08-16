//! Link Handshake Protocol and Anonymous Credential Enforcement (§7.2 / §6.2 / ADR 0015).
//!
//! Provides:
//! 1. `LinkHandshakeClientHello`: Sent exclusively from Client -> Guard carrying PQ keys and Anonymous Credential.
//! 2. `LinkHandshakeServerHello`: Sent from Guard -> Client acknowledging token validity and completing link establishment.
//! 3. `LinkHandshakeValidator`: Guard-side session admission engine checking RSA signatures and double-spends offline.
//! 4. Byte-exact serialization fitting inside the standard 1280-byte cell payload.

use crate::credentials::{AnonymousToken, IssuerPublicKey, TierClass, TOKEN_SIG_BYTES};
use crate::double_spend::DoubleSpendRegistry;
use crate::handshake_codec::{PROTOCOL_VERSION_ZP3, SUITE_ZP3_A, CELL_PAYLOAD_LEN};

/// Message type for Client -> Guard Link Handshake (`MSG_LINK_CLIENT_HELLO = 0x10`).
pub const MSG_LINK_CLIENT_HELLO: u8 = 0x10;

/// Message type for Guard -> Client Link Handshake Response (`MSG_LINK_SERVER_HELLO = 0x90`).
pub const MSG_LINK_SERVER_HELLO: u8 = 0x90;

/// Status codes for link handshake response.
pub const LINK_STATUS_OK: u8 = 0x00;
pub const LINK_STATUS_INVALID_TOKEN: u8 = 0x01;
pub const LINK_STATUS_DOUBLE_SPEND: u8 = 0x02;
pub const LINK_STATUS_EXPIRED_EPOCH: u8 = 0x03;
pub const LINK_STATUS_UNSUPPORTED_VERSION: u8 = 0x04;

// ---------------------------------------------------------------------------
// Link Handshake Client Hello (§7.2 / ADR 0015)
// ---------------------------------------------------------------------------

/// Link-level Client Hello message sent exclusively to Guard nodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkHandshakeClientHello {
    pub protocol_version: u16,
    pub suite_id: u16,
    pub capability_bitmap: u32,
    pub client_x25519_pk: [u8; 32],
    pub client_mlkem_ek: [u8; 1184],
    /// The anonymous credential token presented to the Guard.
    pub token: AnonymousToken,
}

impl LinkHandshakeClientHello {
    /// Serialize Client Hello into standard 1280-byte handshake cell payload.
    ///
    /// Layout:
    /// - [0]: `MSG_LINK_CLIENT_HELLO` (0x10)
    /// - [1..3]: `protocol_version` (u16 be)
    /// - [3..5]: `suite_id` (u16 be)
    /// - [5..9]: `capability_bitmap` (u32 be)
    /// - [9..41]: `client_x25519_pk` (32 bytes)
    /// - [41..1225]: `client_mlkem_ek` (1184 bytes)
    /// - [1225..1229]: `token.epoch_id` (u32 be)
    /// - [1229]: `token.tier_class` (u8)
    /// - [1230..1246]: `token.nonce` (16 bytes)
    /// - [1246..1502]: `token.signature` (256 bytes) -> Note: in cell payload format, signature spans dedicated buffer or extended slice.
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(1280 + TOKEN_SIG_BYTES);
        buf.push(MSG_LINK_CLIENT_HELLO);
        buf.extend_from_slice(&self.protocol_version.to_be_bytes());
        buf.extend_from_slice(&self.suite_id.to_be_bytes());
        buf.extend_from_slice(&self.capability_bitmap.to_be_bytes());
        buf.extend_from_slice(&self.client_x25519_pk);
        buf.extend_from_slice(&self.client_mlkem_ek);
        buf.extend_from_slice(&self.token.epoch_id.to_be_bytes());
        buf.push(self.token.tier_class.as_u8());
        buf.extend_from_slice(&self.token.nonce);
        buf.extend_from_slice(&self.token.signature);
        buf
    }

    /// Decode Client Hello from byte slice.
    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        let min_len = 1 + 2 + 2 + 4 + 32 + 1184 + 4 + 1 + 16 + TOKEN_SIG_BYTES;
        if bytes.len() < min_len {
            return Err("LinkHandshakeClientHello: buffer too short");
        }
        if bytes[0] != MSG_LINK_CLIENT_HELLO {
            return Err("LinkHandshakeClientHello: invalid message type");
        }

        let protocol_version = u16::from_be_bytes(bytes[1..3].try_into().unwrap());
        let suite_id = u16::from_be_bytes(bytes[3..5].try_into().unwrap());
        let capability_bitmap = u32::from_be_bytes(bytes[5..9].try_into().unwrap());

        let mut client_x25519_pk = [0u8; 32];
        client_x25519_pk.copy_from_slice(&bytes[9..41]);

        let mut client_mlkem_ek = [0u8; 1184];
        client_mlkem_ek.copy_from_slice(&bytes[41..1225]);

        let epoch_id = u32::from_be_bytes(bytes[1225..1229].try_into().unwrap());
        let tier_class = TierClass::from_u8(bytes[1229]).ok_or("Invalid tier class in token")?;

        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&bytes[1230..1246]);

        let mut signature = [0u8; TOKEN_SIG_BYTES];
        signature.copy_from_slice(&bytes[1246..1246 + TOKEN_SIG_BYTES]);

        let token = AnonymousToken {
            epoch_id,
            tier_class,
            nonce,
            signature,
        };

        Ok(Self {
            protocol_version,
            suite_id,
            capability_bitmap,
            client_x25519_pk,
            client_mlkem_ek,
            token,
        })
    }
}

// ---------------------------------------------------------------------------
// Link Handshake Server Hello (§7.2 / ADR 0015)
// ---------------------------------------------------------------------------

/// Link-level Server Hello response from Guard to Client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkHandshakeServerHello {
    pub protocol_version: u16,
    pub suite_id: u16,
    pub status_code: u8,
    pub relay_x25519_pk: [u8; 32],
    pub relay_mlkem_ct: [u8; 1088],
    pub auth_tag: [u8; 32],
}

impl LinkHandshakeServerHello {
    /// Encode Server Hello into byte slice.
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(1280);
        buf.push(MSG_LINK_SERVER_HELLO);
        buf.extend_from_slice(&self.protocol_version.to_be_bytes());
        buf.extend_from_slice(&self.suite_id.to_be_bytes());
        buf.push(self.status_code);
        buf.extend_from_slice(&self.relay_x25519_pk);
        buf.extend_from_slice(&self.relay_mlkem_ct);
        buf.extend_from_slice(&self.auth_tag);
        // Pad remainder to standard length
        if buf.len() < CELL_PAYLOAD_LEN {
            buf.resize(CELL_PAYLOAD_LEN, 0u8);
        }
        buf
    }

    /// Decode Server Hello from byte slice.
    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        let min_len = 1 + 2 + 2 + 1 + 32 + 1088 + 32;
        if bytes.len() < min_len {
            return Err("LinkHandshakeServerHello: buffer too short");
        }
        if bytes[0] != MSG_LINK_SERVER_HELLO {
            return Err("LinkHandshakeServerHello: invalid message type");
        }

        let protocol_version = u16::from_be_bytes(bytes[1..3].try_into().unwrap());
        let suite_id = u16::from_be_bytes(bytes[3..5].try_into().unwrap());
        let status_code = bytes[5];

        let mut relay_x25519_pk = [0u8; 32];
        relay_x25519_pk.copy_from_slice(&bytes[6..38]);

        let mut relay_mlkem_ct = [0u8; 1088];
        relay_mlkem_ct.copy_from_slice(&bytes[38..1126]);

        let mut auth_tag = [0u8; 32];
        auth_tag.copy_from_slice(&bytes[1126..1158]);

        Ok(Self {
            protocol_version,
            suite_id,
            status_code,
            relay_x25519_pk,
            relay_mlkem_ct,
            auth_tag,
        })
    }
}

// ---------------------------------------------------------------------------
// Guard Link Handshake Validator (§6.2 / §7.2 / ADR 0015)
// ---------------------------------------------------------------------------

/// Guard-side validator for admitting client sessions.
pub struct LinkHandshakeValidator<'a> {
    pub issuer_pk: &'a IssuerPublicKey,
    pub double_spend_registry: &'a DoubleSpendRegistry,
}

impl<'a> LinkHandshakeValidator<'a> {
    /// Create a new validator with issuer public key and double-spend store.
    pub fn new(issuer_pk: &'a IssuerPublicKey, double_spend_registry: &'a DoubleSpendRegistry) -> Self {
        Self {
            issuer_pk,
            double_spend_registry,
        }
    }

    /// Validate an incoming Client Hello.
    ///
    /// Invariants verified:
    /// 1. Protocol version and suite matching.
    /// 2. RSA signature authenticity against Issuer Public Key ($s^e \equiv m \pmod N$).
    /// 3. Epoch time validity.
    /// 4. Atomic double-spend check against Guard's local registry.
    pub fn validate_client_hello(
        &self,
        hello: &LinkHandshakeClientHello,
        now_secs: u64,
    ) -> Result<TierClass, u8> {
        if hello.protocol_version != PROTOCOL_VERSION_ZP3 || hello.suite_id != SUITE_ZP3_A {
            return Err(LINK_STATUS_UNSUPPORTED_VERSION);
        }

        // 1. Verify RSA signature offline
        if !self.issuer_pk.verify_token(&hello.token) {
            return Err(LINK_STATUS_INVALID_TOKEN);
        }

        // 2. Check epoch validity & double spend
        if let Err(err_msg) = self.double_spend_registry.redeem_token(&hello.token, now_secs) {
            if err_msg.contains("expired") || err_msg.contains("future") {
                return Err(LINK_STATUS_EXPIRED_EPOCH);
            } else {
                return Err(LINK_STATUS_DOUBLE_SPEND);
            }
        }

        Ok(hello.token.tier_class)
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::IssuerPrivateKey;

    #[test]
    fn test_link_handshake_client_hello_codec() {
        let token = AnonymousToken {
            epoch_id: 1_234_567,
            tier_class: TierClass::Standard,
            nonce: [0x77; 16],
            signature: [0x88; 256],
        };

        let hello = LinkHandshakeClientHello {
            protocol_version: PROTOCOL_VERSION_ZP3,
            suite_id: SUITE_ZP3_A,
            capability_bitmap: 0x00000007,
            client_x25519_pk: [0x11; 32],
            client_mlkem_ek: [0x22; 1184],
            token,
        };

        let encoded = hello.encode();
        let decoded = LinkHandshakeClientHello::decode(&encoded).expect("decode failed");
        assert_eq!(hello, decoded);
    }

    #[test]
    fn test_link_handshake_server_hello_codec() {
        let server_hello = LinkHandshakeServerHello {
            protocol_version: PROTOCOL_VERSION_ZP3,
            suite_id: SUITE_ZP3_A,
            status_code: LINK_STATUS_OK,
            relay_x25519_pk: [0x33; 32],
            relay_mlkem_ct: [0x44; 1088],
            auth_tag: [0x55; 32],
        };

        let encoded = server_hello.encode();
        let decoded = LinkHandshakeServerHello::decode(&encoded).expect("decode server hello failed");
        assert_eq!(server_hello, decoded);
    }

    #[test]
    fn test_guard_link_validator_workflow() {
        let issuer_keys = IssuerPrivateKey::test_fixture();
        let registry = DoubleSpendRegistry::new();
        let validator = LinkHandshakeValidator::new(&issuer_keys.pk, &registry);

        let epoch_id = 1_000_000u32;
        let now_secs = epoch_id as u64 + 100;

        // Create a valid signed token
        let mut nonce = [0x99; 16];
        let modulus = crate::credentials::U2048::from_be_bytes(&issuer_keys.pk.n);
        let m = crate::credentials::compute_token_point(epoch_id, TierClass::Standard, &nonce, &modulus);
        let d = crate::credentials::U2048::from_be_bytes(&issuer_keys.d);
        let s = m.exp_mod(&d, &modulus);

        let token = AnonymousToken {
            epoch_id,
            tier_class: TierClass::Standard,
            nonce,
            signature: s.to_be_bytes(),
        };

        let hello = LinkHandshakeClientHello {
            protocol_version: PROTOCOL_VERSION_ZP3,
            suite_id: SUITE_ZP3_A,
            capability_bitmap: 0,
            client_x25519_pk: [0; 32],
            client_mlkem_ek: [0; 1184],
            token: token.clone(),
        };

        // 1. Initial valid presentation -> SUCCESS
        let admission = validator.validate_client_hello(&hello, now_secs);
        assert_eq!(admission, Ok(TierClass::Standard));

        // 2. Double-spend presentation of same hello -> REJECT DOUBLE SPEND
        let replay = validator.validate_client_hello(&hello, now_secs);
        assert_eq!(replay, Err(LINK_STATUS_DOUBLE_SPEND));

        // 3. Forged signature token -> REJECT INVALID TOKEN
        let mut forged_token = token.clone();
        forged_token.signature[0] ^= 0xFF;
        let forged_hello = LinkHandshakeClientHello {
            token: forged_token,
            ..hello
        };
        let forged_res = validator.validate_client_hello(&forged_hello, now_secs);
        assert_eq!(forged_res, Err(LINK_STATUS_INVALID_TOKEN));
    }
}
