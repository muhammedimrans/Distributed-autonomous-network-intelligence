//! Relay descriptor — architecture §3.2 (frozen schema).
//!
//! Additive-only module: does **not** touch `node_ads.rs` callers. Same pattern
//! as `onion_fwd.rs` / `wire_cell.rs`.
//!
//! Signing input: RFC 8785 JCS (`serde_json_canonicalizer::to_vec`) over the
//! descriptor **content** (every field except `signatures[]`), then
//! [`crate::crypto::dual_sign`]. Verifiers require **both** ML-DSA-65 and
//! Ed25519 (`dual_verify` AND-logic).
//!
//! `signatures[].key_id` is present for schema consistency with consensus §2.3,
//! even though a relay descriptor currently has exactly one identity — see
//! ADR 0004 (Option B); do not "simplify" it back to match §3.2's abbreviated
//! example literally.

use blake2::{
    digest::{Update, VariableOutput},
    Blake2bVar,
};
use serde::{Deserialize, Serialize};

use crate::crypto::{
    dual_sign, dual_verify, ml_dsa65_signing_key_from_seed, DualSignature, MLDSA65_SEED_LEN,
};

/// Algorithm name for ML-DSA-65 identity / signature entries.
pub const ALG_ML_DSA65: &str = "ml-dsa-65";
/// Algorithm name for Ed25519 identity / signature entries.
pub const ALG_ED25519: &str = "ed25519";

// ---------------------------------------------------------------------------
// Schema types — §3.2 field list
// ---------------------------------------------------------------------------

/// Algorithm-tagged public key (`identity[]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityKey {
    pub alg: String,
    /// Hex-encoded public key bytes.
    pub key: String,
}

/// Weekly-rotated onion keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnionKeys {
    /// 32 B X25519 public key, hex.
    pub x25519: String,
    /// 1184 B ML-KEM-768 encapsulation key, hex.
    pub ml_kem_768: String,
}

/// Transport endpoint advertisement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    pub transport: String,
    pub ip: String,
    pub port: u16,
    pub family: String,
}

/// Exit policy allow/deny lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitPolicy {
    pub allow: Vec<String>,
    pub deny: Vec<String>,
}

/// Advertised vs DirAuth-measured bandwidth.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bandwidth {
    pub advertised_mbps: u64,
    /// DirAuth-measured — never operator-claimed (§3.2).
    pub measured_mbps: u64,
}

/// Stake attestation blob (opaque strings at this layer).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stake {
    pub amount: String,
    pub locked_until: String,
    pub proof: String,
}

/// Algorithm-agile signature container entry.
///
/// Shape matches consensus §2.3 (`alg` + `key_id` + `sig`), not the abbreviated
/// §3.2 example. `key_id` = this descriptor's `fingerprint`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureEntry {
    pub alg: String,
    pub key_id: String,
    /// Hex-encoded signature bytes.
    pub sig: String,
}

/// Unsigned content — everything except `signatures[]`.
///
/// This is what RFC 8785 JCS is computed over before `dual_sign`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayDescriptorContent {
    pub fingerprint: String,
    pub roles: Vec<String>,
    pub identity: Vec<IdentityKey>,
    pub onion_keys: OnionKeys,
    pub endpoints: Vec<Endpoint>,
    pub capabilities: Vec<String>,
    pub exit_policy: ExitPolicy,
    pub bandwidth: Bandwidth,
    pub family: Vec<String>,
    pub contact: String,
    pub stake: Stake,
    pub version: String,
    pub published: String,
}

/// Full §3.2 relay descriptor including dual signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayDescriptor {
    pub fingerprint: String,
    pub roles: Vec<String>,
    pub identity: Vec<IdentityKey>,
    pub onion_keys: OnionKeys,
    pub endpoints: Vec<Endpoint>,
    pub capabilities: Vec<String>,
    pub exit_policy: ExitPolicy,
    pub bandwidth: Bandwidth,
    pub family: Vec<String>,
    pub contact: String,
    pub stake: Stake,
    pub version: String,
    pub published: String,
    pub signatures: Vec<SignatureEntry>,
}

// ---------------------------------------------------------------------------
// Fingerprint / canonical / sign / verify
// ---------------------------------------------------------------------------

/// Raw 32-byte BLAKE2b-256 digest underlying `fingerprint_from_ml_dsa65_pk`
/// — the same value, without the `"b2:"` + hex display encoding. ADR 0028
/// carries exactly this raw form on the wire (`EXTEND`'s
/// `next_hop_fingerprint`), so this is factored out rather than having the
/// wire path hex-decode the display string back into bytes.
pub fn fingerprint_digest_from_ml_dsa65_pk(ml_dsa65_pk: &[u8]) -> [u8; 32] {
    let mut h = Blake2bVar::new(32).expect("32 is a valid BLAKE2b output size");
    h.update(ml_dsa65_pk);
    let mut out = [0u8; 32];
    h.finalize_variable(&mut out).expect("output size matches");
    out
}

/// `fingerprint` = `b2:` ‖ lowercase hex(BLAKE2b-256(ml_dsa_65_pk)).
pub fn fingerprint_from_ml_dsa65_pk(ml_dsa65_pk: &[u8]) -> String {
    format!(
        "b2:{}",
        hex::encode(fingerprint_digest_from_ml_dsa65_pk(ml_dsa65_pk))
    )
}

impl RelayDescriptorContent {
    /// RFC 8785 JCS bytes of this content (signing input).
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, String> {
        serde_json_canonicalizer::to_vec(self).map_err(|e| format!("JCS canonicalize: {e}"))
    }
}

impl RelayDescriptor {
    /// View without signatures — the JCS signing input.
    pub fn content(&self) -> RelayDescriptorContent {
        RelayDescriptorContent {
            fingerprint: self.fingerprint.clone(),
            roles: self.roles.clone(),
            identity: self.identity.clone(),
            onion_keys: self.onion_keys.clone(),
            endpoints: self.endpoints.clone(),
            capabilities: self.capabilities.clone(),
            exit_policy: self.exit_policy.clone(),
            bandwidth: self.bandwidth.clone(),
            family: self.family.clone(),
            contact: self.contact.clone(),
            stake: self.stake.clone(),
            version: self.version.clone(),
            published: self.published.clone(),
        }
    }

    /// JCS over content (excludes `signatures[]`).
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, String> {
        self.content().canonical_bytes()
    }

    /// Serialize the full descriptor (including signatures) as JSON.
    pub fn to_json(&self) -> Result<String, String> {
        serde_json::to_string(self).map_err(|e| format!("serialize: {e}"))
    }

    /// Parse a full descriptor from JSON.
    pub fn from_json(s: &str) -> Result<Self, String> {
        serde_json::from_str(s).map_err(|e| format!("parse: {e}"))
    }

    /// Build identity + fingerprint from raw public keys, leaving signatures empty.
    #[allow(clippy::too_many_arguments)] // each param is a distinct descriptor field; restructuring into a param struct is out of scope for a lint-only pass
    pub fn from_parts(
        roles: Vec<String>,
        ml_dsa65_pk: &[u8],
        ed25519_pk: &[u8; 32],
        onion_keys: OnionKeys,
        endpoints: Vec<Endpoint>,
        capabilities: Vec<String>,
        exit_policy: ExitPolicy,
        bandwidth: Bandwidth,
        family: Vec<String>,
        contact: String,
        stake: Stake,
        version: String,
        published: String,
    ) -> Self {
        let fingerprint = fingerprint_from_ml_dsa65_pk(ml_dsa65_pk);
        Self {
            fingerprint,
            roles,
            identity: vec![
                IdentityKey {
                    alg: ALG_ML_DSA65.to_string(),
                    key: hex::encode(ml_dsa65_pk),
                },
                IdentityKey {
                    alg: ALG_ED25519.to_string(),
                    key: hex::encode(ed25519_pk),
                },
            ],
            onion_keys,
            endpoints,
            capabilities,
            exit_policy,
            bandwidth,
            family,
            contact,
            stake,
            version,
            published,
            signatures: Vec::new(),
        }
    }

    /// Canonicalise content → [`dual_sign`] → populate `signatures[]`
    /// (`key_id` = fingerprint for both entries).
    pub fn sign(
        &mut self,
        ml_dsa65_seed: &[u8; MLDSA65_SEED_LEN],
        ed25519_seed: &[u8; 32],
    ) -> Result<(), String> {
        // Ensure fingerprint matches the ml-dsa-65 identity key we will sign under.
        let ml_pk = self
            .identity
            .iter()
            .find(|k| k.alg == ALG_ML_DSA65)
            .ok_or_else(|| "missing ml-dsa-65 identity".to_string())?;
        let ml_pk_bytes = hex::decode(&ml_pk.key).map_err(|e| format!("ml-dsa-65 pk hex: {e}"))?;
        let expected_fp = fingerprint_from_ml_dsa65_pk(&ml_pk_bytes);
        if self.fingerprint != expected_fp {
            return Err(format!(
                "fingerprint mismatch: have {} expected {}",
                self.fingerprint, expected_fp
            ));
        }

        let canonical = self.canonical_bytes()?;
        let dual = dual_sign(ml_dsa65_seed, ed25519_seed, &canonical)
            .ok_or_else(|| "dual_sign failed".to_string())?;

        self.signatures = vec![
            SignatureEntry {
                alg: ALG_ML_DSA65.to_string(),
                key_id: self.fingerprint.clone(),
                sig: hex::encode(&dual.ml_dsa65),
            },
            SignatureEntry {
                alg: ALG_ED25519.to_string(),
                key_id: self.fingerprint.clone(),
                sig: hex::encode(dual.ed25519),
            },
        ];
        Ok(())
    }

    /// Verify both signatures over JCS(content). Fails if either family fails.
    pub fn verify(&self) -> bool {
        let ml_pk_hex = match self.identity.iter().find(|k| k.alg == ALG_ML_DSA65) {
            Some(k) => &k.key,
            None => return false,
        };
        let ed_pk_hex = match self.identity.iter().find(|k| k.alg == ALG_ED25519) {
            Some(k) => &k.key,
            None => return false,
        };
        let ml_sig_hex = match self.signatures.iter().find(|s| s.alg == ALG_ML_DSA65) {
            Some(s) => {
                if s.key_id != self.fingerprint {
                    return false;
                }
                &s.sig
            }
            None => return false,
        };
        let ed_sig_hex = match self.signatures.iter().find(|s| s.alg == ALG_ED25519) {
            Some(s) => {
                if s.key_id != self.fingerprint {
                    return false;
                }
                &s.sig
            }
            None => return false,
        };

        let Ok(ml_pk) = hex::decode(ml_pk_hex) else {
            return false;
        };
        let Ok(ed_pk_vec) = hex::decode(ed_pk_hex) else {
            return false;
        };
        let Ok(ed_pk): Result<[u8; 32], _> = ed_pk_vec.try_into() else {
            return false;
        };
        let Ok(ml_sig) = hex::decode(ml_sig_hex) else {
            return false;
        };
        let Ok(ed_sig_vec) = hex::decode(ed_sig_hex) else {
            return false;
        };
        let Ok(ed_sig): Result<[u8; 64], _> = ed_sig_vec.try_into() else {
            return false;
        };

        // Fingerprint must bind to the ML-DSA-65 identity key.
        if self.fingerprint != fingerprint_from_ml_dsa65_pk(&ml_pk) {
            return false;
        }

        let Ok(canonical) = self.canonical_bytes() else {
            return false;
        };
        let dual = DualSignature {
            ml_dsa65: ml_sig,
            ed25519: ed_sig,
        };
        dual_verify(&ml_pk, &ed_pk, &canonical, &dual)
    }
}

/// Convenience: derive verifying key bytes from an ML-DSA-65 seed.
pub fn ml_dsa65_pk_from_seed(seed: &[u8; MLDSA65_SEED_LEN]) -> Vec<u8> {
    use ml_dsa::Keypair;
    ml_dsa65_signing_key_from_seed(seed)
        .verifying_key()
        .encode()
        .as_slice()
        .to_vec()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ed25519_generate_keypair;
    use serde_json::Value;

    fn sample_unsigned(ml_pk: &[u8], ed_pk: &[u8; 32]) -> RelayDescriptor {
        RelayDescriptor::from_parts(
            vec!["mix".into(), "exit".into()],
            ml_pk,
            ed_pk,
            OnionKeys {
                x25519: hex::encode([0x11u8; 32]),
                ml_kem_768: hex::encode(vec![0x22u8; 1184]),
            },
            vec![Endpoint {
                transport: "raw-udp".into(),
                ip: "203.0.113.10".into(),
                port: 9001,
                family: "v4".into(),
            }],
            vec!["CAP_MIX".into(), "CAP_EXIT".into(), "CAP_PQ_V3".into()],
            ExitPolicy {
                allow: vec!["80".into(), "443".into()],
                deny: vec!["25".into()],
            },
            Bandwidth {
                advertised_mbps: 500,
                measured_mbps: 412,
            },
            vec![],
            "operator@example.org".into(),
            Stake {
                amount: "1000".into(),
                locked_until: "2027-01-01T00:00:00Z".into(),
                proof: hex::encode([0u8; 32]),
            },
            "3.0.0".into(),
            "2026-08-02T09:14:00Z".into(),
        )
    }

    #[test]
    fn serialize_parse_roundtrip() {
        let ml = crate::crypto::ml_dsa65_generate_keypair();
        let (ed_pk, ed_sk) = ed25519_generate_keypair();
        let mut d = sample_unsigned(&ml.verifying_key, &ed_pk);
        d.sign(&ml.seed, &ed_sk).expect("sign");
        let json = d.to_json().expect("to_json");
        let d2 = RelayDescriptor::from_json(&json).expect("from_json");
        assert_eq!(d, d2);
        assert!(d2.verify());
    }

    #[test]
    fn dual_verify_passes_on_valid_descriptor() {
        let ml = crate::crypto::ml_dsa65_generate_keypair();
        let (ed_pk, ed_sk) = ed25519_generate_keypair();
        let mut d = sample_unsigned(&ml.verifying_key, &ed_pk);
        d.sign(&ml.seed, &ed_sk).expect("sign");
        assert_eq!(d.signatures.len(), 2);
        assert_eq!(d.signatures[0].key_id, d.fingerprint);
        assert_eq!(d.signatures[1].key_id, d.fingerprint);
        assert!(d.verify(), "valid dual-signed descriptor must verify");
    }

    #[test]
    fn tampering_either_signature_alone_fails_verify() {
        use crate::crypto::{ed25519_verify, ml_dsa65_verify};

        let ml = crate::crypto::ml_dsa65_generate_keypair();
        let (ed_pk, ed_sk) = ed25519_generate_keypair();
        let mut d = sample_unsigned(&ml.verifying_key, &ed_pk);
        d.sign(&ml.seed, &ed_sk).expect("sign");
        assert!(d.verify());

        let canon = d.canonical_bytes().expect("jcs");
        let ml_sig_orig = hex::decode(
            &d.signatures
                .iter()
                .find(|s| s.alg == ALG_ML_DSA65)
                .unwrap()
                .sig,
        )
        .unwrap();
        let ed_sig_orig: [u8; 64] = hex::decode(
            &d.signatures
                .iter()
                .find(|s| s.alg == ALG_ED25519)
                .unwrap()
                .sig,
        )
        .unwrap()
        .try_into()
        .unwrap();

        // --- Tamper ML-DSA-65 only; leave Ed25519 bytes untouched. ---
        let mut bad_ml = d.clone();
        {
            let sig = &mut bad_ml
                .signatures
                .iter_mut()
                .find(|s| s.alg == ALG_ML_DSA65)
                .unwrap()
                .sig;
            let mut bytes = hex::decode(&*sig).unwrap();
            bytes[0] ^= 0x01;
            *sig = hex::encode(bytes);
        }
        // Untouched family must still verify alone (proves we did not
        // accidentally invalidate both — otherwise AND-fail is vacuous).
        let ed_untouched: [u8; 64] = hex::decode(
            &bad_ml
                .signatures
                .iter()
                .find(|s| s.alg == ALG_ED25519)
                .unwrap()
                .sig,
        )
        .unwrap()
        .try_into()
        .unwrap();
        assert_eq!(ed_untouched, ed_sig_orig, "ed25519 bytes must be unchanged");
        assert!(
            ed25519_verify(&ed_pk, &canon, &ed_untouched),
            "ed25519 alone must still verify after ml-dsa-only tamper"
        );
        let ml_tampered = hex::decode(
            &bad_ml
                .signatures
                .iter()
                .find(|s| s.alg == ALG_ML_DSA65)
                .unwrap()
                .sig,
        )
        .unwrap();
        assert_ne!(ml_tampered, ml_sig_orig);
        assert!(
            !ml_dsa65_verify(&ml.verifying_key, &canon, &ml_tampered),
            "tampered ml-dsa-65 alone must fail its own verify"
        );
        assert!(
            !bad_ml.verify(),
            "tampering ml-dsa-65 alone must fail dual_verify at descriptor level"
        );

        // --- Tamper Ed25519 only; leave ML-DSA-65 bytes untouched. ---
        let mut bad_ed = d.clone();
        {
            let sig = &mut bad_ed
                .signatures
                .iter_mut()
                .find(|s| s.alg == ALG_ED25519)
                .unwrap()
                .sig;
            let mut bytes = hex::decode(&*sig).unwrap();
            bytes[0] ^= 0x01;
            *sig = hex::encode(bytes);
        }
        let ml_untouched = hex::decode(
            &bad_ed
                .signatures
                .iter()
                .find(|s| s.alg == ALG_ML_DSA65)
                .unwrap()
                .sig,
        )
        .unwrap();
        assert_eq!(
            ml_untouched, ml_sig_orig,
            "ml-dsa-65 bytes must be unchanged"
        );
        assert!(
            ml_dsa65_verify(&ml.verifying_key, &canon, &ml_untouched),
            "ml-dsa-65 alone must still verify after ed25519-only tamper"
        );
        let ed_tampered: [u8; 64] = hex::decode(
            &bad_ed
                .signatures
                .iter()
                .find(|s| s.alg == ALG_ED25519)
                .unwrap()
                .sig,
        )
        .unwrap()
        .try_into()
        .unwrap();
        assert_ne!(ed_tampered, ed_sig_orig);
        assert!(
            !ed25519_verify(&ed_pk, &canon, &ed_tampered),
            "tampered ed25519 alone must fail its own verify"
        );
        assert!(
            !bad_ed.verify(),
            "tampering ed25519 alone must fail dual_verify at descriptor level"
        );
    }

    #[test]
    fn vector_file_jcs_and_dual_verify() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/spec/vectors/descriptor_relay.json"
        );
        let raw =
            std::fs::read_to_string(path).unwrap_or_else(|e| panic!("cannot read {}: {}", path, e));
        let v: Value = serde_json::from_str(&raw).expect("vector json");

        let unsigned: RelayDescriptorContent =
            serde_json::from_value(v["unsigned"].clone()).expect("unsigned");
        let expected_canon = hex::decode(v["expected_canonical_hex"].as_str().unwrap()).unwrap();
        let got_canon = unsigned.canonical_bytes().expect("jcs");
        assert_eq!(
            got_canon, expected_canon,
            "Rust JCS must match independently computed expected_canonical_hex"
        );

        let mut desc = RelayDescriptor {
            fingerprint: unsigned.fingerprint.clone(),
            roles: unsigned.roles.clone(),
            identity: unsigned.identity.clone(),
            onion_keys: unsigned.onion_keys.clone(),
            endpoints: unsigned.endpoints.clone(),
            capabilities: unsigned.capabilities.clone(),
            exit_policy: unsigned.exit_policy.clone(),
            bandwidth: unsigned.bandwidth.clone(),
            family: unsigned.family.clone(),
            contact: unsigned.contact.clone(),
            stake: unsigned.stake.clone(),
            version: unsigned.version.clone(),
            published: unsigned.published.clone(),
            signatures: serde_json::from_value(v["signatures"].clone()).expect("sigs"),
        };
        assert!(
            desc.verify(),
            "vector dual signatures must verify over JCS(content)"
        );

        // Negative: flip ed25519 sig in the loaded vector descriptor.
        let sig = &mut desc
            .signatures
            .iter_mut()
            .find(|s| s.alg == ALG_ED25519)
            .unwrap()
            .sig;
        let mut b = hex::decode(&*sig).unwrap();
        b[1] ^= 0xff;
        *sig = hex::encode(b);
        assert!(!desc.verify());
    }
}
