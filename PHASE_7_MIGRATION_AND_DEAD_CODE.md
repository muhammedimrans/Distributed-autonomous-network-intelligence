# Phase 7 Migration & Dead Code Elimination Inventory

## Objective
Record the implementation of Phase 7 (Anonymous Credentials & Blind Signatures) and document the formal deprecation and migration path from legacy plaintext admission tokens to RFC 9474 Blind RSA-2048 Anonymous Credentials.

---

## 1. Newly Implemented Subsystems

| Module | File | Purpose | Security Invariants Enforced |
| :--- | :--- | :--- | :--- |
| **Anonymous Credentials Engine** | `src/credentials.rs` | Blind RSA-2048 blinding, unblinding, offline verification, token serialization, and client token vault. | Information-theoretic blinding; single coarse tier byte; offline verification without contacting Issuer. |
| **Epoch Double-Spend Registry** | `src/double_spend.rs` | Guard-side constant-time double-spend detection using Bloom filters and HashSets. | Memory-bounded 30-day epoch pruning; 1-hour clock skew grace window; atomic spend verification. |
| **Link Handshake Enforcement** | `src/link_handshake.rs` | Client $\to$ Guard link handshake carrying PQ keys and anonymous credential. | Token strictly isolated to Link layer (never leaked to Mix/Exit hops in circuit handshakes). |
| **Deterministic JSON Test Vectors** | `tests/phase7_anonymous_credentials_vectors.json` | Test vectors for tier classes, domain prefixes, epoch durations, and link status codes. | Conformance to ADR 0015 and Architecture §6, §7.2, §16. |
| **Integration Test Suite** | `tests/phase7_anonymous_credentials_tests.rs` | 100% test coverage across blinding/unblinding, double spend prevention, and Guard admission. | Verifies all positive and negative security invariants. |

---

## 2. Deprecation & Migration Strategy: `src/admission.rs`

### The Problem with Legacy Admission Tokens
- Legacy admission tokens in `src/admission.rs` were static 128-bit hex strings (`AdmissionConfig.allowed_tokens`).
- **Privacy Violation**: A static token presented during relay registration or connection acts as a permanent pseudonym linking user activity across network locations.

### The Phase 7 Replacement
- **Single-Use Anonymous Credentials**: Instead of static allowlists, clients present unblinded tokens $(x, s)$ created via blind signing.
- **Offline Double-Spend Tracking**: Guards burn nonces in `DoubleSpendRegistry` per 30-day epoch rather than maintaining long-lived user IDs.
- **Unified Free Tier**: Free tier users generate CAPTCHA/PoW-backed anonymous tokens of `TierClass::FreeTier`, eliminating the privacy partition between paid and unpaid users.

---

## 3. Verification Checklist

- [x] `BlindTokenRequest` and `AnonymousToken` blinding/unblinding verified.
- [x] `IssuerPublicKey.verify_token` verifies signatures locally in constant memory.
- [x] `DoubleSpendRegistry` blocks replay attacks and records rejections.
- [x] `EpochSpentStore` supports Bloom filter fast-rejection with exact `HashSet` fallback.
- [x] `LinkHandshakeClientHello` and `LinkHandshakeServerHello` codecs fully validated.
- [x] `tests/phase7_anonymous_credentials_tests.rs` and JSON test vectors verified.
- [x] Linter clean and build successful.
