# Post-Quantum Cryptography

## What It Is

Zero Protocol V3 uses hybrid classical + post-quantum (PQ) cryptography throughout its handshake and identity layer, rather than either alone. Every relay/client identity carries **both** an ML-DSA-65 (FIPS 204) and an Ed25519 signing key (dual-signature scheme), and every V3 handshake combines **both** an X25519 ECDH exchange and an ML-KEM-768 (FIPS 203) key encapsulation.

## Why Zero Protocol Uses It

A "harvest now, decrypt later" adversary can record today's classical-only-encrypted traffic and break it once a cryptographically relevant quantum computer exists. An anonymity network's traffic is exactly the kind of data an adversary would want to retroactively deanonymize. Using ML-KEM-768 for key exchange means recorded ciphertext can't be broken purely by breaking X25519 later; using ML-DSA-65 for signatures means recorded consensus documents/descriptors/handshakes can't be forged purely by breaking Ed25519 later.

## Why It Matters for Privacy

Without PQ crypto, everything protecting *who talked to whom* today (session keys derived from X25519 alone) is legible retroactively the moment ECDLP falls to a quantum algorithm — an observer who stored ciphertext now, decrypts it later, unwinding the entire circuit. Hybrid construction means an adversary must break **both** the classical and the PQ primitive to recover the session, not just one.

## Advantages

- **Hybrid, not PQ-only**: if either the fairly-new ML-KEM/ML-DSA implementations *or* the well-studied X25519/Ed25519 have an undiscovered flaw, the other still holds the line — CLAUDE.md's crypto invariants and the codebase's dual-sign convention both reflect this "belt and suspenders" design.
- **No single point of cryptographic failure** in identity: CLAUDE.md's rule "Never authenticate with an encryption key, or encrypt with an identity key" is upheld — signing keys (Ed25519 + ML-DSA-65) are structurally separate from key-exchange keys (X25519 + ML-KEM-768).

## Where It Is Used

Every role that has a long-term identity: Client, Guard, Mix, Exit (identity generated at `zero node install`, see `02-node-installation-and-identity.md`), and dev/test Admin DA / Trust Anchor identities (see `AUTHORITY_AND_CONSENSUS.md`).

## When It Is Used

- **At install time**: all four keypairs are generated once (`node_install::generate_identity`).
- **At every V3 handshake**: fresh ephemeral X25519 *and* ML-KEM-768 keypairs are generated per handshake attempt (`handshake_engine::client_initiate`); the relay's long-term X25519/ML-KEM-768 static keys are used server-side.
- **At every signature verification**: consensus documents, relay descriptors, and release manifests are checked with dual ML-DSA-65 + Ed25519 verification (AND logic — both must pass).

## Cryptography

| Primitive | Standard | Crate | Purpose | Example |
|---|---|---|---|---|
| ML-KEM-768 | FIPS 203 | `ml-kem = "=0.3.0-pre"` | PQ half of the handshake key exchange | `crypto.rs:22-29` (`pq_generate_keypair`), `:34-43` (`pq_encapsulate`), `:84-93` (`pq_decapsulate`) |
| ML-DSA-65 | FIPS 204 | `ml-dsa = "0.1.1"` (zeroize feature) | PQ half of identity/dual-signing | `crypto.rs:150-165` (`ml_dsa65_generate_keypair`), `:185-204` (`ml_dsa65_verify`) |
| X25519 | RFC 7748 | `x25519-dalek = "2"` (static_secrets) | Classical half of the handshake key exchange | `crypto.rs:331-353`, `handshake_engine.rs:223-245` |
| Ed25519 | RFC 8032 | `ed25519-dalek = "2"` | Classical half of identity/dual-signing | `crypto.rs:208-238`, `identity.rs:8` |
| HKDF-Extract/Expand (HMAC-SHA-512) | RFC 5869 | `hmac`, `sha2` | Handshake key schedule (MS → 9 session keys) | `kdf.rs:12-19,38-67` |
| BLAKE2b (256/512/128/var) | — | `blake2 = "0.10"` | Transcript hash, NodeID, confirmation MAC, hybrid circuit-key KDF | `transcript.rs:1-64`, `identity.rs:16-26` |
| XChaCha20-Poly1305 | — | `chacha20poly1305 = "0.11"` | Transport cell AEAD, onion exit layer, key-at-rest AEAD | `crypto.rs:381-411`, `key_protect.rs:48-72` |
| Adiantum (XChaCha12 + AES-256) | — | `adiantum = "0.2.0"` + `aes = "0.9.2"` | Onion forward-layer wide-block cipher | `onion_fwd.rs:1-9,125-141` |
| Argon2id | — | `argon2 = "0.5"` | Passphrase-based key-at-rest wrapping | `key_protect.rs:32-41` |

Constant-time comparison (`subtle::ConstantTimeEq`) is used throughout for authentication tags and MACs (`crypto.rs:1,70-81`; `handshake_engine.rs:287`).

## Security Properties

- **Post-quantum key exchange confidentiality**: `dh1`/`dh2` (X25519) are combined with `ss_pq` (ML-KEM-768 decapsulation) into one 96-byte IKM (`handshake_engine.rs:422-426`) — both must be broken to recover session keys.
- **Post-quantum signature unforgeability**: relay/authority signatures require both ML-DSA-65 and Ed25519 to verify (`crypto.rs:293-313`, `dual_sign`/`dual_verify`).
- **Low-order-point rejection**: all-zero X25519 DH outputs are explicitly rejected (`handshake_engine.rs:399-420`), proven by test `test_relay_rejects_low_order_point`.

## Failure Behavior

Any handshake or signature failure — mismatched auth tag, invalid signature, malformed key — fails closed: teardown plus zeroization, no distinguishable error response (see `04-v3-handshake-protocol.md` for the full downgrade-resistance discussion). There is no fallback to classical-only crypto if PQ primitives fail; per `spec/handshake.md`, "There is no partial success, no fallback suite, no downgrade path."

## Performance / Cost Considerations

ML-KEM-768 and ML-DSA-65 keys/signatures/ciphertexts are substantially larger than their classical counterparts (this repo does not document exact byte counts as performance numbers; sizes are validated structurally via `MLDSA65_PK_LEN`/`MLDSA65_SIG_LEN` constants used in test assertions, e.g. `node_install.rs` tests). No numerical latency/CPU benchmarks are present in the repository — none are claimed here.

## Configuration

No runtime toggle exists to disable PQ crypto; it is compiled in unconditionally as part of the V3 handshake and identity generation. `ADR 0002` gates the Adiantum dependency specifically on independently verifying it reproduces published test vectors (`spec/vectors/adiantum_reference.json`) before any code depends on it.

## Production Status

**Production implemented.** This is not a prototype or feature-gated path — every V3 handshake and every identity uses hybrid PQ crypto unconditionally.

## Tests and Validation

- `handshake_engine.rs:505-630` `test_relay_process_create_against_vectors` — reproduces `spec/vectors/handshake_full.json` and `session_keys.json` byte-for-byte.
- `crypto.rs:1167-1197` — ML-DSA-65 keygen checked against NIST ACVP known-answer test case 26 (`spec/vectors/ml_dsa65_keygen_acvp_tc26.json`).
- `key_protect.rs` `ml_dsa65_seed_zeroize_on_drop_clears_memory` — confirms signing-key memory is actually cleared on drop.
- `handshake_engine.rs:716` `test_relay_rejects_low_order_point` — adversarial X25519 input is rejected, not silently accepted.

## Source Code

`src/crypto.rs`, `src/kdf.rs`, `src/pq_kdf.rs`, `src/key_protect.rs`, `src/identity.rs`, `src/handshake_engine.rs`, `src/transcript.rs`.

## Related ADRs / Documentation

- `document/decisions/0001-network-id-domain-separation.md`
- `document/decisions/0002-adiantum-crate-provenance.md`
- `spec/handshake.md`
- CLAUDE.md — "Cryptographic invariants" section.

## Known Limitations / Gaps

- Adiantum's provenance is explicitly flagged by ADR 0002 as the weakest-provenance dependency in the stack (single-maintainer crate, ~13-month history, no stated third-party audit at ADR time), gated on vector verification rather than a full audit.
- `ml-kem = "=0.3.0-pre"` is a pre-release crate version, pinned exactly (along with `kem = "=0.3.0-pre.0"`) to avoid an incompatible transitive resolve — this pinning is itself evidence the PQ KEM dependency is not yet on a stable release line.
