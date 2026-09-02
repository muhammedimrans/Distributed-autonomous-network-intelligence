# Onion Routing and Layered Encryption

## What It Is

The per-hop encryption/decryption ("peeling") of application data cells as they traverse a circuit, implemented separately for the forward direction (`src/onion_fwd.rs`, Client→Exit) and the backward direction (`src/onion_bwd.rs`, Exit→Client). Each hop between client and Exit removes exactly one layer of encryption using a key it derived during its own V3 handshake with the client.

## Why Zero Protocol Uses It

This is the core onion-routing property: no single relay (other than the Exit) can see the plaintext, and no single relay can see both the client's identity and the destination — each hop knows only its immediate predecessor and successor on the circuit.

## Why It Matters for Privacy

Without per-hop layered encryption, any relay on the path could read the payload, collapsing the anonymity set to nothing (any observing relay = full deanonymization). Layering means a relay must be *specifically* the intended hop, with the specific key from its own handshake, to remove its layer — and even then, it only ever sees the still-encrypted layers meant for hops further down the path.

## Advantages

- Different cipher choices for forward vs. backward direction, each matched to that direction's threat model (see Cryptography below) — not a one-size-fits-all AEAD applied identically both ways.
- The Exit's own end-to-end AEAD (`e2e` key) on the backward path is the actual integrity boundary for return traffic, independent of whether intermediate hops' malleable layers are tampered with — tampering is caught at the client, not silently propagated as corrupted data.

## Where It Is Used

Every relay hop between Client and Exit (Guard, Mix, Exit) peels/applies exactly one layer in each direction.

## When It Is Used

Per data cell, continuously, for the entire lifetime of a circuit — this is the data-plane counterpart to the once-per-hop V3 handshake.

## Protocol Flow

```
Forward (Client -> Exit), Adiantum, one layer per hop:

Client encrypts (Exit layer first, then Mix layer, then Guard layer - "onion" order)
  |
  v
Guard   -- peel_forward_layer(fwd key) -->  now has Mix+Exit layers only
  |
  v
Mix-1   -- peel_forward_layer(fwd key) -->  now has Exit layer only
  |
  v
Exit    -- peel_forward_layer(fwd key) -->  plaintext; recover_exit_payload() + verify_payload()


Backward (Exit -> Client), ChaCha20 XOR per hop + XChaCha20-Poly1305 AEAD at the Exit boundary:

Exit    -- exit_seal(e2e key, AEAD) -->  sealed payload
  |
  v
Mix-1   -- apply_relay_backward_layer(bwd key, malleable XOR) -->
  |
  v
Guard   -- apply_relay_backward_layer(bwd key, malleable XOR) -->
  |
  v
Client  -- peels every hop's ChaCha20 layer, THEN opens the e2e AEAD -->  plaintext
```

## Traffic Lifecycle

Data-plane. Runs on every application-data cell in both directions, for the circuit's entire lifetime, after circuit build (handshake) completes and before teardown.

## Cryptography

- **Forward**: Adiantum (`Cipher<XChaCha12, Aes256>`, 32-byte key = the hop's `V3SessionKeys.fwd`), a wide-block cipher — chosen so that a single bit flip anywhere in a peeled layer scrambles the entire block (avoiding the malleability a stream cipher alone would have). Tweak = `direction ‖ hop_index ‖ epoch ‖ sequence` (12 bytes).
- **Backward, intermediate hops**: ChaCha20 stream XOR keyed by `V3SessionKeys.bwd` — explicitly **malleable by design** (module doc: "Intermediate return layers are malleable by design; the exit AEAD is the integrity boundary").
- **Backward, Exit boundary**: XChaCha20-Poly1305 AEAD keyed by `V3SessionKeys.e2e` (`exit_seal`) — this is where return-traffic integrity is actually enforced.
- Number of layers = number of hops in the circuit (client encrypts from the Exit's layer inward to the Guard's layer); a 4-hop round trip (Guard/Mix1/Mix2/Exit) is exercised by test.
- `V3RelaySession` (per-hop state, `circuit.rs:26-66`) holds: `keys` (this hop's `V3SessionKeys`), `hop_index`, `cid`, `upstream`/`downstream` addresses, three separate replay windows (see `09-replay-protection.md`), and `bwd_sequence` (a monotonic counter shared by every TCP/UDP flow on the circuit, whose reuse would create a nonce-reuse hazard in the backward ChaCha20 keystream).

## Security Properties

- **Confidentiality per hop**: only the intended hop can remove its layer.
- **Hop isolation**: an intermediate hop cannot recover the Exit's payload (proven by test — `recover_exit_payload(...).is_err()` for intermediate hops).
- **Return-path integrity at the trust boundary that matters**: intermediate backward layers are malleable, but the Exit-sealed AEAD is what the client actually trusts for integrity.
- **Redundancy/format check at the Exit**: a 16-byte redundancy header (`inner_len`, `flags`, `segment_id`, an 8-byte BLAKE2b MAC "check" value) lets the Exit detect malformed inner payloads before forwarding them onward.

## Failure Behavior

- A tampered ciphertext at any forward layer produces garbage on peel (caught downstream by the Exit's redundancy check, or simply fails to parse as an IP packet — dropped, no error surfaced upstream).
- A tampered backward AEAD ciphertext fails to open at the client (`exit_open_rejects_tampered_ciphertext` test) — dropped, no plaintext ever produced from tampered data.
- No onion-layer failure produces a distinguishable error response back toward an observer.

## Performance / Cost Considerations

One cipher operation per hop per cell per direction (Adiantum forward, ChaCha20 backward, plus one AEAD open/seal at the client/Exit boundary). No numerical throughput/latency data is present in the repository.

## Configuration

None — cipher choice per direction is fixed by protocol design, not configurable.

## Production Status

**Production implemented.**

## Tests and Validation

- `onion_fwd.rs:700` `forward_builder_and_multihop_peeling_roundtrip` — 4-hop (Guard/Mix1/Mix2/Exit) round trip.
- `onion_fwd.rs:481` `different_tweaks_produce_different_ciphertexts` — confirms tweak-dependent ciphertext (no key/nonce reuse across direction/hop/epoch/sequence).
- `onion_fwd.rs:503` `vector_regression` — checked against `spec/vectors/adiantum_onion_fwd.json`.
- `onion_bwd.rs:561` `three_hop_backward_roundtrip_matches_vector` (checked against `spec/vectors/onion_bwd.json`), `:671` `test_four_hop_backward_roundtrip`, `:722` `test_four_hop_backward_negative_tampered_payload`, `:638` `exit_open_rejects_tampered_ciphertext`.
- **Note**: no test in the codebase implements CLAUDE.md's stated proof ("capture two consecutive links of one circuit; payload bytes MUST differ in >99% of positions") as a literal cross-link byte-comparison. The closest existing coverage is indirect (hop-isolation and tweak-uniqueness tests above); this specific proof does not exist as a named test and should not be cited as passing.

## Source Code

`src/onion_fwd.rs`, `src/onion_bwd.rs`, `src/circuit.rs` (`V3RelaySession`).

## Related ADRs / Documentation

`spec/wire.md` §9 (onion layering, referenced throughout `onion_fwd.rs`/`onion_bwd.rs` comments), CLAUDE.md's "Test that proves the protocol works" section.

## Known Limitations / Gaps

- The CLAUDE.md-mandated ">99% of positions differ across two consecutive links" test does not exist as a named test in the repository, despite CLAUDE.md stating this is the proof that onion routing is implemented. The underlying cryptographic properties (unique tweak per hop/direction/epoch/sequence, hop-isolation) are tested, but not via this exact methodology.
