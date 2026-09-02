# The V3 Handshake Protocol

## What It Is

The per-hop authenticated key exchange that establishes a `V3SessionKeys` bundle (9 distinct symmetric keys) between a client (or extending relay) and one hop of a circuit. It is an ntor-style handshake extended with a hybrid PQ KEM and a transcript-binding hash, implemented in `src/handshake_engine.rs` (the cryptographic core) and `src/handshake_runtime.rs` (the UDP wire-transport wrapper).

## Why Zero Protocol Uses It

Every hop needs its own independent, authenticated session key set — reusing one circuit-wide key across hops would let any single compromised relay decrypt traffic meant for other hops, and would break the "each hop only knows its immediate neighbors" property onion routing depends on. The handshake is what turns "I have this relay's long-term public key from the consensus" into "I now share a fresh, authenticated symmetric key with exactly that relay."

## Why It Matters for Privacy

The handshake is the boundary that prevents a passive network observer, or a relay that isn't the intended hop, from deriving the session keys used to encrypt cell payloads. Its **transcript binding** (`TH`) additionally prevents a specific active attack: an adversary who can influence which network (`network_id`) or which relay's static keys are used in the transcript cannot cause the client and relay to derive matching keys unless they actually agree on those parameters — a mismatch fails the handshake outright rather than silently producing keys under attacker-influenced parameters.

## Advantages

- Implicit authentication (ntor-style: no explicit signature inside `CREATED`) keeps the message small while still binding the session to the relay's long-term keys via the DH outputs.
- One shared, well-tested key-derivation function produces all 9 downstream keys from one master secret, so a bug in per-key derivation logic can't create a key the transcript doesn't cover.
- Downgrade resistance is structural, not a runtime check that could be bypassed: the wire types for a lesser protocol simply don't exist as valid alternatives in this handshake's message set.

## Where It Is Used

Client (initiates), every relay hop (Guard/Mix/Exit — processes an incoming `CREATE`, whichever hop it is).

## When It Is Used

Once per hop, at circuit-build time, before any application or B′ payment traffic can flow through that hop.

```
Client                                          Relay (hop N)
  |                                                  |
  | client_initiate(): fresh X25519 + ML-KEM-768     |
  |   keypairs, build CreatePayload                  |
  |------------------- CREATE (0x01) --------------->|
  |                                                   | relay_process_create():
  |                                                   |   fresh X25519 keypair
  |                                                   |   encapsulate against client's ML-KEM ek
  |                                                   |   dh1 = relay_eph_sk × client_pk
  |                                                   |   dh2 = relay_static_sk × client_pk
  |                                                   |   (reject all-zero / low-order outputs)
  |                                                   |   IKM = dh1‖dh2‖ss_pq
  |                                                   |   TH  = compute_th(...)
  |                                                   |   MS  = HKDF-Extract(salt=TH, IKM)
  |                                                   |   derive auth_tag + 9 V3SessionKeys
  |<------------------ CREATED (0x81) ----------------|
  | client_complete():                                |
  |   verify version/suite/caps echoed correctly      |
  |   recompute dh1, dh2                              |
  |   decapsulate ss_pq from relay_mlkem_ct            |
  |   recompute TH using relay_fingerprint/            |
  |     relay_static_x25519_pk/relay_static_mlkem_ek/  |
  |     consensus_hash — ALL SUPPLIED BY THE CALLER,   |
  |     NEVER PARSED FROM THE CREATED MESSAGE          |
  |   recompute MS, auth_tag; ct_eq compare            |
  |   -> AuthTagMismatch on any difference             |
```

## Traffic Lifecycle

This is control-plane, circuit-establishment traffic — it precedes and gates all application data traffic on that hop. It happens once per hop per circuit build (and again on circuit rebuild), not per cell.

## Protocol Flow

See the ASCII diagram above; also see `06-circuit-construction-and-extend.md` for how this handshake is repeated hop-by-hop to build a full multi-hop circuit, and `TRAFFIC_LIFECYCLE.md` for where it sits in the end-to-end flow.

## Cryptography

- **Message types**: `MSG_CREATE=0x01`, `MSG_EXTEND=0x02`, `MSG_RETRY=0x08`, `MSG_CREATED=0x81`, `MSG_EXTENDED=0x82` (`handshake_codec.rs:3-7`).
- **Key exchange**: X25519 (`dh1` = ephemeral×ephemeral, `dh2` = ephemeral×static) + ML-KEM-768 encapsulation against the *client's* ephemeral ML-KEM key (not the relay's static one) — see `03-post-quantum-cryptography.md`.
- **Transcript hash** `TH` (`transcript.rs:30-65`, `compute_th`): `BLAKE2b-256("zero/v3.0/transcript" ‖ network_id ‖ protocol_version ‖ suite_id ‖ caps_requested ‖ caps_granted ‖ hop_index ‖ relay_fingerprint ‖ relay_static_x25519_pk ‖ relay_static_mlkem_ek ‖ client_x25519_pk ‖ relay_x25519_pk ‖ client_mlkem_ek ‖ relay_mlkem_ct ‖ consensus_hash)`.
- **Master secret**: `MS = HKDF-Extract(salt=TH, IKM=dh1‖dh2‖ss_pq)`.
- **Key schedule labels** (`kdf.rs:108-116`, `INFO(label) = "zero/v3.0/" ‖ label ‖ 0x00 ‖ hop_index ‖ epoch ‖ TH`): `auth`, `fwd`, `bwd`, `hdr`, `replay`, `keepalive`, `e2e`, `pad`, `loop`, `ratchet` — nine retained in `V3SessionKeys` plus the non-retained `auth_tag`.
- **`V3SessionKeys`** fields and purposes: `fwd` (Adiantum forward-direction key), `bwd` (ChaCha20 backward-direction key), `hdr` (routing-header MAC key), `replay` (replay-window keying), `keepalive`, `e2e` (XChaCha20-Poly1305, exit hop only), `pad` (padding generation), `loop` (loop-cell authentication), `ratchet` (input to the next epoch's MS on rekey).

## Security Properties

- **Confidentiality and forward-secrecy-per-handshake**: fresh ephemeral X25519/ML-KEM-768 keypairs every handshake attempt.
- **Implicit mutual authentication**: derived only if both sides hold the correct static/ephemeral secrets.
- **Transcript binding / anti-cross-network replay**: ADR 0001 — `network_id` is bound into `TH`, so a mainnet handshake message replayed against a testnet relay (or vice versa) fails `auth_tag` verification.
- **No silent downgrade**: see Failure Behavior below.
- **Post-quantum resistance**: see `03-post-quantum-cryptography.md`.

## Failure Behavior

**Fails closed, unconditionally.** `HandshakeError`'s doc comment (`handshake_engine.rs:26-52`): "Per spec §9.7: all variants produce identical caller behaviour — tear down the circuit, zeroize partial key material, emit no distinguishable response." `handshake_runtime.rs:199-206`: "Any failure ... returns an `Err(V3HandshakeError)` and NEVER performs an automatic downgrade to V2." Relay-side, a failed `relay_handle_v3_create` results in silent discard — no response cell is sent (`node_loop.rs:1910-1914`, tagged "fail-closed, emit no response, do not downgrade"). `spec/handshake.md:214`: "There is no partial success, no fallback suite, no downgrade path."

The **`require_v3` policy** (`daemon.rs:551`) goes further at the path-selection layer: when set, circuit rebuild exclusively uses `directory::select_path_require_v3` and "never falls back to hardcoded seed nodes... and never accepts a capability-ineligible path" (`daemon.rs:750-774`) — on failure it skips the rebuild cycle entirely rather than downgrading.

## Performance / Cost Considerations

One handshake per hop per circuit (and per rebuild); no numerical latency data is present in the repository.

## Configuration

No runtime flag weakens or bypasses the handshake. `require_v3` (daemon config) controls whether a circuit *build* may fall back to a non-V3 path selection strategy — it does not affect the handshake's own crypto.

## Production Status

**Production implemented.**

## Tests and Validation

- `handshake_runtime.rs:610-679` `test_v3_handshake_transcript_mismatch_fails` — mismatched `consensus_hash` fails `AuthTagMismatch`, directly proving transcript binding.
- `handshake_engine.rs:816` `test_client_rejects_bad_auth_tag` — corrupted `auth_tag` fails closed.
- `handshake_engine.rs:716` `test_relay_rejects_low_order_point` — adversarial X25519 input rejected.
- `handshake_engine.rs:759` `test_client_relay_round_trip` — both sides derive identical 9 session keys.
- `handshake_runtime.rs:538,574` — malformed cell version/packet type on CREATE rejected, not silently reinterpreted.
- `handshake_engine.rs:505` `test_relay_process_create_against_vectors` — full CREATE→CREATED computation matches `spec/vectors/handshake_full.json`/`session_keys.json` byte-for-byte.

## Source Code

`src/handshake_engine.rs`, `src/handshake_runtime.rs`, `src/handshake_codec.rs`, `src/transcript.rs`, `src/kdf.rs`.

## Related ADRs / Documentation

- `spec/handshake.md` — full normative spec.
- `document/decisions/0001-network-id-domain-separation.md`.
- CLAUDE.md — "Relay key handling" and "Never downgrade silently" rules.

## Known Limitations / Gaps

- The handshake itself is single-hop (`CREATE`/`CREATED`); building a full multi-hop circuit requires repeating it hop-by-hop via `EXTEND`/`EXTENDED`, and — as documented in `06-circuit-construction-and-extend.md` — relay-mediated `EXTEND` dispatch is not yet implemented, so today's circuit builder dials every hop directly from the client rather than relaying the handshake through intermediate hops.
