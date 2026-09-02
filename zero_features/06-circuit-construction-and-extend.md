# Circuit Construction and EXTEND/EXTENDED

## What It Is

The mechanism by which a client builds a multi-hop path through the network. Wire types `Extend = 0x02` / `Extended = 0x82` exist in the registry, and `onion_fwd.rs`/`onion_bwd.rs` have the onion-layering primitives to carry an EXTEND handshake through already-established hops. ADR 0028 defines how the extending relay learns which physical node to dial next: a 32-byte `next_hop_fingerprint` field carried inside the EXTEND payload, resolved only against the extending relay's own locally verified consensus.

**Important accuracy note**: as of ADR 0028, relay-mediated EXTEND/EXTENDED *dispatch* — an intermediate relay actually forwarding a handshake to the next hop on the client's behalf — is **not implemented**. The wire mechanism (`next_hop_fingerprint`) exists so a future implementation has an unambiguous format, but the current circuit builder (`daemon.rs::build_one_circuit_v3`) directly UDP-dials every hop's real address from the client's own socket and sends `CREATE` to each one individually, never `EXTEND`.

## Why Zero Protocol Uses It

Relay-mediated extension is the entire point of onion routing's hop-isolation property: hop 2 should learn about hop 3 only from hop 1 relaying an already-onion-encrypted EXTEND, never directly from the client. Without it, every hop the client "extends" to is actually contacted directly by the client, and every hop learns the client's real IP address.

## Why It Matters for Privacy

This is the single most consequential gap this documentation set surfaces. ADR 0028 §3-4 states plainly: because `daemon.rs` dials every hop directly, "every hop sees the client's real IP" — violating the stated threat model that only the Guard (hop 1) should ever see the client's IP. The problem this creates is exactly what Guard/Mix/Exit role separation exists to prevent (see `NODE_ROLES.md` and `PRIVACY_ARCHITECTURE.md`).

## Advantages (of the designed, not-yet-dispatched mechanism)

- No new wire message type or cell-geometry change — ADR 0028 reuses EXTEND's existing 39 bytes of padding, splitting it into `next_hop_fingerprint` (32B, a BLAKE2b-256 digest of the next hop's ML-DSA-65 identity key) plus 7 bytes reserved.
- The extending relay resolves the fingerprint only against its own locally verified consensus (`RemoteNode`/`NodeList`) — never trusting a wire-supplied address — consistent with CLAUDE.md's relay-key-handling invariant.

## Where It Is Used

Client (initiates every hop's handshake today, directly); intended design: every intermediate relay (Guard, Mix) would relay the handshake toward the next hop.

## When It Is Used

At circuit-build time, once per hop after the first (the first hop, the Guard, is always dialed directly by the client — that's structurally unavoidable and not itself a privacy gap).

## Protocol Flow (as designed, ADR 0028 — not yet dispatched)

```
Client
  |
  | CREATE (direct dial)
  v
Guard (hop 1)
  |
  | [inside onion layer to Guard] EXTEND{next_hop_fingerprint = hash(Mix1 identity)}
  |   Guard resolves fingerprint against its OWN verified consensus, dials Mix1
  v
Mix-1 (hop 2)                       <- relay-mediated; Mix-1 never learns client's real IP
  |
  | [inside onion layers to Guard+Mix1] EXTEND{next_hop_fingerprint = hash(Exit identity)}
  v
Exit (hop 3)                        <- relay-mediated; Exit never learns client's real IP
```

## Protocol Flow (as actually implemented today)

```
Client --- CREATE (direct dial) ---> Guard
Client --- CREATE (direct dial) ---> Mix-1     <- client's real IP visible to Mix-1
Client --- CREATE (direct dial) ---> Exit      <- client's real IP visible to Exit
```

`V3RelaySession.downstream`/`downstream_cid`/`downstream_k_hdr` fields (`circuit.rs:31-33`) exist for exactly the relay-mediated design but are, per ADR 0028 §16, "always initialized `None` at `CREATE` time and never written anywhere else... need a writer — currently only initialized `None`."

## Traffic Lifecycle

Control-plane, circuit-establishment traffic. Happens once per hop at circuit build (or rebuild) time, strictly before any application data traverses that hop.

## Cryptography

Each EXTEND is layered under every already-established hop's Adiantum forward key via `onion_fwd::build_client_extend_payload` (reusing the same onion-peeling primitives as data cells — no new crypto). EXTENDED responses are layered back via `onion_bwd::build_extended_return_cell`, deliberately without an end-to-end AEAD or a bwd XOR layer under the originating hop's key (the client doesn't have that key yet at that point in the build).

## Security Properties

- **Designed** hop-isolation (each relay learns only its immediate neighbor) — not currently realized in the live traffic path.
- **Consensus-sourced next-hop resolution** — the wire format never lets a relay dial an address it wasn't told by its own verified consensus, once dispatch is implemented.

## Failure Behavior

Not yet applicable to dispatch (unimplemented); the `EXTEND`/`EXTENDED` *layering* primitives themselves fail closed on a malformed/tampered cell, consistent with the rest of the onion-layer stack (see `07-onion-routing-and-layered-encryption.md`).

## Performance / Cost Considerations

No numerical data present; the direct-dial-every-hop implementation currently has one additional UDP round trip client-side per hop, rather than one relayed round trip per hop through the existing circuit.

## Configuration

None specific to this feature; `require_v3` (see `04-v3-handshake-protocol.md`) governs whether V3 path selection is required at all, independent of whether EXTEND is relay-mediated.

## Production Status

**Designed (ADR 0028, Accepted), wire format specified, layering primitives implemented and tested — dispatch not implemented.** This should not be described as a completed feature; it is a known, explicitly documented gap.

## Tests and Validation

- `onion_bwd.rs:809-888` `test_extend_extended_layering_roundtrip` — a full 3-established-hop EXTEND→EXTENDED layering round trip (proves the *layering* mechanism works; does not exercise relay-mediated dispatch, since that code doesn't exist).

## Source Code

- `src/onion_fwd.rs` (`build_client_extend_payload`), `src/onion_bwd.rs` (`build_extended_return_cell`, `client_peel_extended_cell`), `src/circuit.rs` (`V3RelaySession.downstream*` fields), `src/daemon.rs` (`build_one_circuit_v3`, the actual direct-dial implementation).

## Related ADRs / Documentation

`document/decisions/0028-extend-next-hop-identity.md` — the authoritative source for this feature's current status; read it directly before making any claim about EXTEND/EXTENDED beyond what's summarized here.

## Known Limitations / Gaps

**This is the most significant open gap found in this documentation pass.** Relay-mediated EXTEND/EXTENDED dispatch is not implemented; every hop of a circuit is dialed directly by the client today, meaning every hop currently sees the client's real IP address, not just the Guard. ADR 0028 §18 explicitly scopes "implementing EXTEND/EXTENDED dispatch, relay-mediated forwarding, or the daemon.rs direct-dial replacement" as future work, out of that ADR's own scope. Any claim that Zero Protocol V3 provides Guard-only IP visibility should be read against this gap — see `PRIVACY_ARCHITECTURE.md` and `SECURITY_MODEL.md` for how this is scoped there.
