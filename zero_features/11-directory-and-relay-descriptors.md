# Directory and Relay Descriptors

## What It Is

The mechanism by which a client learns which relays exist and what their capabilities/keys are: relay-authored **descriptors** (`src/descriptor.rs`), a **`DirectoryClient`** that fetches and verifies a signed consensus document (`src/directory.rs`), and the intake/publication pipeline that turns submitted descriptors into that consensus document (`src/dirauth/`, `src/relay_publish.rs`).

## Why Zero Protocol Uses It

A client cannot pick a Guard/Mix/Exit path without knowing which relays exist, their addresses, and — critically — their long-term public keys. Per CLAUDE.md's relay-key-handling invariant, those keys must come from a verified consensus, never from the peer being connected to; the directory system is what makes that consensus exist and be verifiable.

## Why It Matters for Privacy

If a client trusted a relay's self-asserted key at connection time (trust-on-first-use), an active network attacker positioned between the client and a relay could substitute their own key and man-in-the-middle the entire circuit. Sourcing keys only from a separately-fetched, dual-signed consensus document closes that attack — an attacker would need to compromise the consensus itself (a much higher bar; see `AUTHORITY_AND_CONSENSUS.md`), not just a single network path.

## Advantages

- Descriptors require **dual** ML-DSA-65 + Ed25519 signatures (AND logic) — forging one requires breaking both algorithms.
- Fingerprints derive from `BLAKE2b-256(ml_dsa65_pk)` — a self-certifying identity, not an authority-assigned one.
- Explicit `key_id` on each signature (ADR 0004) removes ambiguity about which of a relay's possibly-multiple keys signed a given descriptor.

## Where It Is Used

Relay (authors and signs its own descriptor at install time and on update), Client (fetches, verifies, and consumes the consensus document containing relay listings).

## When It Is Used

Descriptor authorship: at install time and whenever a relay's capabilities change. Consensus fetch: at client startup and periodically thereafter, before any circuit can be built.

## Traffic Lifecycle

Control-plane, out-of-band from any specific circuit — this happens before circuit construction, not per-cell.

## Relay Descriptor Fields

(`descriptor.rs:117-133`): `fingerprint`, `roles`, `identity[]` (alg+key, ML-DSA-65 + Ed25519), `onion_keys{x25519, ml_kem_768}` (the ML-KEM-768 field is a 1184-byte encapsulation key), `endpoints[]`, `capabilities[]`, `exit_policy{allow,deny}`, `bandwidth{advertised_mbps, measured_mbps}` (explicitly "DirAuth-measured — never operator-claimed"), `family[]`, `contact`, `stake{amount,locked_until,proof}`, `version`, `published`, `signatures[]`.

`fingerprint = "b2:" + hex(BLAKE2b-256(ml_dsa65_pk))`. Signing: JCS (RFC 8785 canonical JSON) of the content excluding `signatures[]`, then `dual_sign` (both ML-DSA-65 and Ed25519 required); `signatures[].key_id = fingerprint` per ADR 0004's Option B. `relay_publish::build_self_descriptor` fails closed (returns an error, e.g. `MissingMlKem768`/`MissingMlDsa65`) rather than publish a descriptor with placeholder keys.

## Protocol Flow

```
zero node install
   |
   v
relay_publish::build_self_descriptor() -> descriptor.json (local file, best-effort)
   |
   v
(dev-fixtures only) zero node submit-descriptor --admin-da <url>
   |
   v
dirauth::intake::ingest_relay_descriptor() -> verifies dual signature -> RelayListing
   |
   v
(PG-5 pipeline: vote -> aggregate -> trust-anchor sign -> publish -- see AUTHORITY_AND_CONSENSUS.md)
   |
   v
directory::DirectoryClient::fetch_nodes() -> GET {base}/api/v1/consensus
   |
   v
verify_consensus_raw() against TrustedAuthoritySet (never the document's own embedded keys)
   |
   v
client holds a verified list of RemoteNode entries usable for path selection
```

## Security Properties

- **Dual-signature unforgeability** for descriptors and the consensus document.
- **Self-certifying fingerprints**, not authority-assigned identifiers.
- **Never-trust-the-wire key sourcing** — this is the property `04-v3-handshake-protocol.md`'s transcript binding depends on.

## Failure Behavior

- A tampered or under-signed descriptor is rejected at intake (`ingest_relay_descriptor`).
- A client that cannot fetch/verify a consensus document has no relay list and cannot build circuits — fails closed, not with a degraded/cached-forever fallback beyond the explicit unchanged/full-document distinction in `12-consensus-fetch-and-distribution.md`.

## Configuration

`~/.zero_protocol/dirauth_roots.toml` — the client's `TrustedAuthoritySet`, required for `directory.rs` to trust any consensus document at all; absent by default, fail-closed (no consensus can be verified without it), with an opt-in `ZERO_DEV_DIRAUTH=1` dev-fixture escape hatch gated behind the `dev-fixtures` Cargo feature.

## Production Status

**Descriptor authorship and client-side consensus verification are production-implemented.** The *submission channel* from a relay's descriptor to a production directory authority is **not implemented** — `relay_publish.rs` states this outright; the only submission path (`zero node submit-descriptor`) talks to the `dev-fixtures`-gated dev Admin DA. See `AUTHORITY_AND_CONSENSUS.md` for the full authority-side picture.

## Tests and Validation

- `descriptor.rs` `vector_file_jcs_and_dual_verify`, `tampering_either_signature_alone_fails_verify` — proves the AND-logic dual-signature requirement (one valid signature alone is insufficient).
- `intake.rs`-adjacent tests in `dirauth/` covering `ingest_relay_descriptor` rejection of unsigned/tampered descriptors.

## Source Code

`src/descriptor.rs`, `src/directory.rs`, `src/relay_publish.rs`, `src/dirauth/intake.rs`, `src/dirauth/trust.rs`.

## Related ADRs / Documentation

`document/decisions/0004-descriptor-signature-key-id.md`.

## Known Limitations / Gaps

No in-repo network channel exists from a relay's self-signed descriptor to a *production* directory authority — only the `dev-fixtures`-gated dev path exists today.
