# Consensus Fetch and In-Network Distribution

## What It Is

Two distinct mechanisms for a client to obtain the current consensus document: the live, production HTTP path (`DirectoryClient::fetch_nodes()` → `GET {base}/api/v1/consensus`, `src/directory.rs`), and an additive, **designed-but-not-yet-integrated** in-network wire protocol (ADR 0008, `src/consensus_fetch.rs`, wire types `CONSENSUS_REQ=0x0B`/`CONSENSUS_RESP=0x0C`).

## Why Zero Protocol Uses It

Relying solely on an out-of-band HTTP fetch for the consensus document creates a bootstrapping and censorship-resistance dependency: if that HTTP path is blocked, a client cannot get a fresh consensus at all, even though it may already have live circuits into the network that could theoretically deliver the same document. ADR 0008 designs a way to fetch the consensus *through the protocol's own cells*, so an already-connected client isn't solely dependent on the side-channel HTTP path.

## Why It Matters for Privacy

Fetching the consensus over the same encrypted, onion-routed channel as everything else (once implemented) avoids a metadata leak inherent in a separate HTTP request — an observer watching for "who fetches the Zero Protocol consensus over HTTP" learns something an in-network fetch wouldn't reveal.

## Advantages

- The `UNCHANGED` response status lets a client that already holds a verified `(period, hash)` avoid re-transferring the full document, saving bandwidth without weakening verification (a full document is always re-verified; `UNCHANGED` is only ever accepted if the client already holds a matching verified document — silence is never treated as `UNCHANGED`).

## Where It Is Used

Designed for: Client (requests), any relay it's connected to (could relay/serve). Currently live: Client only, via the HTTP path, talking to a `DirectoryClient`'s configured base URL.

## When It Is Used

Live path: at client startup and periodically thereafter. Designed in-network path: intended to supplement/replace the HTTP path once wired into `bootstrap.rs`.

## Protocol Flow (live, HTTP)

```
Client                                    Directory HTTP endpoint
  |                                                |
  |------ GET {base}/api/v1/consensus ------------>|
  |<----------------- consensus document ----------|
  |
  v
verify_consensus_raw(document, TrustedAuthoritySet)
  |
  +-- fail --> no relay list, cannot build circuits
  |
  +-- ok ----> verified RemoteNode list available
```

## Protocol Flow (designed, in-network, ADR 0008 — not yet integrated)

```
Client                                    Relay
  |                                          |
  |--- CONSENSUS_REQ(held_period, held_hash) ->|
  |                                          |
  |<---- CONSENSUS_RESP(0x01 UNCHANGED) -----|   <- only if req's held_hash matches current
  |         or                               |
  |<---- CONSENSUS_RESP(0x02 FULL_DOCUMENT‖bytes) --|
  |
  v
accept_consensus_resp():
  UNCHANGED accepted ONLY if client already holds a verified (period,hash) match
  FULL_DOCUMENT always re-verified via verify_consensus_raw
  silence is NEVER treated as UNCHANGED
```

## Traffic Lifecycle

Control-plane. Not per-circuit or per-cell — this is periodic, network-wide state (the consensus document) fetched independently of any specific circuit's data traffic.

## Cryptography

No new cryptography — both paths rely on the same consensus-document dual-signature verification described in `AUTHORITY_AND_CONSENSUS.md` and `11-directory-and-relay-descriptors.md`.

## Security Properties

- **No trust weakening from the `UNCHANGED` optimization** — it's a bandwidth optimization gated on the client already holding independently-verified state, not a way to skip verification.
- **Equivocation detection** (ADR 0006, implemented as "Part A" — see `AUTHORITY_AND_CONSENSUS.md`) is a related but separate mechanism that catches an authority serving two different documents for the same period to different observers.

## Failure Behavior

- HTTP fetch failure: client has no relay list; ADR 0006's `DirectoryFetchError::Equivocation` is a specific failure mode when multiple distinct consensus hashes are observed for one period from different sources.
- `accept_consensus_resp` (designed path): rejects `UNCHANGED` when the client has no held verified document — explicit fail-closed behavior, tested (`consensus_fetch.rs::unchanged_rejected_without_held_verified_document`).

## Performance / Cost Considerations

The `UNCHANGED` status exists specifically to reduce bandwidth for clients that already hold current state; no numerical bandwidth-savings figures are present in the repository.

## Configuration

`DirectoryClient`'s base URL (configured via `dir_url` in `node.toml`/CLI). `url_validation::validate_directory_url` (AUTH-05) requires HTTPS for any non-loopback host, permitting plaintext HTTP only to `127.0.0.1`/`localhost`/`[::1]`.

## Production Status

**HTTP fetch path: production implemented.** **In-network wire-protocol fetch (ADR 0008): implemented as a unit-tested, additive primitive but explicitly "not wired into `bootstrap.rs` yet"** — the ADR itself documents this as a gap. Do not describe consensus fetch as happening entirely in-network; the live path today is HTTP.

## Tests and Validation

- `consensus_fetch.rs::accept_consensus_resp` and `unchanged_rejected_without_held_verified_document` — proves the fail-closed `UNCHANGED` acceptance rule.
- `directory.rs`'s equivocation-detection tests (see `AUTHORITY_AND_CONSENSUS.md`).

## Source Code

`src/directory.rs` (`DirectoryClient::fetch_nodes`), `src/consensus_fetch.rs` (`accept_consensus_resp`, wire types), `src/consensus_index.rs`, `src/consensus_params.rs`, `src/url_validation.rs`.

## Related ADRs / Documentation

`document/decisions/0008-in-network-consensus-fetch.md`, `document/decisions/0006-transparency-equivocation-split.md`.

## Known Limitations / Gaps

The in-network consensus-fetch wire protocol (ADR 0008) is implemented and unit-tested in isolation but not integrated into the live bootstrap/fetch path — the only consensus-fetch mechanism a running client actually uses today is the HTTP path in `directory.rs`.
