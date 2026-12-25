# 0050 — A Client Retries a Failed Hop Once, Bound to the Previous Period's Consensus Hash

**Date:** 2026-12-15
**Status:** Accepted 2026-12-25 and implemented. Not yet run on a live testnet.
**Affects:** `spec/handshake.md` (new §5.1, §9 row); `src/client_runtime/daemon.rs` (`build_circuit`),
`src/dirauth/observation.rs` (`PreviousPeriod`), `src/path/reputation.rs` (`HandshakeFailureClass::of`).
**Does not affect:** `CREATE`/`EXTEND`/`CREATED`/`EXTENDED` layouts, any relay, `TH`'s field list or order,
the key schedule, any wire constant.
**Vector:** `spec/vectors/handshake_consensus_skew.json` (generator `tools/gen-handshake-skew-vectors.py`,
test `handshake_engine::tests::test_consensus_skew_vectors`).

## 1. Problem

`TH` binds `lp(consensus_hash)` (§5). Each side reads the hash of the consensus document it holds. A client
and a relay holding different documents therefore compute different `TH`, and the client's check of
`auth_tag` (§7, client step 8) fails closed. That is the intended behaviour, and it is also what happens,
with no fault anywhere, for a short time after every hourly boundary: the authority publishes the new
document, and the relays and clients each fetch it a little later.

Measured on the 2026-12-14 testnet at the 11:00 UTC boundary (authority serving the new period from
about 11:00:05):

| Party | Took the new period at |
|---|---|
| Guard | 11:00:06 |
| Mix 1 | 11:00:45 |
| Mix 2 | 11:00:58 |
| Exit | 11:00:59 |
| Client (first connect after the boundary) | 11:00:19 |

Hop 1 (the guard) succeeded. Hop 2 failed with `AuthTagMismatch` against Mix 1 and Mix 2, which still
held the old document. The failed handshakes then scored both relays as `Verified` failures
(−10 each, blacklist below 10, start 25), so the client refused them for later builds as well. With all
relays caught up, 8 of 8 independent fresh-client cycles connected with no handshake failure.

Commit `510e860` makes the relays wake at the boundary and poll every 5 s. That narrows the window to the
publication lag plus one fetch; it cannot close it, because the client may fetch before a relay does.

## 2. Why the relay cannot be the side that bends

The first idea was "relays also accept the previous period's hash for a short grace window". It does not
fit the protocol:

* `CREATE`/`EXTEND` (§3) carries nothing that says which consensus the client holds. The relay computes one
  `TH` from its own hash and returns one `auth_tag`; the client is the only party that compares. A relay
  holding two hashes has no way to know which to use without a new field.
* In the case that was measured, the relay is the one that is behind. It does not hold the new document, so
  it cannot compute a `TH` under the new hash at all, whatever it is willing to accept.

What a client can do is bind the hash it already knows the lagging relay holds. A verified document names
its predecessor: `prev_hash` is `"b2:" + hex(chain hash of the previous document)`, verified at load time
(`verify.rs`, step 5), and that chain hash is exactly the value a relay still on the previous period binds
into `TH` (`ConsensusDocument::chain_hash_bytes`, the value stored in the tip). The vector fixes this
relation.

## 3. Decision

Add to `spec/handshake.md` after §5:

> ### 5.1 Previous-period fallback (ADR 0050)
>
> `consensus_hash` in `TH` is, on a first attempt at a hop, the chain hash of the consensus document the
> client has loaded. A client MAY make one further attempt at the same hop, binding instead the chain hash
> that the loaded document names as its predecessor, if and only if **all** of these hold:
>
> 1. The failed attempt ended at §7 client step 8 (`auth_tag` mismatch). A timeout, an echo mismatch, a
>    capability violation or a decapsulation failure does not qualify.
> 2. The loaded document's period began less than 300 s ago by the client's clock.
> 3. The loaded document carries a well-formed `prev_hash` (`"b2:"` and 64 lowercase hex digits, not all
>    zero) and it differs from the hash already tried.
> 4. No fallback attempt has yet been made at this hop in this circuit build.
>
> The fallback attempt is made on a **new circuit, rebuilt from the Guard** along the same path: new Circuit
> ID, fresh ephemeral X25519 and ML-KEM keys at every hop, and the failed circuit's state dropped and
> zeroized first. It cannot reuse the failed circuit: the extending relay joined the failed hop to it when it
> relayed the `EXTENDED`, so a second `EXTEND` would be passed on to that hop instead of being acted on.
> Hops that needed the fallback keep it for the rest of the build; all others stay on the loaded document.
> Relay identity and static keys are still read from the loaded, verified document; only the hash input
> changes. A relay does nothing differently and learns nothing: it binds its own current hash as before. The
> fallback reaches back exactly one period. It is not a mode and is never signalled.
>
> Every fallback attempt MUST be logged, carrying the hop index and nothing per-circuit, so that it is never
> silent.

Add to §9 the row: `spec/vectors/handshake_consensus_skew.json` — `TH` and `auth_tag` for a client and a
relay one period apart, with and without the fallback.

### Reputation (item 4 of the same work)

`HandshakeFailureClass::Verified` rests on the premise that a cryptographic verification failure "cannot
occur from ordinary network loss". For `auth_tag` mismatch that premise is false: `TH` binds the consensus
hash, so skew produces it, and so can an on-path change to a `CREATED`/`EXTENDED` payload. So:

1. A failed attempt that is followed by a fallback attempt is not scored. The hop is scored once, from its
   last attempt.
2. A successful fallback is a successful handshake (`record_handshake_ok`).
3. An `auth_tag` mismatch that stands as the last attempt is scored `Transient` (−5), not `Verified` (−10).
   Echo mismatch, capability violation, decapsulation failure and low-order point stay `Verified`.

With these, a relay is blacklisted for `auth_tag` mismatch only after four such failures in a row with no
success between (25 → 20 → 15 → 10 → 5, blacklist below 10), instead of two. A blacklisted entry is not
cleared by a daemon restart (the store is `reputation.db`); it lifts when hourly decay (2% toward 50) lifts
the score above 15, about 13 hours from a score of 5.

## 4. Alternatives considered

| Option | Why not |
|---|---|
| **Hint field in `CREATE`/`EXTEND`** (first 4 bytes of the client's hash in the reserved 7 bytes); relay keeps two hashes and picks | Fixes the *other* direction (client behind, relay ahead), not the one measured. Spends frozen reserved bytes and turns "reserved, never checked" into a checked field. Gives every on-path observer a value that splits clients by which document they hold. A client that is behind can simply fetch the new document. Revisit only if the client-behind case shows up in practice. |
| **Poll faster** (the `510e860` direction, alone) | Narrows the window; cannot close it, since the client's fetch time is independent of the relays'. Still needed: it keeps the fallback rare. |
| **Relay serves the old and the new hash on alternate cells / answers twice** | Two `CREATED`s for one `CREATE`: an observable, distinguishable behaviour (§0, invariant 7). |
| **Drop `consensus_hash` from `TH`** | Removes the guarantee that both ends share a directory view. Frozen field; no. |
| **Longer fallback window, or more than one period back** | A relay stale for more than 5 minutes is a fault that should show up as failed builds and log lines, not be absorbed. The 2026-12-14 relays that never took the 09:00 and 10:00 documents would have been hidden by a wider window. |

## 5. Security analysis

* **Authentication is unchanged.** `auth_tag` still proves the relay holds the private half of the static
  key listed in the loaded, verified document. The fallback changes one hash input.
* **What weakens:** "both ends hold the identical document" becomes "the relay holds the document
  immediately before the one the client holds", for at most 300 s after a boundary and only for hops that
  just failed. The older document is itself a verified, chain-linked document within its own validity window.
* **No downgrade lever for an attacker.** The fallback hash comes from the client's own signed document, not
  from the wire. An attacker who corrupts a reply can make the client try once more; the retry succeeds only
  against a relay that really holds the previous document.
* **Load.** One extra circuit build per lagging hop, only in the 300 s after a boundary. An attacker who
  can already drop or corrupt packets can cause retries today.
* **Key and nonce reuse:** none; the retry uses fresh ephemeral keys and a new Circuit ID (invariants 1–3).
* **Observable behaviour (invariant 7):** the relay's behaviour does not change. The client's extra
  `CREATE`/`EXTEND` after a failure is the same pattern as the retries it already makes.

## 6. Not covered

* **Client behind, relay ahead.** The fallback goes the wrong way. The client should re-fetch when a hop fails
  with `auth_tag` mismatch and its document is not the current period; that is client behaviour, not a spec
  change, and belongs with the implementation.
* **A relay that never takes a new period** (the unexplained 09:00 and 10:00 non-acceptance). Deliberately
  not masked; the 5 s polling commit now logs why a refresh failed.
* **Same period, different document** (an authority reset re-publishes a different body for the same period).
  The hashes differ and no fallback applies. Reset every relay after an authority reset, as now.

## 7. Tests

* Done: `handshake_consensus_skew.json` (5 cases), checked by the generator, by hand with `b2sum` and
  `openssl` for `relay_one_period_behind` (both `TH` and `auth_tag`), and by the Rust engine
  (`test_consensus_skew_vectors`).
* Done with the implementation: `daemon::previous_period_retry_tests` (a real CREATE and EXTEND exchange with
  a second hop, and with both hops, one period behind; a hop on any other document; outside the window) and
  `observation::previous_period_tests` (window edges, malformed `prev_hash`). They check that every attempt
  has its own Circuit ID and ephemeral key, and how the hop is scored.
* **Correction found while implementing.** The proposal retried the `EXTEND` on the same circuit. That can
  never work: see the paragraph on the new circuit in §3. The tests' stand-in guard therefore extends a
  circuit once only, like a real relay.
* Live: one testnet run across an hourly boundary, relays on the `510e860` poll, client with the fallback.
  Pass if hop handshakes that fail on the first attempt succeed on the fallback and no relay is blacklisted.
