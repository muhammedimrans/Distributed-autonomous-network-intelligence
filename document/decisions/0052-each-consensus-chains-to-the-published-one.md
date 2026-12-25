# ADR 0052: Each consensus chains to the published one

**Status:** Accepted, 2026-12-25
**Affects:** Trust Anchor partial signing and the merger. No wire or schema change: `prev_hash` means what
`spec/` says it means. Relays and clients are unchanged.

## Problem

Every client and relay accepts a new consensus only if its `prev_hash` is the hash of the one it holds. On the
testnet of 25 December all four relays and the client refused the 07:00 document with `prev_hash mismatch`, and
stayed on the old one. The same happened on 14 December at 09:00 and 10:00, unexplained until now.

A partial signer chained to the first candidate *it had signed* in the previous hour. That candidate changes
whenever a relay joins. The merger, restarted to list the new relays, published a later one. The signers
remembered a document nobody had received, both the same one, so their signatures agreed and the merger
published an unacceptable successor.

## Decision

1. The predecessor is the **published** document. Before signing, a partial signer reads
   `reconstruct_from_url` and uses that copy, if it carries a threshold of valid Trust Anchor signatures. An
   invalid copy stops the round. An unreachable one falls back to the last published copy the signer saw.
2. A period has **one** document. Once it is published, a signer answers with that document and signs no other.
3. The merger saves the published document in `state_dir` and serves the same one after a restart.
4. `min_relays` holds back the first publication, so a new network does not start with half its relays.

## Consequences

- A relay that joins during an hour is listed from the next hour. Restarting the merger no longer changes that.
- Without `reconstruct_from_url` a signer warns at start and behaves as before.
- If a signer has never seen a published document and cannot reach the publication, it starts a new chain.
  Existing relays and clients refuse such a document, so this fails closed.
- If the merger's `state_dir` is lost, the signers still hold the last published document in memory.

## Tests

`a_relay_joining_mid_period_does_not_break_the_chain` in `src/dirauth/dev_pg5_process.rs`.
