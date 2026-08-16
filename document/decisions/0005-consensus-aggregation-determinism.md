# 0005 — Consensus aggregation determinism (vote → document)

**Date:** 2026-08-07  
**Status:** Accepted  
**Affects:** frozen (architecture §2.3 consensus document schema; DirAuth
vote → consensus computation; client verification inputs are unchanged)  
**Spec sections:** architecture §2.2–§2.6, §3.2 (relay entries), §4.4
(`shared_random`, deferred), §12.2 (padding ladder), §16.3 (stake minima
referenced by params)

---

## Context

Architecture §2.3 says:

> Each period, every DirAuth publishes a signed vote; DirAuths then
> compute a deterministic consensus from all votes received.

That sentence asserts determinism but does **not** define: the vote
document schema, how votes are ordered before aggregation, which votes
are admissible when arrival sets differ, per-field aggregation and
tie-breaks, or how `valid_from` / `valid_until` are derived.

Getting any of those wrong is expensive: two independent DirAuth hosts
can produce different consensus bodies from "the same" period, pass
every single-host test, and only fail at the multi-host gate — or worse,
ship disagreeing signed documents that clients then reject under gossip
cross-check (§2.5). Same weight class as ADR 0001 (`network_id`) and the
RETRY layout freeze: reverse cost rises sharply once real consensus
documents exist on real hosts.

Phase 2 Part 1 closed dual-signing and the relay descriptor. Part 2 needs
this ADR **before** any `dirauth/consensus.rs` code.

---

## Decision

Freeze the following rules for vote documents and for the pure function

```text
consensus_body = Aggregate(Sort(AdmissibleVotes(period)))
```

Signing the finished body (dual signatures, k-of-n verify) remains as
already stated in §2.3 step 3 and is **not** redefined here.

---

### 1. Vote document schema (new)

Each DirAuth publishes one vote per `period`. Votes use the same
algorithm-agile signature container as consensus (§2.3 / ADR 0004).

```jsonc
{
  "doc_type": "zero-consensus-vote",
  "schema": 3,
  "period": 918342,                    // uint64 = unix_hour; MUST match vote period
  "voter": "da-01",                    // DirAuth key_id (stable string id)
  "protocol_versions": ["3.0"],
  "min_client_version": "3.0.0",
  "params": { /* same keys as §2.6; this voter's proposed values */ },
  "relays": [ /* §3.2-shaped relay entries this voter would include,
                 sorted by fingerprint ascending (hex after b2:) */ ],
  "families": [ ["fp1","fp2"], ... ],  // this voter's declared+detected families
  "bandwidth_weights": { /* Wgg, Wgd, Wmg, Wme, Wed, … */ },
  "revocations": [ /* fingerprints and/or dirauth key ids */ ],
  "shared_random_commit": null,        // opaque placeholder — see §6 of this ADR
  "signatures": [
    { "alg":"ml-dsa-65", "key_id":"da-01", "sig":"…" },
    { "alg":"ed25519",   "key_id":"da-01", "sig":"…" }
  ]
}
```

**Normative vote rules:**

| Rule | Requirement |
|---|---|
| Identity | `voter` MUST equal both `signatures[].key_id` values |
| Dual sign | Both ML-DSA-65 and Ed25519 MUST verify over JCS(vote content excluding `signatures[]`); else the vote is discarded (counts as not received) |
| Authorised | `voter` MUST be in the current authorised, non-revoked DirAuth set |
| Period | `period` MUST equal the period being computed; mismatch → discard |
| One vote per voter | If more than one valid vote is received for the same `voter`+`period`, **reject that `(period, voter)` entirely**: drop the authority from this period's aggregation (same effect as if they had not voted). Do **not** pick between duplicates by JCS order, receive time, or any other tie-break. Duplicates are treated as equivocation / operational error, not as a selectable set. |
| No wall-clock fields | Votes MUST NOT carry `published` / `valid_from` / `valid_until` that affect aggregation. Operational logs may record receipt time out of band. |

Relay entries inside a vote use the §3.2 field set (fingerprint, roles,
identity, onion_keys, endpoints, capabilities, exit_policy, bandwidth,
family, contact, stake, version, published). A vote's per-relay
`published` is relay-operator metadata copied from the descriptor, not
DirAuth wall-clock.

---

### 2. Vote sort key

Before aggregation, the admissible vote list is sorted by **`voter`
(`key_id`) ascending**, UTF-8 byte lexicographic order (equivalent to
ASCII for the `da-NN` id form).

Same vote set + this sort ⇒ same aggregation walk order on every host.
Arrival order MUST NOT affect output.

---

### 3. Vote admissibility — fixed deadline, not wait-for-all-n

**Period start** (seconds since Unix epoch):

```text
period_start = period * 3600
```

(`period` is `unix_hour` per §2.3.)

**Vote deadline:**

```text
vote_deadline = period_start + 50 minutes
             = period_start + 3000 seconds
```

A vote is **admissible** for computing the consensus of `period` iff:

1. it is valid under §1 (including the no-duplicates rule), and  
2. it was **received locally** at or before `vote_deadline`.

Votes arriving after `vote_deadline` MUST be ignored for that period's
aggregation (they may still be logged; they MUST NOT alter the body).

**Not wait-for-all-n.** Waiting for all `DIRAUTH_COUNT` votes never
terminates if one authority is offline, partitioned, or maliciously
silent — that would stall the directory every hour. A fixed deadline
gives every honest authority a common cutoff. Hosts that have received
different admissible subsets can still disagree; that is a distribution
failure, not an aggregation-rule failure. Clients then require ≥ k
DirAuth dual-signatures on one body (§2.3), so a split computation that
fails to gather k signatures does not load.

**Why +50 minutes (not +30 / +55 / end-of-period):**

| Offset | Trade-off |
|---|---|
| Too early (e.g. +30m) | Little time for vote flood-fill across jurisdictions; raises odds of unequal admissible sets |
| **+50m (chosen)** | 50 min for vote exchange; **10 min** remaining in the hour for Aggregate → JCS → dual_sign → publish before the next `period` begins |
| +55m / +59m | Leaves too little margin for ML-DSA dual-sign + distribution under load |
| End of period / wait-all-n | Couples liveness to the slowest or missing voter |

Consensus **validity window** remains 3 h (§2.2), so a document published
in the last 10 minutes of the hour is still usable; the 50/10 split is
about DirAuth compute/publish margin inside the period, not client
validity.

Receipt time for the deadline check is local monotonic/UTC receive time.
Two hosts with identical vote bytes but different receive timestamps near
the boundary can still disagree on admissibility — operators MUST flood
votes early (target: well before +50m). The rule is still deterministic
given a fixed admissible set.

---

### 4. Per-field aggregation

Let `V` = sorted admissible votes. Let `k = DIRAUTH_THRESHOLD = ⌊n/2⌋+1`.
Only votes that passed dual-verify count (a single-family “half vote”
is already discarded in §1).

#### 4.1 `relays` — inclusion threshold ≥ k

- Consider the set of fingerprints that appear in at least one vote.  
- Include fingerprint `fp` in the consensus iff at least **k** votes list
  a relay entry with that `fp`.  
- Consensus `relays` array is sorted by fingerprint ascending (already
  required by §2.3).

**Merging fields for an included relay** (all voters' entries for `fp`):

| Field | Rule |
|---|---|
| `identity`, `onion_keys`, `endpoints`, `exit_policy`, `contact`, `stake`, `version`, `published` | Require **byte-identical** agreement among the ≥ k including votes (compare JCS of that sub-object / string). If disagreement → **omit the relay** (fail closed on equivocation about identity material). |
| `roles`, `capabilities` | Set intersection across including votes (capability not granted unless ≥k voters listed the fp **and** each including vote lists that role/cap — equivalently: intersection). |
| `bandwidth.advertised_mbps` | Median of including votes' values, then clamp to `≥ 0`. |
| `bandwidth.measured_mbps` | Median of including votes' values, then clamp to `≥ 0`. (§3.2: measured is DirAuth-measured; median resists one optimistic voter.) |
| `family` (per-relay) | Set union of fingerprint strings across including votes. |

Odd `k` (3 or 5) means median of k samples has a unique middle element
when taking k including votes; if more than k votes include `fp`, median
is over **all** including votes (not a random subset). For an even count
of including votes, use the **lower median** (the left middle element
after sorting ascending) so the rule stays total and deterministic.
**Lower-median (not upper-median or mean) is deliberate anti-inflation:**
when two middle values disagree, picking the smaller one biases
`measured_mbps` / numeric params downward, so a single optimistic or
compromised voter cannot pull weight or capacity claims upward across the
even-split boundary — the failure mode upper-median and mean both invite.

#### 4.2 `params` and `bandwidth_weights` — median + clamp

For each numeric key present in §2.6 (and each numeric
`bandwidth_weights` key):

1. Collect the value from every admissible vote that proposes that key.  
2. If fewer than k votes propose the key → emit the §2.6 default into
   the body explicitly (document stays self-contained).  
3. Otherwise median (**lower median** if even — same anti-inflation
   rationale as §4.1), then **clamp to the documented range** in §2.6
   when a range exists.

| Param | Clamp range (§2.6) |
|---|---|
| `path_len_l2` | 2–4 |
| `path_len_l3` | 3–4 |
| `link_pad_rate` | discrete ladder §12.2: `{50, 200, 800, 3200}` cells/s — see note below |
| `loop_rate_l3` | 0–60 |
| `mix_delay_max_ms` | 0–500 |
| `guard_lifetime_days` | 30–120 |
| `circuit_max_lifetime_s` | 600–7200 |
| `rekey_interval_s` | 60–1800 |
| `replay_window` | 1024–65536 |
| `min_stake_*` / `min_rep_for_role` | per §16.3 / §2.6 tables |

**`link_pad_rate`:** listed in architecture §2.6's params table (default
200 cells/s, range “ladder §12.2”). It is **not** a spec gap: it falls
under this general median+clamp rule. After median, clamp by snapping to
the nearest legal ladder step in `{50, 200, 800, 3200}`; on an exact tie
between two steps, pick the **lower** step (anti-inflation, consistent
with lower-median).

Non-numeric param values (if any appear later): require identical
agreement among ≥ k votes; else emit default.

#### 4.3 `families` and `revocations` — set union

- `families`: union of all family groups across admissible votes. Each
  family group is a set of fingerprints; normalise each group by sorting
  fingerprints ascending; then sort the list of groups by JCS(group) or
  by first fingerprint then length so the outer array order is
  deterministic. Deduplicate identical groups.
- `revocations`: union of all revocation entries; sort ascending by
  string form; deduplicate.

#### 4.4 Top-level passthrough fields

| Field | Rule |
|---|---|
| `doc_type` | always `"zero-consensus"` |
| `schema` | `3` |
| `protocol_versions` | intersection across ≥ k votes; if empty → abort period (no consensus body) |
| `min_client_version` | Require ≥ k identical string votes for a value; that value is emitted. If no string reaches ≥ k identical votes, **retain the previous consensus's `min_client_version` unchanged** (first period / no previous: emit architecture default `"3.0.0"`). Do **not** fall back to lexicographic-greatest or any other synthetic pick among disagreeing proposals. |
| `period` | the period under computation |
| `prev_hash` | BLAKE2b-256 (`b2:`‖hex) of the prior period's consensus body (JCS of content excluding `signatures[]`), taken from local chain state — not voted |
| `shared_random` | see §6 |
| `valid_from` / `valid_until` | see §5 |
| `signatures` | empty until authorities dual_sign the finished body |

---

### 5. `valid_from` / `valid_until` — pure functions of `period`

Never read wall-clock `now` when filling these fields.

```text
period_start   = period * 3600          // Unix seconds
valid_from     = ISO-8601 UTC of period_start
valid_until    = ISO-8601 UTC of (period_start + 3 * 3600)
```

3 hours matches §2.2 consensus validity (“tolerates 2 missed rounds”).
Formatting MUST be RFC 3339 / ISO-8601 with `Z` suffix and zero
fractional seconds, e.g. `2026-08-02T10:00:00Z`, so JCS bytes match
across hosts (no locale, no trailing offsets).

Client verification step 6 (§2.3: current time within validity ±
`MAX_CLOCK_SKEW`) remains a **consumer** check; it does not feed back
into body construction.

---

### 6. `shared_random` — deferred

Commit-reveal (§4.4) is **out of scope** for this ADR.

For consensus bodies produced under this ADR until a dedicated
`shared_random` ADR is Accepted:

```text
"shared_random": "00".repeat(32)    // 32 zero bytes, hex-encoded
```

Votes carry `"shared_random_commit": null` and aggregation ignores the
field. HSDir blinding that depends on real shared randomness MUST NOT
be enabled against placeholder consensus. Replacing the placeholder is
a later ADR; it MUST define commit/reveal messages, combine function,
and deadline relative to `period_start` without breaking this
aggregation pipeline.

---

## Alternatives rejected

| Option | Why not |
|---|---|
| Wait-for-all-n before Aggregate | One silent DirAuth stalls the network every period; violates liveness |
| Sort votes by receive time / “latest wins” on conflict | Wall-clock / arrival order ⇒ non-deterministic across hosts |
| Pick one duplicate vote (e.g. max JCS) for same `voter`+`period` | Rewards or launders equivocation; dropping the voter for the period matches fail-closed dual-sign discipline |
| Mean or upper-median for bandwidth/params | Inflates capacity/weight under optimistic or adversarial votes; see §4 anti-inflation note |
| Inclusion on any single vote | Sybil-adjacent: one DirAuth could insert relays; threshold k aligns with signature threshold philosophy |
| `min_client_version` lex-greatest on disagreement | Can ratchet the floor without ≥ k agreement; retaining previous value is sticky and quorum-honest |
| `valid_*` from local `now` | Guaranteed multi-host JCS divergence |
| Specify full shared_random now | Underspecified in §4.4; bundling it would block Part 2 on an unrelated protocol |

---

## Consequences

- **`dirauth/vote.rs`** emits the schema in §1; **`dirauth/consensus.rs`**
  implements Aggregate under these rules.  
- Vectors for aggregation MUST be hand-built from fixed vote sets and
  checked on two processes (multi-host gate), not generated solely by
  the aggregator under test.  
- `directory.rs` rewrite consumes finished §2.3 documents; it MUST NOT
  reimplement Aggregate.  
- This ADR is frozen-tier: changing sort key, deadline offset,
  median/inclusion rules, duplicate handling, `min_client_version`
  quorum retention, or validity derivation later means incompatible
  consensus histories.

---

## References

- Architecture §2.2–§2.6, §3.2, §4.4, §12.2, §16.3  
- ADR 0003 (JCS), ADR 0004 (descriptor `key_id` / signature container)  
- Inventory: `dirauth/vote.rs`, `dirauth/consensus.rs` (NEW)
