# 0007 — Shared randomness commit-reveal (consensus `shared_random`)

**Date:** 2026-08-08  
**Status:** Accepted  
**Affects:** DirAuth vote fields for commit/reveal; Aggregate fill of
consensus `shared_random`; architecture §4.4 wording (action item below);
does **not** amend the frozen consensus schema's field set (ADR 0005)  
**Spec sections:** architecture §4.4, §2.3 (`shared_random`), §13.2
(HSDir blinding / placement); ADR 0005 §3 (vote deadline), §6 (placeholder
deferred here); Tor `srv-spec` / proposal 250 (precedent, not byte-identical)

**Replaces:** ADR 0005 §6 placeholder (`00`×32 / `shared_random_commit: null`)
once this ADR is Accepted and implemented.

---

## Resolutions required before this draft (reported explicitly)

### R1 — Timing: reuse ADR 0005 period rhythm (not a 50–60 reveal window)

**Decision:** Commit/reveal ride the **existing vote → Aggregate rhythm**
from ADR 0005. No separate SRV wall-clock schedule.

| Step | When | Carrier |
|---|---|---|
| **Commit** for run targeting period `P+1` | During period `P`, in the DirAuth's **admissible vote** for `P` (received by `vote_deadline = period_start(P) + 50 min`) | Vote field `shared_random_commit` |
| **Reveal** for that run | During period `P+1`, in the DirAuth's **admissible vote** for `P+1` (by that period's `vote_deadline`) | Vote field `shared_random_reveal` |
| **Compute + publish SRV** | At **Aggregate(`P+1`)** in the last ~10 min of period `P+1` (same Aggregate window as ADR 0005) | Consensus field `shared_random` |

**Why not “commit 0–50 / reveal 50–60 of the same hour”:** ADR 0005 freezes
admissible votes at `+50 min`; Aggregate then runs in the remaining 10 min.
A reveal after `vote_deadline` cannot travel in that period's vote without
either inventing a second message channel or moving the deadline — both are
new schedule surface. Cross-period commit-in-`P` / reveal-in-`P+1` is the
Tor-shaped pattern scaled to the hourly vote rhythm already frozen.

### R2 — Schema: single `shared_random` field (no pair amendment)

**Decision:** Keep ADR 0005's consensus schema: one string field
`shared_random` (32 B, hex-encoded). It holds the **SRV published for this
consensus period** (the “current” value).

**Previous SRV** is **not** a second consensus field. Any consumer that needs
it (combine's `PREVIOUS_SRV`, HSDir overlap) MUST take it from the **prior
period's already-held consensus document** — the same local chain state that
already supplies `prev_hash`. No ADR 0005 schema amendment.

---

## Context

Architecture §4.4 is two sentences: DirAuths run commit-reveal each period;
output seeds HSDir placement; “a single DirAuth cannot bias; ⌈n/2⌉+1 would
have to collude.” Timing, messages, combine function, abstention, and
last-revealer behaviour are unspecified. ADR 0005 deferred this to a
dedicated ADR.

Tor's field-tested SRV (`srv-spec`, from proposal 250) is the precedent:
commit-lock-before-reveal, hash-bound commit/reveal, deterministic combine
chained with previous SRV, majority inclusion, honest last-revealer
analysis. Zero adopts that **skeleton**, re-expressed in BLAKE2b-256 and
JSON votes — same instinct as using RustCrypto `ml-dsa` rather than
inventing a lattice scheme.

Sole consumer: HSDir blinding / placement (§13.2). Not path selection.

---

## Decision

### 1. Cryptographic suite (Tor skeleton, Zero hash)

All SRV hashes are **BLAKE2b-256** (32-byte digest), matching the project's
hash suite. Do not use SHA3-256 from Tor's encoding.

Per DirAuth, per SRV **run** (the run whose output is published in
consensus period `P+1`):

```text
RN     = 32-byte CSPRNG output
R_hash = BLAKE2b-256(RN)                    // never put raw RN on the wire
TIMESTAMP = u64 BE = period_start(P+1)      // Unix seconds; binds reveal to target period
REVEAL = TIMESTAMP || R_hash                // 8 + 32 = 40 bytes
COMMIT = TIMESTAMP || BLAKE2b-256(REVEAL)   // 8 + 32 = 40 bytes
```

Verify reveal against commit: same `TIMESTAMP`, and
`BLAKE2b-256(REVEAL) == COMMIT[8..]`.

Encoding on the vote (hex of the 40-byte blobs, or structured JSON objects
with `timestamp` + hex digests — implementation may choose either form so
long as JCS of the vote content is deterministic; recommend structured:

```jsonc
"shared_random_commit": {
  "version": 1,
  "timestamp": 3306036000,           // = period_start(P+1)
  "commit_hex": "<64 hex chars of BLAKE2b-256(REVEAL)>"
},
"shared_random_reveal": null           // commit phase / period P vote
```

```jsonc
"shared_random_reveal": {
  "version": 1,
  "timestamp": 3306036000,
  "reveal_hash_hex": "<64 hex of R_hash>",
  // TIMESTAMP is repeated; full REVEAL = timestamp_be || R_hash
}
```

`shared_random_reveal` is **null** on the commit-period vote. On the
reveal-period vote it MUST match that authority's earlier commit for the
same `timestamp` / target period. First commit for a `(voter, target
period)` wins; later different commits from the same voter for the same
target MUST be ignored (Tor rule).

### 2. Combine function (`SRCALC`, Tor-mirrored)

Let `S` be the set of `(voter_key_id, REVEAL_bytes)` pairs that:

1. have a commit from that `voter` for this target period that was seen in
   an admissible vote of period `P`, and  
2. have a matching reveal in an admissible vote of period `P+1`, and  
3. pass commit↔reveal verification, and  
4. have `voter` in the authorised, non-revoked TrustedAuthoritySet **at
   Aggregate(`P+1`) time** (§2b).

If `|S| < k` where `k = DIRAUTH_THRESHOLD = ⌊n/2⌋+1` (**same k** as
consensus signatures / relay inclusion — **no second threshold constant**):
emit the ADR 0005 placeholder (`00`×32 hex) for this period's
`shared_random`, and do **not** treat that as a hard abort of Aggregate
(HSDir MUST NOT enable real blinding against placeholder — already stated
in ADR 0005). Prefer documenting this as “SRV unavailable this period.”

Otherwise:

```text
// Sort pairs by REVEAL_bytes ascending (unsigned byte order).
HASHED_REVEALS = BLAKE2b-256( ID_0 || R_0 || ID_1 || R_1 || … )
  // ID_i = UTF-8 voter key_id bytes; R_i = full 40-byte REVEAL

PREVIOUS_SRV = 32 raw bytes from consensus(period P).shared_random
               (hex-decoded), or 32 zero bytes if no prior consensus

SRV = BLAKE2b-256(
        "zero-shared-random" ||          // domain label (not Tor's string)
        INT8_BE(|S|) ||
        INT4_BE(1) ||                    // protocol version
        HASHED_REVEALS ||
        PREVIOUS_SRV
      )
```

Consensus period `P+1` sets:

```text
"shared_random": hex(SRV)    // 64 lowercase hex chars, 32 bytes
```

Authorities that dual-sign the body are asserting this Aggregate output
(including SRV), same as today.

### 2a. Genesis (first period this protocol ever runs)

Same edge-case class as ADR 0005's genesis `min_client_version` — explicit,
not implicit.

Let `P0` be the first consensus period for which Aggregate runs under this
ADR (no prior period produced an SRV commit under these rules).

- There is **no** period `P0−1` commit set. Therefore, when Aggregate runs
  for `P0`, the set `S` is **empty**: zero reveals are eligible.
- Because `|S| = 0 < k`, Aggregate MUST emit the ADR 0005 placeholder
  (`00`×32 hex) for `P0`'s `shared_random`. This is **not** a special
  bootstrap SRV; it is the ordinary `|S| < k` path.
- `PREVIOUS_SRV` for any later combine that lacks a prior consensus body
  is **32 zero bytes**, matching Tor srv-spec's "if no previous shared
  random value is known, then PREVIOUS_SRV is set to 32 NUL bytes."
- The **first non-placeholder** SRV appears at the earliest at period
  `P0+1`, and only if ≥ k currently-trusted authorities both committed in
  `P0` and revealed in `P0+1`.
- Votes in `P0` still carry `shared_random_commit` targeting `P0+1` (so the
  next period can succeed). They carry `shared_random_reveal: null`.

### 2b. Trusted authority set at reveal / Aggregate time

Membership is evaluated against the **TrustedAuthoritySet in force at
Aggregate(`P+1`) / reveal-check time** — the same rule class as
`verify_consensus` (keys from the trust set, never from the document
alone; revoked keys do not count).

- A commit observed in period `P` from `voter` **MUST NOT** enter `S` for
  period `P+1` if that `voter` is absent, revoked, or otherwise not in the
  authorised non-revoked set **at Aggregate(`P+1`)**.
- A reveal in a `P+1` vote from a no-longer-trusted `voter` MUST be
  ignored even if a matching commit from period `P` exists.
- A newly joined authority that was not trusted (or not present) at
  commit time in `P` cannot contribute a reveal into `S` for `P+1` without
  a commit from that same `voter` in `P`; joining at `P+1` alone is
  insufficient for that run.
- **Revoked authority's P-period commit cannot be validly revealed into
  `P+1`'s SRV.** Answer: **NO.**

### 3. Inclusion / abstention (and period binding)

- **Missing reveal:** If an authority committed in `P` for target `P+1`
  but does **not** reveal in an admissible `P+1` vote, their value is
  **absent from `S` for that Aggregate(`P+1`) only**. Aggregate of
  relays/params **continues** (fail-open on missing SRV input — same
  spirit as not wait-for-all-n on votes). This matches Tor abstention.
- **Missing commit:** cannot reveal into `S` for that run.
- **No cross-period leakage:** A reveal (or late/stale reveal bytes)
  whose `TIMESTAMP` / target period is **not** exactly `period_start(P+1)`
  for the Aggregate under computation MUST NOT enter that Aggregate's `S`.
  Commits and reveals are keyed by `(voter, target_period)`. A commit
  targeting `P+1` that is never revealed in `P+1` is **dead for all later
  periods** — it MUST NOT be revived by a reveal appearing in `P+2`,
  `P+3`, … votes. A reveal in period `Q`'s vote is eligible only for
  Aggregate(`Q`) and only against commits whose target is `Q`.
- **Duplicate / equivocating commits:** ignore after the first (and the
  usual vote-level duplicate-voter drop from ADR 0005 still applies to the
  whole vote).
- **SRV publish threshold:** require `|S| ≥ k` with **the same**
  `DIRAUTH_THRESHOLD` already used for signatures and inclusion. Do not
  introduce `AuthDirNumAgreements`-style second constant.
- **Required vector (multi-period):** Before implementation, add a vector
  that commits in `P` for target `P+1`, omits the reveal in `P+1`, then
  presents a reveal for that same commit material in a `P+2` vote; expected
  result: excluded from both Aggregate(`P+1`) and Aggregate(`P+2`) mixes.
  Single-period tests alone are insufficient for this off-by-one class.

### 4. Client / HSDir consumption

- Clients read `shared_random` from the loaded consensus for the current
  period.
- “Previous” SRV = `shared_random` from the previous period's consensus
  document if held; else treat as unknown / bootstrap (HSDir features that
  need two values MUST wait until two consecutive real SRVs exist — Tor
  bootstrap analogue, simplified).
- Path selection MUST NOT consume `shared_random`.

### 5. Security section (honest — Tor precedent)

**This is not “one DirAuth cannot bias the output” as an absolute.**

Tor's own [srv-spec security analysis](https://spec.torproject.org/srv-spec/security-analysis.html)
states the standard commit-and-reveal limit: an adversary who controls
**b** authorities can choose among up to **2^b** protocol outcomes by
deciding, for each controlled authority, whether to reveal or abstain
(last-revealer / subset selection). A non-authority cannot influence the
output. Tor accepts this for HSDir use and defers stronger constructions
(threshold signatures, Unicorn, VDFs).

Zero Protocol adopts the **same tradeoff** for the same class of use
(HSDir anti-grind only):

- Honest framing: **b colluding DirAuths get ≤ 2^b choices** among subsets
  of their reveals; they cannot set an arbitrary 256-bit string unless they
  control enough of the mix to dictate all inputs.
- The architecture line “⌈n/2⌉+1 would have to collude” remains a useful
  *rough* bar for “cannot unilaterally dictate,” but MUST NOT be read as
  “zero adaptive bias below that threshold.”
- Predictability after reveals are public (before Aggregate finishes) is
  accepted for HSDir, as in Tor's “predicting during reveal phase” note,
  scaled to our one-period reveal window.

### 6. Action item — correct architecture §4.4

**Required when this ADR is Accepted** (not optional editorial nits):

Replace §4.4's overstated guarantee with honest wording aligned to §5
above. Minimum correction:

> DirAuths run a commit-reveal protocol each consensus period producing
> `shared_random` (see ADR 0007). It seeds HSDir placement (§13.2) so that
> a relay that is not a DirAuth cannot predict or grind into becoming the
> HSDir for a targeted service. As with Tor's SRV (proposal 250 /
> srv-spec), commit-and-reveal allows up to 2^b distinct outcomes under
> b colluding authorities via reveal-vs-abstain; it does not claim
> bias-freeness against a DirAuth coalition. Stronger beacons (VDF /
> threshold) are out of scope until a later ADR.

Also fix the stale “§14” HSDir cross-reference to **§13.2**.

Track completion in `document/V3_MASTER.md` if the architecture edit
lands in a separate commit from `sr.rs`.

---

## Alternatives rejected

| Option | Why not |
|---|---|
| Invent a novel beacon (VDF, threshold, XOR-only) | Security-relevant randomness; prefer Tor's field-tested skeleton |
| Reveal in +50..+60 of the same period inside Aggregate | Conflicts with vote admissibility cutoff; invents a second channel |
| Amend consensus schema to `shared_random_previous` + `shared_random_current` | Unnecessary — prior consensus already held for `prev_hash`; keep ADR 0005 field set |
| Second threshold constant for SRV | Extra knobs; reuse `DIRAUTH_THRESHOLD` |
| Keep §4.4 “single DirAuth cannot bias” as written | Overstates the protocol; Tor documents the 2^b property explicitly |
| Block Aggregate when `|S| < k` | Violates fail-open-on-missing-input; use placeholder and disable HSDir grind-resistance claims for that period |

---

## Consequences

- **Accepted:** this ADR is frozen-tier for 2G (`dirauth/sr.rs`). Genesis
  via `|S|<k` placeholder, trust-set-at-Aggregate-time membership, and
  one-period-only reveal eligibility with no cross-period revival are
  binding on code the same way ADR 0005/0006 bind `consensus.rs` /
  `observation.rs`.
- Implement `dirauth/sr.rs`; wire commit/reveal into vote schema;
  Aggregate fills real `shared_random`; vectors before code (including
  the required multi-period leakage vector).
- **edit architecture §4.4** per §6 action item (own commit).
- ADR 0005 §6 placeholder is superseded for periods after implementation
  ships.
- Inventory 2G / `dirauth/sr.rs` is this ADR's implementation target.

---

## Open for reviewers (non-blocking if defaults below are OK)

1. Structured JSON commit/reveal objects vs single hex blob — draft
   recommends structured (§1).  
2. Bootstrap: require two consecutive non-placeholder SRVs before HSDir
   uses shared_random — recommended yes (Tor analogue).
