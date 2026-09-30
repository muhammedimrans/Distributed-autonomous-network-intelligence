# 0043 — ZDIL Is Wired Consumer-First, and a Merkle Root Alone Never Moves a Parameter

**Date:** 2026-09-29
**Status:** Accepted
**Affects:** `src/zdil/runtime.rs` (new); `src/zdil/mod.rs` (re-exports);
`src/path/directory.rs` (one call at the verified-consensus point);
`src/client_runtime/daemon.rs` (`ZDIL_MIXING_MAX_HOLD`, the outbound hold);
`src/config.rs` (`zdil_poisson_mixing`, default `false`, env
`ZERO_ZDIL_POISSON_MIXING`); `tests/phase1j_zdil_runtime_wiring_tests.rs` (new).
**Does not affect:** any wire format, the key schedule, the cell layout, the
handshake, the consensus schema (`merkle_knowledge_root` already existed), or
relay behaviour.
**Spec sections:** none. ADRs 0019–0026 already specify ZDIL and are
unchanged; this records *how* it was wired and *what was deliberately not*.

---

## 1. Context

ZDIL is ~5 000 lines of implementation and ~5 000 lines of tests across ten
modules, all passing, with eight Approved ADRs (0019–0026) behind it — and
until now, zero runtime callers. P5-6 carried it as "wire or remove".

It was not, in fact, an open question. **D-P4 already decided it** on
2026-09-26 under owner delegation: "ZDIL — ship and wire (P5)". So removal
was off the table, and CLAUDE.md's "delete the path you replaced" does not
apply either: nothing replaced ZDIL, it was never built out.

The real question was *which end to wire first*, and that one matters.

## 2. Decision

**Wire the consuming end first.** The client holds live ZDIL parameters,
refreshes them only at the point a consensus becomes verified, and spends
them on the data path. Producers — relay telemetry, signed knowledge deltas,
DirAuth aggregation — stay dormant.

Three reasons, in order of weight:

1. **The bound is the security property, and it belongs on the consumer.**
   ADR 0026's threat model says the knowledge path is attacker-influenceable.
   What protects the client is `BoundedPoissonLambda` clamping to
   [25, 75] ms (ADR 0024 §3.1) — enforced where the value is *used*, not
   where it is produced. Wiring the consumer first means that clamp is live
   and tested before the first real value exists to clamp.
2. **It cannot regress anything.** With no knowledge state published,
   `ActiveZdilParameters::default_fallback()` is what runs, which is what ran
   before ZDIL existed.
3. **Producer-first would put values on the wire that nothing reads** — the
   dual of the dead code P5-6 exists to remove.

### A root is a commitment, not the state it commits to

A consensus carries `merkle_knowledge_root`: 32 bytes of commitment. The
knowledge state itself is fetched separately and checked against that root
(`zdil::sync`). That fetch does not exist yet.

So when a consensus advertises a root, this implementation **keeps the
fallback and says so loudly**. It does not adopt. There is deliberately no
code path from a bare root to a live parameter — only
`adopt_verified_knowledge_state`, which takes a state the caller has already
checked, and re-clamps it anyway rather than trusting that check.

Treating "a root is present" as evidence that parameters are legitimate is
precisely the inference an attacker who can influence the consensus would
want a client to make. The refusal is the feature, and it has a test.

### The Poisson hold is off by default, for latency and not for safety

ADR 0024's Poisson mixing delay is a mixnet-grade latency budget, not a
jitter tweak: the bounded default mean is **40 ms**, against the **0–5 ms**
uniform jitter it replaces on the outbound path. Turning it on is a real
anonymity gain — uniform jitter blurs the arrival process, a memoryless
exponential hold is what actually breaks the timing correlation — bought
with a roughly 16x increase in mean per-packet hold.

That is the same shape of trade as P2-14's emission scheduler, and it gets
the same treatment: a config switch (`zdil_poisson_mixing`), default off,
until the latency cost is measured rather than assumed.

`ZDIL_MIXING_MAX_HOLD` (250 ms) clamps the exponential tail. At a 75 ms mean
about one packet in 22 000 would otherwise wait over a second, which reads
to a user as a hung connection. The ceiling is more than 3x the largest
permitted mean, so it truncates only the far tail and leaves the
distribution the mixing depends on intact.

## 3. Alternatives rejected

**Delete ZDIL.** Contradicts D-P4, and discards eight Approved ADRs plus
~10 000 lines of implemented, tested, reviewed work. Deleting would itself
need an ADR superseding 0019–0026 — a bigger decision than the cleanup it
was filed under.

**Leave it dead until the whole pipeline lands.** This is what P5-6 was
complaining about. Dead code is not free: it compiles, it is audited, it
appears in coverage, and it rots. Wiring the safe end now shrinks what is
left to land, and makes the remaining work visible as a gap rather than as
a pile.

**Adopt parameters from the root optimistically and verify later.** Turns
the consensus into a direct parameter channel with no integrity check —
exactly what ADR 0022's delta authentication and ADR 0023's Merkle root
exist to prevent.

**Wire it to the emission scheduler instead of the jitter site.** The
scheduler paces cells onto fixed slots (§12.3 rule 4: the rate must not
track demand). A per-packet Poisson hold is a different mechanism at a
different layer; stacking them without thought would mean two independent
delays on one packet. The jitter site is the one this replaces.

## 4. Consequences

  * `PoissonDelay::sample_with_zdil_params` — the dead entry point P5-6
    named — now has a real caller, and `zdil` is reachable from both
    `directory.rs` and `daemon.rs`.
  * With the switch off (the default) the outbound path behaves exactly as
    before: a 0–5 ms uniform hold.
  * The parameters in force are always the fallback until the producer side
    lands, and the code says so rather than implying adaptation is happening.
  * **P5-6 is not fully closed by this.** What remains is the producer
    pipeline (ADRs 0020–0023: relay telemetry → privacy filter → signed
    delta → DirAuth aggregation → root publication), the knowledge-state
    fetch and verification (`zdil::sync`), and the canary rollout controller
    (ADR 0025). `transport_selector.rs`'s ZDIL-taking entry points remain
    dead because that module is itself unwired under P5-4.
  * The measurement that would let `zdil_poisson_mixing` default on:
    round-trip latency and throughput with the hold at 25, 40 and 75 ms,
    against the correlation resistance each buys. That belongs with P1-8's
    live-traffic work, where a latency number can honestly be taken.

## 5. Open

Whether the Poisson hold and the P2-14 emission scheduler should both be
able to run at once. Each delays a packet on its way out, and together they
compose into a distribution neither ADR analysed. Today both default off, so
nothing is decided by accident — but before either flips, the interaction
needs an answer, and it may be that the scheduler subsumes the hold entirely.

---

## 6. Amendment, 2026-09-30 — the commitment can now be opened

§4 listed "the knowledge-state fetch and verification (`zdil::sync`)" among
what remained. That step now exists, which changes the honest description of
the consuming end from *unreachable* to *reachable but off by default*.

### 6.1 What was added

`src/zdil/fetch.rs`. Given a root and period from an already-verified
consensus, it fetches the knowledge snapshot the root commits to, hands it
to `KnowledgeSnapshotVerifier::verify_snapshot_raw`, and calls
`adopt_verified_knowledge_state` if and only if that returns `Ok`. It is
wired into `DirectoryClient::fetch_nodes` — after the consensus verifies,
never before — behind `zdil_knowledge_sync` / `ZERO_ZDIL_KNOWLEDGE_SYNC`,
default off.

Before this, `adopt_verified_knowledge_state` had no caller outside tests, so
§3's claim that "there is no code path from a bare root to a live parameter"
was true in the trivial way: there was no code path to a live parameter at
all. It is now true in the intended way — there is a path, and it runs
through verification.

### 6.2 Why the fetch is a separate request, and separately verified

The knowledge state is not in the signed consensus document; the document
carries a 32-byte commitment to it. So opening that commitment means
trusting a second response from the directory, and ADR 0026 is explicit that
the knowledge path is attacker-influenceable. Three things follow, all
implemented:

  * The root and period are read **only** from a document that
    `verify_consensus_raw` accepted. `DirectoryClient` records them at the
    same place it calls `apply_consensus_knowledge_root`, which is the one
    line a rejected document cannot reach.
  * The response body is read with a hard ceiling applied *as bytes arrive*
    (`MAX_KNOWLEDGE_SNAPSHOT_BYTES`, 512 KiB), chunk by chunk.
    `Content-Length` is deliberately not consulted: it is a claim by the
    same party that would be lying, and the hot-path rule against unbounded
    allocation from network input applies here as much as in a forwarder.
  * A failed fetch is a no-op, never a partial adoption. Unreachable,
    error status, oversized, unparseable, wrong root, wrong epoch, rollback
    — every one of them leaves in force exactly what
    `apply_consensus_knowledge_root` set when the consensus verified.

### 6.3 A finding: the bound is enforced twice, and the outer one is stricter

Writing the tests turned up something worth recording, because it was not
what §3 assumed. ADR 0024 §3.1's `[25, 75] ms` window is enforced in two
places, and they do different things. `MerkleKnowledgeState::validate`
**rejects** a lambda outside the window as malformed, so a DirAuth majority
publishing 600 000 ms does not move the client to 75 ms — the snapshot is
refused outright and the fallback stays. `ActiveZdilParameters::
from_knowledge_state_safe` then **clamps** whatever does reach it, which
matters only for a caller that adopts without going through the verifier.

Both are kept. The clamp is not redundant: it is what makes
`adopt_verified_knowledge_state` safe to call from a future producer-side or
test path that has not been through `verify_snapshot_raw`. Both behaviours
are now pinned by tests, so neither can be removed as dead belt-and-braces.

### 6.4 Why default off

One extra request per consensus refresh, to a directory the client is
already talking to, adds no new party — so the argument for off is not about
exposure. It is that until the DirAuths publish a root the request can only
fail, and nothing should begin consuming an attacker-influenceable input by
accident. With the switch off the client runs on the compiled-in fallback,
which is what it did before ZDIL existed.

### 6.5 What P5-6 still does not have

  * **The producer half** (ADRs 0020–0023): relay telemetry → privacy filter
    → signed knowledge delta → DirAuth aggregation → root publication. No
    DirAuth in this tree computes a `merkle_knowledge_root`, so in practice
    every consensus still carries `None` and the consuming end idles on the
    fallback. `TelemetryPrivacyPipeline`, `EphemeralRingBuffer`,
    `KnowledgeDeltaSigner`/`Verifier` and `DirAuthKnowledgeAggregator` remain
    referenced only within `src/zdil/`.
  * **Tier 2 persistence.** This step uses the pure
    `KnowledgeSnapshotVerifier`, not `KnowledgeStateSynchronizer`, so a
    verified state is held in memory for the life of the process and not
    committed to the multi-tier store. `KnowledgeStateSynchronizer` and
    `MultiTierMemoryStore` are therefore still unwired. That is a cache, not
    a correctness property — a restart re-fetches — but it is the next thing
    to wire, not a thing that is done.
  * **The canary rollout controller** (ADR 0025).
  * §5's open question is unchanged: the Poisson hold and P2-14's emission
    scheduler still must not be assumed composable.
