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
