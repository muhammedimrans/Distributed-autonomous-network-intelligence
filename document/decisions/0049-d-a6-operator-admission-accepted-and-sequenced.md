# ADR 0049 — D-A6 resolved: the operator-admission cluster is accepted, and sequenced

Status: Accepted
Date: 2026-10-01
Decided: under owner delegation, on the standing instruction that decisions needed to make progress may be taken and recorded.
Resolves: D-A6. Unblocks P2-9, P6-6; reclassifies ADR 0011.
Changes status of: ADRs 0029, 0030, 0031, 0032, 0033 (Proposed → Accepted, with sequencing).

## 1. What D-A6 was actually asking

Two unrelated halves were filed under one item.

**ADR 0035 (diversity override)** was already `Accepted — implemented`: the
compile-time `testnet-unsafe-diversity` feature and the four `ZERO_V3_TEST_*`
overrides ship in `path_selection::DiversityTestOverride`. There was nothing
left to decide; the item only needed closing. It still carries its own
removal condition — the override goes when Mix2 and Exit are re-homed to
distinct `/16`s — and this ADR does not touch that.

**ADRs 0029–0033 (operator admission)** were five coherent, mutually
dependent Proposed ADRs with no decision recorded. That is the real question.

## 2. The finding that decides it

`DiversityValidator`'s Rule 2 is "operator family mutual exclusion". It
reads like Sybil resistance. It is not.

`family` is **self-declared**: it arrives verbatim from the relay's own
submitted descriptor (`dirauth/intake.rs:66` — `family: desc.family.clone()`),
and nothing binds a relay to an operator. An adversary running N relays
declares no family, and Rule 2 is vacuous against precisely the party it
exists to stop. This is the long-known Tor `MyFamily` weakness, reproduced
here.

So the honest reading of the current admission stack is: the only working
Sybil pressure is Rules 3–5 (subnet `/16`, AS, hosting provider) — and those
are themselves only as strong as the `network_attribution` the DirAuths
publish, which the testnet does not publish at all (ADR 0010). One operator
renting across three hosters defeats all of it.

That is what ADRs 0029/0031/0033 fix, and it is why the cluster is accepted
rather than deferred: without a verifiable operator identity there is no
operator-level defence in this protocol at all, only the appearance of one.

**Recorded in code, not just here.** Rule 2 now carries a comment saying what
it does and does not guarantee, and two tests pin both directions:
`rule_2_does_not_catch_an_operator_who_declares_no_family` and
`rule_2_does_catch_an_operator_who_declares_their_family`. A limitation
written only in prose can quietly stop being true; one written as a passing
test cannot.

## 3. Decision

All five are **Accepted**, in this order, with one implementation deferred.

**3.1 ADR 0029 (operator identity + delegation certificate) and ADR 0033
(operator_id visible in consensus) — Accepted, build first.** They are the
foundation: 0031 has nothing to key on without them, and they are what turns
Rule 2 from honest-operator-only into a real constraint. 0033's choice of an
opaque, KYC-blind `operator_id` is the right one and this ADR does not
reopen it.

**3.2 ADR 0031 (N = 5 node cap) — Accepted, immediately after 0029/0033.**
The extension point already exists and is already wired: `validate_candidate`
calls `policy(&rederived)` at step 19 of 21, today exercised only by a no-op
`accept_policy` in tests. The cap is the first real policy, and computing it
fresh from the aggregated consensus rather than from authority-side
bookkeeping is correct — it keeps the property independently auditable.

**3.3 ADR 0030 (probation / membership_state) — Accepted in principle,
implementation deferred.** The design is sound and it correctly extends ADR
0011 rather than redoing it. But probation has no bite on a four-relay
testnet and real cost: quarantining every new node, on a network that needs
new nodes, slows the only thing that would make the rest of this cluster
matter. **Deferred until a stated relay-count threshold exists.** Setting
that number is a governance call, not an engineering one, and inventing it
here would be the kind of implicit decision this project keeps finding and
unpicking.

**3.4 ADR 0032 (production prober) — Accepted, lowest priority of the five.**
Measured weight matters once relays' capacities differ enough for weighting
to change path selection. `dev_measure.rs` stays what its own doc comment
says it is — a dev-only TCP echo, never a basis for slashing — and must not
be promoted to fill this gap.

**3.5 ADR 0035 — unchanged.** Already Accepted and implemented; D-A6's other
half is closed by saying so.

## 4. Two things the decision also has to say

**4.1 ADR 0011 is Accepted with zero implementation.** `first_seen_period`
has no occurrences anywhere in `src/`. An Accepted ADR that was never built
reads, to anyone scanning statuses, as a property the protocol has. It does
not have it. ADR 0011 is hereby marked **superseded by ADR 0030**, which
extends its single boolean window into the five-state machine, so there is
one place to look rather than two, and neither of them implies a shipped
feature.

**4.2 "Stake" is not designed anywhere.** P2-9 is titled "Probation, stake
and measured-weight admission". None of ADRs 0029–0033 proposes a stake
mechanism — the word does not appear in any of them. Either the title is
wrong or there is an economic mechanism being implied that nobody has
specified. **Decision: drop "stake" from P2-9.** A roadmap item naming a
mechanism with no design behind it is worse than a gap, because it reads as
planned work. If stake is wanted it needs its own ADR, and an economic
mechanism in an anonymity network needs one with care — a stake visible
enough to enforce is a stake visible enough to deanonymise an operator.

## 5. What implementation will require, beyond the ADRs

ADRs 0030 and 0033 each add a **consensus sibling field**
(`membership_state`, `operator_id`). That is a consensus-schema change, so
beyond the ADRs they already have, each needs a **test vector written before
implementation** — `spec/vectors/consensus_aggregate.json` and
`consensus_verify.json` will both need updating, and the vector comes first.
Noting it here so the sequencing in §3 is not mistaken for permission to
start coding at 0029 and discover the vector requirement at 0033.

## 6. Consequences

  * P2-9 is unblocked, with a defined build order and one part explicitly
    deferred rather than silently skipped.
  * P6-6 can close: ADRs 0029–0033 move to Accepted here, and ADR 0011's
    status is corrected.
  * Rule 2's real guarantee is now stated in the code and pinned by tests,
    so the gap is visible to the next reader whether or not they find this
    ADR.
  * Nothing is implemented by this ADR. It is a decision record; the code
    change it carries is the comment and the two tests in §2.
