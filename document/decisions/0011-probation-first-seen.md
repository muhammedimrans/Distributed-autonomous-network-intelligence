# 0011 — Probation first-seen tracking (`first_seen_period`)

**Date:** 2026-08-14
**Status:** Accepted, **never implemented, superseded by ADR 0030** — D-A6 / ADR 0049 (2026-10-01). `first_seen_period` has no occurrences anywhere in `src/`. An Accepted ADR that was never built reads, to anyone scanning statuses, as a property the protocol has; it does not have it. ADR 0030 extends this single boolean window into a five-state machine, so there is one place to look rather than two.
**Affects:** new sibling field `first_seen_period: u64` on `ConsensusVoteContent`/`ConsensusDocument` (`dirauth/vote.rs`, `dirauth/consensus.rs`); new DirAuth-local persistent state (fingerprint → earliest personally-observed period, write-once); new consensus param `probation_period_days` in `PARAM_DEFAULTS`; `directory.rs` gains a pre-weighting exclusion filter — does **not** touch the frozen §2.3 field set otherwise, `RelayDescriptorContent`/`RelayListing`, or any wire packet type/cell format
**Spec sections:** architecture §3.3 (admission pipeline — probation, this ADR's subject), §2.6 (consensus params table — new `probation_period_days` row); ADR 0005 (aggregation precedent — k-of-n threshold reused, NOT median-based); ADR 0010 §6 (DirAuth-local-state precedent, narrowly — see §1, the analogy does not extend to §7); F-056 (the finding this ADR resolves)
**Does not affect:** role-eligibility gates (mix/guard/exit age×reputation thresholds, architecture §3.3) — reuses `first_seen_period` for the age component but is explicitly out of this ADR's implementation scope, its own follow-up finding once this ADR is Accepted; `RelayDescriptorContent`/`RelayListing`'s existing field set (no new relay-declared field — `published` remains unused for this purpose, see Alternatives); `apply_rep_filter()`'s existing multiplicative factors (bandwidth/reputation/stake) — probation is a separate filter stage, not a fourth factor in that chain; wire packet types or cell geometry

---

## Context

Architecture §3.3's admission pipeline requires 7 days at "Untrusted weight" — a binary exclusion, zero path weight, not a continuous factor — before a new relay enters normal path selection, plus separate reputation×age thresholds for role eligibility (mix ≥25 rep/≥3 days, guard ≥40 rep/≥14 days/≥95% uptime, exit ≥50 rep/≥14 days/signed exit-operator agreement).

F-056 (`document/V3_MASTER.md`, 2026-08-13) found this has no prior investigation and no implementation, and identified three specific problems, load-bearing for this draft:

1. No mechanism exists anywhere in this codebase to determine "how long has this relay existed" trustworthily.
2. Self-reported age (`RelayListing.published`) is Sybil-defeating if trusted: the field is unwritten in production, has unspecified republish-vs-first-seen semantics, and a relay backdating it would trivially skip the entire probation window — the exact attack probation exists to prevent.
3. Probation's binary-exclusion semantics are structurally incompatible with `directory.rs::apply_rep_filter()`'s existing multiplicative weighting chain: that chain's deliberate `.max(1.0)` floor (which exists specifically so bandwidth/reputation/stake never fully exclude a node, only deprioritize it) would silently neutralize a naively-added probation factor, defeating the mechanism's entire purpose while looking like it compiles and runs correctly.

This ADR resolves all three: a DirAuth-attested, k-of-n-resistant `first_seen_period`, a stated aggregation rule with its own adversarial justification, and an explicit consumption model as an exclusion filter, not a weight.

---

## Decision

### 1. Mechanism — DirAuth-computed, k-of-n-supported oldest observation

Each DirAuth maintains local persistent state: fingerprint → earliest period it has personally observed that relay in a consensus it participated in, written once per fingerprint, never updated once set.

This is not "when did the relay actually first appear" — that is unknowable in absolute terms for a DirAuth joining the network late. It is "the earliest period this DirAuth can personally attest to having seen this relay," which is the honest, verifiable claim actually available.

The local-state shape (DirAuth-local persistent storage, not specified further by this ADR) matches ADR 0010 §6's closing line: *"The cache itself... is DirAuth-local state, not specified further by this ADR."* The analogy stops there and does not extend to §7: ADR 0010's cache is invalidated and re-derived on a specific trigger (endpoint IP change, since AS/provider/country can legitimately change when a relay relocates). `first_seen_period` has no invalidation case at all — it is write-once, a monotonic fact, not a cache with a refresh rule. There is nothing analogous to relocation for "the first period I saw this relay."

### 2. Schema — new sibling field, `families`-shaped

Vote field: `first_seen_period: u64`, sibling to `network_attribution`/`families`/`revocations` on `ConsensusVoteContent`/`ConsensusDocument`, present for every fingerprint the voter includes in `relays[]` — see §4, this is a hard requirement, not best-effort.

### 3. Aggregation — k-th order statistic, stated in its own terms

For each fingerprint with ≥k reporting voters (guaranteed by ADR 0005's existing relay-inclusion rule — see §4): sort all reported `first_seen_period` values ascending; the consensus value is the k-th smallest (equivalently: the smallest value X such that at least k voters report `first_seen_period ≤ X`).

This is explicitly **not** specified as "reuse `lower_median()`." It is a distinct order statistic, justified entirely by k-of-n adversarial resistance: a minority of fewer than k voters cannot push the result to a false-older value, because moving the k-th order statistic requires at least k voters to actually support the claim. `lower_median()`'s existing justification (`dirauth/consensus.rs`'s own comment: "anti-inflation") is a different property, for a different attack direction, applied to numeric tuning parameters. The two computations coincide at today's n=5/k=3 (lower median of 5 values is index 2, which is also the 3rd-smallest, which is k) but are not structurally equivalent and MUST NOT be assumed to remain equal if `DIRAUTH_COUNT` or the threshold formula ever changes. Implementation MAY share sort-and-index code with `lower_median()` if convenient; MUST NOT cite `lower_median`'s justification as this rule's justification.

Sanity bound: a reported `first_seen_period` that is in the future relative to the current period, or predates the network's own genesis period, is rejected — that voter's report for this field is excluded from the order-statistic computation for this fingerprint, same "malformed input, discard, don't propagate" discipline as every other validated field in this project. This does not affect the same voter's other fields or the relay's own inclusion eligibility.

### 4. Hard requirement on vote construction

Every DirAuth's vote-construction logic MUST emit `first_seen_period` for every fingerprint it includes in `relays[]` — worst case, its own current period, if this is the first time it is observing that fingerprint. This is not a soft or optional field. A relay that clears ADR 0005's ≥k-voter inclusion threshold is guaranteed, by this requirement, to also have ≥k voters reporting `first_seen_period`, so §3's aggregation never faces an insufficient-data case for any included relay.

### 5. Consumption — exclusion filter, not a weight factor

The candidate pool assembly (`directory.rs`, wherever the pool is built before weighting — e.g. alongside `select_path()`/`apply_rep_filter()`) applies:

```
exclude relay where (current_period - consensus_first_seen_period) < probation_period_days * 24
```

`probation_period_days` is a new consensus parameter (`PARAM_DEFAULTS`, default 7, matching §3.3's stated 7-day probation), named and unit-converted at the call site exactly like the existing `guard_lifetime_days()` → `guard_lifetime_secs` precedent (`guard.rs`) — the param itself stays in days; the day→period conversion (`* 24`, since one consensus period is one hour by construction — `dirauth/consensus.rs::validity_window()`'s `period.saturating_mul(3600)`) happens where it's consumed, not baked into the param.

This runs as a `.filter()` step alongside the existing `online`/`!blacklisted` filters, **before** `apply_rep_filter()`'s multiplicative weighting — never inside that chain. A probationary relay is not deprioritized, it is absent from the weighted pool entirely, matching §3.3's literal "zero path weight" text.

Role-eligibility gates (mix ≥25 rep/≥3 days, guard ≥40 rep/≥14 days/≥95% uptime, exit ≥50 rep/≥14 days/+agreement) are a separate, later gate — reusing this same `consensus_first_seen_period` value for the age component, but distinct from probation and out of this ADR's implementation scope. Record as its own follow-up finding once this ADR is Accepted, not silently bundled into probation's landing.

### 6. Honesty section (ADR 0009 standard)

**This DOES provide:** k-of-n resistance against a minority of DirAuths (fewer than k) falsely claiming a relay is older than it actually is — the Sybil-relevant attack this mechanism exists to prevent (making a new relay look established enough to skip probation).

**This does NOT provide:** protection if ≥k DirAuths collude to falsely age a relay — the same baseline compromise assumption as every other trust property in this project (architecture D-09: "requires ⌈n/2⌉+1 DirAuth compromise"), not a new or weaker assumption specific to this mechanism.

**Also worth stating plainly:** this scheme's accuracy is bounded by when DirAuth observation begins, which is itself bounded by §3.3's own pipeline — a relay only enters any DirAuth's tracking once it publishes its descriptor as part of admission, and that publication is the trigger for DirAuth-side observation to start. `first_seen_period` measures time-since-first-DirAuth-observation, not time-since-the-relay-process-first-ran on the operator's hardware — these are expected to coincide closely under the stated pipeline, but the mechanism attests to the former, not the latter.

---

## Alternatives rejected

| Option | Why not |
|---|---|
| Self-reported `published` timestamp, trusted as-is | Trivially defeats Sybil-resistance — a relay backdating its own descriptor skips probation entirely, the exact attack this mechanism exists to prevent |
| Plain minimum across all voters (no threshold) | A single malicious or compromised DirAuth can claim an arbitrarily old `first_seen_period` and win outright — no k-of-n check protects against this, unlike everywhere else in this project |
| Multiplicative probation factor inside `apply_rep_filter()` | That chain's deliberate `.max(1.0)` floor exists to keep bandwidth/reputation/stake from ever fully excluding a node — reusing it for probation would silently neutralize probation's "zero path weight" requirement while still compiling and running |
| Reuse `lower_median()`'s existing aggregation, citing its "anti-inflation" rationale | Coincidentally produces the same number at today's n=5/k=3 but is justified by an unrelated property (resisting a coalition pushing a tuning parameter up at a tied boundary); would silently stop matching this mechanism's actual security requirement if `DIRAUTH_COUNT`/threshold ever changed |
| Unanimous agreement on `first_seen_period` (ADR 0005 §4.1 identity-field style) | Disproportionate — DirAuths joining the network at different times will legitimately report different observation windows; requiring exact agreement would make the field impossible to aggregate for any relay older than the network's newest DirAuth |

---

## Consequences

- **Accepted:** `first_seen_period` schema (§2), aggregation rule (§3), the vote-construction requirement (§4), and the exclusion-filter consumption model (§5) are frozen-tier, binding on `dirauth/vote.rs`/`dirauth/consensus.rs`/`directory.rs` the same way ADR 0005/0010 bind those files.
- Implement: `first_seen_period` field on `ConsensusVoteContent`/`ConsensusDocument`; per-fingerprint DirAuth-local write-once state; k-th-order-statistic aggregation per §3, stated in its own terms per the explicit note there; `probation_period_days` added to `PARAM_DEFAULTS` (default 7); the exclusion filter in `directory.rs`, structurally separate from `apply_rep_filter()`; vectors before code, per CLAUDE.md rule 3.
- Role-eligibility's age component (§5's closing paragraph) is a **separate follow-up** once this ADR is Accepted — its own finding, not part of this ADR's landing, same staging as ADR 0007/0009/0010 kept schema and downstream consumption apart.
- F-056 closes once §1–§5's design questions are implemented; the two structural findings F-056 raised (exclusion-not-weight, DirAuth-attested-not-self-reported) are both resolved by this ADR's decisions, not left open.

---

## Open for reviewers (non-blocking if defaults below are OK)

1. `first_seen_period` as `#[serde(default)]` on `ConsensusVoteContent`/`ConsensusDocument`, matching `network_attribution`'s exact precedent for backward compatibility with pre-existing vector fixtures — draft recommends yes, no objection expected.
2. `probation_period_days` default of 7, taken directly from §3.3's stated value — not itself a new design choice, flagged only because every `PARAM_DEFAULTS` entry's default is worth a reviewer's explicit sign-off per this project's existing convention.
