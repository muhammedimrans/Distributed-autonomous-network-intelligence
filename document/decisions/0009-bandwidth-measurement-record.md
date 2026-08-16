# 0009 — Bandwidth `MeasurementRecord` scaffolding (narrow 2H)

**Date:** 2026-08-08  
**Status:** Accepted  
**Affects:** documented DirAuth-local measurement record shape only;
inventory intent for `dirauth/measure.rs` as a **schema/module scaffold**,
not a live probe path  
**Spec sections:** architecture §16.4 (proof-of-relay, layer 2); §3.2
(`measured_mbps` source claim); ADR 0005 §4.1 (`measured_mbps` Aggregate
median — **unchanged**)

**Does not affect:** consensus document schema, vote schema, Aggregate
behaviour, `spec/wire.md` packet types, path selection, payouts.

---

## Context

Architecture §16.4 layer 2 asserts that DirAuths build probe circuits
“indistinguishable from user traffic” and that consensus `measured_mbps`
comes only from that measurement. Step 0 (Phase 2 Part 3, 2H) established:

- That sentence is a **requirement assertion**, not a probe construction.
- §16.4 opens with an explicit faucet admission: self-reported bandwidth
  is a faucet; **“No scheme fully solves this.”** Four layers make fraud
  uneconomic; residual reward-fraud risk remains Medium (§17.3).
- Aggregate today (ADR 0005) takes a **lower median of voter-supplied
  `measured_mbps` integers**. Nothing requires a probe to have occurred.
  Fabricated values that enough authorities agree on enter consensus.

Inventory lists `dirauth/measure.rs` as “Bandwidth probes indistinguishable
from user traffic.” Reading that as “ship a production probe system in
Phase 2” would overclaim against the architecture’s own honesty. Same
instinct as ADR 0007’s security section: freeze what we can freeze without
pretending the hard problem is closed.

**Phase-2 scope for 2H is therefore narrow:** agree a **MeasurementRecord**
data shape so a future probe design has somewhere to land results — not
build the probe, not bind records into votes, not change Aggregate.

---

## Decision

### 1. `MeasurementRecord` — documented data shape (FROZEN when Accepted)

A DirAuth-local (or offline-tool) record of **what would be stored if/when
a probe runs**. Not a wire packet type. Not a vote field. Not an input to
`aggregate()` under this ADR.

```jsonc
{
  "version": 1,
  "target_fingerprint": "b2:<64 hex>",   // relay identity fingerprint
  "measured_at_unix": 3306034800,        // u64 unix seconds (probe end or sample time)
  "duration_ms": 5000,                   // u64 probe duration
  "throughput_mbps": [412.0, 408.5],     // one or more throughput samples
  "latency_ms": [42.0, 39.5, 44.0]       // one or more latency samples
}
```

| Field | Type | Meaning |
|---|---|---|
| `version` | u32 | Record schema version; this ADR freezes **1**. |
| `target_fingerprint` | string | Target relay fingerprint (`b2:` + hex), same form as consensus listings. |
| `measured_at_unix` | u64 | Unix time associated with the measurement (typically probe completion). |
| `duration_ms` | u64 | Probe duration in milliseconds. |
| `throughput_mbps` | array of f64 | Throughput sample(s) in Mbps; MUST be non-empty when a record is written. |
| `latency_ms` | array of f64 | Latency sample(s) in milliseconds; MUST be non-empty when a record is written. |

**Normative for this ADR:** field names, types, and the “scaffolding only”
rules in §2. Exact JSON encoding / JCS canonicalization of records is
deferred until a consumer (F-022) needs deterministic hashing — do not
invent vote-binding hash rules here.

Optional future fields (probe circuit id, path fingerprints, method id,
error/abort codes) are **out of version 1**. Adding them requires a later
ADR or a `version` bump with explicit compatibility rules.

### 2. Honesty — what this does **not** claim (ADR 0007 standard)

**This record format does NOT solve fabrication.**  
**It does NOT require or verify that a probe actually occurred.**  
**It MUST NOT be presented as closing architecture §16.4’s faucet problem.**

A `MeasurementRecord` is evidence-shaped documentation of *intent* for
future instrumentation. Anyone can write a file matching §1 without
sending a cell. Publishing or storing records without F-021/F-022 does
not make `measured_mbps` more trustworthy than it is today.

The format exists so that when a real probe mechanism is designed later,
there is an **agreed record shape to bind into votes** (or other
attestation), rather than inventing the schema under time pressure
alongside the harder indistinguishability and fraud-resistance problems.

Same honesty class as ADR 0007 §5 (SRV last-revealer / 2^b): state the
limit explicitly; do not let inventory wording inflate the claim.

### 3. Deferred findings (tracked separately — not this ADR)

Record in `document/V3_MASTER.md` when this ADR is Accepted:

#### F-021 — Live DirAuth bandwidth probe construction

Circuit path, cover-traffic / padding interaction, and
indistinguishability from user traffic. Genuinely needs its own careful
design pass and likely its own future ADR. **Out of scope for what makes
Phase 2 “done.”** Inventory’s “indistinguishable probes” line points here,
not at this ADR’s record scaffold.

#### F-022 — Binding measurement records into votes with fraud resistance

Attestation, challenge-response, cross-DirAuth correlation, or whatever
mechanism is eventually chosen so that `measured_mbps` is not a naked
integer. **This is where the real security work lives; it is not designed
yet.** Until F-022 lands, Aggregate behaviour remains ADR 0005 as-is.

### 4. Aggregate / `measured_mbps` — no behaviour change

This ADR **does not** change `aggregate()`’s current
median-of-voter-supplied-`measured_mbps` behaviour. ADR 0005 §4.1 remains
normative. Narrow 2H adds a data shape for future use; it does **not**
change how `measured_mbps` flows into consensus today.

No new vote fields. No new consensus fields. No `RECEIPT` (`0x0F`) layout
work under this ADR (bilateral receipts are §16.4 layer 1 — separate).

### 5. Implementation landing (after Accept — thin)

1. Document the record in architecture cross-ref or a short
   `document/` / module doc comment; optional `src/dirauth/measure.rs`
   with types + (de)serialize helpers and vectors for the JSON shape
   only — **no network I/O, no circuit build, no Aggregate hook**.
2. Add F-021 and F-022 to `document/V3_MASTER.md`.
3. Inventory note: `measure.rs` scaffold ≠ live probes (F-021).

---

## Alternatives rejected

| Option | Why not |
|---|---|
| Full live probe system in Phase 2 | Overclaims vs §16.4’s own “no scheme fully solves this”; indistinguishability needs a dedicated design pass (F-021) |
| Bind records into votes now without attestation design | Would pretend F-022 is solved; worse than naked integers if it looks verified |
| Change Aggregate to prefer records over vote integers now | No fraud resistance yet; behaviour change without security gain |
| New wire packet type for probes in this ADR | Probe construction deferred (F-021); no packet without a path design |
| Skip the record and wait for F-021+F-022 together | Forces schema invention under the harder problems; scaffolding is cheap and honest |

---

## Consequences

- **Accepted:** Record shape frozen; F-021/F-022 tracked in
  `document/V3_MASTER.md`. Thin schema-only `measure.rs` landing may
  follow separately; Phase 2 2H closes on “record shape agreed + honesty +
  deferred findings,” not on working probes.
- Architecture §16.4 layer 2 remains an **aspiration** until F-021/F-022;
  this ADR does not rewrite §16.4 prose (optional later editorial: point
  at ADR 0009 + F-021/F-022 — not required to Accept).

---

## Open for reviewers (defaults if no objection)

1. `version: 1` field set exactly as §1 (fingerprint, timestamp, duration,
   throughput array, latency array).
2. f64 samples acceptable for v1 scaffolding; integer fixed-point can
   wait for F-022 if vote-binding needs bit-exact consensus input.
3. F-021 / F-022 numbering and deferral text as above.
