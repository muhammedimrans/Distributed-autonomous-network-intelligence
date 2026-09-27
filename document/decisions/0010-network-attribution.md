# 0010 — DirAuth-computed AS/provider/country diversity (`network_attribution`)

**Date:** 2026-08-12
**Status:** Accepted
**Affects:** new sibling field on `ConsensusVoteContent`/`ConsensusDocument` (`dirauth/vote.rs`, `dirauth/consensus.rs`); new normative schema text in `spec/wire.md`; architecture §4.1 wording (action item below); does **not** touch the frozen §2.3 field set otherwise, `RelayDescriptorContent`/`RelayListing`, or any wire packet type/cell format
**Spec sections:** architecture §4.1 (diversity rules 4/5, country rule), §2.3 (consensus schema — new sibling field only), §2.2 (DirAuth operator requirements); ADR 0005 §4.1 (identity-field agreement discipline — contrasted with, NOT reused; §4's 2026-08-12 correction below explains why they diverge), §4.3 (set-union discipline — also not reused, see §4 below); F-038 (decision this ADR implements); F-034/F-039 (referenced, partially addressed)
**Does not affect:** `RelayDescriptorContent`/`RelayListing`'s existing field set (no relay-declared AS/provider/country field is added); `bandwidth`/`measured_mbps` or ADR 0009's scope; `directory.rs::diversity_narrow`'s actual check logic (implementation wiring is a separate follow-up after Accept, same staging as ADR 0007/0009); wire packet types or cell geometry (`spec/wire.md` §§1–4, 6–7 unchanged)

---

## Context

F-038 (`document/V3_MASTER.md`, decided 2026-08-11) already settled that AS/provider/country data used for §4.1's diversity rules 4 and 5 (and the guard/exit same-country rule) MUST come from trusted, DirAuth-side computation — relay self-declaration MAY be kept as informational data but MUST NOT be sufficient to satisfy a diversity constraint. Step 0 (this session, same date) investigated the mechanism and reported four findings, load-bearing for this draft:

1. This codebase already has a **working**, not aspirational, precedent for "DirAuth computes something itself and contributes it via its own vote": `families: Vec<Vec<String>>` on `ConsensusVoteContent`/`ConsensusDocument` (`vote.rs:44`, `consensus.rs:84`), populated per-DirAuth from detection heuristics (architecture §4.1 rule 2: "shared contact, shared stake source, correlated uptime"), reconciled at `aggregate()`. Bandwidth's `measured_mbps`, by contrast, is aspirationally "DirAuth-measured" per its doc comment (`descriptor.rs:72`) but is structurally relay-supplied at descriptor-signing time (`descriptor.rs:191–199`) with no independent-verification bridge anywhere in `src/dirauth/` — ADR 0009 already admits this gap explicitly (F-021/F-022, undesigned). This ADR follows `families`' working shape, not bandwidth's unbuilt one.
2. Architecture §4.1 rule 5 already names a "consensus provider table" in prose. No such structure exists today — not in §2.3's own frozen JSON example, not in the `ConsensusDocument`/`ConsensusVoteContent` Rust structs, not in `spec/` (which does not define the consensus document's internal schema at all — the same gap F-039 already recorded for `revocations`).
3. §4.5 requires path selection to run entirely client-side against the already-fetched, already-verified consensus document, with no additional network call. Any AS/provider/country data a client needs to enforce §4.1 rules 4/5 must therefore travel *inside* the consensus document — it cannot be "computed fresh, never carried in the signed document," despite that being a real option on paper.
4. `directory.rs:806–809` already documents AS/geoip data as "absent from the descriptor schema entirely" and treats rules 4/5 as a defined-but-unimplemented Part 2 dependency — this ADR is that dependency's design.

This ADR is scoped the same way ADR 0007/0009 are: freeze the schema, aggregation, and operational rules; land a real spec section (this time, partially closing F-039's "architecture-only" gap rather than repeating it); leave `directory.rs::diversity_narrow`'s actual rule-4/5 check logic as implementation to follow once Accepted.

---

## Decision

### 1. Mechanism — DirAuth-computed, never relay-declared

Each DirAuth independently computes AS number, hosting provider, and country for every relay in its own vote, from that relay's own advertised endpoint IP (`descriptor.rs::Endpoint.ip` — already present, already verified as part of the dual-signed descriptor; no new relay-supplied input of any kind). No relay ever asserts its own AS/provider/country in any schema this ADR touches. This is the only one of the three mechanisms Step 0 considered that is unconditionally compliant with F-038's "MUST NOT satisfy diversity constraints" text — there is no self-declared value in the loop to fail to verify, and no partially-checked claim that could pass through unexamined for the relays a DirAuth didn't get around to sampling.

### 2. Schema — new sibling field, `families`-shaped

New field, present on both `ConsensusVoteContent` and `ConsensusDocument`, sibling to `relays`/`families`/`revocations` (not a field on `RelayListing`):

```jsonc
"network_attribution": [
  {
    "fingerprint": "b2:<64 hex>",   // matches a relays[] entry
    "as_number": 64512,             // u32, 4-byte ASN (RFC 6793)
    "provider": "example-hosting",  // string; MAY be "" if the dataset has no org mapping for this ASN
    "country": "DE"                 // ISO 3166-1 alpha-2, uppercase
  },
  …
]
```

**Normative rules:**

- Sorted by `fingerprint` ascending (hex after `b2:`), same convention as `relays`, so JCS bytes match across hosts.
- One entry per fingerprint the array has anything to say about. **A fingerprint absent from the array is "unknown on this axis"** — never present with null/empty `as_number`/`country` fields. This reuses the existing "empty/unknown fingerprint never matches anything, on either side" convention already established in `directory.rs:813` for diversity checks, extended from identity to this axis: a diversity check that can't find a fingerprint in `network_attribution` treats it as unknown, never as "diverse by default" or "same by default."
- `provider` MAY be an empty string (the underlying dataset may resolve an ASN without a clean organization name) — `country`/`as_number` MUST NOT be present with a placeholder/sentinel value; if either is unknown, the whole entry is omitted (no partial entries).

Rejects living on `RelayListing`/`descriptor.rs`: doing so would mean the relay itself carries (and signs) a field the mechanism above explicitly does not let it author, which is confusing at best and a footgun for a future reader at worst (see Alternatives).

**Spec landing:** new subsection in `spec/wire.md`, after §5.3 (`CONSENSUS_RESP`), documenting `network_attribution`'s schema and the "absent = unknown, never matches" rule as normative. This is a **partial** close of F-039's gap, not a full one: it lands this ADR's own new field in `spec/`, it does not backport §2.3's pre-existing fields (`relays`, `families`, `revocations`, etc.) that F-039 already flagged as architecture-only — that remains F-039's own, separately-scoped close-out.

### 3. Data source — local snapshot, never a live per-vote query

Each DirAuth maintains its own local, periodically-refreshed snapshot dataset (Team Cymru IP-to-ASN, MaxMind GeoLite2 or an operator-chosen equivalent covering ASN + country + organization) and performs all lookups against that local copy.

**Normative:** constructing a vote's `network_attribution` entries MUST NOT require a live network call to a third party at vote-construction time. Per Step 0's reasoning: architecture line 12 names "decentralised, permissionless node admission" as one of only two changes justifying v3's major-version bump; coupling every DirAuth's per-period vote construction to a live external API call reintroduces exactly the single-dependency risk that design goal exists to avoid (rate limits, an operator being compelled, an outage — any of which becomes a lever against vote construction network-wide). The snapshot itself is still ultimately third-party-sourced data — that dependency cannot be removed — but the *live coupling* can be, and this ADR requires that it is.

Dataset refresh cadence, provenance tracking, and which specific vendor/dataset a DirAuth chooses are operational choices, not specified further by this ADR — same "schema/rule frozen, mechanism detail left to the operator" treatment ADR 0009 gave the measurement probe itself.

### 4. Aggregation — per-fingerprint quorum agreement, not plain set union, not median

For each fingerprint `fp` that appears in at least one admissible vote's `network_attribution`:

- Collect the `(as_number, provider, country)` tuple from every admissible vote that includes an entry for `fp`.
- If **fewer than k** votes include an entry for `fp` → omit `fp` from the consensus `network_attribution` (not enough voters have looked it up yet — expected and harmless, see §6).
- Otherwise, require **byte-identical agreement** (JCS of the tuple) among **at least k** of the including votes. If ≥k agree on one identical tuple → that tuple is `fp`'s consensus entry. If no tuple reaches k agreement → omit `fp`'s entry.
- The consensus `network_attribution` array is exactly the set of fingerprints that reached quorum, sorted per §2.

**Correction (2026-08-12, before any implementation landed):** the original text here claimed this rule "reuses ADR 0005 §4.1's identity-field agreement discipline." That was wrong and has been corrected. ADR 0005 §4.1's actual rule (`consensus.rs`: `if locks.len() != 1 { continue; }` over every including vote's locked-fields hash) is **unanimous agreement among every voter who mentions the relay at all** — a single dissenting voter among five omits the relay, even if the other four agree. This rule is different and deliberately more permissive: **any tuple that reaches k agreement wins**, regardless of how many other, disagreeing votes also propose an entry for the same fingerprint. Concretely: 5 voters propose entries for `fp`, 3 agree on tuple `A`, 1 proposes `B`, 1 proposes `C` — ADR 0005's rule would omit `fp` entirely (3 distinct tuples, not unanimous); this rule includes `fp` with tuple `A` (3 ≥ k).

The two rules diverge in exactly this multi-way-disagreement case, and the choice here is deliberate, not an oversight: AS/provider/country data comes from independent third-party datasets with real, expected vintage skew (§3) — a single stale or slow-to-refresh DirAuth's disagreeing vote is normal, not a security-relevant discrepancy, unlike disagreement about a relay's own asserted identity keys (which IS security-relevant and correctly triggers ADR 0005's stricter all-or-nothing omission). Requiring unanimity here would mean one straggling DirAuth permanently prevents the network from ever agreeing on any relay's classification. This also matches this project's general k-of-n threshold philosophy elsewhere (`DIRAUTH_THRESHOLD` itself is a k-of-n gate, not unanimity) more closely than ADR 0005 §4.1's identity-lock exception does.

This rule is still not §4.3's **plain set-union discipline** (`families`/`revocations`: any single voter's assertion enters the union unchallenged, no counter-check needed). Plain set union was considered and rejected here specifically: `families`/`revocations` tolerate a single voter's claim entering consensus because a wrong or malicious family/revocation claim is bounded in effect (it can only ever make the network *more* conservative — treat two relays as related when they aren't, or a relay as revoked when it isn't isn't a fabrication risk in the same direction). A plain union for AS/provider/country has no such bound: one miscalibrated or dishonest DirAuth could inject an arbitrary classification for any relay with zero counter-check from the other k−1 authorities, which is a strictly worse guarantee than F-038 asked for. Requiring k-agreement (on *some* tuple, not unanimity) closes that while still tolerating ordinary vintage skew.

### 5. Cross-DirAuth disagreement — omit the axis, not the relay

When quorum isn't reached for `fp` (§4), `fp` is omitted from `network_attribution` **only**. It is NOT omitted from `relays` and is not otherwise penalized — it remains a fully eligible relay, selectable, and still checked normally against §4.1 rules 1–3 (fingerprint, family, subnet). It simply cannot be used to satisfy, or be checked against, the AS/provider/country-specific rules (4, 5, and the country rule) for that period, under the same "unknown never matches, on either side" rule as §2.

**This is a deliberate, narrower consequence than ADR 0005 §4.1's identity-field rule, and the difference is load-bearing, not cosmetic:**

- Identity-field disagreement (§4.1 of ADR 0005) means the DirAuths disagree about a fact the relay itself asserted and signed for — a correctness-critical dispute about *who this relay is*. Omitting the whole relay is the right consequence because something is actually wrong.
- `network_attribution` disagreement means independent DirAuths' *external, third-party datasets* disagree about an unchanging fact (the relay's IP) — expected background noise from snapshot-vintage skew (a recently-reassigned IP block, one DirAuth refreshed this week and another last month), not a signal that the relay did anything wrong. Treating it with the same severity as identity-field disagreement would conflate "this relay is lying about who it is" with "two geoip databases disagree at a block boundary."
- Axis-only omission is also the safer choice against an adversary who wants a specific honest relay removed from the network: if disagreement meant whole-relay omission, an adversary could deliberately pick infrastructure known to sit in ASN/geoip gray zones for the specific relay they want censored, and engineer disagreement to get it dropped from consensus entirely. Axis-only omission closes that lever — worst case for a targeted relay is losing one diversity credential for a period, never its consensus membership.

### 6. Cadence — lookup on new relay or endpoint-IP change only, not every period

A DirAuth performs a fresh lookup for `fp` only when either (a) `fp` has no cached lookup at all (new relay), or (b) `fp`'s currently-advertised endpoint IP (from its descriptor) differs from the IP the cached lookup was computed against. Otherwise the DirAuth reuses its cached `(as_number, provider, country)` when constructing that period's vote.

Not re-querying unconditionally every period matters for two reasons: local snapshot datasets themselves refresh at most weekly-to-monthly (vendor cadence, §3), so re-deriving the same answer against an unchanged local dataset every 60-minute period is wasted work with zero information gain for the overwhelming majority of relays; and it keeps the mechanism proportionate to what actually changes (a relay's network position), not to the unrelated consensus-period clock.

A cache-invalidation trigger does not imply the resulting tuple differs from the prior one — a relay may receive a new endpoint IP within the same AS/provider/country (e.g., migrating between data centers of the same host), in which case re-lookup simply reconfirms the existing classification. This is expected and not itself a relocation event requiring any special handling beyond the ordinary cache refresh.

The cache itself (fingerprint → last-looked-up IP, tuple, and whichever bookkeeping an operator wants) is DirAuth-local state, not specified further by this ADR — same "freeze the trigger rule, not the implementation" treatment as §3's dataset choice.

### 7. Legitimate relocation — handled by the same cache-invalidation trigger, no separate mechanism

A relay's operator migrating hosting (new IP → new AS/provider, possibly new country) republishes a descriptor with the new endpoint. §6's cache-invalidation trigger (endpoint IP changed since last cached lookup) fires automatically on the next period any DirAuth observes the new descriptor — no separate re-evaluation path, appeal process, or manual step is needed, and none is added: the cadence rule already defined in §6 *is* the relocation-handling mechanism, by construction.

This is explicitly **not** a suspicion signal and MUST NOT feed reputation, revocation, or any other trust mechanism. An AS/provider/country change is ordinary operational churn — no different in kind from a relay changing ISPs — unlike F-031/F-039's revocation and removed-from-consensus triggers, which are deliberately permanent (no re-eligibility) because they signal something about the relay's trustworthiness. A relocation signals nothing about trustworthiness at all, and treating it as if it did would penalize exactly the operator behavior (moving off a bad host, diversifying infrastructure) this whole mechanism exists to make possible to verify.

### 8. Client consumption

Clients read `network_attribution` straight from the already-fetched, already-verified consensus document — no separate lookup, no additional network access, consistent with §4.5. A fingerprint missing from the array is treated as unknown on this axis by the client's diversity check, same rule as §2/§5, applied uniformly whether the omission came from no DirAuth having looked it up yet (§6) or from a disagreement (§5) — the client cannot distinguish the two cases from the consensus document alone, and doesn't need to: "unknown" is the correct, single behavior either way.

### 9. Honesty section (ADR 0009 standard)

**This DOES provide:** resistance to a relay simply *lying* about its own AS, hosting provider, or country to get selected alongside another relay it actually shares infrastructure with — the exact vulnerability F-038 closed the door on. The classification now comes from a DirAuth-computed lookup against the relay's own already-verified endpoint IP, not from anything the relay asserts.

**This does NOT provide:** protection against a well-resourced adversary who genuinely operates real, legally-distinct-looking infrastructure spread deliberately across multiple real ASNs, providers, and countries specifically to *look* diverse under this check while being controlled by one entity. Sockpuppet/Sybil infrastructure diversity is a fundamentally different, harder problem — this ADR verifies that the network-position data is *real*, not that operating diverse-looking real infrastructure implies operator diversity. Same honesty class as ADR 0009 §2's bandwidth-fabrication admission: "no scheme fully solves this" for the underlying Sybil problem; this closes one specific, previously-open lie (self-declared network position), nothing more.

**Also worth stating plainly:** the guarantee is only as accurate as the underlying commercial/community datasets. MaxMind/Team Cymru-class data has known error classes (VPN/hosting-range misattribution, stale reassigned blocks, coarse organization-name mapping) independent of anything this ADR controls. §5's disagreement handling is designed around this expected noise; it does not eliminate it.

### 10. New DirAuth operational obligation

Per §2.2's existing convention of stating DirAuth operator obligations explicitly rather than leaving them implicit: **DirAuth operators MUST maintain and periodically refresh a local AS/geoip snapshot dataset** (§3) as part of ordinary operation, alongside their existing bandwidth-measurement and vote-signing responsibilities. This is new operational surface this ADR introduces — it should be named as such in any DirAuth operator documentation, the same way §2.2's table already names "distinct legal entity, distinct jurisdiction, distinct hosting provider" as a stated requirement rather than an assumption.

### 11. Action item — correct architecture §4.1

**Required when this ADR is Accepted**, same treatment as ADR 0007 §6:

Rule 5's "as recorded in the consensus provider table" should point at this ADR/`network_attribution` by name. Rules 4 (AS) and the country rule currently name no table at all — they should, now that one structure serves all three. Minimum correction to §4.1:

> 4. the same **autonomous system (AS)**, as recorded in consensus `network_attribution` (ADR 0010);
> 5. the same **hosting provider**, as recorded in consensus `network_attribution` (ADR 0010).
>
> Additionally: guard and exit MUST NOT be in the same **country** (consensus `network_attribution`, ADR 0010) …

Track completion in `document/V3_MASTER.md` if the architecture edit lands in a separate commit.

---

## Alternatives rejected

| Option | Why not |
|---|---|
| Relay self-reports, DirAuth independently verifies before voting (Step 0 Option 1) | No working precedent (bandwidth's analogous mechanism is explicitly undesigned per ADR 0009/F-021/F-022); would import that unsolved problem into a brand-new field |
| Relay claims, DirAuth spot-checks a sample (Step 0 Option 3) | Un-sampled relays' self-declared values pass through unchecked, which directly violates F-038's already-decided "MUST NOT satisfy diversity constraints" |
| New fields on `RelayListing`/`descriptor.rs` (`as_number`, `provider`, `country`), populated by whoever verifies | Puts DirAuth-authored data inside a structure the relay itself signs; no clean separation between self-declared and DirAuth-computed, unlike the working `family`/`families` split this ADR follows |
| Computed fresh by each DirAuth, never carried in the consensus document at all | Breaks §4.5 (client-side-only path selection with no extra network access) — clients would have no way to enforce §4.1 rules 4/5 |
| Live per-vote query to a third-party API (MaxMind/ipinfo/etc.) instead of a local snapshot | Reintroduces a single external dependency into every DirAuth's per-period vote construction, against architecture's own stated decentralization goal |
| Plain set union of all voters' claims (`families`/`revocations` style) | A single miscalibrated or dishonest DirAuth could inject an unchallenged classification for any relay — weaker than the ≥k-agreement rule §4 adopts |
| Disagreement → omit the whole relay from consensus (ADR 0005 §4.1 identity-field style) | Disproportionate: conflates benign dataset-vintage noise with an actual identity dispute; opens a censorship lever against a specific targeted relay (§5) |
| Re-lookup every relay every consensus period unconditionally | Wasted work against a dataset that itself refreshes at most weekly/monthly; no proportionate information gain |
| Treat AS/provider/country change as a reputation or revocation signal | Penalizes ordinary hosting migration; no evidence of misbehavior in a relocation |

---

## Consequences

- **Accepted:** `network_attribution` schema (§2), aggregation rule (§4/§5), cadence rule (§6), and the local-dataset-only rule (§3) are frozen-tier, binding on `dirauth/vote.rs`/`dirauth/consensus.rs` the same way ADR 0005/0007 bind those files.
- Implement: `network_attribution` field on `ConsensusVoteContent`/`ConsensusDocument`; per-fingerprint lookup+cache in DirAuth vote construction (§6/§3, mechanism unspecified beyond the trigger rule); aggregation per §4; vectors before code, per CLAUDE.md rule 3.
- `directory.rs::diversity_narrow` gains the AS/provider/country checks (§4.1 rules 4/5) and the guard/exit country rule as a **separate follow-up** once this ADR is Accepted — not part of this ADR's landing, same staging as ADR 0007/0009 kept schema and live mechanism apart.
- **Edit architecture §4.1** per §11's action item (own commit).
- Partially closes F-039 (this ADR's own new field lands in `spec/wire.md`; F-039's pre-existing fields remain its own separate close-out).
- New spec text in `spec/wire.md`, new subsection after §5.3.
- New DirAuth operational obligation (§10) — worth a line in operator-facing documentation, not just this ADR.

---

## Open for reviewers (non-blocking if defaults below are OK)

1. Field name `network_attribution` — alternative considered: `provider_table` (matches architecture's existing exact phrase for rule 5, but undersells that it also carries AS + country). Draft recommends `network_attribution`.
2. `country` as ISO 3166-1 alpha-2 uppercase — no existing convention elsewhere in this codebase to match; picking the common standard.
3. `provider` allowed to be `""` (ASN resolved, no clean org name) while `as_number`/`country` unknown means the whole entry is omitted, not partially populated — asymmetry is deliberate (organization-name mapping is the noisiest of the three lookups) but flagged for objection.
4. k-agreement (§4) uses the *same* `DIRAUTH_THRESHOLD` as everywhere else, no second constant — consistent with ADR 0007's explicit rejection of a second threshold for SRV.

---

## Implementation notes (2026-09-26, progress item P2-8)

Appended; the decision above is unchanged.

- DirAuth side: `src/dirauth/attribution.rs`. The local snapshot is a text
  file of `network,as_number,provider,country` rows (longest-prefix match,
  IPv4 and IPv6; provider may contain commas). Rows that do not validate
  (ASN 0, country not two uppercase letters, bad prefix) are skipped, so
  the relay is *unknown*; an entry is never emitted partially (§2).
  `scripts/build_attribution_dataset.py` converts GeoLite2-class ASN and
  country CSVs offline (§3: no live query).
- A relay is attributed by its first IPv4 endpoint, else its first
  endpoint. `Attributor` re-looks a relay up only when it is new or its IP
  changed (§6); loading a refreshed dataset clears that cache. The cache is
  bounded to the relays in the current vote.
- Each Admin DA sets `network_attribution_dataset` in its config. Unset:
  it votes none and logs so. Set but unreadable: the process refuses to
  start — a configured dataset is never silently ignored.
- Aggregation (§4 k-agreement) and client enforcement (rules 4/5, country
  rule) were already implemented; with this, they now receive real data.
  Proven in `tests/pg5_v3_real_traffic_test.rs`: an attributed consensus
  still carries traffic, and a consensus placing every relay in one AS
  makes the client refuse to build a V3 path.
