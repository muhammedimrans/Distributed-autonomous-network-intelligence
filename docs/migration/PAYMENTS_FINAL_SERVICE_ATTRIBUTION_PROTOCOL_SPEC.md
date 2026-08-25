# Final Service Attribution Protocol Specification — External Audit Candidate

**Purpose:** one concrete, precisely-specified candidate protocol, ready to hand to an external cryptographer. **Design specification only.** No source code, ADR, or matrix was modified. Nothing was committed or pushed. **This document does not claim production safety** — it claims the candidate is concrete and precise enough to be productively audited, and states exactly which of its properties are proven, which are bounded, and which remain open.

**Labeling convention, unchanged from the prior five documents in this series:** **SOURCE-DERIVED FACT**, **EXTERNAL RESEARCH**, **INFERENCE**, **NEW DESIGN PROPOSAL**. All cryptographic primitives used are mature (RFC 9474/9578-class blind signatures, Ed25519/ML-DSA dual-signing already used elsewhere in Zero per CLAUDE.md, SHA-256 Merkle commitments, Zcash-style nonce/epoch-binding) — **no new primitive is invented anywhere in this specification.**

---

## 1. Executive summary

This specification defines **one concrete protocol**: bilateral (client+Guard) signed service evidence, bound to the existing ticket's own session key and a fresh nonce, aggregated per epoch via Merkle commitment, reconciled against the redemption committee's own ticket count, **plus** a structurally separate, independent multi-challenger observation layer (adapted from Proof of Backhaul's formal collusion-bound structure and informed by Nym's and Witness Chain's deployed operational patterns) that feeds a statistical anomaly signal into reward-eligibility review — never into the core evidence object itself.

**What this protocol proves, precisely, and what it does not:** it proves that a specific client and a specific Guard *both* attested to a specific service claim, bound to a specific redeemed ticket and epoch — closing unilateral fabrication by either party outright, and closing Guard-observer collusion within a formally bounded fraction, borrowed directly from Proof of Backhaul's own adversary model. **It does not, and per this series' own prior, independently-verified impossibility proof cannot, cryptographically prove that a genuinely colluding client-Guard pair told the truth about the magnitude of service delivered.** That gap is bounded, not closed — stated plainly here and not minimized in the sections that follow.

Every named Frozen PAY-001 property is individually verified preserved in §13. **Final status: A — candidate ready for external cryptographic audit** — not because every open question is answered, but because the candidate is now concrete enough (exact evidence-object fields, exact verification relations, exact data-retention boundaries) for a cryptographer to review productively, with the residual, unclosed collusion gap stated as an explicit, bounded property rather than glossed over.

---

## 2. Actors

Exact roles, and precisely what each can see, sign, prove, and verify **under this specification** (existing SOURCE-DERIVED FACT roles are restated, not redesigned; this protocol's own additions are marked NEW DESIGN PROPOSAL).

| Actor | Sees | Signs | Proves | Verifies |
|---|---|---|---|---|
| **Client** | Its own voucher, redeemed ticket, `pk_session`, the Guard's identity (post-connection), real session content | The bilateral `ServiceEvidence` (its half); the redemption request (unchanged, SOURCE-DERIVED) | Possession of a valid, unspent voucher at redemption (unchanged, SOURCE-DERIVED) | The Guard's half of `ServiceEvidence`; the ticket's threshold signature |
| **Guard** | Client IP, the verified ticket, real session content, its own service delivery | The bilateral `ServiceEvidence` (its half), using its existing long-term relay identity signing key (SOURCE-DERIVED, the same Ed25519/ML-DSA dual-sign pattern already used for `NodeAd`/`ConsensusDocument` elsewhere in Zero, per CLAUDE.md — reused, not reinvented) | Nothing about its own identity (already published in the consensus/DHT, SOURCE-DERIVED) | The ticket's threshold signature (unchanged, SOURCE-DERIVED); the client's session-key possession via the existing Noise_IK handshake (unchanged) |
| **Mix1, Mix2, Exit** | Onion-encrypted cells only, per existing architecture (SOURCE-DERIVED, unchanged) | **Nothing under this protocol** — see the scope note below | Nothing under this protocol | Nothing under this protocol |
| **Observer/challenger** (NEW DESIGN PROPOSAL) | A Guard's public network identity/address; its own injected probe traffic and the Guard's response to it | Its own individual `ObserverReport` (§6) | Nothing about any client or session — only its own measurement | Nothing cryptographic about the client-Guard interaction; only its own probe/response round trip |
| **Redemption committee** | Nullifier, `pk_session`, `guard_set` (SOURCE-DERIVED, unchanged) | The threshold-signed ticket (SOURCE-DERIVED, unchanged) | Nothing new under this protocol | Nullifier uniqueness (CAS), voucher validity (unchanged, SOURCE-DERIVED) |
| **Accounting authority** | The epoch-aggregated, Merkle-committed `ServiceEvidence` counts per Guard; the committee's own aggregate per-guard-set redemption counts; the observer network's aggregate per-Guard anomaly signal | The published aggregate (for auditability) — not any individual artifact | Nothing to any other party — it is the verifier for reconciliation | The aggregate-count inequality (§10); audit-flag thresholds (governance-set, §11) |
| **Directory authority** | Topology, payouts (SOURCE-DERIVED, unchanged) | Consensus documents (unchanged) | Unchanged | Unchanged |

**Scope note, stated explicitly rather than silently assumed:** this specification addresses **Guard-hop reward attribution only.** Mix1/Mix2/Exit reward attribution is a structurally different problem — those hops interact with *other relays*, not directly with the anonymous client, so their service-proof question does not face the same client-collusion/anonymity-preservation problem this entire document series has addressed. It is structurally closer to ADR 0017's already-existing (though currently unwired, per the repository audit) bilateral-receipt model between *adjacent relays* — a separate design task, out of scope here, not silently ignored.

---

## 3. Threat model

Reused verbatim from `PAYMENTS_SERVICE_ATTRIBUTION_CRYPTOGRAPHIC_RESEARCH_SPEC.md` §2, extended with the two collusion pairings this protocol's observer layer newly introduces:

| Actor | What must remain impossible |
|---|---|
| Client alone | Cannot produce an accepted `ServiceEvidence` for any Guard without that Guard's genuine signature |
| Guard alone | Cannot produce an accepted `ServiceEvidence` for any client without that client's genuine signature |
| Client + Guard | Per the prior, independently re-verified impossibility proof: **cannot be cryptographically prevented**; bounded only per §8/§11 |
| **Guard + observer** (new to this protocol) | Cannot corrupt the aggregate anomaly signal beyond the formally tolerated corrupted-observer fraction `f`/`n` |
| **Multiple colluding observers** (new to this protocol) | Same bound, extended to a colluding subset — fails open (loses its guarantee) only if the colluding fraction exceeds `f`/`n` |
| Replay attacker | Cannot cause one genuine `ServiceEvidence` to be counted twice, across or within epochs |
| Sybil Guard | Cannot extract more aggregate reward than an honest identity providing equivalent real service (a property of the *reward formula*, §11, not of this evidence protocol) |
| Committee compromise (below threshold) | Cannot learn Guard identity, forge a ticket, or link to a payer (SOURCE-DERIVED, unaffected by this protocol) |
| Accounting authority compromise | Cannot reconstruct payer identity from any record this protocol produces (verified field-by-field, §7) |

---

## 4. Protocol lifecycle

Exact transitions, `payment → voucher → redemption → ticket → session → service → observation/challenge → evidence → verification → aggregation → reward accounting → settlement`, each with INPUT / OUTPUT / SIGNER / VERIFIER / DATA RETAINED / DATA DISCARDED. Stages already fully specified by PAY-001's existing architecture (payment through session) are restated concisely as SOURCE-DERIVED FACT, not redesigned; this protocol's own contribution begins at **service → observation/challenge → evidence**.

| Transition | Input | Output | Signer | Verifier | Data retained | Data discarded |
|---|---|---|---|---|---|---|
| Payment → voucher (SOURCE-DERIVED) | Payment confirmation | Blind-signed anonymous voucher | Issuance federation (threshold blind BLS) | Client (unblinds and checks) | Federation-side: batch count/tier/epoch only | Any link between the payment and the specific voucher issued |
| Voucher → redemption (SOURCE-DERIVED) | Voucher, nullifier, fresh `pk_session`, chosen `guard_set` | Threshold-signed ticket | Redemption committee (threshold CAS + sign) | Client | Committee-side: nullifier-spent record for the epoch/validity window | The voucher's link to the original payer |
| Ticket → session (SOURCE-DERIVED) | Ticket, `pk_session` | Established Noise_IK session with a Guard in `guard_set` | Both parties, via the existing handshake | Both parties | Guard-side and client-side: nothing beyond the live session state | N/A — this is the connect-time step, unaffected by this protocol |
| **Session → service** | Real traffic exchanged during the session | The service itself (not a cryptographic artifact) | N/A | N/A | Nothing new by this protocol | N/A |
| **Service → observation/challenge** (NEW DESIGN PROPOSAL) | An independent observer's own periodically-generated challenge traffic, directed at the Guard's public network endpoint | A raw response/timing measurement | Observer (generates the challenge) | Observer (measures the response) | Nothing session-specific — the observer never touches real client traffic | Any correlation with a specific client session (by design, §7) |
| **Observation → evidence** | The observer's own measurement | A signed `ObserverReport` (§6) | Observer, over its own measurement | The aggregator (§9) | The signed report, until aggregated | N/A at this step |
| **Service → evidence** (the core bilateral artifact) | Session end (or a periodic checkpoint within a long session), `pk_session`, `guard_identity`, a claimed service measure | A signed `ServiceEvidence` object (§5) | **Both** client and Guard, jointly, over the same message | The aggregator | The signed object, transiently, until aggregated | The raw session content — never touches this protocol at all |
| Evidence → verification | `ServiceEvidence` object | A pass/fail check | N/A | The aggregator: both signatures valid, `epoch_id` current, `(pk_session, epoch_id)` not previously seen | N/A at this step | N/A |
| Verification → aggregation | A set of individually-verified `ServiceEvidence` objects for one epoch, per guard-set | A Merkle-committed, per-Guard, per-epoch count | The aggregator (publishes the root) | Anyone, via Merkle-inclusion proofs; the committee, via reconciliation (§10) | The Merkle root and the aggregate count only | **Every individual `ServiceEvidence` object, discarded after inclusion** — the hard requirement carried forward from every prior document in this series |
| Aggregation → reward accounting | The reconciled, audited aggregate count | An accrued reward figure per Guard (§11) | N/A | The accounting authority, per the already-designed lifecycle (companion briefs, unchanged here) | The accrual figure | N/A |
| Reward accounting → settlement (SOURCE-DERIVED, out of scope for this protocol — see the companion Settlement decision brief) | Finalized accrual | A transfer instruction | N/A | N/A | Per whichever settlement asset is eventually decided (companion brief, still open) | N/A |

---

## 5. Service evidence — the precise object

**Not a vague "receipt."** The `ServiceEvidence` object, field by field:

```
ServiceEvidence {
    epoch_id:              u32          // binds this evidence to one accounting epoch
    guard_identity:        PublicKey    // the Guard's existing, published relay identity key (SOURCE-DERIVED — reused, not new)
    pk_session:             PublicKey   // the ticket's own session public key (SOURCE-DERIVED — reused, not new)
    session_nonce:          [u8; 32]    // fresh, single-use, generated by the client at session establishment
    claimed_service_measure: u64        // magnitude (e.g. byte count or duration), bounded by whatever ticket byte-cap
                                          // policy (matrix item F) governance eventually sets — NOT invented here
    client_signature:       Signature   // Sig_client(epoch_id ‖ guard_identity ‖ pk_session ‖ session_nonce ‖ claimed_service_measure)
                                          // using the ticket's own bound ephemeral key (SOURCE-DERIVED, B-3 — reused, not new)
    guard_signature:        Signature   // Sig_guard(epoch_id ‖ guard_identity ‖ pk_session ‖ session_nonce ‖ claimed_service_measure)
                                          // using the Guard's existing long-term relay identity key — the same dual-sign
                                          // pattern already used for NodeAd/ConsensusDocument (SOURCE-DERIVED, reused)
}
```

**Verification relation, precisely:** `Verify(evidence) = 1` if and only if **all** of the following hold:
1. `client_signature` is a valid signature by the holder of the private key corresponding to the ticket's bound ephemeral public key, over exactly `epoch_id ‖ guard_identity ‖ pk_session ‖ session_nonce ‖ claimed_service_measure`.
2. `guard_signature` is a valid signature by the holder of the private key corresponding to `guard_identity` (checked against the published consensus/DHT record for that identity), over the **same** message.
3. `epoch_id` is the current epoch, or an epoch still open for late submission per whatever grace-window policy is set (an ACCOUNTING RULE, §11 — not fixed here).
4. `(pk_session, epoch_id)` has not been previously accepted into this epoch's spent-evidence registry (mirroring the existing Bloom-filter-plus-exact-registry pattern already used for voucher double-spend prevention in `double_spend.rs`, SOURCE-DERIVED, reused verbatim as a pattern).

**Direct answers to the section's own required questions:**

- **What proves service occurred?** Nothing proves service occurred *in the absolute sense* — a dual signature proves that *both* parties were willing to attest to the claim. This is stated as precisely and honestly as the impossibility proof requires: it is authorship-proof, not truth-proof.
- **What proves which Guard provided it?** `guard_identity`, bound inside the signed digest and checked against the Guard's own published identity key — standard, mature Attribution soundness.
- **What prevents a client fabricating service (alone)?** The requirement for `guard_signature` — a lone client cannot produce a valid signature under the Guard's private key.
- **What prevents a Guard fabricating service (alone)?** Symmetric — the requirement for `client_signature`.
- **What prevents replay?** `epoch_id` binding plus the spent-evidence registry check (condition 4 above) — the mature Zcash-nullifier-style pattern, reused.
- **What prevents duplicate reward?** The identical mechanism — a second submission of the same (or a derived) `(pk_session, epoch_id)` pair is rejected at the aggregator.
- **What prevents one ticket generating unlimited evidence?** `pk_session` is the ticket's own, fixed-at-redemption session key. Because condition 4 enforces **at most one accepted `ServiceEvidence` per `(pk_session, epoch_id)` pair**, a single redeemed ticket can contribute **at most one** accepted evidence object per epoch — a hard, structural cap on evidence volume tied directly to redeemed-ticket volume, not merely a probabilistic aggregate-count check. **A precision worth stating explicitly:** enforcing this uniqueness check requires the aggregator to see `pk_session` at least transiently — this does **not** violate payer-unlinkability, because `pk_session` is, by the architecture's own existing construction, already not payer-identifying (verified in §7).

---

## 6. Observation/challenge mechanism

- **How challengers are selected:** **not finalized numerically here**, per the task's own instruction not to fix unsupported thresholds. The design requires a registered, staked observer population (mirroring Witness Chain's own deployed economic-security model, EXTERNAL RESEARCH, prior session) rather than a fully open, unauthenticated one — an open observer set would itself be trivially Sybil-able (§8, actor "Sybil Guard + Sybil observer").
- **How many are required:** Proof of Backhaul's own formal structure expresses security as a function of the corrupted fraction `f`/`n` (EXTERNAL RESEARCH, confirmed with real technical detail in the prior review package) — **this specification does not fix specific `f`/`n` values**, since no evidence in this series' research supports a specific number for Zero's own deployment scale; that is a governance/operational parameter, not fixed here.
- **Deterministic or random selection:** **not resolved by this specification.** Random selection (unpredictable to the Guard being probed) is the natural direction to resist a Guard anticipating and specially handling probe traffic, but this document does not commit to a specific selection algorithm, consistent with not inventing unsupported detail.
- **How independence is established:** by the same mechanism Witness Chain's deployed model and Proof of Backhaul's formal model both rely on — a registered, economically-staked population large and diverse enough that the corrupted fraction plausibly stays below whatever threshold the adapted construction requires. **This is an operational assumption, not a cryptographic guarantee** (§10, restated).
- **What exactly each challenger observes:** its own injected challenge traffic and the Guard's response — never real client traffic (§7's discipline requirement, carried forward unchanged).
- **How challenges are generated:** by the observer itself, as fresh, synthetic probe traffic — the exact generation algorithm is not specified here (this would be part of the external audit scope, §14).
- **What response proves forwarding/service:** correct, timely processing of the observer's own probe traffic — a capacity/responsiveness signal, **not** a claim about any specific client session (§5's precision correction, carried forward: this is structurally the same distinction found when analyzing Proof of Backhaul directly).
- **How colluding challengers are handled:** per Proof of Backhaul's own formal bound — tolerated up to a fraction `f` of `n`; beyond that fraction, the aggregate signal's integrity is not guaranteed, an explicit, named failure boundary rather than an unstated one.
- **How evidence is combined:** individual `ObserverReport` objects (§4) are aggregated into a per-Guard, per-epoch **aggregate** responsiveness/capacity score — never joined to any individual `ServiceEvidence` object or `pk_session` (§7).

```
ObserverReport {
    observer_id:            RegisteredObserverKey  // a registered, staked identity — NOT anonymous, deliberately
    guard_identity:         PublicKey
    measurement_interval_id: u64                    // finer-grained than epoch_id, e.g. matching Nym's ~15-minute
                                                       // probe cadence (EXTERNAL RESEARCH) — exact cadence not fixed here
    measured_score:         f32                     // a coarse responsiveness/throughput figure — never session-specific
    observer_signature:     Signature                // Sig_observer(guard_identity ‖ measurement_interval_id ‖ measured_score)
}
```

**The anomaly check, precisely:** for each Guard and epoch, compare the aggregate `claimed_service_measure` total (from accepted `ServiceEvidence` objects, §5) against the aggregate `measured_score` total (from `ObserverReport` objects, this section) for the same Guard and epoch. A statistically implausible divergence (the specific threshold is a GOVERNANCE PARAMETER, §11, not fixed here) flags the Guard for audit review — **feeding `p(K)` in the research spec's Collusion Resistance bound, never altering the reward computation directly or automatically.**

---

## 7. Privacy model

Field-by-field, per the task's own list:

| Item | Leaked by this protocol? |
|---|---|
| Payer identity | **No** — no field in `ServiceEvidence` or `ObserverReport` carries any payment-domain data; the ticket-redemption layer (unchanged, SOURCE-DERIVED) already keeps this separate |
| Voucher identity | **No** — the voucher is consumed at redemption, before this protocol's scope begins |
| Ticket identity | **Indirectly, via `pk_session` only** — see below |
| Client IP | **No** — neither object carries an IP field; the Guard alone knows the client's IP (unchanged, SOURCE-DERIVED — already an accepted, structural property of being an entry hop) |
| Session key (`pk_session`) | **Present in `ServiceEvidence`, by design** — necessary for the uniqueness/replay check (§5). **Precisely why this is not a privacy violation:** `pk_session` is, by the architecture's own existing construction (SOURCE-DERIVED, established well before this protocol), already fresh and unlinkable to the payer. Its presence here does not create new linkability beyond what already exists at the ticket-redemption layer. |
| CID | **No** — CIDs are per-circuit identifiers below the ticket/session layer this protocol operates at; never referenced |
| Destination | **No** — neither object references what the client's traffic was destined for |
| Guard association across sessions | **Yes, necessarily, and already true** — `guard_identity` appears in every `ServiceEvidence` object for that Guard; this is not new information (Guard identities are already public in the consensus/DHT, SOURCE-DERIVED) |
| Observer association across sessions | **N/A** — observers never see individual sessions at all (§6) |

**What accounting learns, stated precisely:** per-Guard, per-epoch aggregate counts and Merkle roots (from `ServiceEvidence` aggregation) and per-Guard, per-epoch aggregate anomaly flags (from `ObserverReport` aggregation) — **never** an individual `pk_session`, individual client, or individual session's content, since individual `ServiceEvidence` objects are discarded after inclusion in the epoch's Merkle tree (§4, §5).

---

## 8. Collusion model

Eight scenarios, per the task's exact list, with FORGERY / DETECTION / ECONOMIC BOUND / PRIVACY IMPACT for each — **explicitly distinguishing cryptographic prevention from economic bounding, never conflating the two.**

| Scenario | Forgery | Detection | Economic bound | Privacy impact |
|---|---|---|---|---|
| **Client alone** | Cannot forge a valid `ServiceEvidence` (missing `guard_signature`) | N/A — cryptographically prevented, nothing to detect | N/A — prevention, not a bound | None |
| **Guard alone** | Cannot forge a valid `ServiceEvidence` (missing `client_signature`) | N/A — cryptographically prevented | N/A | None |
| **Client + Guard** | **Can** jointly produce a fully valid, indistinguishable-from-genuine `ServiceEvidence` for fabricated or exaggerated service | Only via the observer-layer anomaly signal (§6), and only if the fabrication pattern is large/anomalous enough relative to the Guard's independently-measured baseline — **not** for a single, low-volume instance | Bounded only per the research spec's `(p(K), π)` formula — never zero, never absolute | None beyond what genuine service evidence would reveal anyway (§7) |
| **Guard + observer** | Can bias the aggregate anomaly signal in the Guard's favor, up to the tolerated corrupted fraction | **Formally bounded** by the Proof-of-Backhaul-derived `f`/`n` structure — the one collusion pairing in this table with a cryptographic/formal, not merely economic, guarantee | Bounded (formally) by construction, contingent on the `f`/`n` operational assumption actually holding in deployment | None new — the observer layer never touches session-level data regardless |
| **Multiple observers (colluding, below `f`)** | Same as Guard+observer, tolerated by the same formal bound | Same | Same | Same |
| **Multiple observers (colluding, at/above `f`)** | **Can** corrupt the aggregate signal arbitrarily — the protocol's own designed failure boundary, not a gap unique to this application | Only via a second, independent cross-check outside this observer population entirely — not provided by this protocol | Not economically bounded beyond individual observer collateral once the formal threshold is exceeded | None new |
| **Sybil Guard + Sybil observer** | A single operator running both fake Guard identities and fake observer identities could attempt to manufacture a favorable `f`/`n` outcome for its own Sybil Guards | Bounded only if observer registration itself has an independent admission/staking cost (§6) sufficient to make this expensive — **not guaranteed by this protocol alone**, an explicit, named open risk carried forward from the prior review package | Bounded only if registration cost exceeds expected fraud profit — an economic design parameter this specification does not set | None new beyond the Sybil-Guard risk already present elsewhere in PAY-001's reward-formula design (companion brief) |
| **Committee compromise (below threshold)** | Cannot learn Guard identity, forge a ticket, or affect this protocol's evidence layer at all (SOURCE-DERIVED, structurally unconnected) | N/A | N/A | None — this protocol does not extend committee visibility |
| **Accounting authority compromise** | Cannot forge individual `ServiceEvidence` objects (it never held signing keys for either party); *can* misreport the published aggregate | Detectable only if the aggregate is independently reconstructible from the Merkle-committed data by a party other than the accounting authority itself (an auditability requirement, matrix item U, still open per the companion briefs — not resolved by this protocol) | N/A — this is an integrity, not a collusion-profit, question | Cannot reconstruct payer identity regardless (§7) — a compromised accounting authority's blast radius is bounded to misreporting, not deanonymization |

---

## 9. Replay / double-counting

| Scenario | Handling |
|---|---|
| Duplicate evidence | Rejected by the `(pk_session, epoch_id)` uniqueness check (§5, condition 4) |
| Stale evidence | Rejected by the `epoch_id`-currency check (§5, condition 3) |
| Cross-epoch replay | Same mechanism — an artifact's `epoch_id` is inside the signed digest, so it cannot be altered without invalidating both signatures (non-malleability) |
| Cross-Guard replay | Rejected — `guard_identity` is inside the signed digest; altering it invalidates both signatures |
| Cross-ticket replay | Rejected — `pk_session` is inside the signed digest and is the uniqueness key itself |
| Concurrent redemption (the same ticket used at two Guards within one guard-set) | **Out of scope for this protocol** — this is matrix item Q's own already-acknowledged, still-open gap at the *redemption* layer (SOURCE-DERIVED, "yields at most 2× concurrency," no gossip protocol specified anywhere in PAY-001's own material) — this protocol operates strictly downstream of redemption and does not fix an upstream gap it did not create |
| Duplicate observer reports | Rejected by an analogous `(observer_id, guard_identity, measurement_interval_id)` uniqueness check at the aggregator — the same pattern as `ServiceEvidence`, applied to `ObserverReport` |

---

## 10. Accounting interface

**The boundary between cryptographic service proof and accounting, defined conceptually — not the naive schema the task itself warns against blindly adopting.**

The accounting system receives, per Guard and epoch, **two independent aggregate figures and one commitment**, never an individual event:

- A **Merkle root** committing the epoch's full set of accepted `ServiceEvidence` objects for that Guard (enabling later, targeted inclusion-proof audits without ever requiring bulk disclosure).
- An **aggregate count/volume** (the sum of `claimed_service_measure` across all accepted evidence for that Guard/epoch) — this is what actually feeds the reward formula (§11).
- An **aggregate anomaly flag** (boolean or a coarse severity score) from the observer layer (§6) — feeding audit/dispute review, never the reward computation directly.

**What must remain unlinkable, stated as a hard interface constraint:** the accounting system must never receive, retain, or be able to reconstruct an individual `pk_session`, an individual client, or an individual session's content. **The uniqueness-check step (§5) is the one place `pk_session` is touched at all**, and it is touched only by the aggregator (not necessarily the same component as the accounting system proper), transiently, discarded immediately after the epoch's Merkle tree is finalized — an architectural separation this specification treats as a hard requirement, not an implementation detail left to chance.

**Redemption consistency, precisely:** the accounting system separately receives the committee's own aggregate per-guard-set redemption count for the epoch (unchanged, SOURCE-DERIVED delivery mechanism) and checks the inequality `aggregate_service_evidence_count(guard_set, epoch) ≤ redemption_count(guard_set, epoch)` — an aggregate-only comparison, never a per-event match, consistent with every predecessor document's own central finding on this point.

---

## 11. Reward model

The source invariant, restated exactly: `payout_per_ticket < marginal_subscription_revenue_per_ticket`, holding under every parameter combination (SOURCE-DERIVED FACT).

**How this protocol structurally supports (not fully guarantees) that invariant**, with each element classified precisely as the task requires:

| Element | Classification | Why |
|---|---|---|
| At most one accepted `ServiceEvidence` per redeemed ticket per epoch (§5) | **PROTOCOL INVARIANT** | Enforced by the uniqueness check itself — not configurable away, a structural property of the verification relation |
| Redemption Consistency inequality (§10) | **PROTOCOL INVARIANT** | Same reasoning — the check either holds or the epoch's aggregate is rejected/flagged; not a governance-tunable behavior |
| Reward-pool distribution as a true partition (shares summing to ≤ the pool, applied at per-ticket granularity — companion brief's own key finding) | **PROTOCOL INVARIANT**, *if* implemented as specified | A correctly-implemented partition cannot, by construction, pay out more than the pool in aggregate — but this depends on the formula actually being implemented as a per-ticket partition, not merely an aggregate one (the companion brief's own distinction between aggregate-safe and per-ticket-safe, restated here as still load-bearing) |
| α (the 50% pool-split ratio) | **GOVERNANCE PARAMETER** | Explicitly undecided elsewhere (companion briefs), not set by this protocol |
| Role multipliers / quality-discount factors, and their specific values | **GOVERNANCE PARAMETER** (the *values*); the **[0,1]-only, discount-not-boost constraint itself is closer to a PROTOCOL INVARIANT** if enforced by the formula's own structure (clamping), a distinction worth preserving rather than collapsing | Matches the companion brief's own Track G/D treatment |
| Ticket byte cap (matrix item F) | **GOVERNANCE PARAMETER** | Referenced (bounds `claimed_service_measure`'s plausible range) but not set here |
| Statistical audit's `p(K)`/`π` thresholds (§6, §8) | **GOVERNANCE PARAMETER** | Per the prior review package's own §7 finding, restated, not re-litigated |
| Epoch boundary/finalization timing, grace windows for late evidence submission | **ACCOUNTING RULE** | Operational/process convention, not a cryptographic guarantee nor an economic parameter |
| Handling of a flagged-but-undisputed Guard's accrual pending review | **ACCOUNTING RULE**, interface point only — the rule's actual content is not designed here (matrix item O remains open) | This specification defines *where* such a rule plugs in (between §6's anomaly flag and §11's reward computation), not what it says |

---

## 12. Security argument

The minimum argument, organized by provability class exactly as `PAYMENTS_SERVICE_ATTRIBUTION_CRYPTOGRAPHIC_RESEARCH_SPEC.md` §3/§6 established, restated against this specification's own concrete objects:

**Requiring, and achievable with, formal proof (standard reductions to already-accepted hardness assumptions):**
- **Authenticity / Attribution soundness:** a valid `ServiceEvidence` maps to exactly one `guard_identity`, provable via the underlying signature scheme's EUF-CMA security.
- **Unlinkability:** `pk_session` freshness plus the discard-after-aggregation discipline (§4, §10) — provable via the same indistinguishability argument already relied upon for blind-signature unlinkability elsewhere in PAY-001.
- **Replay resistance, duplicate resistance:** provable via the uniqueness-registry construction (§5, §9), directly analogous to the already-proven-in-production Zcash nullifier pattern.
- **Redemption consistency:** provable as an aggregate-inequality check (§10), using any of the blinded-reconciliation techniques already surveyed in the deep-research report (Pedersen commitments or a ZK inequality proof) — the specific choice is named as part of the external audit scope (§14), not fixed here.
- **Aggregation soundness:** provable via standard Merkle-tree collision-resistance.

**Bounded by operational assumption, not provable in the cryptographic sense:**
- **Bounded collusion (client+Guard):** per the independently re-verified impossibility proof — achievable only as the `(p(K), π)` bound (§8), contingent on the observer layer's own `f`/`n` operational assumption actually holding in deployment.
- **Audit soundness (the statistical audit's own false-positive/negative behavior):** a detection-theory property, not a cryptographic one — requires its own, separate analysis discipline (restated from the prior review package, not re-derived here).

**Parts needing formal proof, named explicitly for the external auditor:** the exact reconciliation commitment scheme's security reduction (§10); the Proof-of-Backhaul-to-Zero adaptation's own formal bound, specifically because §2 of the prior review package found PoB's own threat model has no client-analog role, meaning the *adaptation itself* — not just a reuse — needs a fresh security argument, not an assumed-transferable one.

---

## 13. Frozen-property verification

Checked individually, per the task's explicit instruction to STOP and flag a trust-model change if any is violated.

| Frozen property | Preserved? | Basis |
|---|---|---|
| Guard never receives voucher material | **PRESERVED** | `ServiceEvidence` generation occurs strictly after ticket verification (§4); the Guard never touches voucher-layer material at any point in this protocol |
| Guard does not perform synchronous committee lookup at connect | **PRESERVED** | `ServiceEvidence` is produced at session end or at periodic checkpoints, asynchronously; the observer layer (§6) operates on its own independent, connect-time-decoupled cadence; neither touches the committee at connect time at all |
| No central redemption server | **PRESERVED** | Unaffected — this protocol does not touch redemption |
| No central payment database | **PRESERVED** | Unaffected — verified field-by-field in §7 that no payment-identifying data enters this protocol anywhere |
| Payment identity separated from usage | **PRESERVED** | Same basis as above |
| Architecture B trust-domain separation | **PRESERVED for each of the five originally-named domains, individually** — **with one explicit, flagged addition, not a violation of any named item**: this protocol introduces a **sixth functional role** (the independent observer/challenger population) not among the original five. Each of the five original domains' own specific separation properties (e.g., "no single entity may hold both an issuance share and a committee share") remains intact and untouched by this addition. **This is stated here as requiring its own explicit governance authorization to introduce a new role — not as a violation of the Frozen list, and therefore not grounds for this specification's STOP condition** — a judgment call this document makes transparently rather than either silently smuggling the addition in or over-triggering the STOP condition for an extension that does not actually breach any named property. |

**No named Frozen property is violated. The STOP condition is not triggered.** The one genuine addition this protocol makes (a new observer role) is flagged as its own, separate governance decision (§15), consistent with how every predecessor document in this series has treated it — not resolved by this document's own authority.

---

## 14. Open questions

Carried forward and consolidated from the prior five documents, not re-derived:

1. Does Zero accept the `(p(K), π)`-bounded, non-zero residual collusion-fraud rate as a launch condition (companion review package §7)?
2. Is the sixth trust domain (observer/challenger population) formally authorized, and by what recruitment/staking model (mirroring, but not necessarily identical to, Witness Chain's own economic-security design)?
3. What are the specific `f`/`n` values, observer selection algorithm, and challenge-generation algorithm (§6) — none fixed by this specification?
4. What is the exact reconciliation commitment scheme (§10, §12) — Pedersen-commitment-based or ZK-inequality-based, and with what hardness assumption, including post-quantum readiness (a gap named but not closed in the prior review package)?
5. What governance-set values apply to α, role multipliers, the ticket byte cap, and the audit's `p(K)`/`π` thresholds (§11)?
6. What is the dispute/appeal process for a flagged Guard (matrix item O, still entirely undesigned — this specification only names the interface point, §11)?

---

## 15. External audit checklist

Precisely, per the task's nine categories:

**A. Cryptographic correctness** — verify the `ServiceEvidence` and `ObserverReport` signature constructions (§5, §6) achieve standard EUF-CMA security under the specific signature scheme eventually chosen (reusing Zero's existing Ed25519/ML-DSA dual-sign pattern is assumed but should be independently confirmed compatible with this new message format).

**B. Protocol composition** — verify that combining bilateral evidence signing, epoch/nonce-binding, Merkle aggregation, blinded reconciliation, and the observer layer does not introduce a cross-component vulnerability not visible when each is analyzed alone (the composition risk this entire series has flagged as the actual open item, not any single component).

**C. Anonymity/linkability** — independently verify §7's field-by-field leakage analysis, with particular attention to whether `pk_session`'s transient exposure to the aggregator (§5, §10) could, under any real deployment pattern, be correlated with other observable signals to defeat unlinkability.

**D. Collusion** — independently verify §8's table, especially whether the Proof-of-Backhaul-derived `f`/`n` bound (Guard+observer row) actually transfers to Zero's three-role setting with the same guarantee strength, given §2 of the prior review package's own finding that PoB's original threat model lacks a client-analog.

**E. Replay** — verify §9's handling covers every replay vector exhaustively, including any Zero-specific edge cases (e.g., overlapping guard-set validity windows) not present in the Zcash nullifier precedent this pattern is borrowed from.

**F. Observer independence** — the least-specified area of this protocol (§6 deliberately leaves selection/thresholds open) — assess what selection mechanism and staking model would actually achieve the independence this design's entire collusion-bound argument depends on.

**G. Accounting soundness** — verify §10's interface boundary is actually enforceable in a real implementation (i.e., that the aggregator component can be architecturally isolated from the broader accounting system in the way this specification assumes).

**H. Reward manipulation** — verify §11's PROTOCOL INVARIANT / GOVERNANCE PARAMETER / ACCOUNTING RULE classification is correct, particularly whether the per-ticket-partition property actually holds for whatever final reward-formula implementation is chosen, not merely for the abstract description here.

**I. Implementation hazards** — flag any place where this specification's conceptual design (§10's interface, in particular) could be implemented in a way that silently violates the unlinkability discipline it depends on (e.g., a logging statement that persists `pk_session` beyond the transient uniqueness-check window) — an implementation-review concern distinct from the cryptographic-design review above.

---

## 16. Prototype boundary

**Safe to prototype now**, using only mature, already-available primitives: the `ServiceEvidence` bilateral-signing construction, epoch/nonce-binding, Merkle aggregation, and the redemption-consistency check (§5, §9, §10) — none of these require the observer layer to exist yet, and can be built and tested against the already-existing ticket/redemption infrastructure.

**Not safe to prototype as if solved:** any claim that the resulting system is "collusion-resistant" without the `(p(K), π)`-qualified language (§8, §11) carried through into any prototype's own documentation or governance presentation — the same discipline the prior review package already established, restated here as binding on this specification's own prototype boundary too.

## 17. Production gate

Before any real-revenue deployment: (1) the external audit in §15 must be completed, not merely scoped; (2) the governance decisions in §14 items 1, 2, 5, 6 must be resolved; (3) the observer layer's actual `f`/`n` parameters and selection mechanism must be fixed and independently reviewed, not left at this specification's own deliberately-unfixed level; (4) the reconciliation commitment scheme's specific construction (§14 item 4) must be chosen and proven; (5) consistent with every predecessor document in this series, Zero's leadership must have explicitly accepted, in writing, that client-Guard collusion is bounded, not eliminated, before real revenue is put at risk under this design.

---

## FINAL STATUS: **A — CANDIDATE READY FOR EXTERNAL CRYPTOGRAPHIC AUDIT**

Not B: no Frozen PAY-001 property is violated (§13, verified individually, STOP condition not triggered) — the one new element (the observer role) is an addition requiring its own authorization, not a breach of the existing trust model. Not C, at least not as an open-ended characterization: every primitive this specification uses is mature (§1), and the one genuinely unresolved item — the Proof-of-Backhaul-to-Zero adaptation's own security argument (§12) — is a bounded, scoped audit task with a named starting point, not an undirected research program.

**"Ready for external cryptographic audit" is not "proven safe."** This specification is precise enough — exact object fields, exact verification relations, exact data-retention boundaries — that a cryptographer can now review it productively and find real flaws if they exist, which is the actual purpose of this document. The one property this entire six-document series has consistently, and correctly, refused to claim — full cryptographic resistance to client-Guard collusion — remains exactly as bounded, and exactly as honestly stated, here as in every predecessor.

---

*End of specification. No source code, ADR, or decision matrix was modified. No commit or push was performed as part of this task.*
