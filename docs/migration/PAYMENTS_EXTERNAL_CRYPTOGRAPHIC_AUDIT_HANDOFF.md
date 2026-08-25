# External Cryptographic Audit Handoff — Zero Protocol Service Attribution (PAY-001)

**This document is self-contained.** A reviewer should not need to read any other document in this engagement to understand the problem, the candidate construction, its threat model, or its open questions. Where prior analysis is referenced, its conclusion is restated here in full, not merely cited.

**Status of the underlying policy:** PAY-001 (`PAYMENTS_FINAL_ADR.md`) is **PROPOSED — NOT APPROVED**. Nothing in this handoff, or in the candidate it describes, is authorized for production use. This is a request for cryptographic review of a design, not a deployed or approved system.

**Scope discipline, unchanged from every document in this series:** no source code, ADR, or matrix was modified to produce this handoff. Nothing was committed or pushed. No claim of production safety is made anywhere below.

---

## 1. Executive summary

**Problem.** Zero Protocol is an anonymous relay network funded by subscriptions. Payment must translate into a reward for the specific relay ("Guard") that served a given anonymous session, without ever letting any party — the payment system, the credential issuer, the redemption authority, or the accounting system — reconstruct the chain *payer → voucher → ticket → session → Guard*. The redemption authority (a threshold committee) deliberately never learns which Guard within a published 16-member "guard-set" serves a given ticket; that ignorance is a designed privacy property, not an oversight. This creates the central unsolved question: **what evidence can establish that Guard G served ticket T, sufficient to pay G, without any party learning who used G or which ticket it was?**

**Selected architecture.** A hybrid: (a) a bilateral, mutually-signed service-evidence artifact (`ServiceEvidence`, §4) produced jointly by the client and the Guard at session end, bound to the ticket's own already-unlinkable session key; (b) mandatory reconciliation of aggregated evidence counts against the redemption committee's own independently-recorded ticket counts, in aggregate only; (c) a structurally separate, independent multi-challenger network-observation layer (`ObserverReport`, §9), adapted from a peer-reviewed bandwidth-verification protocol (Proof of Backhaul, NDSS 2024) and informed by two real deployed systems (Nym's mixnode reward mechanism; Witness Chain's economically-secured watchtower network), feeding a statistical fraud-detection signal — never the reward computation directly.

**ServiceEvidence construction, in one sentence:** both the client (using the ticket's own bound ephemeral key) and the Guard (using its existing published relay identity key) sign the same message — an epoch identifier, the Guard's identity, the ticket's session key, a fresh nonce, and a claimed service magnitude — and the artifact is accepted only once per (session key, epoch) pair, then discarded after being folded into an epoch-scoped Merkle aggregate.

**Observer role, in one sentence:** a registered, economically-staked population of independent probers periodically measures each Guard's general network responsiveness — never touching real client traffic or any specific session — producing an aggregate, per-Guard, per-epoch score that is compared against the Guard's aggregate claimed-service volume to flag statistically implausible divergence.

**Accounting boundary, in one sentence:** the accounting system receives only epoch-scoped, per-Guard aggregate counts and a Merkle commitment — never an individual client, session, or ticket identifier — with the one narrow exception that an aggregator component must transiently see the session key to enforce a one-artifact-per-session uniqueness rule before discarding it.

**Threat model, in one sentence:** ten actor classes are modeled (honest baseline; malicious client alone; malicious Guard alone; client+Guard collusion; Guard+observer collusion; multiple colluding observers; malicious/compromised committee; malicious/compromised accounting authority; Sybil Guard+Sybil observer; replay attacker) — see §3 in full.

**Remaining assumptions, stated plainly, not buried:** the independent-observer population is genuinely independent of any Guard it measures, up to a bounded corrupted fraction; the redemption committee behaves as already specified elsewhere in PAY-001 (unchanged by this design); signature schemes and hash functions used are the standard ones already accepted elsewhere in Zero's architecture.

**Known limitations, stated plainly, not buried:** **client-Guard collusion is not, and by a proven argument cannot be, cryptographically prevented under this trust model — it is bounded, not closed.** This is the single most important fact in this document and is not stated once and then softened later.

**Exact audit questions:** given in full in §12 (15 categories, each with specific, answerable questions, not generic prompts).

---

## 2. Architecture

Five trust domains already exist in PAY-001, unmodified by this candidate:

```
Payment domain        — knows payer identity, amount, timestamp; nothing else
Issuance federation   — threshold blind-signs credential batches; cannot link issuance to later use
Redemption committee  — threshold-signs tickets from a (voucher, nullifier, session key, guard-set) tuple;
                         never learns which Guard in the guard-set will serve the ticket
Guards                — verify one threshold signature per ticket, hold no state, make no network call
                         to establish a session; do learn the client's IP (structural, unfixable by
                         payment cryptography, already an accepted limitation)
Directory authorities — governance, topology, payouts; cannot issue, redeem, or deanonymize
```

**This candidate adds exactly one new functional role, not a sixth trust domain in the formal PAY-001 sense, but a role requiring its own governance authorization:** an **independent observer/challenger population** that periodically probes Guards' network responsiveness. It is explicitly *not* the redemption committee, does not gain any visibility the committee is denied, and operates entirely asynchronously from ticket redemption and session establishment. Its addition is flagged as an open governance question (§14), not silently assumed authorized.

**Everything upstream of ticket redemption (payment → voucher → redemption → ticket) is unchanged by this candidate** and is not re-specified here beyond what is needed for context above — it is already-decided PAY-001 architecture, not new material this handoff introduces.

---

## 3. Threat model

Ten actor classes, each with what must remain impossible, impossible-only-with-negligible-probability, or merely economically discouraged — the distinction is load-bearing and preserved throughout this document, not collapsed:

| Actor | Requirement |
|---|---|
| Honest client + honest Guard | Correctness: genuine service must always produce an acceptable artifact (a completeness requirement, not a security property) |
| Malicious client, acting alone | Must be **cryptographically unable** to produce an accepted evidence artifact for any Guard, for a session that did not occur with that Guard |
| Malicious Guard, acting alone | Must be **cryptographically unable** to produce an accepted evidence artifact for any client, for a session that did not occur |
| **Client + Guard collusion** | **Cannot be made cryptographically impossible under this trust model — proven, not assumed (§11).** Requirement reduces to: expected attacker profit must be boundable and drivable non-positive for the intended operating range, given an independent detection signal |
| Guard + observer collusion | Must remain bounded to a formally-tolerated corrupted-observer fraction (borrowed from Proof of Backhaul's own adversary model, §9) |
| Multiple colluding observers | Same bound, extended to a colluding subset; fails open only beyond the tolerated fraction — an explicit, named design boundary |
| Redemption committee compromise (below threshold) | Must remain unable to learn Guard identity, forge a ticket, or link to a payer — unaffected by this candidate, unchanged from existing PAY-001 architecture |
| Accounting authority compromise | Must remain unable to reconstruct payer identity from any record this candidate produces; may misreport aggregates, an integrity (not privacy) failure mode |
| Sybil Guard + Sybil observer | A single operator running both fake Guard and fake observer identities must not be able to manufacture a favorable outcome for its own Sybil Guards below the cost of genuine registration/staking |
| Replay attacker | Must be unable to cause one genuine service event to be counted, and rewarded, more than once — across epochs or within one epoch |

---

## 4. Cryptographic objects

Every object, precisely, per the task's own list.

### Ticket (unchanged, existing PAY-001 architecture — restated for context)
- **Signer:** the redemption committee, via threshold signature.
- **Verifier:** the Guard, via one pairing/signature check at connect time.
- **Message binding:** `{pk_session, guard_set, expiry, tier}` (the exact ticket-content contradictions — `tier` as a linkability field, relative vs. absolute expiry — are open items in the companion governance documents, not resolved or touched by this candidate).
- **Lifetime:** bounded by `expiry`.
- **Replay behavior:** prevented by the committee's own threshold CAS on the underlying nullifier (unchanged).
- **Privacy implications:** none new — this object is unmodified by this candidate.

### `pk_session` (unchanged, existing PAY-001 architecture)
- **Signer:** N/A — a fresh, client-generated ephemeral public key, committed inside the ticket at redemption.
- **Verifier:** the Guard, implicitly, via the Noise_IK handshake using this key as the client's static key.
- **Message binding:** bound inside the ticket itself at redemption.
- **Lifetime:** one session (or the ticket's validity window).
- **Replay behavior:** freshness per session is assumed by construction; **this candidate additionally binds it into `ServiceEvidence`'s uniqueness key (below), which is new.**
- **Privacy implications:** unlinkable to the payer by construction (upstream blind-issuance chain) — this is the property the whole architecture depends on, and this candidate does not weaken it, only reuses it.

### `session_nonce` (**new to this candidate**)
- **Signer:** N/A — generated fresh by the client at session establishment, independent of `pk_session`.
- **Verifier:** implicitly, via inclusion in the signed `ServiceEvidence` digest.
- **Message binding:** included in `ServiceEvidence`'s signed message.
- **Lifetime:** one session.
- **Replay behavior:** provides defense-in-depth against `pk_session` reuse scenarios, on top of `pk_session`'s own assumed freshness — belt-and-suspenders, not the sole replay defense.
- **Privacy implications:** none beyond `pk_session`'s own — freshly generated, never reused, never tied to payer identity.

### `ServiceEvidence` (**new to this candidate** — the central artifact)
```
ServiceEvidence {
    epoch_id:                 u32
    guard_identity:            PublicKey   // existing, published relay identity key
    pk_session:                PublicKey   // the ticket's own session key
    session_nonce:             [u8; 32]
    claimed_service_measure:   u64         // magnitude; bounded by a not-yet-decided ticket byte cap
    client_signature:          Signature   // over the full message above
    guard_signature:           Signature   // over the same full message
}
```
- **Exact signer:** **both** the client (using the ticket's own bound ephemeral private key) **and** the Guard (using its existing long-term relay identity signing key — the same dual-signature pattern already used elsewhere in Zero for node advertisements and consensus documents) — a *bilateral* requirement, not a choice of either.
- **Exact verifier:** the epoch aggregator — checks both signatures against the same message, current epoch, and uniqueness (below).
- **Exact message binding:** `epoch_id ‖ guard_identity ‖ pk_session ‖ session_nonce ‖ claimed_service_measure` — all five fields inside both signatures, so none can be altered without invalidating both.
- **Lifetime:** from session end until the epoch's Merkle aggregate is finalized, then **discarded** — the individual artifact does not persist beyond aggregation.
- **Replay behavior:** accepted at most once per `(pk_session, epoch_id)` pair, checked against a per-epoch spent-evidence registry (the same Bloom-filter-plus-exact-registry pattern already used elsewhere in Zero for voucher double-spend prevention).
- **Privacy implications:** the artifact itself carries no payer-identifying field. `pk_session` is present and is, by construction, not payer-identifying — but its presence here is exactly why the discard-after-aggregation discipline (below) is a hard requirement, not an optimization.

### Signatures (both halves of `ServiceEvidence`)
- Standard, already-accepted-elsewhere signature schemes (the exact algorithm is not fixed by this candidate — it is inherited from whichever primitive Zero's existing dual-sign pattern uses).
- **Verifier:** the epoch aggregator, checking both against the shared message.
- **Lifetime, replay, privacy:** as for `ServiceEvidence` above — the signatures are not independently meaningful outside that artifact.

### Epoch identifiers (`epoch_id`)
- **Signer:** N/A — a network-wide, consensus-derived value (unchanged mechanism from elsewhere in PAY-001's accounting design).
- **Verifier:** the aggregator, checking currency against the present epoch (or an explicitly open grace window, a governance-set parameter, not fixed here).
- **Message binding:** included inside every signed artifact in this design.
- **Lifetime:** one accounting epoch.
- **Replay behavior:** the primary binding mechanism preventing cross-epoch reuse of any artifact.
- **Privacy implications:** none — epoch boundaries are already public, network-wide information.

### Uniqueness key (`(pk_session, epoch_id)`)
- **Not itself a signed object** — a derived index into the aggregator's spent-evidence registry.
- **Verifier:** the aggregator.
- **Lifetime:** one epoch's registry, prunable after epoch close.
- **Replay behavior:** this *is* the replay/duplicate defense mechanism.
- **Privacy implications:** requires the aggregator to see `pk_session` transiently — the one deliberate, narrow exception to "accounting never touches session-level data," justified because `pk_session` was never payer-identifying to begin with (§6).

### `ObserverReport` (**new to this candidate**)
```
ObserverReport {
    observer_id:              RegisteredObserverKey   // a registered, staked identity — not anonymous
    guard_identity:            PublicKey
    measurement_interval_id:   u64                      // finer-grained than epoch_id
    measured_score:            f32                      // coarse responsiveness/throughput figure
    observer_signature:        Signature
}
```
- **Exact signer:** the individual observer, over its own measurement only.
- **Exact verifier:** the aggregator (for individual reports) and, in aggregate, anyone auditing the resulting per-Guard score.
- **Exact message binding:** `guard_identity ‖ measurement_interval_id ‖ measured_score`.
- **Lifetime:** one measurement interval, then folded into a per-Guard, per-epoch aggregate.
- **Replay behavior:** a duplicate `(observer_id, guard_identity, measurement_interval_id)` tuple is rejected, mirroring `ServiceEvidence`'s own uniqueness pattern.
- **Privacy implications:** never touches client traffic, session identifiers, or ticket data — probes are synthetic, observer-generated traffic directed at the Guard's public network endpoint only.

### Aggregate / Merkle material
- **Signer:** the accounting authority publishes the epoch's Merkle root (for auditability); no individual party signs the aggregate itself as a truth claim.
- **Verifier:** anyone, via standard Merkle-inclusion proofs against the published root; the redemption committee's own aggregate count, for reconciliation.
- **Message binding:** the root commits to the full set of that epoch's accepted `ServiceEvidence` artifacts for a given Guard.
- **Lifetime:** retained long-term as an audit anchor (unlike the individual artifacts it commits to, which are discarded).
- **Replay behavior:** N/A — an aggregate is a summary, not a replayable claim.
- **Privacy implications:** the root and the aggregate count are safe to retain and publish; **the leaves used to construct it are not**, and must not be retained past construction.

---

## 5. Verification relations

Stated once, precisely, for the two new artifacts (existing PAY-001 objects' verification relations are unchanged and not restated):

**`Verify(ServiceEvidence) = 1` iff, all of:**
1. `client_signature` verifies against the ticket's bound ephemeral public key, over exactly `epoch_id ‖ guard_identity ‖ pk_session ‖ session_nonce ‖ claimed_service_measure`.
2. `guard_signature` verifies against the published consensus/DHT record for `guard_identity`, over the same message.
3. `epoch_id` is current or within an explicitly open grace window.
4. `(pk_session, epoch_id)` has not previously been accepted into this epoch's spent-evidence registry.

**`Verify(ObserverReport) = 1` iff:**
1. `observer_signature` verifies against the registered observer's own key, over `guard_identity ‖ measurement_interval_id ‖ measured_score`.
2. `(observer_id, guard_identity, measurement_interval_id)` has not been previously accepted.
3. `observer_id` is a currently-registered, staked identity (an operational, not purely cryptographic, check).

**Redemption Consistency check:** for every guard-set `S` and epoch `e`, `aggregate_service_evidence_count(S, e) ≤ redemption_count(S, e)` — an inequality over aggregate counts only, checkable via a blinded commitment comparison, never via matching any individual evidence artifact to any individual redemption event.

---

## 6. Privacy model

What each party learns, and — critically — what none of them can reconstruct:

| Item | Exposed to the observation/accounting layer? |
|---|---|
| Payer identity | No — no object in this design carries a payment-domain field |
| Voucher identity | No — consumed before this design's scope begins |
| Ticket identity (indirectly, via `pk_session`) | Transiently, to the aggregator only, for the uniqueness check — discarded after aggregation |
| Client IP | No — the observation layer never touches real client traffic; the Guard alone knows client IP, an already-accepted, structural limitation of being an entry hop |
| `pk_session` | Present in `ServiceEvidence`, necessarily — already not payer-identifying by construction |
| CID | No |
| Destination | No |
| Guard identity across sessions/epochs | Yes, necessarily — already public information (published relay identity), not a new leak |
| Observer-to-session correlation | Never — observers measure Guards generically, never in reference to any specific client session |

**What accounting learns, precisely:** per-Guard, per-epoch aggregate counts, a Merkle commitment, and a per-Guard, per-epoch aggregate anomaly flag. **Never** an individual client, session, or ticket — the one narrow exception (transient `pk_session` visibility to the aggregator, discarded immediately after use) is stated explicitly here, not hidden in a footnote.

---

## 7. Collusion model

Restated in full, distinguishing **PROVABLE CLAIMS** from **ECONOMICALLY BOUNDED CLAIMS** — per this task's own explicit instruction not to conflate them:

| Actor pair | Class of claim | What holds |
|---|---|---|
| Client alone | **PROVABLE** | Cryptographically prevented — missing `guard_signature` |
| Guard alone | **PROVABLE** | Cryptographically prevented — missing `client_signature` |
| **Client + Guard** | **ECONOMICALLY BOUNDED — explicitly NOT a provable/cryptographic claim** | A colluding pair can jointly produce a fully valid artifact for fabricated or exaggerated service; detectable only via the independent observer layer's aggregate anomaly signal, and only for large/anomalous fabrication patterns, never for a single low-volume instance; the achievable property is a bound on expected attacker profit, contingent on the observer layer's own independence assumption, never an absolute guarantee |
| Guard + observer, below the tolerated corrupted fraction | **PROVABLE, conditional on an UNVERIFIED ASSUMPTION** (that the corrupted fraction genuinely stays below the protocol's threshold) | Formally bounded by the Proof-of-Backhaul-derived structure — the proof itself is sound; whether the real-world corrupted fraction stays within bounds is not something cryptography can guarantee |
| Multiple colluding observers, at/above the tolerated fraction | **NEITHER PROVABLE NOR BOUNDED** | An explicit, named design failure boundary — the protocol makes no claim at all beyond this threshold |
| Sybil Guard + Sybil observer | **ECONOMICALLY BOUNDED ONLY, AND ONLY IF a further, unspecified condition holds** | Bounded only if observer-registration cost exceeds expected fraud profit — a parameter this design does not set, and a genuinely open risk (§11) |
| Committee compromise (below threshold) | **PROVABLE** | Unaffected by this candidate — unchanged from existing PAY-001 guarantees |
| Accounting authority compromise | **PROVABLE for the privacy claim; UNVERIFIED for the integrity claim** | Cannot reconstruct payer identity (provable, structural); *can* misreport aggregates without independent auditability, which is not yet designed (§11) |

**Restated once more, because this is the task's explicit, repeated concern: client-Guard collusion is never described anywhere in this document, or any predecessor, as "cryptographically prevented." It is bounded. This distinction is load-bearing for every governance and engineering decision downstream of this handoff.**

---

## 8. Replay model

| Scenario | Handling |
|---|---|
| Duplicate `ServiceEvidence` | Rejected by the `(pk_session, epoch_id)` uniqueness check |
| Stale evidence | Rejected by the `epoch_id`-currency check |
| Cross-epoch replay | Rejected — `epoch_id` is inside the signed digest, unalterable without invalidating both signatures |
| Cross-Guard replay | Rejected — `guard_identity` is inside the signed digest |
| Cross-ticket replay | Rejected — `pk_session` is inside the signed digest and is the uniqueness key |
| Concurrent redemption (same ticket, two Guards in one guard-set) | **Out of scope for this candidate** — an already-acknowledged, still-open gap at the redemption layer (elsewhere in PAY-001, not created or fixed by this design) |
| Duplicate `ObserverReport` | Rejected by an analogous `(observer_id, guard_identity, measurement_interval_id)` uniqueness check |

---

## 9. Observer model

- **Selection:** **not numerically fixed by this candidate** — requires a registered, staked population (not an open, unauthenticated one, which would be trivially Sybil-able).
- **Independence:** established structurally the same way two real deployed systems achieve it — Nym's validator-probe network (mixnode QoS measured via independently-injected test packets roughly every 15 minutes) and Witness Chain's economically-secured watchtower network (independent observers with real, slashable collateral, securing over $5B in delegated value as of available information) — cited as evidence the *pattern* works in production, not as evidence either system has solved Zero's *exact* problem (neither attributes reward to a specific anonymous session; both operate at a coarser capacity/QoS granularity).
- **What is measured:** synthetic, observer-generated challenge traffic and the Guard's response — never real client traffic, never anything session-specific.
- **Anti-collusion structure:** adapted from Proof of Backhaul (NDSS 2024), whose own threat model — a static adversary corrupting at most a fraction `f` of `n` challenge servers, explicitly including the possibility that the measured party itself is also corrupted and colluding with those challengers — is the closest available peer-reviewed precedent. **An important, precise caveat this handoff does not omit:** Proof of Backhaul's own threat model has **no client-analog role at all** — it is a two-party (prover, challengers) problem, not Zero's three-party (client, Guard, observer) problem. Its formal bound transfers cleanly to the *Guard-observer* collusion pairing in this design; it says nothing about, and does not need to be stretched to cover, client-Guard collusion, which remains a separate, unclosed gap (§7).
- **Numeric thresholds:** deliberately not fixed here — no evidence available to this engagement supports a specific `f`/`n` value for Zero's own deployment scale; this is named as an open item for the external reviewer and eventual governance decision, not guessed at.

---

## 10. Accounting interface

The accounting system receives, per Guard and epoch: a Merkle root committing that epoch's accepted `ServiceEvidence` set for that Guard; an aggregate claimed-service total (the actual reward-formula input); and an aggregate anomaly flag from the observer layer (feeding audit/dispute review only, never the reward computation directly). **It never receives an individual client, session, or ticket identifier.** The one point of narrower exposure — the aggregator's transient view of `pk_session` for the uniqueness check — is architecturally isolated from the broader accounting system as a hard design requirement, not an implementation detail left to discretion.

Redemption Consistency is enforced as an aggregate-count inequality against the committee's own independently-recorded redemption count — never as a per-event match.

---

## 11. Known limitations

Stated in full, per the task's explicit instruction not to minimize any of them:

- **Client + Guard collusion is not cryptographically closed.** This is proven, not merely observed — the underlying argument: any evidence artifact whose only signers are parties who both benefit from a false claim is, by construction, indistinguishable from a genuine artifact to any verifier whose check depends only on values those same parties chose. No signature scheme, threshold construction, or zero-knowledge proof evaluated anywhere in this engagement's research changes this, because the failure is about *whose keys can produce the evidence*, not about *how strong the cryptography is*. The achievable mitigation is a bounded, non-zero, quantified residual fraud rate — never elimination.
- **Guard + observer collusion is bounded, not eliminated**, and only within a formally-tolerated corrupted-observer fraction whose real-world value is not fixed by this design and is not independently verifiable by cryptography alone — it depends on the observer population's actual, ongoing independence in deployment.
- **Sybil observer + Sybil Guard collusion is the least-examined risk in this design.** A single operator controlling both fake Guard identities and fake observer identities could, in principle, manufacture a favorable measurement outcome for itself. Mitigation depends entirely on observer-registration economics that this design does not set and has not proven sufficient.
- **Observer independence is an assumption, not a proof.** The design borrows a formal structure (Proof of Backhaul) whose guarantee is only as strong as the corrupted-fraction assumption holding — this is explicitly named as an operational, not cryptographic, dependency.
- **Uniqueness registry integrity is load-bearing and not independently audited by this design.** If the spent-evidence registry itself can be manipulated (by a compromised aggregator, for instance), the replay/duplicate defenses this entire design relies on are undermined — this is named as a component requiring its own integrity guarantee, not assumed free.
- **Transient `pk_session` exposure to the aggregator is a real, if narrow and justified, privacy-relevant design choice**, not a zero-cost abstraction — it depends on strict, enforced discard-after-aggregation discipline that a cryptographic proof alone does not guarantee; it requires implementation-level review (§12).
- **Aggregate timing leakage is not fully closed.** Probe-response timing, aggregated over many measurement intervals, could in principle be correlated against other observable signals by a sufficiently sophisticated adversary — named as an open question in prior analysis, not resolved here.
- **Implementation-level logging/linkability risk is real and outside this document's own guarantee.** A correct cryptographic design can still be undermined by an implementation that, for instance, logs `pk_session` beyond its required transient window, or a monitoring/debugging tool that persists observer-probe-to-Guard correlations longer than the design intends. This is flagged explicitly as an audit category (§12, item I) precisely because a paper design cannot certify an implementation it has not seen.

---

## 12. External audit questions

Fifteen categories, each with specific, answerable questions — not generic prompts.

1. **Signature binding:** Does binding all five `ServiceEvidence` fields inside one signed digest (rather than, e.g., separate signatures per field) introduce any malleability risk under the specific signature scheme eventually chosen?
2. **Transcript binding:** Is binding `session_nonce` in addition to `pk_session` genuinely necessary, or is `pk_session`'s own assumed freshness already sufficient — i.e., is `session_nonce` defense-in-depth or a load-bearing requirement?
3. **Replay:** Does the epoch-grace-window design (allowing late submission) create any exploitable window for cross-epoch replay that the core binding does not close?
4. **Uniqueness:** Is the `(pk_session, epoch_id)` uniqueness registry's integrity itself provable, or does it depend on trusting the aggregator's own honest operation — and if the latter, what independent check exists?
5. **Observer independence:** What minimum registered-observer population size and staking structure would make the Proof-of-Backhaul-derived `f`/`n` bound meaningful at Zero's actual expected network scale?
6. **Collusion:** Does the Proof-of-Backhaul-to-Zero adaptation (a two-role bound applied to a three-role setting, §9) require its own, fresh formal security argument, or can PoB's own proof be shown to transfer with only notational changes?
7. **Sybil behavior:** What is the minimum registered-observer admission cost required to make Sybil-observer registration unprofitable relative to the Guard-collusion profit it would enable?
8. **Anonymity/linkability:** Does the transient `pk_session` exposure at the aggregator (§4, §6) create any linkability risk beyond what already exists at the ticket-redemption layer, under any realistic aggregator implementation?
9. **Timing leakage:** Can probe-response timing patterns, aggregated across many measurement intervals, be correlated against real session timing by a global or well-positioned passive observer, and if so, how severe is this relative to the mixnet's own already-acknowledged timing-correlation limitations?
10. **Aggregate leakage:** Does a Guard's long-term aggregate reward/service-count pattern itself become a fingerprintable signal across many epochs, independent of any single epoch's privacy properties?
11. **Merkle/audit soundness:** Is the chosen Merkle construction's collision-resistance sufficient, and is the inclusion-proof mechanism actually usable for the kind of targeted, privacy-preserving spot-audit this design assumes is possible?
12. **Accounting soundness:** Can the redemption-consistency inequality (§5, §10) be checked without ever requiring the accounting system or the committee to see more than aggregate counts, under the specific commitment scheme eventually chosen (Pedersen-based or ZK-based, not fixed by this design)?
13. **Reward manipulation:** Does the reward formula's per-ticket partition property (a separate, already-analyzed requirement from prior work in this engagement) actually hold for whatever concrete implementation is built, or only for the abstract description given here?
14. **Failure/recovery:** What happens to `ServiceEvidence` artifacts in flight during an aggregator crash before epoch-close finalization — is double-counting or silent loss possible across a restart?
15. **Malicious observer behavior:** Beyond the formal `f`/`n` bound, what operational monitoring would detect a slow, below-threshold drift toward observer corruption before it becomes exploitable?

---

## 13. Implementation gate

**Not authorized until external cryptographic review approves the design, and the governance decisions named in §14 are separately resolved:**

- Production reward attribution using this or any derivative construction.
- Real monetary settlement of any kind based on this design's output.
- Production deployment of the redemption-committee-adjacent accounting/reconciliation component described here.
- Production deployment of the observer/challenger network — including any deployment using real (not synthetic/testnet) stake or real Guard measurements.
- Any public claim, marketing material, or governance communication describing this system as "collusion-resistant" without the explicit, bounded, non-absolute qualification given in §7 and §11.

**What remains authorized, per every predecessor document in this series:** freezing already-source-decided architecture elements unaffected by this candidate; prototyping the `ServiceEvidence` bilateral-signing and reconciliation components (which use only already-mature primitives) behind a feature flag with no real revenue attached; continued research and governance-decision preparation.

---

## 14. Required sign-offs

Before this candidate may exit "proposed" status for any component:

1. **External cryptographic review** of the items in §12, in full — not a subset.
2. **Governance approval** of the new observer role's authorization, recruitment/staking model, and its relationship to the existing five PAY-001 trust domains (§2).
3. **Governance approval** of the residual, non-zero client-Guard collusion risk (§7, §11) as an accepted launch condition — an explicit risk-acceptance decision, not a technical question this document or any cryptographer can resolve alone.
4. **Governance decision** on the specific parameters this design deliberately leaves open: `f`/`n` thresholds, observer selection algorithm, ticket byte cap, reward-formula role multipliers and quality discounts, and the statistical audit's detection/penalty thresholds.
5. **Selection and proof** of the specific reconciliation commitment scheme (§5, §10), including explicit evaluation of post-quantum readiness consistent with the rest of Zero's protocol posture.
6. **Design and approval** of the dispute/appeal process for a Guard flagged by the observer layer's anomaly signal — currently an interface point only (§10), with no content specified anywhere in this engagement's work.

---

## FINAL STATUS: **READY FOR EXTERNAL CRYPTOGRAPHIC REVIEW**

This status means the design is concrete and precise enough — exact object fields, exact verification relations, exact data-retention and privacy boundaries, an exhaustive and honestly-classified collusion table — for a professional cryptographer to review productively and find real flaws if they exist. **It does not mean the design is proven safe, approved, or authorized for any production use** (§13). The one property this entire body of work has consistently refused to overclaim — full cryptographic resistance to client-Guard collusion — is stated here, as in every predecessor document, as bounded and not closed, because that is what the evidence and the proof in this engagement's research actually support.

---

*End of handoff document. No source code, ADR, or decision matrix was modified. No commit or push was performed as part of this task.*
