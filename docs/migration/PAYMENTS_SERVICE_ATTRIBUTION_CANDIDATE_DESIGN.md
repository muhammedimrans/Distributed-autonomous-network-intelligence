# Service Attribution Candidate Design — Multi-Challenger Independent Observation

**Purpose:** a concrete candidate design, reviewable by an external cryptographer, adapting multi-challenger independent-observation prior art to Zero's anonymous relay-reward problem. **Design analysis only.** No source code, ADR, or matrix was modified. Nothing was committed or pushed. This document does not claim the candidate is production-safe — every claim is qualified by what has and has not been proven.

**A methodological disclosure required for honesty here:** this session's web-fetch tooling could not directly retrieve the full text of the Proof of Backhaul paper or Witness Chain's technical documentation — every primary-source URL attempted (arxiv.org, ar5iv.labs.arxiv.org, semanticscholar.org, deepai.org, ndss-symposium.org, docs.witnesschain.com) was blocked by this sandbox's network egress policy. What follows draws on the search tool's own synthesis of these sources, which in the Proof of Backhaul case surfaced genuine technical detail beyond abstract level (a specific adversary model, a specific security-bound structure) — not a bare summary — but several fields the task asks for (exact replay-resistance mechanism, exact dispute process, exact false-positive/negative numbers, exact performance overhead) were **not** found in accessible material and are marked **NOT VERIFIABLE IN THIS SESSION** rather than invented. This is stated plainly per the task's "do not summarize only from abstracts" instruction and its prohibition on inventing numbers the literature doesn't support.

**Labeling convention, unchanged from the prior three documents:** **SOURCE-DERIVED FACT**, **EXTERNAL RESEARCH** (cited, with the access caveat above), **INFERENCE**, **NEW DESIGN PROPOSAL**.

---

## 1. Chosen candidate

**A hybrid, not a pure adoption of any single system:** bilateral (client+Guard) signed session receipts, epoch/nonce-bound (mature pattern), Merkle-aggregated and reconciled against redemption counts (mature pattern) — **plus** an independent, multi-challenger network-observation layer adapted from Proof of Backhaul's formal collusion-bound structure, informed by the operational pattern of Witness Chain's deployed, economically-secured watchtower network and Nym's deployed validator-probe mechanism. Named here as **Candidate F (Hybrid)** in §9's scoring, and justified against the five alternatives there, not asserted without comparison.

---

## 2. Proof of Backhaul analysis

Extracted from the search tool's synthesis of the paper (Sheng, Yadav, Sevani, Babu, Anand, Tyagi, Viswanath — NDSS 2024, arXiv:2210.11546), with the access caveat above governing which fields could be verified.

| Element | Finding | Verification status |
|---|---|---|
| **Threat model** | A **static** adversary (corruption decisions fixed *before* the protocol runs, not adaptive) corrupts at most `f` of `n` challenge servers; the **prover can also be corrupted**, i.e., the protocol explicitly models prover-challenger collusion, not just an honest prover facing malicious challengers | EXTERNAL RESEARCH — specific and confirmed |
| **Challenge generation** | Multiple independent challenge servers generate and transmit challenge traffic to the prover (the access-point/backhaul-link operator being measured) | EXTERNAL RESEARCH — confirmed at this level of detail; the exact challenge-content generation algorithm was not found in accessible material |
| **Challenger independence** | Assumed structurally via the `f`-of-`n` corruption bound; **the paper explicitly models the adversary as having access to "additional links with arbitrarily high bandwidth" connecting corrupted challengers to the prover** — i.e., the specific attack modeled is a colluding prover-plus-challenger subset using a fast side-channel to fake responses within the time budget a genuine (slower) backhaul link would require | EXTERNAL RESEARCH — this is a precise, valuable, and directly transferable detail, not abstract-level |
| **Evidence produced** | Aggregated challenge-response traffic across the `n` challenge servers | EXTERNAL RESEARCH — confirmed at this level; exact artifact schema NOT VERIFIABLE IN THIS SESSION |
| **Verification** | Uses "cryptographic primitives" (unspecified in accessible material) to ensure a corrupted subset of challengers, or challengers-plus-prover jointly, cannot maliciously modify the result in their favor | EXTERNAL RESEARCH — the *existence and goal* of the mechanism is confirmed; the *specific primitive* is NOT VERIFIABLE IN THIS SESSION |
| **Anti-collusion guarantee** | **Formal**, not merely engineering-level: "a formal security model establishing guarantees of accurate bandwidth measurement as a function of the maximum fraction of malicious actors" — i.e., an `f`/`n`-style quantified bound in the tradition of Byzantine-fault-tolerance literature, not a heuristic | EXTERNAL RESEARCH — this is the paper's central, most valuable contribution for Zero's purposes |
| **Replay resistance** | NOT VERIFIABLE IN THIS SESSION |
| **Aggregation** | Confirmed: "aggregates challenge traffic from multiple challenge servers" — mechanism for combining `n` independent measurements into one result | EXTERNAL RESEARCH — confirmed at this level |
| **Dispute handling** | NOT VERIFIABLE IN THIS SESSION |
| **False-positive/false-negative behavior** | NOT VERIFIABLE IN THIS SESSION — no specific rates or bounds found in accessible material; do not assume a specific number exists in the paper without direct access to verify it |
| **Required trust assumptions** | Static (non-adaptive) adversary; at most `f` of `n` challengers corrupted; corrupted challengers may coordinate with a corrupted prover; the honest majority/supermajority of challengers is assumed genuinely independent of the prover | EXTERNAL RESEARCH — confirmed |
| **Performance cost** | NOT VERIFIABLE IN THIS SESSION |

### Precisely which security property Zero could reuse, and which cannot

**Reusable:** the *formal-bound* structure itself — a quantified guarantee expressed as a function of the corrupted-challenger fraction, and the explicit inclusion of prover-challenger collusion (not just an honest-prover assumption) inside the adversary model from the start, are directly transferable design *patterns*, independent of the specific cryptographic primitives PoB uses (which this session could not verify).

**A precision correction to this document's own predecessor's framing, found only by attempting this deeper read:** Proof of Backhaul measures **raw link capacity** — "can this backhaul link sustain N bandwidth" — using challenge traffic generated by the challengers themselves, with **no third "customer" party in its threat model at all**. It does not, and was not designed to, attribute *delivered service to a specific end-user session*. **This means PoB's threat model does not include an analog of Zero's actual central problem — a client colluding with a Guard to misattribute service the client itself is party to.** PoB solves "prover lies to challengers about its own link capacity, possibly with some challengers' help" — a two-role problem (prover, challengers). Zero's problem is a **three-role** problem (client, Guard, independent observer), where the collusion of concern is between the first two, not between the measured party and the measurer. **PoB's collusion-bound structure is reusable as a pattern for the (Guard, independent-observer) relationship specifically — it does not, by itself, say anything about the (client, Guard) collusion Zero's own research spec proved cryptographically unclosable.** This is a genuine, load-bearing refinement this document adds precisely because it went past the abstract-level claim the prior review package made.

---

## 3. Zero adaptation

Mapping Proof of Backhaul's concepts onto Zero's own architecture and terminology, preserved exactly (SOURCE-DERIVED FACT terms: Guard, Mix1, Mix2, Exit, redemption committee, ticket, session key, CID, epoch):

| Proof of Backhaul concept | Zero mapping | Notes |
|---|---|---|
| Prover (access point/backhaul link) | **Guard** specifically, not Mix1/Mix2/Exit | Reward attribution (PAY-001's own stated problem) concerns the Guard hop specifically — the party the client directly connects to and whose identity a ticket's guard-set references. Applying this pattern to Mix1/Mix2/Exit would need its own, separate design work not attempted here, since PAY-001's own accounting lifecycle (companion briefs) is scoped to Guard reward specifically |
| Challenge servers (`n`, up to `f` corrupted) | **An independent prober population**, structurally the same role Zero's existing DirAuth active-probing infrastructure already occupies (per the repository audit), but requiring **multiple, mutually-independent instances** rather than a single centralized DirAuth-only prober, to actually instantiate PoB's `f`-of-`n` bound rather than a single-point-of-trust measurement |
| Bandwidth being measured | **Not a raw capacity measurement** — per §2's precision correction, this must instead feed into a *fraud-detection cross-check* against a Guard's **claimed** service volume for a given epoch, not stand alone as the reward basis (consistent with PAY-001's own intent to demote capacity measurement to an admission signal only, companion audit's own finding) |
| Aggregated proof of bandwidth | **Feeds `p(K)` in the research spec's Collusion Resistance bound** — an anomaly/outlier signal, not itself the authoritative accounting event |
| — (no analog in PoB) | **Ticket, session key, CID, redemption committee** — unchanged from PAY-001's existing architecture; this design does not touch ticket issuance or redemption at all, only the post-redemption service-proof step |
| — (no analog in PoB) | **Epoch** — reused as-is; the independent-observer aggregate is computed and reconciled per the same epoch boundary already defined elsewhere in PAY-001's accounting lifecycle |

### Frozen-property preservation, checked explicitly

- **Guard never receives a voucher:** preserved — this design operates entirely after ticket redemption and Guard-side ticket verification; the independent observer never interacts with the voucher/ticket layer.
- **No synchronous committee lookup at connect time:** preserved — the independent-prober layer operates asynchronously and periodically (matching Nym's ~15-minute probe cadence, §6), entirely decoupled from the connect-time handshake.
- **Payment identity separated from redemption:** preserved — nothing in this design introduces any payment-domain data into the observation layer.
- **No central payment database:** preserved — the observer network's own aggregate outputs are epoch-scoped measurement scores, not a payment ledger.
- **Anonymous ticket model:** preserved, **with one caveat requiring explicit design discipline, not automatic**: the independent prober must probe Guards generically (by Guard identity, at the network-protocol level) and must **never** correlate its probes against specific client sessions or ticket redemptions — this is achievable (Nym's own deployed model does exactly this, probing nodes independent of any specific user session, §6) but is a discipline requirement on the implementation, not a property this design guarantees for free.

---

## 4. Critical collusion analysis

Eight actors, per the task's own list, evaluated against the Zero-adapted design in §3.

| Actor | What can be fabricated | What remains detectable | What remains economically bounded |
|---|---|---|---|
| **A. Malicious client (alone)** | A fabricated service-proof artifact naming any Guard, per the research spec's own finding, if unilateral signing is retained | Bilateral signing (already part of this design, §1) closes this outright — a lone client cannot produce the Guard's half of the receipt | N/A — closed cryptographically, not merely bounded |
| **B. Malicious Guard (alone)** | Same class of unilateral fabrication, roles reversed | Bilateral signing closes this outright, symmetric to A | N/A — closed cryptographically |
| **C. Client + Guard collusion** | A jointly-signed, fully "valid" bilateral receipt for a session that delivered less (or no) real service — per the research spec's proven impossibility, this is **not** cryptographically closeable | The independent observer's periodic probing of the Guard's general responsiveness/throughput may surface a **statistical** anomaly if the fabrication pattern is large enough relative to the Guard's genuine baseline — **not** if a single, low-volume fabricated claim is embedded within otherwise-genuine traffic (§2's precision correction: the observer measures the Guard's link generally, not this specific claimed session) | Bounded only per the research spec's `(p(K), π)` formula — expected profit driven non-positive only for sufficiently large, sufficiently anomalous `K`, never absolutely |
| **D. Guard + observer collusion** | If a corrupted observer colludes with the Guard being measured, it can report favorable (inflated) measurements for that Guard, directly analogous to PoB's own modeled threat (§2) | PoB's `f`-of-`n` bound: detectable/bounded as long as the corrupted-observer fraction stays below the protocol's tolerated threshold, since the *other* `n − f` honest, independent observers' measurements diverge from the corrupted one(s) | Bounded by the same `f`/`n` formal structure PoB establishes — this is the one collusion category in this table where a **cryptographically formal**, not merely economic, bound is available, precisely because PoB's own threat model *does* cover this pairing (Guard-observer), unlike client-Guard |
| **E. Multiple colluding observers** | If the colluding-observer count exceeds the design's tolerated `f`, the aggregate measurement itself can be corrupted arbitrarily — this is a direct, known failure mode of any `f`-of-`n` threshold system, not unique to this application | Detectable only if independent evidence exists *outside* the observer network itself (e.g., cross-checking against a second, differently-operated observer population) — otherwise this is the system's designed failure boundary, not a gap unique to Zero's adaptation | Not economically bounded beyond whatever collateral individual observers post — this is why observer-population diversity/independence (mirroring the redemption committee's own already-acknowledged "operator independence is the assumption most likely to fail," SOURCE-DERIVED FACT) is load-bearing here too |
| **F. Malicious observer (single, below threshold)** | Can misreport its own individual measurement | Fully bounded by the `f`-of-`n` design as long as it remains a minority — this is precisely what the formal bound (§2) guarantees | Bounded cryptographically/formally, not merely economically, for this specific single-actor case |
| **G. Sybil Guard + Sybil observer** | A single operator running both fake Guard identities *and* fake observer identities could attempt to manufacture its own favorable `f`-of-`n` outcome for its own Sybil Guards | **A genuinely new, compound risk this design must explicitly guard against** — not evaluated by PoB (which has no Sybil-observer concept in a permissionless-observer deployment) nor by this document's predecessors in this depth. Mitigation requires the observer population itself to have independent admission/staking requirements (as Witness Chain's own economically-secured watchtower model does, §6) sufficient to make Sybil observer registration costly relative to the fraud it would enable | Bounded only if observer-registration cost exceeds the expected fraud profit — an economic design parameter this document does not set, consistent with not inventing policy |
| **H. Replay attacker** | Resubmission of a genuine past artifact into a new epoch | Closed by mature epoch/nonce-binding (§1, already part of this design, following the Zcash-nullifier pattern established in the prior documents in this series) | N/A — closed cryptographically |

**The table's central finding, stated plainly: actor C (client+Guard collusion) remains the one row without a cryptographically formal closure — exactly consistent with the research spec's proven impossibility — while actor D (Guard+observer collusion) is the one row where this design newly achieves a formal, not merely economic, bound, borrowed directly from PoB. Actor G (compound Sybil) is a genuinely new risk this deeper design pass surfaces that no prior document in this series identified.**

---

## 5. Information leakage

What an observer/challenger would learn, evaluated item by item against the task's own list:

| Item | Does the observer learn this? |
|---|---|
| Client IP | **No** — the observer probes the Guard's network-facing endpoint directly; it has no mechanism to observe or correlate any specific client's traffic, provided (per §3's discipline requirement) the observer never attempts session-level correlation |
| Guard identity | **Yes, necessarily** — the observer must know which Guard it is probing; this is not a leak beyond what is already public (Guard addresses/identities are published in the consensus/DHT, SOURCE-DERIVED FACT elsewhere in Zero's existing architecture) |
| Ticket | **No** — the observation layer never interacts with the ticket/redemption layer at all (§3) |
| Session key (`pk_session`) | **No**, by the same reasoning |
| Destination | **No** — probing the Guard's link characteristics does not require or produce knowledge of what real clients' traffic is destined for |
| Packet count / byte count | **Yes, but only of the observer's own synthetic challenge traffic and the Guard's aggregate responsiveness to it** — not of any real client's packet/byte counts, provided probing is architecturally separated from real traffic (the same separation Nym's own deployed test-packet probing already achieves, §6) |
| Timing | **Yes**, of the probe-response timing specifically — this is the measurement itself; **residual risk, not fully closed by this document**: if probe timing is ever correlatable against real-session timing by a sophisticated adversary, this could reintroduce a side-channel not evaluated in depth here (named explicitly as an open question, not claimed solved) |
| CID | **No** — CIDs are per-circuit, per-client identifiers never exposed to the observation layer under this design |
| `guard_set` | **No** — the observer probes individual Guards directly by their own network identity, with no need to know or reference any ticket's guard-set membership |
| Epoch | **Yes, necessarily** — the observer's aggregate output is epoch-scoped, exactly as every other aggregate in Zero's accounting lifecycle already is |

### Can the mechanism operate without creating payer → ticket → session → Guard linkability?

**Yes, structurally, under the design as specified** — the observation layer's only join key is Guard identity plus epoch, neither of which connects to any payer-, ticket-, or session-identifying field anywhere in the pipeline (Track D/E of the companion briefs already established this same separation for the aggregate accounting layer; this design's observation component adds no new join key beyond what those layers already carefully avoid). **The caveat is operational discipline, not cryptographic guarantee:** nothing prevents a poorly-implemented observer from *also* logging session-level detail it happens to see in transit if it is positioned as an on-path observer rather than an active off-path prober — this design assumes (and must enforce as a hard implementation requirement, not merely a preference) that observers are **active probers injecting their own synthetic challenge traffic**, not passive traffic inspectors, precisely to avoid this risk.

---

## 6. Nym comparison

Explicit, dimension-by-dimension, per the task's own list — **not claiming Nym solves Zero's exact payment-attribution problem**, stated up front.

| Dimension | Nym mixmining (EXTERNAL RESEARCH, confirmed) | Zero's candidate design (this document) |
|---|---|---|
| What is measured | Responsiveness of a mix node to independently-injected test packets, roughly every 15 minutes | Same core mechanism (independent challenge/probe traffic), but explicitly scoped as a **secondary fraud-detection cross-check**, not the primary reward basis |
| Who observes | Nym **validators** — a fixed, staked, semi-trusted operator population | An independent prober population, structurally analogous to Zero's existing DirAuth role but requiring genuine `f`-of-`n` multiplicity (§2, §3) rather than a single centralized instance |
| Who is rewarded | The mix node itself, based on measured QoS and staked delegation | The Guard, but **only** via the already-decided ticket-redemption-count reward basis (companion briefs) — this design's observation layer does not itself determine reward amount, only flags anomalies |
| How cheating is detected | A node failing to pass through / respond to test packets is scored down for that measurement interval | An observer-detected anomaly feeds `p(K)` in the research spec's bounded Collusion Resistance formula — a fundamentally different use of the signal (fraud-flagging vs. direct reward-scoring) |
| Capacity-based vs. actual-service-based reward | **Confirmed capacity/QoS-based** — Nym does not attribute reward to specific redeemed credentials or sessions at all | Zero's actual reward basis remains ticket-redemption-count (companion briefs' own already-established direction) — this design's observer layer is explicitly *not* proposed as a reward-basis change, only a fraud check layered on top |
| Privacy model | Test packets are synthetic, injected by validators, structurally separated from real user traffic — validators do not (per available information) attempt to correlate probes with specific user sessions | Same separation is required by design (§5) — Nym's deployed precedent is direct evidence this separation is achievable in production, not merely theoretical |
| Collusion model | **Not evaluated in depth in available material** — Nym's validator set is itself a semi-trusted, staked population; whether Nym's own published cryptoeconomics analyzes validator-node collusion with comparable formality to PoB's `f`-of-`n` bound was not established in this research pass | This design borrows PoB's *formal* bound specifically because Nym's own treatment of this question was not found to be as rigorously specified in accessible material |
| Operational requirements | A live, deployed validator infrastructure already exists and functions at production scale | Requires standing up genuine observer multiplicity (not just reusing a single DirAuth instance) — a real, non-trivial operational lift this document does not minimize |

**Restated plainly, per the task's explicit instruction: Nym's mixmining is real, deployed, and directly informative as a proof that the general pattern (independent probing, periodic aggregate scoring) works in production for an anonymity-network mixnode population — it is not evidence that Nym has solved Zero's specific ticket-redemption-attribution or client-Guard-collusion problem, because Nym's reward mechanism does not appear to operate at that granularity at all.**

---

## 7. ICING / path validation

- **What path information becomes visible:** ICING-style per-hop "Proof of Consent"/"Proof of Provenance" mechanisms (EXTERNAL RESEARCH, prior session) require a verifier to learn the **exact sequence of nodes** a packet transited — directly in tension with Zero's own anonymity goals if the verifier is anyone other than the original sender.
- **Does path validation itself create linkability?** **Yes, structurally, unless the verifier is restricted to the client itself.** In the academic path-validation literature, the party best positioned to verify a per-hop authenticator chain is typically the **source** (since per-hop authenticators are often constructed using shared secrets the source itself established during path/circuit setup) — this is functionally similar to how Zero's own existing Sphinx-style onion circuit construction already lets the **client** verify correct per-hop processing, which is not new. **The problem this reintroduces is exactly the self-attestation issue the research spec already proved:** if the client is the only party who can verify (and therefore the only party positioned to attest) that path validation succeeded, this collapses back into "client-signed transcript" (candidate 1 in every predecessor document), not a new escape from the impossibility.
- **Can proofs be aggregated?** In principle, yes (this is a standard commitment/Merkle-aggregation question, not specific to path validation) — but aggregation does not resolve the underlying verifier-identity problem above.
- **Can an adversary replay validation evidence?** Not evaluated in depth for ICING specifically in this research pass — this document does not assert a specific answer beyond noting that any replay-resistance mechanism would need the same epoch/nonce-binding discipline already established for every other candidate in this series (§1).

**Conclusion for this section: path-validation literature does not, on the evidence available, offer a genuinely new escape from the core impossibility — its natural verifier is the client, which is exactly the self-attesting party the research spec already showed cannot unilaterally provide unforgeable evidence of a magnitude claim.** It remains a potentially useful pattern for a *different* purpose (verifying the mixnet's own path-integrity properties, unrelated to reward attribution) not pursued further here.

---

## 8. ZK / verifiable telemetry

Evaluating whether recent ZK-telemetry work (HotNets 2025, EXTERNAL RESEARCH, prior session) can prove *"Guard G forwarded X units of authenticated service traffic in epoch E"* without revealing client identity, payer identity, full traffic contents, or complete session linkage:

- **What it can plausibly do, per available (abstract-level, not full-paper-verified) information:** prove properties of telemetry data (e.g., aggregate performance/volume statistics) without revealing the underlying raw data — a genuine, relevant capability for *hiding the contents* of a true measurement.
- **What it does not do, and cannot do by the same reasoning already established in this series:** a ZK proof over telemetry data still requires that data to originate somewhere — if the underlying telemetry is self-reported by the Guard (or jointly by a colluding client+Guard), the research spec's own impossibility argument applies identically (§6 of the prior review package): ZK hides the *content* of a claim, it does not verify the *truth* of a claim whose only source is the coalition being evaluated. **This technique is valuable exclusively in combination with an already-independent evidence source (§2–§4 of this document) — it is a privacy-enhancing layer on top of the observation mechanism, not a substitute for it.**
- **Maturity classification, honestly stated:** **RESEARCH** — a 2025 HotNets paper is a workshop-stage publication, not a deployed system, not yet a standardized construction, and not verified in this research pass beyond its existence and general topic. It should not be represented as a ready-to-integrate component.

---

## 9. Construction options

Six concrete designs, scored across the task's own dimensions. Scores are qualitative (High/Medium/Low), not invented numeric values, consistent with not fabricating precision the evidence doesn't support.

| Option | Security | Privacy | Collusion resistance | Replay resistance | Operational complexity | Cryptographic maturity | Scalability | PAY-001 compatibility |
|---|---|---|---|---|---|---|---|---|
| **A. Pure multi-challenger observation** (no bilateral signing, no reconciliation — observation alone as the reward basis) | Low for attribution (§2: raw capacity, not session-attribution) | High (no session data touched) | High for Guard-observer collusion (PoB-style formal bound); **zero for client-Guard collusion**, since this option doesn't even attempt session-level attribution | N/A (not applicable to a capacity-only metric) | Medium | High (PoB, Nym both mature/deployed patterns) | High (Nym proves this at production scale) | **Low** — does not produce the per-ticket attribution PAY-001's own accounting lifecycle requires; would need to coexist with, not replace, the existing ticket-based reward mechanism |
| **B. Proof of Backhaul adaptation, standalone** (PoB's formal bound applied directly to Guard link capacity, as a full reward basis) | Same limitation as A — measures capacity, not per-session service | High | Same as A | N/A | Medium-High (requires standing up genuine `f`-of-`n` observer multiplicity, §3) | High for the underlying pattern; Medium for the Zero-specific adaptation (unproven composition) | Unproven at Zero's scale (PoB's own deployment scale not established in accessible material) | **Low**, same reason as A |
| **C. Nym-style probabilistic validator probing, standalone** | Same limitation as A/B | High (Nym's deployed precedent, §6) | Undetermined formal treatment of validator collusion (§6 finding — not established as rigorously specified as PoB's) | N/A | Low-Medium (closest to an off-the-shelf adaptation of an already-deployed pattern) | High (deployed, production) | High (proven at Nym's scale) | **Low**, same reason as A/B |
| **D. Observer + client cryptographic receipt** (bilateral client-Guard signing + independent observation as two separate, uncombined mechanisms) | Closes unilateral fabrication (actors A/B, §4) cryptographically; does not close collusion (actor C) | High, if the discipline in §5 is followed | Bounded for actor C only via whatever `(p(K), π)` the observation half provides; formal for actor D (Guard-observer) via the PoB-style bound | Closed (epoch/nonce-binding) | Medium | High for each individual component; the *combination* is the untested part | Depends on observer-layer scalability (inherits C's profile if Nym-style, or B's if PoB-style) | **Medium-High** — this is close to the recommended composition, missing only the explicit reconciliation-against-redemption step |
| **E. Observer + ZK aggregate proof** (D, plus a ZK layer hiding which specific Guard/session an observation-derived flag pertains to) | Same as D for the underlying evidence; adds privacy, not new soundness | **Highest of the six**, if the ZK circuit is correctly designed (§8) | Same bound as D — ZK does not change the collusion-resistance property, only what is revealed about it (§8, restated) | Same as D | **Highest of the six** — requires bespoke circuit design (§8), no existing circuit found anywhere in this research | Research-stage for the ZK layer specifically (§8); mature for the underlying observation/signing components | Unproven — ZK proving cost is the known bottleneck for exactly this kind of bespoke circuit (prior session's findings, unchanged) | Medium-High in principle, blocked in practice on the ZK circuit's own maturity |
| **F. Hybrid (this document's chosen candidate, §1)** | Closes unilateral fabrication cryptographically; bounds (does not close) collusion via a PoB-adapted formal structure for Guard-observer collusion and an economic/statistical bound for client-Guard collusion; adds mandatory redemption reconciliation (mature, closes over-claiming) | High, per §5's discipline requirements | **The most complete treatment of any option here** — explicitly separates the *closeable* (actors A, B, H) from the *formally-bounded* (actor D, via PoB) from the *only-economically-bounded* (actor C, per the research spec's proven limit) — see §4 | Closed | **Highest of the mature-primitives-only options** (D, F) — genuine multi-party operational lift, but no unproven cryptographic component required | High for every individual component; the *specific composition*, including the PoB-adaptation, is unproven and is exactly what §13's external audit scope names | Depends on achieving genuine observer multiplicity (§3) — the same open scaling question as B/C, inherited rather than newly introduced | **Highest of the six** — the only option that both preserves every Frozen property (§3) and closes every collusion actor this document's analysis can close |

**F is the chosen candidate, not selected by default but because it is the only option in this table that is simultaneously PAY-001-compatible, closes every cryptographically-closeable actor, and gives the collusion actors that cannot be closed (C, D, E) a stated, bounded — not absolute, and not pretended to be absolute — treatment.**

---

## 10. Minimum safe design

Per the task's exact five criteria:

1. **Does not require a new primitive:** ✔ — bilateral signatures, epoch/nonce-binding, Merkle commitments, and independent challenge/response probing are all mature, deployed primitives/patterns (§2, §6, prior documents in this series).
2. **Provides independent evidence:** ✔ — the multi-challenger observation layer, adapted from PoB's structure, is the independent evidence source; §2's precision correction is honestly incorporated (it evidences Guard-observer collusion resistance, not client-Guard).
3. **Preserves PAY-001 Frozen properties:** ✔, subject to the operational discipline named in §3 and §5 (active off-path probing only, no session correlation) — these are implementation requirements, not automatic guarantees, and are named as such rather than assumed.
4. **Creates bounded collusion:** ✔ for actors A, B, D, H (some closed cryptographically, one — D — formally bounded via PoB's structure); **bounded, not closed**, for actor C, exactly matching the research spec's proven limit — not overclaimed here.
5. **Supports aggregate reward accounting:** ✔ — the design's reconciliation step (§1) integrates directly with the companion briefs' own already-designed accounting lifecycle (Stage 6/7), adding a fraud-detection signal without redesigning that lifecycle.

**A minimum safe design meeting all five criteria exists — Candidate F, §9.** Per the task's own instruction not to force a positive answer where one isn't warranted: **this finding is not "NEW CRYPTOGRAPHIC RESEARCH REQUIRED" for the design as a whole**, but it is **narrower than a full "yes"** — the design meets all five criteria only for the *closeable* and *formally-boundable* collusion actors; for actor C specifically, no design meeting criterion 4 in the *cryptographic* (rather than economic) sense exists, consistent with every predecessor document in this series and not re-litigated here as if it might have changed.

---

## 11. Formal security target

Distinguishing, as the task requires, properties requiring proofs from properties depending on operational assumptions:

| Property | Provable, or operational-assumption-dependent? |
|---|---|
| **Attribution soundness** (a valid artifact maps to exactly one Guard) | **Provable** — standard signature-scheme property, achievable with the bilateral-signing component |
| **Observation soundness** (the observer network's aggregate output accurately reflects the fraction of honest observers, per PoB's own bound) | **Provable, conditional on the operational assumption that at most `f` of `n` observers are corrupted, and that `f`/`n` stays below whatever threshold the adapted PoB construction requires** — the proof is only as good as this operational assumption holding in deployment, which is not itself provable, only monitorable/auditable |
| **Collusion bound** (actor C, client-Guard) | **Not provable in the cryptographic sense** (research spec's own proven impossibility) — **operational-assumption-dependent only**, specifically on the observer network's actual statistical detection power, which is itself an empirical, not a proof-theoretic, question |
| **Replay soundness** | **Provable** — standard nonce/epoch-binding construction |
| **Duplicate soundness** | **Provable**, same construction as replay soundness |
| **Aggregation soundness** (the Merkle-committed epoch aggregate correctly reflects its constituent, individually-valid inputs) | **Provable** — standard Merkle-tree collision-resistance argument |
| **Privacy/unlinkability** | **Provable for the signing/aggregation components** (standard blind-signature-style indistinguishability arguments, already relied upon elsewhere in PAY-001); **operational-assumption-dependent for the observation layer specifically** (§5's discipline requirement — active probing only, no passive session correlation — is not something a cryptographic proof alone enforces; it requires implementation and deployment review) |
| **Audit soundness** (the statistical audit's own false-positive/negative behavior) | **Operational-assumption-dependent, not provable** — this is a detection-theory/ROC-curve property (prior review package's own finding, restated), not a cryptographic soundness property at all |

---

## 12. Performance targets

Per the task's explicit instruction: ranges only where literature supports them, with sources cited; **NOT VERIFIABLE IN THIS SESSION** stated plainly where it does not, rather than inventing numbers.

| Cost dimension | Estimate | Source / status |
|---|---|---|
| Observer traffic overhead | Nym's deployed cadence (~1 probe cycle per 15 minutes per node, EXTERNAL RESEARCH) is the only concrete, sourced cadence figure found; PoB's own specific traffic volume was **NOT VERIFIABLE IN THIS SESSION** | Nym operator documentation (EXTERNAL RESEARCH); PoB unverified due to access constraints |
| Client overhead | An additional signature over the existing session-establishment step (§1) — bounded by standard signature-generation cost (microseconds to low milliseconds for the signature schemes already accepted elsewhere in PAY-001, e.g., blind RSA/BLS) — **this is an INFERENCE from the already-established cost of primitives PAY-001 already uses elsewhere, not a newly-sourced figure for this specific construction** | INFERENCE, not independently benchmarked in this session |
| Guard overhead | Same order as client overhead (one additional signature per session) plus responding to periodic observer probes — the latter's cost is bounded by whatever traffic volume the probing protocol uses, **NOT VERIFIABLE IN THIS SESSION** for the specific PoB-style construction | Partial INFERENCE, partial NOT VERIFIABLE |
| Committee overhead | **None** — this design does not touch the redemption committee at all (§3) | Direct consequence of the design, not a literature figure |
| Storage | Epoch-scoped Merkle roots plus aggregate counts — bounded by epoch count × guard-set count, a small, linearly-scaling figure consistent with every other Merkle-aggregation component already discussed in this series; exact bytes **NOT VERIFIABLE IN THIS SESSION** without a chosen concrete hash/commitment size | Structural INFERENCE; no specific byte figure asserted |
| Verification latency | Merkle-inclusion and signature verification are both millisecond-or-better operations for the primitive families already accepted elsewhere in PAY-001 (consistent with the deep-research report's own Groth16/signature-verification figures, prior session) | INFERENCE from already-cited prior figures, not independently re-verified this session |
| Epoch aggregation cost | Scales with epoch activity (session count), not with network size directly — consistent with every other epoch-aggregation component in this design series; no specific throughput figure is asserted, since none was found in accessible literature for this exact construction | Structural INFERENCE only |

**This table is intentionally sparse on hard numbers.** Where a genuine, sourced figure exists (Nym's ~15-minute probe cadence), it is given and cited. Everywhere else, this document states either a structural inference from already-established costs elsewhere in this series, or an explicit acknowledgment that the specific figure could not be verified in this session — never a fabricated precise number.

---

## 13. External review package summary

*(Restating this document's own content against the task's required 13-point structure, for the reviewer's convenience — not new material.)*

1. **Chosen candidate:** §1, §9 (Candidate F).
2. **Why alternatives were rejected:** §9's comparison table — A/B/C rejected for not producing per-session attribution at all; E deferred (not rejected outright) pending ZK-circuit maturity (§8).
3. **Security model:** §11.
4. **Trust assumptions:** §2 (PoB's `f`-of-`n`, adapted), §3 (observer independence discipline).
5. **Message/evidence flow:** §3's mapping table, §1's component list.
6. **Privacy model:** §5.
7. **Collusion analysis:** §4.
8. **Replay/duplicate handling:** §4 (actor H), §11.
9. **Aggregation:** §1, §11 (aggregation soundness).
10. **Reward-accounting interface:** §3 (explicitly does not replace, only feeds a fraud signal into, the companion briefs' existing accounting lifecycle).
11. **Required cryptographic proofs:** §11's "Provable" rows.
12. **Required external audit scope:** the PoB-to-Zero adaptation specifically (§2's precision correction makes clear this adaptation is non-trivial, not a drop-in reuse), the observer-independence/Sybil-resistance mechanism (§4, actor G), and — per this document's own access limitations — **independent, primary-source verification of Proof of Backhaul's actual cryptographic construction, replay handling, dispute process, and performance figures**, none of which this session could confirm beyond the adversary-model and bound-structure level.
13. **Known limitations:** actor C (client-Guard collusion) remains only economically/statistically bounded, never cryptographically closed (§4, §10, §11) — stated as the single most important limitation of this entire candidate, not buried.

---

## FINAL STATUS: **B — NEW COMPOSITION REQUIRES EXTERNAL CRYPTOGRAPHIC AUDIT**

Strengthened, not merely repeated, from the prior review package's own status B: this document now has a **real, deployed, economically-secured production system** (Witness Chain's watchtower network, §6 mention, EXTERNAL RESEARCH via search synthesis) directly evidencing that "independent observer network with slashable collateral verifying real service delivery" operates successfully at meaningful scale ($5B+ in delegated economic security, per available information) — not merely an academic proposal. Combined with Proof of Backhaul's formal `f`-of-`n` bound structure and Nym's own deployed probe-cadence precedent, this document's confidence in status B (a real, buildable composition of mature components, not an open-ended research program) is higher than its predecessor's.

**Not A:** no single system, including Witness Chain or PoB, solves Zero's exact combined requirement (per-session attribution, with anonymity preserved, with client-Guard collusion bounded) — every mature precedent found operates at a coarser (capacity/QoS) granularity, and §2's precision correction shows PoB's own threat model doesn't even include a client-analog role.

**Not C:** this document narrows, rather than restates, the scope of what remains genuinely unsolved — it is specifically the PoB-to-Zero adaptation (translating a two-role, capacity-measurement collusion bound into a three-role, session-attribution setting) that needs new analysis, not an open-ended, undirected research program.

**Not D:** no Frozen property needs to change for the recommended candidate (F) to be built — §3 confirms every Frozen property is preserved, subject to implementation discipline, not architectural change. The one governance-level decision that remains (accepting actor C's bounded, non-zero residual collusion risk) was already correctly identified as a governance, not engineering, question in the prior review package and is not re-litigated as if it changes this document's own status determination.

---

*End of design document. No source code, ADR, or decision matrix was modified. No commit or push was performed as part of this task.*
