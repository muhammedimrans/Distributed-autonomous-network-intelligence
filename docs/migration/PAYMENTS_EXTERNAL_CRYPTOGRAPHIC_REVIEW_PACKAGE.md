# External Cryptographic Review Package — Service Attribution (PAY-001)

**Purpose:** a self-contained package suitable to send to an external cryptographer or security researcher. **Read-only.** No source code, ADR, or matrix was modified. Nothing was committed or pushed. This package does not claim the problem is solved and does not invent a final construction — it independently re-verifies the prior impossibility result, researches network-observation prior art specifically, deeply evaluates seven escape-route candidates, and ends with concrete questions for the external reviewer.

**Labeling convention, carried forward from the prior three documents in this series:** **SOURCE-DERIVED FACT** (the eight local documents), **EXTERNAL RESEARCH** (verified this session or the prior deep-research session, cited), **INFERENCE** (this document's own reasoning), **NEW DESIGN PROPOSAL** (explicitly not approved). Nothing here is presented as an established solution.

---

## 1. Executive summary

This package independently re-derives the impossibility argument from `PAYMENTS_SERVICE_ATTRIBUTION_CRYPTOGRAPHIC_RESEARCH_SPEC.md` (§2 below) and finds it **correct as stated, correctly scoped, with no counterexample identified** after stress-testing it against several candidates not previously considered (verifiable-delay-function-based proofs, MPC-with-only-colluding-participants) — both collapse into the same failure mode. One genuine **refinement** is added, not a weakening or strengthening: a real cryptographic handshake between client and Guard is *not* unilaterally fabricable (Diffie-Hellman/KEM key agreement requires the counterparty's real ephemeral secret) — meaning "a session occurred" is a comparatively hard fact to fake alone. What remains unprovable, even bilaterally, is "the claimed *magnitude/duration* of service after that point" — a complicit Guard can complete a wholly genuine handshake and then simply not deliver (or deliver a fraction of) the claimed service. This sharpens exactly where the impossibility bites.

Fresh research (§3) into network-level observation as an escape route turned up a directly relevant, previously under-verified fact: **Nym's actual mixnode reward mechanism ("mixmining") is now confirmed, not merely inferred, to be an independent-validator-probe system** — Nym validators send test packets through mix nodes roughly every 15 minutes and reward based on measured responsiveness (EXTERNAL RESEARCH, cited). This is structurally the same escape-route category this package's Candidate A (independent network observation) describes, deployed at production scale in the closest analogous system — strong, if partial, real-world validation that this category of escape is viable in practice, for a *capacity/QoS* metric, not (yet, anywhere found) for a *ticket-redemption-attribution* metric specifically. A second strong data point: **Proof of Backhaul** (NDSS 2024, EXTERNAL RESEARCH) is a recent, peer-reviewed bandwidth-measurement protocol explicitly designed to resist collusion between the measured party (prover) *and* a subset of the independent measurers — directly on-point prior art for exactly the collusion-resistance property Zero needs, in an adjacent but distinct problem domain (broadband bandwidth verification, not anonymous relay reward).

**Final status: B — COMPOSITION REQUIRES EXTERNAL AUDIT.** Every individual component needed for the recommended minimum design (bilateral signing, epoch-binding, Merkle aggregation, redemption reconciliation, and — the one genuinely novel element — an independent, multi-challenger, collusion-resistant network measurement layer in the Proof-of-Backhaul style) is mature and has real precedent. **No single deployed system composes all of them for Zero's exact problem.** This is a composition-and-audit task, not a green-field research project (status C would overclaim) and not a case where a mature off-the-shelf system can simply be adapted whole (status A would understate the composition work) — and it is not purely a governance question either (status D alone would ignore the real, non-trivial cryptographic-engineering content of composing a Proof-of-Backhaul-style multi-challenger measurement layer with Zero's own anonymity architecture). §6, not this document, determines which of B's sibling statuses (specifically the collusion-*model* choice) is a governance decision layered on top of this engineering conclusion.

---

## 2. Verification of the impossibility argument

**The statement under review, quoted exactly:** *"If accepted evidence can be generated entirely by a coalition that benefits from lying, a verifier cannot distinguish an honestly generated artifact from a fabricated artifact when no independent observation/value enters the verification relation."*

### Correctness of the statement

**Confirmed correct.** The argument does not depend on any computational hardness assumption being broken; it depends only on an information-theoretic fact: if `Verify(artifact)` is a function purely of the artifact and public parameters, and `artifact = Produce(data, keys)` where both `data` and `keys` are fully controlled by the coalition, then for any true `data_honest` the coalition could produce, there exists a `data_fabricated` (chosen by the coalition, consistent only with the artifact's required syntax) such that `Produce(data_fabricated, keys)` passes `Verify` identically. No distinguisher exists because **nothing in `Verify`'s input depends on any bit the coalition did not choose.** This is a valid, general argument, not scheme-specific.

### Assumptions made explicit on review

1. `Verify` has no access to external, non-coalition-controlled state at the individual-artifact level. **True for Unforgeability/Attribution/Non-malleability as scoped in the research spec** — but the research spec itself already correctly excludes Redemption Consistency from this argument, since that property's check *does* use external state (the committee's own redemption count). This scoping was correctly drawn in the prior document; this review confirms it, rather than finding an error.
2. The coalition is *willing* — this is a model of rational, cooperating dishonesty, not of an adversary breaking a cryptographic assumption. Correct and appropriately named as such in the prior document (a "coalition that benefits from lying," not "an attacker who breaks the scheme").
3. The theorem is scoped to Zero's *current* trust model specifically (client/Guard-only evidence sources, committee blind to Guard identity per B-4) — **confirmed on review to be correctly and narrowly scoped**, not a universal claim about all anonymous-network service-proof systems. Widening it to a universal claim would be an unsupported strengthening; the prior document does not do this, and this review does not either.

### Do signatures or threshold signatures change the result?

**No, confirmed on independent re-derivation, with one refinement.** A signature (single-party or threshold) certifies key-possession/authorship, never truth-of-content — this is a category property of what a signature verification predicate checks, unrelated to key length or scheme choice. For threshold signatures specifically: if the coalition is redefined to include `t` colluding guard-set members, the identical argument applies to that larger coalition — they jointly hold sufficient key shares to run `Produce`, so the same non-distinguishability holds.

**Refinement found on independent review, not present in the prior document in this form:** threshold signing does not merely "raise the bar" abstractly — it changes the *coordination problem* concretely. A client cannot simply pick one colluding Guard of its choosing; it needs `t` colluding parties who all happen to be **co-assigned to the same, ticket-specific, randomly-formed 16-member guard-set** for the *same* ticket. If guard-set assignment has genuine, unpredictable randomness relative to the number of colluding identities an adversary controls, this could make bilateral-Guard-set collusion probabilistically rare rather than at-will — **but only if the adversary cannot influence its own co-assignment probability.** A large-enough Sybil presence (actor H in the research spec's threat model) could deliberately inflate the odds of self-co-assignment, directly coupling this candidate's collusion resistance to its Sybil resistance in a way the prior document treated as two separate properties. This is flagged here as a genuine refinement for §4's candidate evaluation, not a correction of an error.

### Do ZK proofs change the result?

**No, confirmed, with a compositional nuance added on review.** A ZK proof establishes that a *statement* holds *given a witness* the prover supplies; if the coalition controls the witness, the proof is valid regardless of the witness's correspondence to external reality — this is not a limitation of any specific proof system, it is what soundness *means* (soundness binds the statement to the witness relation, not to the physical world). **Nuance:** ZK *does* add value when composed with an already-independent evidence source (e.g., proving a statement about data an independent prober supplied, while hiding which specific Guard is implicated) — but this is ZK adding a *privacy* property on top of an already-solved evidence problem, not ZK solving the evidence problem itself. The prior document's own candidate-7 treatment already drew this distinction correctly; this review confirms it and states the compositional case more explicitly.

### Does economic collateral change the result?

**No — confirmed with an explicit derivation, not merely an assertion, per this task's own instruction not to hand-wave.** Collateral only matters through the penalty term `π` in the research spec's `E[profit(K)] = r·K·(1 − p(K)) − π·p(K)` formula. If the detection probability `p(K) = 0` (no independent signal exists at all), then `E[profit(K)] = r·K > 0` for any positive reward `r`, **regardless of how large `π` is** — a penalty that is never triggered provides zero expected deterrence. This confirms precisely, by direct calculation rather than assertion, that collateral is a *multiplier* on whatever independent detection capability exists, never a substitute for it.

### Hidden assumptions or counterexamples found on review

Two additional candidates were stress-tested, neither previously evaluated in the research spec, and neither constitutes a counterexample:

- **Verifiable Delay Functions (VDFs) / proof-of-elapsed-time bound into the artifact.** A VDF adds *computational delay* to producing an artifact but adds no *independent evidence* — the colluding coalition can simply wait out the required delay and then produce a fabricated claim exactly as before. VDFs bound *time-to-forge*, not *truth-of-content*; not a counterexample.
- **Secure multi-party computation (MPC) among only the colluding parties.** If every MPC participant is a member of the coalition, this is merely a different implementation of `Produce` using the same coalition-held inputs — it changes nothing about the impossibility. **If a genuinely independent, non-colluding party is added as an MPC participant, this is not a new escape route — it is a specific cryptographic instantiation of the already-identified "independent third-party observer" escape category** (research spec §6, option 1), evaluated further as Candidate B (§4 below), not a distinct counterexample to the theorem.

**Conclusion of this section: the impossibility argument is confirmed correct, correctly scoped, and not weakened or strengthened by this independent review — with one genuine refinement (the threshold/Sybil coupling) and one genuine sharpening (the handshake-vs-magnitude distinction, elaborated in §4 Candidate A/D) added as new findings.**

---

## 3. Network-observation research

Targeted research beyond the deep-research report's own literature review, specifically on the "independent observation → verifiable service event → anonymous attribution → aggregate accounting" pipeline the research spec identified as the most promising escape category.

### What existing systems actually measure

| System / technique | What is measured | Maturity |
|---|---|---|
| **Nym mixmining** (EXTERNAL RESEARCH, newly confirmed this session, citing Nym's own operator documentation and cryptoeconomics paper) | **Confirmed, not merely inferred:** independent Nym validators inject **test packets** through each mix node roughly every 15 minutes and measure whether the packets pass through correctly and the node responds — a **challenge/response, session-less** measurement, not per-user-session or per-byte metering. Rewards are computed per ~1-hour epoch over an "active set" and "standby set" selected each epoch, weighted by measured QoS and stake. | **Deployed, production**, for a capacity/QoS metric — not ticket-redemption attribution |
| **TorCoin / TorPath** (EXTERNAL RESEARCH, deep-research report §3, re-confirmed) | An onion-hashed **bandwidth probe** pushed through a real circuit, measuring **end-to-end throughput**, with a proof structure intended to prevent associating the resulting payment with a specific relay to an outside observer | **Academic proposal**, not established as currently mainstream-deployed |
| **ICING / forwarding-path verification** (EXTERNAL RESEARCH, newly found this session) | **Per-packet path compliance** — "Proof of Consent" (was this hop authorized to be on the path) and "Proof of Provenance" (did the packet actually arrive via the claimed prior hop), using per-hop cryptographic signing so a verifier (typically the source or a checkpoint) can check the **exact sequence of nodes transited** | Academic (network-security literature), not an anonymity-network-specific proposal |
| **IETF "Network Path Validation" draft** (EXTERNAL RESEARCH, newly found) | A routing directive plus an in-band cryptographic **transit proof** logging exactly which nodes a packet traversed | Draft-stage standardization, not deployed |
| **"Towards Verifiable Network Telemetry without Special Purpose Hardware"** (HotNets 2025, EXTERNAL RESEARCH, newly found) | Zero-knowledge proofs over **telemetry data** (performance properties) that let an operator prove properties of its own measured traffic **without revealing the underlying data** | Very recent (2025) research, not deployed — but directly on-point for a "ZK proof over a network measurement" primitive, one of the task's explicitly named research directions |
| **Proof of Backhaul** (NDSS 2024, EXTERNAL RESEARCH, newly found) | **Multiple independent challenge servers** aggregate **challenge traffic** to measure a prover's broadband bandwidth in a decentralized, "trustfree" manner, with an explicit design goal that **neither a subset of challengers, nor the challengers *and the prover* colluding, can maliciously modify the result** | Recent (2024), peer-reviewed, purpose-built for exactly the collusion-resistance property Zero needs — in an adjacent domain (residential broadband verification, not anonymous relay reward) |
| **"Understanding Tor Usage with Privacy-Preserving Measurement" / EAGER** (EXTERNAL RESEARCH) | **Network-wide statistical measurement** (usage patterns, not per-relay service delivery) collected with differential-privacy-style safeguards | Deployed as a Tor-network measurement tool, not a payment/reward mechanism |

### Exactly what is measured, answered directly per the task's own list

- **Packets/bytes:** Nym mixmining and TorCoin both measure at this level (test-packet pass-through; probe-packet throughput).
- **Sessions:** not directly measured by any system found — every system in this table measures at the packet/probe level, aggregated into a periodic (epoch or measurement-interval) score, not tied to a specific user session.
- **Authenticated cells:** not found as a standalone measured unit anywhere outside Zero's own architecture — this is Zero-specific terminology (WireCell) with no direct external precedent for measuring cells as the attribution unit.
- **Challenge/response:** the dominant pattern across every mature system found (Nym's validator probes, Proof of Backhaul's challenge servers) — this is the **most externally-validated measurement primitive** for this problem class.
- **Timing:** used by Nym (responsiveness to probes) and implicitly by any throughput-based scheme (TorCoin); also the residual leakage vector flagged in the deep-research report §9 (timing correlation across trust domains).
- **Path consistency:** ICING and the IETF path-validation draft measure this specifically — did traffic follow the claimed route — a different question from "how much service was delivered," but relevant if Zero ever wanted to verify a *specific* client's traffic transited a *specific* Guard (which, per B-4, it deliberately does not want an outside party to be able to do).
- **External destination evidence:** not found as a distinct measured category in any system reviewed — every mature scheme measures *within* the network (probe traffic, relay-to-relay/validator-to-relay), not by cross-referencing an external destination's own logs, which would introduce a whole additional trust domain and its own linkability risk not evaluated further here.

**Synthesis:** the mature, deployed pattern is **independent challenge/response probing at the packet level, on a periodic (not per-session) cadence, aggregated into a periodic score** — this is what Nym does in production and what Proof of Backhaul formalizes with explicit collusion-resistance goals. **No system found measures at the granularity Zero's stage-6 problem actually needs (per-ticket, per-session attribution)** — every mature precedent operates at a coarser, capacity/QoS granularity, which is a genuine, confirmed gap between what exists and what PAY-001 specifically requires, not merely an assumption carried over from the deep-research report.

---

## 4. Candidate escape routes — deep evaluation

Seven candidates, each assessed on all eleven requested dimensions.

### A. Independent network observation

- **Defeats the impossibility condition?** Yes — the probe content/timing is chosen by a party outside the {client, Guard} coalition (confirmed viable at production scale by Nym's mixmining, §3).
- **Minimum independent trust assumption:** at least one prober not controlled by, or colluding with, the specific client-Guard pair under evaluation.
- **Privacy impact:** the prober learns *something* about a Guard's traffic-handling behavior — in Nym's model, only aggregate responsiveness to synthetic probe traffic, not real user session content — a genuinely bounded, already-proven-acceptable-in-production privacy cost if implemented the same way.
- **Compatibility with B-4:** **compatible, if the prober is not the redemption committee** — this is the critical distinction from Candidate B below. Zero already has a structurally independent prober role (DirAuth active probing, per the repository audit) that is not the committee and does not need to become the committee.
- **Replay resistance:** N/A to the probing mechanism itself (probes are fresh each measurement interval by construction); relevant only to however the resulting score feeds into the epoch-scoped attribution artifact, which inherits whatever epoch-binding is used elsewhere.
- **Duplicate resistance:** same as above — depends on the downstream aggregation, not the probing itself.
- **Client+Guard collusion resistance:** **partial, and this is the load-bearing finding of the whole package.** A colluding pair cannot control what an independent prober measures about the Guard's *general* traffic-handling behavior, but (per §2's handshake-vs-magnitude refinement) they can still complete a genuine handshake and then simply not exchange the claimed volume of *real* traffic — the prober's *aggregate* QoS signal does not, by itself, distinguish "this Guard is generally responsive" from "this specific claimed session's magnitude was honest." Closing this fully would require probing correlated specifically with claimed sessions, which reintroduces exactly the granularity gap §3 found nowhere solved.
- **Sybil resistance:** depends entirely on the prober's own independence and coverage — a prober with limited probe rate relative to network size could be gamed by a large-enough Sybil presence diluting per-node scrutiny; this is a genuine, unresolved scaling question, not addressed by any source reviewed.
- **Operational complexity:** moderate — reuses existing DirAuth active-probing infrastructure (already built, per the repository audit), redirected to a new (fraud-detection) purpose.
- **Maturity:** **DEPLOYED / MATURE as a pattern** (Nym, in production, §3) — but not for the specific per-ticket attribution granularity PAY-001 needs, only for coarser capacity/QoS scoring.
- **External audit requirement:** the *pattern* needs no new cryptographic audit; the specific *composition* (feeding a probe-based score into the `p(K)` term of the research spec's Collusion Resistance bound) needs a mechanism-design/statistical review, not a cryptographic one.

### B. Threshold observer committee

- **Defeats the impossibility condition?** Yes, in principle — a genuinely independent, threshold-signing group of observers is a valid instantiation of the "independent third party" escape category.
- **Minimum independent trust assumption:** a `t`-of-`n` non-colluding-with-client-or-Guard observer group.
- **Privacy impact:** significant — for this group to observe *anything* about a specific Guard-client session, it must gain visibility PAY-001's own architecture currently withholds from every existing party.
- **Compatibility with B-4:** **direct conflict.** The only committee-shaped entity in PAY-001's current architecture is the redemption committee, which B-4 (Frozen, SOURCE-DERIVED FACT) specifically forbids from learning which Guard serves a ticket. Using this candidate as described would require either relaxing B-4 (a governance decision on a Frozen property) or standing up an entirely new, currently unspecified observer trust domain — not a free addition, and not something this package resolves.
- **Replay/duplicate resistance:** achievable via standard threshold-signature epoch-binding, same as any threshold construction.
- **Client+Guard collusion resistance:** the strongest of the seven *if* the observer group is genuinely independent — but this candidate's entire value depends on an assumption (a workable, independent, sufficiently-many-honest-members observer group) that is itself the hardest part of the proposal, not a detail.
- **Sybil resistance:** depends on observer-group formation being resistant to Sybil capture — an open question, structurally analogous to the redemption committee's own already-acknowledged "operator independence... the assumption most likely to be false in practice" (SOURCE-DERIVED FACT, research doc §6 limit 5) — this candidate would face the identical risk for a *second* trust domain.
- **Operational complexity:** high — a new, vetted, ongoing operator population, per the research document's own acknowledgment that recruiting and maintaining trust-domain operator independence is "an organizational burden, and the assumption most likely to fail" even for the domains PAY-001 already has (SOURCE-DERIVED FACT, ADR §7).
- **Maturity:** the underlying primitive (threshold signatures) is mature; the specific application (a session-observing threshold committee for an anonymity network) was not found deployed anywhere in this research pass.
- **External audit requirement:** both cryptographic (threshold construction) and organizational/governance (operator-independence verification) — the latter is not a cryptography question at all.

### C. Blind/anonymous third-party attestation

- **Defeats the impossibility condition?** Partially — a blind-signing issuer for service attestations (distinct from the payment/issuance/redemption issuers already in PAY-001) adds a party outside the immediate {client, Guard} pair, but if that issuer's attestation is based *only* on what the client or Guard tells it (rather than on independent observation), the issuer is just another self-attesting party one level removed, and the impossibility argument applies to the enlarged coalition {client, Guard, issuer} identically.
- **Minimum independent trust assumption:** the issuer must have its *own* independent basis for attesting service occurred — if it does not, this candidate collapses into Candidate D or E below depending on what it actually observes.
- **Privacy impact:** consistent with the blind-issuance pattern already accepted elsewhere in PAY-001 (B-2) — a genuine strength if the issuer's independent-observation problem is solved by some other means.
- **Compatibility with B-4:** compatible in principle (this issuer need not be the committee) — but requires a **new, sixth trust domain**, the same governance question the prior research spec already raised and left open.
- **Client+Guard collusion resistance:** only as strong as whatever independent evidence feeds the issuer — this candidate does not solve the evidence problem, it relocates where the (still-necessary) independent evidence would need to be evaluated.
- **Sybil/replay/duplicate resistance:** inherited from whatever underlying mechanism (likely Candidate A or D) feeds this issuer.
- **Operational complexity:** high — a new trust domain plus whatever independent-observation mechanism feeds it.
- **Maturity:** the blind-issuance primitive is mature (RFC 9474/9578); the *application* (a service-attestation-specific blind issuer) was not found deployed anywhere.
- **External audit requirement:** both cryptographic and the same operator-independence review as Candidate B.

### D. Cryptographic forwarding proof

- **Defeats the impossibility condition?** **Depends entirely on where the witness data originates — this is the most nuanced candidate, and the one where §2's handshake-vs-magnitude refinement matters most directly.** If the "proof of forwarding" is built entirely from data the client and Guard generate between themselves (e.g., a self-contained onion-hash chain over data only they exchanged), it collapses into the same impossibility as candidate 7 in the research spec (ZK proves consistency with a coalition-supplied witness). If the proof's witness includes data an **independent prober injected** (the TorCoin/Proof-of-Backhaul pattern, §3), it is a specific instantiation of Candidate A, not a distinct escape.
- **Minimum independent trust assumption:** none, if built from coalition-only data (does not escape); an independent prober, if built from injected challenge data (escapes, inheriting Candidate A's profile).
- **Privacy impact, compatibility with B-4, Sybil resistance, etc.:** identical to whichever of {no escape} or {Candidate A} it reduces to, depending on witness source — **this candidate is not independently evaluable without first fixing that design choice**, and this package does not fix it, consistent with not inventing a final construction.
- **Client+Guard collusion resistance:** the genuine handshake-completion fact (§2) IS resistant to unilateral fabrication regardless of witness source, but resistance to *magnitude* fabrication requires the injected-challenge-data variant specifically.
- **Maturity:** the cryptographic construction pattern (onion-hashed proof chains, per-hop authenticators) is academically established (ICING, TorCoin, §3) but not deployed for this exact purpose; the "genuine handshake as hard-to-fake evidence" sub-claim is a property of already-mature Diffie-Hellman/KEM key agreement, not novel.
- **External audit requirement:** cryptographic review of whichever specific witness-source variant is chosen.

### E. Trusted hardware/TEE measurement

- **Defeats the impossibility condition?** **Conditionally, and weakly**, confirmed on review consistent with the research spec's prior treatment. Only escapes if the TEE's root of trust is independent of the Guard operator being measured — for a permissionless network where operators control their own hardware, this is precisely the assumption Zero's own source material already treats skeptically for a different purpose (*"Hardware protects against exfiltration, not against privileged live code,"* SOURCE-DERIVED FACT, research doc §6 limit 4).
- **Minimum independent trust assumption:** a hardware manufacturer or provisioning authority the Guard operator cannot subvert — a strong, likely-unrealistic assumption for this deployment model.
- **Client+Guard collusion resistance:** weak — a colluding Guard operator with physical/root access to its own hardware is exactly the threat model TEE attestation is known to be weakest against.
- **Compatibility with B-4:** compatible in principle (doesn't require committee involvement), but changes Zero's operational/deployment model (requiring specific, possibly vendor-controlled hardware for Guards) in a way none of the other candidates do.
- **Maturity:** TEE technology itself is mature and deployed broadly (industry-wide); its application as an anti-collusion measure *against the party controlling the device* is the specific, weak point, not the technology itself.
- **External audit requirement:** would need both cryptographic and hardware-security-specific review (a different specialty than pure cryptography).

### F. Economic collateral only

- **Defeats the impossibility condition?** **No — confirmed by direct derivation in §2.** Provides zero deterrence absent an independent detection signal (`p(K) = 0` case).
- **All other dimensions:** not independently meaningful without pairing with a detection mechanism (A–D) — evaluated in that composed form under §5/§7's recommendation, not standalone.

### G. Hybrid construction

- **Defeats the impossibility condition?** For the *bounded* (not absolute) sense the research spec's Collusion Resistance property targets: yes, to the extent Candidate A's independent evidence genuinely feeds `p(K)`.
- **Recommended composition, consistent with (not repeating in full) the research spec's own Rank-1 design:** bilateral signing (closes unilateral fabrication, §2's handshake-hardness finding) + epoch-binding (mature, closes replay) + Merkle-aggregated reconciliation against redemption counts (closes over-claiming) + a Candidate-A-style independent, **multi-challenger** (per Proof of Backhaul's specific design goal of resisting challenger-*and*-prover collusion, §3) statistical audit feeding `p(K)`.
- **Every other dimension:** inherited from its components, already evaluated individually above — this candidate's value is compositional, not a new primitive.
- **Maturity:** **every component is independently mature or deployed (§3); the specific composition for Zero's exact problem was not found anywhere** — this is precisely why the FINAL STATUS is B, not A or C.

---

## 5. Frozen-property compatibility

| Frozen property (SOURCE-DERIVED FACT) | A | B | C | D | E | F | G |
|---|---|---|---|---|---|---|---|
| Guard never receives a voucher | Preserved — unaffected, this candidate operates entirely post-redemption | Preserved | Preserved | Preserved | Preserved | Preserved | Preserved |
| No synchronous committee lookup at connect time | Preserved — probing is asynchronous, periodic, unrelated to connect-time flow | **Preserved only if the observer group is *not* consulted at connect time** — a real design constraint on any implementation, not automatic | Preserved | Preserved | Preserved | Preserved | Preserved (inherits A's asynchrony) |
| Payment identity separated from redemption | Preserved | Preserved | Preserved | Preserved | Preserved | Preserved | Preserved |
| No central redemption server | Preserved | **At risk if the observer group becomes a de facto second redemption-adjacent authority** — needs explicit scoping to avoid this | Preserved, if the new issuer domain (Candidate C) stays scoped to attestation only | Preserved | Preserved | Preserved | Preserved (inherits A's profile) |
| No central payment database | Preserved | Preserved | Preserved | Preserved | Preserved | Preserved | Preserved |
| **B-4 specifically (committee blind to Guard identity)** | **Preserved — the key differentiator of this candidate** | **Violated as literally described** (a committee-adjacent observer learning Guard identity) unless redefined as a wholly separate, non-committee entity, in which case it converges toward Candidate B/C's own new-trust-domain cost | Preserved, if the new issuer is not the committee | Preserved (inherits whichever underlying source it uses) | Preserved | Preserved (no observation at all) | Preserved (inherits A) |

**The clean finding, restated for emphasis: Candidate A is the only one of the seven that preserves every Frozen property without qualification.** Every other candidate either directly conflicts with B-4 (B) or requires careful scoping to avoid drifting into a B-4 or central-authority conflict (C, D, G to the extent they lean on B/C). This is the central, load-bearing reason A/G (a hybrid built around A) is this package's recommended direction, not a preference stated without evidence.

---

## 6. Required security theorem

Restating and organizing the research spec's own property list (§3 there) by provability class, as this task requires:

**Cryptographically provable (standard, negligible-probability guarantees achievable with mature primitives):**
- Unforgeability (against outside/single-insider forgers)
- Attribution (well-definedness of the artifact-to-Guard mapping)
- Redemption Consistency (aggregate-count inequality, checkable via mature commitment/ZK techniques)
- Replay Resistance (epoch/nonce-binding, mature pattern)
- Non-malleability (against third-party transformation)
- Unlinkability (standard indistinguishability-game formalization, achievable with the same primitives already accepted elsewhere in PAY-001)

**Only economically/statistically bounded (not cryptographically provable under the current trust model — §2's confirmed impossibility):**
- Collusion Resistance, in the `(p(K), π)`-bounded form the research spec defines — provable only as a bound, not as a negligible-probability guarantee, and only as strong as whichever independent evidence source (§4) feeds `p(K)`.
- **Audit soundness** (a new item this package adds explicit treatment to, since the task names it and the research spec did not fully separate it out): the *statistical audit's own* false-positive/false-negative behavior is not a cryptographic soundness property at all — it is a **detection-theory** property (a receiver-operating-characteristic trade-off between `p(K)` and the false-positive rate against honest Guards), requiring its own, separate analysis discipline from the cryptographic properties above. Conflating "the signature scheme is unforgeable" with "the fraud-detection audit has a good ROC curve" would be a category error this theorem statement explicitly avoids.

---

## 7. Acceptable collusion model — **a governance decision, not a technical fact**

The task is explicit: *"Do not choose this as a technical fact. State exactly what governance decision is required."* This section does exactly that and no more.

Four options, restated precisely, each with what adopting it would actually commit Zero to:

- **A — Cryptographic prevention of all client+Guard fraud.** Per §2's confirmed impossibility, **this option is not achievable under the current trust model as PAY-001 currently specifies it** — choosing it would require either accepting that stage 6 cannot be built at all under the current architecture, or relaxing B-4 (Candidate B), which is itself a separate governance decision about a currently-Frozen property.
- **B — Bounded economic fraud (collateral/slashing alone, no independent detection).** Per §2's direct derivation, this option provides **zero actual deterrence** absent an independent signal — choosing this option as *standalone* would be adopting a mechanism this package has shown, by calculation, not to work; it is only meaningful when combined with option C.
- **C — Statistical detection with bounded expected loss (Candidate A/G, independent probing feeding a formal `(p(K), π)` bound).** The only option this package's analysis shows to be both achievable and honestly boundable — but requires accepting a **non-zero, quantified residual fraud rate**, not a "solved" system, and requires the specific governance sign-off already named in the companion brief (§9, item 2 there): approving a secondary, fraud-detection-only role for existing capacity-measurement infrastructure, distinct from its (already-being-demoted) role as the payment basis.
- **D — Hybrid of B+C.** Economically the correct choice given §2's finding that B alone is inert without C — this is not really a fourth, independent option so much as "C, implemented with both levers (`p` and `π`) tuned together," which is what Candidate G already represents.

**The governance decision required, stated exactly:** Zero's leadership/governance function must decide **whether to accept option C/D's quantified, non-zero residual collusion-fraud rate as a launch condition**, given that option A is proven unachievable without either new cryptographic research (status C from the prior document, now narrowed by this package's finding that no such research exists yet even adjacent to this exact problem) or a Frozen-property relaxation (B-4, its own separate governance question). **This package does not, and structurally cannot, make this choice — it is a risk-acceptance decision about how much residual fraud exposure the organization is willing to operate under, not a question this document's cryptographic analysis can resolve on its own.**

---

## 8. Minimum viable safe design

Restating and sharpening the research spec's own §12/§13, without inventing a new primitive, per this task's explicit instruction:

**The strongest candidate buildable entirely from mature, deployed components:** bilateral (client+Guard) signing, mature epoch/nonce-binding (Zcash nullifier pattern), Merkle-aggregated epoch commitment, blinded reconciliation against redemption counts, and an **independent, multi-challenger network-probing layer explicitly designed against challenger-prover collusion** — this last component is where §3's research most directly sharpens the prior document: rather than a generic "statistical audit," the *specific*, peer-reviewed pattern to adapt is **Proof of Backhaul's** (NDSS 2024) multi-challenger design, which was purpose-built for exactly the "can the measured party collude with the measurer" question Zero faces, in an adjacent domain.

**If a genuinely new construction is required, state exactly what is missing:** it is **not** a new signature scheme, a new ZK primitive, or a new commitment scheme — none of those are missing. What is missing, precisely, is: **a peer-reviewed adaptation of a Proof-of-Backhaul-style multi-challenger measurement protocol to (a) Zero's anonymous, guard-set-scoped session model rather than Proof of Backhaul's identified-broadband-link model, and (b) a formal derivation of the resulting `(p(K), π)` bound's tightness, given Zero's specific guard-set size and epoch structure.** This is genuinely novel *composition and analysis* work — adapting an existing protocol's security argument to a materially different (anonymous, set-scoped) setting is not a routine engineering port, and no existing paper does this adaptation. It is bounded, scoped, real work for a cryptographer/mechanism-designer, not an open-ended research program, and not something achievable by an engineering team alone without that specific expertise.

---

## 9. External reviewer questions

Numbered, covering every category the task requires.

1. **(Theorem validity)** Does the impossibility argument in §2 hold as stated, or is there a construction — using only mature primitives — that we have not considered, which escapes it without independent observation?
2. **(Theorem validity)** Is the `(p(K), π)`-bounded formalization of Collusion Resistance (research spec §3, restated §6 here) the right formal target, or is there a stronger, still-achievable property we are underselling?
3. **(Trust assumptions)** Given Candidate A is the only escape route preserving every Frozen property (§5), is there a fundamentally different trust-model change (not evaluated in this package) that would be preferable to accepting Candidate A's residual collusion exposure?
4. **(Observation integrity)** How should an independent prober's own integrity be verified, given the prober itself becomes a new component whose compromise (or bribery by a large Guard operator) would undermine the entire `p(K)` bound?
5. **(Client/Guard collusion)** Does the handshake-vs-magnitude distinction (§2) suggest a cheaper partial mitigation — e.g., bounding claimable magnitude per handshake to reduce the profitable range of `K` — that doesn't require full Proof-of-Backhaul-style adaptation?
6. **(Replay)** Is epoch/nonce-binding (the Zcash nullifier pattern) sufficient, or does Zero's specific epoch/guard-set structure introduce a replay vector this pattern doesn't cover (e.g., across concurrently-valid overlapping guard-sets)?
7. **(Privacy)** Does a Proof-of-Backhaul-style multi-challenger probing layer, adapted to Zero's guard-set model, leak more about which specific Guard is being probed at which time than Nym's own mixmining does — and if so, by how much?
8. **(Aggregation)** Is Merkle-committed, epoch-scoped aggregation sufficient to prevent the payout collector or committee from statistically de-anonymizing a guard-set over many epochs, given a Guard's aggregate reward pattern is itself a long-lived, potentially fingerprintable signal?
9. **(Selective auditing)** What sampling rate/coverage does the independent prober need for the resulting `p(K)` bound to meaningfully deter a rational attacker at the network's expected scale — is this even estimable before real deployment data exists?
10. **(False positives)** What is an acceptable false-positive rate against honest Guards for the statistical audit, and how does that interact with `π` (an honest Guard wrongly slashed is a direct harm this package has not attempted to bound)?
11. **(False negatives)** Symmetrically, what residual false-negative rate (genuine collusion going undetected) should be considered acceptable, and does this package's `(p(K), π)` framing adequately capture the difference between "rare, low-volume collusion" and "sustained, high-volume collusion"?
12. **(Sybil behavior)** Does a large-scale Sybil operator meaningfully change either the threshold-signing coordination probability (§2's refinement) or the independent prober's per-node scrutiny (§4 Candidate A) at a scale Zero should specifically plan for?
13. **(Economics)** Is the anti-Sybil invariant's own per-ticket-granularity requirement (companion brief's finding) compatible with, or does it constrain, the reward-pool share that funds `π` (the slashing penalty)?
14. **(Failure modes)** What happens to accrued-but-unsettled rewards (companion brief's Track D, Stage 8) for a Guard flagged mid-epoch, before a dispute process (still undesigned, per matrix item O) resolves the flag?
15. **(Network-measurement leakage)** Could a sophisticated adversary correlate independent-prober traffic patterns against real client traffic patterns to defeat mixnet-level unlinkability, a risk category this package has not evaluated in depth?
16. **(Cryptographic assumptions)** For whichever specific commitment/ZK construction is eventually chosen for the reconciliation step (research spec §6), what is the exact hardness assumption, and is it consistent with the post-quantum posture the rest of Zero's protocol targets (ML-KEM/ML-DSA) — none of the candidates evaluated in this package or its predecessors were checked for post-quantum readiness, a gap this question surfaces explicitly.

---

## 10. Decision tree

Applying the task's own structure to this package's findings:

```
IF a mature construction exists (as a complete, deployed system for Zero's exact problem)
   → adapt it
   → NOT TAKEN: no such complete system was found (§3, §8) — Nym's mixmining and
     TorCoin solve adjacent, coarser-grained problems, not this one

IF mature components exist but composition is novel
   → architecture + external audit
   → TAKEN: every component (bilateral signing, epoch-binding, Merkle aggregation,
     blinded reconciliation, Proof-of-Backhaul-style multi-challenger probing) is
     independently mature; composing them for Zero's guard-set-scoped, anonymous
     setting, with a formally derived (p(K), π) bound, is genuinely novel and
     requires the external cryptographic review this package requests

IF no construction exists
   → research project
   → NOT TAKEN AS STATED, but see §8: a narrower research question remains
     (adapting Proof of Backhaul's security argument to a materially different,
     anonymous setting) — bounded, scoped work, not an open-ended program

IF the privacy requirements make attribution impossible
   → governance decision on acceptable trust/collusion model
   → PARTIALLY TAKEN: full cryptographic attribution (option A, §7) IS impossible
     under the current trust model (§2) — but this does not make attribution
     impossible outright; it makes the STRONGEST achievable form of it a bounded,
     economic property requiring the governance decision §7 specifies, not a
     dead end for the whole PAY-001 architecture
```

**This decision tree resolves to the second branch primarily, with the fourth branch layered on top for the specific residual-risk-acceptance question §7 identifies** — consistent with the FINAL STATUS below.

---

## 11. Exact items requiring governance approval

1. **§7's core question:** does Zero accept a quantified, non-zero residual collusion-fraud rate (option C/D) as a launch condition, or does it require full closure (option A, proven unachievable without a Frozen-property change) before any real-revenue deployment?
2. Is a secondary, fraud-detection-only role for existing DirAuth-adjacent capacity-measurement infrastructure approved (companion brief's own §9 item 2, restated here as now directly load-bearing for this package's recommended design)?
3. Is any relaxation of B-4 (Candidate B) even open for consideration, or is it categorically off the table — this determines whether Candidate B is worth further cryptographic investment at all.
4. What false-positive rate against honest Guards is acceptable for the statistical audit (external reviewer question 10), and who (Finance, Governance, or Protocol) owns setting that threshold once a cryptographer supplies the achievable trade-off curve?
5. Is the new, sixth-trust-domain cost of Candidates B/C worth pursuing as an alternative to Candidate A/G, or is it ruled out on organizational-burden grounds alone, consistent with the research document's own acknowledgment that trust-domain operator independence is "the assumption most likely to fail" even for the domains already planned (SOURCE-DERIVED FACT, restated)?

## 12. Exact items requiring cryptographic research

1. **The composition-and-audit task named in §8** — adapting Proof of Backhaul's multi-challenger, collusion-resistant measurement protocol to Zero's anonymous, guard-set-scoped session model, with a formally derived `(p(K), π)` bound specific to Zero's guard-set size and epoch structure. This is the single, bounded, real research item this package identifies — not a vague "more research needed," but a specific adaptation-and-proof task with a named prior-art starting point.
2. The blinded-reconciliation mechanism's exact commitment/ZK construction (research spec §6) needs selection and a formal security reduction, including the post-quantum-readiness question raised in external reviewer question 16 — not yet addressed by this package or its predecessors.
3. If Candidate B or C (a new trust domain) is pursued instead of or alongside A, that domain's own threshold-signature construction and operator-independence verification mechanism need their own, separate cryptographic and organizational review, distinct from item 1.

---

## FINAL STATUS: **B — COMPOSITION REQUIRES EXTERNAL AUDIT**

Not A: no single mature, deployed system solves Zero's exact problem end-to-end (§3, §8) — every close analog (Nym, TorCoin) solves an adjacent, coarser-grained problem. Not C, at least not as an open-ended characterization: this package narrows the prior document's "new cryptographic research required" finding into a specific, bounded composition-and-adaptation task (§8, §12 item 1) with a named starting point in recent, peer-reviewed prior art (Proof of Backhaul, NDSS 2024) — that is meaningfully different from, and more actionable than, "no construction exists anywhere." Not D alone: while §7 does identify a real, unavoidable governance decision (the collusion-model risk-acceptance question), that decision does not by itself resolve the cryptographic-engineering content of §8/§12 item 1 — both are true simultaneously, and status B is the one that correctly signals "send this to a cryptographer to design and prove, with the specific starting point and governance dependency both stated," which is the actual, actionable output this package delivers.

---

*End of review package. No source code, ADR, or decision matrix was modified. No commit or push was performed as part of this task.*
