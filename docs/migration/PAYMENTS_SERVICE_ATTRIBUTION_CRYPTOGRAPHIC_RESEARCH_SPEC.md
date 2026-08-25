# Service Attribution — Cryptographic Research Problem Specification

**Purpose:** a self-contained problem statement suitable to hand to an external cryptographer, academic researcher, or security auditor. **Scope: read-only formalization.** No source code was modified. No ADR was modified. Nothing was committed or pushed. This document does not propose a solution and present it as established — it defines the problem precisely, proves what is and is not achievable under the stated trust model, and names the open research question that remains.

**Provenance:** built from `PAYMENTS_DEEP_RESEARCH_SERVICE_PROOF_AND_REWARDS.md`'s own finding (client-Guard collusive misattribution is not closed by any candidate evaluated, nor by any literature found) by giving that finding a formal treatment — precise property definitions, an explicit impossibility argument, and a bounded research target. Everything here that restates the six prior local documents is **SOURCE-DERIVED FACT**; everything drawing on the deep-research report's external literature is **EXTERNAL RESEARCH** (not re-verified in this pass — see that report for citations); the impossibility argument and formal property definitions in §3, §6, §7 are this document's own contribution, labeled **NEW FORMALIZATION** throughout, not **NEW DESIGN PROPOSAL** — this document proves a limitation and bounds a research target, it does not propose a finished construction.

---

## 1. Problem statement

**In one paragraph, exactly as requested:** Given a Zero Protocol V3 network in which a client obtains, via a threshold-issued anonymous credential, a redeemable ticket good for service from any Guard in a published 16-member guard-set, and in which the redemption committee — by design — never learns which specific Guard within that set actually serves a given ticket, construct (or prove the impossibility of) a mechanism by which, at the end of each accounting epoch, an accounting authority can compute a reward attribution to specific Guard identities that (a) corresponds to service genuinely rendered, (b) cannot be fabricated by a client acting alone, (c) cannot be fabricated by a Guard acting alone, (d) is bounded — economically or cryptographically — against fabrication by a colluding client-Guard pair, (e) never reveals payer identity, session content, or (except as explicitly authorized) which specific guard-set member served a given session, and (f) reconciles, at the aggregate level only, against the redemption committee's own independently-maintained ticket-redemption count.

---

## 2. Threat model

For each actor, the exact thing that must remain impossible — not merely "hard," but formally unachievable by the adversary except with negligible probability (for cryptographic properties) or bounded expected profit (for the one property, per §3, that cannot be made cryptographic).

| # | Actor | What must remain impossible |
|---|---|---|
| **A** | Honest client + honest Guard | N/A — this is the correctness case: a genuine session must always produce a valid, acceptable attribution. (A liveness/completeness requirement, not a security property against an adversary.) |
| **B** | Malicious client (no Guard cooperation) | Must be unable to produce an artifact accepted by the accounting system as valid evidence that *any* specific, named Guard served it, for a session that did not occur with that Guard. |
| **C** | Malicious Guard (no client cooperation) | Must be unable to produce an artifact accepted as valid evidence of having served *any* client, for a session that did not occur. |
| **D** | Colluding client + Guard | Per §3's Collusion Resistance definition: full cryptographic impossibility is proven unachievable in §6 for this actor under the stated trust model. What must instead remain impossible is *unbounded, undetected* fabrication — the expected profit from sustained fabrication must be boundable and drivable to non-positive for the intended operating regime, via mechanisms outside pure signature/proof soundness. |
| **E** | Malicious committee (below threshold `t`) | Must remain unable to learn which Guard served a ticket, forge a ticket, or link a ticket to a payer — unaffected by whatever attribution mechanism is adopted, since (per B-4, SOURCE-DERIVED FACT) the committee is not a party to attribution at all in the client/Guard-signed candidates. |
| **F** | Malicious accounting authority | Must remain unable to reconstruct payer identity from any accounting-domain record (structural, by domain separation, independent of attribution-mechanism choice — verified in the companion brief's Track F). Must not be able to silently misattribute rewards without a detectable inconsistency against the Merkle-committed aggregate it published. |
| **G** | Replay attacker (any party, including a legitimate artifact's own producer) | Must be unable to cause a single genuine service event to be counted, and rewarded, more than once — across epochs or within one epoch. |
| **H** | Sybil Guard (one operator, many Guard identities) | Must be unable to extract more aggregate reward than a single honest identity providing the same real service would receive — this reduces to the per-ticket-granularity requirement on the reward formula (companion brief's own finding), not a property of the attribution artifact itself. |
| **I** | Colluding Guards (multiple real Guards, no client involvement) | Can correlate to link a client's sessions across hops (an IP-linkability attack, already SOURCE-DERIVED FACT as accepted and unfixable by payment cryptography — research doc §6 limit 1) — orthogonal to reward-attribution security; listed for completeness, not a new requirement on this mechanism. |
| **J** | Global passive observer | Governed entirely by the mixnet transport layer (already source-decided, already acknowledged as defeatable by a global passive adversary — research doc §6 limit 7) — out of scope for the attribution mechanism itself; listed for completeness. |

**The load-bearing actor is D.** Every other actor's requirement is either already met by existing, source-decided architecture (E, F, I, J) or achievable by standard, mature cryptographic technique (B, C, G — see §4, §9). Actor D is the one for which this document proves a limitation rather than assumes a solution.

---

## 3. Required properties — formal definitions

Each property is defined precisely enough to be checked against a candidate construction, not merely described in prose. Where a property is a standard cryptographic notion, this is noted; where PAY-001's actual need diverges from the standard notion, that divergence is stated explicitly — this divergence is itself the report's key formal contribution.

### UNFORGEABILITY

*Standard notion (achievable, mature):* no probabilistic polynomial-time (PPT) adversary without access to the relevant signing key(s) can produce a syntactically valid attribution artifact for a (ticket, Guard) pair, except with negligible probability. This is exactly what a standard EUF-CMA-secure signature scheme (blind RSA, BLS, or otherwise) already provides against an **outside** forger.

*The gap this document formalizes:* standard unforgeability says nothing about an **inside** forger — a party who legitimately possesses the signing key and is willing to sign a false statement. If the artifact is authored solely by the client (candidate 1) or solely by the Guard (candidate 2), that party is *always* able to "forge" in the sense that matters for PAY-001 (attest to a false fact), because signature validity certifies key-possession and message-authorship, not truth of the message's content. **This is not a weakness of any specific signature scheme — it is a category property of what a signature can and cannot certify, true for every scheme regardless of key length or hardness assumption.** Any candidate evaluated in §4 that relies on a single self-interested party's signature as its only evidence source inherits this gap unconditionally.

### ATTRIBUTION

A valid, accepted service-proof artifact must map, via a well-defined and total function, to either (a) exactly one Guard identity, or (b) for a set-hiding construction, exactly one guard-set with an internally consistent (though not externally visible) per-member sub-attribution that the guard-set's own members can jointly reconstruct or verify but the accounting authority cannot individually resolve. A candidate that cannot produce *any* Guard-level or guard-set-level output at all (§4, candidate 5) fails this property definitionally, independent of any adversarial behavior.

### UNLINKABILITY

For any PPT adversary with access to all publicly observable protocol transcripts (payment records, issuance transcripts, redemption transcripts, and any published attribution artifacts or aggregates), the adversary's advantage in determining whether two given artifacts (or an artifact and a payment record) originate from the same payer/subscription must be negligible over the advantage of random guessing. This mirrors the standard indistinguishability game used to formalize blind-signature unlinkability (the signer, even given the full view of a later presentation, cannot link it to the specific signing session it participated in) — extended here to also cover the *new* artifact type (the service-proof) against every other trust domain's own transcript.

### NON-MALLEABILITY

Given a valid artifact attributing session S to Guard G, no PPT adversary without access to the original producing party's/parties' private key material can transform it into a distinct, still-valid artifact that either (a) attributes the same underlying session S to a different Guard G′ ≠ G, or (b) causes S to be counted in an epoch other than the one it was originally bound to. **Note the scope limit:** this property protects against *transformation* of an already-produced artifact by a third party. It does **not** protect against a party who could validly *author* a false artifact from scratch in the first place (that is Unforgeability's job, and per the gap noted above, Unforgeability does not cover self-interested authorship either) — a candidate can pass Non-malleability while still failing to prevent fabrication, and this document treats these as distinct, independently-checkable properties for exactly that reason.

### REPLAY RESISTANCE

For any valid artifact accepted into epoch e's aggregate for guard-set/Guard identity X, no PPT adversary — including the artifact's own legitimate producer(s) — can cause a corresponding artifact bound to the same underlying session nonce to be accepted into any epoch e′ ≠ e, or accepted a second time within epoch e. Achieved by binding an epoch identifier and a per-session nonce into the signed digest before signature, exactly as Zcash's Sapling nullifier binds a per-note nonce ρ into its PRF input (EXTERNAL RESEARCH, deep-research report §3) — a mature, standard construction pattern, not a novel one.

### REDEMPTION CONSISTENCY

For every epoch e and guard-set S, the aggregate count of accepted service-proof events attributed to S in epoch e must never exceed the redemption committee's own independently-recorded count of tickets validly redeemed against S in epoch e. This is checkable as an **inequality over aggregate counts only** — via any of the mechanisms surveyed in the deep-research report §6 (blinded reconciliation, threshold attestation of the count, or a ZK proof of the inequality) — and does **not** require, and must **not** be implemented in a way that requires, matching any individual service-proof event to any individual redemption event, since doing so would collapse guard-set-level anonymity (deep-research report §6's own central finding, restated here as a hard constraint on any acceptable construction).

### COLLUSION RESISTANCE

**This is the one property in this list that this document formally proves cannot be given the standard (negligible-probability) cryptographic treatment against actor D under the stated trust model — see §6 for the proof.** The achievable, precisely-stated alternative:

Let a *collusion event* be an instance in which a client C and Guard G, both willing participants, jointly produce a valid, accepted artifact for a session delivering strictly less real service than claimed (including zero). Define:
- `r` = the reward paid per fabricated event,
- `s` = the real, sunk cost already incurred by C for the ticket used (bounded below by zero if C reuses a ticket it would have redeemed honestly anyway),
- `p(K)` = the probability that a pattern of `K` collusion events by the same (C, G) pair, within one epoch, is flagged by whatever independent statistical/audit signal exists (§6, §7),
- `π` = the penalty (bond slashed, reputation/eligibility loss) imposed on a flagged pair.

**Achievable Collusion Resistance property:** the construction must expose `p(K)` and `π` as *tunable, analyzable* functions such that expected attacker profit `E[profit(K)] = r·K·(1 − p(K)) − π·p(K)` is provably boundable, and can be driven non-positive for the network's intended operating range of `K`, for *some* achievable `(p, π)` pair given the independent evidence source specified in §6. This reduces Collusion Resistance from a cryptographic soundness property to a **mechanism-design property**, whose strength is bounded above by the quality of the independent evidence feeding `p(K)` — not by anything achievable through signature or proof-system design alone.

---

## 4. Current failed approaches — formal property matrix

Re-evaluating the deep-research report's eight candidates against the formal properties in §3.

| Candidate | Unforgeability (std., vs. outsiders) | Attribution | Unlinkability | Non-malleability | Replay Resistance (with fix) | Redemption Consistency (with reconciliation added) | Collusion Resistance |
|---|---|---|---|---|---|---|---|
| **1. Client-signed transcript** | PASS | PASS | PASS (if `pk_session` fresh) | Passes narrow transformation-resistance, but a lone client can *author* a fresh false artifact naming any Guard from scratch — a strictly broader failure than malleability, not covered by this property at all | PASS | PASS | **FAIL** — no defense of any kind |
| **2. Guard-signed receipt** | PASS | PASS | PASS | Same class of failure as #1, roles reversed | PASS | PASS | **FAIL**, same reason |
| **3. Threshold-signed receipt (ad hoc guard-set)** | PASS vs. any single dishonest set-member | PASS at guard-set level; per-Guard attribution needs an additional step | PASS | PASS against a single-member attack | PASS | PASS | **PARTIAL** — requires `t` colluding set-members *plus* the client, raising the coalition size required, but the same impossibility argument (§6) applies to any coalition, just a larger one |
| **4. Blind attestation** | PASS vs. outsiders | PASS | PASS, potentially stronger (issuer never learns final usage) | PASS against transformation; introduces a new party (the attestation issuer) whose own honesty now matters | PASS | PASS | **FAIL** against (client+Guard), and additionally against (client+Guard+issuer) if the new trust domain is itself corruptible |
| **5. Committee attestation** | N/A | **FAIL, definitionally** — the committee structurally lacks the information (which Guard) needed to produce any Attribution output at all (B-4, SOURCE-DERIVED FACT) | PASS trivially (nothing to link) | N/A | N/A | PASS (it *is* the redemption-side source of truth for Redemption Consistency) | N/A — disqualified before Collusion Resistance is even reachable |
| **6. Merkle aggregation** | N/A — not a standalone attestation mechanism | Inherited entirely from whichever attestation layer feeds it | Inherited | Inherited | PASS for the aggregation step itself (a correctly epoch-scoped tree structurally prevents inserting a leaf into the wrong epoch after root commitment) | Enables the mechanism by which this property is checked | Inherited |
| **7. ZK proof of service** | PASS vs. outsiders | PASS, can be strictly better (set-hiding, hides which guard-set member) | PASS, potentially the best of the eight | PASS against outside transformation | PASS with a nullifier-style public input | PASS if built in | **FAIL, same fundamental reason** — ZK soundness proves the statement holds *given the witness*; a colluding pair supplies a false-but-internally-consistent witness, and the proof is valid regardless of external truth |
| **8. Hybrid (bilateral + epoch-bind + reconciliation + statistical audit)** | PASS vs. any *single-party* forger (this is the one candidate converting outsider-only unforgeability into single-insider unforgeability too — a genuine, checkable improvement) | PASS | PASS | PASS against single-party fabrication (requires both signatures) | PASS (built in) | PASS (built in) | **PARTIAL/BOUNDED** — the only candidate offering the §3-formalized *quantified* Collusion Resistance property, contingent entirely on the quality of the independent evidence source specified in §6 |

**Formal conclusion of this section:** no candidate achieves standard (negligible-probability) Collusion Resistance. Candidate 8 is the only one that converts the property into a *bounded, analyzable* one rather than leaving it undefined — and it can only do so because it is the only candidate that incorporates evidence from outside the {client, Guard} coalition at all.

---

## 5. Known prior art

Restated concisely from the deep-research report (full citations there, marked EXTERNAL RESEARCH):

- **Solves payment anonymity:** blind RSA (RFC 9474), threshold blind BLS (Fedimint, deployed), Privacy Pass (RFC 9576/9578).
- **Solves anonymous credentials generally:** Coconut/Nym zk-nyms (deployed), BBS+ (standardizing).
- **Solves double-spend, for a voucher/coin:** Zcash Sapling nullifiers (deployed) — solves *double-spending of a credential*, not *attribution of who redeemed it to whom*.
- **Solves relay accounting, for capacity/uptime:** Nym's "mixmining" (deployed, per available information, with the hedging noted in the deep-research report) — a different, easier metric (measured capacity) than ticket-redemption attribution.
- **Attempts service proof for anonymous relays specifically:** TorCoin (onion-hashed bandwidth probes, academic proposal, not established as currently mainstream-deployed), BRAIDS/LIRA/PAR (relay-specific tickets, academic, Tor-specific).
- **Attempts collusion-resistant attribution specifically:** **the Tor incentive-scheme literature (BRAIDS, LIRA) is the only body of prior art found that directly attempts this exact problem, and its own summary literature states plainly that client-relay collusion "is not mitigated completely"** (EXTERNAL RESEARCH, deep-research report §3, §5) — over a decade of sustained academic attention on structurally the same problem, without a published closed-form solution.

**What combination remains unsolved, stated without overclaiming novelty:** the specific combination of (unlinkable payer) + (unlinkable/set-hidden session) + (per-Guard or per-guard-set reward attribution) + (collusion-resistant to a bounded, quantified degree, not merely "hard") + (reconciled against an independently-verified redemption count, in aggregate only) has no published construction. Every *pairwise* combination of these properties has prior art (unlinkable payment + credential issuance: solved; double-spend prevention for a credential: solved; capacity-based relay reward: solved differently). **The specific N-way combination PAY-001 needs is not claimed as novel by this document beyond what the evidence supports — it is claimed only as *absent from the literature searched*, which is a narrower and more defensible claim.**

---

## 6. Impossibility / limitation analysis

**The exact claim to evaluate, restated:** *"An anonymous client can claim that an honest Guard served it, without any independent evidence from the network that service actually occurred."* Is this fundamentally impossible to prevent (i.e., is Collusion Resistance in the standard cryptographic sense achievable), and if not, what additional observable/attested event is required?

### The argument

Fix the trust model exactly as PAY-001 currently specifies it (SOURCE-DERIVED FACT, ADR §2, B-1 through B-8): the committee never learns which Guard serves a ticket (B-4); the Guard's only interaction is directly with the client; no third party observes the session content or its occurrence. Under this model, **any evidence a candidate in §4 can produce is, by construction, authored exclusively by some subset of {client, Guard}** — there is no other party in the protocol, as currently specified, positioned to contribute evidence about whether a given session occurred.

**Claim: for any construction whose accepted evidence is authored exclusively by a coalition of parties who would benefit from a false claim, that construction cannot achieve negligible-probability Unforgeability against that same coalition, regardless of the underlying signature or proof system's strength.**

*Proof sketch (informal, but not hand-waved):* let `π` be any candidate proof/signature system whose validity check `Verify(artifact)` depends only on (a) the artifact's syntactic structure and (b) possession of key material held exclusively by the coalition members. Consider two experiments: in Experiment 1, the coalition (client C, Guard G) genuinely conducts a session and honestly produces `artifact = Produce(session_data)`. In Experiment 2, the same coalition, without conducting any session, computes `artifact' = Produce(fabricated_session_data)` using the *same* algorithm and the *same* keys, where `fabricated_session_data` is any value the coalition chooses to be consistent with the artifact's required syntactic form (this is possible precisely because the coalition holds every key needed to run `Produce` — nothing in `Produce`'s definition requires an external, unforgeable input tied to the real world). By construction, `Verify(artifact) = Verify(artifact') = 1` — the verifier, which only checks syntactic/cryptographic validity relative to the coalition's own keys, cannot distinguish the two experiments, because *nothing in the verification procedure depends on any value the coalition did not generate itself.* Therefore no PPT distinguisher — including the accounting authority's own verifier — can separate genuine from fabricated artifacts with better-than-negligible advantage, **for any `Produce`/`Verify` pair built exclusively from client/Guard-held key material,** independent of the specific signature scheme (RSA, BLS, Schnorr-family, or a ZK proof system) used to instantiate it. This is why §4 shows every candidate built this way — 1, 2, 3, 4, 7 — failing Collusion Resistance identically: **the failure is a property of the trust model (whose keys `Produce` may use), not of any candidate's specific cryptography.**

**This generalizes the observation already made informally in the deep-research report (§5 there) into an actual argument, not merely a claim.** It also explains precisely *why* raising the coalition size (candidate 3: threshold-signed among the guard-set) only *raises the bar*, not eliminates the gap: the same proof sketch applies verbatim to any larger coalition, as long as that coalition is the exclusive source of the evidence — it just needs `t` colluding parties instead of 1.

### Is it fundamentally impossible, or merely hard?

**Fundamentally impossible in the information-theoretic sense** stated above, under the *current* trust model (evidence sourced exclusively from {client, Guard} or any subset/superset of parties who all stand to benefit from the same false claim). This is not a "current cryptography isn't strong enough yet" gap — no future advance in signature schemes, proof systems, or key sizes changes this argument, because the argument does not depend on any computational hardness assumption being broken; it depends only on the *verifier's information* being a strict subset of what a genuinely dishonest-but-key-holding coalition can also produce.

### What additional observable/attested event is required to escape it

By the proof sketch, escaping requires introducing a value into `Produce`'s input, or a check into `Verify`'s procedure, that **the colluding coalition does not fully control.** Four candidate sources were evaluated (not selected without analysis, per §7's instruction — each is assessed on whether it genuinely provides independence):

1. **An independent third-party observer.** Genuinely escapes the impossibility, *if* that party is not itself part of the colluding coalition and observes something about the real interaction. **Direct conflict, not a free option:** the only party currently positioned in Zero's architecture to observe anything about a Guard-client interaction is the committee, and B-4 (Frozen, SOURCE-DERIVED FACT) specifically forbids the committee from learning which Guard serves a ticket. Introducing this escape would require either relaxing B-4 (a Frozen-list change, requiring the governance process the ADR itself specifies for exactly such changes) or introducing an entirely new, currently-unspecified sixth trust domain whose own independence from both client and Guard would need to be separately argued and is not free.
2. **A network-level, externally-measurable signal** (e.g., DirAuth active bandwidth/capacity probing, timing correlation across independently-observed hops). Genuinely escapes the impossibility, because the *content* of a real network transfer (its actual latency, throughput, or the fact that a probe packet actually traversed the real path) is not fully under the joint control of a colluding client-Guard pair *if* an independent prober injects and measures its own probe traffic — this is structurally the TorCoin approach (EXTERNAL RESEARCH, deep-research report §3): the probe bytes' content and injection timing are chosen by a party outside the coalition. **Caveat, not overstated:** this provides *statistical*, not absolute, evidence — a sufficiently sophisticated colluding pair can still partially game a probabilistic measurement (this is exactly why even TorCoin-style active probing did not fully close the collusion gap in the Tor literature, per §5) — so this escape converts the problem from *cryptographically impossible* to *statistically bounded*, matching exactly the Collusion Resistance definition in §3, not to *solved*.
3. **Economic collateral/bonding.** Does **not** escape the impossibility as proven above — collateral changes the *payoff structure* of the game (§3's `π` term), not the *evidence available to the verifier*. It is a valid, useful complement to option 2 (it is what makes `p(K)` matter economically), but posting a bond does not, by itself, give the verifier any new information to distinguish genuine from fabricated artifacts — worth stating precisely so it is not mistaken for a cryptographic fix.
4. **Trusted hardware/TEE-anchored attestation at the Guard.** A **conditional, and likely unreliable, escape.** If the TEE's root of trust is genuinely independent of the Guard operator (e.g., keys provisioned by a manufacturer the operator cannot extract), this would provide independent evidence. But for a permissionless network where Guard operators run their own hardware, this assumption is exactly the one Zero's own source material already treats skeptically for a *different* purpose: *"Hardware protects against exfiltration, not against privileged live code"* (SOURCE-DERIVED FACT, research doc §6 limit 4). A motivated, technically capable operator with root/physical access to its own machine can, in general, defeat or bypass its own TEE's attestation — meaning this option suffers a *structurally identical* problem to options 1's-rejected-form and to candidates 1/2 in §4: **the party being measured controls the measuring apparatus**, just moved into hardware rather than software. Not recommended as a primary escape route; noted for completeness because the task requires evaluating it, not selecting a favorite without analysis.

**Conclusion of this section:** the impossibility is real and provable under the current trust model. Two candidate escapes were found not to be dead ends: (2) network-level independent measurement, which converts the problem to a *bounded, statistical* one and does not require touching any Frozen-list property, and (1) introducing independent third-party observation, which would work but conflicts directly with B-4 and would itself require a governance decision to relax a currently-Frozen property. (3) is a useful complement to (2), not a standalone fix. (4) is a weak, conditional option not recommended as primary.

---

## 7. Minimum trust assumption

Per §6's analysis, evaluated without selecting one without justification, as the task requires:

| Candidate additional trust source | Provides genuine independence from the {client, Guard} coalition? | Cost of adopting it |
|---|---|---|
| Relay-side signed receipt (i.e., just moving the self-attestation to the Guard alone) | **No** — same coalition, same impossibility (§6, candidate 2 in §4) |
| Threshold committee observation | **Yes**, but requires relaxing B-4 (Frozen, SOURCE-DERIVED FACT) — a governance decision, not a free technical addition |
| Cryptographic proof from forwarding (a ZK or hash-chain proof that packets actually transited the Guard) | **Partial** — if the proof's witness data originates from an independent prober's injected traffic (as in the TorCoin pattern), this is a form of network-level measurement (option 2 in §6) and inherits its statistical-not-absolute character; if the witness data originates solely from client/Guard-observed traffic, it collapses back to the same impossibility (the coalition still controls what "actually transited" means to the proof) |
| Jointly generated receipt (bilateral client+Guard signing) | **No, not against the D coalition specifically** — raises the bar from unilateral to bilateral (closes actor B and C individually, per §4 candidate 8), but does not escape §6's argument for actor D, since the coalition in §6's proof sketch is defined as exactly this pair |
| Network-level commitment (an independent prober's own timing/throughput measurement, committed and later checkable) | **Yes** — this is §6's option 2, the most promising escape found that requires no Frozen-list change |
| ZK proof (in isolation, over client/Guard-supplied data only) | **No** — §6's argument applies to ZK identically to signatures (proves consistency with a witness the coalition supplies) |
| Trusted measurement (an independent, non-colluding measurer, e.g. DirAuth active probing) | **Yes**, and this is the same underlying mechanism as "network-level commitment" above — Zero's own architecture already has a real, working instance of this (DirAuth active bandwidth probing, currently used for a different, capacity-based purpose per the repository audit) |
| Economic collateral | **No**, as established in §6 — a payoff-structure lever, not an evidence source; a necessary complement, not a substitute |

**Determination, stated as the task requires — not merely selecting an option without analysis:** the **minimum additional trust assumption that genuinely escapes the impossibility, without requiring a change to any currently-Frozen property, is an independent, non-colluding measurer capable of injecting or observing network-level signals about the Guard-client session that neither party fully controls** — structurally the same role Zero's own existing (currently capacity-basis-only) DirAuth active-probing infrastructure already plays, redirected to a fraud-detection role feeding `p(K)` in §3's Collusion Resistance bound, rather than serving as the primary payment basis. **This does not eliminate the need for a governance decision** (companion brief's own §14 item 2 — is a secondary, non-payment-basis role for capacity measurement approved) — it only establishes that this is the *minimal-disruption* escape route among those evaluated, not that it is free or already approved.

---

## 8. Candidate research directions

Not proposed as solutions — directions a cryptographer/mechanism-designer could pursue, each inheriting a specific open question:

1. **Formalize and bound the statistical audit.** Given §3's Collusion Resistance definition, design and prove bounds on `p(K)` as a function of an independent measurer's precision, sampling rate, and the colluding pair's own strategy space — this is closer to applied cryptography/mechanism design than pure cryptography, and is the most directly actionable of the four directions.
2. **Design a set-hiding ZK circuit for the Attribution property**, accepting that it does not solve Collusion Resistance (§4, candidate 7) but does strictly improve the Unlinkability/Attribution trade-off over signature-based candidates — a genuine, bounded research contribution even without closing the collusion gap.
3. **Investigate whether a relaxed form of B-4** (e.g., the committee learning a *bounded, differentially-private* signal about guard-set-internal service distribution, rather than nothing at all) could provide partial independent evidence without fully reopening the Guard-anonymity property B-4 protects — an open question this document does not attempt to answer, since it requires jointly reasoning about a specific differential-privacy mechanism's leakage bound *and* B-4's own security argument, both nontrivial.
4. **Investigate hardware-anchored attestation with an operator-independent trust root** (e.g., attestation hardware provisioned and controlled by directory authorities rather than by Guard operators themselves) as a partial escape — explicitly noting this changes Zero's operational/deployment model (Guards would need DA-controlled hardware components) in a way the other three directions do not, and should be weighed against that cost, not treated as a drop-in fix.

---

## 9. Open theorem/proof questions

Stated precisely enough for a cryptographer to recognize as a research question, not an implementation task:

1. **Is there a construction achieving negligible-probability (not merely bounded-probability) Collusion Resistance against actor D, given *any* amount of independent network-level measurement short of full, continuous, per-packet observation?** §6 shows *some* independent evidence escapes the pure impossibility; it does not establish what the *minimum sufficient* independent-evidence rate is, or whether negligible-probability security is achievable at all short of full observation (which would itself likely violate other privacy properties). This is the central open theorem this document identifies.
2. **What is the tight relationship between the statistical audit's false-positive rate and `π` (the penalty) such that honest Guards' expected utility remains non-negative** (i.e., the mechanism doesn't over-punish honest operation while still driving colluding expected profit non-positive)? A mechanism-design optimization/bound, not yet formalized anywhere referenced in this document.
3. **Does a set-hiding ZK construction (research direction 2, §8) admit a *composable* security proof when layered with the statistical audit from direction 1**, or do the two mechanisms interact in a way that weakens either's individual guarantee (e.g., does hiding which guard-set member is credited make the statistical audit's per-Guard anomaly detection *less* effective, since the audit needs per-Guard granularity that set-hiding specifically removes)? **This is a genuine, currently-unexamined tension between two of this document's own candidate research directions**, flagged here rather than glossed over.

---

## 10. Performance constraints

Restated from the deep-research report, as hard engineering context for any proposed construction:

- **Client-side proving cost matters materially** — the client is frequently a mobile device (PAY-001's own operational context, per the research document); any construction requiring heavy client-side proof generation (e.g., a large ZK circuit) inherits the same prover-cost concern the deep-research report already flagged for candidate 7 (EXTERNAL RESEARCH: Groth16-class SNARKs are cheap to verify, expensive to prove, cost scaling with circuit complexity).
- **Guard-side per-session overhead must remain compatible with B-8's 1-hour session lease and B-4's "zero network calls at connect" property** for the *ticket verification* step specifically (unaffected by attribution-mechanism choice, since attribution happens at session end/epoch aggregation, not at connect) — but any candidate requiring *synchronous* multi-party coordination at connect time (§4 candidate 3's ad hoc threshold signing, if done synchronously) would violate this and must be redesigned asynchronous if pursued.
- **Aggregation/verification cost at the accounting authority** should scale with epoch activity, not per-session — the Merkle-aggregation layer already satisfies this for whichever attestation layer is chosen.

## 11. Privacy constraints

Restated as hard constraints any accepted construction must satisfy, not merely aspirations:

- No accounting-domain record may ever contain a payer-identifying field (companion brief's own verified structural finding — restated here as a non-negotiable constraint on any new construction, not just a property of the existing design).
- Redemption Consistency (§3) must be checkable via aggregate counts only — never via per-event matching between redemption and service-proof records (deep-research report §6's central finding).
- Any independent-measurement mechanism adopted per §7 must itself not introduce a new deanonymization channel — e.g., a DirAuth prober's own observations must remain aggregate/statistical and must not be capable of reconstructing which specific client used which specific Guard, a constraint this document flags as needing its own explicit design and review, not assumed automatically satisfied by "reusing existing infrastructure."

## 12. Engineering boundary

**SAFE TO IMPLEMENT NOW** (mature primitives, standard patterns, no open research question blocking them):

- Bilateral (client + Guard) signing, replacing unilateral client- or Guard-only signing — closes actor B and C (§2) outright, a real, achievable improvement.
- Epoch/nonce-binding for replay resistance (§3), following the mature Zcash-nullifier pattern (EXTERNAL RESEARCH).
- Merkle-committed epoch aggregation with raw-transcript discard post-aggregation.
- Redemption Consistency checking via any of the blinded-reconciliation techniques surveyed in the deep-research report §6 (Pedersen-commitment-based count comparison, or a straightforward ZK inequality proof over committed counts — both mature-primitive constructions).

**BLOCKED ON CRYPTOGRAPHIC/MECHANISM-DESIGN RESEARCH** (must not be implemented as if solved):

- **Any claim that the resulting system is "collusion-resistant" in the negligible-probability sense** — per §6, this is proven unachievable under the current trust model using client/Guard-only evidence, regardless of which candidate from §4 is chosen.
- The statistical audit's own `p(K)`/`π` design (§8 direction 1, §9 question 2) — **must not be shipped with an unexamined, ad hoc anomaly threshold and represented as providing a bounded security guarantee** — the bound itself needs to be derived and reviewed, not assumed.
- Any set-hiding ZK circuit (§8 direction 2) — needs its own from-scratch soundness proof; no existing circuit was found to adapt.
- Any relaxation of B-4 (§8 direction 3) — this is simultaneously a cryptographic research question (what leakage bound is safe) and a governance decision (is relaxing a Frozen property even in scope) — blocked on both, not just one.

**The dividing line, stated plainly for engineering teams reading this document:** it is safe to build and ship everything in the first list under a label like *"reduces unilateral fabrication and provides bounded, auditable fraud detection for collusion"* — it is **not** safe to ship it under a label like *"cryptographically prevents reward fabrication"* or *"collusion-resistant"* without the qualifying, quantified language §3 defines. Marketing or governance material describing this system must preserve that distinction.

## 13. Acceptance criteria

For any future construction submitted against this specification to be considered for adoption:

1. Must satisfy Unforgeability, Attribution, Unlinkability, Non-malleability, and Replay Resistance (§3) in the standard negligible-probability sense, with an accompanying reduction proof to a named, well-studied hardness assumption.
2. Must satisfy Redemption Consistency via aggregate-only reconciliation, with no per-event linkage introduced anywhere in the construction or its accompanying protocol messages.
3. Must state its achieved Collusion Resistance in exactly the §3-formalized `(p(K), π)`-bounded form, with a derivation (not an assertion) of the bound, and must not claim a stronger (negligible-probability) guarantee against actor D unless it identifies a genuinely new independent-evidence source not evaluated in §6–§7 and proves that source escapes this document's impossibility argument.
4. Must not require relaxing B-4 or any other currently-Frozen property (SOURCE-DERIVED FACT, ADR §5) without that relaxation being separately, explicitly proposed as its own governance decision, reviewed on its own terms, and approved before the construction depending on it is adopted.
5. Must meet the performance constraints in §10 for client-side proving cost and Guard-side connect-time behavior.
6. Must undergo independent cryptographic review by a party not involved in the construction's design, per the same standard PAY-001 already applies to its own threshold-signing and cross-shard-replay components (SOURCE-DERIVED FACT, ADR §2.2, §9).

---

## FINAL STATUS: **RESEARCH SPEC READY FOR EXTERNAL CRYPTOGRAPHIC REVIEW**

Not "fundamental architectural limitation requires model change." §6 proves a real, specific impossibility — but it is a bounded, well-characterized one (negligible-probability Collusion Resistance against a client-Guard coalition using only evidence that coalition itself controls), not a finding that Architecture B or any of its Frozen properties is unworkable. §7 identifies a concrete escape route (independent network-level measurement) that requires **no change to any currently-Frozen property** — it requires adding a new, well-scoped mechanism (a statistical audit with a formally bounded false-positive/penalty relationship) on top of the existing architecture, reusing infrastructure (DirAuth active probing) Zero already has. That is a research *addition*, not a model *replacement*.

This document hands a cryptographer or mechanism-design researcher a precisely bounded, non-trivial, genuinely open question (§9) — not an unsolved mess, and not something this document pretends to have solved. It is exactly the shape of problem statement suitable for external review: the impossible part is proven impossible (so no effort is wasted trying to cryptographically eliminate collusion outright), the achievable part is precisely defined (a quantified, bounded property, not a vague aspiration), and the engineering/research boundary (§12) is drawn sharply enough that a team could safely build the non-blocked half today while the blocked half is externally reviewed.

---

*End of specification. No source code, ADR, or decision matrix was modified. No commit or push was performed as part of this task.*
