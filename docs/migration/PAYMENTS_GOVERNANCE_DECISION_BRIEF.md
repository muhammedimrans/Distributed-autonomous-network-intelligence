# Payments Governance Decision Brief (PAY-001)

**Scope:** Read-only synthesis of four already-read documents — `docs/migration/PAYMENTS_FINAL_ADR.md`, `docs/migration/PAYMENTS_ACCOUNTING_DECISION_MATRIX.md`, and `zero-payment-v4-research (1).md` (all from `origin/main`), plus this engagement's own `docs/migration/PAYMENTS_REPOSITORY_IMPLEMENTATION_GAP_AUDIT.md`. No source, ADR, or matrix was modified. Nothing was committed or pushed. No new architecture is invented here — every recommendation below either restates the source material or explicitly names the decision that must be made and by whom.

### Classification key used throughout this brief

| Label | Meaning | Crosswalk to the decision matrix |
|---|---|---|
| **SOURCE-DECIDED** | Design-complete in the source research document, ratification only | Matrix class **D** (only G, P, V qualify) |
| **DERIVED PROPOSAL** | Formulated later in the same engagement, refines but is not part of the source of truth, explicitly not yet adopted | Items the ADR/matrix themselves label "derived proposal" |
| **SOURCE-PROPOSED VALUE (not yet a decision)** | A specific number or mechanism appears directly in the research document's text, but the ADR's own §0 states "no item in the source document carries organizational approval" | Matrix class **PD** where the source gives a concrete value |
| **GOVERNANCE DECISION REQUIRED** | No technical blocker; a body must choose | Matrix class **POL** with a Governance/Protocol/Product owner |
| **LEGAL/FINANCE DECISION REQUIRED** | Same as above, owned by Finance or Legal | Matrix class **POL** with a Finance/Legal owner |
| **CRYPTOGRAPHIC RESEARCH REQUIRED** | Not decidable with currently published constructions | Matrix class **CR** |

This crosswalk is stated explicitly because the matrix's own D/PD/POL/CR labels do not map one-to-one onto the five categories this task requests — several PD items contain a source-proposed number that is *not* itself a governance-only blank slate, and collapsing that distinction would overstate how undecided some items are, while collapsing it the other way would overstate how settled they are. Both directions would be a silent conversion of a proposal into a decision (or vice versa), which this task explicitly prohibits.

---

## 1. Executive summary

PAY-001 is **PROPOSED — NOT APPROVED**, verdict **C — architecturally incomplete**, not in effect until five sign-offs (protocol architecture, external cryptography, finance/accounting, governance, legal/compliance) are recorded — currently all five are blank. The ADR's own words: the access path (payment → voucher → redemption → ticket → session) is "B — complete except specific policy decisions," but the accounting path (revenue → pool → attribution → accrual → settlement → payout) is "C — architecturally incomplete... not missing parameters; missing a design." The overall verdict is set by the weaker of the two.

This repository (per the companion gap audit) contains **no component of PAY-001's recommended architecture** (Architecture B with A's primitives). What exists is an earlier, independently-built economics stack (ADR 0017's bilateral-receipt/bandwidth model, plus a live-but-purely-local `accounting.rs` ledger) that PAY-001's own source material explicitly targets for replacement, and a separately-built, unwired, single-issuer credential system (ADR 0015) that implements only Architecture A's credential half, not Architecture B's structural Guard-never-sees-a-credential change.

The single largest blocker, named directly by the ADR (§3.1, §9): **no authoritative accounting event is defined.** The redemption committee knows a ticket was issued but not which Guard served it. Attribution must come from the Guard, and the source document specifies no such proof. Everything downstream — accrual, epoch close, settlement, payout — depends on this and is undefined as a consequence, not merely unparameterized.

Fourteen of the matrix's 26 lettered questions are pure policy decisions with **no source position at all** (class POL); eight more have a stated principle but a missing mechanism (PD); only three are fully source-decided (G, P, V — notably, none of them touch money); one requires cryptographic research the field does not yet have an answer for (Y, partially). Given that spread, this brief's final status (§10 of this document; Track G below) is **PAYMENTS ARCHITECTURALLY BLOCKED** — not "ready except specific governance decisions," because the primary blocker is a missing design, not a missing checkbox.

---

## 2. Source-decided items

Strictly the matrix's **D** class — nothing else qualifies, however settled it may feel:

| Item | Matrix | What is decided |
|---|---|---|
| **G** — Ticket redemption semantics | D | Client → committee over mixnet; threshold CAS on nullifier; threshold-signed ticket returned; Guard verifies one pairing, holds no state, makes no network call. Two-phase reserve/commit is explicitly **SUPERSEDED** — the Guard never holds a voucher, so the burn vector the mechanism defended against does not exist under this architecture. |
| **P** — Duplicate redemption | D | Threshold CAS on the nullifier at the redemption committee; first writer wins. |
| **V** — Privacy guarantees | D | Source §4's per-domain compromise table and §6's limits are stated as explicit, complete, and honest — including the admission that colluding Guards link sessions by IP. Nothing to decide here; the honest limitation itself is the decided content. **Verification that any future accounting design does not violate these guarantees is impossible until R/S/T (persistence/replication/recovery) exist — this dependency, not the guarantee itself, is what remains open.** |

Also source-decided, outside the lettered matrix, per the ADR's §5 Frozen list (proposed for freezing, i.e. source-stated, though the *freeze itself* still needs the protocol-architecture sign-off in §10):
- Five-domain trust separation.
- The Guard never receives a voucher, a nullifier, or any credential material.
- Device attestation never reaches a Guard.
- No single entity may hold both an issuance share and a committee share.
- Publicly verifiable credential primitives only — no keyed-verification schemes.
- Blindness must be information-theoretic or better at the issuance step.
- Anonymous credentials are never revocable — bound exposure by expiry, not revocation.
- No central redemption server or central payment database, in any form.
- **The anti-Sybil invariant itself** (payout per ticket strictly below marginal subscription revenue per ticket) — stated unconditionally in the research document (§4 "Step 9," §7 "Build now" item 6) — see Track D for why its *enforcement mechanism* is not equally settled.

---

## Track A — Money / Finance

Resolved in the dependency order the matrix itself specifies (`B, L → R, S, T → stage 6 → H, I → J, K, M`; `N` independent but gates any revenue-bearing launch).

### A. Revenue recognition
- **Class:** LEGAL/FINANCE DECISION REQUIRED (matrix **B**, POL).
- **Source position:** *"Nothing. Not addressed anywhere in the source document."* — quoted directly.
- **Unresolved question:** recognize on receipt, ratably over the subscription term, or on ticket redemption?
- **Downstream dependency:** determines whether a deferred-revenue liability and float are required at all, and therefore determines the entire ledger design (matrix: *"Prerequisite for C, H, K"*). The ADR's §3.2 spells out the concrete failure mode of guessing wrong: fund the reward pool on receipt and Guards get paid against tickets that may never redeem, over-funding the pool against delivered service; fund on delivery and a float/liability account is required that doesn't exist in any design here.
- **Owner:** Finance + Legal.

### B. Refund / chargeback policy
- **Class:** LEGAL/FINANCE DECISION REQUIRED (matrix **N**, POL), with one SOURCE-DECIDED constraint it must operate inside.
- **Source position:** the *constraint* is source-decided — research doc §6 limit 3 / ADR §5 Frozen list: anonymous credentials cannot be revoked. The *policy response* to that constraint is unaddressed: *"Unaddressed and structurally hard. Once vouchers are issued, a chargeback yields unrecoverable free service, and the vouchers cannot be clawed back without breaking unlinkability."*
- **Unresolved question:** settlement-delay-before-issuance, non-refundable terms, or a reserve fund — the matrix names these three shapes without choosing one.
- **Downstream dependency:** per the matrix's own sequencing diagram, N is "independent, but blocks any revenue-bearing launch" — it does not gate the rest of the ledger design the way B/L do, but it gates going live regardless of how the rest resolves.
- **Owner:** Finance + Legal.

### C. Settlement asset
- **Class:** LEGAL/FINANCE DECISION REQUIRED (matrix **L**, POL).
- **Source position:** *"Nothing."*
- **Unresolved question:** fiat vs. token vs. hybrid.
- **Downstream dependency:** explicitly named as the highest-leverage of the pure-policy items — *"Changes the entire custody, ledger, and compliance stack. Cannot be deferred past ledger design."* Gates R/S/T directly per the sequencing diagram.
- **Owner:** Finance + Legal.

### D. Relay reward pool basis
- **Class:** SOURCE-PROPOSED VALUE for the split ratio (α = 0.50), GOVERNANCE + LEGAL/FINANCE DECISION REQUIRED for everything else (matrix **C**, PD).
- **Source position:** α = 0.50 to the relay pool (research doc §4 "Step 9"; ADR §0 lists it under "Recommendations," explicitly *not* under "Decisions already made," which the ADR states is empty).
- **Unresolved question:** the *base* the 50% applies to — gross revenue, or net of gateway fees / chargebacks / refunds / taxes; treatment of unredeemed tickets (do they inflate or shrink the pool?); where the undistributed residual goes.
- **Downstream dependency:** feeds directly into Track D's reward formula and into item I below (whichever base is chosen constrains what H's formula can even compute against).
- **Owner:** Finance + Governance.

### E. Settlement frequency
- **Class:** GOVERNANCE + LEGAL/FINANCE DECISION REQUIRED (matrix **K**, POL).
- **Source position:** *"Nothing."*
- **Unresolved question:** cadence, epoch-close boundary, finalization/dispute window.
- **Downstream dependency:** cannot be fixed before B (revenue recognition) is decided — the matrix's sequencing diagram places K downstream of B/L via R/S/T.
- **Owner:** Finance + Governance.

### F. Minimum payout
- **Class:** LEGAL/FINANCE DECISION REQUIRED (matrix **J**, POL).
- **Source position:** *"Nothing."*
- **Unresolved question:** threshold amount, accrual carry-over across epochs, dust handling.
- **Downstream dependency:** depends on L (settlement asset) being decided first — a "minimum payout" is meaningless without knowing the unit it's denominated in.
- **Owner:** Finance.

### G. Fees
- **Class:** LEGAL/FINANCE DECISION REQUIRED (matrix **M**, POL).
- **Source position:** *"Nothing."*
- **Unresolved question:** gateway fees, network fees, who bears them, and critically — whether fees are deducted *before or after* the α = 0.50 split (this materially changes D's numbers and is not addressed by the α figure alone).
- **Downstream dependency:** interacts directly with D (reward pool base) and A (revenue recognition — a fee timing question is also a recognition-timing question).
- **Owner:** Finance.

### H. Tax / payment-processor treatment
- **Class:** LEGAL/FINANCE DECISION REQUIRED — **not covered by any matrix letter or any source document at all.**
- **Source position:** none. This is genuinely outside the scope of everything read for this brief. The research document explicitly scopes payment-layer privacy as out of scope (*"Payment-layer privacy is out of scope and is probably the weakest link... On-chain payments are permanently linkable; Lightning leaks to routing nodes; cards are fully identified"* — §6 item 6), but that is a privacy statement, not a tax/compliance one, and no document reviewed here addresses payment-processor KYC, 1099-equivalent reporting for relay operators, or jurisdictional tax treatment of relay payouts.
- **Unresolved question:** entire topic is open. This brief flags it rather than filling it in, since inventing a position here would be exactly the "invent policy" the task prohibits.
- **Downstream dependency:** interacts with C (settlement asset — token vs. fiat has very different tax treatment) and L generally.
- **Owner:** Legal + Finance (outside this brief's source material — needs its own dedicated review, not just a matrix entry).

### I. Treatment of unredeemed vouchers
- **Class:** GOVERNANCE + LEGAL/FINANCE DECISION REQUIRED — spans matrix **C** (explicitly listed as part of C's missing scope: *"Treatment of unredeemed tickets"*) and matrix **B** (the ADR's §3.2 deferred-revenue discussion is specifically about this: funding the pool on receipt pays Guards against tickets that may never redeem).
- **Source position:** none directly — only the adjacent statement that this determines whether the pool is over- or under-funded relative to delivered service.
- **Unresolved question:** does an unredeemed voucher's allocated share revert to the treasury, roll into the next epoch's pool, or stay reserved indefinitely? None of these is proposed anywhere in source.
- **Downstream dependency:** cannot be answered before B is decided (revenue recognition timing determines whether this is even a meaningful question or a non-issue).
- **Owner:** Finance + Governance.

---

## Track B — Service proof

**This is the primary technical blocker**, per the ADR's own framing (§3.1, §9 blocker #1) and the matrix's stage-6 detail. The existing derived proposal — client-signed Noise handshake transcript → bind `pk_session` to Guard identity → per-epoch aggregation → Merkle root → random spot audit — is evaluated below **without assuming it is approved**, exactly as instructed.

**Overall classification: NEW DESIGN REQUIRING DECISION.** It is explicitly not source-of-truth material — the ADR's own §0 places it under "Material produced after the source document," and §3.1 labels it *"Derived proposal (not source-document material)... It requires a decision before it becomes part of the architecture."* It is the most developed of the undecided items (further along than a blank page), but as the ten questions below show, it also has real, unaddressed gaps of its own — it is not "PARTIALLY SUPPORTED" by the source (the source supports none of it; it wasn't written by the same authors at the same time), and it is not "APPROVED BY SOURCE" (nothing in `zero-payment-v4-research (1).md` mentions Noise-transcript-based service proof at all).

Answered directly from what the ADR and matrix actually say about this proposal — where they are silent, this brief says so rather than filling the gap:

1. **What exact event constitutes service?** Not fully specified. The proposal names the artifact (a transcript binding `pk_session` to Guard identity) but does not define the triggering event precisely — e.g., whether a completed Noise_IK handshake alone counts, or whether some minimum session duration/data transfer is required before a "service" is countable. **Gap.**
2. **What artifact is produced?** A client-signed transcript object binding `pk_session` to the Guard's identity. Exact wire format is not specified anywhere in the reviewed material.
3. **Who signs it?** The client — explicit ("client-signed Noise handshake transcript").
4. **What identity is bound?** `pk_session` (the ticket's session public key, described elsewhere as fresh and unlinkable) to the Guard's identity. Not the client's real-world identity.
5. **What data is retained?** Per-epoch counts plus a Merkle root — explicitly **not** individual raw transcripts. The matrix is explicit about why: *"Submitting individual tickets rather than aggregates would let the payout collector and the committee jointly collapse a guard-set to a specific Guard — so aggregation is a privacy requirement, not an optimization."*
6. **What is aggregated?** Per-Guard, per-epoch counts of these service events, committed into a Merkle root.
7. **What is publicly/auditably verifiable?** The Merkle root allows directory authorities to spot-audit random leaves. This is DA-level auditability, not general public auditability — the proposal does not claim a wider verification surface than that.
8. **How is duplicate service prevented?** **Not addressed anywhere in the derived proposal as recorded.** This is a real gap this brief is flagging, not resolving: the proposal describes producing and aggregating proofs but not deduplicating them (e.g., could a Guard submit the same transcript into two different epoch counts, or replay an old transcript into a new epoch?).
9. **How is fraud detected?** Two partial mechanisms exist, neither fully addressing this specific proposal's own integrity: (a) DA random spot-audit of Merkle leaves — probabilistic, not exhaustive, and audits the *existence* of a leaf, not necessarily whether the underlying service was genuinely rendered; (b) the source-decided *covert DA probing* mechanism (invalid/expired tickets, slash Guards that accept them) — this defends ticket validity, not the truthfulness of a Guard's self-submitted service-count aggregate. **Whether the aggregate count is ever cross-checked against the committee's actual redeemed-ticket count for that guard-set is not specified anywhere.** Flagged as a gap, not resolved.
10. **How does the design preserve payer/session unlinkability?** By construction of `pk_session` being fresh and unlinkable to the original payer (via the upstream blind-issuance/mixnet-redemption chain), and by the aggregation-not-individual-submission requirement in answer 5, which specifically exists to prevent the payout collector and committee from jointly de-anonymizing a Guard's guard-set by correlating individual claims.

**Net assessment:** roughly half of this proposal (identity binding, what's retained, what's aggregated, the unlinkability rationale) is coherently specified; the other half (exact triggering event, duplicate-service prevention, cross-checking against redemption truth) is not. Adopting it as-is would still leave stage 6 with open integrity gaps even after a governance decision to adopt it — this brief is not recommending adoption or rejection, only reporting that "adopt this proposal" is not by itself a complete answer to stage 6.

---

## Track C — Accounting lifecycle

Defined only now that Track B has been evaluated, per the task's own sequencing instruction. "Authoritative source" below means *what would make this stage's output trustworthy*, not what currently produces it (nothing currently does, per the companion repository audit).

| Stage | Input | Authoritative source | Output | Persistence requirement | Privacy requirement | Owner |
|---|---|---|---|---|---|---|
| 1. Subscription payment | Payer's payment method | Payment gateway | Eligibility record | Payment-gateway-side; out of this system's design scope per research doc §6 item 6 | Payment-layer privacy explicitly out of scope / weakest link (source-decided limitation) | Finance (gateway integration) |
| 2. Revenue recognition | Payment event | **Undecided (Track A.A)** | Recognized-revenue figure over time | Must reconcile with Stage 1's gateway records | N/A directly, but timing choice affects Stage 3's funding integrity | Finance |
| 3. Eligible reward pool | Recognized revenue, α=0.50 (source-proposed), fee treatment (Track A.G) | **Undecided base (Track A.D)** | Pool size per epoch | Must be reconstructable/auditable | No direct privacy exposure — aggregate figure only | Finance + Governance |
| 4. Ticket issuance | Blind-signed voucher, redemption request | Threshold blind-BLS issuance federation (SOURCE-DECIDED architecture, undecided t/n — Track E.6) | Anonymous voucher | Federation-side signing state only; no linkage to payer retained | Blinding is information-theoretic — payer unlinkable by construction | Issuance federation operators |
| 5. Ticket redemption | Voucher + nullifier + fresh `pk_session` + guard-set choice, over the mixnet | Redemption committee threshold CAS (SOURCE-DECIDED, matrix G/P) | Threshold-signed ticket | Nullifier registry (committee-side; persistence/replication design **undecided**, Track F items) | Committee sees nullifier + session key + 16-guard set — never an IP, never which Guard | Redemption committee operators |
| 6. **Authoritative service proof** | Guard-served session against a valid ticket | **Undecided (Track B — new design, not yet approved)** | Client-signed transcript, per-epoch aggregate, Merkle root | Aggregate + root must persist per-epoch; raw transcripts explicitly must **not** be retained beyond aggregation | Aggregation-not-individual-submission is the core privacy requirement (Track B item 5/10) | Undefined — no owning component named anywhere in source |
| 7. Guard reward accrual | Verified service-proof aggregate per Guard per epoch | Stage 6's output, once it exists | Accrued-but-unsettled reward balance per Guard | **No store, no schema, no owner specified anywhere in source** (matrix, verbatim) | Must not reconstruct individual sessions from aggregate accrual records | Undefined |
| 8. Epoch close | Accrual state at boundary | **Undecided (Track A.E touches cadence; no finalization rule anywhere)** | Finalized, immutable per-epoch accrual snapshot | Must be durable and support dispute/finalization window (undefined) | N/A beyond Stage 7's requirement | Undefined |
| 9. Settlement | Finalized accrual + settlement asset decision (Track A.C) | **Undecided** | Transfer instruction/batch | Depends entirely on asset choice (custody requirements differ completely between fiat and token) | Must not join payer identity to Guard payout in a single record | Finance (once C, L decided) |
| 10. Payout | Settlement instruction | **Undecided (no authorization path exists — matrix, verbatim)** | Actual transfer to Guard operator | Audit trail requirement undefined (matrix item U is PD, not D) | Must not create a Guard-earnings-to-session-history joinable record | Finance + Governance |

**This table cannot be implemented as written** — six of its ten rows have an "Undecided" authoritative source, and stage 6 (the pivot every later stage depends on) is itself a new, partially-gapped design rather than an approved one. This is a direct restatement of the ADR's own §3 diagram, not a new finding.

---

## Track D — Anti-Sybil reward model

### 1. What is the immutable invariant?
`payout_per_ticket < marginal_subscription_revenue_per_ticket`, and it **must hold under every parameter combination, not on average** — quoted directly from the ADR's §5 Frozen list. This specific phrasing (structural, not statistical) is itself source-decided in substance (research doc §4 "Step 9": *"Keep payout-per-ticket strictly below marginal subscription revenue per ticket and the attack loses money at every scale"*), though its formal "Frozen" change-control status still awaits the protocol-architecture sign-off.

### 2. What is the reward formula shape?
**DERIVED PROPOSAL, not source-document material.** The source states only the invariant (above) and explicitly supplies no formula: *"No formula. The invariant must be structural, not a target — a multiplicative role or diversity premium above 2× inverts the sign."* The shape recorded as a derived proposal (matrix item H): **quality factors as discounts in [0,1]; role weights partition attributable revenue rather than scale it.** This shape is specifically designed so that no combination of multipliers can push total payout above 100% of attributable revenue — a *partition* cannot exceed its whole, whereas a *multiplicative bonus stack* (the current `economics.rs` model — role multipliers up to 1.8×, applied multiplicatively on top of a sublinear score) structurally can. This is a direct, material break from the currently-existing (but unwired) `economics.rs` formula, which the companion repository audit already identified as targeting a superseded model.

### 3. What inputs are allowed?
Per the pipeline: verified ticket-redemption counts per Guard per epoch (via whatever Stage 6 mechanism is eventually adopted), and role/diversity **discount** factors in [0,1] applied to a partition of the pool, not to a multiplicative bonus.

### 4. What inputs are forbidden?
- Capacity/bandwidth measurement as the payment basis — explicitly superseded (ADR §4.1): payment basis moves to tickets; capacity becomes an admission signal only, never a reward input.
- Client-reported reputation or handshake-failure signal, in any form — explicitly, by name: *"Client-reported reputation feeding rewards — MUST BE SEVERED — Off-path RST injection would let an adversary drive honest relays out of revenue"* (ADR §4.1). Matrix item I repeats this as a hard requirement on whatever replaces the current mechanism.
- The current, literal 35% reputation weight as implemented — flagged explicitly for replacement, not adjustment (ADR §4.1, matrix item I).

### 5. Can reputation influence rewards?
**Not under the current, unreplaced mechanism — and not at all until matrix item I is resolved.** The source requires that *if* reputation influences rewards, it must be through *"a fully specified deterministic function of measurable inputs"* (quoted) that the source itself does not supply. Until that function is specified and adopted, the honest answer is: reputation-influenced rewards are **not currently authorized by any decided source material** — the existing 35% weight is flagged for replacement, and no replacement exists yet.

### 6. If yes, exactly how?
**Cannot be answered.** This is precisely matrix item I's open gap — "the function" is named as the missing artifact, and neither the ADR nor the research document supplies it. Stating one here would be inventing policy; this brief does not do that.

### 7. How is client-reported reputation prevented from affecting payout?
Two distinct answers, which must not be conflated:
- **Today, in this repository** (per the companion gap audit): prevented only as an *accident* of the connecting code path (`accounting.rs::refresh_contribution`) never being wired to any live caller — not by a deliberate architectural guarantee. The hook remains present and trivially wireable.
- **Going forward, as PAY-001 requires:** by an explicit architectural constraint that the reward formula's only measurable inputs originate from the ticket/service-proof pipeline (Stage 4–6 of Track C), which is by construction anonymous and never carries a client's locally-observed, self-reported opinion of a relay's behavior. Formalizing this as an enforced constraint — rather than an accidental absence — is itself one of the governance decisions this brief surfaces (see §11, question on item I).

---

## Track E — Access path

Run in parallel with Tracks A–D per the task's instruction; these do not depend on finance resolution.

| # | Item | Source value | Derived alternative | Security implication | Decision required? |
|---|---|---|---|---|---|
| 1 | Per-voucher ephemeral X25519 vs. secure splitting | Architecture A: per-voucher ephemeral X25519 key, public half committed inside the blinded message (B-3) | Architecture B lists **secure splitting** (BBS#) as an "addition over A" — SE holds a key share, emits only a PoP, privacy survives a subverted secure element | Two different mechanisms with different audit requirements (secure splitting is separately research/audit-gated, §2.3). The ADR's own reading defaults to A's ephemeral keys ("B with A's primitives"), but states this **"requires explicit confirmation."** | **Yes — explicitly unresolved by the ADR itself.** |
| 2 | Guard-set size | Source §3/§4: **16 guards** | Derived work: 256 overlapping sets of ~156 — 16 is argued too small, makes `guard_set_id` a strong fingerprint, constrains the anti-double-use gossip mesh | Anonymity-set fragmentation / fingerprinting risk if 16 is kept as-is | **Yes.** "Not resolved here. The source figure governs until a decision is recorded." |
| 3 | Ticket contents — `tier` field | Source §3 sketch: `TICKET{pk_session, guard_set, expiry=+10min, tier}` | Derived proposal: express tier as **ticket quantity**, never as a ticket attribute | `tier` **is a linkability field** — partitions the anonymity set at the point of use, directly contradicting the source document's own §1 item 4 | **Yes — a defect, not a preference. Must close before any ticket format is frozen.** |
| 4 | Ticket expiry representation | Source: `expiry = +10min` (relative timestamp) | Derived proposal: **epoch-aligned absolute expiry**, so all live tickets carry an identical value | Relative expiry **reveals redemption time** | **Yes — same defect class as item 3, must close before freeze.** |
| 5 | Ticket version | Meta-rule only (ADR §5 Versioned list): "exactly one active version network-wide" | None proposed | Without a single-active-version rule, ambiguous parsing / downgrade risk at rollout | **Yes** — the actual versioning/negotiation scheme is not addressed beyond the meta-rule; this is a real gap, not just a number to fill in. |
| 6 | Threshold parameters (`t`, `n`) | Structural requirement only — t-of-n for both issuance federation and redemption committee | None — no concrete numbers proposed anywhere in source | "Governs the entire security argument" (matrix, verbatim) | **Yes** (matrix item X, POL). |
| 7 | Committee membership model | Committee exists as a distinct trust domain; operator independence named as *"the assumption most likely to be false in practice"* (source §6 limit 5) | None proposed | Security argument rests on an organizational property, not a mathematical one | **Yes** (matrix item W, POL). |
| 8 | Committee rotation | Key transparency, Guard-gossiped roots, consistency proofs, single-active-key rule (source §7 item 5) is source-stated for the *transparency layer*; rotation *cadence* and *share-refresh procedure* are not | Rotating **without fragmenting the anonymity set** requires issuer-hiding presentation — explicitly classified **research-only**, security models under active revision as of 2026 | Rotation without issuer-hiding fragments the anonymity set at every rotation event | **Cadence: GOVERNANCE DECISION REQUIRED. Safe rotation mechanism: CRYPTOGRAPHIC RESEARCH REQUIRED — cannot be resolved by a governance vote alone.** |

---

## Track F — External dependencies

| Dependency | Owner | Prerequisite | Blocks prototype? | Blocks production? |
|---|---|---|---|---|
| 1. Finance/accounting sign-off | Finance function | Track A + Track C resolution | **No** — prototyping B-1–B-8 behind a feature flag with no real revenue is explicitly authorized without this | **Yes** — one of five required sign-offs (ADR §10) |
| 2. Legal/compliance sign-off | Legal | Payment rails, refunds (Track A.B), chargebacks, jurisdiction, Track A.H | **No** | **Yes** — required sign-off |
| 3. Cryptographic review (external) | External cryptographers | P-1 (nullifier CAS / cross-shard replay), P-2 (threshold signing DKG/share-refresh) | **No** — §2.2 explicitly authorizes P-1/P-2 for prototype pending audit | **Yes** — "never implement without external audit" (source §7, verbatim) |
| 4. Threshold DKG / share-refresh review | External cryptographers | Subset of #3 (P-2) | No | Yes — "the documented failure points" (source §7) |
| 5. Cross-shard replay review | External cryptographers / consensus specialists | Subset of #3 (P-1) | **See note below — genuine tension in the ADR itself, flagged rather than resolved.** | Yes |
| 6. Issuance federation recruitment | Governance / Operations | A federation-membership decision (structurally analogous to matrix item W, but **the matrix has no separate lettered item for federation membership the way it has W for committee membership — a gap in the matrix itself, worth noting to whoever owns it next**) | Partially — a prototype can use test/simulated federation members (this repository's own dev-consensus-fixture pattern, used elsewhere in this engagement for a structurally similar problem, is a precedent for that) | Yes — real, vetted, independent operators required |
| 7. Redemption committee recruitment | Governance / Operations | Matrix item W | Partially — same reasoning as #6 | Yes |
| 8. Operator-independence requirements | Governance | Recruitment processes (#6, #7) *plus* an enforcement/verification mechanism to confirm independence — **not specified anywhere in source; a genuine gap** | No | **Yes — explicitly named as the assumption most likely to fail in practice (source §6 limit 5)** |

**Note on #5 — a tension inside the ADR that this brief flags rather than resolves:** §2.2 lists threshold CAS on nullifiers (P-1) as *"Authorized for prototype only — production blocked pending external audit,"* with cross-shard replay review as its gate. But §9's blocker list states *"implementation must not begin until these are closed"* and includes *"Cross-shard replay is unresolved for the nullifier layer... named as a hazard in the source document, not addressed"* as blocker #4 — worded as blocking **implementation**, not just production. Whether "implementation" there means the full accounting/settlement path (consistent with §9's surrounding context, which is specifically about the accounting path's blockers) or extends to prototype-level nullifier-CAS work (which §2.2 separately authorizes) is not made unambiguous by the ADR's own text. This brief does not resolve that ambiguity — it is exactly the kind of thing that should go back to whoever owns the ADR for clarification, not be silently decided here.

---

## Track G — Final implementation gate

| Area | Status | Blocks Prototype? | Blocks Production? |
|---|---|---|---|
| Revenue recognition | ARCHITECTURE ABSENT (POL) | No | Yes |
| Refunds | Unaddressed (POL) | No | Yes |
| Settlement asset | Undecided (POL) | No | Yes |
| Service proof | New design, not approved, has internal gaps (Track B) | **Partial** — blocks reward/accounting prototyping only, not access-path-only prototyping | **Yes — the primary named blocker** |
| Accounting event | Depends entirely on service proof | **Partial** — same as above | **Yes** |
| Ledger persistence (R) | No network-wide design exists (POL); a local-only ledger exists in this repository but does not satisfy R | No | Yes |
| Replication (S) | No solution named; constrained on both sides (no central DB, no bespoke consensus) with none proposed (POL) | No | Yes |
| Recovery (T) | Unaddressed at the network level (POL) | No | Yes |
| Reward formula (H) | Principle stated, no formula (PD) | No | Yes |
| Anti-Sybil | Invariant is source-stated but **"NOT VERIFIED"** — no formula enforces it structurally yet (ADR §6) | No | Yes |
| Ticket format | Two open linkability defects (`tier`, relative expiry) — must close before any freeze | **Yes — explicitly, before any ticket format is frozen** | Yes |
| Guard set | Size contradiction unresolved (16 vs. 256); source figure governs as interim default | No (default exists) | Yes, if 16 is confirmed inadequate — unresolved |
| Thresholds (X) | No `t`/`n` proposed anywhere (POL) | Partial — placeholder/test values usable for prototype, precedented elsewhere in this repository | Yes |
| Committee membership (W) | No model defined beyond "distinct trust domain" (POL) | Partial — simulated committee usable for prototype | Yes |
| External crypto review | Required before production for P-1/P-2 (source §7, verbatim: "never without external audit") | No (§2.2 explicitly authorizes prototype pending audit) | Yes |

---

## 9. Decision sequencing

Reproduced from the matrix, unmodified, because re-deriving it risks silently changing it:

```
  B  revenue recognition
  L  settlement asset
        └──▶ R  accounting persistence
             S  replication/consensus
             T  restart/recovery
                  └──▶ [stage 6 attribution mechanism]
                           └──▶ H  reward formula
                                I  reputation function
                                     └──▶ J, K, M  payout mechanics

  X  thresholds ──▶ W  committee membership ──▶ Y  key rotation cadence
  F  ticket byte cap ──▶ H  (cost per ticket must be bounded for the payout cap to be fair)
  N  refunds ── independent, but blocks any revenue-bearing launch
```

The matrix's own instruction: **"Start with B and L. They are pure policy, they require no protocol work, and every ledger decision depends on them."** Track E (access path) runs in parallel and is not blocked by any of the above, per this task's own framing — its blockers (item 2/3/4 in Track E, the ticket-format defects) are independent design-freeze gates, not finance-sequenced ones.

---

## 10. Final implementation gate — status

**PAYMENTS ARCHITECTURALLY BLOCKED.**

Not "ready except specific governance decisions," because several of the open items are not decisions waiting for a vote — they are missing designs. The ADR's own words on the accounting path apply directly: *"Not missing parameters; missing a design."* Track B's service-proof evaluation reinforces this: even the one candidate proposal that exists has internal, unaddressed gaps (duplicate-service prevention, cross-checking against redemption truth) that a governance vote to "adopt this proposal" would not by itself resolve. Fourteen of twenty-six lettered matrix items have no source position at all (POL), and the three fully source-decided items (G, P, V) do not touch money.

What genuinely *can* proceed now, unblocked by any of the above (restating ADR §9 verbatim): freezing the §5 Frozen list; prototyping B-1 through B-8 behind a feature flag with no real revenue attached; the repository audit already performed; drafting governance proposals for the matrix items. None of that constitutes "ready for implementation" of the payments system as a whole.

---

## 11. Exact questions leadership / finance / governance must answer

Stated as direct questions, not recommendations — each is traceable to a specific track above:

**Finance / Legal (Track A, F.1–F.2):**
1. Is revenue recognized on receipt, ratably, or on ticket redemption? (Track A.A)
2. What is the refund/chargeback policy, given credentials cannot be revoked once issued? (Track A.B)
3. Is the settlement asset fiat, token, or hybrid? (Track A.C)
4. Is the 50% relay-pool split (α = 0.50) computed on gross or net revenue, and net of exactly which deductions? (Track A.D)
5. What is the settlement cadence and epoch-close/dispute-window design? (Track A.E)
6. What is the minimum payout threshold and dust/carry-over policy? (Track A.F)
7. Who bears gateway/network fees, and are they deducted before or after the α split? (Track A.G)
8. What is the tax/payment-processor compliance treatment for relay payouts — currently addressed nowhere? (Track A.H)
9. What happens to the pool share of an unredeemed voucher? (Track A.I)

**Protocol Architecture / Governance (Tracks B–E):**
10. Is the client-signed-Noise-transcript service-proof proposal adopted as the basis for stage 6, given it still has open gaps (duplicate-service prevention, no specified cross-check against committee redemption counts)? If adopted, who closes those two gaps before it is frozen? (Track B)
11. Is the reward-formula shape (quality factors as bounded [0,1] discounts partitioning the pool, never multiplicative bonuses) adopted, and who supplies the actual "fully specified deterministic function" the source explicitly withholds for reputation (matrix item I)? (Track D)
12. Device binding: per-voucher ephemeral X25519 (Architecture A) or secure splitting (Architecture B addition)? The ADR's own default reading requires explicit confirmation. (Track E.1)
13. Is the 16-guard set retained, or replaced with the derived ~256-sets-of-156 proposal? (Track E.2)
14. Are the `tier`-in-ticket and relative-expiry linkability defects closed before any ticket format is frozen, and by what replacement mechanisms (ticket-quantity-as-tier; epoch-aligned absolute expiry)? (Track E.3–4)
15. What are `t` and `n` for the issuance federation and the redemption committee, respectively? (Track E.6)
16. What is the committee/federation membership, selection, term, and rotation model, and how is operator independence between them enforced (not merely assumed)? (Track E.7–8, Track F.8)

**Cryptography / External Review (Track F.3–5):**
17. Does "implementation must not begin" (ADR §9 blocker #4) apply to prototype-level nullifier-CAS work, or only to the accounting/settlement path — this brief found the ADR's own text ambiguous on this point and did not resolve it.
18. Who commissions and schedules the required external reviews for threshold signing (DKG/share-refresh) and cross-shard replay, and what is the go/no-go gate each review produces?

---

*End of brief. No source code, ADR, or decision matrix was modified. No commit or push was performed as part of this task.*
