# Service Proof + Settlement Architecture Decision Brief (PAY-001)

**Scope:** Read-only governance/architecture analysis. No source code, ADR, or matrix was modified. Nothing was committed or pushed. No policy is invented — every claim is labeled **SOURCE-SUPPORTED**, **DERIVED PROPOSAL**, **POLICY REQUIRED**, or **LEGAL/FINANCE REQUIRED**, using the same crosswalk established in `PAYMENTS_GOVERNANCE_DECISION_BRIEF.md`.

This brief goes one level deeper than its two predecessor briefs on exactly the two items the ADR itself names as the hardest blockers: the authoritative service-proof mechanism (§9 blocker #1) and the settlement asset (§9 blocker #6, matrix item L). It builds directly on `PAYMENTS_REPOSITORY_IMPLEMENTATION_GAP_AUDIT.md`'s finding that no PAY-001 component exists in source, and on `PAYMENTS_REVENUE_AND_REFUND_DECISION_BRIEF.md`'s recommended revenue/reward-pool decoupling, which is assumed as context here, not re-derived.

---

## 1. Service-proof analysis (Track A)

Evaluated as a **proposal, not an approved design** — the client-signed Noise handshake transcript → `pk_session`↔Guard binding → per-epoch aggregation → Merkle root → random spot audit, as recorded in the ADR §3.1 and the matrix's stage-6 detail.

| # | Question | Answer |
|---|---|---|
| 1 | What exact event constitutes service? | **Not fully specified.** The natural reading, given B-4/B-8 (Guard verifies a ticket via one pairing; Noise_IK proof-of-possession; 1-hour session lease), is: completion of a Noise_IK handshake between client and Guard using the ticket's `pk_session` as client static key. Whether "service" requires the full 1-hour lease to be honored, or only handshake completion, is undefined. |
| 2 | What exact artifact is created? | A client-signed transcript object binding `pk_session` to the Guard's identity. Exact wire format is not specified anywhere in the reviewed material. |
| 3 | Who produces it? | The client. |
| 4 | Who signs it? | The client — the same actor as #3, worth stating explicitly since this is *not* a produce/verify split the way tickets are (client produces, committee verifies); here the client is both producer and signer. |
| 5 | What identity is bound? | `pk_session` (fresh, ticket-scoped) to the Guard's identity — but *which* Guard key (the same long-term identity that receives ticket verification, or a separate reporting key) is not specified. |
| 6 | What data is retained? | Per-epoch aggregate counts plus a Merkle root — explicitly **not** individual transcripts (matrix stage-6 detail, quoted in the companion audit). |
| 7 | What data is deliberately NOT retained? | Individual client-signed transcripts, post-aggregation — stated reason: *"Submitting individual tickets rather than aggregates would let the payout collector and the committee jointly collapse a guard-set to a specific Guard."* Also structurally absent: any linkage to the original payer/subscription. |
| 8 | How is duplicate service prevented? | **Not addressed anywhere.** Two distinct failure modes hide under this one question, and the proposal distinguishes neither: (a) a Guard submitting the *same* real transcript into two different epochs to inflate its own count, and (b) an attacker resubmitting *someone else's* transcript (covered under #9). Neither has a stated defense. |
| 9 | How is replay prevented? | Also not directly addressed. `pk_session` freshness means a given transcript can only ever attest to one specific session, but nothing described stops the *same* legitimate transcript being resubmitted into a *later* epoch's aggregate — this overlaps substantially with #8(a), and the proposal's own text does not distinguish "duplicate" from "replay" as separately-defended threats. An epoch-binding field inside the signed transcript (the same pattern `proof_of_relay.rs`'s `BilateralReceipt` already uses for its own, unrelated bilateral-receipt digest, per the companion repository audit) is the natural fix — **not stated as part of this derived proposal.** |
| 10 | How is fake service prevented? | Requiring the transcript be **client-signed** (not Guard-self-attested) is a genuine strength: a Guard alone cannot fabricate one, which directly avoids the self-reporting weakness the repository audit already found live in the existing (unrelated, superseded) `accounting.rs` byte-counter model. What is *not* defended against: a **colluding client+Guard pair** jointly fabricating a transcript for service that never happened — an economic collusion attack, not a cryptographic forgery, and nothing in the proposal addresses it. |
| 11 | How is service reconciled with actual ticket redemption? | **Not specified anywhere — this is the single largest gap in the proposal.** Whether the aggregate per-Guard service count is ever cross-checked against the committee's own redeemed-ticket count for that guard-set is never addressed. Without this, neither a colluding pair (#10) nor an inflated self-submission has any upper bound to be caught against. |
| 12 | How does the system detect a Guard claiming tickets it did not serve? | Two theoretically available mechanisms, **neither concretely connected to this proposal**: (a) the DA random spot-audit of Merkle leaves — probabilistic, and requires the DA to be able to verify a spot-checked transcript's client signature and Noise-transcript validity, a capability assumed but not procedurally described; (b) reconciliation against redemption counts (#11), which does not exist. Absent either being fully specified, detection capability here is **aspirational, not designed.** |
| 13 | How are disputes handled? | **Not addressed anywhere in any document reviewed.** No appeal path, no arbitration process, no defined consequence for a failed spot-audit. The source *does* define a consequence ("slash") for a separate, already-decided mechanism — covert DA probing with invalid/expired tickets — but nothing states whether that consequence extends to a failed *service-proof* audit, a different mechanism entirely. Matrix item O (fraud/slashing, PD) confirms this directly: *"Bond size, slash magnitude, appeal path, probe frequency, false-positive tolerance"* are all named as missing. |
| 14 | How does the proof preserve payer/session unlinkability? | `pk_session` is fresh and unlinkable to the payer by construction of the upstream blind-issuance chain; aggregation-not-individual-submission (#7) specifically exists to prevent the payout collector and committee jointly de-anonymizing a guard-set to a specific Guard by correlating individual claims. |
| 15 | Can the proof be aggregated without allowing a payment↔usage join? | **Yes, structurally, for the proof artifact itself** — as described, it never carries a payment-identifying field; only `pk_session` and Guard identity. The real risk does not live in the proof mechanism but in whatever **ledger** consumes it (Track D/E, below) — if the reconciliation step in #11 is ever implemented by joining on something more specific than an aggregate count, the join risk reappears one layer downstream, in the accounting system, not in the proof itself. This distinction — proof-safe vs. system-safe — is why Tracks D–F below matter as much as this proposal's own content. |

**Overall classification: NEW DESIGN REQUIRING DECISION**, restated from the prior brief but now with a specific, itemized gap list rather than a general statement: exact triggering event (#1), duplicate/replay defense with epoch-binding (#8–9), redemption reconciliation (#11), collusion resistance (#10), and dispute/appeal process (#13) are all unaddressed. Adopting this proposal as-is, even with full governance sign-off, would still leave an incomplete design — a "yes, adopt it" decision does not by itself close these five gaps.

---

## 2. Redemption reconciliation (Track B)

The structural tension: the committee knows a ticket was redeemed and which 16-Guard set it was redeemed against, but *by design* never learns which specific Guard served it (B-4 — the entire point of the guard-set abstraction). Any reconciliation mechanism that lets an accounting authority determine "Guard X served ticket Y" specifically, by combining committee-side and Guard-side information, risks re-concentrating exactly the information the guard-set abstraction exists to diffuse — unless the reconciliation only ever produces **aggregate** counts.

**A structural clarification, not itself a source claim:** the five candidates the task lists do not decompose into five mutually-exclusive alternatives. They split into two different questions:

- **An attestation layer** — who/how the underlying truth ("this session happened") gets attested. Client-signed transcript, threshold-signed receipt, and blind attestation are genuine alternatives to each other here.
- **An aggregation/transport layer** — how attested events are grouped and released without exposing individual events. Merkle commitment and epoch aggregate are not alternatives to the attestation layer or to each other — they are complementary techniques that can sit on top of *any* of the three attestation choices.

Evaluating the attestation-layer choices on their own terms, without selecting the easiest:

| Mechanism | How it could work | Strength | Weakness |
|---|---|---|---|
| **Client-signed transcript** (existing derived proposal) | Client signs a transcript binding `pk_session` to Guard identity at session end | No new trust domain; reuses a primitive (Noise handshake signing) already native to session establishment; client-signing alone defeats unilateral Guard fabrication (§1, Q10) | As §1 shows in detail: no reconciliation against redemption truth, no duplicate/replay defense, no collusion resistance, no dispute process |
| **Threshold-signed service receipt** | Members of the ad-hoc, per-ticket 16-Guard set collectively attest service via a threshold signature, without any single member learning the full picture | Strongest anti-collusion property of the three — a single colluding Guard (or Guard+client pair) cannot alone produce a valid receipt; could plausibly piggyback on the intra-guard-set gossip channel the matrix's item Q *already* proposes for a different purpose (closing double-use concurrency) — a genuine synergy, though **not stated anywhere as intended for service-proof purposes; this observation is a DERIVED PROPOSAL of this brief** | Requires real-time coordination among an ad-hoc set of 15 other Guards who may not be online or reachable — if this coordination must happen *at connect time*, it directly reintroduces the synchronous, network-call-requiring dependency that B-4 (*"zero state, zero network calls at connect"*) was specifically designed to eliminate. This is a genuine, source-relevant conflict: naively applying threshold signing here risks undoing the architecture's own core structural win, unless coordination happens asynchronously, after the session, not at connect time — itself an undesigned mechanism. |
| **Blind attestation** | A Guard obtains a blinded token for having served a session (analogous to the blind-issuance pattern already used at Stage 4), later reveals it in aggregate form for payout, with no single verification step linking a specific session to a specific claim in raw, joinable form | Architecturally elegant and consistent with a primitive family the ADR has already accepted for issuance (B-2); avoids collusion detection weaknesses of client-signing alone (a blinding issuer, not the client, controls token validity) | Requires a **new issuer/verifier role for service-attestations** — who blindly signs them? The committee, taking on a second function beyond ticket redemption? A wholly new sixth trust domain? Nothing in any source document specifies this, and introducing a new trust domain not among the ADR's own five is itself a decision the ADR's architecture-authorization framework (§2) would need to separately evaluate, not something this brief can resolve by naming the primitive. |

**Merkle commitment and epoch aggregate**, evaluated as the aggregation layer rather than as standalone alternatives: both are viable and *already partly specified* (the existing derived proposal already uses both) for grouping whichever attestation layer is chosen above. Neither, alone, establishes truthfulness of the underlying leaves — a Merkle root proves *set-membership/aggregate-integrity*, not *honesty of the individual claims committed into it*. Treating either as a standalone "mechanism that safely provides reconciliation," independent of an attestation-layer choice, would be a category error.

**Conclusion — no mechanism chosen; a structural finding, not a recommendation:** none of the three attestation-layer candidates is "safe" in an unqualified sense without further specification. Client-signed transcript is the simplest and requires no new trust domain, but is the weakest on collusion/reconciliation (§1). Threshold-signed receipt is the strongest on collusion resistance but risks violating the architecture's own connect-time-statelessness requirement unless done asynchronously. Blind attestation is elegant but requires inventing a sixth trust domain the ADR has not evaluated. **This is exactly the kind of trade-off a governance decision must make explicitly — this brief does not pick one, per the task's own instruction not to choose the easiest.**

---

## 3. Settlement-asset comparison (Track C)

Evaluated across all eleven requested dimensions. **A cross-cutting note before the table:** chargeback exposure is, structurally, mostly a property of the *incoming payment method* (already covered in `PAYMENTS_REVENUE_AND_REFUND_DECISION_BRIEF.md`), not primarily the *settlement asset* — the two only couple if the same rail serves both directions. This distinction is carried through the table below rather than conflating the two questions.

### A. Fiat

| Dimension | Finding |
|---|---|
| Privacy | Does not add new payer/client anonymity risk beyond what the payment domain already carries (Trust Domain 1 already knows payer identity, by design). The real question is *Guard-operator* privacy — fiat payout requires knowing the Guard operator's real-world banking identity, a fact the payout system already needs regardless of asset choice; not itself an anonymity-set risk to clients. |
| Custody | No crypto-custody risk; standard, well-understood banking/payment-processor custody — but the platform becomes a payment intermediary, likely requiring money-transmitter-type licensing in relevant jurisdictions. **LEGAL/FINANCE REQUIRED.** |
| Volatility | None (subject to ordinary currency risk if multi-currency). |
| Accounting complexity | Lowest of the five — mature, standard practice. |
| Fees | Card/bank fees on the incoming side (already exist regardless of settlement asset); wire/ACH/international-transfer fees on the Guard-payout side, which can be significant for small, frequent, cross-border payouts. |
| Payout latency | Slow relative to crypto rails — ACH/wire settlement typically spans days, worse cross-border. |
| Chargeback exposure | High on the *payment* side (already the subject of the revenue/refund brief) — not primarily a settlement-asset property. |
| Legal/compliance implications | Money-transmitter licensing, KYC/AML for payouts, cross-border payment regulation, potential need for local banking partnerships per jurisdiction. **LEGAL/FINANCE REQUIRED**, substantial. |
| Operator accessibility | Requires operators to hold bank accounts capable of receiving international transfers — potentially excludes operators in regions with limited banking access or where Zero Protocol cannot legally maintain a payment relationship, in tension with the network's own goal of broad, censorship-resistant operator participation. |
| International payout issues | Significant — currency conversion, correspondent-banking fees, varying per-country KYC requirements, potential outright inability to pay in some jurisdictions. |
| Dependency on external providers | Banking partners and payment processors, likely different per region — high dependency surface. |

**Classification: entirely LEGAL/FINANCE REQUIRED and POLICY REQUIRED — fiat as a *settlement* asset is not discussed anywhere in the source material** (the research document's only payment-rail content concerns *incoming* micro-payments in the separate ADR 0018 TypeScript-SDK context, not Guard settlement).

### B. Stablecoin

| Dimension | Finding |
|---|---|
| Privacy | Depends on the specific chain — most major stablecoins run on transparent, public ledgers where transfers are permanently linkable (the research doc's own general statement, §6 item 6: *"On-chain payments are permanently linkable"*). A Guard's payout address, once used and (typically necessarily, to cash out) linked to a KYC'd exchange, becomes a durable deanonymization vector **for the operator**, not the client — a distinct concern from the client-privacy guarantees the rest of the architecture protects, worth being precise about. |
| Custody | Requires the platform (or a partner) to hold/manage reserves and bear smart-contract/chain/bridge risk — a materially different profile from fiat custody. |
| Volatility | Low by design, not zero — de-pegging and issuer-solvency/redeemability risk are real, non-hypothetical categories for any stablecoin, without asserting any specific historical incident here. |
| Accounting complexity | High — few jurisdictions have fully mature token-denominated revenue/payout accounting standards; requires specialized crypto-accounting practice even for a "stable" instrument. |
| Fees | On-chain transaction fees, variable by chain/congestion; generally lower than international wire fees for cross-border payout — a genuine advantage. |
| Payout latency | Fast — typically minutes. |
| Chargeback exposure | None on the settlement leg — blockchain transfers are generally irreversible by design. |
| Legal/compliance implications | Significant and actively evolving — securities/money-transmitter classification of stablecoins varies by jurisdiction and is unsettled even for regulators; potential travel-rule/AML obligations above certain thresholds. **LEGAL/FINANCE REQUIRED**, and notably not resolvable by internal policy decision alone. |
| Operator accessibility | Mixed, not uniformly better or worse than fiat — easier in regions with limited banking but accessible crypto infrastructure; harder where crypto access is restricted or banned. |
| International payout issues | Generally simpler than fiat cross-border wires (no correspondent-banking chain), subject to each jurisdiction's own crypto legality. |
| Dependency on external providers | Blockchain infrastructure/RPC providers, and — worth flagging specifically — many major stablecoin issuers retain a technical **freeze/blacklist** capability over specific addresses. Accepting this introduces a third party with the practical ability to freeze a Guard's payout, a real centralization/censorship-resistance tension for a network whose stated purpose includes resisting exactly that kind of control. |

**Classification: entirely unaddressed by any source document reviewed — LEGAL/FINANCE REQUIRED and POLICY REQUIRED throughout.**

### C. Native token

| Dimension | Finding |
|---|---|
| Privacy | Depends entirely on a token design that does not exist — issuing a new native token means Zero Protocol becomes the issuer/monetary-policy-setter of that token, a large scope expansion with **no basis anywhere in the reviewed source material** (the research document and ADR discuss payment/credential architecture, not tokenomics). |
| Custody | Platform manages its own treasury plus issuance mechanics (minting/burning, initial distribution) — none of which is specified anywhere. |
| Volatility | High, almost by definition for a new, thin-liquidity token — and this is a **substantive, source-grounded objection, not just a generic risk note**: the anti-Sybil invariant must hold *"under every parameter combination, not on average"* (ADR §5 Frozen list); if the token's dollar-equivalent value swings independently of the subscription revenue backing it, that invariant is directly threatened unless payouts are computed in and dynamically converted from a stable unit at settlement time — which reintroduces most of stablecoin's complexity, undermining the case for a *separate* token over simply using an existing one. |
| Accounting complexity | Highest of the five — new-asset accounting, treasury management, and open securities-classification questions. |
| Fees | Depends on the token's chain; compounded by low-liquidity/thin-market risk for a brand-new asset. |
| Payout latency | Similar to stablecoin if built on comparable infrastructure. |
| Chargeback exposure | None, same reasoning as stablecoin. |
| Legal/compliance implications | **The most severe of the five.** Creating and distributing a new token as compensation for network participation risks triggering securities-law analysis in a way fiat or an established stablecoin would not. This brief does not draw that legal conclusion — it flags the risk *category* as requiring dedicated, specialized securities-law review before this option could even be seriously scoped, not standard payments/AML review alone. |
| Operator accessibility | Same considerations as stablecoin, worsened by a new, illiquid asset likely not easily convertible to local currency, especially early in the network's life. |
| International payout issues | Same as stablecoin, compounded by liquidity/convertibility problems for a new asset. |
| Dependency on external providers | Trades reliance on an external stablecoin issuer for reliance on market-makers/liquidity providers to make the new token usable — not a reduction in dependency, a substitution of one dependency for another. |

**Classification: entirely LEGAL/FINANCE REQUIRED (securities risk especially) and POLICY REQUIRED — the least source-grounded of the five options, and likely requiring its own dedicated governance process before serious evaluation, well beyond this brief's scope.**

### D. Lightning

| Dimension | Finding |
|---|---|
| Privacy | Better than on-chain stablecoin/token for not creating a permanent public per-transaction record — but the research document itself names a specific, **source-supported** limitation: *"Lightning leaks to routing nodes"* (§6 item 6, quoted directly) — routing-node operators can observe amount/timing/graph-position information even off-chain. |
| Custody | Requires running or depending on Lightning nodes with sufficient channel liquidity — a more operationally involved custody model than fiat or a plain stablecoin wallet. |
| Volatility | Inherits Bitcoin's price volatility unless amounts are immediately converted to/from a stable reference — same anti-Sybil-invariant tension flagged for native token, though perhaps more manageable given Bitcoin's deeper liquidity. |
| Accounting complexity | High, similar to stablecoin, plus Lightning-specific operational complexity (channel state, force-closes) with no clean mapping onto standard financial-reporting concepts. |
| Fees | Very low per-transaction on the Lightning leg itself; on-chain channel-open/close fees can be more significant, especially during congestion. |
| Payout latency | Very fast (near-instant) for the Lightning leg, assuming sufficient channel liquidity is already provisioned. |
| Chargeback exposure | None — irreversible, same as other crypto rails. |
| Legal/compliance implications | Similar general category to stablecoin, with less mature regulatory guidance specifically addressing Lightning as a category in many jurisdictions than for stablecoins. **LEGAL/FINANCE REQUIRED.** |
| Operator accessibility | Requires operators to run or access Lightning-capable wallets/nodes — a real technical barrier for less crypto-sophisticated operators. Worth noting precisely: the **only** concrete Lightning-related content in any source document reviewed is ADR 0018's use of it for *incoming AI-agent micropayments*, a different context (separate TypeScript SDK, separate use case) than Guard-payout settlement — extending it to this use case is source-*adjacent*, not source-*supported*. |
| International payout issues | Generally good — works globally without correspondent banking, matching stablecoin's profile. |
| Dependency on external providers | Potentially significant reliance on Lightning Service Providers for channel liquidity/routing, unless the platform runs its own node infrastructure at scale. |

**Classification: the routing-node-leak limitation is SOURCE-SUPPORTED (direct quote); everything about applying Lightning specifically to Guard-payout settlement is POLICY REQUIRED / LEGAL-FINANCE REQUIRED.**

### E. Hybrid

**A DERIVED PROPOSAL of this brief**, not a sixth independent technical option: use a fast, chargeback-free crypto rail (stablecoin or Lightning) for the **settlement/Guard-payout leg** specifically, while keeping the **incoming payment leg** flexible/multi-rail (fiat, card, crypto — whatever the subscriber prefers) — decoupling "how subscribers pay" from "how Guards are paid." This mirrors the same decoupling pattern the revenue/refund brief already recommended for *timing* (revenue recognition vs. reward-pool funding), applied here to *asset choice*. Its dimensional profile is not independently new — it inherits whichever specific rail is chosen for the settlement leg from options A–D above; its value is the decoupling itself, which offers genuine, non-trivial resilience (no single-rail dependency or failure point) and operator-choice flexibility (pay operators in strong-banking regions via fiat, operators in banking-poor/crypto-friendly regions via stablecoin) directly serving the network's stated goal of broad, geographically-diverse operator participation. Its cost is operational: multiple rails to maintain compliance for simultaneously.

---

## 4. Logical accounting architecture (Track D)

**Not an implementation schema** — logical stages only, each with the six requested properties.

| Stage | Authoritative input | Output | Immutable fields | Privacy-sensitive fields | Persistence | Replication | Recovery |
|---|---|---|---|---|---|---|---|
| **1. Payment** | Payer's instrument + amount | Payment-confirmed event, eligibility record | Payment ID, amount, timestamp, method (a refund/chargeback creates a new linked event, never mutates the original) | Payer identity — highest sensitivity, exclusively Trust Domain 1 | Yes — standard payment-gateway durability | Standard processor-grade, not a novel design question here | Standard financial-system practice, not novel here |
| **2. Revenue recognition** | Payment-confirmed event + chosen recognition model (companion brief, undecided) | Recognized-revenue ledger entries over time | Closed-period entries, once closed | **None beyond Stage 1's**, if the ratable/Hybrid model (companion brief's recommendation) is used — direct reinforcement of that brief's central finding | Yes — deferred-revenue schedule/balance | Standard Finance-system practice | Standard accounting backup/recovery |
| **3. Reward pool** | Recognized revenue (or redemption activity, under the Hybrid) + α/base decision (companion brief Track A.D, undecided) | Per-epoch pool size | Closed-epoch pool figure | None — a pure aggregate, if computed correctly | Yes | **Genuinely undecided (matrix R/S)** — independent verifiability of this figure needs a replication/consensus design that does not exist | Undecided (matrix T) |
| **4. Voucher/ticket (issuance)** | Blind-signed batch request (SOURCE-DECIDED architecture) | Anonymous voucher | Voucher's cryptographic content, fixed once issued | Structurally none — no payer identity travels with it | Client-side (per the repository audit's existing `TokenVault` pattern — architecturally superseded but structurally illustrative), not a server accounting question | N/A — client-local | Client-side vault recovery, an unaddressed UX question, not a ledger question |
| **5. Redemption** | Voucher + nullifier + fresh `pk_session` + guard-set, over mixnet (SOURCE-DECIDED, matrix G/P) | Threshold-signed ticket | Nullifier-spent record, once written (first-writer-wins CAS) | Committee sees nullifier + session key + guard-set — never an IP, never a specific Guard (SOURCE-DECIDED) | Must persist through the voucher/epoch's validity window at minimum | Undecided (matrix S), constrained (no central DB, no bespoke consensus) with no solution named | Undecided (matrix T) — explicitly named as blocking double-payout prevention across restart |
| **6. Service proof** | Completed Guard-client session (exact trigger underspecified — §1 Q1) | Client-signed transcript — **new design, not approved** | Transcript's `pk_session`↔Guard binding, once signed | `pk_session` must never carry payer-identifying data — a requirement to build toward, not a verified property of a finished design | Individual transcripts explicitly should **not** be retained beyond aggregation (§1 Q7) | N/A at the individual level; the aggregate (Stage 7) needs its own replication design | Undefined — what happens to in-flight transcripts during a crash before aggregation completes is not addressed anywhere |
| **7. Authoritative accounting event** | Aggregated service-proof transcripts (Merkle root) + reconciliation against redemption counts (§1 Q11 — still a gap) | Per-Guard, per-epoch verified service count | Committed epoch Merkle root, once fixed | **The single most important privacy checkpoint in the whole pipeline, and the stage with the least design detail in any source document reviewed** — done correctly (aggregate-only), no payer-identifying data; done naively (per-ticket join in the reconciliation step), a Guard↔session link could persist beyond what's intended | Yes — this *is* the "authoritative accounting event," the crux of the whole PAY-001 blocker | Undecided — same R/S constraints as Stage 5 | Undecided (matrix T) |
| **8. Guard accrual** | Verified per-epoch service count (Stage 7) + reward formula (Track G, formula undecided, invariant decided) | Accrued, unsettled balance per Guard | Closed-epoch accrual figures | None structurally — a Guard-identity-to-amount mapping is not payer-identifying; the architecture does not try to hide Guard identity from accounting, only from clients/observers | Yes — *"no store, no schema, no owner"* anywhere in source (matrix, restated) | Undecided | Undecided |
| **9. Epoch close** | All prior stages, at a defined boundary | Finalized, immutable per-epoch snapshot | Everything, by definition, once closed | None additional — but as a **snapshot**, it freezes whatever privacy properties (correct or flawed) its inputs had, making upstream correctness (Stage 6/7) even more consequential, since mistakes become durable here | Yes — *"no boundary, no finalization rule"* (matrix, restated) | Undecided | Undecided — and this is where "double-payout prevention across restart" (matrix T) becomes concrete: a non-atomic close, interrupted mid-write, could double-count or lose accrual data |
| **10. Settlement** | Finalized accrual (Stage 9) + settlement asset (§3, undecided) + settlement frequency (companion brief, undecided) | Transfer instruction/batch | The instruction, once issued | Must not join payer identity to Guard payout in a single record (companion-brief requirement, restated) | Yes | Depends entirely on the settlement-asset choice — fiat inherits existing payment-rail durability; crypto options need their own node/wallet infrastructure durability | Undecided — *"no authorization path"* exists at all (matrix, restated) |
| **11. Payout** | Settlement instruction | Actual transfer to Guard operator | Completed transfer record | Same as Stage 10 — must not create a Guard-earnings-to-session-history joinable record | Yes — audit-trail requirement undefined (matrix item U is PD, not D) | N/A beyond the settlement asset's own rail properties | Undefined |

**Six of eleven stages have no decided replication or recovery design at all, and Stage 7 — the pivot every later stage depends on — is simultaneously the stage with the least specification anywhere in source material.** This table cannot be implemented as written; it is a logical map of what would need deciding, not a build plan.

---

## 5. Accounting data model (Track E)

Minimum entities, each assessed for authority, aggregability, linkage prohibition, and retention:

| Entity | Authoritative or derived | Aggregatable | Must never be linked to | Retention |
|---|---|---|---|---|
| `revenue_period` | Authoritative (Finance, Stage 2) | Is itself an aggregate | Individual ticket/redemption/service-proof records, under the ratable/Hybrid model | Standard financial-record retention class — exact duration **LEGAL/FINANCE REQUIRED** |
| `reward_pool` | Authoritative (derived from `revenue_period` + α/base) | Inherently a per-epoch aggregate | Individual payments or tickets — only to epoch and possibly role/guard-set partition breakdown for Track G's formula, never to a specific redemption event | Same financial-record class |
| `voucher_batch` | Authoritative federation-side (batch count/tier/epoch only) | Yes, batch-level | **The highest-stakes prohibition in the entire model**: the specific payer's later redemption/ticket/service activity — this *is* the unlinkability guarantee | Batch metadata can be long-retained safely (it's aggregate); nothing about specific vouchers should be retained federation-side beyond the signing operation |
| `ticket` | Derived (produced at redemption from voucher+nullifier); its *existence* (spent nullifier) is authoritative for double-spend prevention | Individual tickets should **not** be retained/exposed beyond operational redemption-window need — only counts should flow into accounting | The original payment (structural); a specific Guard, outside the guard-set abstraction | Nullifier-spent records need to persist through the validity window minimum; beyond that, retention should be minimized — a long-retained historical nullifier database is itself a growing correlation surface, even as "just" a spent-marker (**DERIVED, precautionary recommendation, not source-stated**) |
| `redemption_event` | Authoritative, committee-side, for Stage 5 accounting | Yes — should be retained **only** in aggregate (per-guard-set, per-epoch counts), never as an individually-queryable log tied to a nullifier's later Guard-service outcome | Payer; specific Guard (only guard-set) | Aggregate counts can be retained longer than individual events; individual detail should be discarded after aggregation, mirroring `service_proof`'s own discipline |
| `service_proof` | Derived — an artifact feeding Stage 7, not itself a first-class ledger record | Yes, that is its purpose | Payer (structural, via `pk_session`); and — per §1's own gap — must never be joined to `redemption_event` on anything finer than an aggregate count comparison | Raw transcripts: minimal/none post-aggregation; the resulting Merkle root: long-retained (the audit anchor) |
| `guard_epoch_account` | Authoritative (Stage 7/8 output) | Is itself the aggregate | Any specific client/payer/session — a Guard-to-epoch-total mapping is fine, a Guard-to-specific-session mapping is not | Financial-record class, long-retained — this is the actual basis for what a Guard was paid, and §1 Q13's unresolved dispute process directly depends on this record's retention |
| `epoch_close` | Authoritative (finalization marker, Stage 9) | Is the closing aggregate of everything before it | Nothing new beyond its constituents — but as noted in Track D, it *freezes* whatever privacy properties its inputs already had | Same class as `guard_epoch_account` |
| `settlement` | Authoritative (Stage 10) | Operates on already-aggregated balances | Payer identity, per the companion brief's own requirement | Financial/audit-record class |
| `payout` | Authoritative (Stage 11) | N/A | Same as `settlement` | Likely the longest retention requirement of all entities, given standard financial record-keeping/tax obligations — **LEGAL/FINANCE REQUIRED** for exact duration |

---

## 6. Privacy boundaries (Track F)

Per-domain visibility, restated from source (all SOURCE-DECIDED per the research document's own trust-domain table, ADR §4 "Step 9" and the companion audit's Track F):

| Domain | Sees | Cannot do |
|---|---|---|
| Payment | Payer identity, amount, timestamp | See credentials, tickets, sessions, or usage |
| Issuance | Account eligibility, blinded batch | Link issuance to redemption — blinding is information-theoretic |
| Redemption (committee) | Nullifier, session key, guard set | See an IP, see a Guard, link to payer |
| Guard | Client IP, ticket proof, session | See a voucher, burn one, replay, learn who paid |
| Accounting | Reward attribution, aggregate service proof | *(evaluated below)* |
| Directory authority | Topology, payouts | Issue, redeem, deanonymize |

### Explicit verification: can any accounting table become a payer→session→Guard deanonymization table?

Reasoning through it rather than asserting an answer: such a table would require joinable keys spanning at least a payment-identifying field, a session-identifying field, and a Guard-identifying field, present in records sharing a common key or otherwise cross-referenceable.

Walking Track D's stages: `revenue_period`/`reward_pool` (Stages 2–3) contain no session or Guard-identifying field at all under the ratable/Hybrid model — only aggregate figures and epoch identifiers. `voucher_batch` (Stage 4) contains no payer-identifying field beyond the issuance moment, which lives in the *issuance* domain, not accounting. `redemption_event`/`ticket` (Stage 5) contains nullifier/session-key/guard-set, explicitly never an IP, specific Guard, or payer identity. `service_proof` (Stage 6) is the one place a session-to-Guard link legitimately exists — because that is literally what a service proof is — but should not be retained individually past aggregation. `guard_epoch_account` (Stages 7–8) contains Guard identity plus aggregate figures, no session- or payer-level data.

**Finding: structurally, as designed, no accounting-domain table ever contains a payer-identifying field at all** — so even if Stage 6/7's Guard↔session link were somehow queried, there is no payer-identifying key anywhere in the accounting domain to complete a three-way join. Payer identity lives exclusively in Trust Domain 1, which never shares a common key with accounting (Stage 1 produces only an eligibility record, not a persistent payer↔voucher mapping that flows downstream).

**The real residual risk is narrower and different from what the task's phrasing might suggest** — it is not a *payer*→session→Guard risk, it is a **Guard→session** risk confined to the accounting/committee domains, arising specifically from two currently-unenforced design gaps already found in §1: (a) if the redemption-reconciliation step (§1 Q11) is ever implemented at finer-than-aggregate granularity, and (b) if individual service-proof transcripts are retained rather than discarded post-aggregation, a discipline that is *proposed* (§1 Q7) but nowhere *verified or enforced*. **Answer, precisely stated: the payer-side of the guarantee is structurally sound by domain separation as designed; the Guard/session-side of the guarantee depends on implementation discipline that is not yet specified precisely enough to verify as safe.**

---

## 7. Reward formula shape (Track G)

Building directly on `PAYMENTS_GOVERNANCE_DECISION_BRIEF.md`'s Track D, with one materially new finding this deeper pass surfaced.

**The immutable invariant** (SOURCE-DECIDED in substance): `payout_per_ticket < marginal_subscription_revenue_per_ticket`, holding under every parameter combination, not on average (ADR §5 Frozen list; research doc §4 "Step 9").

**A new, precise finding: aggregate-pool safety and per-ticket safety are two different mathematical properties, and only one of them is automatically guaranteed by normalization.** The companion repository audit already found the existing (superseded) `economics.rs::PayoutEngine` normalizes each relay's share against the *sum* of all weighted scores before multiplying by the pool (`share = weighted_score / total_weighted_score`) — this **does** guarantee, by construction, that total payout across all relays cannot exceed the pool, because a normalized partition cannot exceed its whole. But the ADR's actual stated concern — *"a multiplicative role or diversity premium above 2× inverts the sign"* — is a **per-ticket**, marginal-unit concern, not an aggregate-pool concern: a specific Guard's per-ticket payout can still be inflated relative to that specific ticket's own revenue contribution (e.g., by a role multiplier up to 1.8×, as `economics.rs` already implements), even while the aggregate pool stays perfectly balanced, because other, lower-multiplier Guards are proportionally underpaid within the same normalized total to compensate. **Aggregate normalization is necessary but not sufficient for the anti-Sybil invariant** — a genuinely important clarification for whoever designs the actual formula, since it would be easy to mistake "the pool sums correctly" for "the per-ticket invariant holds," and they are not the same guarantee.

**Evaluating the four listed structural elements:**

- **Role shares as partitions:** if applied at the correct granularity — *per-ticket/marginal-unit*, not only in-aggregate — this closes the gap above, because a true per-ticket partition cannot allow any individual ticket's payout to exceed its own share of that ticket's revenue contribution. Applied only in aggregate (as the existing, superseded model does), it does not.
- **Quality factors as discounts in [0,1]:** if quality/reputation factors can only *discount* (multiply by ≤1) rather than *boost* (multiply by >1), they can never push a Guard's payout above its baseline partition share — this directly closes the "premium above 2× inverts the sign" concern the ADR names, **provided** role-partitioning happens at per-ticket granularity as above, and provided the [0,1] constraint is actually enforced at implementation time, not merely assumed.
- **Hard payout cap:** an explicit, independently-enforced ceiling on a Guard's per-ticket payout relative to that ticket's marginal revenue contribution — this is the concrete, structural mechanism the ADR itself says is currently missing (*"the payout cap must be structural, not a target"*). Role-partition-plus-discount already gets most of the way there if granularity is correct, but an explicit cap as a defense-in-depth check is still worth calling for, since it does not depend on getting the partition granularity exactly right to still catch a violation.
- **Ticket byte cap (matrix item F):** a prerequisite, not an independent safety mechanism — without a bound on the data/bandwidth a single ticket can represent, "cost per ticket" (and therefore "payout per ticket") has no fixed denominator, so the invariant is not even well-defined without this first. Restating the matrix's own framing: *"not merely a privacy parameter."*
- **Minimum payout (matrix item J):** a different category from the other four — this is a dust/operational-overhead parameter, not a structural anti-Sybil safety mechanism. It does not itself prevent overpayment; it prevents micro-payout operational cost. Worth distinguishing explicitly rather than treating all five items as equally load-bearing for the invariant.

**Allowed inputs, forbidden inputs, and reputation** — restated concisely from the companion brief's Track D rather than re-derived: allowed — verified, per-epoch ticket-redemption counts per Guard (via whichever service-proof mechanism, §1–2, is eventually adopted); role/diversity **discount** factors in [0,1] applied to a per-ticket partition. Forbidden — capacity/bandwidth measurement as payment basis (superseded); client-reported reputation or handshake-failure signal in any form, by name (*"MUST BE SEVERED"* — ADR §4.1); the current literal 35% weight, flagged for replacement, not adjustment. Reputation influencing rewards remains **not currently authorized by any decided source material** — matrix item I's *"fully specified deterministic function"* is named as required and not supplied by any document reviewed for either brief. Prevention of client-reported reputation reaching payout today is, per the repository audit, an **accident** of an unwired hook (`accounting.rs::refresh_contribution`), not a designed guarantee — formalizing that as an enforced constraint remains open.

---

## 8. Dependency graph (Track H)

```
                    REVENUE RECOGNITION (companion brief — undecided)
                              │
                              ▼
                        REWARD POOL (α base — companion brief Track C/§4 here — undecided)
                              │
                              ▼
                       SERVICE PROOF (§1–2 here — new design, 5 named gaps, undecided)
                              │
                              ▼
              AUTHORITATIVE ACCOUNTING EVENT (§4 Stage 7 — least-specified stage of all 11)
                              │
                              ▼
                    LEDGER (persistence/replication/recovery — §4/§5 — undecided throughout)
                              │
                              ▼
                     REWARD FORMULA (§7 — invariant decided, formula/granularity undecided)
                              │
                              ▼
                       SETTLEMENT (asset — §3 — entirely undecided across all 5 options;
                                    frequency — companion brief — undecided)


  INDEPENDENT ACCESS-PATH DECISIONS — not blocked by any of the above, run in parallel
  (per companion brief Track E, restated here as this chain's true peers, not dependents):

     thresholds (t, n)  ──▶  committee membership  ──▶  key rotation cadence
     guard-set size (16 vs. derived ~256-of-156)
     ticket format (tier linkability, relative-expiry defects — must close before any freeze)
     ticket expiry representation
```

**The chain on top is genuinely sequential** — each stage's design depends on the one above it being fixed, consistent with the companion brief's own sequencing diagram (`B, L → R, S, T → stage 6 → H, I → J, K, M`), now shown specifically through the service-proof and settlement lens this brief adds. **The access-path items at the bottom are correctly independent** — they can and should proceed on their own timeline without waiting for the money-path chain to resolve, per the companion brief's own instruction.

---

## 9. Remaining governance decisions

Beyond what §1–8 already enumerate in detail, the specific decisions this brief surfaces that no prior brief named:

1. Which attestation-layer mechanism (client-signed transcript, threshold-signed receipt, or blind attestation — §2) is adopted, given each has a distinct, named weakness and none is source-approved.
2. If threshold-signed receipt is chosen, whether attestation happens synchronously (risking B-4's connect-time-statelessness property) or asynchronously (undesigned) — a decision the source material does not anticipate needing to make at all.
3. If blind attestation is chosen, whether a sixth trust domain is introduced, and who evaluates that against the ADR's own §2 architecture-authorization framework.
4. Whether redemption reconciliation (§1 Q11) is built at all, and if so, whether its granularity is verified (by whom, how) to never exceed aggregate counts — the single most consequential unspecified implementation detail found in this brief.
5. Whether the reward formula's role-partitioning is required to operate at per-ticket granularity specifically, not merely in-aggregate — §7's central technical finding, and a decision with real security consequence if missed.
6. Which settlement asset (or which specific hybrid combination) is adopted, given all five options are equally unaddressed by source material and each carries a distinct, non-overlapping risk profile (§3).
7. Whether a dispute/appeal process for a failed service-proof audit is designed as its own mechanism, or folded into the already-decided (but differently-scoped) covert-probing/slashing mechanism.

## 10. Production blockers

Everything in §1's five-gap list (exact trigger, duplicate/replay defense, redemption reconciliation, collusion resistance, dispute process) for service proof; every item in §3 for settlement asset (no option has any source backing); Track D's finding that 6 of 11 accounting stages have no replication or recovery design; §7's per-ticket-vs-aggregate granularity requirement, unaddressed by any source document; and — carried forward unchanged from both prior briefs — external cryptographic review for threshold signing and cross-shard replay, all five ADR §10 sign-offs (currently blank), and the settlement-asset legal/compliance review this brief's §3 shows is needed for every single candidate, not just the eventually-chosen one.

## 11. Prototype-safe items

Consistent with ADR §2.2/§9: freezing the §5 Frozen list; prototyping B-1 through B-8 behind a feature flag with no real revenue attached, including a client-signed-transcript service-proof prototype specifically **for evaluating its gaps experimentally** (not for production use, given §1's findings); drafting the governance decisions named in §9 for review; and — newly specific to this brief — prototyping the aggregation/transport layer (Merkle commitment, epoch aggregate) independently of settling on a final attestation-layer mechanism, since §2 found these are complementary, not competing, with whichever attestation choice is eventually made.

---

## FINAL STATUS: **PAYMENTS ARCHITECTURALLY BLOCKED**

Not "SERVICE PROOF DECISION REQUIRED" alone — that would understate §3's finding that settlement asset is equally, independently unresolved, with zero source material behind any of its five options, not merely a parameter choice within an otherwise-settled design. Not "SETTLEMENT DECISION REQUIRED" alone, for the same reason in reverse — §1's five named service-proof gaps are not addressed by resolving settlement. Not "ACCOUNTING ARCHITECTURE READY FOR FINAL ADR" — Track D's table shows 6 of 11 stages have no decided authoritative source, replication design, or recovery design, and Stage 7 (the pivot every later stage depends on) is simultaneously the least-specified stage in the entire pipeline.

This is consistent with, and adds concrete detail underneath, the verdict already recorded in the ADR itself (§9: **C — architecturally incomplete**, *"not missing parameters; missing a design"*) and in both prior briefs in this series. What this brief adds is specificity: it is not one missing design, it is at minimum two independent ones (service proof, settlement) plus an accounting-ledger architecture that depends on both, none of which can be resolved by a single governance vote — each requires its own further design work before governance even has a complete proposal to approve.

---

*End of brief. No source code, ADR, or decision matrix was modified. No commit or push was performed as part of this task.*
