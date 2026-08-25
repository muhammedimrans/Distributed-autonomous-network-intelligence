# Revenue Recognition + Refund/Chargeback Decision Brief (PAY-001 items B, N)

**Scope:** Governance decision analysis only. No source code, ADR, or matrix was modified. Nothing was committed or pushed. Every claim below is labeled **SOURCE-SUPPORTED**, **DERIVED PROPOSAL**, **POLICY REQUIRED**, or **LEGAL/FINANCE REQUIRED** — no policy is presented as approved, and no numeric parameter is invented where the source gives none.

This brief resolves matrix items **B** (revenue recognition) and **N** (refunds/chargebacks) together, per the task's instruction, because they jointly determine when money is economically available to fund the relay reward pool and what liability survives after an anonymous voucher is issued. Per the companion `PAYMENTS_GOVERNANCE_DECISION_BRIEF.md`'s own sequencing diagram, these are the two items everything else in the money path is told to start with.

---

## 1. Revenue-recognition options

Four candidate models, evaluated against all eleven requested dimensions. **Do not read the ordering below as a ranking** — Model C, the most economically "correct" model, turns out to be the most privacy-hazardous if implemented naively; that tension is the central finding of this section and is surfaced explicitly rather than resolved by picking the simplest option.

### Model A — Recognize immediately on payment receipt

| Dimension | Finding |
|---|---|
| Accounting implications | Simplest possible model — cash received equals revenue recognized in the same instant. No deferred-revenue schedule of any kind. |
| Deferred revenue/liability | None created. This is exactly what makes it risky: under standard subscription-accounting practice (a service delivered progressively over time), recognizing 100% of a term's revenue at the point of sale is the pattern GAAP/IFRS revenue-recognition standards (ASC 606 / IFRS 15) generally require companies to *avoid* for a time-based service — flagged here as a fact pattern Finance/Legal should validate against their actual reporting obligations, not asserted as a rule this brief can decide. **LEGAL/FINANCE REQUIRED.** |
| Relay-pool funding | Pool is available immediately, before a single ticket has been redeemed — this directly reproduces the exact failure mode the ADR names: *"Guards are paid against tickets that may never be redeemed, and the pool is over-funded against delivered service"* (ADR §3.2, quoted). **SOURCE-SUPPORTED as a named risk, not as a recommended model.** |
| Unredeemed vouchers | Already funded/potentially distributed before it's known whether the voucher will ever be redeemed — a structural overpayment with no clean recovery mechanism. |
| Expired vouchers | Same problem as above, terminal case — the funding decision was already made and cannot be reversed retroactively without a clawback mechanism that doesn't exist. |
| Chargeback exposure | **Maximum of the four models.** A chargeback arriving after distribution requires clawing back money already paid to Guards — compounding the base problem the ADR already names (an unclawable voucher) with a second, independent unclawable-payout problem. |
| Operational complexity | Lowest of the four — one journal entry per payment, no waterfall schedule. |
| Privacy implications | **Counterintuitively, the best of the four on this single dimension, and worth stating precisely why.** Because recognition is complete at the moment of payment, the finance ledger never needs to retain any link between a specific payment and any later voucher or ticket event — there is nothing left to track. Models B/C/D all require the finance system to track an *ongoing* relationship between a payment and its "earn-out," which creates exactly the kind of internal record that could bridge Trust Domain 1 (payment) and Trust Domain 2/3 (issuance/redemption) if not carefully scoped to aggregates only. |
| Effect on reward settlement | Superficially fastest (funds "available" immediately) — but this speed is illusory, since it pays before service is proven delivered. |
| Effect on accounting persistence | Minimal — no waterfall schedule to persist or update. |
| Cash-flow vs. earned revenue | Identical by construction — this maximizes apparent revenue at the moment of sale but is economically fictitious relative to actual delivered service, exactly the mismatch the ADR flags. |

### Model B — Recognize ratably over the subscription period

| Dimension | Finding |
|---|---|
| Accounting implications | Standard, well-tooled subscription-accounting pattern — revenue recognized evenly (or per a defined schedule) across the term, independent of how many tickets are actually redeemed in a given window. |
| Deferred revenue/liability | Required — a contract-liability/deferred-revenue balance that runs down over the term. This is the "float" the ADR says is required under any non-immediate-recognition model (§3.2). |
| Relay-pool funding | Time-aligned, not delivery-aligned — the pool grows on a clock, not on actual redemption activity. Fixes Model A's aggregate over-funding-versus-delivered-service problem at the company level, but does **not** guarantee any given period's pool funding matches that period's actual Guard-served tickets. |
| Unredeemed vouchers | Smaller mismatch than Model A (spread over time rather than concentrated at sale) but not eliminated — revenue keeps recognizing on schedule regardless of redemption. |
| Expired vouchers | Consistent with standard subscription accounting (an unused gym membership doesn't unrecognize revenue already booked) — but the reward-pool share tied to that recognition may already have gone to Guards who never served that specific voucher-holder, the same attribution mismatch as above, scoped smaller. |
| Chargeback exposure | Lower than Model A, not zero — only the *not-yet-recognized* (deferred) portion is cleanly reversible; the already-recognized/already-pool-funded portion carries the same unrecoverable-payout exposure as Model A, at a smaller dollar amount. |
| Operational complexity | Moderate — a deferred-revenue schedule and periodic recognition entries, but this is an extremely well-understood SaaS pattern with existing tooling and audit practice. |
| Privacy implications | **The strongest safe option of the four, and the reasoning matters:** ratable recognition depends only on *elapsed time*, a fact that lives entirely inside the payment domain — it requires zero visibility into voucher issuance, ticket redemption, or any Trust-Domain-2/3 event at all. This achieves a real privacy improvement over Model A's "nothing to track" only in the trivial sense that Model A also tracks nothing — but unlike Model C below, Model B never creates pressure to build a payment↔ticket join. |
| Effect on reward settlement | A clean, time-based settlement clock is possible independent of redemption timing — at the cost of imperfect per-window Guard attribution (see relay-pool funding above). |
| Effect on accounting persistence | A per-subscription deferred-revenue balance and recognition schedule — more than Model A, less than Model C. |
| Cash-flow vs. earned revenue | Textbook SaaS divergence — cash received up front, revenue recognized over the term. Well-understood, well-tooled. |

### Model C — Recognize revenue as service/tickets are redeemed

| Dimension | Finding |
|---|---|
| Accounting implications | The most economically accurate model relative to actual delivered service — revenue recognized only when the underlying obligation (a redeemed ticket) is satisfied. This is what the ADR's own "funded on delivery" language (§3.2) describes, and matches the implicit ordering of the ADR's own §3 pipeline (Stage 3, "eligible reward pool," sits directly downstream of Stage 5, "ticket redemption"). |
| Deferred revenue/liability | Largest float of the three non-hybrid models — payment is frequently received well before most (or any) tickets are redeemed, so the liability can sit on the books for the voucher's full validity window. |
| Relay-pool funding | **Best alignment of any model with actual service delivered** — the pool is funded exactly in proportion to tickets actually redeemed. |
| Unredeemed vouchers | Cleanest treatment of the four — an unredeemed voucher never triggers recognition or pool funding in the first place, so there is no overfunding and no clawback problem, because nothing was ever committed for it. |
| Expired vouchers | Resolves the deferred amount at expiry — but *how* (recognize as forfeited/"breakage" revenue at that point, versus some other treatment) is itself an undecided accounting-policy choice, restating matrix item C's "treatment of unredeemed tickets" gap in this model's specific context. **POLICY REQUIRED**, even within this model. |
| Chargeback exposure | Lowest of the three non-hybrid models for the *unredeemed* portion — no revenue was recognized, so there is nothing to reverse on the accounting side (the voucher-unlinkability clawback problem from §6 limit 3 still applies regardless of accounting model — no accounting choice changes that cryptographic constraint). For *already-redeemed* tickets, the same already-paid-Guard exposure as any model applies, but the window of exposure against un-earned revenue is minimized. |
| Operational complexity | **Highest of the three** — requires the accounting system to receive a triggering signal from the redemption/service-proof layer (companion brief Track B/Track C, Stage 6), a real cross-domain coupling that does not exist under Models A or B. |
| Privacy implications | **This is the sharpest tension of the four models, and it has not been addressed anywhere in the source material.** To recognize revenue "as *this* payment's tickets are redeemed," the finance ledger must retain *some* linkage between a specific payment and its issued vouchers/tickets — but tickets are explicitly, architecturally unlinkable to payers by design (this unlinkability is the entire point of the blind-issuance/mixnet-redemption chain). A literal, naive implementation of Model C — "recognize revenue for payment #X when payment #X's tickets redeem" — requires exactly the kind of joinable payment↔ticket record the five-domain trust separation exists to prevent. This is achievable safely only by recognizing revenue in **aggregate** ("recognize $Y this epoch corresponding to N tickets redeemed network-wide, drawn against total outstanding deferred revenue") rather than per-payment — which is a materially more complex accounting design than the phrase "recognize revenue as tickets redeem" suggests, and this distinction does not appear anywhere in the source documents. **Flagged as a new finding of this brief, not resolved by any cited source.** |
| Effect on reward settlement | Naturally aligns settlement cadence with redemption/epoch activity — but depends entirely on Stage 6 (authoritative service proof) existing, which the companion brief's Track B evaluation found is not yet an approved design and has its own unaddressed gaps. **Model C is therefore the least currently implementable of the three**, since it depends on machinery that does not yet exist in decided form. |
| Effect on accounting persistence | Highest burden — an aggregate, epoch-scoped, redemption-driven ledger coupled to whatever epoch-close/aggregation design Stage 6/8 eventually adopt. |
| Cash-flow vs. earned revenue | Maximum divergence of the three — potentially spanning the voucher's entire validity window. |

### Model D — Hybrid

**Everything in this subsection is a DERIVED PROPOSAL of this brief — it is not stated verbatim in any source document.** It is assembled directly from a fact the ADR itself already establishes: its own §3 pipeline treats "revenue recognition" (stage 2) and "eligible reward pool" (stage 3) as two *separate* stages, not one event. The ADR's §3.2 discussion nonetheless discusses them as if a single recognition timing choice must serve both purposes ("if funded on receipt... if funded on delivery..."). This brief's hybrid proposal takes the ADR's own stage separation at face value and decouples the two questions:

- **Revenue recognition** (what the company books, for GAAP/IFRS and investor/tax purposes): Model B's mechanics — ratable, time-based, standards-consistent, requiring no visibility into ticket redemption at all.
- **Relay reward-pool funding** (what determines Guard payout eligibility): Model C's mechanics — redemption-triggered, but computed strictly in **aggregate** (total network-wide redemptions per epoch against total outstanding deferred liability), never per-payment.

| Dimension | Finding |
|---|---|
| Accounting implications | Standard, auditable ratable revenue booking on one ledger; a separate, redemption-driven accrual on another. |
| Deferred revenue/liability | Model B's deferred-revenue balance for the revenue side, **plus** a distinct "reward pool payable" liability funded from aggregate redemption activity — two liability accounts, not one. |
| Relay-pool funding | Matches actual delivered service (Model C's advantage) without requiring the *revenue* ledger to ever see redemption-level detail, and without requiring the *reward-pool* ledger to ever see payment-level detail. |
| Unredeemed vouchers | Company keeps the ratably-recognized revenue (standard subscription treatment — an unused membership doesn't unrecognize revenue), but the reward pool is **never funded** for tickets never redeemed — Guards are paid only for service actually rendered. This is directly consistent with how the anti-Sybil invariant is framed in the research document (payout strictly below revenue *attributable* to redeemed tickets, not gross subscription revenue). |
| Expired vouchers | Ratable recognition is unaffected by expiry; reward-pool funding simply never occurs for that voucher's would-be tickets — cleaner than any non-hybrid model. |
| Chargeback exposure | Revenue side: same partial-clawback profile as Model B. Reward-pool side: exposure limited strictly to tickets *already* redeemed before the chargeback lands — the not-yet-redeemed portion of a charged-back subscription never enters the pool at all, a strict improvement over Model A and equal to Model C's reward-pool-side protection. |
| Operational complexity | **Highest of all four** — two independent schedules instead of one. But each schedule, taken alone, is simpler than forcing one schedule to serve both purposes, which is precisely what creates Model C's privacy tension. |
| Privacy implications | **The strongest of the four when correctly implemented**, and this is the hybrid's central advantage: because the reward-pool ledger only ever needs aggregate, network-wide redemption counts — never a specific payment's redemption activity — and the revenue ledger only ever needs elapsed time — never a specific ticket's redemption status — **neither ledger individually needs the payment↔ticket join that makes naive Model C hazardous.** This holds only if the two ledgers are genuinely, structurally kept separate and never joined on a common key — which would itself need to be an explicit governance commitment (arguably belongs alongside the ADR's own §5 Frozen list, e.g. "the revenue ledger and reward-pool ledger must never be joined on payment or session identifiers" — this brief can only recommend that addition, not make it; the ADR is not modified here). |
| Effect on reward settlement | Can run on its own cadence (e.g., aligned to whatever epoch length Stage 6/8 eventually define), fully decoupled from the company's own revenue-recognition close process — Guard payout timing does not need to wait on Finance's monthly/quarterly close. |
| Effect on accounting persistence | Two narrower persistence surfaces instead of one broad one. |
| Cash-flow vs. earned revenue | Same as Model B on the revenue side; the reward-pool side is its own separate redemption-triggered accrual with its own cash-flow-vs-accrual gap. |

---

## 2. Refund/chargeback options

Per the source-decided constraint (research doc §6 limit 3 / §1 item 10, ADR §5 Frozen list): **anonymous credentials cannot be revoked.** *"Unlinkability and revocability are mutually exclusive; weekly batching bounds the damage but does not eliminate it"* (§6 limit 3, quoted). This constraint governs every scenario below identically — no accounting model or refund policy changes it. **SOURCE-SUPPORTED**, restated once here rather than in every row.

| Scenario | Clawback possible? | Unlinkability preserved? | Platform absorbs loss? | Reserve required? | Settlement delay helps? | Payment-risk window helps? | Terms/legal note |
|---|---|---|---|---|---|---|---|
| **A. Full refund before voucher issuance** | N/A — no voucher exists yet | Yes, trivially — nothing to link | No (beyond gateway fees, if non-refundable) | No | **This is what creates the safe category in the first place** | **Yes — directly, this is the mechanism that maximizes how many refund requests land here** | Least legally sensitive bucket |
| **B. Refund during voucher validity** (issued, unredeemed, voluntary request) | **No** — cryptographically impossible without breaking unlinkability | Yes, precisely *because* the platform cannot act on the specific voucher | **Yes** — user gets refund and keeps a spendable, unrevoked voucher until expiry | **Yes** — one of the three shapes the matrix names (delay, non-refundable terms, reserve). **POLICY REQUIRED**, owner Finance | Only if the delay is long enough to have prevented issuance in the first place (i.e., pushes the request into bucket A) — a delay applied *after* issuance does not help this bucket at all | Yes, indirectly — a longer pre-issuance window shrinks bucket B by shifting requests into bucket A. Direct trade-off against user experience/time-to-access. **POLICY REQUIRED** | **LEGAL/COMPLIANCE QUESTION** — non-refundable-after-issuance terms are the clearest mitigant here; not resolved in this brief |
| **C. Chargeback after issuance, before redemption** | No — same as B | Yes | Yes, same as B, **plus typically a processor-imposed penalty fee** not present in a voluntary refund | Yes, sized to account for the chargeback penalty on top of the reversed payment | **Weaker than for B** — card-network chargeback windows (commonly cited as up to ~120 days by payment networks, though the exact figure is processor/network-agreement-specific and **not asserted here as a fixed number** — Finance/Legal must confirm against actual processor terms) can exceed any practical pre-issuance delay | Helps less than for bucket B, for the same reason | **LEGAL QUESTION** — terms of service generally cannot override a card network's chargeback rights; this is asserted here only as a fact pattern to route to Legal, not as a legal conclusion this brief is drawing |
| **D. Chargeback after redemption** | No, and now doubly so — the voucher is unrevoked *and* if the reward pool was already funded/settled for that redemption, Guards may already have been paid | Yes — and notably this cuts both ways: the platform also has **no way to identify which specific Guard(s)** served the charged-back user, so any recovery action can only ever be aggregate (e.g., absorbed by a reserve), never targeted | Yes, in full, potentially on **both** the revenue side and the Guard-payout side | Yes, most critically for this bucket — reserve sizing should explicitly account for the possibility of a payout-side loss stacked on a revenue-side loss | Not by pre-issuance delay (redemption has already occurred) — **but settlement-frequency policy (matrix item K) is a real lever here**: if reward-pool settlement is held/batched less frequently than typical chargeback windows, some of this bucket's worst-case loss (already-paid Guards) converts back into bucket C's less-severe loss (issued-but-not-yet-settled). **DERIVED PROPOSAL of this brief** — settlement frequency should be decided with chargeback-timing risk explicitly in view, not purely as a Finance-convenience question | No effect | Same LEGAL QUESTION as C |
| **E. Partially consumed subscription** | The *remaining* unredeemed vouchers cannot be selectively clawed back — same limitation as B | Yes | Partial — only the unconsumed remainder is at issue; the consumed portion is not disputed | Yes, sized to the unconsumed fraction | Not directly relevant (mid-term state, not pre-issuance) | Not directly relevant | **The proration method itself is not independent of Part 1's model choice** — under Model B (ratable/time-based), proration is naturally time-based; under Model C (redemption-based), proration is naturally tickets-not-yet-redeemed-based; these can yield *different dollar amounts* for the same user. Choosing between them is **POLICY REQUIRED**, not mechanical. Whether partial refunds are offered at all is a separate **PRODUCT + LEGAL/COMPLIANCE QUESTION**, not resolved here |
| **F. Expired unused vouchers** | N/A — self-expires per its own epoch/validity design, no revocation action needed | Yes, trivially — expiry is a local, time-based, client-side event | **Depends entirely on which Part 1 model is adopted**: under Model A, the platform already recognized (and possibly distributed pool funding for) this revenue, so expiry is effectively retained profit; under Model C, that revenue was never recognized at all, so expiry raises a distinct **"breakage" accounting question** (recognize as forfeited-revenue income at expiry? subject to any jurisdiction's unused-prepaid-balance/escheat rules?) — **LEGAL/COMPLIANCE QUESTION**, not assumed resolved by standard breakage treatment, since anonymous vouchers may not map cleanly onto existing prepaid-instrument regulatory categories | No active claim exists, so no reserve is needed for expiry itself — only the *accounting treatment* of the expired amount is open | N/A | N/A | Matrix item E's own derived proposal ("no carry-forward — a balance is a long-lived linkable object") is **SOURCE-consistent** with expire-and-forfeit (not expire-and-rollover) on privacy grounds specifically — but whether users have a *legal* entitlement to a refund of unused value in some jurisdictions is a distinct, unresolved **LEGAL QUESTION** |

---

## 3. Combined lifecycle — where money/liability sits at each stage

Shown for the three primary candidates (A, B, Hybrid — C is omitted as a standalone row because, per §1, it is not independently implementable without the aggregation discipline the Hybrid already incorporates; presenting bare Model C here would risk implying the naive, privacy-hazardous version is a live option).

| Stage | Model A (receipt) | Model B (ratable) | Model D (Hybrid) |
|---|---|---|---|
| Payment | Cash received | Cash received | Cash received |
| Payment confirmation | Cash confirmed; **revenue recognized in full, same instant** | Cash confirmed; **deferred-revenue liability opened** | Cash confirmed; **deferred-revenue liability opened** (revenue side) |
| Revenue recognition | Already complete | Recognized ratably as the term elapses; liability runs down | Recognized ratably as the term elapses; liability runs down (unchanged from B) |
| Voucher eligibility | No liability change | No liability change | No liability change |
| Voucher issuance | No liability change | No liability change | No liability change on the revenue ledger; **no reward-pool liability yet** on the pool ledger |
| Ticket redemption | No liability change (already fully recognized) | No liability change (revenue recognition is time-based, not redemption-triggered) | **Reward-pool liability opens**, aggregate, network-wide, this epoch |
| Relay reward pool | **Already funded at payment time — ahead of any redemption evidence** | Funded on the revenue-recognition time schedule — **decoupled from actual redemption activity in that window** | Funded **exactly** from aggregate redemptions this epoch — no funding without redemption |
| Guard accrual | Accrues against a pool that may include never-to-be-redeemed vouchers' shares | Accrues against a time-based pool with the same attribution mismatch, smaller magnitude | Accrues only against actually-delivered, aggregate-verified service |
| Settlement | Fastest nominally, but against unproven service | Time-based cadence, independent of redemption | Redemption-epoch-based cadence, independent of the revenue ledger's own close cycle |

**Where liability sits, summarized:** under Model A, essentially none — the company has already called the money earned. Under Model B, a single, standard deferred-revenue liability that no other system needs to know about. Under the Hybrid, **two** liabilities that must be tracked and reconciled separately and must never be joined into one payment↔ticket record (§1, Model D privacy row).

---

## 4. Relay-pool treatment — what α = 0.50 applies to

**No value is chosen here.** The research document proposes α = 0.50 to the relay pool (§4 "Step 9"), listed in the ADR's own §0 table under "Recommendations," explicitly not under "Decisions already made" (which the ADR states is empty). The *base* that 50% applies to is undecided (matrix item C). Each candidate base, and its consequence:

| Base | Accounting consequence | Owner | Downstream dependency |
|---|---|---|---|
| **Gross payment** | Pool is funded on the full sticker price before any deduction. Simplest to compute. Structurally risks the pool exceeding what the platform actually retains once fees/taxes/eventual refunds are subtracted — meaning the *effective* split could exceed 50% of the platform's true net take, eroding the treasury/operator side's real margin below the nominal 50%. | Finance (P&L/margin) + Governance (this jointly determines real Guard economics, which is a network-economics parameter, not purely an accounting one — see Track D of the companion brief on the anti-Sybil invariant) | If gross is chosen, later refund/chargeback losses (§2) fall more heavily on the treasury/operator side, since Guards' share was computed off the top before those losses were known |
| **Net of gateway fees** | More economically honest — reflects money actually retained after processing costs. Requires per-transaction fee data at whatever granularity the payment gateway reports before the pool can be computed. | Finance | Directly resolves companion-brief Track A.G's open "before or after the α split" question as "before" |
| **Net of refunds** | Requires either waiting for the refund window to close before finalizing the pool, or continuously adjusting it retroactively. | Finance + Governance | Directly gates settlement frequency (K) and minimum payout (J) — a longer finalization window catches more refunds before distribution but delays Guard payout |
| **Net of chargebacks** | Same reasoning as refunds, **materially worse**: chargeback windows (per §2, bucket C/D) are set by card networks, not the platform, and can run far longer than typical refund windows. Waiting for full chargeback finality before any distribution is likely impractical for Guard payout timeliness. A plausible resolution — **computing the pool net of an *estimated* chargeback rate, with a reserve absorbing the delta between estimate and realized chargebacks** — is a workable-sounding mechanism, but it is **not stated anywhere in source material**; it is offered here as a **DERIVED PROPOSAL**, not an approved design. | Finance | Ties directly to §2's reserve-sizing question |
| **Net of taxes** | **Not one question — two, and they should not be conflated.** Sales/VAT-type tax collected on a jurisdiction's behalf is not the platform's revenue under essentially uncontroversial standard practice and should almost certainly be excluded from any base regardless of which option is chosen. Corporate income tax, by contrast, is normally a company-level P&L matter and is not typically netted out at the level of a single revenue-split calculation like this one. Treating "net of taxes" as one option risks quietly asserting a conclusion on the harder (income-tax) question that this brief is not positioned to make. | **LEGAL/FINANCE REQUIRED** — flagged as needing explicit disaggregation before a decision is even framed, not just a decision on the framed question | Affects the base for H (reward formula) and the entire Part 4 computation |

**Who must approve, overall:** Finance (margin/P&L impact of every base choice) and Governance (since the base jointly determines real Guard economics and interacts with the anti-Sybil invariant's real-world enforcement, per the companion brief's Track D). **This is the same base question the reward formula (H) is defined against — H cannot be finalized until this is.**

---

## 5. Dependency analysis

Reproducing and extending the companion brief's own sequencing diagram, scoped to show *how*, not just *that*, B and N gate each named downstream item:

```
                         B  REVENUE RECOGNITION                    N  REFUNDS/CHARGEBACKS
                         (this brief, §1)                          (this brief, §2)
                              │                                          │
              ┌───────────────┼──────────────────────┐                  │
              ▼               ▼                      ▼                  ▼
   accounting persistence  reward-pool basis    accounting          reserve sizing
   (R) — schema depends    (§4) — "revenue"     replication (S)     (§2 buckets B–E)
   on whether 1 or 2       is only meaningful   — same reasoning,   — cannot be sized
   ledgers exist (§1       once its base is     no design exists    without knowing
   Model D privacy row)    fixed                either way          which model's
              │                                      │               exposure profile
              │                                      │               applies
              ▼                                      ▼                  │
      epoch close ◀───────────────────────── restart/recovery (T)       │
      — needs a defined                       — double-payout           │
        boundary; under                        prevention across        │
        Model C/Hybrid this                    a restart is             │
        boundary is tied to                    meaningless until        │
        the redemption epoch,                  the ledger design        │
        under Model A/B it                     (1 vs 2 ledgers) exists  │
        is tied to the                                                  │
        subscription term                                               │
              │                                                         │
              ▼                                                         ▼
   service-proof attribution (Stage 6, companion brief Track B)   settlement frequency (K)
   — gates whether Model C/Hybrid's redemption-triggered pool     — a direct chargeback-
     funding is even implementable; Models A/B do not depend      risk-mitigation lever
     on Stage 6 at all, which is itself a reason to prefer them   for bucket D (§2),
     if Stage 6 remains unresolved for a long time                 not purely a
              │                                                    Finance-convenience
              ▼                                                    question (§2, DERIVED)
        reward formula (H)                                              │
        — needs both the recognition model (defines what                ▼
          "revenue" means over time) AND the pool basis           minimum payout (J)
          (§4) fixed before "revenue per ticket" is well-defined   — meaningless without
              │                                                    L (settlement asset)
              ▼                                                    decided; also interacts
        payout authorization                                       with reserve sizing
        — the terminal stage; blocked by every item above          from N
```

**Plain-language summary:** revenue recognition (B) is the harder upstream gate — it determines the shape of the ledger(s) that persistence (R), replication (S), and recovery (T) must be designed for, and it determines what "revenue" even means for the reward formula (H). Refunds (N) is a narrower, more contained gate — it primarily determines reserve sizing and interacts with settlement frequency (K), but does not by itself reshape the ledger architecture the way B does. **Settlement asset (L)** remains an independent, equally-upstream blocker per the companion brief — it is not resolved by this brief and is shown here only where it intersects (minimum payout, J).

---

## 6. Recommended policy direction

Every recommendation below is explicitly labeled. **None of this constitutes approval — that authority sits with Finance, Legal, and Governance per §7–§9.**

**On revenue recognition:**
- Recommend the **directional shape** of Model D (Hybrid): ratable revenue recognition decoupled from redemption-triggered, aggregate-only reward-pool funding. **DERIVED PROPOSAL** — grounded directly in the ADR's own stage-2/stage-3 separation, but not stated verbatim anywhere in source material.
- The specific ratable schedule (straight-line? front-loaded? matching typical usage curves?) is **POLICY REQUIRED**, owner Finance — this brief does not propose a schedule.
- The requirement that the two resulting ledgers (revenue-recognition, reward-pool) must never be joined on a payment or session identifier is a **DERIVED PROPOSAL** this brief recommends be escalated for consideration as an addition to the ADR's own §5 Frozen list — this brief cannot add it there itself.
- Whether Model A/B/C/D's accounting treatment satisfies actual applicable revenue-recognition standards (ASC 606/IFRS 15 or local equivalents) is **LEGAL/FINANCE REQUIRED** and not assessed here beyond flagging the fact pattern.

**On refunds/chargebacks:**
- Recommend a **combination**, not a single mechanism, because §2's bucket-by-bucket analysis shows no single lever (delay, terms, reserve) covers all six scenarios: (a) a pre-issuance payment-risk window to maximize how many requests land in the safest bucket (A); (b) a reserve fund sized using the bucket-specific exposure profiles in §2, explicitly accounting for the worse of chargeback-vs-refund timing and the possibility of a stacked revenue-loss-plus-payout-loss in bucket D; (c) explicit non-refundable-after-issuance terms to set expectations and support the platform's position in disputes. **DERIVED PROPOSAL** for the combination itself; **POLICY REQUIRED** for window length and reserve sizing; **LEGAL/FINANCE REQUIRED** for whether the terms are enforceable against card-network chargeback rights and for jurisdiction-specific breakage/escheat questions (bucket F).
- Settlement-frequency policy (K) should explicitly weigh chargeback-timing risk (§2, bucket D) as one of its inputs, not only Finance convenience. **DERIVED PROPOSAL.**

---

## 7. Exact questions Finance must approve

1. Which revenue-recognition model — A, B, C, or the Hybrid direction recommended in §6 — is adopted, and on what specific ratable schedule (if B/Hybrid)?
2. What base does the α = 0.50 relay-pool split apply to — gross, net of gateway fees, net of refunds, net of (estimated or realized) chargebacks, or some explicit combination (§4)?
3. If "net of chargebacks" or "net of refunds" is chosen, is the estimated-rate-plus-reserve mechanism (§4, DERIVED PROPOSAL) adopted, and how is the estimate calibrated and revised?
4. What is the pre-issuance payment-risk-window length (§2, bucket A/B lever)?
5. What is the reserve fund's sizing methodology, and does it separately account for revenue-side loss versus stacked revenue-plus-payout-side loss (bucket D)?
6. What is the minimum-payout threshold and dust/carry-over policy (matrix item J), once §4's base is fixed?
7. Is settlement frequency (matrix item K) set with chargeback-timing risk as an explicit input, per §6's recommendation?
8. How is "breakage" (expired, unredeemed voucher value under Model C/Hybrid) recognized, and when?

## 8. Exact questions Legal must approve

1. Does immediate-on-receipt recognition (Model A) create any regulatory exposure under applicable revenue-recognition standards for a service delivered over time?
2. Can non-refundable-after-issuance terms be enforced against a card network's own chargeback rights, and in which jurisdictions does this differ?
3. Do any jurisdictions impose unused-prepaid-balance or escheat obligations that would apply to expired, unredeemed anonymous vouchers (§2, bucket F) — and does the anonymous/unlinkable nature of the credential itself create any complication for compliance with such obligations (e.g., an inability to identify or notify the holder)?
4. What are the actual chargeback windows under the specific payment processor(s)/card networks to be used, and how do they compare to the pre-issuance payment-risk window being considered?
5. Does offering (or declining to offer) prorated refunds for partially-consumed subscriptions (§2, bucket E) create any consumer-protection exposure?
6. Tax/payment-processor treatment of relay payouts (companion brief Track A.H) — entirely unaddressed by any document reviewed for either brief; needs independent scoping.

## 9. Exact questions Governance must approve

1. Is the Hybrid direction (decoupled revenue-recognition and reward-pool ledgers) adopted as the target accounting architecture, pending the specific parameters Finance sets?
2. Should "the two ledgers must never be joined on a payment or session identifier" be added to the ADR's own §5 Frozen list?
3. Is the relay-pool base (§4) treated as a network-economics parameter requiring Governance sign-off (per its interaction with the anti-Sybil invariant), or purely a Finance-internal accounting choice?
4. Does the trade-off between a longer pre-issuance payment-risk window (lower refund exposure, worse user experience/time-to-access) get decided by Governance, Product, or jointly?

---

## 10. What remains blocked after these two decisions

Resolving revenue recognition (B) and refunds (N) — even fully, with all the parameters in §7–§9 answered — **does not by itself unblock implementation.** Per the dependency diagram in §5, still open and untouched by this brief:

- **Settlement asset (L)** — an independent, equally-upstream blocker; not addressed here.
- **Authoritative service-proof attribution (Stage 6)** — the companion brief's Track B found the only candidate proposal has unaddressed internal gaps (no duplicate-service prevention, no specified cross-check against redemption truth); Model C/Hybrid's reward-pool funding depends on this existing, and it does not yet.
- **Accounting persistence, replication, recovery (R, S, T)** — this brief clarifies what the ledger *shape* needs to be (one ledger under A/B, two under the Hybrid) but does not design the actual store, schema, durability, or replication mechanism for either.
- **Reward formula (H) and reputation function (I)** — this brief fixes what "revenue" means for H's inputs but does not supply the formula itself or the deterministic reputation function the source explicitly withholds.
- **Ticket format contradictions** (`tier` linkability, relative expiry) — untouched, independent of money-path decisions.
- **Thresholds (X), committee membership (W)** — untouched.
- **External cryptographic review** for threshold signing and cross-shard replay — untouched, and per the companion brief's Track F.5, the ADR's own text is ambiguous about whether this blocks prototype-level nullifier-CAS work or only the accounting/settlement path; this brief does not resolve that ambiguity either.

---

## FINAL STATUS: **POLICY DECISION REQUIRED**

Not "READY FOR APPROVAL." This brief resolves the two questions it was asked to resolve to a **recommended direction** (§6) that is internally consistent and explicitly grounded in the ADR's own stage structure — but it stops short of a numeric, sign-off-ready package, because several of §7–§9's questions (reserve sizing, payment-risk-window length, breakage-recognition timing, actual processor chargeback-window research, jurisdictional escheat exposure) have no source-given values and would require inventing policy to fill in, which this task explicitly prohibits. What is ready is a well-supported direction for Finance, Legal, and Governance to evaluate and parameterize — not a finished, approvable policy.

---

*End of brief. No source code, ADR, or decision matrix was modified. No commit or push was performed as part of this task.*
