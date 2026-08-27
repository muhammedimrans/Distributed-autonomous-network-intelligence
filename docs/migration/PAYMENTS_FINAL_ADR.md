# ADR PAY-001: Zero Protocol Payments & Anonymous Access Architecture

| | |
|---|---|
| **ADR ID** | PAY-001 |
| **Revision** | 2 — B′ consolidation (supersedes Revision 1) |
| **Status** | **B′ SELECTED — PENDING LEGAL/FINANCE APPROVAL** |
| **Security status** | **CANDIDATE ARCHITECTURE — NOT PRODUCTION APPROVED** |
| **Implementation** | **NOT AUTHORIZED** beyond flagged, non-revenue-bearing prototype |
| **Primary reversal gate** | L1 — legal characterization of the increment |
| **Fallback** | Option A — **LIVE**, not archived |

**This revision replaces Revision 1's service-attribution architecture as the primary payment mechanism.** Revision 1 material is retained as Option A fallback (§14). Nothing in this document constitutes legal advice or a legal opinion.

---

## 0. Provenance and source availability

**Documents used:** `PAYMENTS_FINAL_ADR.md` (Rev 1), `PAYMENTS_ACCOUNTING_DECISION_MATRIX.md`, `PAYMENTS_MASTER_ADR_AND_DECISION_PACK.md`, `PAYMENTS_BLOCKER_RESEARCH.md`, `PAYMENTS_SERVICE_ATTRIBUTION_CANDIDATE_DESIGN.md`, `PAYMENTS_FINAL_SERVICE_ATTRIBUTION_PROTOCOL_SPEC.md`, `PAYMENTS_EXTERNAL_CRYPTOGRAPHIC_REVIEW_PACKAGE.md`, `zero-payment-v4-research.md`, plus the B′ regulatory characterization research, the commercial-model decision, and the PG-5 governance decision produced in this engagement.

**Documents named as authoritative but NOT available in this session — their content is not reflected here:**

- `PAYMENTS_GOVERNANCE_DECISION_BRIEF.md`
- `PAYMENTS_REPOSITORY_IMPLEMENTATION_GAP_AUDIT.md`
- `PAYMENTS_REVENUE_AND_REFUND_DECISION_BRIEF.md`
- `PAYMENTS_SERVICE_PROOF_AND_SETTLEMENT_DECISION_BRIEF.md`
- `PAYMENTS_DEEP_RESEARCH_SERVICE_PROOF_AND_REWARDS.md`
- `PAYMENTS_SERVICE_ATTRIBUTION_CRYPTOGRAPHIC_RESEARCH_SPEC.md`
- `PAYMENTS_EXTERNAL_CRYPTOGRAPHIC_AUDIT_HANDOFF.md`

**Action required:** review these against this ADR. Where they contain decisions or findings not represented here, they must be reconciled before sign-off. This ADR should not be treated as having consolidated them.

---

## 1. Decision

Adopt **B′ — non-transferable service-consumption increments** as the Zero payments architecture, with **Zero as principal service provider** and **PG-5 Option B** directory-authority governance.

**Contingent on:** the legal gate at §12 and every governance sign-off at §18.

---

## 2. Architecture

```
CLIENT
  │  spends anonymous, non-transferable service-consumption increments
  │  incrementally, during the session
  ▼
ENTRY GUARD ── accumulates increments (bounded) ──▶ batch redemption
                                                        │
                                                        ▼
                                                    TREASURY
                                              per-increment rate α·P
                              ┌─────────────────────────┴─────────────────────────┐
                              ▼                                                   ▼
                    entry-Guard contracted                        interior Mix/Exit
                    service payment                               compensation pool
                    (ρ_entry share)                               (remaining share)
                                                                  gated on quality/
                                                                  admission measurement
```

**Client pays ONLY the entry Guard.** Interior compensation is allocated at the treasury. See §9 for the rejection of per-hop payment.

### 2.1 Why B′

The service-attribution problem is not solved by B′ — it is **removed**. Where the only evidence is authored by a coalition that benefits from lying, cryptography cannot establish the truth of the claim; that impossibility result stands and is not circumvented. B′ removes the blocker because **payment is a transfer, not an attestation.** There is no service claim to evaluate, so nothing needs to be provable.

Consequences: `ServiceEvidence` ceases to exist; bilateral signing, Merkle aggregation of evidence and the reconciliation inequality cease to exist; the observer layer ceases to be a payment mechanism; the compound Sybil-Guard-plus-Sybil-observer risk ceases to be a payment-integrity risk.

### 2.2 What remains authorized from Revision 1

Unchanged and carried forward: five-domain trust separation; threshold blind issuance; per-voucher ephemeral key binding; mixnet-mediated redemption; Guard-local ticket verification; Noise_IK proof-of-possession; hardware-wrapped vault with attestation at issuance only; 1-hour session lease; nullifier CAS.

---

## 3. Commercial model — Zero as principal

**Selected model:** Zero is the principal VPN service provider. Guards are subcontracted relay operators.

**This is the selected commercial model pending counsel confirmation. It is not legal approval.**

### Product evidence already supporting it

The customer buys a subscription from Zero; the payment relationship is with Zero; the customer uses Zero's client; the customer does not contract with a Guard, does not see Guard pricing, and cannot commercially select a Guard; the customer purchases "Zero network access"; Zero handles support, refunds, and the service relationship.

### Operator relationship to be documented as

```
Zero → contracted service specification → Guard/operator → service delivery to Zero
```

### Consistency requirement

Terms of Service, operator agreement, marketing, customer billing, revenue accounting, and operator payout must all be readable simultaneously without contradiction. **Marketing copy written before this decision is the most likely source of inconsistency** and must be audited. Marketplace, platform, broker, and "connect you with operators" framing must be removed.

Decentralization claims remain true and must be reframed as **privacy/trust** claims — no single party can break a user's privacy, including Zero — not as claims about commercial structure.

---

## 4. PG-5 — Directory Authority governance

**Selected: Option B.** Directory authorities are independently operated organizations acting under a formal administration mandate from Zero.

### 4.1 Mandatory function split

| Category | Functions | Governance |
|---|---|---|
| **Administrative** | Relay admission; capacity measurement; guard-set construction; probing; slashing; payout/rate application | Performed **on behalf of Zero**, under formal mandate |
| **Trust anchor** | Transparency-log signing; randomness beacon; consensus-document signing | **Independent of Zero and of the issuance federation**; threshold-signed; **not unilaterally alterable by Zero** |

**Rationale.** Collapsing DAs into Zero (Option A) would weaken key transparency, which closes targeted split-view deanonymization and works precisely because DAs are a domain independent of the issuer — reducing two independent checks to one. A genuinely independent community body (Option C) would place the party directing and paying operators outside the party contracting with the customer, defeating the principal model and cascading back into the regulatory characterization. Option B separates two function categories that were only ever bundled by convention.

### 4.2 Operator constraints

- DA operators **must not** simultaneously hold issuance-federation or redemption-committee roles.
- Trust-anchor functions must be threshold-signed across operators diverse enough that no unilateral Zero action alters an outcome.
- **Split the functions over the same or a larger operator set — never split the operator set itself**, or both threshold groups are weakened.

### 4.3 Design item required before any split

**Cross-document consistency.** If the consensus document currently carries both admission data and trust-anchor material under one signature, splitting produces two artifacts that can be paired inconsistently — a stale admin document with a current log root. The trust-anchor signature must cover a hash of the corresponding administrative document, or both must carry a shared monotonic epoch that clients verify. **This must be designed before the split, not discovered during it.**

### 4.4 Code-level status — VERIFIED: MAJOR REFACTOR REQUIRED

**The repository audit has now been performed** (`src/dirauth/{mod.rs,trust.rs,consensus.rs,intake.rs,sr.rs,verify.rs}`). Finding:

- `ConsensusDocument` (`consensus.rs`) bundles administrative fields (`relays`, `bandwidth_weights`, `families`, `network_attribution` — populated by `intake.rs::ingest_relay_descriptor`) and the trust-anchor field (`shared_random`, produced by `sr.rs`'s commit-reveal beacon) in **one struct under one `signatures: Vec<SignatureEntry>`**.
- `verify_consensus`/`verify_consensus_raw` (`verify.rs`) verify that single signature set against **one** `TrustedAuthoritySet` (`trust.rs`) — one k-of-n root key set, loaded from `dirauth_roots.toml`, failing closed if absent. There is no second, independently-scoped key set for trust-anchor material.
- **Answer to the decisive question:** yes — any DirAuth key in the single `TrustedAuthoritySet` that can sign the administrative content can, by construction, sign the trust-anchor content, because they are the same signature over the same document. No code-level boundary exists between the two function categories today.
- No slashing, capacity-measurement, guard-set-construction, or payout/rate-application code exists anywhere in source (confirmed by targeted search). A `crate::admission` module exists but implements relay-operator publication admission (a token allowlist gating `NodeAd` publication), not PG-5's DA-administrative guard-set/economic admission — the naming overlap is coincidental, not evidence of the administrative function.

**Conclusion: PG-5 Option B currently requires a major refactor**, not a configuration or key-relabeling change — confirmed, not merely presumed. See §6a of `PAYMENTS_IMPLEMENTATION_DECISION_MATRIX.md` for the minimum separation plan. `PG5_DA_IMPLEMENTATION_STRUCTURE_AUDIT.md`'s procedure is superseded by this direct verification; that document should be marked executed rather than pending.

---

## 5. Frozen properties

Amendment status marked for every item. Amendments at 5.9 and 5.10 **require explicit governance sign-off** (§18).

| # | Property | Status under B′ |
|---|---|---|
| 1 | Five-domain trust separation (payment, issuance federation, redemption committee, relay/mixnet, directory authorities) | **Unchanged** |
| 2 | Guard never receives a voucher, nullifier, or credential material | **Unchanged** |
| 3 | Device attestation never reaches a Guard | **Unchanged** |
| 4 | No entity holds both an issuance share and a committee share | **Extended** — DA operators additionally excluded from both (§4.2) |
| 5 | Publicly verifiable primitives only | **Unchanged** |
| 6 | Blindness information-theoretic at issuance | **Unchanged** |
| 7 | Payout per unit < marginal revenue per unit | **Strengthened** — now a per-increment treasury rate (§6) |
| 8 | Anonymous credentials are never revocable; bound exposure by expiry | **Unchanged** |
| 9 | No central redemption server or central payment database | **AMENDED — see 5.9** |
| B-4 | Guard verifies locally; zero state; zero network calls | **AMENDED — see 5.10** |

### 5.9 Amendment to Property 9

**Old wording:** "No central redemption server or central payment database."

**New wording:** *No centralized store may contain linkable payer, ticket, session, or user-redemption data. A contractor payout/settlement register containing only operator identity, balances, and settlement metadata is permitted.*

**Rationale.** The property targets a store joinable to user activity. The treasury register contains no user data of any kind and cannot be joined against anything user-facing; it is a contractor payout ledger. The old wording is broad enough that a reviewer could read B′ as violating it, so the amendment is required for accuracy, not convenience.

### 5.10 Amendment to B-4

**Old wording implied:** the Guard sees a ticket, holds zero state, and makes zero network calls.

**New wording:** *The Guard holds zero state and makes zero network calls **on the connect path**. Bounded accumulation of increments during a session is an authorized, bounded exception. Retention limits must be defined (P8).*

**Rationale.** Connect-path behaviour is unchanged — ticket verification remains one local check with no network call. Accumulation and periodic redemption are new and must be recorded as such rather than left implied.

### 5.11 New frozen properties (from §6)

| # | Property |
|---|---|
| 12 | `α` is enforced **per increment** at redemption/payout |
| 13 | **No volume-proportional subsidy may ever exist** |

---

## 6. Anti-Sybil structural invariant

```
increment cost        = P
increment redemption  = α · P        with  α < 1
```

**Frozen conditions — both required, neither optional:**

1. **`α` is enforced per increment at redemption/payout.** Not an epoch target, not an average.
2. **Quality factors may only allocate the existing `α·P`.** They may never scale it.
3. **Role shares may only partition the existing `α·P`.** They must sum to 1.
4. **No volume-proportional subsidy may ever exist.** Any subsidy proportional to increments collected inverts the entire argument silently. Subsidy must be gated on quality/admission measurement and capped as a fraction of treasury.

**Effect.** A client and Guard under common control that move increments without service spend `P` and recover at most `α·P`, losing `(1−α)·P` at every volume. More fundamentally, there is no pro-rata pool on the client-payment path to farm — a Guard receives exactly what clients spent with it.

**The numerical value of `α` is NOT decided.** See F-4.

> **Implementation note for reviewers:** condition 4 is the most likely to be eroded later by a well-intentioned bootstrapping bonus. It must be commented at the point of implementation.

---

## 7. Accounting model

> **Accounting is SIMPLIFIED, not eliminated.**

### Removed under B′
ServiceEvidence accounting; service-evidence Merkle aggregation; reward-accrual ledger; service-proof reconciliation; client+Guard service-attestation accounting; reward-formula evaluation as a payment input; reputation as a payment input; epoch close as a computation.

### Still required

| # | State | New? |
|---|---|---|
| 1 | Spent-increment / nullifier registry | No — existing committee machinery, higher rate |
| 2 | Per-Guard redeemable balance | **Yes** |
| 3 | Payout idempotency log | **Yes** |
| 4 | Aggregate issuance totals per key epoch | No |
| 5 | Deferred-revenue / accounting aggregate | No |
| 6 | Interior allocation + quality/probe state | No |
| 7 | **Interior pool ledger / epoch allocation state** — accumulates `ρ_interior·α·P` per epoch, disbursed per relay as `w_i` (P6) becomes available at epoch close | **Yes** — newly named explicitly; see `PAYMENTS_IMPLEMENTATION_DECISION_MATRIX.md` §6 (I-9) for the data-model design |

Epoch close becomes a **balance snapshot**, not a computation.

**Restart/recovery for the settlement register remains a required, unresolved design item.** It is not satisfied by any existing component.

---

## 8. Security review scope

**Status: CANDIDATE ARCHITECTURE — NOT PRODUCTION APPROVED.**

### Do not commission the existing external review as written
`PAYMENTS_EXTERNAL_CRYPTOGRAPHIC_REVIEW_PACKAGE.md` reviews the ServiceEvidence construction, which B′ removes. Commissioning it now risks paying for analysis of a superseded design. **If L1 fails it becomes correct again** (§14).

### Narrowed B′ review scope

| # | Item |
|---|---|
| S1 | Threshold DKG and share refresh (required under either option) |
| S2 | Increment lock / transfer construction and key binding |
| S3 | Optimistic double-spend semantics and its loss bound |
| S4 | Ticket / increment linkability |
| S5 | Shard-mapping consistency (re-scoped from "cross-shard replay" — Zero has no cross-shard transaction) |
| S6 | Guard redemption timing decorrelation |

### Additionally retained
Logging/privacy review; key-compromise procedures; theft exposure; recovery; concurrent redemption.

### Dropped from scope
Service-attribution construction; bilateral evidence soundness; client+Guard collusion bound; Guard+observer collusion; multi-observer threshold failure; Sybil-Guard + Sybil-observer compound risk; Merkle aggregation soundness for evidence; observer selection independence; reconciliation inequality.

---

## 9. Per-hop client payment — DECIDED NEGATIVE

**No direct client payments to Mix1, Mix2, or Exit.**

Three independent reasons, any one sufficient:

1. **Cross-hop correlation.** Increments arriving at multiple hops on a correlated cadence from one client wallet give colluding hops a handle for circuit correlation. Preventing hop-to-hop correlation is the primary security property of a mixnet.
2. **No client observability of interior faults.** The client observes only that the circuit degraded; it cannot identify the responsible hop and so cannot withhold selectively. An honest Mix1 would lose revenue for Exit's misbehaviour.
3. **Interior compensation belongs at treasury level**, gated on quality/admission measurement.

Interior non-forwarding is detected by loop probes, which the Loopix-style architecture already produces.

---

## 10. Observer / measurement mechanisms

| Use | Status |
|---|---|
| Primary payment proof | **NOT USED** |
| Quality measurement | Retained |
| Admission | Retained |
| Subsidy gating | Retained |
| Capacity measurement | Retained |

**Proof of Backhaul is NOT a payment-proof mechanism for Zero.** It measures a prover's link capacity under challenge in a two-role model (prover, challengers) with no customer party; Zero's attribution problem was three-role. It **is** potentially useful for the interior quality/subsidy path, where the relationship is genuinely two-role and its formal `f`-of-`n` corrupted-challenger bound applies cleanly.

---

## 11. Open protocol decisions — STRUCTURE CLOSED, NUMBERS NOT YET APPROVED

**No numeric values are invented. Structural (qualitative) decisions below are closed; every numeric parameter they reference remains open and gated as marked.**

| # | Decision | Structural status | Numeric status |
|---|---|---|---|
| P1 | Increment denomination | **DECIDED** — single, fixed denomination network-wide (multiple/continuous denominations would recreate the tier-linkability defect at every spend) | OPEN — FINANCE (F-4-adjacent) |
| P2 | Increment size / interval | **DECIDED** — hybrid: hard time threshold OR hard byte threshold, whichever fires first, closes exactly one increment at full value `P` regardless of trigger; both caps mandatory (neither alone is sufficient — one bounds Guard resource-hold, the other bounds value-per-price); byte counter is transient, per increment, per Guard-stream; thresholds are network-wide constants | OPEN — needs real session duration/volume distributions (testnet-measured) |
| P3 | Lock / transfer construction and key binding | **DECIDED** — binds to the Guard's existing long-term relay identity key (reuse of the existing dual-sign pattern), with bilateral client+Guard spend authorization; unbound/bearer construction explicitly disqualified as incompatible with non-transferability | — (construction, not a numeric parameter) |
| P4 | Optimistic acceptance limit | **DECIDED** — small, fixed, per-(client-credential, Guard)-pair optimistic window, locally enforced with no network call, reconciled at batch redemption; sets the double-spend loss bound jointly with P10 | OPEN — `K`, gated on F-7 (Finance loss-budget approval) and S3 (security review) |
| P5 | Treasury role shares `ρ` | **DECIDED** — `ρ = {ρ_entry, ρ_interior}`, normalized, sums to 1, partitions `α·P` only (never scales it) | OPEN — FINANCE (F-4-adjacent) |
| P6 | Interior quality-gating function | **DECIDED** — conjunctive combination of independent PoB-style probing and real-signature adjacent-hop bilateral receipts, producing `w_i ∈ [0,1]` with `Σw_i ≤ 1`; `interior_payout_i = ρ_interior·α·P·w_i`; reputation and client-linked signals excluded by construction; fails closed on missing/insufficient evidence; `proof_of_relay.rs`'s existing placeholder-signature path is not reused as-is | OPEN — probe frequency, minimum evidence threshold, normalization parameters; SECURITY REVIEW required |
| P7 | Redemption batching, cadence, timing decorrelation | **DECIDED** — epoch-aligned primary anchor with bounded randomized jitter; shares its epoch boundary with P10's cumulative-rebuild reset | OPEN — epoch length, jitter window; SECURITY REVIEW (S6) |
| P8 | Guard-side retention limit (required by amendment 5.10) | **DECIDED** — four-state local lifecycle per accepted increment (PENDING → BATCHED → REDEEMED / QUARANTINED), orthogonal to P4/P10's transient acceptance-rate state; raw signed material deleted immediately on REDEEMED (aggregate `GuardBalanceLedger` balance is the only thing that survives); QUARANTINED (disputed/rejected) material retained only for a bounded window then deleted; an absolute backstop escalates any PENDING/BATCHED record older than `epoch_of_accrual + N_grace` epochs to QUARANTINED, sharing P7's epoch anchor, so retention cannot grow unbounded even under a permanently unreachable treasury; enforceable entirely locally, no synchronous treasury/committee lookup required | OPEN — `N_grace` (retry/dispute-window length); shares its structural class with P9's grace window |
| P9 | Increment/receipt version migration for unspent increments | **DECIDED** — version is carried by a versioned domain-separation tag embedded directly in the signed message (already present in the prototype as `"zero-bprime-increment-v1"`/`"zero-bprime-receipt-v1"`), not a separate field; because the tag is part of the signed bytes, cross-version replay and downgrade are prevented by construction (an old-tag signature is cryptographically meaningless under new-tag verification, and a Guard that has upgraded never signs under an old tag again); activation is a network-wide, coordinated flag-day at an epoch boundary — never per-Guard, never mid-epoch — coordinated via the same administrative/consensus mechanism already responsible for other network-wide parameter application (PG-5 §4.1); exactly one version is ever active for **new acceptance**; at most one immediately-prior version may remain active **redemption-only** during a bounded grace window (same structural class as P8's `N_grace`); rollback is implemented as a forward migration to a newly-tagged version, never a reversion to an old tag; version migration is kept independent of P1 — a version bump never implicitly changes what `P` is worth | OPEN — grace-window length; the specific network mechanism that formally triggers activation (implementation/governance detail) |
| P10 | Concurrency semantics | **DECIDED** — simultaneous streams bounded by `C = circuit_count()` (1 for L1/L2, 3 for L3 — source-evidenced from `daemon.rs`/`privacy.rs`, not designed); cumulative unreconciled rebuild streams bounded by `R`, reset at the earlier of session end or the epoch boundary shared with P7; no cross-Guard increment transfer (each increment bound to one Guard by P3); `MAX_LOSS = (C+R)×K×P` per reconciliation window (algebraically `C·K·P + R·K·P`, additive form retained for analytic separability); K and R are **uniform across all privacy levels** — a level-dependent K/R would require either an explicit privacy-level disclosure to the enforcing Guard or unreliable inference, either of which creates a new fingerprint that does not exist today; any exposure asymmetry between L3 and L1/L2 is addressed at pricing/treasury-allocation, not by varying security parameters | OPEN — `R`; SECURITY REVIEW (S3) must review the complete state machine including reset-boundary correctness |

### Carried forward, still unresolved
- `tier` field in the ticket — **linkability defect**, not a preference
- Relative expiry — **reveals redemption time**; epoch-aligned absolute expiry proposed
- Guard-set size — source says 16; derived work argues 16 is a fingerprint and too small for the gossip mesh
- Device binding — per-voucher ephemeral X25519 (Architecture A primitive) vs. secure splitting; current reading is the former, **confirmation required**

---

## 12. Legal gate

### L1 — the primary reversal gate

> Does the B′ instrument qualify as a restricted-purpose, non-transferable service-consumption credit rather than regulated stored-value, e-money, money-transmission, or payment activity in target jurisdictions?

**Current research status: PLAUSIBLY SERVICE CREDIT — COUNSEL CONFIRMATION REQUIRED.**

**This ADR does not state that B′ is legally compliant.** Qualified counsel per jurisdiction is required.

### Established design facts supporting the characterization
Non-transferable; no user cash redemption; no user-to-user transfer; no Guard-to-Guard transfer; Zero-only service use; no external merchant acceptance; Guard identity locked; no secondary market; treasury-only redemption.

### Facts creating risk
The Guard leg is a **pay-out** to a counterparty; `α·P` is a determinate money value whether or not displayed; Zero holds prepaid customer funds; anonymous issuance removes KYC capability; the design is cross-border while several exclusions are jurisdiction-bounded.

### Decisive dependency
**The characterization depends heavily on the principal-vs-marketplace model.** The commercial decision is that Zero operates as principal and Guards are subcontractors (§3). **Counsel must validate this.**

### Jurisdictions requiring specific analysis
India (draft 2026 PPI directions carve marketplaces out of the closed-system exemption), EU, UK, US, and any other target jurisdiction.

### Separate analysis
**Settlement asset.** If crypto or stablecoin is used, a separate regulatory analysis applies regardless of how the service-credit question lands.

| # | Gate |
|---|---|
| L1 | Instrument characterization — **primary reversal gate** |
| L2 | Escheatment / unclaimed property treatment per jurisdiction |
| L3 | Refunds and chargebacks, given that issued vouchers cannot be clawed back |

Additional counsel questions from the commercial-model and PG-5 analyses are tracked in `PAYMENTS_IMPLEMENTATION_DECISION_MATRIX.md`.

---

## 13. Open finance decisions

**No values invented.** Settlement asset; settlement cadence; minimum payout; dust handling; final `α` value; whether the `α` base is gross or net of fees; refunds and chargebacks; breakage; revenue-recognition trigger; principal vs. agent accounting presentation; interior subsidy accounting treatment; accepted double-spend loss budget.

Tracked as F-1 … F-7 in the implementation matrix.

---

## 14. Option A fallback — LIVE

**Option A remains a live fallback. Its documents must not be deleted or archived.**

Retained and maintained:
- `PAYMENTS_SERVICE_ATTRIBUTION_CANDIDATE_DESIGN.md`
- `PAYMENTS_FINAL_SERVICE_ATTRIBUTION_PROTOCOL_SPEC.md`
- `PAYMENTS_EXTERNAL_CRYPTOGRAPHIC_REVIEW_PACKAGE.md`

**If L1 fails:** revert to Option A; the service-attribution review becomes relevant again; the existing cryptographic review package becomes active.

**Why B′ is not adjustable if L1 fails:** the mechanism *is* the transfer of something of value from client to Guard. There is no third variant behind it.

**Status line:** `FALLBACK — ACTIVE, contingent on L1. Do not archive. Re-validate if L1 is unanswered within one quarter.`

**Surviving components regardless of L1:** the observer / multi-challenger layer, repointed at quality and subsidy (§10); the adjacent-relay bilateral receipt model for interior hop measurement.

---

## 15. Repository code status — RE-VERIFIED THIS SESSION

Source was directly greped/read this session (`src/economics.rs`, `src/proof_of_relay.rs`, `src/accounting.rs`, `src/credentials.rs`, `src/double_spend.rs`, `src/link_handshake.rs`, `src/main.rs`, `src/lib.rs`). Findings below replace the earlier carried-forward, not-re-verified status.

| Module | Status | Evidence | Action |
|---|---|---|---|
| `economics.rs` | Fully unwired — **zero external callers found anywhere in `src/`** | `grep economics::` outside the file itself: no results | Do not delete; do not wire into B′ |
| `proof_of_relay.rs` | Fully unwired — **zero external callers**; placeholder signing (`sign_dummy`/`verify_dummy`) confirmed present | `grep proof_of_relay::` outside the file: no results; `sign_dummy`/`verify_dummy` present at lines 83/121 | Do not delete; not the B′ payment proof; must not be reused as-is for P6 (placeholder signatures, not real) |
| `accounting.rs` | **Live and actively wired** — called from `daemon.rs`, `node_loop.rs`, `main.rs`, `hs_listener.rs`, `operational_monitor.rs`, `node_ops.rs`, `alpha_validation.rs`, `forwarder.rs` | Direct call-site grep, 15+ call sites | Do not delete; implements the pre-B′ self-reported/capacity-based model, not B′'s ledger; do not wire into B′ as-is |
| `credentials.rs` / `double_spend.rs` / `link_handshake.rs` | **Internally connected to each other** (`link_handshake.rs` imports both `credentials::` and `double_spend::DoubleSpendRegistry`) **but disconnected from the live daemon path** — no caller in `daemon.rs`, `node_loop.rs`, or `main.rs` | Direct call-site grep | Evaluate for primitive reuse only (e.g. blind-issuance / nullifier patterns); do not activate as the B′ payment path |

**The DA implementation split (§4.4) has now been verified directly — see the updated §4.4** above; it is no longer a separate pending action.

---

## 16. V3 network runtime context — SEPARATE

**This ADR is separate from the V3 network runtime. V3 operational limitations do not affect the Payments architecture decision and must not be mixed into it.**

| | |
|---|---|
| V3 runtime | **IMPLEMENTATION SUBSTANTIALLY COMPLETE** |
| 4-node testnet | **PASS WITH LIMITATIONS** |

**Live validation established:** real Guard/Mix1/Mix2/Exit topology; real signed consensus distribution; V3 capability advertisement; real four-hop circuits; TUN/SOCKS5 dispatch into the V3 path; real V3 handshakes.

**Remaining testnet limitations:** unstable sandbox environment and reboots; incomplete sustained UDP validation; incomplete long-running health-recovery evidence; incomplete live mixing timing capture; incomplete replay reinjection test; incomplete full circuit-rotation validation; incomplete long-duration failure matrix; previously observed external TCP delivery limitations.

---

## 17. Implementation gate

**Production payment and reward implementation is NOT AUTHORIZED.**

### May proceed now
- Freezing §5 properties, including amendments 5.9 and 5.10, subject to sign-off
- Non-revenue-bearing prototype behind a feature flag
- The DA implementation structure audit (§4.4)
- Public-material audit for marketplace language (§3)
- Drafting the DA administration mandate and operator independence criteria
- **DA operator recruitment — longest lead item in the programme; does not depend on any gate**

### Must not proceed
- Any revenue-bearing deployment
- Any accounting or settlement implementation
- Any threshold signing beyond prototype, pre-audit
- Wiring `economics.rs`, `proof_of_relay.rs`, or `accounting.rs` into B′

---

## 18. Sign-off

| Role | Scope | Status |
|---|---|---|
| Protocol architecture | B′ architecture; §5 frozen list; **amendments 5.9 and 5.10**; PG-5 function split | ☐ |
| Cryptography (external) | S1–S6 | ☐ |
| Finance | Revenue recognition; `α`; reward pool base; settlement | ☐ |
| Legal / Compliance | **L1**, L2, L3; principal model validation | ☐ |
| Governance | Thresholds; committee and DA membership; reward parameters | ☐ |
| Operations | DA and federation operator recruitment and independence | ☐ |

**PAY-001 Revision 2 is not in effect until all six sign-offs are recorded.**

---

## 19. Document control

| Document | Status |
|---|---|
| `PAYMENTS_SERVICE_ATTRIBUTION_CANDIDATE_DESIGN.md` | **Superseded as primary payment mechanism by B′; retained as Option A fallback.** Observer layer remains current for quality/subsidy |
| `PAYMENTS_FINAL_SERVICE_ATTRIBUTION_PROTOCOL_SPEC.md` | **Superseded as primary payment mechanism by B′; retained as Option A fallback** |
| `PAYMENTS_EXTERNAL_CRYPTOGRAPHIC_REVIEW_PACKAGE.md` | **Do not commission as written.** Retained; becomes active if L1 fails |
| `PAYMENTS_MASTER_ADR_AND_DECISION_PACK.md` | Historical. Its "primary blocker: service attribution" conclusion is **superseded** — B′ removes the blocker |
| `zero-payment-v4-research.md` | Historical research. Architecture B recommendation stands; ticket sketch contains known defects (§11) |
| `PAYMENTS_BLOCKER_RESEARCH.md` | Current. Basis for the B′ direction |
| B′ regulatory characterization research | Current. Basis for §12 |
| B′ commercial model decision | Current. Basis for §3 |
| PG-5 governance decision | Current. Basis for §4 |
| `PG5_DA_IMPLEMENTATION_STRUCTURE_AUDIT.md` | Current. Audit **not performed**; procedure ready |

**Historical documents retain their original conclusions and are not rewritten.** Cross-references are added here rather than by editing them.

---

# FINAL STATUS: **B′ SELECTED — PENDING LEGAL/FINANCE APPROVAL**

- Payments architecture/design: finished.
- Payments prototype: finished.
- Payments live integration validation: pending.
- Production Payments: still gated by legal/finance/security/PG-5.
