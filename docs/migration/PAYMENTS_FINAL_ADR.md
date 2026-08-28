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

### 4.4 Code-level status — NOT VERIFIED

**No claim of code-level compatibility is made.** The repository audit determining whether administrative and trust-anchor functions currently share an authority identity, keys, modules, or processes **has not been performed** — no source was accessible. The decisive open question: *can any single Zero-controlled key unilaterally produce a trust-anchor statement?* Until answered, PG-5 Option B is an architectural decision, not an implemented state. See `PG5_DA_IMPLEMENTATION_STRUCTURE_AUDIT.md`.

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

## 11. Open protocol decisions — NOT YET APPROVED

**No values are invented. Blank means undecided.**

| # | Decision |
|---|---|
| P1 | Increment denomination |
| P2 | Increment size / interval |
| P3 | Lock / transfer construction and key binding |
| P4 | Optimistic acceptance limit (sets the double-spend loss bound; pairs with F-7) |
| P5 | Treasury role shares `ρ` |
| P6 | Interior quality-gating function |
| P7 | Redemption batching, cadence, timing decorrelation |
| P8 | Guard-side retention limit (required by amendment 5.10) |
| P9 | Ticket / increment version migration for unspent increments |
| P10 | Concurrency semantics |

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

**Surviving components regardless of L1:** the observer / multi-challenger layer, repointed at quality and subsidy (§10); the adjacent-relay bilateral receipt model for interior hop measurement, detailed as follows (source: `src/proof_of_relay.rs`'s design, evaluated and preserved as concept only — see §15):

1. **Bilateral min reconciliation.** Each of two adjacent relays reports its own cell count for the link between them; the verified claim for that link is `min(claimed_sent, claimed_received)` across the counter-signed pair — a unilateral claim without a matching counter-signature verifies to zero.
2. **Adjacent-relay-only attribution.** A relay attests only to traffic exchanged with its immediate neighbor. No relay ever attests to anything about a full circuit, a client, or any hop beyond that one neighbor.
3. **Capacity-normalized anti-fraud.** Claimed transfer is bounded against independently probed capacity (DirAuth active measurement) via a bounded overage factor, so a colluding pair cannot simply agree to inflate their mutual claim past what their measured capacity could plausibly support.
4. **Privacy property.** Because attestation is strictly adjacent-relay-to-adjacent-relay, no relay ever needs to see or claim knowledge of the full circuit — this is the same privacy boundary the rest of the onion-routing design already depends on, not a new exception to it.
5. **Implementation warning.** The existing `sign_dummy`/`verify_dummy` functions in `src/proof_of_relay.rs` are **not** the retained design — they are an unaudited SHA-256 keyed-hash placeholder, never a real signature scheme, and were never intended to ship. Any future implementation of this concept must use the codebase's real signature primitives (`crypto::dual_sign` / `crypto::ed25519_sign`).

---

## 15. Repository code status

**Verified against source** (2026-08-27, this session's dead-code audit / primitive-reuse evaluation / governance-decision sequence — supersedes the "not re-verified" caveat this section previously carried).

| Module | Status | Action |
|---|---|---|
| `economics.rs` | Production-dead; no reusable helper; its sublinear subsidy model conflicts with B′'s frozen G-6 ("no volume-proportional subsidy, ever") | **RETIRED / pending code deletion** — ADR 0017 updated accordingly; do not wire into B′ |
| `proof_of_relay.rs` | Production-dead as implementation; `sign_dummy`/`verify_dummy` is not reusable | **IMPLEMENTATION RETIRED / CONCEPT RETAINED** — adjacent-relay bilateral receipt model retained per §14 above; not the B′ payment proof |
| `accounting.rs` | Active production (7+ live callers: `daemon.rs`, `node_loop.rs`, `forwarder.rs`, `hs_listener.rs`, `main.rs`, `operational_monitor.rs`, `alpha_validation.rs`, `node_ops.rs`); unrelated to any Payments ledger, legacy or B′ | **ACTIVE PRODUCTION / MUST RETAIN** — not a retirement candidate; not the B′ ledger |
| `credentials.rs` | Production-dead; no reusable primitive; `U2048` engine has a demonstrated correctness bug and an unaudited timing side-channel | **RETIRED / pending code deletion** — ADR 0015 updated accordingly |
| `double_spend.rs` | Production-dead; sole consumer (`link_handshake.rs`) is itself dead; duplicates functionality `payments_bprime`'s nullifier registry already provides | **RETIRED / pending code deletion** — ADR 0015 updated accordingly |
| `link_handshake.rs` | Production-dead; fully superseded by the live V3 handshake (`handshake_engine.rs`/`handshake_runtime.rs`) | **RETIRED / pending code deletion** — ADR 0015 updated accordingly |

**"Retired" here records the governance decision that these implementations are not part of the B′ or V3 architecture and are not authorized to be wired into either.** It does not mean the source has been deleted — `credentials.rs`, `double_spend.rs`, `link_handshake.rs`, `economics.rs`, and `proof_of_relay.rs` all remain present in the repository unchanged. Actual source/test deletion is a separate, not-yet-authorized implementation task, gated on the §18 sign-off table below (see also each retired module's ADR: `document/decisions/0015-phase-7-anonymous-credentials-and-blind-signatures.md` §6, `document/decisions/0017-phase-9-economics-and-accounting.md` §4).

**The DA implementation split must be verified separately before any code-level claim is made** (§4.4).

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
