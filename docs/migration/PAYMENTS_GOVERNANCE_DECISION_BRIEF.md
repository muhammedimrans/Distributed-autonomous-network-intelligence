# Payments Governance Decision Brief

| | |
|---|---|
| **Status** | **B′ SELECTED — PENDING LEGAL/FINANCE APPROVAL** |
| **Previous status** | Blocked — architecturally incomplete |
| **Companion to** | `PAYMENTS_FINAL_ADR.md` (PAY-001 Rev 2) |

> **Provenance note.** A prior `PAYMENTS_GOVERNANCE_DECISION_BRIEF.md` is referenced as authoritative but **was not available in this session.** This is a fresh canonical version reflecting the B′ direction. If the earlier version contains governance content not represented here, it must be reconciled before sign-off — this document should not be assumed to have absorbed it.

---

## 1. What changed

The Payments programme was previously blocked on **service attribution**: no way to prove a specific Guard delivered service for an anonymously redeemed ticket without creating a payer→ticket→session→Guard linkage. That problem was correctly judged unsolvable by cryptography alone where all evidence is authored by parties that benefit from lying.

**B′ removes the problem rather than solving it.** Payment becomes a transfer, not an attestation. The Guard's possession of spent increments is the consideration for service, not evidence about it. Nothing needs to be proven, so nothing needs to be provable.

**Status moves from blocked to selected-pending-approval.** The remaining gates are legal, finance, and governance — not cryptographic research.

---

## 2. Decisions requiring governance sign-off

| # | Decision | Notes |
|---|---|---|
| **G-1** | **Adopt B′** as the payments architecture | Contingent on L1 |
| **G-2** | **Adopt the principal commercial model** — Zero as service provider, Guards as subcontracted operators | Carries a materially different liability posture: Zero becomes the service provider for abuse reports and law-enforcement process. **This is a business decision arriving via a payments question and deserves to be made on its own merits** |
| **G-3** | **Adopt PG-5 Option B** — independently operated DAs under formal administration mandate, with the administrative / trust-anchor function split | |
| **G-4** | **Amend frozen Property 9** — permit a contractor payout register containing no user data | ADR §5.9 |
| **G-5** | **Amend frozen B-4** — zero state and zero network calls on the **connect path**; bounded increment accumulation is an authorized exception with a retention limit | ADR §5.10 |
| **G-6** | **Freeze the two anti-Sybil conditions** — per-increment `α` enforcement; **no volume-proportional subsidy, ever** | ADR §6 |
| **G-7** | **Reject per-hop client payment** | ADR §9 |
| **G-8** | **Retain Option A as a live fallback**, not archived | ADR §14 |

---

## 3. Governance actions required

| # | Action | Owner | Gated? |
|---|---|---|---|
| A-1 | Draft the DA administration mandate — scope limited to administrative functions, explicitly excluding trust-anchor direction | Governance + Legal | Must precede counsel engagement |
| A-2 | Publish DA operator eligibility and independence criteria, including exclusion from issuance and committee roles | Governance | No |
| A-3 | Define DA term, rotation and termination so no unilateral termination can reach a signing threshold | Governance | No |
| A-4 | **Recruit DA operators against the independence criteria** | Operations | **No — longest lead item in the programme. Start now** |
| A-5 | Recruit issuance-federation and redemption-committee operators | Operations | No; gates thresholds (X) |
| A-6 | Audit all public material for marketplace language | Product | No |
| A-7 | Reframe decentralization messaging as a privacy/trust property | Product | No |
| A-8 | Reframe the 50/50 split from revenue *sharing* to a treasury allocation funding a contracted service rate | Governance | No |
| A-9 | Retire "Relay Operator Pool" as external-facing language | Product | No |
| A-10 | Publish the governance structure — the decentralization claim now depends on it being verifiable rather than asserted | Governance | After A-1…A-3 |

**A-1 must precede counsel engagement.** The mandate is the evidence on which the principal characterization rests; counsel cannot assess an instrument that does not exist.

**A-4 depends on nothing and gates the threshold decisions.** It should start immediately regardless of where the legal questions land.

---

## 4. What remains blocked

| Blocker | Type | Reverses B′? |
|---|---|---|
| **L1 — instrument characterization** | Legal | **Yes — the only one** |
| Revenue-recognition trigger | Finance | No |
| Settlement asset | Finance + Legal | No — but gates implementation |
| Refunds / chargebacks | Legal + Finance | No — blocks revenue-bearing launch |
| Restart/recovery for the settlement register | Implementation | No |
| DA implementation structure audit | Implementation | No |
| S1–S6 security review | Security | No — blocks production |
| P1–P10 protocol decisions | Protocol | No — structural form of all of P1–P10 now decided (P8 retention lifecycle and P9 version migration closed most recently); all numeric values remain open |

---

## 5. What may proceed now

Freezing the amended property set subject to sign-off; non-revenue-bearing prototype behind a feature flag; the DA implementation structure audit; the public-material audit; drafting the mandate and independence criteria; **DA and federation operator recruitment**.

## 6. What must not proceed

Any revenue-bearing deployment; any accounting or settlement implementation; any threshold signing beyond prototype pre-audit; wiring `economics.rs`, `proof_of_relay.rs`, or `accounting.rs` into B′; commissioning the existing external cryptographic review as written.

---

## 7. The honest tension governance should be aware of

Two items are genuine trade-offs rather than clean wins, and both should be decided deliberately rather than absorbed:

1. **Principal status concentrates liability in Zero.** Exit-traffic consequences, abuse reports and legal process move from independent operators to Zero. This may help operator recruitment — operators face less exposure — but it is a real change in posture.

2. **The trust-anchor carve-out that preserves security is the same fact a regulator might read as showing Zero does not control its subcontractors.** This is the central legal question in PG-5 Option B and should go to counsel alongside the mandate draft, not after it.

---

# STATUS: **B′ SELECTED — PENDING LEGAL/FINANCE APPROVAL**

- Payments architecture/design: finished.
- Payments prototype: finished.
- Payments live integration validation: pending.
- Production Payments: still gated by legal/finance/security/PG-5.
