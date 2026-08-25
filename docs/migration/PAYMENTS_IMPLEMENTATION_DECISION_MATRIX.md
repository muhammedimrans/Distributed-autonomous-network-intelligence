# Payments Implementation Decision Matrix

**The single implementation planning document for PAY-001 Rev 2 (B′).**
**Status: B′ SELECTED — PENDING LEGAL/FINANCE APPROVAL**

**No values are invented.** Blank means undecided.

| Class | Meaning |
|---|---|
| **DECIDED** | Approved direction; ratification only |
| **OPEN** | Protocol or product decision required |
| **LEGAL** | Requires qualified counsel |
| **FINANCE** | Requires accountant or finance sign-off |
| **SECURITY REVIEW** | Requires external cryptographic review |
| **IMPLEMENTATION** | Design and build; no external gate |

---

## 1. Decided — no further decision required

| Item | Reference |
|---|---|
| B′ as the payments architecture | ADR §1 |
| Client pays only the entry Guard | ADR §2 |
| Per-hop client payment rejected | ADR §9 |
| ServiceEvidence removed from the payment mechanism | ADR §2.1 |
| Observer layer not a payment proof; retained for quality/admission/subsidy | ADR §10 |
| Proof of Backhaul not a payment proof; candidate for interior quality/subsidy | ADR §10 |
| `α < 1`, enforced per increment at payout | ADR §6 |
| Quality factors allocate only; role shares partition only | ADR §6 |
| **No volume-proportional subsidy, ever** | ADR §6 |
| Zero as principal; Guards as subcontractors *(pending counsel)* | ADR §3 |
| PG-5 Option B with administrative/trust-anchor split | ADR §4 |
| DA operators excluded from issuance and committee roles | ADR §4.2 |
| Reputation is not a payment input | Matrix I |
| Accounting simplified, not eliminated | ADR §7 |
| Option A retained as live fallback | ADR §14 |
| Existing external crypto review not to be commissioned as written | ADR §8 |

---

## 2. Protocol decisions — P1–P10

| # | Decision | Class | Depends on | Blocks | Notes |
|---|---|---|---|---|---|
| **P1** | Increment denomination | OPEN | — | P2, P9 | Single denomination recommended; multiple denominations partition the anonymity set |
| **P2** | Increment size / interval | OPEN | P1 | P4, P7, R-load | Trades client exposure to a bad Guard against spend-registry load |
| **P3** | Lock / transfer construction and key binding | OPEN | — | S2 | Public-key-locked transfer; whether the lock binds the long-term relay identity or an epoch key |
| **P4** | Optimistic acceptance limit | OPEN | P2 | F-7, S3 | **Directly sets the accepted double-spend loss bound** |
| **P5** | Treasury role shares `ρ` | OPEN | F-4 | P6 | Must sum to 1; may only partition `α·P` |
| **P6** | Interior quality-gating function | OPEN | P5 | — | Deterministic and fully specified; replaces the old reputation weight |
| **P7** | Redemption batching, cadence, timing decorrelation | OPEN | P2 | S6 | Guard redemption timing must not correlate with spend timing |
| **P8** | Guard-side retention limit | OPEN | P2 | — | **Required by frozen-property amendment B-4** |
| **P9** | Increment version migration for unspent increments | OPEN | P1 | — | Exactly one active version network-wide; flag-day upgrade needs a migration path |
| **P10** | Concurrency semantics | OPEN | — | R | Whether one session may spend to two Guards simultaneously |

### Carried forward — unresolved from Revision 1

| # | Item | Class | Notes |
|---|---|---|---|
| **C-1** | Ticket `tier` field | OPEN | **Linkability defect, not a preference.** Must close before freezing the format |
| **C-2** | Relative expiry | OPEN | **Reveals redemption time.** Epoch-aligned absolute expiry proposed |
| **C-3** | Guard-set size | OPEN | Source says 16; derived work argues too small for gossip and a fingerprint |
| **C-4** | Device binding | OPEN | Per-voucher ephemeral X25519 vs. secure splitting. Current reading is the former; **confirm** |

---

## 3. Legal — L1–L3

| # | Question | Class | Reverses B′? |
|---|---|---|---|
| **L1** | Does the increment qualify as a restricted-purpose, non-transferable service-consumption credit rather than regulated stored-value, e-money, money-transmission or payment activity, in each target jurisdiction? | LEGAL | **YES — primary gate** |
| **L2** | Escheatment / unclaimed-property treatment of unredeemed value, per jurisdiction | LEGAL | No — blocks breakage recognition |
| **L3** | Refunds and chargebacks, given that issued vouchers cannot be clawed back | LEGAL | No — blocks revenue-bearing launch |

### Supporting counsel questions

| # | Question |
|---|---|
| L1-a | Does the principal structure hold in each target jurisdiction if fully documented? |
| L1-b | Does it hold under India's draft 2026 PPI "marketplace" definition specifically? |
| L1-c | Does the treasury→Guard leg constitute acquiring (EU/UK) or receiving money for transmission (US)? |
| L1-d | Does agent-of-payee (US) or the commercial-agent exclusion (UK) reach a **pay-out** leg? |
| L1-e | Does the settlement asset independently engage MiCA / VASP / CASP? |
| PG5-L2 | **Does the trust-anchor carve-out weaken the principal claim?** Raise alongside the mandate draft |
| PG5-L3 | Recharacterization risk — DA operators as agents of Zero for liability purposes |
| PG5-L6 | Liability allocation for admission, exclusion, and slashing decisions |

---

## 4. Finance — F1–F7

| # | Decision | Class | Depends on | Blocks |
|---|---|---|---|---|
| **F-1** | Revenue-recognition trigger — client spend (delivery) vs. Guard redemption (settlement) | FINANCE | — | R, S, T |
| **F-2** | Breakage method and documented basis, with no redemption history at launch | FINANCE | L2 | Reporting |
| **F-3** | Principal vs. agent presentation — gross or net | FINANCE | L1 | Reporting. **Must match the regulatory position** |
| **F-4** | Final `α` value, and whether the base is gross or net of fees, refunds, chargebacks, tax | FINANCE | — | P5 |
| **F-5** | Interior subsidy classification — cost of revenue or operating expense | FINANCE | — | Reporting |
| **F-6** | Settlement asset, cadence, minimum payout, dust handling | FINANCE + LEGAL | L1-e | **Implementation** |
| **F-7** | Accepted double-spend loss budget | FINANCE | P4 | P4 sign-off |

---

## 5. Security review — S1–S6

| # | Item | Class | Depends on |
|---|---|---|---|
| **S1** | Threshold DKG and share refresh | SECURITY REVIEW | X (thresholds), operator recruitment |
| **S2** | Increment lock / transfer construction | SECURITY REVIEW | P3 |
| **S3** | Optimistic double-spend semantics and loss bound | SECURITY REVIEW | P4, F-7 |
| **S4** | Ticket / increment linkability | SECURITY REVIEW | P1, C-1, C-2 |
| **S5** | Shard-mapping consistency | SECURITY REVIEW | — |
| **S6** | Guard redemption timing decorrelation | SECURITY REVIEW | P7 |

**Also retained:** logging/privacy review; key-compromise procedures; theft exposure; recovery; concurrent redemption.

**Sequencing:** do not commission until **L1 is answered**. If L1 fails, scope reverts to the Option A package.

---

## 6. Implementation — I1–I8

| # | Item | Class | Depends on |
|---|---|---|---|
| **I-1** | Spent-increment / nullifier registry at increment rate | IMPLEMENTATION | P2 |
| **I-2** | Per-Guard redeemable balance | IMPLEMENTATION | F-1 |
| **I-3** | Payout idempotency log | IMPLEMENTATION | F-6 |
| **I-4** | Restart / recovery for the settlement register | IMPLEMENTATION | I-2, I-3. **Required, unresolved** |
| **I-5** | **DA implementation structure audit** | IMPLEMENTATION | **None — run now** |
| **I-6** | Cross-document consistency binding for the DA split | IMPLEMENTATION | I-5. **Design before splitting** |
| **I-7** | Interior allocation + quality/probe state | IMPLEMENTATION | P6 |
| **I-8** | Public-material audit for marketplace language | IMPLEMENTATION | **None — run now** |

---

## 7. Governance / operations

| # | Item | Depends on |
|---|---|---|
| **A-1** | DA administration mandate draft | **Must precede counsel engagement** |
| **A-2** | DA operator eligibility and independence criteria | — |
| **A-3** | DA term, rotation, termination | A-2 |
| **A-4** | **DA operator recruitment** | **None — longest lead item. Start now** |
| **A-5** | Issuance-federation and committee operator recruitment | — |
| **X** | Thresholds `t`/`n` for federation, committee, and DA trust-anchor signing | A-4, A-5 |
| **W** | Committee membership | X |
| **A-8** | Reframe 50/50 as treasury allocation funding a contracted rate | — |

---

## 8. Sequencing

```
                          ┌─── L1  instrument characterization ───┐
                          │    (PRIMARY GATE)                     │
   A-1 mandate draft ─────┘                                       │
                                                                  ▼
                                                    ┌── everything revenue-bearing
                                                    └── S1–S6 commissioning

   A-4 DA recruitment ──▶ X thresholds ──▶ W committee ──▶ S1
        (start now, no gate)

   I-5 DA audit ──▶ I-6 cross-document binding ──▶ DA split implementation
        (start now, no gate)

   F-1 revenue trigger ──┐
   F-6 settlement asset ─┴──▶ I-2 / I-3 ──▶ I-4 restart/recovery ──▶ payout

   P1 ──▶ P2 ──▶ P4 ──▶ F-7 ──▶ S3
   F-4 α ──▶ P5 ρ ──▶ P6 interior gating
   P3 ──▶ S2          P7 ──▶ S6
   C-1, C-2, C-3, C-4 ──▶ ticket format freeze ──▶ S4

   L3 refunds ── independent; blocks revenue-bearing launch
   I-8 public-material audit ── independent; start now
```

### Start immediately — gated on nothing
**A-1** (mandate draft) · **A-4** (DA operator recruitment) · **I-5** (DA structure audit) · **I-8** (public-material audit) · **A-5** (federation/committee recruitment)

### The single gate that can reverse the architecture
**L1.** Everything else shapes implementation.

---

## 9. Not in scope

Closed by the ADR; recorded so they are not reopened casually.

- Architecture C (self-burning offline vouchers) — testnet only, no revenue, pending external review
- Post-quantum blind signatures — monitor only
- Issuer-hiding presentation — security models under revision
- Credential revocation — cannot work; bound exposure by expiry
- Central store of linkable user payment/redemption data — forbidden
- Per-request device attestation — creates a persistent device identifier
- Bespoke consensus — forbidden
- DPoP on the mobile path — superseded by Noise_IK
- Per-hop client payment — decided negative
- Wiring `economics.rs`, `proof_of_relay.rs`, `accounting.rs` into B′ — not the B′ architecture

---

## 10. V3 runtime — separate

V3 runtime is **IMPLEMENTATION SUBSTANTIALLY COMPLETE**; the 4-node testnet is **PASS WITH LIMITATIONS**. **V3 operational limitations are tracked separately and do not gate any item in this matrix.** See ADR §16.
