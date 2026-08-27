# Payments — Executive Decision Record

| | |
|---|---|
| **Decision** | **B′ SELECTED — PENDING LEGAL/FINANCE APPROVAL** |
| **Revision** | 2 — updated for PG-5 and the principal model |
| **Canonical detail** | `PAYMENTS_FINAL_ADR.md` (PAY-001 Rev 2) |

> Updated rather than created: this document already existed and, without revision, would have contradicted the canonical ADR by omitting PG-5 and the commercial model.

---

## Selected architecture

**B′ — non-transferable service-consumption increments.**

```
Client → increments → Entry Guard → batch redemption → Treasury → α·P
                                                          ├── entry-Guard payment
                                                          └── interior pool (quality-gated)
```

Client pays **only** the entry Guard. Per-hop client payment is rejected.

---

## Why B′

1. **It removes the primary blocker rather than solving it.** Service attribution was correctly judged unsolvable where all evidence is authored by parties that benefit from lying. B′ makes payment a transfer rather than an attestation, so there is no claim to evaluate.
2. **No new cryptographic primitive.** Threshold blind issuance, nullifier CAS, and a public-key-locked transfer pattern — all already selected or deployed elsewhere.
3. **The anti-Sybil invariant becomes structural** — a per-increment treasury rate no governance parameter can invert.
4. **The client becomes the observer**, with correct incentives, at no cost.
5. **Guard voucher-burning disappears** — exposure drops to one increment.
6. **Security review narrows** from roughly fifteen items to six.
7. **Accounting simplifies substantially** — six lifecycle stages collapse to three.
8. **It is what deployed systems do.** The recommendation is not novel; that is the argument for it.

---

## PG-5 — Directory Authority governance

**Option B.** Independently operated DAs under a formal administration mandate from Zero, with a mandatory function split:

- **Administrative** (admission, capacity measurement, guard-set construction, probing, slashing, rate application) — performed on Zero's behalf under mandate.
- **Trust anchor** (transparency-log signing, randomness beacon, consensus signing) — independent of Zero and of the issuance federation, threshold-signed, not unilaterally alterable by Zero.

DA operators must not hold issuance-federation or redemption-committee roles.

**Code-level compatibility has now been verified — confirms major refactor required.** `ConsensusDocument` bundles administrative fields (relay listings, bandwidth weights, families, network attribution) and the trust-anchor field (shared-random beacon output) under one `signatures` list, checked against one `TrustedAuthoritySet`. Any key authorized to sign the administrative content is, today, the same key authorized to sign the trust-anchor content — no code-level boundary exists. See `PAYMENTS_FINAL_ADR.md` §4.4 and `PAYMENTS_IMPLEMENTATION_DECISION_MATRIX.md` §6a for the verified finding and the minimum separation plan.

---

## Commercial model

**Zero = principal VPN service provider. Guards = subcontracted relay operators.**

Already supported by the product: the customer buys from Zero, pays Zero, uses Zero's client, never contracts with a Guard, never sees Guard pricing, and receives support from Zero. What is missing is documentation, not a change.

**Selected pending counsel confirmation. Not legal approval.**

---

## Primary legal gate

**L1** — does the increment qualify as a restricted-purpose, non-transferable service-consumption credit rather than regulated stored-value, e-money, money-transmission, or payment activity?

**Research status: PLAUSIBLY SERVICE CREDIT — COUNSEL CONFIRMATION REQUIRED.**

The characterization depends heavily on the principal-vs-marketplace model, which is a commercial decision rather than a cryptographic one. Settlement asset engages a separate analysis if crypto or stablecoin is used.

**This document does not state that B′ is legally compliant.**

---

## Remaining blockers

| # | Blocker | Reverses B′? |
|---|---|---|
| 1 | **L1 — instrument characterization** | **Yes — the only one** |
| 2 | Revenue-recognition trigger | No |
| 3 | Settlement asset | No — gates implementation |
| 4 | Refunds / chargebacks | No — blocks revenue-bearing launch |
| 5 | Restart/recovery for the settlement register | No |
| 6 | DA implementation structure audit | No |
| 7 | S1–S6 security review | No — blocks production |
| 8 | P1–P10 protocol decisions | No — **structural form of all of P1–P10 now DECIDED** (P8 retention lifecycle and P9 version migration closed most recently); all numeric values remain open regardless of structural status |

---

## Fallback

**Option A remains LIVE.** Its documents are retained, not archived. If L1 fails, revert to Option A and the existing cryptographic review package becomes active.

**B′ is not adjustable if L1 fails** — the mechanism *is* the transfer of value from client to Guard. There is no third variant.

---

## Security review scope

**Status: CANDIDATE ARCHITECTURE — NOT PRODUCTION APPROVED.**

**Do not commission the existing review as written** — it reviews a construction B′ removes.

New scope: **S1** threshold DKG/share refresh · **S2** increment lock/transfer · **S3** optimistic double-spend semantics · **S4** ticket/increment linkability · **S5** shard-mapping consistency · **S6** Guard redemption timing decorrelation. Plus logging/privacy, key compromise, theft exposure, recovery, concurrent redemption.

---

## Sequencing

1. **L1 to counsel** — with the DA mandate draft, not after it.
2. **DA operator recruitment** — longest lead item, gated on nothing, start now.
3. **DA implementation structure audit** — read-only, one session.
4. **Public-material audit** for marketplace language.
5. Everything else follows the gates.

---

# **B′ SELECTED — PENDING LEGAL/FINANCE APPROVAL**
