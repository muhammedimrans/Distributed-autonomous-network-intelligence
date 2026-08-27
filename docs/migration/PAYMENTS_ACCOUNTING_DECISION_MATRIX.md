# Payments & Accounting Decision Matrix

**Revision 2 — B′ consolidation.** Companion to `PAYMENTS_FINAL_ADR.md` (PAY-001 Rev 2).
**Status: B′ SELECTED — PENDING LEGAL/FINANCE APPROVAL**

**No policy has been invented.** Where the material is silent, the entry says so and names the decision and its owner. Blank is a finding.

---

## Classification key

| Code | Meaning |
|---|---|
| **D** | **DECIDED** — approved direction; requires ratification only |
| **O** | **OPEN** — protocol or product decision required |
| **L** | **LEGAL** — requires qualified counsel |
| **F** | **FINANCE** — requires accountant or finance sign-off |
| **SR** | **SECURITY REVIEW** — requires external cryptographic review |
| **I** | **IMPLEMENTATION** — design and build work, no external gate |

"DECIDED" means approved direction, not organizational sign-off. §18 of the ADR governs sign-off.

---

## A–Z matrix

| # | Question | Class | Status under B′ | Owner |
|---|---|---|---|---|
| **A** | Subscription model | **O** | Term, price, tier structure undecided. Tier expressed as ticket quantity, never a ticket attribute | Product + Finance |
| **B** | Revenue recognition | **F** | Prepaid-credit shape established: payment → contract liability; revenue on consumption; breakage proportional if estimable, else when remote. **Trigger not chosen** — B′ separates the client's spend (delivery) from Guard redemption (settlement) by days | Accountant |
| **C** | Relay pool calculation | **F / D** | **Structure decided:** per-increment rate `α·P`, `α < 1`, enforced at payout. **Value and base undecided** (gross vs. net of fees, refunds, chargebacks, tax) | Finance + Governance |
| **D** | Voucher batch size | **O** | Weekly batching direction retained; count undecided | Governance |
| **E** | Voucher expiry | **O** | Epoch-scoped; exact length, grace window undecided. No carry-forward (a balance is a long-lived linkable object) | Governance |
| **F** | Ticket / increment unit | **O (numeric only)** | **Structure DECIDED:** hybrid time-or-byte increment — hard time threshold OR hard byte threshold, whichever fires first, closes one increment at full value `P`; both caps mandatory; thresholds network-wide constants; byte counter transient, per increment, per Guard-stream. **Numeric denomination (P1), time threshold, and byte threshold (P2) remain undecided** | Governance + Product |
| **G** | Ticket redemption semantics | **D** | Committee CAS on nullifier; threshold-signed ticket; Guard verifies locally. Two-phase reserve/commit **SUPERSEDED** — Guard never holds a voucher | — |
| **H** | Reward-per-unit formula | **D** | **Resolved structurally.** `α·P` per increment at the treasury. Quality factors allocate only; role shares partition only. No formula can exceed the cap | — |
| **I** | Reputation weighting | **D (negative)** | **Reputation is not a payment input under B′.** Client-reported handshake failures must never influence payout. Retained for selection and admission only | Protocol |
| **J** | Minimum payout | **F** | Undecided — threshold, accrual carry-over, dust | Finance |
| **K** | Settlement frequency | **F** | Undecided — cadence, epoch-close boundary, dispute window | Finance + Governance |
| **L** | Settlement asset | **F / L** | **Undecided, and now a prerequisite.** Guards redeem increments for something. Crypto/stablecoin engages a separate regulatory analysis | Finance + Legal |
| **M** | Fees | **F** | Undecided — gateway and network fees, incidence, whether before or after the `α` split | Finance |
| **N** | Refunds / chargebacks | **L** | Undecided and structurally hard. Issued vouchers cannot be clawed back without breaking unlinkability. Needs a policy answer, not a technical one | Legal + Finance |
| **O** | Fraud / slashing | **O** | Covert DA probing retained. Bond size, slash magnitude, appeal path, probe frequency undecided | Governance |
| **P** | Duplicate redemption | **D** | Nullifier CAS, first writer wins | — |
| **Q** | Concurrent redemption | **O (numeric only)** | **Structure DECIDED (P10):** bounded simultaneous streams `C = circuit_count()` — 1 for L1/L2, 3 for L3, source-evidenced from `daemon.rs`/`privacy.rs`, not designed; bounded cumulative unreconciled rebuild streams `R`, reset at the earlier of session end or the P7 epoch boundary; no cross-Guard transfer (P3 binds each increment to one Guard); loss bound `MAX_LOSS = (C+R)×K×P` per reconciliation window; `K`/`R` uniform across privacy levels (a level-dependent value would require disclosing privacy level to the enforcing Guard, a new fingerprint). **Numeric `R` undecided**, gated on S3 + F-7 | Protocol |
| **R** | Accounting persistence | **I** | **Scope reduced.** Per-Guard balance + payout idempotency log alongside the existing spend registry. Store not chosen. **P8 (now structurally decided) additionally requires a Guard-local pending-increment store** (`PENDING → BATCHED → REDEEMED / QUARANTINED`), distinct from this treasury-side set — see `PAYMENTS_IMPLEMENTATION_DECISION_MATRIX.md` §2c / I-9b | Protocol + Finance |
| **S** | Accounting replication / consensus | **I** | Constraint unchanged: no central user-payment database, no bespoke consensus. Amended Property 9 permits a contractor payout register. Store not chosen | Protocol |
| **T** | Restart / recovery | **I** | **Still required, still unanswered.** Crash recovery, snapshot, reconciliation after partition, double-payout prevention across restart | Protocol |
| **U** | Auditability | **I** | Covert probing retained. Ledger auditability: who verifies payouts, against what, with what proof — undecided | Protocol + Finance |
| **V** | Privacy guarantees | **D** | Stated and complete, including the admission that colluding Guards link sessions by IP. **Verification that accounting does not violate them now possible in principle**, since the accounting surface is defined (§7 ADR) — but not yet performed | — |
| **W** | Committee membership | **O** | `n`, selection, eligibility, term, rotation undecided. **Exclusion rules extended:** DA operators excluded from issuance and committee roles | Governance |
| **X** | Thresholds | **O** | `t`/`n` undecided for issuance federation, redemption committee, **and DA trust-anchor signing**. Gated on operator recruitment | Governance + Crypto |
| **Y** | Key rotation | **O / SR** | Key transparency, gossiped roots, single-active-key rule retained. Cadence and share-refresh undecided (S1). Rotation without anonymity-set fragmentation remains research-only | Governance + Crypto |
| **Z** | Emergency procedures | **O** | Compromise response, revocation runbook, ejection, degraded mode, authority to invoke — undecided | Governance + Ops |

### Tally

| Class | Count | Items |
|---|---|---|
| **D** | 6 | G, H, I, P, V, and C (structure only) |
| **O** | 11 | A, D, E, F, O, Q, W, X, Y, Z, and C (value) |
| **F** | 6 | B, C, J, K, L, M |
| **L** | 3 | L, N, and B′ characterization (L1) |
| **I** | 4 | R, S, T, U |

**Change from Revision 1:** H and I moved from PARTIALLY DECIDED / POLICY to DECIDED — H structurally by the per-increment cap, I negatively by removing reputation from the payment path. R, S, T moved from POLICY to IMPLEMENTATION as their scope shrank.

---

## Accounting lifecycle — status under B′

| Stage | Rev 1 | Rev 2 |
|---|---|---|
| 1. Subscription payment | Policy undefined | **Policy undefined** (A) |
| 2. Revenue recognition | Architecture absent | **Shape established; trigger open** (B) |
| 3. Eligible reward pool | Partial | **Structure decided; value open** (C) |
| 4. Voucher/ticket creation | Defined | **Defined** |
| 5. Ticket redemption | Defined | **Defined** |
| 6. Authoritative accounting event | **ABSENT — primary blocker** | **RESOLVED — increment redemption is the event.** Possession replaces attestation |
| 7. Guard reward accrual | Architecture absent | **Replaced by per-Guard redeemable balance** (R) |
| 8. Epoch close | Architecture absent | **Balance snapshot, not a computation** |
| 9. Settlement | Architecture absent | **Asset, cadence, minimum open** (K, L, J) |
| 10. Payout | Architecture absent | **Idempotency log required** (R, T) |

> **Accounting is SIMPLIFIED, not eliminated.**

---

## Interior pool ledger / epoch allocation state — newly named explicitly

Previously implicit inside ADR §7 item 6 ("interior allocation + quality/probe state"). Named as its own state item here because it is the accounting object P6 writes into and I-7 must implement.

| Property | Design |
|---|---|
| **Data model** | Per-epoch accumulator: `ρ_interior·α·P` credited as each entry-Guard redemption clears (§ ADR 7); a per-relay probe/receipt evidence table keyed by `(relay_id, epoch_id)` feeding P6's `w_i` computation; a disbursement record once `w_i` is computed at epoch close |
| **Ownership** | Treasury / DA administrative function (capacity-measurement and rate-application role, §4.1) — never the client, never a single relay |
| **Lifecycle** | Opens at epoch start; accumulates contributions from entry-Guard redemptions throughout the epoch; probe/receipt evidence collected in parallel; closes at epoch boundary once `w_i` is computable for every relay with sufficient evidence; disburses `ρ_interior·α·P·w_i` per relay; unallocated remainder (`1 − Σw_i`) is **not** carried forward or redistributed (P6, no cross-epoch smoothing) |
| **Epoch boundary** | Shared anchor with P7 redemption cadence and P10's rebuild-cap reset — same boundary, not a coincidence |
| **Idempotency** | Disbursement keyed by `(relay_id, epoch_id)`; a replayed disbursement for an already-closed `(relay_id, epoch_id)` pair is a no-op, not a duplicate credit |
| **Restart behavior** | The accumulator and evidence table must be durable before epoch close is acknowledged; a restart mid-epoch resumes accumulation from last-durable state, never from zero (would under-pay relays already evidenced) and never by re-deriving from redemption logs alone (would lose evidence-table state) |
| **Failure recovery** | If probe/receipt evidence is incomplete at epoch close for some relays (S6/P6 fail-closed default), those relays receive `w_i = 0` for that epoch — pool remainder is not disbursed, not redistributed, not carried forward |
| **Reconciliation semantics** | This ledger reconciles against entry-Guard redemptions (inflow) and P6-computed disbursements (outflow); it does **not** reconcile against any client-side or session-side record — no client/session/ticket identity ever enters this ledger, by the same exclusion P6 already establishes |

**This state item requires I-7 (P6 dependency) and is tracked as I-9 in `PAYMENTS_IMPLEMENTATION_DECISION_MATRIX.md` §6.** No source code exists for it; design only, per this master task's Phase 4 scope — implementation remains unauthorized pending the same gates as the rest of B′.

---

## Decision sequencing

```
  L1  instrument characterization ──── PRIMARY GATE, blocks everything revenue-bearing
       │
  L    settlement asset ──┐
  B    revenue trigger ───┤
                          └──▶ R / S  persistence + replication
                                  └──▶ T  restart/recovery
                                          └──▶ J, K, M  payout mechanics

  P2  increment interval ──▶ P4  optimistic acceptance ──▶ F-7  loss budget
  C   α value ──▶ P5  role shares ρ ──▶ P6  interior gating

  DA operator recruitment ──▶ X  thresholds ──▶ W  committee membership ──▶ Y  rotation
       (longest lead item; independent of all gates — start now)

  N   refunds ── independent, but blocks any revenue-bearing launch
```

**Start with L1.** It is the only item that can reverse the architecture. **Start DA operator recruitment in parallel** — it gates X and depends on nothing.

---

## Removed from this matrix under B′

No longer decisions, because the mechanism they served no longer exists:

- Service-evidence schema and field set
- Bilateral signing semantics
- Merkle aggregation parameters for evidence
- Reconciliation inequality thresholds
- Observer count, threshold `f`/`n`, and selection for **payment** purposes (retained for quality/subsidy)
- Client+Guard collusion bound parameters `(p(K), π)`
- Reward-formula quality weights **as payment inputs**

---

## Open contradictions carried forward

| Ref | Contradiction | Status |
|---|---|---|
| Device binding | Per-voucher ephemeral X25519 vs. secure splitting | **Unresolved.** Current reading is the former; confirm |
| Guard-set size | Source says 16; derived work argues too small | **Unresolved** |
| Ticket `tier` field | Linkability defect | **Unresolved — a defect, not a preference** |
| Relative expiry | Reveals redemption time | **Unresolved — a defect, not a preference** |
| Reserve/commit | — | **Resolved: SUPERSEDED** |
| Property 9 wording | — | **Resolved: AMENDED**, pending sign-off |
| B-4 wording | — | **Resolved: AMENDED**, pending sign-off |
