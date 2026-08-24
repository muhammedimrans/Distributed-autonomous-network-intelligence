# Payments & Accounting Decision Matrix

Companion to `PAYMENTS_FINAL_ADR.md` (PAY-001).
Source of truth: `zero-payment-v4-research (1).md`.

**No policy has been invented in this document.** Where the source material is silent, the entry says so and names the decision that must be made and who must make it. Blank is a finding, not an omission.

---

## Classification key

| Code | Meaning |
|---|---|
| **D** | **DECIDED** — specified unambiguously in the source document; requires ratification only |
| **PD** | **PARTIALLY DECIDED** — principle or value proposed; parameters, scope, or mechanism missing |
| **POL** | **POLICY DECISION REQUIRED** — no technical blocker; someone must choose |
| **CR** | **CRYPTOGRAPHIC RESEARCH REQUIRED** — cannot be decided with current published constructions |

"DECIDED" means *design-complete*, not *approved*. Nothing in the source document carries organizational approval.

---

## A–Z matrix

| # | Question | Class | What the source establishes | What is missing | Owner |
|---|---|---|---|---|---|
| **A** | Subscription model | **POL** | Subscription-based access assumed throughout; source §1 note that tiers fragment anonymity sets | Term length, price points, tier structure, whether tiers exist at all. *Derived proposal: express tier as ticket quantity, never as a ticket attribute.* | Product + Finance |
| **B** | Revenue recognition | **POL** | **Nothing. Not addressed anywhere in the source document.** | On receipt vs. ratably vs. on ticket redemption. Determines whether a deferred-revenue liability and float are required, and therefore determines the entire ledger design. **Prerequisite for C, H, K.** | Finance + Legal |
| **C** | Relay pool calculation | **PD** | α = 0.50 to the relay pool | Base: gross vs. net of gateway fees, chargebacks, refunds, taxes. Treatment of unredeemed tickets. Where undistributed residual goes. | Finance + Governance |
| **D** | Voucher batch size | **PD** | Weekly batches (§7 item 4), motivated by bounding device-compromise blast radius | Count per batch; whether it varies by tier; reissue policy on loss | Governance |
| **E** | Voucher expiry | **PD** | Epoch-scoped; weekly cadence implied | Exact epoch length, grace window, carry-forward policy (*derived proposal: no carry-forward — a balance is a long-lived linkable object*) | Governance |
| **F** | Ticket unit | **PD** | 1 hour of session lease | Byte cap per ticket and behaviour on exceeding it. **Not merely a privacy parameter — without a cap, cost per ticket is unbounded and the payout cap in H underpays high-bandwidth Guards out of the network.** | Governance + Product |
| **G** | Ticket redemption semantics | **D** | Client → committee over mixnet; threshold CAS on nullifier; threshold-signed ticket returned; Guard verifies one pairing, holds no state, makes no network call | — (two-phase reserve/commit is **SUPERSEDED**: the Guard never holds a voucher, so the burn vector does not exist) | — |
| **H** | Reward-per-ticket formula | **PD** | Principle: payout per ticket strictly below marginal subscription revenue per ticket, so Sybil farming is loss-making | **No formula.** The invariant must be structural, not a target — a multiplicative role or diversity premium above 2× inverts the sign. *Derived proposal: quality factors as discounts in [0,1]; role weights partitioning attributable revenue rather than scaling it.* | Governance + Protocol |
| **I** | Reputation weighting | **POL** | Source explicitly flags the 35% weight for replacement with "a fully specified deterministic function of measurable inputs," and warns it is otherwise a governance-capture surface | **The function.** Source names the requirement and does not supply it. Must also be severed from client-reported handshake failures — off-path RST injection would otherwise let an adversary drive honest relays out of revenue. | Governance + Protocol |
| **J** | Minimum payout | **POL** | Nothing | Threshold, accrual carry-over, dust handling | Finance |
| **K** | Settlement frequency | **POL** | Nothing | Cadence, epoch-close boundary, finalization/dispute window | Finance + Governance |
| **L** | Settlement asset | **POL** | Nothing | Fiat vs. token vs. hybrid. **Changes the entire custody, ledger, and compliance stack. Cannot be deferred past ledger design.** | Finance + Legal |
| **M** | Fees | **POL** | Nothing | Gateway fees, network fees, who bears them, whether they precede or follow the α split | Finance |
| **N** | Refunds / chargebacks | **POL** | Source §6 limit 3: anonymous credentials cannot be revoked | **Unaddressed and structurally hard.** Once vouchers are issued, a chargeback yields unrecoverable free service, and the vouchers cannot be clawed back without breaking unlinkability. Needs a policy answer (settlement delay before issuance, non-refundable terms, reserve fund), not a technical one. | Finance + Legal |
| **O** | Fraud / slashing | **PD** | Covert DA probing with invalid and expired tickets; slash Guards that accept them | Bond size, slash magnitude, appeal path, probe frequency, false-positive tolerance | Governance |
| **P** | Duplicate redemption | **D** | Threshold CAS on the nullifier at the redemption committee; first writer wins | — | — |
| **Q** | Concurrent redemption | **PD** | Source acknowledges ticket double-use across two Guards in one set yields at most 2× concurrency, and proposes intra-set gossip | Gossip protocol, convergence target, set-size dependency. Interacts with the unresolved guard-set size contradiction (ADR §2.4b). | Protocol |
| **R** | Accounting persistence | **POL** | **Nothing.** | Store, schema, durability, retention. **No design exists.** | Protocol + Finance |
| **S** | Accounting replication / consensus | **POL** | Only constraints: no central payment database, no bespoke consensus | Which BFT/replicated store, replica count, threshold, operator set. Constrained on both sides with no solution named. | Protocol |
| **T** | Restart / recovery | **POL** | **Nothing.** | Crash recovery, snapshot, reconciliation after partition, double-payout prevention across restart | Protocol |
| **U** | Auditability | **PD** | Covert probing establishes Guard-behaviour auditability | Ledger auditability: who can verify payouts, against what, with what proof. *Derived proposal: per-epoch counts plus Merkle root, DA spot-audit on random leaves.* | Protocol + Finance |
| **V** | Privacy guarantees | **D** | Source §4 per-domain compromise table and §6 limits are explicit, complete, and honest — including the admission that colluding Guards link sessions by IP | — (guarantees are stated; **verification that accounting does not violate them is impossible until R/S/T exist**) | — |
| **W** | Committee membership | **POL** | Committee exists as a distinct trust domain; source §6 limit 5 flags operator independence as the assumption most likely to fail | `n`, selection process, eligibility, term, rotation, exclusion rules relative to mixnet and Guard operators | Governance |
| **X** | Thresholds | **POL** | t-of-n structure for both issuance federation and redemption committee | **The actual `t` and `n` for either.** Governs the entire security argument. | Governance + Crypto |
| **Y** | Key rotation | **PD** / **CR** | Key transparency, Guard-gossiped roots, consistency proofs, single-active-key rule (§7 item 5) | Rotation cadence and share-refresh procedure (**PD**). Rotating *without fragmenting the anonymity set* requires issuer-hiding presentation, which the source document classifies as research-only (**CR**). | Governance + Crypto |
| **Z** | Emergency procedures | **POL** | Single-active-key rule implies a revocation path | Compromise response, key revocation runbook, committee/federation ejection, degraded-mode policy, communication plan, authority to invoke | Governance + Ops |

### Tally

| Class | Count | Items |
|---|---|---|
| **D** | 3 | G, P, V |
| **PD** | 8 | C, D, E, F, H, O, Q, U |
| **POL** | 14 | A, B, I, J, K, L, M, N, R, S, T, W, X, Z |
| **CR** | 1 (partial) | Y (rotation without set fragmentation) |

**Nothing in the money path is fully decided.** The three D items are all access-path or documentation items. Every question touching revenue, settlement, or the ledger is POL or PD.

---

## Accounting lifecycle — stage-by-stage status

| Stage | Status | Detail |
|---|---|---|
| 1. Subscription payment | **POLICY UNDEFINED** | Gateways, pricing, terms |
| 2. Revenue recognition | **ARCHITECTURE ABSENT** | Not addressed in the source document |
| 3. Eligible reward pool | **PARTIAL** | α = 0.50 proposed; base undefined |
| 4. Voucher/ticket creation | **DEFINED** | Threshold blind BLS; per-voucher ephemeral key |
| 5. Ticket redemption | **DEFINED** | Committee CAS + threshold signature |
| 6. **Authoritative accounting event** | **ARCHITECTURE ABSENT — PRIMARY BLOCKER** | See below |
| 7. Guard reward accrual | **ARCHITECTURE ABSENT** | No store, no schema, no owner |
| 8. Epoch close | **ARCHITECTURE ABSENT** | No boundary, no finalization rule |
| 9. Settlement | **ARCHITECTURE ABSENT** | No asset, frequency, or rail |
| 10. Payout | **ARCHITECTURE ABSENT** | No authorization path |

### Stage 6 in detail — why it blocks everything downstream

> The committee knows a ticket was **issued**. By design it sees only a guard-set, so it does not know which Guard **served** it. The committee therefore cannot be the accounting authority.
>
> Attribution must originate from the Guard side, which requires a Guard to **prove** it served a ticket. **The source document specifies no such proof.**

Consequences: "pay per redeemed ticket" is unimplementable as written, because a Guard can claim any number and the payer cannot verify. Stages 7–10 all depend on stage 6 and are therefore blocked, not merely unparameterized.

*Derived proposal, requiring a decision:* the unit of account is a **client-signed Noise handshake transcript** binding `pk_session` to the Guard identity, submitted as per-epoch counts plus a Merkle root, spot-audited by directory authorities on random leaves. Unforgeable, and leaks nothing because `pk_session` is fresh and unlinkable. Submitting individual tickets rather than aggregates would let the payout collector and the committee jointly collapse a guard-set to a specific Guard — so aggregation is a privacy requirement, not an optimization.

---

## Decision sequencing

Some decisions constrain others. Taking them out of order will force rework.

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

**Start with B and L.** They are pure policy, they require no protocol work, and every ledger decision depends on them.

---

## Open contradictions carried from the ADR

| Ref | Contradiction | Status |
|---|---|---|
| §2.4a | Device binding: A's per-voucher ephemeral keys vs. B's secure splitting | **Unresolved.** ADR reads it as A's, per "B with A's primitives." Confirm. |
| §2.4b | Guard-set size: source says 16; derived work argues 16 is a fingerprint and too small for the gossip mesh | **Unresolved.** Source figure governs until decided. |
| §2.4c | Ticket contains `tier` (linkability defect) and relative `expiry=+10min` (reveals redemption time) | **Unresolved. Both are defects, not preferences.** Must close before freezing any ticket format. |
| §2.4d | Two-phase reserve/commit | **Resolved: SUPERSEDED.** Guard never holds a voucher. |

---

## Items explicitly out of scope for decision

Not open questions — closed by the source document as research-only or forbidden. Recorded so they are not reopened casually:

- Architecture C (self-burning offline vouchers) — testnet only, no revenue, pending external cryptographic review.
- Post-quantum blind signatures — monitor only.
- Issuer-hiding presentation — security models under revision as of 2026.
- Credential revocation — cannot work; bound exposure by expiry.
- Central redemption server or central payment database — forbidden in any form.
- Per-request device attestation — creates a persistent device identifier.
- Bespoke consensus — forbidden.
- DPoP on the mobile path — superseded by Noise_IK.
