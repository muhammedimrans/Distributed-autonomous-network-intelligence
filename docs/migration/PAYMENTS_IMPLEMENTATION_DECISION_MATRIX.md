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

**Structural (qualitative) form is now DECIDED for all of P1–P10 — every listed numeric parameter each references remains OPEN and gated as marked.** "Class" below reflects the gate on the *numeric* value; see the structural note in each row.

| # | Decision | Class (numeric) | Depends on | Blocks | Notes |
|---|---|---|---|---|---|
| **P1** | Increment denomination | OPEN (FINANCE) | — | P2, P9 | **Structure DECIDED:** single, fixed denomination network-wide — multiple denominations recreate the tier-linkability defect at every spend, not just once per ticket |
| **P2** | Increment size / interval | OPEN (testnet-measured) | P1 | P4, P7, R-load | **Structure DECIDED:** hybrid — hard time threshold OR hard byte threshold, whichever fires first, closes exactly one increment at full value `P`; both caps mandatory (neither alone bounds both exposure directions); thresholds network-wide constants; byte counter transient, per increment, per Guard-stream |
| **P3** | Lock / transfer construction and key binding | — (construction, not numeric) | — | S2 | **DECIDED:** binds to the Guard's existing long-term relay identity key (reuse of the existing dual-sign pattern), with bilateral client+Guard spend authorization. Unbound/bearer construction explicitly disqualified — violates non-transferability by construction, not merely scored lower |
| **P4** | Optimistic acceptance limit | OPEN — `K`, gated on F-7 + S3 | P2, P10 | F-7, S3 | **Structure DECIDED:** small, fixed, per-(client-credential, Guard)-pair optimistic window, locally enforced, no network call, reconciled at batch redemption. **Directly sets the accepted double-spend loss bound jointly with P10 — see §8b below** |
| **P5** | Treasury role shares `ρ` | OPEN (FINANCE, F-4-adjacent) | F-4 | P6 | **Structure DECIDED:** `ρ = {ρ_entry, ρ_interior}`, normalized, sums to 1, partitions `α·P` only |
| **P6** | Interior quality-gating function | OPEN — probe frequency, evidence threshold, normalization params (SECURITY REVIEW) | P5 | — | **Structure DECIDED:** conjunctive combination of independent PoB-style probing + real-signature adjacent-hop bilateral receipts → `w_i ∈ [0,1]`, `Σw_i ≤ 1`; weighted-average combination explicitly disqualified (compensatory, reopens collusion); reputation and all client-linked signals excluded by construction; fails closed on missing evidence; no cross-epoch smoothing; `proof_of_relay.rs` not reused as-is (placeholder signatures) |
| **P7** | Redemption batching, cadence, timing decorrelation | OPEN — epoch length, jitter window (SECURITY REVIEW, S6) | P2 | S6 | **Structure DECIDED:** epoch-aligned primary anchor + bounded randomized jitter; shares its epoch boundary with P10's rebuild-cap reset |
| **P8** | Guard-side retention limit | OPEN — `N_grace` (retry/dispute-window length) | P2, P7 | I-4, I-9 | **Structure DECIDED:** four-state local lifecycle per accepted increment — `PENDING → BATCHED → REDEEMED / QUARANTINED` — orthogonal to P4/P10's transient acceptance-rate counters (§2a note applies: this is payment material, not rate-limiting state). Raw signed material is deleted immediately on `REDEEMED` (only the aggregate `GuardBalanceLedger` balance survives); `QUARANTINED` material is retained only for the bounded `N_grace` window then deleted; an absolute backstop escalates any record older than `epoch_of_accrual + N_grace` epochs to `QUARANTINED`, sharing P7's epoch anchor. Enforceable entirely locally — no synchronous treasury/committee lookup. **Required by frozen-property amendment B-4** — see §2c |
| **P9** | Increment/receipt version migration | OPEN — grace-window length; activation-trigger mechanism | P1 | — | **Structure DECIDED:** version is the domain-separation tag already embedded in the signed message (`"zero-bprime-increment-v1"`/`"zero-bprime-receipt-v1"`), not a separate field — cross-version replay and downgrade are prevented by construction, since an old-tag signature is meaningless under new-tag verification and an upgraded Guard never signs under an old tag again. Activation is a network-wide, coordinated flag-day at an epoch boundary (via PG-5's administrative/consensus mechanism), never per-Guard, never mid-epoch. Exactly one version active for new acceptance; at most one prior version redemption-only during a bounded grace window (same structural class as P8's `N_grace`). Rollback = forward migration to a newly-tagged version, never a reversion to an old tag. Kept independent of P1 — a version bump never implicitly changes what `P` is worth. See §2c |
| **P10** | Concurrency semantics | OPEN — `R` (SECURITY REVIEW, S3 + FINANCE, F-7) | — | R | **Structure DECIDED:** simultaneous streams bounded by `C = circuit_count()` — **source-evidenced, not designed**: 1 for L1/L2, 3 for L3 (`daemon.rs` bypasses guard-pinning entirely under `require_v3`; health-monitor rebuilds use unpinned `select_path_require_v3`; `privacy.rs::circuit_count()`). Cumulative unreconciled rebuild streams bounded by `R`, reset at the earlier of session end or the P7 epoch boundary. No cross-Guard transfer (P3 binds each increment to one Guard) — see §8b for the full loss-bound derivation |

### 2a. K/R privacy-level uniformity — DECIDED

`K` (P4) and `R` (P10) are **uniform across all privacy levels** — not level-dependent. A level-dependent `K`/`R` would require either explicit privacy-level disclosure to the enforcing Guard (a new fingerprint with no counterpart today) or unreliable per-stream inference by the Guard (a single Guard servicing one of a client's concurrent streams cannot otherwise tell which level that stream belongs to). `C`'s variation by level is not a precedent for varying `K`/`R`: `C` is inherent to and already visible from the client's own chosen behavior (how many circuits it opens), not a hidden enforcement parameter. Any exposure asymmetry between L3 (`C=3`) and L1/L2 (`C=1`) is addressed via pricing/treasury allocation (F-4/F-7-adjacent), not via divergent security parameters.

### 2b. MAX_LOSS — formalized structure

```
MAX_LOSS = (C + R) × K × P   ≡   C×K×P + R×K×P
           evaluated PER RECONCILIATION WINDOW = min(session end, epoch boundary)
           resets to 0 at each such boundary — not a lifetime/cumulative figure
```

The additive form is retained as canonical (not the parenthesized form) because `C` (fixed, source-evidenced) and `R` (a policy cap) are independently provisioned and S3/F-7 need to reason about each separately, even though the two forms are algebraically identical. The bound is **tight, not merely conservative**, given P3's per-Guard binding and the no-cross-Guard-transfer rule: a compromised client can optimistically over-spend up to `K` increments' worth on each of its `C+R` distinct, unreconciled Guard-streams independently, with no global balance check to catch the sum before reconciliation (by design — no network call on the connect path, B-4). **F-7 must approve:** (1) the resulting monetary ceiling per reconciliation window: `(C+R)×K×P`, (2) by extension the acceptable range/product of `R` and `K` once `P` is fixed, (3) whether the resulting L3-vs-L1/L2 asymmetry (`C=3` vs `C=1`) is accepted as a priced-in cost differential rather than equalized via security parameters. **S3 must review the complete `(C+R)×K×P` state machine**, not just the static formula — including reset-boundary correctness at session end and epoch boundary, rebuild races, and concurrent-stream interaction — this is load-bearing for the loss bound, not peripheral.

### 2c. P8 / P9 closure — Guard-side retention and version migration

**P8 (retention) and P4/P10 (concurrency) govern different state and must not be conflated.** P4/P10's `ConcurrencyState` is transient, per-reconciliation-window, acceptance-rate-limiting state (`K`, `R`) that resets at every window boundary by design. P8 governs the *payment material itself* — the signed `GuardBoundIncrement` records — which must survive session end, reconnect, process restart, and epoch rollover until redeemed. Retention stays bounded under idle clients, burst traffic, and L3 three-stream multipath without needing its own concurrency-style cap, because it is already paced by P2 (increment closure rate) and bounded above by the `N_grace` escalation-to-`QUARANTINED` backstop — repeated circuit rebuilds do not affect an already-closed increment's retention, since P3 already binds it to one specific Guard independent of what the client does afterward on other streams.

**Privacy rule:** the raw bilateral signature and client-credential identity in a `GuardBoundIncrement` are retained only as long as operationally necessary to prove authorization at redemption or to support a dispute — never indefinitely. Deleting this material on `REDEEMED` (collapsing to aggregate-only, which `GuardBalanceLedger` already models) is what prevents an unredeemed-material retention window from becoming a permanent, Guard-side, cross-epoch correlatable transaction log for a given client credential.

**Implementation gap identified (not yet built):** the current prototype (`src/payments_bprime/accounting.rs`) implements the **treasury-side** counterparts (`SpentIncrementRegistry`, `GuardBalanceLedger`, `PayoutIdempotency`, `InteriorPoolLedger`, `InteriorEpochAllocation`, `RecoverySnapshot`) but has **no Guard-local pending-increment store** implementing P8's four-state lifecycle. This is a new component (tentatively `GuardPendingIncrementStore`), mirroring the existing treasury-side snapshot/restore pattern but scoped to a single Guard's own pending/batched material — tracked as **I-9b** below. Not implemented by this task.

**P9's mechanism is already present in the prototype**, not yet built: `guard_binding.rs::binding_message` and `quality.rs::receipt_message` already embed a hardcoded version tag (`"zero-bprime-increment-v1"` / `"zero-bprime-receipt-v1"`) inside the signed bytes — this already gives P9 its core cross-version-replay and downgrade protection by construction. What is **not yet present**: a named `Version` type, a version-keyed verifier dispatch table, and the bounded-grace-window dual-version redemption path — needed only once a second version is ever introduced, not for current single-version operation.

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
| **S3** | Optimistic double-spend semantics and loss bound | SECURITY REVIEW | P4, F-7, P10 (**must review the complete `(C+R)×K×P` state machine per §2b, including reset-boundary correctness — not just the static formula**) |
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
| **I-9** | **Interior pool ledger / epoch allocation state** — per-epoch accumulator of `ρ_interior·α·P`, per-relay evidence table, disbursement record; design completed in `PAYMENTS_ACCOUNTING_DECISION_MATRIX.md` (new subsection) | IMPLEMENTATION | I-7, P6 |
| **I-9b** | **Guard-local pending-increment store** (`GuardPendingIncrementStore`) — four-state lifecycle (`PENDING → BATCHED → REDEEMED / QUARANTINED`) per accepted `GuardBoundIncrement`, mirroring the existing treasury-side snapshot/restore pattern but scoped to one Guard; not yet implemented — see §2c | IMPLEMENTATION | P8, I-1, I-3, I-4 |

---

## 6a. PG-5 — DA structural separation engineering scope (verified this session)

**Source verified:** `src/dirauth/{mod.rs,trust.rs,consensus.rs,intake.rs,sr.rs,verify.rs}`. Finding: `ConsensusDocument` bundles administrative fields (`relays`, `bandwidth_weights`, `families`, `network_attribution`) and the trust-anchor field (`shared_random`) under one `signatures: Vec<SignatureEntry>`, verified against one `TrustedAuthoritySet`. No code-level boundary exists between the two PG-5 function categories today — confirmed, not presumed. See `PAYMENTS_FINAL_ADR.md` §4.4.

**Minimum separation plan (design only — not authorized for implementation):**

| Item | Content |
|---|---|
| **New data structures** | `AdministrativeConsensus` (carries `relays`, `bandwidth_weights`, `families`, `network_attribution`, `params`) and `TrustAnchorStatement` (carries `shared_random`, transparency-log root, consensus-signing metadata) as two distinct signed structs, replacing the single bundled `ConsensusDocument` |
| **Cross-document consistency binding** | Per ADR §4.3: the `TrustAnchorStatement` must embed a hash of (or a shared monotonic epoch with) the corresponding `AdministrativeConsensus`, so the two cannot be paired inconsistently (a stale admin document with a current trust-anchor root) — **must be designed before the split is implemented, not discovered during it** |
| **Signing boundaries** | `AdministrativeConsensus` signed under a mandate-scoped key set (DA operators acting on Zero's behalf); `TrustAnchorStatement` signed under an independent threshold key set diverse enough that no unilateral Zero action alters an outcome (ADR §4.2) |
| **Verification boundaries** | `verify_consensus`/`verify_consensus_raw` (`verify.rs`) split into two independent verification paths, each against its own `TrustedAuthoritySet`-equivalent root set — clients must verify both and check the cross-document binding, not just one signature set as today |
| **Key separation** | Today: one `TrustedAuthoritySet` (`trust.rs`), loaded from one `dirauth_roots.toml`, fails closed if missing. Target: two independently-scoped root sets (administrative-mandate roots vs. trust-anchor roots), with the same fail-closed behavior preserved for both |
| **Schema impact** | `ConsensusDocument`'s single struct and its `#[serde(default)]` backward-compat fields (e.g. `network_attribution`, `merkle_knowledge_root`) must be re-partitioned across the two new structs — a wire/schema change, not additive |
| **Consumers requiring change** | Every caller of `ConsensusDocument`/`verify_consensus` — directory client fetch/verify paths, any code reading `shared_random` or `relays`/`bandwidth_weights` off the current bundled document |
| **Backward compatibility** | Not preserved as a dual path per CLAUDE.md's "delete the path you replaced" rule — a flag-day migration, not a long-lived dual format |
| **Migration strategy** | Not designed in this pass — requires its own decision (analogous to P9's increment-version migration) before implementation |
| **Security invariants to preserve** | Fail-closed on missing/invalid trust roots (both sets); no silent dev-fixture fallback in production; the cross-document binding must be unforgeable by a party holding only the administrative-mandate key |

**Classification: MAJOR REFACTOR + WIRE/SCHEMA CHANGE.** Not CONFIG ONLY, not KEY SEPARATION alone, not a SMALL REFACTOR — the struct split, the new cross-document binding, and the consumer updates together cross into wire-format territory (new signed structures replacing the current one), which is why this is called out as requiring its own implementation-authorization gate distinct from the rest of B′. **Implementation not authorized by this task.**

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
