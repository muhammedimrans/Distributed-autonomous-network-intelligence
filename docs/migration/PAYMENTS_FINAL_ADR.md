# ADR: Zero Protocol Payments & Anonymous Access Architecture

| | |
|---|---|
| **ADR ID** | PAY-001 |
| **Status** | **PROPOSED — NOT APPROVED. Not implementation-ready.** |
| **Source of truth** | `zero-payment-v4-research (1).md` |
| **Supersedes** | No prior approved ADR exists |
| **Verdict** | **C — architecturally incomplete** (see §9) |
| **Scope of this document** | Read-only analysis. No source code was read, modified, committed, or pushed. |

---

## 0. Status of the source material — read this first

The source document is a **research and recommendation document**. Its own closing section is titled "BUILD / DON'T BUILD," which is advisory language. **It contains no approved organizational decisions.**

This ADR is the instrument that would convert selected recommendations into decisions. Until it is signed off, every item below marked *Frozen* or *Versioned* is a **proposal for freezing**, not a frozen fact. Nothing in this document should be cited downstream as settled policy.

### Classification of source material

| Category | Content |
|---|---|
| **Decisions already made** | **None.** No item in the source document carries organizational approval. |
| **Recommendations** | Architecture B with A's primitives; threshold blind BLS via Fedimint's construction; per-voucher ephemeral keys; mixnet-mediated redemption; ticket-count payouts; α = 0.50; weekly voucher batches; covert DA probing; key transparency with gossiped roots and a single-active-key rule |
| **Assumptions** | t-of-n federation with ≤ t−1 corrupt; ≥1 honest replica per quorum; pairing hardness on BLS12-381; client device not rooted; operator independence across trust domains; a functioning mixnet |
| **Open policy decisions** | All pricing, settlement, payout, refund, fee, threshold, and membership parameters. See the decision matrix. |
| **Research-only** | Architecture C in its entirety; post-quantum blind signatures; issuer-hiding presentation; secure-splitting device binding (audit-gated) |
| **Implementation items** | Issuance client and federation; voucher vault; redemption client; committee CAS and threshold signer; Guard ticket verifier; Noise_IK binding |

### Material produced after the source document

Detailed specifications for ticket format, guard-set construction, redemption batching, committee anonymity, and the reward formula were produced later in the same engagement. They **refine** the source architecture and do not replace it, but they are **not part of the source of truth** and are cited here as *derived proposals* only. Where they contradict the source document, §2.4 records the contradiction rather than silently resolving it.

---

## 1. Decision

Adopt **Architecture B with Architecture A's primitive choices** as the target architecture for Zero payments and anonymous access:

```
payment → issuance federation → anonymous voucher
        → mixnet-mediated redemption → threshold-signed ticket
        → Guard verification → session lease
```

**This decision is contingent on** the resolution of every item marked *Governance-defined* in §5 and the closure of every blocker in §9. It is recorded here as the recommended target, not as an authorization to build the full system.

---

## 2. Architecture — authorization status by component

### 2.1 Ready for authorization

Design-complete in the source document, standard or deployed cryptography, no unresolved policy dependency blocking a prototype.

| # | Component | Notes |
|---|---|---|
| B-1 | **Five-domain trust separation** (payment / issuance / redemption / guards / directory authorities) | The load-bearing security property. Freeze first. |
| B-2 | **Threshold blind BLS issuance**, Fedimint construction, BLS12-381 | Params `t`, `n` are governance-defined; the construction is not |
| B-3 | **Per-voucher ephemeral X25519 key** committed inside the blinded message | Closes bearer theft and verifier replay |
| B-4 | **Guard sees only a ticket** — one pairing check, zero state, zero network calls at connect | The structural change that justifies the whole architecture |
| B-5 | **Noise_IK proof-of-possession**, no DPoP on the mobile path | Channel binding as a byproduct |
| B-6 | **Hardware-wrapped vault; attestation at issuance only** | Attestation must never reach a Guard |
| B-7 | **OHTTP cold-start path** for first redemption | |
| B-8 | **1-hour session lease** | |

### 2.2 Authorized for prototype only — production blocked pending external audit

| # | Component | Gate |
|---|---|---|
| P-1 | Threshold CAS on nullifiers at the committee | **Cross-shard replay review is a hard prerequisite** (source §2 warning). Must use a mature consensus library. |
| P-2 | Threshold signing (DKG, share refresh) for both federation and committee | Source §7: never implement without external audit. DKG and share refresh are the documented failure points. |
| P-3 | Mixnet-mediated redemption transport | Architecture is sound; SURB usage, batching interval, and per-replica path diversity are derived proposals, not source-document decisions |

### 2.3 Not authorized

| Component | Reason |
|---|---|
| Architecture C (self-burning offline vouchers) | Open research problem: malicious-verifier seed extraction. Source: **testnet only, no real revenue, ever, until externally reviewed.** |
| Post-quantum blind signatures | No production-ready construction; several candidates fall to parallel-ROS variants |
| Issuer-hiding presentation | Security models under active revision as of 2026 |
| Secure-splitting device binding (BBS#) | See §2.4(a) — not part of the selected primitive set, and audit-gated regardless |
| Any custom or EC blind signature | ROS attack class |
| Central redemption server or central payment database | Explicitly forbidden by the source document, in any form |
| Per-request device attestation | Creates a persistent device identifier |
| Credential revocation | Cannot work; use short expiry |
| Bespoke consensus | Explicitly forbidden |

### 2.4 Contradictions inside the source material — must be resolved before freeze

These are genuine ambiguities. They are recorded, not resolved, because resolving them silently would substitute a different design for the one under review.

**(a) Device binding is ambiguous.** The recommendation is "Architecture B with A's primitive choices." A's binding is per-voucher ephemeral keys (§3, Architecture A). B lists secure splitting as an "addition over A" (§3, Architecture B). The two are different mechanisms with different audit requirements. *Reading applied in this ADR:* A's per-voucher ephemeral keys, because the stated selection is "B with A's primitives" and secure splitting is separately audit-gated. **Requires explicit confirmation.**

**(b) Guard-set size.** Source §3/§4 specifies a **16-guard** set. Derived work later concluded 16 is too small — it makes `guard_set_id` a strong fingerprint and constrains the anti-double-use gossip mesh — and proposed 256 overlapping sets of ~156. **Not resolved here.** The source figure governs until a decision is recorded.

**(c) Ticket contents.** Source §3 sketches `TICKET{pk_session, guard_set, expiry=+10min, tier}`. Two problems, both material:
- **`tier` is a linkability field.** It partitions the anonymity set at the point of use, which contradicts the source document's own §1 item 4. Derived work recommends expressing tier as *ticket quantity* instead.
- **`expiry = +10min`** is a relative timestamp and therefore reveals redemption time. Derived work proposes epoch-aligned absolute expiry so that all live tickets carry an identical value.

**These are defects in the source ticket sketch, not preferences.** Both must be closed before any ticket format is frozen.

**(d) Reserve/commit is superseded.** Two-phase reserve/commit was designed to stop a Guard burning a voucher without providing service. Under Architecture B the Guard never holds a voucher, so the griefing vector does not exist and the mechanism is unnecessary. Recorded as **SUPERSEDED** so it is not carried forward by habit.

---

## 3. Accounting lifecycle — the central gap

The source document defines an **economic principle**. It does not define an **accounting system**. These are different artifacts, and only the first exists.

```
[1] subscription payment          ── gateway settles                    POLICY UNDEFINED
[2] revenue recognition           ── NOT ADDRESSED ANYWHERE             ARCHITECTURE ABSENT
[3] eligible reward pool          ── α = 0.50 proposed; base undefined  PARTIAL
[4] voucher/ticket creation       ── architecture defined               DEFINED
[5] ticket redemption             ── committee CAS + threshold sign     DEFINED
[6] AUTHORITATIVE ACCOUNTING EVENT ── ***UNDEFINED — SEE BELOW***       ARCHITECTURE ABSENT
[7] Guard reward accrual          ── no store, no schema, no owner      ARCHITECTURE ABSENT
[8] epoch close                   ── no boundary, no finalization rule  ARCHITECTURE ABSENT
[9] settlement                    ── no asset, no frequency, no rail    ARCHITECTURE ABSENT
[10] payout                       ── no authorization path              ARCHITECTURE ABSENT
```

### 3.1 Why step [6] is the blocker

The source document says "pay Guards per redeemed ticket." That sentence hides an unresolved attribution problem:

> **The committee knows a ticket was issued. It does not know which Guard served it — by design, it sees only a guard-set.** So the committee cannot be the accounting authority. Attribution must therefore originate from the Guard side, which means a Guard must *prove* it served a ticket. **The source document specifies no such proof.**

Without a service proof, "pay per redeemed ticket" is unimplementable: a Guard can claim any number, and the entity paying has no way to verify. Every downstream step — accrual, epoch close, settlement, payout — depends on this and is therefore also undefined.

*Derived proposal (not source-document material):* the unit of account is a **client-signed Noise handshake transcript** binding `pk_session` to the Guard's identity, submitted as per-epoch counts plus a Merkle root and spot-audited by directory authorities. This is unforgeable and leaks nothing, because `pk_session` is fresh and unlinkable. **It requires a decision before it becomes part of the architecture.**

### 3.2 Second-order consequence: deferred revenue

Cash is received at subscription purchase; service is delivered over the following weeks as tickets are redeemed. If the reward pool is funded on *receipt*, Guards are paid against tickets that may never be redeemed, and the pool is over-funded against delivered service. If funded on *delivery*, a float and a liability account are required. **The source document does not address revenue recognition at all**, and this choice determines the entire ledger design. It is a prerequisite, not a detail.

### 3.3 What the source document does establish

- Ticket counts are a privacy-safe service metric — tickets are unlinkable to payers by construction.
- Ticket-based payment restores the Guard's incentive to verify, which capacity-based payment destroys.
- Sybil farming must be economically negative: payout per ticket strictly below marginal subscription revenue per ticket.
- Covert directory-authority probing with invalid and expired tickets, with slashing.
- The 35% reputation weight must be replaced with a fully specified deterministic function of measurable inputs. **The source document flags this as an open item and does not supply the function.**

---

## 4. Source-code mapping — CANNOT BE COMPLETED

**No Zero Protocol source code is present in this environment.** A filesystem search returned no `economics.rs`, no `proof_of_relay.rs`, no `reputation.rs`, and no `Cargo.toml` anywhere. The only uploaded artifact was the research document.

I will not classify code I have not read. The requested LIVE / PARTIALLY WIRED / UNWIRED / SUPERSEDED determination is **deferred** pending repository access.

### 4.1 Expected supersessions — derivable from the architecture, to be confirmed against the repository

These follow from the architecture regardless of what the code looks like, and are the highest-value things to search for when the repository is available:

| Expected finding | Expected status | Why |
|---|---|---|
| Capacity-measurement-driven payout logic | **SUPERSEDED** | Payment basis moves to tickets; capacity becomes an admission signal only |
| Guard-side voucher/credential verification | **SUPERSEDED** | Guards no longer see vouchers |
| Guard-side double-spend state (Bloom filter, local HashSet, spent-set) | **SUPERSEDED** | Double-spend enforcement moves to the committee |
| Guard→shard synchronous lookup at connect | **SUPERSEDED** | Ticket verification is local |
| Single-issuer blind-signature code | **SUPERSEDED** | Replaced by t-of-n federation |
| 35% reputation weight in reward computation | **SUPERSEDED** | Explicitly flagged for replacement by the source document |
| Client-reported reputation feeding rewards | **MUST BE SEVERED** | Off-path RST injection would let an adversary drive honest relays out of revenue |
| Any accounting/ledger module | **EXPECTED UNWIRED** | No accounting architecture exists to wire it to |

### 4.2 Audit procedure to run when the repository is available

1. `rg -n "capacity|bandwidth_weight|measured" src/economics.rs` — locate payment-basis logic.
2. `rg -n "reputation" src/ --type rust` — determine whether reputation flows into rewards. If it does, that path is a blocker, not a refactor.
3. `rg -n "bloom|spent|nullifier|double_spend" src/` — locate superseded double-spend state.
4. Identify every write path to persistent accounting state and record its durability and replication properties. Expect none.
5. Confirm no module can join a payment identity to a session identifier in a single query.

---

## 5. Change-control classification

| Class | Definition | Change process |
|---|---|---|
| **Frozen** | Changing it invalidates the security argument | New ADR + protocol version bump + audit |
| **Versioned** | Carried in the DA consensus document; all nodes must agree | Governance vote, effective at an epoch boundary |
| **Implementation-defined** | Node-local, no on-wire effect | Free; no coordination |
| **Governance-defined** | Requires a decision not yet made | **Blocks implementation** |
| **Research-only** | Not to be implemented | Requires new research + external review |

### Frozen (proposed)
- Five-domain trust separation.
- The Guard never receives a voucher, a nullifier, or any credential material.
- Device attestation never reaches a Guard.
- No single entity may hold both an issuance share and a committee share.
- Publicly verifiable credential primitives only — no keyed-verification schemes.
- Blindness must be information-theoretic or better at the issuance step.
- Payout per ticket must be strictly less than marginal subscription revenue per ticket. **This is the anti-Sybil invariant; it must hold under every parameter combination, not on average.**
- Anonymous credentials are never revocable. Bound exposure by expiry, not by revocation.
- No central redemption server or central payment database.

### Versioned
- `t`, `n` for the issuance federation and for the redemption committee.
- Guard-set generation, membership, and count.
- Ticket format version — exactly one active version network-wide.
- Voucher epoch length and grace window.
- Issuance key epoch and rotation cadence.
- Reward parameters (`α`, role shares, quality weights).
- Committee batching interval.

### Implementation-defined
- Client guard-selection heuristics within the constraints above.
- Local handshake-failure reputation (advisory, selection-only, non-persistent, never fed to rewards).
- Vault storage layout and local caching.
- Retry and backoff, provided on-wire behaviour is not client-tunable.

### Governance-defined — **all currently unresolved; each one blocks implementation**
A, B, C, D(count), F(byte cap), H, I, J, K, L, M, N, O(magnitudes), W, X, Y(cadence), Z. See the decision matrix.

### Research-only
Architecture C; post-quantum blind signatures; issuer-hiding presentation; secure-splitting device binding until audited.

---

## 6. Security verification against the source architecture

| Claim | Verdict | Basis / gap |
|---|---|---|
| Payer cannot be linked to redemption | **HOLDS** | Blind issuance; blindness is information-theoretic. Conditional on issuance-slot K-anonymity and quantized issuance timing, both of which are governance-defined. |
| Issuance guardian cannot link usage | **HOLDS** | Threshold blind issuance; no guardian sees token contents. Fails if ≥ t guardians collude. |
| Redemption committee cannot see IP | **HOLDS, CONDITIONALLY** | Requires a functioning mixnet and operator exclusion between committee and mixnet roles. Operator exclusion is organizational, not cryptographic. Cold-start path relies on OHTTP. |
| Guard cannot see voucher | **HOLDS** | Structural to Architecture B. |
| Ticket cannot be forged by one committee member | **HOLDS** | Threshold signature; breaks at t colluding replicas. |
| Duplicate redemption handled | **HOLDS at the voucher layer** | Threshold CAS on nullifier. **Partial at the ticket layer:** source acknowledges ticket double-use yields 2× concurrency and proposes intra-set gossip; the gossip protocol is unspecified. |
| Operator reward farming economically negative | **NOT VERIFIED** | The principle is stated; no formula in the source document enforces it. A multiplicative role or diversity premium above 2× would invert the sign. **Requires the payout cap to be structural, not a target.** |
| Accounting cannot become a deanonymization database | **NOT VERIFIABLE** | No accounting architecture exists to evaluate. This claim cannot be assessed until §3 is closed. |
| Cross-shard replay explicitly handled | **NOT HANDLED** | The source document raises it as a warning (§2) and does not resolve it. **Blocker for P-1.** |

---

## 7. Consequences

**Positive.** No single trust domain reconstructs the user. Guard connect latency improves — ticket verification is one pairing with no network call. Guard operators regain a direct incentive to verify. The single-issuer tagging and split-view attack class is eliminated structurally rather than mitigated. Credential signatures shrink to 48 bytes.

**Negative.** Two new operator populations (issuance federation, redemption committee) must be recruited, vetted, and kept independent — an organizational burden, and the assumption most likely to fail. Cold start depends on OHTTP/Tor, which is a censorship target. Client complexity increases materially. A pairing library becomes a hard dependency on mobile. Redemption availability now depends on mixnet health.

**Accepted limits (from source §6, unchanged).** Guards see client IPs and colluding Guards link sessions — not fixable by payment cryptography. Anonymity sets are bounded by subscriber population. Credentials are unrevocable. Hardware does not defend against privileged live code. A global passive adversary defeats the mixnet. Payment-layer privacy is out of scope and is likely the weakest link.

---

## 8. Alternatives considered

**Architecture A** — rejected as the target because it leaves Guard voucher-burning, Guard→shard timing correlation, and a synchronous shard dependency at connect time. Retained as the fallback if mixnet-mediated redemption proves operationally unworkable.

**Architecture C** — rejected for production. Open research problem with a silent, total failure mode.

**Status quo (single issuer + guard-side Bloom filter)** — rejected. False-positive lockout of paying users is a correctness defect, and there is no global double-spend guarantee.

---

## 9. Verdict — **C: ARCHITECTURALLY INCOMPLETE**

The access path and the accounting path are at different maturities, and the overall verdict is set by the weaker one.

| Path | Status |
|---|---|
| **Access path** (payment → voucher → redemption → ticket → session) | **B — complete except specific policy decisions.** Architecture is coherent; open items are parameters and thresholds. |
| **Accounting path** (revenue → pool → attribution → accrual → settlement → payout) | **C — architecturally incomplete.** Not missing parameters; missing a design. |
| **Overall** | **C** |

### Blockers — implementation must not begin until these are closed

1. **No authoritative accounting event is defined.** Attribution cannot come from the committee (it sees only a guard-set), so it must come from the Guard, and no service proof is specified. Everything downstream depends on this. (§3.1)
2. **No accounting persistence, replication, or recovery design exists.** Questions R, S, T are entirely unanswered, and the source document forbids both a central database and bespoke consensus — which constrains the solution without providing one.
3. **Revenue recognition is unspecified**, and it determines the ledger design. (§3.2)
4. **Cross-shard replay is unresolved** for the nullifier layer. Named as a hazard in the source document; not addressed. (§6)
5. **The anti-Sybil invariant is a target, not a structure.** No formula in the source document makes `payout ≤ attributable revenue` hold under all parameter combinations.
6. **Settlement asset is undecided.** Fiat versus token changes the entire accounting and custody stack; this cannot be deferred past the ledger design.
7. **The four source-document contradictions in §2.4 are open**, two of which (`tier` in the ticket, relative expiry) are linkability defects rather than preferences.

### What may proceed now

- Freezing the §5 *Frozen* list.
- Prototyping B-1 through B-8 behind a feature flag, with no real revenue attached.
- Repository audit per §4.2.
- Drafting governance proposals for the matrix items.

### What must not proceed

- Any mainnet or revenue-bearing deployment.
- Any accounting or settlement implementation, in any form.
- Any Architecture C work outside an isolated testnet.
- Any threshold signing beyond prototype, pre-audit.

---

## 10. Sign-off required

| Role | Scope | Status |
|---|---|---|
| Protocol architecture | §5 Frozen list; §2.4 contradiction resolution | ☐ |
| Cryptography (external) | P-1, P-2, cross-shard replay | ☐ |
| Finance / accounting | §3 lifecycle; questions B, C, J, K, L, M, N | ☐ |
| Governance | All Versioned parameters; questions W, X, Y, Z | ☐ |
| Legal / compliance | Payment rails, refunds, chargebacks, jurisdiction | ☐ |

**This ADR is not in effect until all five sign-offs are recorded.**
