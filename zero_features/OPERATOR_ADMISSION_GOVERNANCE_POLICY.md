# Zero Protocol — Operator / Node Admission Governance Policy

**Status:** Governance decision document. Authoritative policy for the operator-enrollment and node-admission system whose architecture is described in `zero_features/OPERATOR_AND_NODE_ADMISSION_ARCHITECTURE.md`. This document resolves every open question left there into an explicit, initial decision.

**Nothing in this document has been implemented.** No source code, npm package, KYC service, database, consensus schema, wire format, cryptographic primitive, node runtime, or B′ behavior was changed to produce it. This is policy-before-code, matching CLAUDE.md's own "no `spec/` change without an ADR" and "test vectors before implementation" discipline: the policy is decided first, precisely so the ADRs and implementation that follow have a fixed target instead of shifting requirements mid-build.

**Method:** Every claim about the *current* codebase below is grounded in fresh, direct source inspection performed for this task (three parallel read-only research passes covering (1) PG-5 consensus/admission/revocation mechanics, (2) privacy/identity/installation architecture, and (3) B′/Guard identity binding), cross-checked against the architecture document's own citations. Where a decision is a genuine policy choice rather than something derivable from the code, it is marked **[GOVERNANCE]**, and an initial concrete value is given rather than left vague — per this task's own instruction, "TBD" is used only for the small number of genuinely legal/compliance items outside engineering's authority to decide.

---

## 1. Purpose

To convert the operator-enrollment and node-admission lifecycle described in `OPERATOR_AND_NODE_ADMISSION_ARCHITECTURE.md` from a set of evaluated *options* into a set of explicit *decisions*, so that:

- implementation planning (ADRs, test vectors, code) has a single, non-ambiguous target;
- every decision is traceable to a stated rationale, a security/privacy/operational impact, and a classification (governance vs. engineering vs. legal);
- no core open question remains blocking the start of implementation.

## 2. Scope

Covers: operator enrollment, operator cryptographic identity, node delegation, the per-operator node cap, probationary-network admission, measurement/approval, suspension, revocation, operator key recovery, node replacement, and the governance/audit/appeals processes around all of the above.

**Explicitly out of scope** (unchanged by this document): PG-5's own production-readiness/authority-headcount roadmap (`AUTHORITY_AND_CONSENSUS.md`); B′'s `GuardId`/settlement design beyond confirming no new binding is needed (§17 below); the frozen wire constants and cryptographic invariants in `CLAUDE.md`; the Admin DA / Trust Anchor role definitions themselves (reused, not redesigned).

## 3. Operator eligibility

**[GOVERNANCE]** Two operator classes exist at launch:

- **Individual** — a natural person, standard KYC verification.
- **Organization** — a legal entity (e.g. a hosting/infrastructure provider). Organizations are the intended audience for the node-cap exception path (§6).

No other eligibility gate (age, jurisdiction, minimum stake) is imposed by this policy at launch; jurisdiction/sanctions-related restrictions are a **[LEGAL/COMPLIANCE]** matter, deferred (§8).

## 4. KYC boundary

**[GOVERNANCE, with an ENGINEERING guardrail]** Verification method at launch: **manual verification** (architecture §7's option D), with a defined future path to an external KYC provider (option A) as volume grows. An internal, Zero-operated verification *service* (option B) is explicitly rejected — Zero Protocol has no compliance/legal infrastructure today, and building one is a legal undertaking, not an engineering one.

**Engineering guardrail, non-negotiable regardless of which verification method governance later chooses:** raw KYC documents, legal name, precise address, and ID numbers never leave the KYC/verification boundary. The Verified Operator Record (§5) stores only a provider reference ID, a verified boolean, a verification date, and (optionally) coarse region. This boundary is structural — enforced by the fact that nothing downstream of it (Admin DA, Trust Anchor, consensus, node runtime, public directory) has a field capable of carrying such data (confirmed: `ConsensusDocument`/`RelayListing` today have no such field, and none is added by this policy — see §19).

## 5. Operator identity

**[ARCHITECTURAL DECISION, engineering-determined]** Five layers, unchanged from the architecture document's §5, now finalized as binding:

| Layer | Persistent? | Public? |
|---|---|---|
| Human/Legal Identity | External (KYC provider only) | Never |
| Verified Operator Record | Yes, Operator Verification Authority-side, access-controlled | Never |
| Operator Cryptographic Identity (`OperatorID`) | Yes, long-lived, `TrustedAuthority`-shaped (`operator_id`, ML-DSA-65 + Ed25519 pubkeys, `revoked: bool`) | Public key/`operator_id` yes, as an opaque identifier (§20) |
| Node Identity | Yes, per-node, unchanged `node_install::generate_identity` | Yes, as today |
| Network Membership | Consensus-period-scoped | Yes (probation/admitted/suspended/revoked state) |

Both the operator keypair and every node keypair are generated **locally**, exactly matching the existing, confirmed guarantee for node identity (`node_install.rs:219-262`): the authority never sees, requests, or needs any private key, at either layer.

## 6. Node cap

**[GOVERNANCE for the value of N; ARCHITECTURAL DECISION for the enforcement mechanism]**

**Enforcement model:** hard, consensus-parameter-enforced via the trust-anchor's existing `policy: impl Fn(&ConsensusDocument) -> Result<(), String>` closure (`dev_trust_anchor.rs:245`, invoked at `:353`) — confirmed today to be a real, already-wired extension point, currently exercised only by a no-op `accept_policy` in tests. This is not an off-chain/soft policy: every Trust Anchor independently re-derives and byte-compares before signing, so a cap enforced here is exactly as auditable as the existing revocation/aggregation logic. It is also not a frozen wire constant: `N` and the related probation parameters live in `ConsensusDocument.params: BTreeMap<String, u64>` (the same general-purpose parameter bag `probation_period_days` was already scoped into by ADR 0011), so it is changeable by a governance-approved parameter update without a wire-format change.

**Initial value:** **N = 5 nodes per operator, subject to governance review.** This value cannot be derived from engineering evidence alone — there is no existing production telemetry to calibrate a Sybil-resistance/legitimate-scaling tradeoff — so it is stated explicitly as a governance default rather than left vague. Rationale for 5 specifically: it matches this codebase's own existing, already-battle-tested PG-5 dev-fixture pool size (`TrustedAuthoritySet::dev_fixture()`, `trust.rs:120-149`, n=5), giving a familiar order of magnitude; it is large enough that a legitimate small operator can run one of each critical role (Guard, Mix, Exit) plus spare capacity for node replacement without hitting the cap on ordinary maintenance, while still bounding a single verified identity's worst-case network share to a small, auditable number.

**Global, not role-specific, at launch** — see §7.

**How the cap is measured:** count of currently-**non-revoked** delegation certificates for that `operator_id`. **Admitted and probationary nodes both count** (both consume a cap "slot" — otherwise an operator could hold N admitted nodes and cycle unlimited additional nodes through probation simultaneously, defeating the cap during exactly the window it matters most). **Revoked nodes do not count** — revoking a `NodeIdentity` immediately frees its slot, giving operators a clean incentive path to replace compromised nodes (§17) without needing a cap exception. **Suspended nodes do count** — suspension is temporary and reversible (§14); the operator has not lost the slot, only had it paused, and excluding suspended nodes from the count would let repeated suspend/reinstate cycling transiently exceed N.

**Node replacement is cap-neutral, not additive:** revoke-then-add, never add-then-revoke — a replacement that would transiently exceed N is rejected by the policy closure (§17 has the full sequencing).

**Exceptions:** permitted, for verified Organization-class operators (§3) requiring legitimate multi-node infrastructure. Approved via a governance-maintained allowlist of pre-approved `operator_id`s with a raised `N`, expressed purely as richer policy-closure logic — no new mechanism. Approval is manual, logged, and auditable (§21/§22); it is never automatic.

## 7. Role limits

**[GOVERNANCE — deferred, not decided now]** **Not implemented in the first version.** A single global `N` (§6) is the entire cap policy at launch. The mechanism is role-extensible without a schema change (a delegation certificate can carry a `role` tag and the policy closure can apply role-keyed counters later), but adding role-specific sub-caps before the core mechanism has run in production would be over-engineering relative to the task's own instruction to prefer "the smallest policy that provides sufficient Sybil protection." Revisit at the first policy review (§25) using real operational data.

## 8. Regional policy

**[LEGAL/COMPLIANCE for restrictions; GOVERNANCE — deferred for regional sub-caps]** Country/hosting-provider restrictions (sanctions compliance, jurisdiction-specific bans) are a legal/compliance decision outside engineering's authority — **TBD, explicitly deferred to governance/legal counsel**, not invented here. Regional sub-caps on the node count (as opposed to restrictions) are, like role limits, deferred to a future policy review rather than built into v1 — the mechanism supports it later via the coarse-region data already scoped in architecture §17, as an additional axis on the same policy closure. Network-observed country/AS diversity (ADR 0010's `network_attribution`) is unrelated to this — it already exists, is already public, and already serves path-diversity, not operator-identity purposes; it is not to be conflated with operator-declared region (§19).

## 9. Enrollment credential

**[ARCHITECTURAL DECISION]** Temporary, single-use enrollment token → locally-generated operator/node keypairs → signed delegation/admission credential. Never a permanent password (this explicitly rejects `admission.rs`'s existing local-token model, confirmed today to have exactly this weakness: `AdmissionConfig{allowed_tokens, enabled}` is string-equality, no expiry, and its sole real call site — `node_ads::announce_self` — gates only a node's own DHT self-announcement, not network admission). Token is discarded, never reusable, the moment it is exchanged for a credential.

## 10. Node admission

**[ARCHITECTURAL DECISION]** Mirrors the existing, real `intake::ingest_relay_descriptor` pattern (`intake.rs:53-72`): a delegation certificate (operator key signs node key) is submitted to Admin DA, ingested, voted on, and independently re-derived + policy-checked by the Trust Anchor — the exact same 21-step validation shape already used for relay descriptors, with the cap/probation checks entering at the existing policy-closure step (step 19 of 21, unchanged core contract). A node is never admitted directly to the main network; it always passes through probation first (§11).

## 11. Probation

**[MIXED — duration/criteria weighting is governance; the aggregation mechanism is architectural, reusing ADR 0011's design]**

- **Default duration: 7 days**, matching ADR 0011's own already-designed (never implemented) `probation_period_days` default. This is not a new number — reusing an existing, previously-reviewed default is preferred over inventing a second one.
- **Role-specific duration:** Exit nodes get **14 days**, Guard and Mix get **7 days**. Rationale: Exit occupies the highest-trust position on the wire (confirmed: Exit alone sees destination address and plaintext payload, per `PRIVACY_ARCHITECTURE.md:24`), and this asymmetry is already consistent with this codebase's own (separately-scoped, unimplemented) role-eligibility age gates, which likewise require Exit to clear a longer bar (≥14 days) than Mix (≥3 days) before role assignment.
- **Minimum duration floor: 24 hours**, hard-coded as an engineering guardrail — no future governance parameter change may set `probation_period_days` below this, preventing an accidental or malicious parameter change from gutting the mechanism to near-zero. This mirrors the spirit of CLAUDE.md's frozen wire constants: a governance-tunable default sitting well above a hard-coded floor.
- **Composition: C — time + health**, not time-only (A), not health-only (B), and explicitly not D (mandatory human review of every admission). Requiring human review per node does not scale (Phase 11 operability requirement) and reintroduces a centralization bottleneck the policy-closure's deterministic-and-auditable design was meant to avoid; human review remains *available* as an exception path (§13), not a routine gate.
- **Elapsed time alone is not sufficient** — see §12 for the health criteria.
- **Maximum probation ceiling: 30 days.** A node that has not met the automated criteria by day 30 does not remain in indefinite limbo; it is routed to mandatory manual review (§13).
- **Restart behavior:** a hard-fail signal (confirmed protocol-compliance violation, or a `reputation.rs` blacklist crossing) terminates that probation attempt immediately — the operator must revoke and submit a fresh delegation certificate under a new `NodeIdentity`, not silently retry the same one. A soft metric miss (e.g. uptime just under threshold) does not reset or eject; the same node continues accruing data until it clears the bar or hits the 30-day ceiling.

## 12. Measurement

**[MIXED — the metrics reused from ADR 0011/existing code are architectural; the specific thresholds are governance]**

| Metric | Threshold | Basis |
|---|---|---|
| Uptime/reachability | ≥ 95% of scheduled probes over the probation window | Reuses this codebase's own already-designed (unimplemented) role-eligibility guard threshold — same number, not a new invention |
| Minimum health-check count | ≥ 3 independent passing probes, non-clustered | Mirrors this codebase's existing k=3 quorum convention (PG-5 dev-fixture k-of-5) |
| Capacity/throughput | ≥ 1 Mbps sustained measured, **initial value, subject to governance revision once real network telemetry exists** | No production traffic baseline exists yet to derive a better number from; this is an explicit placeholder, not a silent omission |
| Protocol compliance | Zero confirmed violations — hard fail-closed | Matches CLAUDE.md's fail-closed culture; a single confirmed violation is a hard reject, not a score deduction |
| Restart/crash count | ≤ 2 unexplained restarts auto-passes; 3-5 routes to manual review; > 5 hard-fails | New counter (net-new per architecture §12), via the existing generic `DurableStore<T>` |
| Reputation/abuse | `reputation.rs` blacklist flag set at any point during probation → automatic hard reject | Reuses the existing, real, wired `SCORE_BLACKLIST` mechanism as-is |

**Who generates the measurement traffic — resolves the "operator controls both the node and the measurement" risk:** primary measurement is produced by a **dedicated prober function operated by Admin DA**, architecturally separate from any single relay's control — this is the production graduation of `dev_measure.rs`'s existing pattern (signed dual ML-DSA-65+Ed25519, periodic, currently `#![cfg(feature = "dev-fixtures")]`-gated and explicitly disclaimed as non-production), not a new trust actor. Supplementary measurement comes from synthetic test-client traffic operated by the same probing infrastructure — never real, anonymous end-user traffic (probationary nodes must never carry real user circuits, per architecture §11). Operator-generated self-test traffic (option C) is permitted as an *additional*, purely informational signal but is **never sufficient by itself** to satisfy any threshold above — this is the direct implementation of the design principle that the entity being measured must not also be the entity measuring.

**Who signs:** Admin DA, reusing `MeasurementRecord`'s existing signed shape. **Who consumes:** the Trust Anchor's policy closure, as one of the automated inputs to the day-7/day-14 admission decision.

## 13. Approval

**[ARCHITECTURAL DECISION]** Approval is the Trust Anchor's policy closure returning `Ok(())` when all §12 hard criteria pass at or after the applicable §11 duration — this is not a separate credential-issuance step; the relay's presence in the next signed (main) `ConsensusDocument` **is** the admission, exactly as today for ordinary relay listing. Manual review (triggered by: a borderline restart count, marginal capacity, the 30-day probation ceiling, or an operator-initiated appeal, §22) is performed by the Operator Verification Authority governance body, not by Admin DA/Trust Anchor, which execute policy rather than grant exceptions.

## 14. Suspension

**[ARCHITECTURAL DECISION]** `suspended` is confirmed as a genuinely new state (today's schema has only "in `relays[]`" or "in `revocations[]`," nothing reversible between). Implementation requires no new field: a suspended relay simply fails the policy closure on the next aggregation round, excluding it from `relays[]` for that period without touching the write-once `revocations[]` array — naturally reversible once the suspension condition clears.

**Authority:** primarily **automatic** — the Trust Anchor's policy closure suspends on objective, low-risk-to-over-trigger conditions (reputation blacklist crossing, a confirmed post-admission protocol-compliance violation), matching this codebase's existing self-healing reputation-decay philosophy. Manual suspension by the Operator Verification Authority governance body remains available for non-automatable cause (e.g. a legal/abuse complaint) — both paths exist; automatic is primary, to keep the operational workload bounded (Phase 11).

## 15. Revocation

**[ARCHITECTURAL DECISION]** Reuses the existing, tested, write-once carry-forward `revocations[]` mechanism end-to-end (`consensus.rs:484-495`, `f031_revocation_wiring_tests`) — no changes to that mechanism itself.

**Node-level revocation** may be triggered automatically (compromise detected, reputation blacklist) or by the operator themselves (voluntary node retirement/replacement, §17).

**Operator-level revocation** — flipping an `OperatorID` roster entry to `revoked` — requires explicit authorization from the Operator Verification Authority governance body (human-gated; this is inherently tied to a KYC-side fact — discovered fraud, legal requirement, sustained abuse — and its blast radius, a cascade to every currently-delegated node, is large enough to require an accountable decision-maker rather than an automatic trigger).

**Cascading revocation (new, this system's one true addition to the revocation mechanism):** when an `OperatorID` is revoked, every currently-delegated `NodeIdentity`'s fingerprint is added to `revocations[]` in the same or next signed period — one-directional, and it does not touch the reverse: revoking one `NodeIdentity` never touches the `OperatorID` roster entry or the delegation count (this asymmetry is the entire point of the two-layer identity model, §5).

**What this cannot do, stated plainly (per architecture §16, reaffirmed here as policy):** the cryptographic layer enforces "one delegation key → ≤N nodes." It cannot enforce "one human → one delegation key." A revoked operator re-enrolling under a fresh, distinct KYC-verified identity is a KYC-provider-side Sybil-resistance gap, not something this codebase's cryptography closes alone (§18/§23).

## 16. Operator recovery

**[MIXED — the requirement that recovery be human-gated is a hard engineering/security constraint; the exact re-attestation workflow is governance/operational]**

Four cases, resolved:

- **Lost operator key** and **compromised operator key** are treated **identically** by policy (a private key that can no longer be trusted, for either reason, gets the same response): the old key is **revoked immediately** upon report — never a window where old and new are simultaneously valid. Recovery is a **re-attestation**: the operator must re-prove control of the *same* underlying KYC-verified identity to the Operator Verification Authority (a lighter-weight proof-of-same-identity check against the existing provider reference, not a full fresh KYC session), which then accepts a *new* operator keypair under the *same, retained* `operator_id`. Retaining `operator_id` is mandatory — losing it would let an operator "launder" a revoked cap or a suspended reputation by re-enrolling, which defeats the point of a persistent operator identity.
- **Lost node key** and **compromised node key** require **no operator-level action at all** — this is ordinary node replacement (§17): revoke the old `NodeIdentity`'s descriptor (existing mechanism, unchanged), generate a new one locally, submit a new delegation certificate under the still-valid operator key. No KYC involvement.

**Hard security constraint, directly answering this task's own warning:** recovery **must be manually approved** at launch (matching the "manual KYC initially" posture, §4) and **must require re-proving the underlying KYC identity through the Operator Verification Authority** — possession of an installer credential, a locally-stored enrollment token, or any secret recoverable from a compromised operator machine is **explicitly insufficient** to authorize operator-key recovery. This closes the exact attack the task warned against: an attacker who compromises only the install-time artifacts cannot silently replace the operator key.

**Abuse prevention:** old key always revoked before/at new-key issuance; re-attestation always required against the same provider reference; always human-gated at launch (automation is a possible future optimization, explicitly deferred, not decided here); unusual recovery-request patterns are a governance/operational signal for the Operator Verification Authority to flag for extra scrutiny — stated honestly as an operational control, not claimed as something cryptography alone prevents.

## 17. Node replacement

**[ARCHITECTURAL DECISION]** Sequence: revoke the old `NodeIdentity`'s descriptor (existing `revocations[]` mechanism) → generate a new `NodeIdentity` locally (unchanged `node_install::generate_identity`) → submit a new delegation certificate under the same, still-valid operator key. Cap-neutral (§6): the policy closure rejects a submission that would transiently exceed `N`, so revoke-then-add is required, not add-then-revoke.

**[GOVERNANCE]** Rate limit: no more than **2 node replacements per operator per rolling 30-day window** without triggering manual review. This is a soft limit (routes to review, does not hard-block — legitimate hardware failure happens) closing a gap not covered elsewhere: without it, an operator could use rapid revoke/recreate cycling to dodge a future node-scoped accountability mechanism (e.g. resetting a restart-count or reputation history via a fresh identity) while never touching the operator-level cap.

## 18. Abuse/Sybil policy

**[ARCHITECTURAL DECISION, with an explicit honesty statement per the task's own instruction]** The system's Sybil defense is layered: KYC verification cost/friction (external, out of this codebase's control) bounds the cost of obtaining a *distinct* verified identity; the cryptographic per-operator cap (§6) bounds what a *single* verified identity can do once obtained; reputation/blacklist (§12) and probation (§11) bound what a *misbehaving* node can do regardless of identity; cascading revocation (§15) bounds the blast radius of a *compromised or malicious* operator.

**This system does not, and cannot, cryptographically solve provider-side KYC fraud or duplicate-identity detection.** That is stated plainly here, per the task's explicit instruction not to overclaim: multiple accounts by the same person, or a revoked operator re-enrolling under a different verified identity, are gaps this codebase's cryptography cannot close alone (§15, §23 Threat #3/#9/#10). Real anti-Sybil strength is bounded by the KYC provider's own duplicate-identity detection — a governance/vendor-selection question (§8), not an engineering one.

## 19. Privacy requirements

**[ENGINEERING REQUIREMENT — structural, not a preference]** Confirmed and binding:

- Raw KYC documents, legal name, precise address, and ID numbers never enter Zero traffic, never enter consensus, never enter any node's local storage. Confirmed today: `ConsensusDocument`/`RelayListing` have no such field (`consensus.rs:94-121`, `vote.rs:18-32`), and this policy adds none.
- `OperatorID`'s public key is an opaque identifier — it does not, and structurally cannot, reveal real identity (it is a bare ML-DSA-65/Ed25519 public key, generated locally, never accompanied by any KYC-derived data outside the Verified Operator Record).
- Node traffic carries no operator-identifying data on the wire — confirmed today (`RelayDescriptor`/`NodeAd` have no operator field), and this must remain true as the new probation/membership sibling fields are added (§20) — enforced by the existing ADR-required-for-schema-change process (CLAUDE.md rule 2).
- Public consensus contains only necessary metadata: node/relay descriptors (as today), the new probation/admission membership state (§20), network-observed AS/country attribution (as today, via ADR 0010 — never operator-declared), and the opaque `OperatorID` public key (§20) — never anything that links back to a real-world identity.
- **Operator-to-node linkage is explicitly protected against becoming a B′-side channel** — see §17 of `OPERATOR_AND_NODE_ADMISSION_ARCHITECTURE.md`'s Decision 7, confirmed and finalized here: `GuardId` (`payments_bprime/guard_binding.rs:27-30`) is already, by construction, the node's own relay-identity keypair and nothing else ("This module does not mint a new Guard-identity concept" — direct source-code doc comment). **No binding from `OperatorID` to `GuardId` is added by this system.** Adding one would make an operator's real-world-linked identity permanently, publicly, cryptographically associated with every payment/balance-bearing `GuardId` they operate — `GuardId` is already public (published for path selection) and carries no anonymity-preserving construction of its own (confirmed: no blinding/anonymous-credential mechanism protects `GuardId`; ADR 0027's blinding protects the *client's* credential, not the Guard's identity). This decision holds regardless of whether B′ production settlement (`PRODUCTION_SETTLEMENT_ENABLED`, a compile-time `false` constant, `config.rs:21-22`, untouched by this policy) is ever enabled — if anything, the reasoning strengthens once real money is involved, not weakens.
- Node replacement mechanically produces a new `GuardId` with a fresh (zero) B′ balance, by design, not as a gap to fix — mirrors `reputation.rs`'s own stated philosophy ("a node cannot change its identity without losing its reputation history").
- An operator owning multiple nodes produces multiple, cryptographically unlinked `GuardId`s — B′ has, and must continue to have, zero cross-node aggregation or operator-awareness. If the "these N relays share an operator" fact needs to exist anywhere, it lives only in the delegation-certificate/operator-roster layer, never in B′.

## 20. Public visibility

**[GOVERNANCE]** Published in consensus/descriptor metadata (or a parallel, independently-fetchable lookup structure — implementation detail, ADR-determined): the node's identity/descriptor (as today), the node's current membership state (probation/admitted/suspended), and the delegating `OperatorID`'s public key or a derived short fingerprint of it. Publishing the `OperatorID` reference is a deliberate transparency choice: it lets any observer independently verify "this operator currently has ≤N delegated nodes" without trusting Admin DA's bookkeeping, mirroring this codebase's existing "everything independently re-derivable" PG-5 philosophy — while remaining an opaque key, never linked to a name (§19).

**Not published:** anything from the Verified Operator Record beyond the opaque `OperatorID` key; raw KYC data (never even reaches this layer, §4); precise operator-declared region (only coarse region, and only if collected, per architecture §17).

## 21. Audit requirements

**[ARCHITECTURAL DECISION]** Admission and revocation decisions are permanently retained as part of consensus-document history — this requires no new retention mechanism, since consensus documents are already historically retained and independently re-derivable by design. Every delegation certificate and vote is dual-signed and re-derivable, extending the existing PG-5 audit discipline unchanged. The Verified Operator Record's raw-input retention (§4) is a separate, **[LEGAL/COMPLIANCE]** question — deferred, not decided here — but the architecture must (and does, per §19) make short retention possible regardless of what governance/legal ultimately sets.

## 22. Appeals

**[GOVERNANCE]** A rejected or revoked operator may appeal to the Operator Verification Authority governance body (not Admin DA/Trust Anchor, which execute policy rather than grant exceptions). Operators are told which automated criterion failed (cap exceeded / probation health failed / compliance violation / reputation blacklist) but not given raw internal review notes — balancing appealability against not leaking deliberation. Initial operational target: a **30-day** review SLA — a governance/operational parameter, not a cryptographic guarantee.

## 23. Emergency actions

**[ARCHITECTURAL DECISION]** No new emergency-only side channel is introduced (a new bypass mechanism would itself become an attack surface — a way to route around k-of-n threshold trust). "Emergency" revocation reuses the existing mechanism exactly: any Trust Anchor may stage a fingerprint for revocation locally, taking effect at the *next* signed consensus period rather than waiting for an unrelated scheduled batch of other changes — this is a scheduling choice, not a new mechanism. The trust-anchor policy closure itself is already "human-reviewable, auditable... not a black box" (architecture §13) — this **is** the manual-override mechanism; no separate override path is added.

## 24. Governance ownership

**[GOVERNANCE]** The Operator Verification Authority governance body owns: KYC provider selection (§4), the exception allowlist (§6), operator-level revocation authorization (§15), recovery re-attestation approval (§16), and appeals (§22). This body is explicitly **separate from and does not sit inside** Admin DA/Trust Anchor's PG-5 trust computation — mirroring the architecture document's own "deliberately not centralized" principle (§13): KYC/human verification stays upstream and never becomes part of DirAuth's trust computation. Who staffs this body (in-house team vs. contracted KYC processor vs. hybrid) is, per architecture §29, itself a governance item this document does not resolve.

## 25. Policy review period

**[GOVERNANCE]** All governance-tunable parameters (§6's `N`, §11's probation durations, §12's thresholds) are reviewed no less than **every 90 days**, or immediately upon a material Sybil incident, whichever comes first. This is a concrete cadence, not an open-ended "as needed."

## 26. Initial launch parameters

**[GOVERNANCE — the canonical set, consolidating every value decided above]**

| Parameter | Initial value |
|---|---|
| Per-operator node cap (`N`) | 5, global (not role/region-specific) |
| Probation duration — Guard/Mix | 7 days |
| Probation duration — Exit | 14 days |
| Probation duration floor (hard) | 24 hours |
| Probation duration ceiling | 30 days |
| Minimum health-check count | 3 |
| Uptime/reachability threshold | ≥ 95% |
| Capacity/throughput floor | ≥ 1 Mbps (placeholder, governance-revisable) |
| Restart/crash auto-pass | ≤ 2 |
| Restart/crash manual-review band | 3–5 |
| Node-replacement soft rate limit | 2 per 30 rolling days |
| Appeal SLA | 30 days |
| Policy review cadence | 90 days |
| KYC verification method | Manual (option D) |
| KYC re-verification period | None (indefinite validity until revoked for cause) |
| Operator inactivity expiry | None |
| Node membership lease/expiry | None (event-driven suspension/revocation only) |
| Maximum operators | Unbounded |

## 27. Future-change rules

**[ARCHITECTURAL DECISION]** A change to a value in §26 that is purely a `params: BTreeMap<String, u64>` value (e.g. `N`, `probation_period_days`) ships as an ordinary governance-approved consensus-period parameter update — no new ADR required, matching `probation_period_days`'s own existing designed precedent, but it must be logged in the governance decision record (§21). A change that alters the *consensus schema* (a new field, a new state, a new aggregation rule) requires a new ADR per CLAUDE.md rule 2, with test vectors written before implementation per CLAUDE.md rule 3 — see `OPERATOR_ADMISSION_ADR_PLAN.md`.

---

## Canonical Decision Table

| Decision | Final Decision | Initial Value | Rationale | Security Impact | Privacy Impact | Owner | ADR Required |
|---|---|---|---|---|---|---|---|
| D1 — Node cap enforcement model | Hard, consensus-parameter-enforced via trust-anchor policy closure | N/A (mechanism) | Reuses a real, already-wired extension point; deterministic and independently re-derived, not a soft admin whim | Bounds worst-case single-identity network share | No new PII surface | Engineering (mechanism) / Governance (value) | ADR-C |
| D1 — Node cap value N | Global per-operator cap | N = 5 | No engineering-derivable ideal exists; matches existing PG-5 dev-fixture scale, headroom for Guard+Mix+Exit + spares | Directly bounds Sybil concentration | None | Governance | ADR-C |
| D1 — Cap counting rule | Admitted + probationary count; revoked excluded; suspended counts | See §6 | Prevents probation-cycling bypass of the cap; revocation gives a clean replacement path | Closes an under-cap-during-probation gap | None | Engineering | ADR-C |
| D1 — Cap exceptions | Governance-approved allowlist, raised N per approved `operator_id` | Manual, logged | Legitimate infra operators need >N without weakening the default | Bounded, auditable exception, not an open door | None | Governance | ADR-C |
| D2 — Probation composition | C: time + health (not time-only, health-only, or mandatory-review) | 7d Guard/Mix, 14d Exit | Mandatory per-node human review does not scale; automated criteria are auditable via the policy closure | Rejects non-functional/malicious nodes before real traffic | None | Engineering (mechanism) / Governance (durations) | ADR-B |
| D2 — Probation floor/ceiling | Hard floor 24h, ceiling 30d | See §11 | Prevents parameter-change abuse of the floor; prevents indefinite limbo at the ceiling | Guardrails against future misconfiguration | None | Engineering | ADR-B |
| D3 — Enrollment-service trust model | Hybrid: conventional web auth for the KYC-service interaction; operator's own dual-signature key is the only cryptographically trusted artifact reaching Admin DA | N/A | Enrollment service sits outside the anonymity-critical plane; nothing it signs is trusted as a DirAuth input | Compromise of enrollment service cannot forge a delegation certificate or touch consensus | Keeps KYC-adjacent auth conventional without weakening the trust-relevant crypto | Engineering | ADR-A |
| D4 — Operator key recovery | Re-attestation-gated, human-approved, old key always revoked first/immediately, `operator_id` retained | Manual only at launch | Installer-credential possession must never be sufficient to hijack an operator identity | Closes the exact "silent replacement" attack named in the task | Re-attestation reuses the existing KYC reference, no new PII collection | Operator Verification Authority | ADR-A |
| D5 — Probation traffic authority | Hybrid: Admin DA-operated dedicated prober (primary) + synthetic test-client traffic (secondary); operator self-test never sufficient alone | N/A | Prevents "operator measures itself" trust collapse | Removes the single biggest probation-bypass vector | No real user traffic exposed to unvetted nodes | Engineering | ADR-D |
| D6 — Global vs. role/region caps | Global only, v1 | N = 5, no role/region sub-caps | Smallest policy providing adequate protection; mechanism is extensible later without a schema change | Sufficient Sybil bound without added complexity/attack surface in an unproven mechanism | None | Governance | ADR-C |
| D7 — B′/Guard identity binding | `GuardId` = `NodeIdentity` only; no `OperatorID` binding, ever | N/A | `GuardId` is already public; binding it to a KYC-linked identity would create the exact linkability leak the layered-identity model exists to prevent | No security gain from binding; real risk from not-binding is zero (cap enforcement doesn't need it) | Prevents a public, permanent, cryptographic link from a verified human to a payment-bearing relay identity | Engineering | None (explicitly no B′ change) |
| New — Operator classes | Individual / Organization | 2 classes | Minimal classification needed only to route the cap-exception process | None beyond routing | None | Governance | None |
| New — Role eligibility for admission | Guard/Mix/Exit only; Admin DA/Trust Anchor excluded (separate, existing governance process) | N/A | Prevents scope creep into PG-5's own separately-tracked authority-headcount governance | Keeps authority-role trust separate from relay-operator trust | None | Governance | None |
| New — Node replacement rate limit | ≤ 2 per 30 rolling days, soft | Manual review above | Closes a probation/accountability-cycling gap not covered by the cap alone | Reduces abuse of identity churn to dodge reputation/restart history | None | Governance | None |
| New — Operator-level revocation authority | Operator Verification Authority, human-gated | N/A | Cascading blast radius (many nodes) warrants an accountable decision-maker, not an automatic trigger | Bounds mistaken/malicious mass-revocation | None | Governance | None |
| New — Public `OperatorID` disclosure | Published as opaque key/fingerprint alongside node metadata | See §20 | Independent auditability of the cap without trusting Admin DA's bookkeeping | Transparency control | Opaque key only, never linked to a name | Governance | ADR-E |
| New — KYC re-verification / operator inactivity expiry | None; indefinite validity until revoked for cause | N/A | Avoids unnecessary friction and repeated PII exposure with the KYC provider | Reduces attack surface (no periodic re-auth flow to attack) | Minimizes repeated KYC-provider interaction | Governance | None |
| New — Node membership lease/expiry | None; event-driven only | N/A | Matches the existing revocation model's own event-triggered (not calendar-triggered) philosophy; avoids manufactured operational churn | No change | No change | Governance | None |
| Deferred — Regional/jurisdiction restrictions | Deferred | TBD | Genuinely legal/compliance, outside engineering's authority | N/A until decided | N/A until decided | Legal/Compliance | N/A |
| Deferred — KYC provider selection, retention period, jurisdiction posture | Deferred | TBD | Genuinely legal/compliance | N/A until decided | N/A until decided | Legal/Compliance | N/A |

*(No row uses "TBD" except the two rows that are genuinely legal/compliance decisions outside engineering's authority, per this task's own instruction.)*

---

## Threat Model Validation

Re-run against the finalized policy (§6-§20). Format: mitigates / partially mitigates / does not mitigate.

| Threat | Status | Why |
|---|---|---|
| Fake KYC identity | Does not mitigate | Entirely the KYC provider's responsibility (§18); this codebase's cryptography starts only after verification |
| Duplicate operator (same person, multiple accounts) | Does not mitigate | Stated plainly in §18: cryptography cannot detect this; depends on the KYC provider's own duplicate-detection |
| Sybil operator (many fake operators) | Partially mitigates | KYC friction (external) + per-operator cap N=5 (§6) bound the damage *per successfully-faked identity*, but do not prevent obtaining fake identities in the first place |
| Stolen enrollment token | Mitigates | Single-use, discarded on redemption (§9) — a stolen-but-unredeemed token can be invalidated; a stolen-and-redeemed token only yields one operator/node registration, individually revocable |
| Stolen operator key | Mitigates | §16's recovery policy: immediate revocation on report, re-attestation-gated reissuance; the old key can no longer sign valid delegation certificates the moment it's revoked |
| Compromised node | Mitigates | Existing, tested `revocations[]` mechanism (§15/§17); operator identity and cap slot are untouched |
| Malicious operator (intentional abuse) | Mitigates | Reputation/blacklist (§12) feeds automatic suspension (§14); sustained abuse escalates to operator-level revocation (§15) |
| Revoked operator re-enrolling under a fresh identity | Does not mitigate | Stated plainly in §15/§18: this is fundamentally a KYC-provider Sybil-resistance gap, not a cryptographic one |
| Authority compromise (Admin DA/Trust Anchor key) | Mitigates (to the same degree PG-5 already does) | Same k-of-n threshold, independent re-derivation this codebase already relies on for ordinary relay admission — this system adds no new authority-compromise surface |
| KYC provider compromise | Partially mitigates | §4/§19's minimal-data-retention discipline bounds what a provider breach can expose into Zero's own systems; provider vetting itself is a governance decision (§8), not solved here |
| Measurement manipulation | Mitigates | §12's design principle (operator cannot be both measured and measurer) is the direct countermeasure; primary measurement is Admin DA-operated and independent |
| Probation bypass | Mitigates | §11's hard-fail/soft-fail distinction plus the 30-day ceiling prevents both silent skip and indefinite limbo; admission is gated by the same policy closure as everything else, no side-door |
| Operator-to-node linkability leak | Mitigates | §19/§20: only an opaque `OperatorID` key is public, never KYC data; §17 of the architecture doc's Decision 7 confirms `GuardId` carries no operator binding |
| Directory/consensus privacy leak (new fields) | Mitigates, contingent on ADR review discipline | §19 states the requirement structurally; actual enforcement is the existing ADR-required-for-schema-change process (CLAUDE.md rule 2) — this is a process control, correctly acknowledged as such |
| Geographic privacy leak | Mitigates | §8/§19: coarse region (if collected) stays authority-private; network-observed AS/country (already public via ADR 0010) is kept structurally separate from operator-declared region |
| B′ identity abuse (operator-to-payment linkage) | Mitigates | §19/D7: no `OperatorID`-to-`GuardId` binding is added, by explicit decision, closing this before it could open |
| Node-replacement/probation-cycling abuse | Mitigates | New §17 rate limit (≤2/30 days) closes this gap, not covered by the cap alone |

**Explicitly not claimed:** this policy does not, and cannot, cryptographically solve KYC-provider-side identity fraud or duplicate-person detection. Every threat row above that says "does not mitigate" or "partially mitigates" says so because that is the honest, engineering-grounded answer, not because the policy is incomplete by its own standard.

## Privacy Validation

Confirmed against current source, and against every decision in this document:

- Raw KYC never enters Zero traffic — confirmed structurally (§4, §19); no wire packet type or consensus field carries it, and none is added here.
- Raw KYC never enters consensus — confirmed: `ConsensusDocument`/`RelayListing`'s current field set (`consensus.rs:94-121`, `vote.rs:18-32`) has no such field, and this policy's only new consensus-visible additions are the opaque `OperatorID` key and the membership state (§20) — both already reviewed for linkability in §19.
- Legal name never enters consensus — confirmed, same basis.
- Precise address never enters consensus — confirmed; even coarse region is authority-private-only unless a future, separate decision changes that (§8).
- ID numbers never enter consensus — confirmed, same basis.
- `OperatorID` does not reveal real identity — confirmed: it is a bare, locally-generated public key with no accompanying KYC-derived data at any layer below the Verified Operator Record.
- Node traffic does not reveal KYC identity — confirmed: `RelayDescriptor`/`NodeAd` carry no operator field today, and none is added.
- Public consensus contains only necessary metadata — confirmed against the exact field-by-field breakdown in §19.
- Operator-to-node linkage is protected according to the chosen policy — confirmed: linkage is auditable only through the opaque `OperatorID` key (§20, a deliberate transparency choice), never through KYC data, and explicitly never through B′'s `GuardId` (§19/D7).

No decision in this document was found, on review, to create unnecessary linkability beyond what §20 deliberately and explicitly chooses to expose for auditability.

## Operational Validation

Checked against Phase 11's requirement that the policy be actually operable, not merely elegant:

- **Manual approvals per node, routine path:** zero (§11/§13 — C is time+health only; human review is the exception, not the default).
- **Manual approvals per node, exception path:** bounded to the 30-day ceiling, borderline-metric, and appeal cases (§11, §13, §22) — not every node, not routine volume.
- **Authority workload:** Admin DA/Trust Anchor workload is additive to their existing relay-descriptor intake/vote/aggregate cycle using the same pipeline shape (§10) — no new authority *type* of work, just a new artifact type flowing through the same steps.
- **Probation monitoring workload:** delegated to a dedicated Admin DA-operated prober (§12), not to a human — this is explicitly the point of graduating `dev_measure.rs`'s pattern rather than inventing manual probation monitoring.
- **Recovery workload:** bounded by design to actual loss/compromise events, which are expected to be rare relative to total operator count; always human-gated (§16), a deliberate, accepted operational cost in exchange for closing the silent-key-replacement attack.
- **Revocation workload:** node-level is largely automatic (§15); operator-level is human-gated but, by definition, rare (fraud/abuse/legal cases, not routine churn).
- **Node replacement:** self-service for the operator (§17), rate-limited but not gated by manual approval in the common case.
- **Operator appeals:** bounded SLA (30 days, §22), routed to a single body (Operator Verification Authority), not fanned out across PG-5.
- **Incident response:** emergency revocation reuses the existing per-period publication mechanism (§23) — no new incident-response process to staff or drill beyond what PG-5 already requires.
- **Authority-compromise response:** identical to PG-5's existing, already-documented response (§26/architecture §14) — this system adds no new authority-compromise scenario.

**Conclusion:** the policy is operable at the described launch scale (N=5, manual KYC, no periodic re-verification) without requiring a large standing review staff — the design consistently routes to automatic/deterministic mechanisms first and reserves human judgment for genuinely exceptional, low-volume cases.

## Implementation Readiness

**"The admission system is ready for implementation planning": TRUE.**

Checklist:

- [x] All major governance decisions are explicit (§6-§27, Canonical Decision Table)
- [x] Architectural decisions are explicit (mechanism choices throughout §6-§17, validated against real current source)
- [x] Required ADRs are identified (`OPERATOR_ADMISSION_ADR_PLAN.md`)
- [x] No core open question remains — all 7 of the architecture document's §30 open questions are resolved above (D1-D7 in the Canonical Decision Table), plus the additional governance decisions Phase 3 required
- [x] Privacy boundaries are explicit (§19, Privacy Validation)
- [x] Trust boundaries are explicit (§13, §24, D3's Enrollment Service ≠ Authority ≠ Network Data Plane preservation)
- [x] Operator/node lifecycle is explicit (§10-§17, and the architecture document's §15 membership-lifecycle diagram, now parameterized by this document)
- [x] Probation policy is explicit (§11, §12, with concrete initial values)
- [x] Anti-Sybil policy is explicit (§18, with an honest statement of its limits)
- [x] Recovery policy is explicit (§16, with the silent-replacement attack explicitly closed)
- [x] Revocation policy is explicit (§15, including the new cascading-revocation addition)
- [x] B′ interaction is explicit (§19/D7 — explicitly *no* new interaction, and why)

This document does not itself unblock implementation of code — the ADRs in `OPERATOR_ADMISSION_ADR_PLAN.md` must still be written and accepted first (CLAUDE.md rule 2), and test vectors must precede implementation (CLAUDE.md rule 3), per the architecture document's own Migration Strategy (§24) and Implementation Phases (§25). What this document unblocks is the *start* of that ADR-writing process, by removing every open governance question that would otherwise stall it.
