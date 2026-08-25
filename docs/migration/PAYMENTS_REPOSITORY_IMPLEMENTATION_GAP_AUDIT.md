# Payments / Economics Repository Mapping Against PAY-001 (main branch)

**Scope:** Read-only. No source, ADR, or decision matrix was modified. Nothing was committed or pushed. No policy is invented — every conclusion below is either a direct trace of the current repository (branch `claude/zero-protocol-v3-audit-8kxac9`, HEAD `581a8ff`, unchanged throughout this task) or a direct quote/citation of the three documents read from `origin/main`. Architecture B, the five trust domains, the D/PD/POL/CR classification, and every other PAY-001 term are preserved exactly as written in the source documents — none are silently renamed or reinterpreted.

**Correction to a prior session's report:** an earlier audit in this engagement stated the three payments documents "do not exist." That was true only of the feature branch's working tree at the time. This task's instruction to check `main` explicitly was correct to give — the documents are real, substantial, finalized artifacts on `origin/main`, and this report supersedes that earlier claim.

---

## 1. Main-branch ADR confirmation

Confirmed by `git fetch origin main` (updated `1be2279..ae93d65`) and `git ls-tree -r origin/main`, then reading each file's exact content via `git show origin/main:<path>` — the working tree was never switched, so the feature branch was not touched:

| Document | Path on `origin/main` | Length |
|---|---|---|
| PAY-001 ADR | `docs/migration/PAYMENTS_FINAL_ADR.md` | 306 lines |
| Decision matrix | `docs/migration/PAYMENTS_ACCOUNTING_DECISION_MATRIX.md` | 140 lines |
| Source research | `docs/migration/zero-payment-v4-research (1).md` | 278 lines |

All three are present, non-trivial, and internally consistent with each other (the ADR and matrix both cite the research document as their source of truth and cross-reference the same section numbers).

**Also worth noting:** the ADR itself (§4) was written *without access to this repository* — its own text states "No Zero Protocol source code is present in this environment... I will not classify code I have not read. The requested classification is deferred pending repository access," and its §4.2 lays out the exact audit procedure this report now executes. This report is that deferred audit, now performed with real repository access.

---

## 2. PAY-001 current status

Quoted directly from the ADR header and §9–§10:

- **ADR ID:** PAY-001
- **Status:** `PROPOSED — NOT APPROVED. Not implementation-ready.`
- **Verdict:** `C — architecturally incomplete`
- **Decision:** Adopt **Architecture B with Architecture A's primitive choices** as the target — `payment → issuance federation → anonymous voucher → mixnet-mediated redemption → threshold-signed ticket → Guard verification → session lease` — but this is recorded as "the recommended target, not an authorization to build the full system," contingent on closing every §5 Governance-defined item and every §9 blocker.
- **Sign-off table (§10):** five required sign-offs (Protocol architecture, Cryptography-external, Finance/accounting, Governance, Legal/compliance), **all five unchecked**. "This ADR is not in effect until all five sign-offs are recorded."
- **What may proceed now:** freezing the §5 Frozen list; prototyping B-1 through B-8 behind a feature flag with no real revenue; the repository audit this report performs; drafting governance proposals.
- **What must not proceed:** any mainnet or revenue-bearing deployment; any accounting or settlement implementation in any form; Architecture C outside an isolated testnet; threshold signing beyond prototype, pre-audit.

---

## 3. Accounting decision matrix status

Quoted directly from the matrix's classification key and tally:

| Code | Meaning |
|---|---|
| **D** | DECIDED — specified unambiguously; ratification only |
| **PD** | PARTIALLY DECIDED — principle proposed, parameters/mechanism missing |
| **POL** | POLICY DECISION REQUIRED — no technical blocker, someone must choose |
| **CR** | CRYPTOGRAPHIC RESEARCH REQUIRED — not decidable with current published constructions |

| Class | Count | Items |
|---|---|---|
| **D** | 3 | G (redemption semantics), P (duplicate redemption), V (privacy guarantees) |
| **PD** | 8 | C, D, E, F, H, O, Q, U |
| **POL** | 14 | A, B, I, J, K, L, M, N, R, S, T, W, X, Z |
| **CR** | 1 (partial) | Y (rotation without anonymity-set fragmentation) |

The matrix's own summary: **"Nothing in the money path is fully decided. The three D items are all access-path or documentation items. Every question touching revenue, settlement, or the ledger is POL or PD."** This report does not relitigate that tally — it is quoted, not recomputed.

---

## 4. Economics (`src/economics.rs`)

**Classification: UNWIRED**, and additionally: **architecturally targets a different, superseded reward model than PAY-001's recommended architecture.**

This module implements ADR 0017's bilateral-receipt/bandwidth-marketplace economics (0.35 Reputation / 0.30 Uptime / 0.25 Transfer / 0.10 Service weighted formula, `x^0.8` sublinear payout curve, role multipliers Exit 1.8/Bridge 1.3/Guard 1.2/Mix 1.0/HSDir 0.8, 50/50 net-revenue split). Traced call graph: **zero callers anywhere in `src/` outside its own `#[cfg(test)]` block.** No scheduler, CLI command, or runtime path constructs a `RelayPerformanceRecord` or invokes `PayoutEngine::calculate_epoch_distribution`.

Cross-referencing against PAY-001 directly:

- **ADR §4.1 predicted:** *"Capacity-measurement-driven payout logic — Expected SUPERSEDED — Payment basis moves to tickets; capacity becomes an admission signal only."* **Confirmed.** `economics.rs`'s `verified_transfer_score` field is documented as "for Guard nodes: Derived strictly from DirAuth-measured capacity" — exactly the capacity-based basis PAY-001's Architecture B replaces with ticket counts (research doc §"Step 9: economics, resolved" — *"Pay Guards per redeemed ticket... This is the metric that was unavailable in the old design, where counting redemptions meant counting client volume [i.e. capacity/bytes]"*).
- **ADR §4.1 predicted:** *"35% reputation weight in reward computation — Expected SUPERSEDED — Explicitly flagged for replacement by the source document."* **Confirmed, and doubly so.** `economics.rs::ContributionCalculator::WEIGHT_REPUTATION = 0.35` is a *literal, exact* match to the research document's own phrase "Replace the 35% 'reputation' weight" and the ADR's §3.3 "The 35% reputation weight must be replaced with a fully specified deterministic function of measurable inputs. The source document flags this as an open item and does not supply the function." Matrix item **I** (Reputation weighting, **POL**) is precisely this gap: the replacement function is not specified anywhere, in either the source material or this codebase.
- Its `reputation_score` field is documented in-source as "DirAuth-assigned" — no DirAuth code anywhere in `src/dirauth/` assigns any such score (confirmed empty grep for "reputation" under `src/dirauth/`). That data source doesn't exist independent of the wiring gap or PAY-001.

**Persistence:** none — `economics.rs` has no store; results (if ever computed) live only in the caller's stack, and there is no caller.

**Relation to PAY-001:** this module is not a partial implementation of PAY-001's ticket-based reward model — it targets a *different, earlier, capacity-based* model (ADR 0017) that PAY-001's own source material explicitly recommends replacing. It cannot be extended into PAY-001 compliance; it would need to be replaced by ticket-count accrual logic once matrix item **H** (reward-per-ticket formula, currently PD — principle stated, no formula) is resolved.

---

## 5. Proof-of-relay (`src/proof_of_relay.rs`)

**Classification: UNWIRED.** Directly answering the task's specific questions:

| Question | Finding |
|---|---|
| What is actually signed? | A `BilateralReceipt`: `(epoch_id, reporter_relay_id, peer_relay_id, cells_sent, cells_received, timestamp)` — a claim about **link-level cell counts between two relays**, not about serving a client or a ticket. |
| Who produces the proof? | Each relay, about its own link to one neighbor. |
| Who verifies it? | `ReceiptRegistry::verified_link_transfer` takes `min(claimed_sent, counterparty's claimed_received)` per direction — but nothing outside the module calls `submit_receipt` or `verified_link_transfer`, so nothing verifies anything in the running system today. |
| What identity is bound? | A raw 32-byte `relay_id` — never a client, session, ticket, or `pk_session`. |
| Does it provide real cryptographic signatures? | **No.** `sign_dummy`/`verify_dummy` — named "dummy" in the source itself — compute `SHA256(shared_symmetric_key ‖ digest)` and compare bytes. This is not Ed25519, not ML-DSA, and not the BLS12-381 threshold construction PAY-001 specifies (B-2). It also violates this repository's own CLAUDE.md invariant against authenticating with a shared/symmetric key where an asymmetric identity key is expected, independent of PAY-001 entirely. |
| Replay protection? | None visible in this module — no nonce or epoch-binding check beyond the `epoch_id` field being part of the signed digest; no registry-level rejection of a resubmitted identical receipt was found in the traced code beyond the `HashMap` overwrite-on-resubmit behavior of `submit_receipt`. |
| Can it establish "Guard X served ticket Y"? | **No.** It cannot, structurally — it has no concept of a ticket, a client, or a Guard-serving-a-client event. It proves link-to-link cell counts between two *relays*, which is an entirely different claim from "this Guard redeemed this ticket for this session." |
| Is it suitable for PAY-001's service-proof requirement (stage 6, §3.1)? | **No.** PAY-001 §3.1 states the authoritative accounting event must attribute *a specific Guard serving a specific ticket* — the *derived proposal* (not part of the source-of-truth research document, but recorded in the ADR) is "a client-signed Noise handshake transcript binding `pk_session` to the Guard's identity, submitted as per-epoch counts plus a Merkle root." `proof_of_relay.rs` proves something structurally different (peer-to-peer cell counts) using a mechanism (bilateral min-rule between two relays) with no place for a client-signed transcript, a `pk_session`, a ticket, or a Merkle root at all. Reusing it would require a new design, not a wiring change — consistent with the ADR's own instruction not to invent a new proof protocol here. |
| Current callers | None, outside its own `#[cfg(test)]` block and `tests/phase9_economics_accounting_tests.rs`. |

**Relation to PAY-001's stage-6 blocker:** this confirms, from source, exactly what the ADR predicted without seeing the code: *"the source document specifies no such proof"* (ADR §3.1) — and neither does this repository. `proof_of_relay.rs` was built to solve a different problem (ADR 0017's link-bandwidth-verification threat model) that predates PAY-001 and does not answer PAY-001's service-proof question.

---

## 6. Accounting (`src/accounting.rs`)

**This is the single most important divergence between the ADR's prediction and what this repository actually contains.**

The ADR's §4.1 table predicted: *"Any accounting/ledger module — Expected UNWIRED — No accounting architecture exists to wire it to."* That prediction is **wrong for this specific module** — not because the ADR reasoned incorrectly, but because it was written without repository access and could not know a pre-existing, unrelated accounting module already lives in this codebase, predating this entire payments research effort.

**Classification: LIVE.** Full trace:

- **Who writes accounting records:** `node_loop.rs` (relay forwarding loop — `record_mix_bytes`, `record_exit_bytes`, `record_circuit_served`), `daemon.rs` (client VPN session — `record_circuit_built`, `record_guard_bytes`, `record_hs_bytes`), `hs_listener.rs` (`record_hs_connection`).
- **What event creates an entry:** self-observed local traffic counters — bytes forwarded per role, circuits built/served, hidden-service connections, uptime. **Not** an externally-verified event of any kind.
- **Who reads them:** the same processes, via `main.rs`'s CLI (`status`/`usage`/`earnings` subcommands print the local snapshot); `operational_monitor.rs`/`alpha_validation.rs`/`node_ops.rs` for monitoring/test harness purposes.
- **Is the entry authoritative?** **No.** It is unilaterally self-reported by the node whose earnings it computes, with no counterparty check, no external verification, and no relationship to `proof_of_relay.rs`'s bilateral min-rule (which exists but is never called — §5).
- **Persistence:** yes — real, working JSON persistence (`AccountingSnapshot` → `~/.zero_protocol/accounting.db`), schema-versioned, corruption-tolerant (falls back to a fresh snapshot rather than panicking on unreadable/wrong-schema data).
- **Recovery:** load-on-start falls back cleanly on corruption; no crash-consistency guarantee beyond "last successful `save()` wins" — no write-ahead log, no atomic rename, no journal.
- **Replication:** none. Single local file per node. No BFT/consensus layer of any kind.
- **Double-payment protection:** none exists, because there is no payment step at all — `spend_units` only enforces a local, non-negative balance invariant (`spent ≤ earned`) against the node's own in-memory counters. Nothing external can be double-spent because nothing external is ever spent.
- **Auditability:** `export_json`/`print_status` expose the raw local snapshot; there is no Merkle root, no spot-audit mechanism, and no external party can verify a node's claimed `earned_units` against anything.
- **Privacy implications:** the counters are role-partitioned byte totals (`guard_bytes_*`, `mix_bytes_*`, `exit_bytes_*`, `hs_bytes_*`) with **no per-client, per-circuit, or per-session breakdown persisted** — consistent with CLAUDE.md's forbidden-telemetry list. This module does not appear to create a deanonymization surface by itself.

**Direct comparison against the matrix items named in the task:**

| Item | Matrix class | Matrix finding | `accounting.rs` reality |
|---|---|---|---|
| **B** — Revenue recognition | POL | "Nothing. Not addressed anywhere." | N/A — module has no concept of revenue at all, only relayed-byte counters converted to arbitrary local "units." |
| **C** — Relay pool calculation | PD | α=0.50 proposed, base undefined | N/A — no pool concept; `calculate_earnings` produces a per-node unit count with no pool, no split, no α. |
| **H** — Reward-per-ticket formula | PD | Principle only, no formula | N/A — no ticket concept exists in this module; `calculate_earnings` is per-MB/per-circuit/per-hour/per-HS-connection, an entirely different metric family. |
| **J** — Minimum payout | POL | Nothing | N/A — no payout step exists; `earned_units` never leaves the local file. |
| **K** — Settlement frequency | POL | Nothing | N/A — no settlement step exists. |
| **L** — Settlement asset | POL | Nothing, "cannot be deferred past ledger design" | N/A — no asset of any kind; `earned_units` are dimensionless local integers, not fiat or token. |
| **M** — Fees | POL | Nothing | N/A. |
| **N** — Refunds/chargebacks | POL | "Unaddressed and structurally hard" | N/A — no payment exists to refund. |
| **R** — Accounting persistence | POL | "Nothing. No design exists." | **Partially contradicted** — a real, working per-node persistence design *does* exist (JSON snapshot, schema versioning, corruption fallback), but it is local-only, unreplicated, and answers none of the *network-wide* authoritative-ledger questions matrix item R is actually asking about (a single node's local file is not a network accounting design). |
| **S** — Replication/consensus | POL | No solution named, forbidden: central DB, bespoke consensus | Confirmed absent — `accounting.rs` is neither a central database nor a consensus system; it simply doesn't replicate at all. |
| **T** — Restart/recovery | POL | Nothing | Confirmed **partially present** at the single-node level (corruption-tolerant load) but absent at the network level (no cross-node reconciliation, no double-payout prevention across a restart, because there is no payout). |
| **U** — Auditability | PD | Derived proposal: per-epoch counts + Merkle root, DA spot-audit | Confirmed absent — `export_json` is a raw local dump, not a Merkle-committed, externally-auditable structure. |

**Net finding for §6:** `accounting.rs` is real, live, and locally well-engineered, but it operates one layer below every open question in the matrix — it is a *local usage counter*, not a *network accounting system*. It answers "what did I see myself do" and none of R/S/T/U's actual questions about a *shared, authoritative, verifiable* ledger. It is also currently vulnerable to exactly the self-reporting weakness both ADR 0017 (which motivated `proof_of_relay.rs`, itself unwired — §5) and PAY-001 (which requires a Guard-side *proof*, not a self-report — §3.1) separately identify as the root problem with "pay based on what a node claims about itself."

---

## 7. Reputation / reward

**Determination: no live path currently allows reputation — including client-reported handshake failures — to reach payment.**

Trace (unchanged from source since the prior audit in this engagement; re-verified against current HEAD):

1. `reputation.rs`'s `ReputationStore` is client-local: `record_handshake_ok`, `record_handshake_err(node_id, class: HandshakeFailureClass)`, `record_circuit_success/failure`, `record_timeout` — each client independently tracks relay behavior it personally observed, including handshake failures.
2. The only function anywhere shaped to combine a reputation score with earnings is `accounting.rs::contribution_score(usage, bandwidth, rep_score: f32)`, invoked only through `AccountingStore::refresh_contribution(rep_score)`.
3. **`refresh_contribution` has zero callers anywhere in `src/`.** It is not called by any of the live accounting call sites traced in §6. The live earnings function, `calculate_earnings`, takes only `usage`/`bandwidth` — no reputation input at all.
4. `economics.rs`'s `RelayPerformanceRecord.reputation_score` field exists but the whole struct is unwired (§4).

**Direct answer to matrix item I and ADR §4.1's "MUST BE SEVERED" line:** *currently, it already is severed* — but as an accident of the hook never being wired up, not as a deliberate architectural guarantee. The ADR's own phrasing — *"Client-reported reputation feeding rewards — MUST BE SEVERED — Off-path RST injection would let an adversary drive honest relays out of revenue"* — is a requirement about what must **remain** true, and the code contains a ready-made, trivially-wireable mechanism (`rep_score: f32`, sourceable in one line from `ReputationStore::score(node_id)`) that would silently recreate exactly this vulnerability the moment anyone connects it without reading PAY-001 first. This is the same latent-footgun finding as the prior audit in this engagement, now explicitly cross-referenced to the ADR's own severance requirement and matrix item **I**.

---

## 8. Credentials / double-spend (`src/credentials.rs`, `src/double_spend.rs`, `src/link_handshake.rs`)

**Classification: UNWIRED, and built for a different sub-architecture (A) than the one PAY-001 recommends (B).**

- `credentials.rs` implements RFC 9474 **Blind RSA-2048** with a **single issuer** (`IssuerPublicKey`/`IssuerPrivateKey` — one keypair, `test_fixture()` constructs one directly; no threshold, no `t`-of-`n`, no federation anywhere in the module).
- `double_spend.rs` implements a **single-registry** epoch-scoped Bloom filter plus exact spent-**nonce** registry (the code's own vocabulary is "nonce," not "nullifier" — worth preserving precisely per this task's terminology instruction, since PAY-001 consistently says "nullifier" for the committee-CAS object it describes; these are related but not identical concepts — the code's nonce registry is a local Guard-side structure, PAY-001's nullifier lives at a distributed threshold committee).
- `link_handshake.rs` is the only caller of either module (`LinkHandshakeValidator`, Guard-side: verify RSA signature + check the local `DoubleSpendRegistry`) — and it itself has **zero callers**. `node_loop.rs` contains an explicit comment noting its `0x10` opcode collides with an unrelated, live `MSG_PUNCH` (NAT traversal) opcode and "cannot accidentally" reach this handler — i.e., the real dispatcher's `0x10` means something else entirely.

**Grep-confirmed absence of every Architecture-B-specific primitive** named in PAY-001 (B-1 through B-8): no `BLS12-381`, no `threshold_blind`/`fedimint`, no `issuance_federation`/`redemption_committee`, no `OHTTP`, no `Noise_IK`, and no `guard_set` in the PAY-001 sense anywhere in `src/`. (A grep for "guard_set"/"guard set" does return hits, but every one is this repository's pre-existing, unrelated *persistent entry-guard pinning* concept for circuit-diversity path selection — `GuardSetMember`, `guard_set.json` — a naming collision with PAY-001's 16-guard ticket-scoped set, not a match.)

**Direct cross-reference to ADR §4.1's predictions:**

| ADR §4.1 prediction | Confirmed? |
|---|---|
| Guard-side voucher/credential verification — SUPERSEDED | **Confirmed present in source, and confirmed to be exactly the mechanism Architecture B (B-4: "Guard sees only a ticket... zero state, zero network calls") eliminates.** `link_handshake.rs`'s `LinkHandshakeValidator` is Architecture A/RFC-9474-shaped Guard-side credential verification — precisely what PAY-001's target architecture removes. |
| Guard-side double-spend state (Bloom filter, HashSet, spent-set) — SUPERSEDED | **Confirmed present** (`EpochBloomFilter`, `EpochSpentStore` in `double_spend.rs`, referenced by the Guard-side validator) — exactly the state PAY-001 moves to committee threshold-CAS. |
| Single-issuer blind-signature code — SUPERSEDED | **Confirmed** — `credentials.rs` is single-issuer Blind RSA-2048, not the threshold blind BLS12-381 PAY-001 specifies (B-2). Note this is also a *different cryptographic primitive family* (RSA vs. pairing-based BLS), not just a threshold-vs-single difference — adopting PAY-001 as written would replace the primitive, not just federate the existing one. |
| Guard→shard synchronous lookup at connect — SUPERSEDED | **Partially confirmed, with a nuance worth preserving:** the current code has no network "shard" call at all — `LinkHandshakeValidator`'s double-spend check is a purely local, in-process lookup against a Guard-local registry, which is actually *simpler* than either Architecture A (local pairing + CAS to a nullifier shard) or B (no Guard-side state at all) as described in the research document. It doesn't need to be "superseded" by removing a network call, because it never had one — but it does still hold exactly the Guard-side voucher/spent-state that both A's CAS model and B's stateless model differ from. |

**Reusability:** the cryptographic engine in `credentials.rs` (blinding/unblinding math, `TierClass`, epoch handling) is well-built RFC 9474 machinery and could plausibly inform an Architecture-A-style prototype, but it is the *wrong primitive* for PAY-001's recommended target (B-2 specifies threshold blind BLS, not blind RSA) and the *wrong trust placement* for B-4 (it hands the credential to the Guard at all, which B eliminates by design). Reuse would require, at minimum, a new signature scheme and a redesigned trust boundary — not a wiring change. `double_spend.rs`'s Bloom-filter/epoch-rollover engineering pattern (memory-bounded, grace-period-aware) is more readily transferable as a *pattern* to whatever the committee-side nullifier CAS ends up being, even though the object it currently guards (Guard-local nonces) is architecturally superseded.

---

## 9. Accounting implementation gap — stage-by-stage, against this repository

The task's ten-stage pipeline, matched against the matrix's own stage table (§"Accounting lifecycle — stage-by-stage status") and confirmed or refined against actual source:

| Stage | Matrix status | Confirmed against source |
|---|---|---|
| 1. Subscription payment | POLICY UNDEFINED | **ABSENT** — no payment-gateway integration of any kind exists in this Rust repository (Lightning/L402/crypto-escrow integrations are scoped to the separate, unbuilt `@zero-protocol/agent-pay` TypeScript package per ADR 0018, outside this repo). |
| 2. Revenue recognition | ARCHITECTURE ABSENT | **ABSENT** — confirmed; no code anywhere computes or recognizes revenue in any accrual model. |
| 3. Eligible reward pool | PARTIAL (α=0.50 proposed, base undefined) | **PARTIAL, but in the wrong currency** — `economics.rs::PayoutEngine` does implement a working 50/50 net-revenue split calculation (§4), but it operates on an arbitrary `gross_revenue_atomic: u64` the caller must supply from nowhere, and is unwired regardless. |
| 4. Voucher/ticket creation | DEFINED (architecture) | **PARTIAL in source, wrong primitive** — `credentials.rs` implements single-issuer blind-RSA token creation (§8), not PAY-001's threshold blind-BLS voucher creation. Something exists; it is not the specified thing. |
| 5. Ticket redemption | DEFINED (architecture) | **ABSENT** — no committee, no mixnet-mediated redemption, no threshold CAS, no `TICKET{pk_session, guard_set, expiry, tier}` structure anywhere in source. `link_handshake.rs`'s local Guard-side redemption is a structurally different (Architecture-A-shaped, and even simpler) mechanism, and is itself unwired. |
| 6. **Authoritative accounting event** | ARCHITECTURE ABSENT — PRIMARY BLOCKER | **Confirmed ABSENT.** `proof_of_relay.rs` (§5) is the only candidate in this repository and it proves a structurally different claim (inter-relay link cell counts, not Guard-serves-ticket). No Noise-handshake-transcript-binding mechanism, no per-epoch Merkle root, exists anywhere. |
| 7. Guard reward accrual | ARCHITECTURE ABSENT (no store, no schema, no owner) | **Contradicted at the local level, confirmed at the network level** — `accounting.rs` (§6) *is* a real store/schema with a clear owner (the node itself), but it accrues from self-observed bytes, not from any authoritative event, and has no network existence at all. The matrix's "no store" claim needs the caveat this report adds in §6. |
| 8. Epoch close | ARCHITECTURE ABSENT | **Confirmed ABSENT** — no epoch-boundary finalization logic of any kind was found; `credentials.rs`'s `EPOCH_DURATION_SECS`/`current_epoch_id()` and `double_spend.rs`'s epoch rollover are local time-window bookkeeping for token validity, not a network-wide accounting epoch-close/finalization protocol. |
| 9. Settlement | ARCHITECTURE ABSENT | **Confirmed ABSENT** — no wire message, no asset, no rail; grepped for "settlement"/"payout"/"epoch_close" as wire-protocol identifiers across the handshake codec and both runtime loops — zero hits. |
| 10. Payout | ARCHITECTURE ABSENT | **Confirmed ABSENT** — `accounting.rs::spend_units` only decrements a local counter; nothing anywhere turns `earned_units` into an actual transfer to anyone. |

---

## 10. PAY-001/matrix gaps that actually block source implementation

Restricting to the matrix items the task calls out, and stating plainly which ones are *pure policy* (no code implication until decided) versus which ones **gate specific source-level work** already sitting in this repository:

- **B (revenue recognition), L (settlement asset)** — pure POL, zero code implication yet, but the matrix's own sequencing diagram is explicit that *everything* downstream (R, S, T, stage-6 attribution, H, I, J, K, M) is blocked behind these two. No source work in this repository should be started on the accounting side until these are decided — not because the code isn't ready, but because any accounting schema written today would need to be redesigned once B/L are answered.
- **H (reward formula) and I (reputation function)** — directly blocks any replacement of `economics.rs`'s unwired-but-present formula (§4) and any future wiring of `refresh_contribution` (§7). Until I's "fully specified deterministic function" is decided, the only safe action on `accounting.rs::refresh_contribution` is to leave it unwired or delete it — not to invent a function to fill the gap, which this report does not do.
- **R (accounting persistence), S (replication), T (recovery)** — as §6 shows, this repository already has a *local* answer to a *subset* of R and T (schema-versioned JSON, corruption-tolerant load) that could inform — but does not by itself satisfy — a real network-wide design. S has no code anywhere. These three items gate whether `accounting.rs` can ever become authoritative, or whether it stays a local-only diagnostic tool while a separate, real ledger is built elsewhere.
- **Stage-6 attribution (the ADR's primary named blocker)** — gates §5 and §8 directly: neither `proof_of_relay.rs` nor `link_handshake.rs`/`double_spend.rs` can become the authoritative accounting event without this being decided first, because (per §5) neither currently proves the right claim.
- **F (ticket byte cap)** — the matrix notes this "is not merely a privacy parameter" and directly bounds H's fairness; no ticket-cost-bounding logic of any kind exists in this repository to check against it.
- **X (thresholds), W (committee membership)** — pure governance/crypto-parameter POL items; nothing in this repository implements *any* threshold or committee structure today (§8), so there is no existing code these decisions would need to reconcile with — they gate net-new work, not existing work.

---

## 11. Service-proof blocker

**Direct answer: `proof_of_relay.rs` cannot satisfy PAY-001's stage-6 service-proof requirement, and this report does not invent a replacement.**

Restating §5's finding precisely: the module proves *"relay A and relay B agree this many cells crossed their shared link this epoch"* — a link-bandwidth-verification claim, built to solve ADR 0017's self-reported-bandwidth threat model. PAY-001's stage 6 requires proving *"this specific Guard served this specific redeemed ticket"* — an entirely different claim, about a Guard-to-client service event rather than a relay-to-relay link event. There is no way to narrow, filter, or reinterpret the existing bilateral-receipt data structure into the required claim: it has no field for a ticket, a `pk_session`, or a client-facing session at all, and its trust model (two *relays* mutually attesting) has no natural place for a *client* to participate, which the ADR's own derived proposal (client-signed Noise handshake transcript) requires.

What is missing, stated exactly and without proposing new cryptography:
1. A message format binding a specific `pk_session` to a specific Guard identity, signed by the client (not the Guard, and not another relay).
2. A per-epoch aggregation mechanism (the ADR specifies counts + a Merkle root, to avoid the privacy leak of submitting individual transcripts) — no Merkle-tree or per-epoch-count aggregation code exists anywhere in this repository.
3. A spot-audit consumer at the directory-authority side — `src/dirauth/` has no code that samples or verifies any such aggregate today.
4. A decision on whether this derived proposal is even the adopted mechanism — it is explicitly marked in the ADR as "requires a decision before it becomes part of the architecture," not yet adopted.

None of this exists in the current repository in any form, complete or partial.

---

## 12. Summary classification table

| Component | Classification | Relation to PAY-001 |
|---|---|---|
| `economics.rs` | UNWIRED | Targets a superseded model (capacity/bandwidth-based, 35% reputation weight both flagged for replacement) |
| `proof_of_relay.rs` | UNWIRED | Proves the wrong claim (link cells, not Guard-serves-ticket); cannot satisfy stage 6 without redesign |
| `accounting.rs` | **LIVE** | Contradicts the ADR's own "expected unwired" prediction; a real local ledger with no network-wide, authoritative, or bilaterally-verified properties |
| `credentials.rs` | UNWIRED | Built for Architecture A (single-issuer blind RSA), not the recommended Architecture B (threshold blind BLS) |
| `double_spend.rs` | UNWIRED | Guard-local nonce registry — the exact state PAY-001's Architecture B removes from the Guard |
| `link_handshake.rs` | UNWIRED, opcode-colliding | Guard-side credential admission — the exact mechanism B-4 eliminates |
| `reputation.rs` → reward | **No live path exists** | Consistent with the ADR's severance requirement today, but only because the connecting hook (`refresh_contribution`) was never wired — a latent risk, not a designed guarantee |

**Overall repository status relative to PAY-001: no component of the PAY-001-recommended architecture (Architecture B with A's primitives) exists in source.** What exists is an earlier, independently-built, partially-live economics stack (ADR 0017 + a pre-existing "Release 8" accounting module) that PAY-001's own source material explicitly targets for replacement, plus a separately-built, unwired, single-issuer credential system (ADR 0015) that implements Architecture A's *credential* half but not Architecture B's *Guard-never-sees-a-credential* structural change, and none of the committee/federation/threshold/mixnet-redemption machinery Architecture B specifically requires. This is consistent with — and does not contradict — the ADR's own verdict: **C — architecturally incomplete**, and specifically **not approved, not implementation-ready, blocked on all five required sign-offs.**

---

*End of audit. No source code, ADR, or decision matrix was modified. No commit or push was performed as part of this task.*
