# C3-3/C3-4 — Architectural Decision: Relay → DirAuth Descriptor Publication

**Read-only analysis. No source file was modified. Nothing committed,
nothing pushed. No ADR was created — where one is needed, its need is
documented, not filled.**

Baseline: `0982fd08b96164a795ba98a2664001236acf0c22` ("docs(architecture):
record C3 descriptor publication blocker"). Authoritative sources consulted
in full: `CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md`,
`CRITICAL3_ARCHITECTURE_DECISIONS.md`,
`C3-3_C3-4_DESCRIPTOR_PUBLICATION_COMPLETION_REPORT.md`,
`V3_COMPLETE_INDEPENDENT_VALIDATION_AUDIT.md`, plus (re-read in full for
this task) `document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md` §1–§3,
`document/decisions/0008-in-network-consensus-fetch.md`, and a listing of
all 26 ADRs for relevance.

---

## 1. Repository boundary

**Answer: Option A — relay + client only, with independent DirAuth
operators external to the repository.** Not C: no evidence anywhere
supports even a *minimal* DirAuth-side submission/API implementation
belonging in this repository. This is a structural conclusion, not an
inference from naming — six independent pieces of evidence, each
sufficient alone, together decisive:

1. **The architecture explicitly rejected single-operator/centralized
   models on Sybil-defence grounds** (§2.1's comparison table: "Single
   operator manifest... Incompatible with community ownership" vs.
   "Federated DirAuths + stake + measurement... Selected"). A DirAuth
   server shipped as part of this repository's own binary would
   reintroduce exactly the single-codebase-controls-the-directory
   structure the architecture rejected, even if multiple parties ran
   copies of it.
2. **DirAuth operators must be structurally independent of each other and
   of relay operators** (§2.2: *"Operator requirement: Distinct legal
   entity, distinct jurisdiction, distinct hosting provider"*; *"DirAuths
   MUST NOT be operated by the same entity that operates a majority of
   relays"*). This is a governance constraint on **who runs the code**,
   which is incoherent unless the code is something independent parties
   deploy on their own, separately from the relay/client software this
   repository builds.
3. **DirAuth operators are economically compensated as a distinct role**
   (§3.1 role table: `DirAuth | ... | Paid on: Fixed operational grant`)
   — language consistent with real-world, separately-contracted
   infrastructure operators, not a mode of the `zero` binary end users run.
4. **The architecture defers DirAuth-operator policy to a document this
   repository does not contain.** §2.2's non-collusion rule ends: *"state
   it in the governance document rather than pretending otherwise."*
   `grep -rln "governance" document/ docs/` finds exactly one hit — the
   architecture document's own reference to it. **The governance document
   itself does not exist in this repository.** This is itself evidence:
   the architecture's own author(s) already treated DirAuth operation as
   something requiring a separate, not-yet-written governance artifact,
   not something this codebase's structure alone settles.
5. **Repository structure contains no DirAuth-server target.**
   `Cargo.toml`'s `[[bin]]` list is exactly `zero` (`src/main.rs`, the
   relay/client), `sign_descriptor_vector`, and `gen_consensus_verify_vectors`
   (both offline, single-purpose vector-generation tools for `spec/vectors/`
   — not servers). Zero listener/server-framework dependencies
   (`axum`/`warp`/`hyper::Server`/`actix`) appear anywhere in `Cargo.toml`
   or `src/`.
6. **The repository's own documentation already states this as fact, not
   as an open question**: `document/V3_MASTER.md:472` — *"no server-side
   `/api/v1/consensus` implementation... exists anywhere in this repo."*

Conclusion for §14/§7: this repository's correct scope is the **client of**
DirAuths — as a relay submitting a descriptor, and as an end-user client
fetching/verifying consensus — never the DirAuth itself.

## 2. Current descriptor lifecycle

Unchanged since C3-2/C3-3-C3-4's own report; restated for this document's
self-containment:

```
identity (NodeIdentity, C3-2)
  → descriptor construction + dual-sign (relay_publish::build_self_descriptor, C3-2)
  → LOCAL persistence only (descriptor.json)
  → ── GAP: no network path to a DirAuth ──
  → DirAuth-side verify + convert to RelayListing (dirauth::intake, C3-2 — reachable
    only in-process today, nothing feeds it from a real submission)
  → vote/aggregation → ConsensusDocument (pre-existing, untouched, real)
  → client fetch + verify (DirectoryClient::fetch_nodes, pre-existing, real)
  → RemoteNode/HopInfo.ml_kem_768 (C3-2, hardened, real)
```

Every stage except the marked gap is implemented and tested (50/50 tests
passing as of the C3-2/C3-3-C3-4 baseline).

## 3. Existing register()/heartbeat() analysis

| Property | `register()`/`heartbeat()` (`DirectoryClient`) | `RelayDescriptor`/`RelayListing` pipeline |
|---|---|---|
| **Schema** | Ad-hoc JSON: `{public_key, address, node_type, bandwidth, version, timestamp, signing_key, signature, x25519_binding_sig}` | Frozen §3.2 schema: `fingerprint, roles, identity[2], onion_keys{x25519, ml_kem_768}, endpoints[], capabilities[], exit_policy, bandwidth, family[], contact, stake, version, published, signatures[2]` |
| **Signing algorithm** | Single Ed25519 (`sign_ed25519`) over an ad-hoc message (`registration_message()`) | Dual ML-DSA-65 **and** Ed25519 (`dual_sign`/`dual_verify`, AND-required), over RFC 8785 JCS content |
| **Identity source** | `node_loop.rs`'s own per-port key files (`node_<port>.key`, `node_<port>_x25519.key`) | `node_install::NodeIdentity` (C3-2-extended with `ml_kem_768_pk`/`sk`) — a disjoint identity store |
| **Freshness** | A client-supplied `timestamp` (i64 Unix seconds) is included and signed over, but **no epoch/period concept, no server-side freshness-window contract is specified anywhere** (server is external — its enforcement, if any, is unknown to this repository) | Consensus-level freshness is fully specified: `published`/`valid_from`/`valid_until`, period monotonicity, `MAX_PERIOD_JUMP`, `MAX_CLOCK_SKEW` (architecture §2.3 step 4/6) — but this governs the **consensus document**, not descriptor submission itself, which has no analogous spec |
| **Replay protection** | None specified — a captured `register()` POST could be replayed verbatim (the external server's behavior is unknown, but the wire contract itself has no anti-replay field: no nonce, no monotonic counter) | N/A at this layer — replay protection for descriptor *submission* is equally unspecified for this path; consensus-level replay/rollback is governed (§2.3 step 4-5), submission-level is not |
| **Authority validation** | None in this repository — whatever the external directory server does with the POST is unknown and unverifiable from here | `dirauth::intake::ingest_relay_descriptor` performs real dual-signature verification before any listing is produced (C3-2) — but only when called in-process; nothing wires a network-received descriptor into it |
| **ML-KEM capability** | **Absent from the schema entirely** — not merely unpopulated, structurally has no field for it | `onion_keys.ml_kem_768`, already frozen in the schema, already populated with real key material (C3-2) |
| **Consensus integration** | No documented relationship to `RelayListing`/`ConsensusVoteContent.relays` at all | Direct, 1:1 — `RelayListing` is the descriptor's content, copied field-for-field (C3-2's `ingest_relay_descriptor`) |
| **Spec reference** | `grep -rn "api/v1\|nodes/register\|registration_message" spec/` → **zero matches** | `descriptor.rs`'s schema is directly implemented from architecture §3.2, and `spec/vectors/descriptor_relay.json` exists as a real, exercised test vector |
| **ADR reference** | `grep -rln "registration_message\|x25519_binding_sig" document/decisions/*.md` → **zero matches** | ADR 0003 (JCS), ADR 0004 (descriptor signature key-id) directly govern this schema's signing |

**Conclusion: `register()`/`heartbeat()` cannot legitimately evolve into
the descriptor-submission channel without first resolving every row in
this table** — a different signing scheme, a different identity source, an
entirely absent capability field, and zero existing freshness/replay
contract. Evolving it would not be "wiring existing architecture"; it
would be inventing all of the above from scratch inside a call site that
was never specified to carry them. The schema mismatch alone (row 1) means
any change here is additive-and-versioned at best, which is
indistinguishable in effort and risk from defining a new endpoint.

## 4. Dedicated publication analysis

**Is a new relay → DirAuth descriptor-submission mechanism architecturally
necessary? Yes — the descriptor cannot reach real consensus without one,
and none of the three things already checked (§3.2 schema, `register()`,
`spec/wire.md`'s registered cell types) currently carries it.**

Per this task's explicit instruction, byte-level protocol design is out of
scope here; only necessity is determined, plus the boundary questions
necessity implies:

- **Protocol boundary**: relay → DirAuth, one direction for submission
  (a DirAuth's own descriptor→listing→vote→consensus flow beyond that
  point is already specified, ADR 0003/0004/0005, and already implemented
  in this repository, C3-2). This ADR's boundary is narrow: get a signed
  descriptor from the relay's local disk to a DirAuth's verification step.
- **Authentication model**: already substantially specified by
  implication — the descriptor itself is dual-signed (architecture §3.2,
  §5.3 "why dual signatures everywhere"), so the submission channel's own
  job is *transport*, not *inventing* a new authentication primitive. What
  is missing is the **transport-level** authentication/authorization
  question: does a DirAuth accept submissions from anyone (open, since the
  descriptor's own signature is the real gate), or does it require some
  admission-time gate (e.g., proof of stake lock, per §3.3, *before*
  transport) — this is a real open question, not decided by anything
  read for this document.
- **Descriptor format**: already fully specified — §3.2's frozen schema,
  already implemented (`descriptor.rs`), needs no new design.
- **Signing model**: already fully specified — `dual_sign`, already
  implemented and wired to real identity (C3-2).
- **Freshness model**: **not specified anywhere** — this is a genuine gap
  a new ADR must close (how stale can a submitted `published` timestamp
  be before a DirAuth should refuse it; is there a submission epoch
  distinct from the consensus period).
- **Replay protection**: **not specified anywhere** — closely related to
  freshness; must be decided together (does re-submitting an unchanged,
  still-valid descriptor need to be idempotent-safe, or actively
  rejected/rate-limited).
- **Submission acknowledgement**: **not specified anywhere** — does the
  relay learn whether its submission was accepted, queued for probation
  (§3.3), or rejected, and how.
- **Authority admission**: partially specified at the *process* level
  (§3.3's pipeline diagram: reachability/stake/version/exit-policy checks,
  then 7-day probation) but **not at the wire/API level** — nothing says
  how those checks are triggered by a submission event.
- **Consensus ingestion**: already fully specified and implemented
  (`RelayListing` → `aggregate()` → `ConsensusDocument`, pre-existing,
  untouched).
- **Client distribution**: already fully specified and implemented
  (`DirectoryClient::fetch_nodes`, pre-existing, untouched; hardened for
  `ml_kem_768` in C3-2).

Net: **three of nine sub-questions are already answered by existing,
frozen architecture (descriptor format, signing model, consensus
ingestion/distribution); three are genuinely open (freshness, replay,
acknowledgement); three are partially open (protocol boundary is narrow
but real, authentication model's transport-layer half is undecided,
authority admission is process-specified but not wire-specified).** This
is squarely ADR-shaped work — narrow enough that most of the hard
cryptographic decisions are already made elsewhere, but real enough that it
cannot be filled in by implementation alone without inventing policy.

## 5. Authority model

Directly evidenced, not inferred:

- **Who operates DirAuths?** Independent, distinct legal entities/
  jurisdictions/hosting providers (§2.2), explicitly not the same entities
  operating a majority of relays. **Externally governed** — the specific
  operator roster and admission-of-new-DirAuths process is deferred to the
  (absent-from-this-repo) governance document (§2.2's closing sentence).
- **Is there a central DirAuth service?** No — explicitly rejected as a
  model (§2.1's comparison table). `DIRAUTH_COUNT` = 9 at maturity / 5 at
  launch, always odd, k = ⌊n/2⌋+1 (§2.2).
- **Are DirAuths independent?** Yes, by the same evidence.
- **Who receives relay descriptors?** DirAuths (§3.1 role table: "Sees:
  Relay descriptors, aggregate stats"; §3.3: "publish descriptor to
  DirAuths + DHT").
- **Who validates them?** DirAuths, per §3.3's pipeline (reachability,
  stake, version, exit-policy sanity checks, then measurement during
  probation) — the cryptographic half of validation (dual-signature
  verify) is already fully specified and implemented in this repository
  (`RelayDescriptor::verify`, `dirauth::intake::ingest_relay_descriptor`)
  and is directly reusable by whatever process performs the network-facing
  half.
- **Who publishes consensus?** DirAuths collectively, k-of-n dual-signed
  (§2.3), already fully implemented (`dirauth::consensus::aggregate`,
  untouched by this task).
- **Is relay registration externally governed?** The *admission policy*
  (stake minimums, probation length, role-eligibility thresholds) is
  specified in-repo as consensus parameters (§2.6, §3.3) and is therefore
  *network*-governed (mutable via consensus, not client binaries) — but
  *who is allowed to become a relay operator at all* is ungated beyond
  those parameters (permissionless modulo stake+probation, per §2.1's
  "Federated DirAuths + stake + measurement" model), consistent with
  community ownership.

## 6. Security comparison

| Threat | Option A (evolve `register()`) | Option B (new dedicated protocol) |
|---|---|---|
| MITM | Mitigated identically either way — `url_validation::validate_directory_url` (AUTH-05) already enforces `https://` for any non-loopback `dir_url`, and this applies to any endpoint reached through `DirectoryClient`, present or future. |
| Forged relay descriptor | **Weaker**: `register()`'s single-Ed25519 scheme, if merely extended to carry `ml_kem_768`, would let a relay claim a PQ capability with *weaker* signature assurance than the rest of the architecture's dual-sign standard — a real, if narrow, downgrade of the security bar this specific field is protected by everywhere else it appears. | **Neutral-to-stronger**: reuses the already-implemented, already-tested dual-sign primitive with no schema compromise. |
| Replay | **Undefined either way today** — neither path has a specified anti-replay mechanism; §4 lists this as a genuine open ADR question regardless of which endpoint carries it. |
| Stale descriptor | Same as replay — undefined in both; `register()`'s bare `timestamp` field provides no more freshness guarantee than an equivalent field would in a new protocol without a specified acceptance window. |
| Key substitution (swap `ml_kem_768` post-signing) | **N/A for Option A as it stands** (the field doesn't exist in the schema to substitute) but if naively added without threading it through the *same* dual-signed JCS content the rest of the descriptor uses, a substitution could go undetected — a real implementation-order hazard. | **Already closed** — `onion_keys.ml_kem_768` is inside the JCS-signed content in the existing, unmodified schema; C3-2's own tests (`ingest_rejects_a_descriptor_whose_ml_kem_key_was_swapped_after_signing`) already prove this. |
| Unauthorized relay / Sybil admission | `register()`'s schema has **no stake-proof field at all** — evolving it would need to add one from scratch, duplicating what `RelayDescriptorContent.stake` already carries. | Already closed at the descriptor-schema level (`stake` field, §3.2) — the open question is purely the *submission-channel's* admission gate (§4), identical exposure either way until an ADR decides it. |
| Authority compromise | Out of scope for either option — governed by §2.2's k-of-n federation model, unaffected by which submission channel is chosen. |
| Downgrade | Option A carries a specific downgrade risk not present in Option B: a relay (or an on-path attacker, absent the TLS mitigation above) able to induce a client/DirAuth to accept the legacy single-Ed25519 `register()` path for capability data that the rest of the system treats as dual-sign-protected would be a real, if narrow, precedent-setting downgrade of "how much signature strength protects `ml_kem_768`" depending on which path delivered it. |
| Consensus poisoning | Both funnel into the same, already-hardened `dirauth::intake::ingest_relay_descriptor` → `RelayListing` → `aggregate()` chain if implemented correctly — the poisoning risk is concentrated in whichever channel's *admission gate* (§4) is weaker, which is Option A by the stake/signature-strength gaps above. |

**Net security judgment: Option A is strictly not preferable to Option B
on every threat where they differ, and equal on every threat where neither
schema currently has an answer.** This does not by itself resolve *whether*
Option B or Option C is the right scope for this repository (§1 already
answered that at the repository-boundary level) — it only confirms that
*if* a submission mechanism is built, it should not be built by extending
`register()`.

## 7. Recommended option

# OPTION C

*"DirAuth implementation is intentionally external; document the external
integration contract and do not implement server-side publication in this
repository."*

This is not a refusal to answer — it is the option best supported by every
section above, and it is more specific than "do nothing further": §1
establishes with six independent pieces of evidence that DirAuth
server-side code does not belong in this repository; §4 establishes that a
genuine specification gap exists (freshness, replay, acknowledgement,
transport-layer authentication, wire-level admission triggering) that
*must* be closed by a contract before any relay-side submission client
could correctly be built here either; §6 establishes that reusing
`register()` (Option A) is the worse choice on every security dimension
where it differs from a purpose-built approach. Option B's implicit
assumption — that this repository should *define* (and by extension,
implement) the full two-sided protocol — is not supported by §1's evidence
about who is meant to run the receiving side.

## 8. What must change

- A new ADR (not created by this task — see §11) must specify the relay →
  DirAuth descriptor-submission **contract**: freshness/epoch model,
  replay protection, transport-layer authentication expectations,
  submission acknowledgement shape, and how it triggers the already-
  specified §3.3 admission pipeline. This belongs in `spec/`/`document/decisions/`
  per CLAUDE.md's normal rule (spec/ is normative, ADR required for any
  spec change) — it is documentation/specification work, producible in
  this repository, distinct from server implementation.
- Once that contract exists, a **relay-side submission client** (the
  counterpart to C3-2's `relay_publish::build_self_descriptor`/
  `write_self_descriptor`) legitimately belongs in this repository — it is
  the relay's own outbound behavior, symmetric with `register()`/
  `fetch_nodes()` already living here. This is future work (C3-5+),
  contingent on the ADR, not performed by this task.

## 9. What must NOT change

- No DirAuth-side server, listener, or admission-processing code should
  ever be added to this repository under the `zero` binary or any new
  binary target — §1's evidence applies regardless of which submission
  contract is eventually chosen.
- `register()`/`heartbeat()` should not be repurposed to carry the
  descriptor or `ml_kem_768` — §3's matrix and §6's security comparison
  both argue against it specifically, independent of the Option A/B/C
  choice.
- Nothing in C3-2's already-committed pipeline (identity generation,
  descriptor construction/signing, local persistence, in-process
  `dirauth::intake` verification/conversion, client-side consensus
  parsing) needs to change — all of it is reusable, unmodified, by
  whatever submission mechanism the future ADR specifies. This document
  recommends *where the missing piece goes*, not that any existing piece
  is wrong.
- `require_v3`, path selection, `GuardSetMember`/`VanguardRecord`, ZDIL,
  `WireCell`, transport architecture — untouched by this analysis, as
  instructed, and not implicated by anything found here.

## 10. Consequences

- C3-3/C3-4 remains correctly stopped: this document confirms, rather than
  overturns, its BLOCKED finding — it sharpens *what specifically* is
  blocking (a missing ADR/spec for the submission contract) rather than
  leaving "no protocol exists" as an undifferentiated gap.
- The project gains a precise, scoped next deliverable (§11) instead of an
  open-ended "build a DirAuth" task that §1's evidence shows would be the
  wrong shape of work for this repository.
- Real end-to-end relay descriptor publication (a relay's `ml_kem_768`
  actually reaching a live consensus document) remains unavailable until
  that ADR exists and, subsequently, a relay-side submission client is
  built against it — this was already true before this document and is
  not worsened by it.
- No regression risk: nothing here changes any committed code's behavior.

## 11. Exact decision required, if any

**ARCHITECTURAL DECISION REQUIRED — one item, precisely scoped:**

A dedicated ADR ("Relay → DirAuth descriptor submission contract") is
needed, resolving:

1. Transport for submission (reuse the existing `DirectoryClient`
   HTTP-to-`dir_url` pattern with a new endpoint, e.g. an
   `/api/v1/relays/descriptor`-shaped POST alongside the existing
   `/api/v1/nodes/register`/`/api/v1/consensus`; or an in-network V3 cell
   type, symmetric with ADR 0008's `CONSENSUS_REQ`/`RESP` precedent for
   consensus *fetch*; or both).
2. Freshness/epoch model for a submitted descriptor's `published` field —
   what staleness a DirAuth should refuse, and whether resubmission is
   required on a cadence.
3. Replay protection — whether a submission needs a nonce/monotonic
   counter beyond the descriptor's own `published` timestamp.
4. Submission acknowledgement shape — what, if anything, a relay learns
   back (accepted / queued for probation / rejected, and why).
5. How a successful submission triggers the already-specified §3.3
   pipeline (reachability/stake/version/exit-policy checks, 7-day
   probation) at the wire/API level — §3.3 specifies the pipeline's
   *stages*, not what event starts it.
6. Whether the transport layer needs its own authentication/rate-limiting
   beyond the descriptor's own dual signature (the descriptor is
   self-authenticating; the open question is whether an *unauthenticated*
   submission channel is acceptable given the descriptor's signature is
   the real gate, or whether DoS/spam concerns require an additional
   transport-level control).

This ADR does not need to re-decide anything §2–§6 above already settled
(descriptor format, signing scheme, consensus ingestion, repository
boundary) — it is narrower than "design the whole thing," which is why
Option C (§7) is achievable as a documentation deliverable distinct from,
and prior to, any further implementation.

## 12. Impact on C3-5/C3-6/C3-7

- **C3-5/C3-6/C3-7 remain not started**, per this task's instruction.
- This document's recommendation implies a **reordering**, not a
  cancellation, of upcoming work: whichever future stage was planned to
  "wire the relay→DirAuth submission" should be preceded by the ADR in
  §11, not attempt implementation directly against the current
  specification gap (which is exactly the mistake C3-3/C3-4 correctly
  avoided by stopping).
- No later Critical 3 stage's other named goals (`require_v3`, guard
  schema, DHT/NodeAd, ZDIL) are affected by or dependent on this finding —
  they remain independently sequenced, per every prior report's own
  prerequisite list.
- Once the ADR in §11 exists, the concrete next implementation step is
  narrow and already partially designed by this document: a relay-side
  submission client symmetric to C3-2's `relay_publish.rs`, calling
  whatever endpoint/transport the ADR specifies, submitting the descriptor
  C3-2 already builds — no changes to identity, descriptor construction,
  signing, or client-side consensus parsing are anticipated to be
  necessary at that point.

---

No source modification. No implementation. No ADR created — its need is
documented above (§11), not filled. Not committed. Not pushed.
