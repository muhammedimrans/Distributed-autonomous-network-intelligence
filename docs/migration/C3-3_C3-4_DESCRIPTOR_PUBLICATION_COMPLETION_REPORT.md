# C3-3/C3-4 — Authoritative Relay Descriptor Publication and Distribution: Completion Report

**Baseline:** `0935aaec8abf6e2967868dde2f654fe69a115299` ("feat(identity): add
ML-KEM relay capability lifecycle" — C3-2). **No source file was modified
while producing this document.** Nothing committed, nothing pushed, C3-5
onward not started. Working tree at time of writing contains only the
pre-existing, out-of-scope untracked planning document
(`docs/migration/CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md`), unchanged
throughout.

Governing documents re-read in full before any investigation:
`CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md`, `CRITICAL3_ARCHITECTURE_DECISIONS.md`,
`C3-2_MLKEM_RELAY_CAPABILITY_COMPLETION_REPORT.md`,
`V3_COMPLETE_INDEPENDENT_VALIDATION_AUDIT.md`, plus (newly consulted for
this task) `document/V3_MASTER.md`, `document/decisions/0006-transparency-equivocation-split.md`,
and `document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md` §2.

---

## 1. Existing publication architecture

**Step 1's central question — does the architecture already define a
relay → DirAuth descriptor-publication protocol — was investigated
exhaustively before writing any code. The answer is no, and the evidence is
unambiguous enough to state with confidence, not merely suspect.**

### 1.1 The one live, wired, production network mechanism that exists

`src/directory.rs`'s `DirectoryClient` implements three real HTTP calls
against a configurable `dir_url` (`NodeConfig.dir_url`, default
`https://dir.zero.network`):

- `register()` — `POST {base}/api/v1/nodes/register`, called once from
  real relay startup code (`node_loop.rs:736`, non-fatal — logs "Directory
  offline — standalone mode" on failure and continues).
- `heartbeat()` — `POST {base}/api/v1/nodes/heartbeat`, called every 60s
  (`node_loop.rs:835`).
- `fetch_nodes()` — `GET {base}/api/v1/consensus`, the client-side
  consensus fetch already fully wired, tested, and — per
  `CRITICAL3_ARCHITECTURE_DECISIONS.md` Decision 2 and this task's own
  §5/§6 below — already correctly carrying `ml_kem_768` end to end since
  C3-2.

### 1.2 Why `register()`/`heartbeat()` are not the governing publication protocol

Six independent, corroborating pieces of evidence:

1. **Different, narrower JSON schema.** `register()`'s body
   (`directory.rs:355-365`) is `{public_key, address, node_type, bandwidth,
   version, timestamp, signing_key, signature, x25519_binding_sig}` — no
   `ml_dsa65` identity key, no `ml_kem_768`, no `capabilities`, no `stake`,
   no `exit_policy`, no `fingerprint`. It shares **zero fields** with
   `RelayDescriptorContent` (§3.2, `descriptor.rs`) or `RelayListing`
   (`dirauth::vote::RelayListing`).
2. **Different, weaker signature scheme.** `register()` uses a single
   Ed25519 signature (`sign_ed25519`) over an ad-hoc canonical message
   (`registration_message()`). Every part of the real descriptor/consensus
   architecture — `RelayDescriptor::sign`, `ConsensusVote::sign`,
   `ConsensusDocument` — uses `dual_sign` (ML-DSA-65 **and** Ed25519,
   AND-verified). `register()` predates, and is structurally incompatible
   with, the dual-sign requirement that governs everything else this
   engagement has touched since Critical 1.
3. **Different identity source.** `register()`'s `public_key`/`signing_key`/
   `signing_secret` come from `node_loop.rs`'s own per-port key files
   (`node_<port>.key`, `node_<port>_x25519.key`), **not**
   `node_install::NodeIdentity` — the identity C3-2 extended with
   `ml_kem_768_pk`/`sk` and the one `relay_publish::build_self_descriptor`
   signs with. There is no code path connecting the two identity stores
   (a pre-existing architectural duplication, documented but explicitly
   not this task's or C3-2's to fix).
4. **Not specified in `spec/`.** `grep -rn "api/v1\|nodes/register\|nodes/heartbeat\|registration_message\|DirectoryClient" spec/`
   → **zero matches.** Per CLAUDE.md rule 1 ("nothing goes on the wire
   that is not specified in `spec/`"), this HTTP API's wire format is not
   normative — it is implementation-only.
5. **Not described in any ADR.** `grep -rln "registration_message\|x25519_binding_sig\|public_key.*address.*node_type" document/decisions/*.md`
   → **zero matches.** No ADR maps `register()`'s fields to
   `RelayDescriptorContent`/`RelayListing`, describes a schema evolution
   plan, or names it as the §3.3 admission-pipeline's publication channel.
6. **The repository's own documentation already confirms the server side
   doesn't exist here, explicitly, not by omission.**
   `document/V3_MASTER.md:472`: *"no server-side `/api/v1/consensus`
   implementation or mock-HTTP crate exists anywhere in this repo."*
   `Cargo.toml` has exactly one runtime binary target (`zero`, from
   `src/main.rs`) plus two offline vector-generation tools
   (`sign_descriptor_vector`, `gen_consensus_verify_vectors`) — **no
   DirAuth-server binary target exists at all.** The architecture document
   itself frames DirAuths as independently-operated, federated,
   deliberately-external entities (§2: *"DirAuths MUST NOT be operated by
   the same entity that operates a majority of relays"*) — this repository
   builds the relay/client, not a DirAuth service.

**Conclusion: `register()`/`heartbeat()` is a separate, pre-dual-sign,
best-effort liveness/reachability mechanism — architecturally analogous to
the `NodeAd`/DHT situation `CRITICAL3_ARCHITECTURE_DECISIONS.md` Decision 2
already flagged (a narrower, undocumented, implementation-only schema
coexisting with the real §3.2 descriptor) — not the relay → DirAuth
descriptor-publication protocol this task asks to complete.** No spec,
ADR, or architecture-document evidence supports treating it as one, and
strong evidence (points 1-3) supports treating it as something else
entirely.

## 2. Missing links discovered

Full trace, relay → client, with each link's status:

| Link | Status |
|---|---|
| Relay startup → identity load | ✅ Real (`node_install::NodeIdentity`, C3-2). |
| Identity → descriptor generation | ✅ Real (`relay_publish::build_self_descriptor`, C3-2). |
| Descriptor → dual-signing | ✅ Real (`RelayDescriptor::sign`, pre-existing schema, C3-2 wired it to a real caller). |
| Descriptor → publication/submission to a DirAuth over a network | ❌ **Missing — no governing protocol exists to implement (§1).** C3-2 persists the signed descriptor locally (`descriptor.json`) only. |
| DirAuth reception | ❌ **N/A — no DirAuth-server code exists anywhere in this repository (§1.2 point 6); nothing to receive into.** |
| Descriptor → verification | ✅ Real, but only reachable in-process (`dirauth::intake::ingest_relay_descriptor`, C3-2) — has no network entry point feeding it a wire-received descriptor. |
| Verified descriptor → RelayListing | ✅ Real (`ingest_relay_descriptor`, C3-2). |
| RelayListing → vote/aggregation | ✅ Real and pre-existing (`dirauth::consensus::aggregate`, untouched by C3-2/this task) — but it consumes a `RelayListing` a DirAuth process would have to construct from a real submission; nothing in this repository drives that DirAuth-side call today. |
| Consensus → client fetch | ✅ Real, pre-existing, tested (`DirectoryClient::fetch_nodes`, `verify_consensus_raw`). |
| Consensus → RemoteNode/ml_kem_768 | ✅ Real, hardened in C3-2 (`nodelist_from_consensus`, `validated_ml_kem_768_hex`, `RemoteNode::is_v3_capable`). |

**The single missing link is exactly the one link this task's own
instructions anticipated might not exist: relay → DirAuth, over a real
network, carrying the dual-signed descriptor.** Every link on either side
of it is real, tested, and — as of C3-2 — carries `ml_kem_768` correctly.

## 3. Implementation performed

**None**, for the network-transport link — per this task's explicit
instruction: *"If the repository does NOT contain a governing publication
protocol: STOP implementation at that point and clearly report that a new
protocol/ADR is required. Do not invent one."* §1's evidence meets that
condition. No source file was modified.

What was *not* done, and why each was rejected as a way to proceed anyway:

- **Extending `register()`'s JSON body with `ml_kem_768`.** Rejected: would
  bolt a dual-sign-scheme field onto a single-Ed25519-signed, spec-absent,
  ADR-undescribed schema sourced from a different identity store than the
  one that generated the key — the same category of mistake Decision 2
  already declined to make for `NodeAd`. Doing this without an ADR
  resolving how the two schemes relate would be inventing policy, not
  implementing an existing one.
- **Writing a DirAuth-server HTTP listener in this repository.** Rejected:
  no `[[bin]]` target, ADR, or architecture-doc language supports this
  repository being where DirAuth server code lives — the architecture
  explicitly frames DirAuths as independently, separately operated.
  Building one here would be inventing new project scope, not completing
  existing architecture.
- **Defining a new wire message type for descriptor submission.** Rejected
  outright per explicit instruction not to invent a new protocol; would
  also require new `spec/vectors/` entries before implementation (CLAUDE.md
  rule 3) and very likely its own ADR (rule 2) — none of which this task's
  scope authorizes producing unilaterally.

## 4. Relay publication path

Unchanged from C3-2: `node_install::install_node()` builds and dual-signs
the real self-descriptor (`relay_publish::build_self_descriptor`) and
persists it locally as `descriptor.json`. This remains the correct,
honestly-scoped stopping point — it is the artifact a submission mechanism
would pick up and forward, once one exists.

## 5. DirAuth ingestion path

Unchanged from C3-2: `dirauth::intake::ingest_relay_descriptor` performs
verification and conversion to `RelayListing` correctly, in-process. It has
no network entry point today because none exists to attach it to (§1, §3).
Re-verified in this task (§10) to still function exactly as C3-2 left it —
no regression.

## 6. Consensus distribution path

Unchanged, pre-existing, untouched by C3-2 or this task:
`dirauth::consensus::aggregate` → `ConsensusDocument` →
`DirectoryClient::fetch_nodes` → `verify_consensus_raw` →
`nodelist_from_consensus`. Re-verified passing in this task (§10).

## 7. Client retrieval path

Unchanged from C3-2: `RemoteNode.ml_kem_768` (hardened against malformed
length by `validated_ml_kem_768_hex`) → `HopInfo.ml_kem_768` (`make_hop`) →
`RemoteNode::is_v3_capable()`. Re-verified passing in this task (§10).

## 8. Security verification

No new code was written, so no new security surface was introduced. The
security posture C3-2 established remains intact and was re-confirmed, not
re-derived, in this task:

- No unsigned descriptor reaches `RelayListing` conversion — `ingest_relay_descriptor`
  still refuses anything failing `RelayDescriptor::verify()` (re-run:
  `ingest_rejects_a_descriptor_whose_ml_kem_key_was_swapped_after_signing`,
  passing).
- No descriptor can replace another relay's key silently — dual-signature
  coverage over the full JCS content (including `onion_keys.ml_kem_768`)
  is unchanged.
- No invalid key length is accepted — `validated_ml_kem_768_hex`'s
  parse-boundary check is unchanged and still active.
- No client fallback substitutes a fake/default ML-KEM capability — empty
  stays empty, malformed becomes empty, never a placeholder key.
- **Freshness/epoch and replay/duplicate-submission protection (this
  task's Step 4 items 7 and Step 6 items 9-10, and Step 8's "no stale
  descriptor supersedes a newer one"/"no replay creates duplicate authority
  state") are properties of the missing DirAuth-ingestion network endpoint
  itself** (rate-limiting, nonce/timestamp windows, submission
  deduplication are server-side concerns) — **not implementable or
  meaningfully testable without that endpoint existing**, and are
  correctly out of reach until §14's architectural decision is made. This
  is stated explicitly rather than fabricating a freshness check with
  nothing real on the other end to protect.

## 9. Independent byte verification

Not newly performed in this task — no new descriptor/listing/consensus
code was written to verify. C3-2's own independent verification
(`independent_verification_full_lifecycle_byte_exact`,
`tests/c3_2_mlkem_relay_capability_tests.rs`) — which generates an
ML-KEM-768 key outside the publication helper, independently recomputes
canonical JCS bytes, calls `dual_verify` directly, and confirms the client
receives the exact same key bytes — was re-run in this task (§10) and still
passes unchanged. It remains valid evidence for everything on both sides of
the one missing network link.

## 10. Tests

No new tests were written — there is no new implementation to test, and
per this task's own structure, Step 6's 15-item test list and Step 7's
independent-verification requirement are sub-steps of "STEP 3 — IMPLEMENT
EXISTING PROTOCOL," which does not apply once Step 1/2 determined no
governing protocol exists to implement.

All previously-existing focused suites were re-run fresh in this task to
confirm zero regression from the investigation itself (which touched no
source):

| Suite | Result |
|---|---|
| C3-2 (18 tests) | **18/18 passing** |
| Critical-1 (13 tests) | **13/13 passing** |
| Critical-2 (10 tests) | **10/10 passing** |
| C3-1 (9 tests) | **9/9 passing** |
| **Total** | **50/50 passing** |

## 11. Build/test/clippy status

| Check | Result | vs. baseline |
|---|---|---|
| `cargo check --lib` | 0 errors | Matches (unchanged — no code was touched). |
| `cargo check --bin zero` | 6 errors, identical set (`connect_tls_guard`, `transport::self_test` ×2, `record_handshake_err` ×2, one `E0282` cascade) | Matches exactly. |
| `cargo test --lib --no-run` | 22 errors, identical set | Matches exactly. |
| `cargo test --all-targets --no-run` | 72 errors reported in this invocation (cargo's per-invocation target-set is nondeterministic under `--all-targets`, already documented as a known characteristic in the C3-1 and C3-2 reports) — zero reference `relay_publish.rs`, `dirauth/intake.rs`, or any C3-2/C3-3/C3-4 file | No new category; consistent with the pre-existing, already-documented ZDIL/phase5/handshake-engine test-file breakage. |
| `cargo clippy --all-targets --all-features -- -D warnings` | 175 findings | Matches exactly the count already documented for this exact invocation in the C3-2 pre-commit audit. |

**Zero new failures of any kind** — expected and confirmed, since this task
modified no source file.

## 12. Pre-existing blockers

Unchanged from every prior report in this engagement: the 6 `--bin zero`
errors, the 22 additional `--lib`-test-cfg errors, the ZDIL
phase1a/phase1c/phase5 test-file/API mismatches, and the 175-finding
clippy `--all-targets` baseline. None of these block or relate to this
task's finding; all are already fully documented in prior reports.

## 13. Remaining C3 prerequisites

Carried over from `CRITICAL3_ARCHITECTURE_DECISIONS.md` §"Implementation
prerequisite list", unaffected by this task (no implementation occurred):

1. ~~Remove `L4FullMix`~~ — complete (C3-1).
2. **Verify or build the DirAuth/consensus-side descriptor submission
   channel** — **still open, and now the central, precisely-scoped blocker**
   this report identifies. §14 states the exact decision needed to unblock
   it.
3. ~~Add `ml_kem_768` to `NodeIdentity`, generate it~~ — complete (C3-2).
4. Draft the ADR resolving Decision 2's DHT-authorization ambiguity —
   untouched, still open.
5. Add `ml_kem_768` to `GuardSetMember`/`VanguardRecord` — untouched, still
   open, explicitly out of this task's scope.
6. Observe items 2/3/5 in production — blocked on item 2.
7. Wire `require_v3` — not implemented, per explicit instruction.
8. Full Critical 3 test matrix — blocked on item 2 for its
   network-submission-specific portion.
9. Later `require_v3`-default decision — untouched.

## 14. Any architectural decision required

**Yes — this is the crux finding of this task.** The project needs an
explicit decision (and, once made, almost certainly its own ADR, per
CLAUDE.md rule 2 — "No `spec/` change without an ADR") on:

**Is a relay → DirAuth descriptor-submission network protocol in scope for
this repository at all, and if so, what should it look like?**

Sub-questions the decision needs to resolve, stated neutrally, per this
engagement's own established practice of not inventing an answer on the
architecture's behalf:

1. **Is `register()`/`heartbeat()` meant to evolve into the descriptor-
   submission channel** (extending its JSON body to carry the full
   dual-signed `RelayDescriptorContent`, deprecating its current
   Ed25519-only scheme), **or is it a permanently separate liveness
   mechanism**, with descriptor submission meant to be an independent,
   new endpoint? No document states either answer today.
2. **Is the DirAuth-server side (the code that would receive a submission,
   verify it, and call something equivalent to `dirauth::intake::ingest_relay_descriptor`)
   in scope for this repository**, or is it — as the architecture's
   "DirAuths MUST NOT be operated by the same entity..." language and the
   total absence of any `[[bin]]` target for it suggest — meant to live in
   a separate, independently-operated codebase entirely? If the latter,
   this repository's role is limited to (a) what C3-2 already built (a
   relay-side artifact ready for submission) and (b) a **specified, not
   merely implemented,** wire/HTTP schema in `spec/` that an external
   DirAuth implementation could conform to — which itself still needs
   defining and ratifying via ADR before any code (in this repo or
   elsewhere) could correctly implement it.
3. **If a new endpoint is the right shape**, what transport (raw UDP cell,
   consistent with the rest of V3's wire format; or HTTP, consistent with
   the existing `register()`/`fetch_nodes()` precedent) and what
   authentication/rate-limiting/freshness model should govern it, so that
   Step 8's replay/staleness properties (§8 above) have something real to
   enforce them?

This report does not answer these questions — doing so would be inventing
policy the governing documents do not state, exactly what this task's
instructions prohibit. It states them precisely enough that a future
architecture-decisions pass (in the style of `CRITICAL3_ARCHITECTURE_DECISIONS.md`)
or a dedicated ADR could resolve them without re-deriving this evidence.

---

## FINAL STATUS

# BLOCKED — ARCHITECTURAL DECISION REQUIRED

C3-2's relay-side pipeline (identity → descriptor → local signing →
DirAuth-side ingestion logic, all in-process and fully tested) remains
correct and complete, and the client-side distribution pipeline (consensus
fetch → `RemoteNode`/`HopInfo`) remains correct and complete — both
re-verified unchanged in this task (§10-§11). **The one link connecting
them — a real relay → DirAuth network submission — does not exist in this
repository, is not specified in `spec/`, is not described by any ADR, and
the only network mechanism that superficially resembles it
(`register()`/`heartbeat()`) is a structurally different, pre-dual-sign,
undocumented, best-effort liveness mechanism this task's own evidence rules
out as a faithful continuation.** Per explicit instruction, no new protocol
or ADR was invented to fill this gap. §14 states the precise decision
required to unblock it.

Not committed. Not pushed. C3-5/C3-6/C3-7 not started.
