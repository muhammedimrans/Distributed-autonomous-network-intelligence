# DHT V3 Consensus Source — Architecture Decision

**Nature:** read-only research. No source file was modified, nothing was committed or pushed.
**Question:** how should `--directory=dht` mode obtain a verified consensus hash to satisfy the V3 handshake's transcript-binding fail-closed guard (`live_consensus_tip`), given no HTTP DirAuth server exists in this repository?

---

## A note on "governing spec/ADR" before the trace

CLAUDE.md names `docs/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md` and `docs/decisions/` as the normative sources for design rationale and ADRs. **Neither exists in this repository.** `docs/` contains only `docs/migration/` (this engagement's own generated reports). Code comments pervasively cite "architecture §2.3", "ADR 0005", "ADR 0006", "ADR 0010", etc. as if such documents exist, but they do not appear anywhere in the tree. `spec/` contains only `wire.md` and `handshake.md` (wire-format-level, not system-architecture-level). This means every question below about "does the architecture say so" can only be answered from source-code behavior and comments, not from an actual authoritative document — a fact this decision should not paper over.

## 1. Current consensus lifecycle

**Source of consensus.** A `ConsensusDocument` (`src/dirauth/consensus.rs`) is produced by a **k-of-n threshold quorum of independent DirAuth authorities**, each casting a `ConsensusVote` (`src/dirauth/vote.rs`, "ADR 0005 §1"). Each vote carries `RelayListing`s (fingerprint, identity keys, onion keys, endpoints, exit policy, bandwidth, family) and DirAuth-computed `RelayNetworkInfo` (ADR 0010 — AS/provider/country, "never populated from anything the relay itself asserts"). `src/dirauth/sr.rs` implements a shared-random commit/reveal protocol feeding the document's `shared_random`/`bandwidth_weights` fields — a distributed-randomness beacon, not a single party's output.

**Authentication.** Every signature is **dual**: both Ed25519 and ML-DSA-65 (post-quantum) are required per authority (`ALG_ED25519` + `ALG_ML_DSA65`, `crate::crypto::dual_sign`/`dual_verify`). Verification (`src/dirauth/verify.rs::verify_consensus`) counts dual-valid signatures against a `TrustedAuthoritySet` and requires `valid >= trusted.k` (an explicit k-of-n threshold, not "any signer").

**Epoch/freshness.** `period: u64` is monotonically required to increase (`PeriodRollback` rejected), bounded against runaway jumps (`MAX_PERIOD_JUMP = 720`, unless bootstrapping with no prior state), chained via `prev_hash` (`PrevHashMismatch` rejected — a hash-linked log, not an independent snapshot each time), and time-bounded (`MAX_CLOCK_SKEW_SECS = 300`, `ValidityWindow` rejected outside it).

**Integrity/size.** JCS (JSON Canonicalization Scheme) of the content excluding `signatures[]` is what's actually signed; a `merkle_knowledge_root: Option<String>` field exists on the document (present but not required — `#[serde(default)]`); raw documents are capped at `MAX_CONSENSUS_BYTES = 5 MiB` before parsing.

**Trust roots.** `TrustedAuthoritySet::load()` reads `~/.zero_protocol/dirauth_roots.toml` — **required**, no silent fallback (a prior defect, F-019, deliberately removed). `TrustedAuthoritySet::dev_fixture()` exists but only under `#[cfg(any(test, feature = "dev-fixtures"))]`, and even then is never used by `load()` itself — callers must opt in explicitly (e.g. via `ZERO_DEV_DIRAUTH=1`, itself gated to the `dev-fixtures` build feature).

**Retrieval.** `DirectoryClient::fetch_nodes()` (`src/directory.rs:424`) is the **only** call site that ever writes `live_consensus_tip`. It does one thing: `GET {base_url}/api/v1/consensus`, then `verify_consensus_raw(body, trusted, current_period, prev_hash, now)`. On success, it computes a Blake2b-256 hash of `canonical_bytes()` and writes `(period, hash)` into the shared `self.tip` (`= crate::dirauth::live_consensus_tip()`, a process-wide singleton).

**Persistence.** None. `live_consensus_tip` is purely in-memory (`Arc<RwLock<Option<(u64,[u8;32])>>>`), reset on every process restart. No file-based cache of a verified consensus was found anywhere in the tree.

**Consumers.** (a) `src/daemon.rs` circuit-build path (`daemon.rs:4304-4312`, `3934-3941`) — reads the tip to bind the V3 handshake transcript hash (`lp(consensus_hash)`, `spec/handshake.md:117`); fails closed with a hard error if empty, *before* any hop is contacted. (b) `src/nat.rs`/`node_loop.rs` KEEPALIVE (wire `0x04`, ADR 0006) — advertises `(period, hash)` to peers and, symmetrically, ingests peers' own advertised `(period, hash)` into a separate multi-source `ObservedConsensusHashes` structure (`src/dirauth/observation.rs`) purely for **equivocation detection** (two different hashes claimed for the same period → fail-closed teardown) — this never itself populates `live_consensus_tip`; it only cross-checks it.

**Failure behavior.** Fail-closed throughout: `fetch_nodes()` returns a typed `DirectoryFetchError` on any verification failure (never silently substitutes); the handshake code refuses to proceed without a real tip (never a placeholder hash); equivocation across sources tears the VPN down. This matches CLAUDE.md's "never downgrade silently."

## 2. DHT mode lifecycle

`src/dht.rs`'s own module doc: *"Kademlia DHT for Zero Protocol — fully decentralised peer discovery. No central directory server. Nodes find each other via XOR-distance routing and self-certified NodeDescriptors signed with Ed25519."* — discovery, stated as its whole purpose.

The DHT's record taxonomy (`ZeroDnsType`, `src/zero_dns.rs:58-71`) has exactly 8 variants: standard-DNS-shaped `A`/`Aaaa`/`Cname`/`Txt`/`Mx`/`Srv`, plus two Zero-specific internal types — `NodeAd` and `HiddenService`. **There is no consensus-document record type.** `grep` for `ConsensusDocument`/`consensus` across `src/dht.rs` and `src/zero_dns.rs` returns zero hits.

`NodeAd` (`src/node_ads.rs`) is explicitly documented as "a **self-certified** node announcement" — one relay's own claim about itself, signed with that relay's **own single Ed25519 key**. It carries: `signing_pk`, `x25519_pk`, `address`, `role`, `timestamp`, `ttl`, `signature`, `pq_routing_supported`, and (as of the DHT-V3-capability-advertisement fix) `ml_kem_768`. It has **no `period`, no `prev_hash`, no k-of-n threshold, no dual (PQ+classical) signature requirement, no `merkle_knowledge_root`, no shared-random/bandwidth-weight fields** — none of the properties that make a `ConsensusDocument` a network-wide, Sybil-resistant, multi-authority-attested artifact. A single compromised or malicious relay operator can freely publish any `NodeAd` about *itself* that passes its own signature check; nothing in the DHT layer requires independent third-party agreement.

**Conclusion: NodeAd data is categorically not equivalent to consensus data**, confirmed by direct code inspection, not assumed.

## 3. Option A — DHT-carried consensus

**Required to make this real:** a new DHT record type (`ZeroDnsType` has no slot for it) carrying the full `ConsensusDocument` shape (or an equivalent) — period, prev_hash chain, dual k-of-n authority signatures, replicated and retrievable exactly like today's domain-keyed `NodeAd`s. DirAuth authorities (not individual relays) would need to be the entities storing/replicating it, and clients would need the same `verify_consensus` logic applied to a DHT-fetched document instead of an HTTP-fetched one — that part (`verify_consensus_raw` taking `raw: &[u8]`) is transport-agnostic already and could in principle accept bytes from either source without modification.

**Gaps:** the DHT has no built-in size-appropriate handling for a potentially-multi-MB document (`MAX_CONSENSUS_BYTES = 5 MiB`) the way `NodeAd`'s ~1.3 KB fixed-size records do; no existing "which K nodes replicate the consensus key" trust/incentive model; no defined interaction between DHT TTL/expiry and the document's own `period`/`valid_until`; replay/staleness would need the same period-monotonic checks the HTTP path already has, layered on top of DHT's own (looser) TTL expiry. None of this exists today, and **nothing in `spec/` describes it** — per CLAUDE.md, "nothing goes on the wire that is not specified in `spec/`" and "no `spec/` change without an ADR." This would be new protocol design, not a wiring exercise.

**Classification: NOT SPECIFIED.** Not present in spec/wire.md or spec/handshake.md, not referenced by any ADR number in code comments, not architecturally described anywhere.

## 4. Option B — persisted verified consensus snapshot

**Required:** write the verified `(period, hash)` (and presumably the full verified document, to reconstruct relay listings after restart) to disk on every successful `fetch_nodes()`; on startup, load it, apply the same freshness checks (`valid_until`, `MAX_CLOCK_SKEW_SECS`) before trusting it, and treat an expired snapshot as absent (fail closed, not silently stale).

**Current state:** **does not exist.** Grepped for any consensus-cache/persist/load-from-disk pattern across `src/*.rs` — none found. `live_consensus_tip` is purely in-memory. This would be new code: a serialization format, a file path convention, staleness-on-load logic, and a decision about whether a persisted snapshot is trusted enough to build circuits before *any* network fetch succeeds in a session (a meaningfully different trust posture from today's "always fetch fresh, fail closed if fetch never succeeded").

**Classification: NOT SPECIFIED.** No ADR or spec text addresses local consensus persistence; nothing hints this was ever designed, even if it would not be architecturally surprising to add.

## 5. Option C — DHT for discovery, HTTP DirAuth as a separate required channel

This is the interpretation every piece of existing evidence points toward. `dht.rs`'s own doc comment scopes it to "peer discovery." The one and only writer of `live_consensus_tip` is the HTTP `fetch_nodes()` path. `spec/handshake.md` repeatedly says "from the client's verified, loaded consensus document (architecture §2.3)" as the sole authoritative source for relay keys in the transcript — never "or the DHT." `--directory=dht` was adopted in this engagement specifically as *"the workable path"* for **relay discovery** when no HTTP DirAuth server was available (per `FINAL_V3_MULTI_NODE_TESTNET_READINESS_AUDIT.md`) — it was never claimed to be a consensus substitute, only a discovery substitute, and this decision task's own trace confirms that framing was accurate down to the code level.

**But the corollary is a real, currently-unimplemented gap, not a documented deployment recipe.** `docs/migration/CRITICAL3_ARCHITECTURE_DECISIONS.md` (Question 3, written earlier in this engagement, independent of this task) already established: *"The step that would create and submit [a self-published descriptor] — a running relay's own self-publication [to a DirAuth] — does not exist anywhere in `src/`,"* and *"Whether the DirAuth-submission gap... is intentionally out of this repository's scope... or is itself an unimplemented piece of the architecture's admission pipeline, cannot be determined from the source tree. No document states DirAuth-submission tooling lives elsewhere; none of the [ADRs] describe a separate submission tool or process either."* This session's independent search corroborates that exactly: `grep` for `/api/v1/consensus` server-side across the whole repo returns only the one client-side `GET` call; no route registration exists anywhere.

**Classification: PARTIALLY SUPPORTED.** The *shape* of the architecture (DHT discovers relays; a separate DirAuth quorum issues consensus) is strongly evidenced by the code's own structure and comments. But no runnable HTTP DirAuth server — and no relay→DirAuth submission channel — exists in this repository to actually stand up that separate channel, and no document resolves whether that's an intentional external-tooling boundary or a genuine incompleteness.

## 6. Option D — `--directory=dht` intentionally discovery-only by design

Distinct from C in one respect: D asks whether this is a *documented, intentional, permanent* limitation (as opposed to C's "a second real channel is needed but currently missing/unbuilt"). No text anywhere — comment, spec, or prior report — states "DHT mode is discovery-only by design and will never carry consensus, operators must run a DirAuth alongside it." The closest anything comes is `dht.rs`'s scope-defining doc comment (§2) and the repeated "architecture §2.3" citations for consensus, both of which are consistent with D but neither of which affirmatively rules out Option A (extending the DHT) as a *future* direction — they simply describe what exists *today*.

**Classification: NOT SPECIFIED as a permanent design decision** (no document commits to this being intentional-and-final), but **consistent with all current evidence as the de facto state** — indistinguishable from Option C's "partially supported, second channel currently missing" in terms of what would need to change, differing only in whether that's viewed as temporary (C) or permanent (D). This decision does not have grounds to declare it permanent; only that it is *currently* true.

## 7. Option E — testnet/dev consensus fixture

**A real, working, already-implemented pattern exists** — but as a unit-test helper, not a runnable CLI/binary mode. `src/directory.rs:1852`, `consensus_hash_singleton_tests` (`#[cfg(all(test, feature = "dev-fixtures"))]`): `signed_bootstrap_document()` constructs a genuine `ConsensusDocument` (real `period` derived from wall-clock time, real `validity_window()`, empty relay list) and **dual-signs it for real** with `TrustedAuthoritySet::dev_fixture()`'s own `fixture_seeds()` (three fixture DirAuth identities, `dual_sign` with real ML-DSA-65 + Ed25519 keys) — reaching `k=3` — then serves it over **a real local HTTP responder** spun up inside the test. The test's own doc comment states its purpose precisely: to prove `live_consensus_tip()`'s process-wide sharing works "after only one [`DirectoryClient`] performs a real, fully verified fetch" — i.e. this is not a bypass or a shortcut signature check; it exercises the exact same `verify_consensus_raw`/`fetch_nodes` production code path every other consumer trusts, using the same `ZERO_DEV_DIRAUTH=1`-gated dev trust roots the testnet already legitimately uses for DirAuth trust-root loading (`directory.rs:161-169`).

**What does not exist:** a way to invoke this outside the test binary. There is no `zero dirauth-dev-server` (or similar) CLI subcommand that stands up this same local HTTP responder as a real, separate, long-running process a multi-node testnet's relays/client could point `dir_url` at. The document-construction and signing logic (`signed_bootstrap_document`'s pattern) and the HTTP-serving logic are both real and already proven correct, but they live inside `#[cfg(test)]`, not behind any runnable entry point.

**Classification: PARTIALLY SUPPORTED — the strongest of the five.** Every cryptographic and verification primitive needed already exists, is already tested, and is already proven (by this exact test) to make the real, unmodified `live_consensus_tip`/`fetch_nodes` path succeed without weakening any check. The only missing piece is plumbing: exposing the existing test-internal responder pattern as a runnable process. This is qualitatively different from A/B (new protocol/persistence design) and from C's unbuilt DirAuth-submission half — it is closer to "already built, not yet exposed" than "needs to be designed."

## 8. Security comparison

| | Authenticity | Freshness | Replay protection | Sybil resistance | Operational complexity | Compatibility | Deployment requirement | Production suitability |
|---|---|---|---|---|---|---|---|---|
| **A — DHT consensus** | Would need new k-of-n scheme reimplemented over DHT storage | Would need new TTL/period reconciliation | Would need new logic (DHT TTL ≠ period monotonicity) | Preservable in theory (same signature scheme) if authorities, not relays, publish it | High — new record type, new replication trust model | Breaking DHT wire change; needs new ADR + spec | New protocol work | Not production-ready; undesigned |
| **B — persisted snapshot** | Inherits HTTP-fetch's real authenticity (same verified doc, cached) | Degrades between fetches; risk of trusting stale-but-unexpired state across restarts if not carefully bounded | Needs new staleness-on-load logic (none exists) | Unaffected (same doc) | Low-moderate — new serialize/load code, new failure semantics | Additive, non-breaking | New local-persistence feature | Plausible for production resilience, but unbuilt and unspecified |
| **C — external DirAuth (separate channel)** | Full — real k-of-n dual-signed quorum, the system's actual designed trust anchor | Full — same period/prev_hash/validity-window machinery | Full — same as today's production consensus path | Full — this *is* the Sybil-resistant mechanism | Highest — a real multi-authority DirAuth deployment, plus the still-missing relay→DirAuth submission channel | Fully compatible; zero code change | A working, reachable HTTP DirAuth quorum (does not exist here) | This is the intended production design |
| **D — DHT discovery-only, by design** | N/A (declines to solve consensus at all in this mode) | N/A | N/A | N/A | Lowest — no new work, just documenting a limitation | Fully compatible (status quo) | None | Accurately describes today, but leaves `require_v3`+`--directory=dht` permanently non-functional |
| **E — dev/test consensus fixture** | Full for its threat model — real dual signatures, real verification, but against **dev-fixture keys**, not production DirAuth keys (equivalent trust posture to `ZERO_DEV_DIRAUTH=1` itself, which the testnet already relies on for trust-root loading) | Full — real `period`/`validity_window()` semantics, same as production | Full — same `verify_consensus` code path, same replay checks | Not applicable outside test/dev use — fixture keys are public/known, so this must never be reachable in a production build (already true: gated behind `--features dev-fixtures`, compiled out otherwise) | Low — mostly plumbing; core logic already implemented and tested | Zero production wire/spec change; purely a testnet-only auxiliary process | A small dev-only HTTP responder binary/mode (does not currently exist as a runnable entry point, though its logic does) | Correct and safe **for testnet/dev only**, mirroring exactly how `ZERO_DEV_DIRAUTH=1` is already scoped and documented |

## 9. Recommendation

| Option | Classification |
|---|---|
| A — DHT consensus | **NOT SPECIFIED** |
| B — persisted snapshot | **NOT SPECIFIED** |
| C — external DirAuth (separate channel) | **PARTIALLY SUPPORTED** — architecturally the evidenced intended design, but the HTTP server and relay-submission channel that would make it real do not exist in this repository, and no document resolves whether building them is in-scope here |
| D — DHT discovery-only, by design | **NOT SPECIFIED as permanent**, but accurately describes present behavior |
| E — dev/test consensus fixture | **PARTIALLY SUPPORTED** — the strongest of the five; every cryptographic/verification building block already exists and is already proven correct by an existing test, only a runnable entry point is missing |

No option is fully SUPPORTED by an existing spec or ADR, because — as noted at the top — no such governing document exists in this repository to support anything conclusively. Both C and E are evidenced by code structure and prior independent findings (`CRITICAL3_ARCHITECTURE_DECISIONS.md`), but neither is *authorized* by a document that actually exists.

**ARCHITECTURAL DECISION REQUIRED.**

The two live candidates are not mutually exclusive, and a decision-maker's choice here has different production implications:
- **For getting a real multi-process *testnet* running:** Option E (expose the existing `signed_bootstrap_document`-shaped dev-fixture HTTP responder as a small, `--features dev-fixtures`-gated, `ZERO_DEV_DIRAUTH`-scoped runnable process) is the lowest-risk, most-already-built path, and does not touch, weaken, or bypass the consensus fail-closed property in any way — it satisfies it for real, the same way the existing unit test already proves.
- **For production `--directory=dht` deployments:** Option C is what the architecture's own comments and structure consistently point to, but it requires building the still-entirely-missing HTTP DirAuth server and relay-submission channel — a substantial project already flagged as ambiguous scope by `CRITICAL3_ARCHITECTURE_DECISIONS.md` Question 3, not resolved by this task either.

## 10. Testnet implication

To get a **real, non-dev-fixture-relying**, unblocked multi-process V3 testnet with `require_v3=true` and `--directory=dht`, one of the following must happen (none implemented here):
1. **(Option E, testnet-scoped)** A new, small, `--features dev-fixtures`-gated binary/subcommand that reuses `signed_bootstrap_document()`'s pattern — construct a real `ConsensusDocument` (with actual discovered/expected relay listings, not an empty list) signed with `TrustedAuthoritySet::dev_fixture()`'s keys, served over `/api/v1/consensus` by a lightweight HTTP responder — pointed at by each node's `dir_url`. This closes the gap this task traced, without weakening any check: the exact same fail-closed `verify_consensus_raw` path stays fully in force.
2. **(Option C, production-scoped)** A real HTTP DirAuth server plus a relay→DirAuth submission channel, both currently nonexistent, built and deployed alongside the DHT-discovery mode this session's prior work (`MULTI_NODE_V3_TESTNET_ENVIRONMENT_UNBLOCK_REPORT.md`) already proved functional for discovery.

Until one of these exists, `--directory=dht` + `require_v3=true` will deterministically fail closed at the transcript-binding check on every circuit attempt, in any environment — this is not specific to the sandbox used in this engagement's testnet sessions.

## Final status

**ARCHITECTURAL DECISION REQUIRED**
