# Zero Protocol V3 — Authoritative Node / DirAuth Dependency Audit

**Nature:** read-only audit. No source file was modified, nothing was
deleted, no new implementation or ADR was created as part of the audit
itself. This document is the write-up of that audit, produced after the
fact so the findings do not have to be re-derived from scratch later.

**Date:** 2026-08-28
**Question answered:** does a production V3 network require an
authoritative node / DirAuth / consensus service, and exactly which parts
of the current code depend on it?

**Method:** traced actual code paths (not documentation, not assumptions).
Two prior reports in this repository —
`DHT_V3_CONSENSUS_SOURCE_ARCHITECTURE_DECISION.md` and
`DEV_CONSENSUS_TESTNET_COMPLETION_REPORT.md` — cover overlapping ground and
were used to accelerate this pass, then every claim was independently
re-verified against the live tree at the commit this audit ran against.

---

## 1–2. Architecture trace / concept taxonomy

| Concept | What it is | Classification |
|---|---|---|
| **A — DirAuth signing service** | `src/dirauth/{consensus,vote,verify,trust,sr,intake,observation}.rs`. k-of-n dual-signed (Ed25519+ML-DSA-65) `ConsensusDocument`, built by `Aggregate(Sort(AdmissibleVotes))` per ADR 0005, verified via `verify_consensus_raw` against `TrustedAuthoritySet` | **Mandatory, production-only** |
| **B — consensus document** | The signed artifact itself, period/prev_hash chained, 3h validity window | **Mandatory** — sole source of `RemoteNode.ml_dsa65_pk`/`ed25519_pk`/fingerprint |
| **C — consensus distribution/gossip** | ADR 0006 KEEPALIVE `(period,hash)` cross-check (`dirauth/observation.rs`) — equivocation detection only, never a write path for `live_consensus_tip` | **Mandatory as a safety check**, not a source |
| **D — DHT** | `src/dht.rs`/`zero_dns.rs`. `ZeroDnsType` has 8 variants (`A/Aaaa/Cname/Txt/Mx/Srv/NodeAd/HiddenService`) — **no consensus-document record type exists**. Discovery only, by its own module doc | **Optional discovery aid, cannot supply authority** |
| **E — bootstrap nodes** | `src/bootstrap.rs`/`bootstrap_registry.rs` — peer-list cache → `directory.zero` DHT lookup → hardcoded seeds. Never fetches/verifies a `ConsensusDocument` | **Peer discovery, unrelated to authority** |
| **F — relay identity advertisement** | `src/node_ads.rs`: `NodeAd` — self-signed (one Ed25519 key, the relay's own), no period, no prev_hash, no k-of-n, no dual signature | **Not equivalent to consensus; cannot authenticate a relay's identity for anything security-relevant** |
| **G — local cached consensus** | `live_consensus_tip()` — `Arc<RwLock<Option<(u64,[u8;32])>>>` process-wide singleton (`src/dirauth/observation.rs:67`). **In-memory only — no disk persistence found anywhere in the tree** | **Exists, but is not durable across restarts** |
| **H — dev-consensus service** | `src/dev_consensus_service.rs` | **Development-only** (see §10) |
| **I — PG-5** | Documented target design, not implemented (see §11) | **Not implemented in code** |

## 3. Client dependency trace (code-verified)

`main()` → `daemon.rs` → `DirectoryClient::new(dir_url)` (`directory.rs:169-186`,
calls `load_trusted_authorities()` which **panics** —
`panic!("DirAuth trust roots required — {e}")` — if
`~/.zero_protocol/dirauth_roots.toml` is missing, unless built
`--features dev-fixtures` **and** `ZERO_DEV_DIRAUTH=1`) → `dir.fetch_nodes()`
(`directory.rs:436`, verifies §2.3 steps 1-6, writes `live_consensus_tip`) →
node selection (`nodelist_from_consensus`, `directory.rs:556`, **or** DHT
`NodeAd::to_remote_node()`, `daemon.rs:1883-1909`, if `--directory=dht`) →
`select_path`/`select_path_require_v3` (`directory.rs:691`/`877`) →
`build_one_circuit_v3` → **hard, unconditional gate**: every V3 handshake
attempt reads `crate::dirauth::live_consensus_tip()` and fails closed with
an explicit error string if empty (`daemon.rs:4176-4191` per-hop,
`daemon.rs:4548-4556` whole-circuit) — **this check does not branch on
`directory_mode`; it fires identically whether relay discovery came from
HTTP consensus or DHT**.

- Requires current authoritative consensus? **Yes, for the
  transcript-binding hash — unconditionally, regardless of discovery mode.**
- Can operate from cache? Yes, but only the in-memory singleton — no
  persisted cache exists (verified: no serialize/write-to-disk call found
  anywhere for consensus state).
- Can operate from DHT only? **No.** DHT supplies candidate relay
  addresses/roles/`ml_kem_768`, never the `(period, hash)` the handshake
  transcript must bind to.
- Crypto verification performed: `verify_consensus_raw` — JCS
  canonicalization, dual (Ed25519+ML-DSA-65) k-of-n signature count against
  `TrustedAuthoritySet`, period monotonicity (`PeriodRollback`), `prev_hash`
  chain, `MAX_CLOCK_SKEW_SECS=300` validity window,
  `MAX_CONSENSUS_BYTES=5MiB` cap.
- Authority unavailable: circuit build returns `Err(...)` before any hop is
  contacted — no placeholder hash, no downgrade.

## 4. Guard/Mix/Exit dependency trace

All three roles share **one receive loop**, `node_loop.rs` — the dependency
is identical across roles:

- Startup (`node_loop.rs:749-754`): `DirectoryClient::new(dir_url)` (same
  trust-root panic gate as the client), then
  `let _ = dir.fetch_nodes().await;` — **explicitly non-fatal**
  ("Register with directory (non-fatal)"). `consensus_tip =
  dir.consensus_tip()` is captured **once**; no periodic re-fetch loop
  exists anywhere in `node_loop.rs`.
- Consequence if that one-shot fetch fails: the relay process **starts and
  binds sockets regardless**, but on receiving any V3 `Create` cell it hits
  `node_loop.rs:1560-1566`:
  `let Some(consensus_hash) = consensus_tip.read()...else { event_handshake_failed(...); continue; }`
  — **silently drops the cell, sends no response, establishes no session.**
  A relay with no verified consensus is functionally dead for V3 traffic,
  though it still runs (accepts DHT `NodeAd` publication, answers
  KEEPALIVE, etc.).
- Must advertise into consensus? No self-publication/submission channel to
  a DirAuth exists anywhere in `src/` (confirmed: no server-side
  `/api/v1/consensus` route registration, no relay→DirAuth POST). Relays
  advertise only into the DHT (`NodeAd`, self-signed) — a documented, still-
  open gap, not new to this audit.
- Cached consensus continuation? Same in-memory-only singleton as the
  client — no disk persistence, no periodic refresh, so once fetched it's
  used for the rest of the process's life (see §8).
- DHT-only operation? No — same fail-closed gate applies to receiving hops
  exactly as it does to the client building them.

## 5. Path selection (`select_path` / `select_path_require_v3`, `directory.rs:691`/`877`)

| Input | SOURCE | Untrustworthy if authority removed? |
|---|---|---|
| relay identity (`ml_dsa65_pk`, `ed25519_pk`, fingerprint) | **AUTHORITY** (`RemoteNode`/`HopInfo` field doc: "Empty for nodes sourced outside verified consensus") | Yes — becomes unknown, not merely unverified |
| relay role | AUTHORITY (`nodelist_from_consensus`, from `r.roles`) or DHT (`NodeAd.role`, self-asserted) | Yes for the authority path; DHT's version was never trustworthy (self-claimed) |
| V3 capability (`ml_kem_768`) | AUTHORITY or DHT (both populate it) | Partially — DHT's copy is self-asserted, not third-party attested |
| address/port | AUTHORITY or DHT | Same as role |
| reputation/quality | LOCAL CACHE (`src/reputation.rs`, locally observed handshake outcomes) | No — independent of authority |
| epoch/validity | AUTHORITY (`period`/`valid_until`) | Yes — no substitute exists |
| consensus signatures | AUTHORITY | Yes — definitionally |
| DHT advertisements | DHT | N/A — self-authenticating only for "this key signed this record," not for "this claim about role/capability is true" |
| diversity fields (ASN/provider/country) | AUTHORITY (`NetworkAttribution`, ADR 0010 — "never populated from anything the relay itself asserts") | Yes |

## 6. Security dependency

- **Relay identity authenticity**: lost entirely without authority. DHT
  `NodeAd` is one self-signed claim; nothing independently attests to it.
- **Role assignment / capability authenticity**: same — self-claimed under
  DHT, third-party-attested (≥k DirAuth votes, ADR 0005 §4.1) under
  authority.
- **Guard/Mix/Exit selection correctness**: diversity fields
  (ASN/provider/country) are authority-only; DHT cannot supply them, so
  DHT-only path selection cannot enforce §4.1's collusion-resistance
  properties at all.
- **Replay/reputation state**: independent of authority (local,
  `reputation.rs`) — **not** lost.
- **Exclusion/revocation**: `doc.revocations` (authority-only field) — lost
  without authority; DHT has no revocation mechanism.
- **Epoch transitions / version activation**: authority-only (`period`,
  `protocol_versions`, `min_client_version` per ADR 0005 §4.4).
- **Malicious relay admission**: this is the sharpest gap.
  `dirauth/intake.rs::ingest_relay_descriptor` verifies a relay's *own*
  dual signature before a DirAuth includes it in a vote — but a DHT-only
  client's path-selection candidate pool is populated directly by
  `NodeAd::to_remote_node()` with **no equivalent admission check**. A
  malicious relay can self-publish a `NodeAd` claiming any role/capability,
  and it enters the candidate pool unfiltered by anything except its own
  signature over its own claims. **DHT cannot replace authority — it
  structurally cannot; there is no code path that makes it try to.**

## 7. Authority failure matrix

| # | Scenario | CLIENT RESULT | RELAY RESULT | SECURITY RESULT | AVAILABILITY RESULT |
|---|---|---|---|---|---|
| 1 | Completely offline (never reachable) | `fetch_nodes()` → `Unreachable`; `live_consensus_tip` stays empty; every V3 handshake fails closed before contacting any hop | One-shot startup fetch fails (non-fatal to process start); relay runs but silently drops every incoming V3 `Create` cell | No relay identity can be authenticated; no silent downgrade observed | Zero V3 circuits network-wide |
| 2 | Unreachable 1 min | Same as #1 if no prior tip held; unaffected if a tip is already cached (no expiry re-check on read, see §8) | Same | Same | Same, transient |
| 3 | Unreachable 1 hr | Same as #2 — duration doesn't change the code path; only whether a held tip exists matters | Same | Same | Same |
| 4 | Stale consensus (validity window expired since fetch) | **Gap, code-confirmed**: `MAX_CLOCK_SKEW_SECS`/validity window is enforced only at `verify_consensus_raw` time, never re-checked while `live_consensus_tip` is read for handshake binding | Same gap | A tip that was valid at fetch time keeps being trusted indefinitely in-memory | No availability loss — but a real, unenforced freshness gap |
| 5 | Malformed consensus | `Rejected`, prior tip (if any) untouched | Same | Fail-closed, no partial-parse acceptance (`MAX_CONSENSUS_BYTES` cap) | This attempt fails, nothing else affected |
| 6 | Invalid signature (below k-of-n) | `Rejected` via `ConsensusVerifyError` | Same | Fail-closed | Same |
| 7 | Conflicting consensus documents | `dirauth/observation.rs` cross-source equivocation check fires → `Equivocation` → "tears the VPN down" (documented, code-consistent fail-closed teardown) | Same detection path (KEEPALIVE-sourced observations) | No silent accept-either | Deliberate availability loss in favor of security |
| 8 | Authority returns old epoch | `PeriodRollback` rejected; **live-observed** in this repo's own `DEV_CONSENSUS_TESTNET_COMPLETION_REPORT.md` (`period rollback: doc=496476 current=496476`) | Same rule applies relay-side | Prevents replay of stale relay sets | This fetch fails; prior (newer) tip retained |
| 9 | DHT has newer data than cached authority data | **Cannot occur as specified** — DHT carries no consensus-document record type at all (`ZeroDnsType` has 8 variants, none for consensus) | Same | N/A | N/A |
| 10 | DHT has malicious forged relay data | Enters the path-selection candidate pool via `to_remote_node()` with only its own self-signature checked — **no independent admission check exists for DHT-sourced candidates** | N/A (relay-side receive path still independently requires its own `consensus_tip`) | Real gap: identity/role/capability claims for that specific attacker node are unverified by any third party | The forged candidate cannot by itself force a V3 circuit into existence (global consensus-tip gate still applies), but it can pollute the candidate pool used for selection |

## 8. Cache / offline operation

Cache location: `src/dirauth/observation.rs:67`, `live_consensus_tip()` — a
process-wide `Arc<RwLock<Option<(u64,[u8;32])>>>` singleton. **No
file-based persistence exists anywhere in the tree** (grepped for any
consensus serialize/write-to-disk pattern — none found).

**Can a production V3 node survive a temporary authority outage using a
previously authenticated consensus? Yes, but only within the same
process's lifetime, and only until the next re-fetch attempt (event-driven
— on health-monitor circuit rebuild, `daemon.rs:3566`/`3759` — not on a
timer).** There is no code-enforced expiry re-check while reading the
cached tip for handshake use — so, precisely: **the exact condition is "as
long as the process does not restart and no subsequent `fetch_nodes()`
call both succeeds and overwrites the tip with something worse."** This is
not a designed grace period; it is the absence of a re-validation step on
the read path.

## 9. DHT vs DirAuth — item by item

| Item | DHT provides? | DHT authenticates? | Authority provides? | Authority authenticates? | Gap |
|---|---|---|---|---|---|
| relay identity | Partial (pubkeys in `NodeAd`) | Only self-signature | Yes | k-of-n third-party | DHT cannot independently authenticate |
| role | Yes (self-claimed) | Only self-signature | Yes | k-of-n | Same |
| capability | Yes (`ml_kem_768`, self-claimed) | Only self-signature | Yes | k-of-n | Same |
| address | Yes | Only self-signature | Yes | k-of-n | Same |
| admission | No | — | Yes (`intake::ingest_relay_descriptor`) | Yes | **DHT has none at all** |
| revocation | No | — | Yes (`doc.revocations`) | Yes | **DHT has none at all** |
| epoch | No | — | Yes (`period`) | Yes | **DHT has none at all** |
| version | No | — | Yes (`protocol_versions`/`min_client_version`) | Yes | **DHT has none at all** |
| path eligibility (diversity: ASN/provider/country) | No | — | Yes (`NetworkAttribution`, ADR 0010) | Yes (DirAuth-measured, never relay-asserted) | **DHT has none at all** |

**DHT can replace authority: NO.** It supplies discovery-shaped data for a
strict subset of fields, and authenticates none of it beyond "the claimant
holds this key."

## 10. Dev consensus

`src/dev_consensus_service.rs`:
- **Compile-time gate**: `#![cfg(feature = "dev-fixtures")]` on the module
  itself, plus matching `#[cfg(feature = "dev-fixtures")]` on both `mod`
  declarations (`main.rs:37-38`, `lib.rs:11-12`) and the CLI subcommand arm.
- **Runtime gate**: refuses to bind/serve without `ZERO_DEV_DIRAUTH=1`
  explicitly set.
- Reuses the real `ConsensusDocument`/`verify_consensus_raw`/`dual_sign`
  code, signed with the well-known, public `TrustedAuthoritySet::dev_fixture()`
  keys — never production keys.
- **Does any production path accidentally depend on it?** No — it is not
  referenced from any non-`#[cfg(feature = "dev-fixtures")]` code path.
- **Can `zero` run without it?** Yes — it is purely additive tooling for
  standing up a real HTTP consensus endpoint in a testnet.
- **Classification**: DEVELOPMENT-ONLY, confirmed absent from a production
  (`--features` unset) binary by direct string-search
  (`DEV_CONSENSUS_TESTNET_COMPLETION_REPORT.md` §10).

## 11. PG-5 mapping

`docs/migration/PAYMENTS_FINAL_ARCHITECTURE_DECISION.md` §"PG-5" defines
the target: **Option B** — independently operated DAs under a formal
administration mandate, with a **mandatory function split**:
Administrative (admission, capacity measurement, guard-set construction,
probing, slashing, rate application) performed on Zero's behalf under
mandate, vs. Trust-anchor (transparency-log signing, randomness beacon,
consensus signing) independent of Zero and the issuance federation. The
document itself states: **"Code-level compatibility is NOT verified. The
audit has not been performed."**

Verified: `src/dirauth/mod.rs` exports one undifferentiated set of modules
(`consensus, intake, observation, sr, trust, verify, vote`) — **no
administrative/trust-anchor actor split exists anywhere in code.** Today's
DirAuth is a single monolithic role performing both functions identically.
PG-5's mandate/split is a **governance document, not an implemented
architecture.**

## 12. B′ payments dependency

`src/payments_bprime/*.rs` has **zero direct imports** of
`dirauth::`/`directory::`/`ConsensusDocument`. But there is a real,
indirect, code-proven dependency: `src/bprime_bridge.rs:813-821`,
`guard_id_from_hop(hop: &HopInfo) -> Option<GuardId>` explicitly checks
`hop.ml_dsa65_pk.is_empty() || hop.ed25519_pk.is_empty()` and **returns
`None` (fails closed, fabricates nothing)** for any hop sourced outside
verified consensus — i.e., a DHT-only-discovered Guard. All four call
sites (`daemon.rs:840, 2560, 2824, 3355`) treat `None` as "skip credential
establishment for this circuit," not a hard circuit-build failure (the
underlying V3 circuit build already independently requires
`live_consensus_tip` regardless).

- **CURRENT DEV PROTOTYPE DEPENDENCY**: transitively requires
  DirAuth-verified consensus for its core security property (Guard
  identity used in per-Guard credential derivation), even though the
  module never imports DirAuth code directly.
- **PRODUCTION REQUIREMENT**: not determinable from this audit — this is a
  legal/finance/governance question (PG-5, L1) explicitly out of scope
  here; do not infer legal/finance approval from this document.

## 13. Remove-or-retain classification

| Component | Classification | Basis |
|---|---|---|
| `dirauth/consensus.rs`, `vote.rs`, `verify.rs`, `trust.rs`, `sr.rs`, `intake.rs`, `observation.rs` | **A — REQUIRED FOR PRODUCTION** | Sole source of relay identity authenticity, admission, revocation, epoch/version control network-wide |
| `dev_consensus_service.rs` | **C — DEVELOPMENT-ONLY** | Double-gated (compile + runtime env), confirmed absent from production binary |
| Consensus verification (`verify_consensus_raw` call sites) | **A** | Every consumer's only trust check |
| Authority client (`DirectoryClient`/`directory.rs` HTTP fetch) | **A** | Only implemented consensus transport; no working alternative exists in this repo |
| Bootstrap authority endpoints (`dir_url`/`DEFAULT_DIRECTORY_URL`) | **A** | Currently the only consensus source |
| Relay advertisement publication (`node_ads.rs`, DHT `NodeAd`) | **Not an authority function** — production-live for *discovery*, orthogonal to the DirAuth question, and explicitly not a substitute for it (§9) | |
| Consensus cache (`live_consensus_tip` in-memory singleton) | **A**, with the caveat that a *persisted* cache does not exist — aspirational, not built | |
| Authority-specific config (`dirauth_roots.toml`, `ZERO_DEV_DIRAUTH`) | **A** | Trust-root file absence panics a production build |
| `consensus_fetch.rs` (ADR 0008 in-network `CONSENSUS_REQ`/`RESP` client accept-path) | **D — LEGACY/dead-on-arrival**, own doc comment: *"Not wired into `bootstrap.rs` yet (additive primitive)"* — confirmed zero call sites anywhere in `src/*.rs` outside its own file | Genuinely unused today, but ADR 0008 is Accepted and this was clearly built toward a real feature, not retired-legacy in the ADR-0015/0017 sense |
| Testnet authority scripts / `dev-consensus-service` CLI subcommand | **C — DEVELOPMENT-ONLY** | Same gating as the module |

**Nothing in this table has been deleted or modified by this audit.**

## 14. Minimum production topology (derived from source, not assumed)

```
DirAuth quorum (k-of-n)  ──publishes──▶  ConsensusDocument
        │                                        │
        │ (no code path skips this)              ▼
        │                              CLIENT  &  every relay (Guard/Mix1/Mix2/Exit)
        │                              each independently fetch + verify their OWN tip
        ▼
   (DHT, optional, parallel) ── relay discovery only, never a consensus substitute
```

- **One authority sufficient?** No — the code requires **k-of-n**
  (`DIRAUTH_THRESHOLD = ⌊n/2⌋+1` per ADR 0005), not a single authority;
  `verify_consensus` counts dual-valid signatures against a threshold.
- **Threshold authority required?** Yes, structurally — this is not a
  design choice at the client's discretion, it's baked into
  `verify_consensus_raw`'s acceptance rule.
- **DHT can distribute but not authorize**: exactly correct per §9 — it
  holds no consensus-shaped record at all.
- **Cached consensus permits continued operation**: yes, in-memory,
  indefinitely, until the next fetch or process restart (§8) — not a
  designed grace window.

## 15. Direct answer

**"Can a production V3 network safely operate with NO authoritative
consensus/DirAuth service at all?"**

### NO.

Every path that builds or accepts a V3 circuit — client and all three
relay roles alike, via one shared fail-closed gate in `daemon.rs` and the
mirrored one in `node_loop.rs` — reads `live_consensus_tip()` and refuses
to proceed (no handshake sent, no session established, no placeholder
substituted) if it is empty. This is not an incidental dependency; it is
an explicit, repeatedly-commented, unconditional gate, present at
**every** V3 handshake call site found in this repository, and it does
not distinguish HTTP-fetched consensus from DHT-discovered relays — a
DHT-only deployment still needs at least one real DirAuth fetch to have
succeeded, or it produces zero V3 circuits, permanently.

**Exact minimum unavoidable authority role**: a reachable, k-of-n
dual-signed `ConsensusDocument` source, verifiable via the existing
`verify_consensus_raw` — populating `live_consensus_tip()` at least once
(client) and independently once per relay process. DHT can supplement
discovery around this, never replace it.

## 16. Removal safety

No authority-related component in this codebase presents as safely
removable. The one component that is functionally dead today —
`consensus_fetch.rs` — is not being recommended for removal here; it is
flagged for completeness:

```
COMPONENT = src/consensus_fetch.rs (ADR 0008 in-network CONSENSUS_REQ/RESP client accept path)
WHY DEAD = zero call sites anywhere outside its own file; own doc comment states "Not wired into bootstrap.rs yet"
ALL REFERENCES = only its own mod declarations (main.rs:51, lib.rs:36) and internal unit tests
SECURITY IMPACT = none from removing it — it implements no currently-reachable trust boundary
WHAT REPLACES IT = nothing; HTTP DirectoryClient::fetch_nodes() remains the sole live consensus-fetch path
GOVERNANCE REQUIREMENT = ADR 0008 is Accepted and describes a real intended feature (in-network fallback fetch) — this looks unfinished-in-progress, not obsolete, so any removal decision belongs with whoever owns ADR 0008's roadmap
SAFE TO DELETE AFTER APPROVAL = NO — recommend "finish wiring it" over "delete it"; it isn't legacy in the ADR-0015/0017 sense, it's mid-flight
```

## 17. Code-level evidence index

| Claim | File : Function/Type |
|---|---|
| Client fail-closed transcript binding | `src/daemon.rs:4176-4191` (per-hop), `4548-4556` (whole-circuit) |
| Relay fail-closed on receive | `src/node_loop.rs:1560-1566` |
| Relay one-shot, non-fatal startup fetch | `src/node_loop.rs:751-754` |
| Trust-root panic gate | `src/directory.rs:169-186`, `load_trusted_authorities()` |
| Consensus verify | `src/dirauth/verify.rs::verify_consensus`/`verify_consensus_raw` |
| Consensus fetch/tip write | `src/directory.rs:436` `fetch_nodes()`, `:295` `consensus_tip()` |
| Tip singleton | `src/dirauth/observation.rs:67` `live_consensus_tip()` |
| Relay→NodeList mapping | `src/directory.rs:556` `nodelist_from_consensus()` |
| DHT relay discovery bypass of consensus | `src/daemon.rs:1883-1909`, `src/node_ads.rs:347` `to_remote_node()` |
| `NodeAd` shape (self-signed only) | `src/node_ads.rs:62-78` |
| No consensus record type in DHT | `src/zero_dns.rs:58-70` `ZeroDnsType` |
| B′ indirect authority dependency | `src/bprime_bridge.rs:813-821` `guard_id_from_hop()`, call sites `src/daemon.rs:840,2560,2824,3355` |
| No admin/trust-anchor split (PG-5 unimplemented) | `src/dirauth/mod.rs:5-30` |
| Dev-consensus gating | `src/dev_consensus_service.rs:30` `#![cfg(feature = "dev-fixtures")]`; `src/main.rs:37-38`, `src/lib.rs:11-12` |
| Dead in-network fetch primitive | `src/consensus_fetch.rs:1-7` (own doc comment) |
| Health-monitor re-fetch | `src/daemon.rs:3566, 3759` |

---

## FINAL RESPONSE

```
AUTHORITATIVE CONSENSUS REQUIRED = YES

MINIMUM REQUIRED AUTHORITY FUNCTION =
A reachable k-of-n dual-signed (Ed25519+ML-DSA-65) ConsensusDocument source,
verifiable via the existing verify_consensus_raw, populating
live_consensus_tip() at least once per participating process (client and
each relay independently).

CLIENT DEPENDENCY =
Unconditional. Every V3 handshake attempt (per-hop and whole-circuit) reads
live_consensus_tip() and fails closed before contacting any hop if empty —
daemon.rs:4176-4191 / 4548-4556. Not bypassed by --directory=dht.

GUARD DEPENDENCY =
Same as MIX/EXIT (shared node_loop.rs receive loop). One-shot, non-fatal
fetch at startup; silently refuses every V3 Create cell (no response) if its
own consensus_tip is empty — node_loop.rs:1560-1566.

MIX DEPENDENCY =
Identical to Guard — same code path, no role differentiation in node_loop.rs.

EXIT DEPENDENCY =
Identical to Guard/Mix — same code path.

PATH SELECTION DEPENDENCY =
Relay identity, role (authoritative copy), revocation, epoch/version, and
diversity/network-attribution fields (ASN/provider/country, ADR 0010) are
authority-only. DHT supplies only self-claimed address/role/capability with
no third-party authentication.

DHT CAN REPLACE AUTHORITY = NO

CACHE CAN TOLERATE AUTHORITY OUTAGE = PARTIALLY
In-memory only (live_consensus_tip), no disk persistence exists anywhere in
the tree. Survives an outage only within the same process's lifetime and
only until the next re-fetch attempt; no expiry re-check runs on read, so a
held tip is trusted indefinitely once accepted — not a designed grace
window, an absence of a re-validation step.

DEV CONSENSUS = DEVELOPMENT ONLY
Double-gated (--features dev-fixtures compile-time + ZERO_DEV_DIRAUTH=1
runtime), confirmed absent from a production binary.

PG-5 CURRENT STATE =
Documented target (PAYMENTS_FINAL_ARCHITECTURE_DECISION.md, Option B:
administrative/trust-anchor function split) is NOT implemented in code.
src/dirauth/mod.rs is one undifferentiated module performing both functions
identically. Document itself: "Code-level compatibility is NOT verified."

B′ DEPENDENCY =
No direct import of dirauth/directory/ConsensusDocument. Real indirect
dependency: bprime_bridge.rs::guard_id_from_hop() returns None (fails
closed, no fabrication) for any hop not sourced from verified consensus,
so B′'s Guard-scoped credential derivation is unusable for DHT-only-
discovered Guards. Production requirement not determinable here (legal/
finance/governance question, out of this audit's scope).

AUTHORITY COMPONENTS:

dirauth/{consensus,vote,verify,trust,sr,intake,observation}.rs → A
dev_consensus_service.rs → C
consensus verification (verify_consensus_raw call sites) → A
authority client (DirectoryClient / directory.rs fetch) → A
bootstrap authority endpoints (dir_url / DEFAULT_DIRECTORY_URL) → A
relay advertisement publication (node_ads.rs / DHT NodeAd) → not an
  authority function; production-live for discovery, orthogonal to DirAuth
consensus cache (live_consensus_tip in-memory singleton) → A
  (a persisted cache, i.e. architecture-decision "Option B", does not exist)
authority-specific config (dirauth_roots.toml, ZERO_DEV_DIRAUTH) → A
consensus_fetch.rs (ADR 0008 in-network fetch) → D, but mid-flight per its
  own Accepted ADR, not legacy — recommend finishing, not deleting
testnet authority scripts / dev-consensus-service CLI → C

SAFE TO REMOVE NOW =
None. (consensus_fetch.rs is dead code but belongs to an Accepted,
unfinished ADR — see §16; not recommended for removal by this audit.)

REMOVE ONLY AFTER GOVERNANCE =
N/A — no component in this trace is a removal candidate; this audit found
the opposite (authority is load-bearing everywhere it was checked).

MUST RETAIN =
dirauth/* (all seven files), directory.rs's DirectoryClient/fetch_nodes/
load_trusted_authorities, the daemon.rs and node_loop.rs fail-closed gates,
dirauth_roots.toml convention, dev_consensus_service.rs (dev-only tooling,
not legacy).

FINAL VERDICT =
YES, AUTHORITY IS REQUIRED
```

**EXACT FILES / FUNCTIONS THAT PROVE THE VERDICT:**
`src/daemon.rs:4176-4191`, `4548-4556` (client fail-closed) ·
`src/node_loop.rs:1560-1566` (relay fail-closed, all three roles) ·
`src/dirauth/observation.rs:67` `live_consensus_tip()` ·
`src/directory.rs:436` `fetch_nodes()`, `:556` `nodelist_from_consensus()`,
`:169-186` `load_trusted_authorities()` ·
`src/dirauth/verify.rs::verify_consensus_raw` ·
`src/node_ads.rs:62-78` (`NodeAd`, proving DHT's self-signed-only ceiling) ·
`src/zero_dns.rs:58-70` (`ZeroDnsType`, proving no consensus record type
exists in DHT).

## Final status

**AUTHORITY REQUIRED — NO CODE CHANGED BY THIS AUDIT**

This document is a point-in-time snapshot. If the code referenced above
(especially `daemon.rs`'s consensus-hash gates, `node_loop.rs`'s receive
loop, or `src/dirauth/*`) changes materially in a later session, re-verify
before relying on this document's line numbers or conclusions — treat it
as the fast-start reference for "where to look again," not as a
permanently-frozen fact of the running code.
