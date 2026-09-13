# 0034 — Authenticated Relay Descriptor Publication (PG-5 Production Path)

**Date:** 2026-09-13
**Status:** Accepted
**Affects:** new Cargo feature `authority-live`; `src/dirauth/mod.rs` (module gating for `dev_admin_da`, `dev_pg5_service`, `dev_pg5_process`, `dev_trust_anchor`, `dev_measure`, `dev_pg5_config`); new module `src/dirauth/relay_admission.rs`; `dirauth::dev_pg5_process::AdminDaConfig` (two new fields); `dirauth::dev_pg5_service::{AdminDaSubmissionServer::start, handle_submit_conn, submit_descriptor_over_http}` (new admission parameter); `src/main.rs` (`admin-da`, `trust-anchor`, `submit-descriptor`, `admit-relay`, `revoke-relay` subcommands); `zero_features/GCP_AUTHORITY_NODE_INSTALLATION_RUNBOOK.md`; `start_zero.md`
**Spec sections:** none changed — no new wire field, no new signed artifact, no new canonicalization. Reuses `RelayDescriptor`/`RelayDescriptorContent` (§3.2), `intake::ingest_relay_descriptor` (unchanged), `POST /submit`'s existing JSON body shape (unchanged) verbatim.
**Does not affect:** `ConsensusDocument::chain_hash_bytes()`/`chain_hash_string()` (`dirauth/consensus.rs:192,210`), `ChainState` (`dev_pg5_process.rs:1407`), `reconstruct_from_url` (`dev_pg5_process.rs:492`), `verify_consensus_raw()` (`dirauth/verify.rs:59`) — none of these are touched by this ADR; `DevAdminDaState::submit_descriptor`'s existing freshness/rate-limit logic (unchanged, still the sole owner of those checks); `TrustedAuthoritySet`/`trust.rs` (unchanged); `RelayDescriptor::sign()`/`verify()` (unchanged); the `dev-fixtures`-only fixture-seed derivations (`dev_fixture(i)`, `fixture_seeds`, `dev_admin_da_seeds`, `ZERO_DEV_DIRAUTH`) — all remain reachable only under `dev-fixtures` (or `cfg(test)`), never under `authority-live` alone; the OPERATOR_ADMISSION ADR series (0029-0033, still Proposed, unimplemented) — this ADR does not depend on or preempt it.

---

## Problem

`consensus.relays[]`/`families[]`/`bandwidth_weights` are empty in the live network. Tracing every candidate channel a relay could use to reach DirAuth:

1. **PG-5 Admin-DA `POST /submit`** (`dev_pg5_service.rs`) — the only implementation that actually calls `intake::ingest_relay_descriptor`. Its entire module tree (`dev_admin_da.rs`, `dev_pg5_service.rs`, `dev_pg5_process.rs`, `dev_trust_anchor.rs`, `dev_measure.rs`, `dev_pg5_config.rs`) is declared behind `#[cfg(feature = "dev-fixtures")]` in `dirauth/mod.rs`, and the `zero node submit-descriptor` / `zero admin-da` / `zero trust-anchor` CLI subcommands in `main.rs` hard-error without that feature ("...never available in a production build"). Despite that label, `zero_features/GCP_AUTHORITY_NODE_INSTALLATION_RUNBOOK.md` documents the live authority stack running today built with exactly `--features dev-fixtures`, `submission_bind = "0.0.0.0:8091"` — i.e. the one working channel is live today, but only by crossing a boundary the codebase itself calls out as illegitimate for production.
2. **`DirectoryClient::register()`/`heartbeat()`** (`directory.rs`) — client-side calls exist; grep across `src/` finds no server-side route handler for either verb anywhere in the repository. Even setting that aside, `docs/migration/C3-3_C3-4_DESCRIPTOR_PUBLICATION_COMPLETION_REPORT.md` (a prior session's exhaustive investigation of this exact question) found register/heartbeat use a narrower, single-Ed25519-signed JSON schema against a per-port key file — not `NodeIdentity`, not dual-signed, not `RelayDescriptor`, not specified anywhere in `spec/` or an ADR. Extending it into the descriptor-publication channel would mean inventing a second, weaker relay-identity/signature system alongside the existing one — rejected outright, independent of admission concerns.
3. **NodeAd/DHT** (`node_ads.rs`, `dht.rs`) — real, working peer discovery, but `docs/migration/CRITICAL3_ARCHITECTURE_DECISIONS.md` (Decision 2) already establishes this is deliberately separate from DirAuth consensus: it has no authorization or governance basis, and collapsing it into the authoritative relay set would let anyone join the consensus-visible network merely by speaking the DHT protocol.

So exactly one wire-capable, spec-compliant, dual-signature-verified descriptor intake pipeline exists (`intake::ingest_relay_descriptor`, `dev_admin_da.rs`'s freshness/rate-limit wrapper, `dev_pg5_service.rs`'s HTTP transport) and it is both (a) gated behind a feature flag whose own doc comment says "must never be a default feature" and (b) missing any authorization layer beyond "the submitter signed its own claimed identity" — self-signed proof-of-possession, which is not Sybil resistance: nothing stops an attacker from generating an arbitrary number of `NodeIdentity`s and self-signing a descriptor for each one.

## Why the other three options are insufficient

| Option | Verdict |
|---|---|
| **B — extend `register()`/`heartbeat()`** | Rejected. Different, weaker signing model (single Ed25519, not dual); different identity store (per-port key file, not `NodeIdentity`); no spec/ADR coverage; no server implementation to extend in the first place — this is building two competing descriptor formats, not reusing one. |
| **D — NodeAd/DHT as the authoritative source** | Rejected. Architecturally separate from DirAuth by explicit prior decision (`CRITICAL3_ARCHITECTURE_DECISIONS.md` Decision 2); has no admission/governance basis at all — using it as the consensus source would be a strictly *larger* Sybil-resistance regression than today's self-signed `/submit`, not a fix. |
| **C — a new dedicated descriptor-publication API** | Rejected as unnecessary scope. The descriptor type, JCS canonicalization, dual-sign/verify, and verified intake (`descriptor.rs`, `intake.rs`) are already correct, already tested, and already reused by every existing caller. `dev_admin_da.rs`'s freshness/replay/rate-limit admission logic is *also* already correct — it just runs under the wrong feature gate and has no authorization step in front of it. Inventing a parallel API would duplicate all of this for no gain, and would itself need its own ADR-justified wire format under CLAUDE.md rule 1. |
| **A — extend the existing `/submit` mechanism (chosen)** | The descriptor schema, signing, canonicalization, and verified-intake code are production-quality today. The only real gaps are (1) the entire mechanism is compiled out of any non-`dev-fixtures` build, and (2) nothing authorizes *which* self-signed identities may submit at all. Both are additive, bounded changes with an exact precedent already in this codebase to model the fix on (`TrustedAuthoritySet`'s fail-closed roster pattern, `trust.rs`). |

**Decision: Option A, extended.** Un-gate the existing PG-5 Admin-DA/Trust-Anchor process stack from `dev-fixtures` into a new, narrower feature (`authority-live`) that carries none of the dev-only fixture-key conveniences, and add a fail-closed relay-admission (allowlist + bearer-token) layer in front of the existing, unmodified intake pipeline.

## Selected architecture

```
Guard/Mix1/Mix2/Exit (authority-live build)
  │  zero node submit-descriptor --admin-da <url> --token <admission-token>
  ▼
POST /submit  (AdminDaSubmissionServer, dev_pg5_service.rs — now authority-live-reachable)
  │  1. parse RelayDescriptor JSON body (unchanged)
  │  2. IF require_relay_admission: look up Authorization: Bearer <token> against
  │     RelayAdmissionRoster (NEW, relay_admission.rs) keyed by descriptor.fingerprint
  │     — constant-time hash compare, fail closed on any mismatch/missing/unreadable roster
  │  3. DevAdminDaState::submit_descriptor (UNCHANGED): rate-limit → intake::ingest_relay_descriptor
  │     (dual-signature verify, UNCHANGED) → freshness/replay check (UNCHANGED)
  ▼
DevAdminDaState.accepted[fingerprint] = RelayListing
  │  produce_vote() (UNCHANGED) → dual-signed ConsensusVote
  ▼
GET /vote  (Trust Anchor fetches, UNCHANGED)  →  aggregate() (UNCHANGED, ADR 0005)
  ▼
ConsensusDocument, dual/threshold-signed by Trust Anchors (UNCHANGED)
  ▼
GET /api/v1/consensus  (start_publication_server, UNCHANGED)
  ▼
DirectoryClient::verify_consensus_raw (UNCHANGED) — clients, Guards, Mixes, Exits
```

Every box marked UNCHANGED is exactly the code path `docs/migration/C3-3_C3-4_DESCRIPTOR_PUBLICATION_COMPLETION_REPORT.md` already found correct. This ADR only touches: the feature gate controlling whether that code compiles into a non-dev-fixtures build, and the new admission check placed between steps 1 and 3 above.

### 1. New Cargo feature: `authority-live`

```toml
# Enables the production-capable PG-5 authority stack (Admin DA + Trust
# Anchor processes, relay submit-descriptor client) WITHOUT dev-fixtures'
# fixture-seed key derivation, TrustedAuthoritySet::dev_fixture, or
# ZERO_DEV_DIRAUTH opt-in — those remain reachable only under
# `dev-fixtures` (or `cfg(test)`). Real key material only: DevKeyMaterial
# loaded from an operator-provided key file, TrustedAuthoritySet::load()
# from dirauth_roots.toml, RelayAdmissionRoster::load() from
# relay_admission.toml. Must never be combined with `dev-fixtures` in a
# deployed binary — dev-fixtures also compiles this same module tree plus
# every fixture/test-only shortcut on top of it.
authority-live = []
```

`dirauth/mod.rs`'s six `pub mod dev_*` declarations, and the matching inner `#![cfg(...)]` at the top of each of those six files, change from `#[cfg(feature = "dev-fixtures")]` to `#[cfg(any(feature = "dev-fixtures", feature = "authority-live"))]`. The `dev_` filename prefixes are **not** renamed by this ADR — see "Rejected alternatives" below for why that is deliberate, not an oversight.

Every item still gated `#[cfg(any(test, feature = "dev-fixtures"))]` specifically (fixture seeds, `dev_fixture()` constructors, `ZERO_DEV_DIRAUTH`) is **untouched** — `authority-live` alone does not unlock any of them. A build with `authority-live` and without `dev-fixtures` cannot construct a `TrustedAuthoritySet::dev_fixture()` or a fixture-seeded `DevAdminDaIdentity` outside `#[cfg(test)]`; it can only load real key material from disk. This is the load-bearing security property of this ADR's feature split.

`main.rs`'s `admin-da`, `trust-anchor`, and `submit-descriptor` CLI subcommands move from `#[cfg(feature = "dev-fixtures")]` to the same `any(...)` gate. `dev-consensus-service` (a local-file-based shortcut that publishes descriptors read directly from disk, bypassing intake/admission/voting entirely) is **not** changed — it was never part of the authenticated pipeline and stays `dev-fixtures`-only.

### 2. Relay admission — `src/dirauth/relay_admission.rs` (new)

```rust
pub struct RelayAdmissionEntry {
    pub fingerprint: String,      // same "b2:"+hex format as RelayDescriptor.fingerprint
    pub token_hash_hex: String,   // hex BLAKE2b-256 of the raw bearer token — never plaintext
    pub label: String,            // operator-assigned note (e.g. "guard-01, onboarded 2026-09-13")
    #[serde(default)]
    pub revoked: bool,
}

pub struct RelayAdmissionRoster { pub entries: Vec<RelayAdmissionEntry> }
```

Modeled directly on `TrustedAuthoritySet`'s existing fail-closed roster pattern (`trust.rs:84-118`): `load(path)` returns `Err` on a missing, empty, or unparseable file — **no silent fallback, no fixture, no fail-open default** for this roster (unlike `admission.rs`'s existing `AdmissionConfig`, which is fail-open by design for its own, different, NodeAd/DHT-registration use case — reusing that file's semantics here would violate this task's explicit "no anonymous descriptor submission by default" requirement, so a new type is used instead of extending `AdmissionConfig`). Tokens are stored hashed (BLAKE2b-256), not plaintext — a stronger bar than `admission.rs`'s plaintext tokens, appropriate since this roster gates entry into the authoritative consensus, not a local DHT convenience check. Comparison of the presented token's hash against the stored hash uses `subtle::ConstantTimeEq` (CLAUDE.md: "Constant-time comparison for keys, MACs, tags, cookies, and credentials").

`RelayAdmissionRoster::admit(fingerprint, label)` generates a fresh random 256-bit token (`OsRng`), stores only its hash, and returns the plaintext token exactly once, to the operator's terminal — the same one-time-reveal discipline `zero admin-da keygen` already uses for key material. `revoke(fingerprint)` sets `revoked = true` on that entry (roster entries are never deleted, matching `TrustedAuthority.revoked`'s existing filter-not-remove convention). Both are exposed as `zero relay-admission admit --roster <path> --fingerprint <fp> --label <label>` / `zero relay-admission revoke --roster <path> --fingerprint <fp>` CLI subcommands (gated `any(dev-fixtures, authority-live)`, since the roster only matters to that stack).

The roster is **re-read from disk on every submission** rather than cached in memory for the process lifetime — the file is small (tens of entries at most), submissions are already rate-limited to roughly one per relay per few minutes, and this makes a newly-admitted relay usable immediately without an Admin-DA process restart. A read failure (file missing, corrupt) when admission is required is treated as "roster unavailable" — the submission is rejected, never treated as "admission disabled."

### 3. Wiring into the existing submission server

`AdminDaConfig` (`dev_pg5_process.rs`) gains two new fields:

```rust
#[serde(default)]
pub require_relay_admission: bool,     // default false — see "Compatibility" below
#[serde(default)]
pub relay_admission_path: Option<PathBuf>,
```

`AdminDaSubmissionServer::start` gains `(require_relay_admission: bool, relay_admission_path: Option<PathBuf>)` parameters, threaded into `handle_submit_conn`. The handler now: parses the descriptor JSON body (unchanged) → if `require_relay_admission`, extracts `Authorization: Bearer <token>` from the already-buffered request head and calls `RelayAdmissionRoster::load(path).and_then(|r| r.check(&desc.fingerprint, token))`, responding `403` on any failure (unknown fingerprint, revoked, missing/wrong token, unreadable roster) **before** calling `DevAdminDaState::submit_descriptor` → otherwise proceeds exactly as today.

`submit_descriptor_over_http` gains an `Option<&str>` token parameter, sent as the same `Authorization: Bearer` header when present. All existing dev/test call sites (≈20, across `dev_pg5_process.rs`'s own test suite, `dev_pg5_service.rs`'s tests, and `tests/pg5_multiprocess_dev_test.rs`) pass `None` — unaffected, since their configs also leave `require_relay_admission` at its default `false`.

### 4. Fail-closed startup guard

`run_admin_da_process` now refuses to start if `submission_bind`'s host is not loopback (`127.0.0.1`, `::1`, or `localhost`) **and** `require_relay_admission` is `false` — returning a new `ProcessError::InsecureBinding` naming exactly why. This directly enforces the task's "do not default to 0.0.0.0 for an authenticated control-plane endpoint without a documented reason" requirement at the code level, not just in a runbook — the exact `submission_bind = "0.0.0.0:8091"` configuration the current live GCP deployment uses today will refuse to start under `authority-live` unless that deployment also turns on `require_relay_admission` and provisions a roster (see "Migration").

## Security model

- **Identity/proof-of-possession (unchanged):** dual ML-DSA-65 + Ed25519 signature over JCS(`RelayDescriptorContent`), verified by `RelayDescriptor::verify()` inside `intake::ingest_relay_descriptor`. Proves the submitter controls the private keys behind the fingerprint it claims. Never sufficient alone for admission — that was the exact gap this ADR closes.
- **Admission/Sybil resistance (new):** a relay's descriptor is only ingested if its fingerprint has a live, non-revoked entry in the operator-provisioned `RelayAdmissionRoster`, and the request carries the matching bearer token. An attacker can still generate unlimited `NodeIdentity`s and self-sign unlimited descriptors, but none of them are admitted without an operator first minting a token for that specific fingerprint — the operator decision is the actual Sybil-resistance boundary, same as any allowlist-gated onboarding process. This is deliberately the narrower "let a relay descriptor safely reach consensus" problem, not the larger KYC-linked operator-identity problem the still-Proposed ADR 0029-0033 series addresses; nothing here blocks that series from later replacing or supplementing this allowlist with `DelegationCertificate`-based admission, since both gate the same, unmodified intake call.
- **Freshness/replay (unchanged):** `DevAdminDaState::submit_descriptor`'s existing strict-monotonic `published` timestamp check per fingerprint, unaffected by this ADR — it runs after the new admission check.
- **Rate limiting (unchanged):** existing per-fingerprint cooldown and global window ceiling in `submit_descriptor`, unaffected.
- **Transport:** plain HTTP, as today — the bearer token is therefore only safe in combination with either a loopback bind (the fail-closed default) or an operator-provided TLS-terminating reverse proxy in front of a non-loopback bind (documented in "Operational rollout"; this ADR does not implement TLS itself — see "Rejected alternatives").
- **Token storage:** hashed at rest (`relay_admission.toml` never contains plaintext tokens); compared in constant time.
- **Credential compromise / post-acceptance revocation (UPDATED — see "Addendum: active-set reconciration" below):** `revoke(fingerprint)` immediately removes a compromised relay's ability to submit further descriptors (checked on every future request, since the roster is read fresh). Originally, this section claimed that revocation "does not retroactively invalidate an already-accepted, already-voted-in descriptor" and deferred that to "the existing `revocations[]` mechanism," implying that mechanism already handled it. **That was inaccurate and has been corrected**: nothing populated `ConsensusDocument.revocations[]` from `RelayAdmissionRoster` — `DevAdminDaState::produce_vote` always emitted `revocations: Vec::new()`, so a relay revoked after its descriptor was accepted kept flowing into every subsequent vote and published consensus, unbounded, with no code path that ever stopped it. This was found live: a placeholder/test relay, already revoked in the roster, remained in the real published consensus. See the addendum for the fix.

## Compatibility

`require_relay_admission` defaults to `false` and `relay_admission_path` to `None`, so every existing `AdminDaConfig` (TOML files, and the ~20 in-process test configs across `dev_pg5_process.rs`/`dev_pg5_service.rs`/`pg5_multiprocess_dev_test.rs`, all of which bind loopback) is accepted unchanged and behaves exactly as before — the fail-closed startup guard only fires for a **non-loopback** bind with admission still off, which no existing test does. This is what lets `cargo test --lib --features dev-fixtures` keep passing without modification while the new secure-by-default posture applies to any *new*, non-loopback deployment.

## Failure behavior

| Condition | Result |
|---|---|
| No `Authorization` header, admission required | `403`, submission not ingested |
| Token present, fingerprint not in roster | `403` |
| Token present, fingerprint present but `revoked: true` | `403` |
| Token present, fingerprint present, hash mismatch | `403` |
| Roster file missing/corrupt, admission required | `403` (fail closed — "unavailable" is treated as "denied", never "open") |
| `submission_bind` non-loopback, `require_relay_admission = false` | Process refuses to start (`ProcessError::InsecureBinding`) |
| Admission disabled (`require_relay_admission = false`, loopback bind) | Behaves exactly as before this ADR |

## Testing strategy

1. Unit tests, `relay_admission.rs`: load/save round-trip; fail-closed on missing/empty/corrupt file; admit generates a usable token; revoke blocks a previously-valid token; wrong token rejected; unknown fingerprint rejected; token bound to its own fingerprint (a valid token for fingerprint A does not admit a descriptor claiming fingerprint B).
2. Integration tests, new `tests/authority_live_relay_admission_test.rs` (`#![cfg(feature = "authority-live")]`, real `AdminDaSubmissionServer` over real TCP): submission accepted with correct token; rejected with no token; rejected with wrong token; rejected for a revoked entry; unaffected (existing behavior) when admission is left disabled; `run_admin_da_process` refuses a non-loopback bind with admission disabled and succeeds with it enabled.
3. **Contract test** (task requirement): a descriptor built by the actual node-side `relay_publish::build_self_descriptor` is submitted over real HTTP to a real `run_admin_da_process`-started Admin DA (under `authority-live`, no `dev-fixtures`-only fixture shortcuts other than `cfg(test)`-scoped key generation), flows through `produce_vote` → `aggregate` → Trust-Anchor signing, and the resulting `ConsensusDocument` is verified by the actual, unmodified `verify::verify_consensus_raw` — proving neither half of the contract is mocked.
4. **Multi-round test:** three consecutive periods, each with `prev_hash` chained from the previous round's real `chain_hash_string()`, each containing a populated, admission-gated relay set, each independently verified by `verify_consensus_raw`.
5. **Revocation reconciliation** (addendum below): submit → accept → revoke → next vote excludes the relay; two-relay case where only the unrevoked one remains; revoked relay cannot submit a newer descriptor; unreadable roster at vote time excludes every relay (fail closed); accepted-descriptor durable history is unaffected by revocation; the exclusion survives an Admin DA process restart. All in `tests/authority_live_relay_admission_test.rs`, all via the real `run_admin_da_process`/`run_trust_anchor_round` pipeline — no direct calls into `DevAdminDaState`/`RelayAdmissionRoster` internals.

## Addendum: active-set reconciliation (closes the post-acceptance revocation gap)

**Found live, after initial rollout**: this ADR's admission check ran only at submission time. Once a descriptor was accepted, it lived in `DevAdminDaState.accepted` — an in-memory map, `HashMap<fingerprint, (RelayListing, published)>` — and `produce_vote` read straight from it with no re-check against the roster. A relay revoked after acceptance had no code path that ever removed it from that map or excluded it from a vote, so it kept being voted on, aggregated, Trust-Anchor-signed, and published — forever, unless someone hand-edited the Admin DA's durable state file. This was confirmed live: a placeholder/test relay, already `revoked: true` in `relay_admission.toml`, remained present in the real published consensus.

**Chosen fix — filter at the publication boundary, never mutate accepted history:**

- `RelayAdmissionRoster` gains `is_active(fingerprint) -> bool` — the token-independent counterpart to `check`: true iff an entry exists and is not revoked. (Reconciliation isn't a submission; there is no bearer token to present.)
- `DevAdminDaState::produce_vote` gains a new parameter, `active_fingerprints: Option<&HashSet<String>>`. `None` (every call site that predates this addendum) preserves prior behavior exactly — no restriction. `Some(set)` includes only accepted listings whose fingerprint is in `set`; this module still has **zero** dependency on `relay_admission.rs` or its types — it only ever receives a plain fingerprint set from its caller.
- The caller — `dev_pg5_process.rs`'s `/vote`-serving connection handler, i.e. the exact HTTP endpoint every `run_trust_anchor_round` fetches an Admin DA's vote from — resolves that set fresh from disk on every request (`resolve_active_fingerprints`, same "never cache the roster" reasoning `check` already used at submission time). The same function also now gates `probe_and_record`, so a revoked relay's endpoint is not even network-probed.
- **Fail-closed on an unreadable roster**: if admission is enforced for this Admin DA but the roster fails to load (missing, empty, corrupt) at reconciliation time, the active set is `Some(∅)` — every relay is excluded from that round — never a fallback to "include everyone." This is a different, and deliberately more conservative, in-memory representation for the *same* fail-closed choice `RelayAdmissionRoster::load` already makes for the submission path.

**What is, and is not, touched:**

- `DevAdminDaState.accepted` (durable, restart-persisted history) is **never mutated, filtered, or deleted** by this addendum. A resubmission is never required to bring an un-revoked relay back — un-revoking (there is currently no `un-revoke` CLI, only `admit`, which also serves that purpose by re-adding a non-revoked entry) makes it eligible again on the very next vote, no relay-side action needed.
- `ConsensusDocument.revocations[]` (the wire-spec'd, client-consumed announcement array — see `directory.rs`'s derivation of `RemoteNode::revoked`) is **not populated by this addendum**. A revoked relay simply stops appearing in `relays[]`; it is not positively announced as revoked on the wire. Populating `revocations[]` from `RelayAdmissionRoster` (so existing clients that already cached/pinned the relay, e.g. as a Guard, get an explicit signal rather than silent absence) remains a real, separate gap — genuinely out of this addendum's scope, called out here accurately instead of the prior text's incorrect implication that some mechanism already covered it.
- Descriptor signature verification, ML-DSA-65/Ed25519 checks, the freshness/replay rule, rate limiting, trust-anchor re-derivation/signing, and `prev_hash` chain enforcement are **all unchanged** — the addendum only ever removes an already-accepted listing from the transient, per-request set `produce_vote` reads from; it runs entirely before and outside all of that machinery.

## Rejected alternatives

| Alternative | Why not |
|---|---|
| Rename `dev_admin_da.rs`/`dev_pg5_*.rs` off their `dev_` prefixes | These modules already contain, and always contained, real production-quality logic (their own doc comments distinguish "DEV_TEST_ONLY" *numeric defaults/fixture keys* from the surrounding *mechanism*, which was already claimed correct). Renaming ~8,000 lines of heavily cross-referenced, heavily tested code purely for a naming cosmetic is a large, unreviewable diff for zero behavioral gain, and risks exactly the kind of accidental breakage this task's "preserve existing verification" instruction warns against. The feature-gate rename (`dev-fixtures` → `authority-live` as the thing that unlocks these modules in a given build) is what actually matters for the security boundary; the filenames do not appear on the wire or in any security decision. |
| Reuse `admission.rs`'s `AdmissionConfig` directly for relay admission | Wrong default posture (fail-open, `enabled: false` by default) and wrong storage (plaintext tokens) for a control gating consensus admission rather than local DHT registration; ADR 0029 independently reached the same conclusion about reusing it for the (larger) operator-identity problem. |
| Wait for ADR 0029-0033 (KYC-linked `OperatorID`/`DelegationCertificate`) instead | That series remains Proposed, unimplemented, and answers a different, larger question (human-identity-linked Sybil resistance with KYC, N-node caps, probation). Blocking the empty-consensus fix on it would leave production without any relay set for however long that separate governance process takes. This ADR's allowlist is intentionally a strict subset of what that series will eventually gate — adopting it later does not require reverting this ADR. |
| Terminate TLS inside the Rust process | No existing code in this repository does TLS termination for any control-plane HTTP server; every existing dev/prod HTTP surface (`/submit`, `/vote`, `/api/v1/consensus`) is plain HTTP and relies on either loopback-only binding or an external reverse proxy. Introducing in-process TLS here would be new, unreviewed scope disproportionate to closing the admission gap; the fail-closed loopback-or-admission-required guard plus a documented reverse-proxy pattern (see rollout) covers the actual requirement ("do not expose an unauthenticated endpoint to the Internet") without it. |
| Make `require_relay_admission` default to `true` unconditionally | Would break every one of the ~20 existing loopback-bound test/dev configs that predate this ADR, forcing an unrelated mass test-file edit. The fail-closed *startup* guard (non-loopback bind requires admission) achieves the actual security goal — no non-loopback deployment can ever run without admission — without disturbing loopback-only dev/test usage. |

## Operational rollout

See "Rollout strategy" in `start_zero.md`'s new PG-5 production section for the full staged procedure (build with `authority-live`, generate real keys, provision `dirauth_roots.toml` and `relay_admission.toml`, admit one relay, verify consensus, admit the rest). Rollback at each stage is: stop the new process, restart the previous `dev-fixtures` binary against its existing `state_dir`/`dirauth_roots.toml` (durable admin/vote state format is unchanged by this ADR, so no data migration is required either direction).

## Related ADRs

- **ADR 0003** (JCS canonicalization) — reused unmodified for every signed artifact this ADR touches.
- **ADR 0004** (descriptor signature key_id) — `RelayDescriptor` shape unmodified.
- **ADR 0005** (consensus aggregation determinism) — `aggregate()` unmodified, still the sole source of `k = floor(n/2)+1`.
- **ADR 0029-0033** (operator identity / delegation certificate / N-node cap, all Proposed) — complementary, not superseded or blocked by this ADR; see "Rejected alternatives" above.
