# Zero Protocol V3 — Authoritative Node / PG-5 Installation and Operations Guide

> **Target audience:** a new Zero operator who needs to understand what an
> authoritative node is, why V3 needs it, what exists today vs. what is
> still governance-gated, and how to run the DEV/TEST authority harness
> that exists in this repository right now.
>
> **Grounding:** every command, path, port, field, and behavior below was
> checked against the source in this repository at the time of writing.
> Where something is not implemented, or is implemented only for
> development/testing, this document says so explicitly using one of five
> labels: **IMPLEMENTED**, **DEV_TEST_ONLY**, **PRODUCTION_READY**,
> **GOVERNANCE_GATED**, **NOT_IMPLEMENTED**. Nothing below is
> hypothetical. If a mechanism doesn't exist, this document says it
> doesn't exist rather than inventing one.
>
> **Companion documents (read-only, cited but not duplicated here):**
> `docs/migration/V3_AUTHORITATIVE_NODE_DIRAUTH_DEPENDENCY_AUDIT.md` (the
> full code trace this guide's Part 1/9–11 summarize), `document/V3_MASTER.md`
> (PG-5 governance-decision-package — the source of truth for what is
> OPEN vs. DECIDED), `document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md`
> §2 (the frozen consensus schema and production DirAuth parameters).

---

## Table of Contents

- [Part 1 — Executive Summary](#part-1--executive-summary)
- [Part 2 — Architecture](#part-2--architecture)
- [Part 3 — Administrative DA](#part-3--administrative-da)
- [Part 4 — Trust Anchor](#part-4--trust-anchor)
- [Part 5 — Key Management](#part-5--key-management)
- [Part 6 — Authority Count / Thresholds](#part-6--authority-count--thresholds)
- [Part 7 — How a Relay Joins](#part-7--how-a-relay-joins)
- [Part 8 — How Consensus Is Created](#part-8--how-consensus-is-created)
- [Part 9 — How Clients Connect](#part-9--how-clients-connect)
- [Part 10 — How Guard / Mix / Exit Connect](#part-10--how-guard--mix--exit-connect)
- [Part 11 — DHT](#part-11--dht)
- [Part 12 — B′ Payments Relationship](#part-12--b-payments-relationship)
- [Part 13 — Development Installation](#part-13--development-installation)
- [Part 14 — Gradual Authority Growth](#part-14--gradual-authority-growth)
- [Part 15 — Failure / Recovery](#part-15--failure--recovery)
- [Part 16 — Health Checks](#part-16--health-checks)
- [Part 17 — Logging / Observability](#part-17--logging--observability)
- [Part 18 — Security Model](#part-18--security-model)
- [Part 19 — Current Limitations](#part-19--current-limitations)
- [Part 20 — Production Requirements](#part-20--production-requirements)
- [Part 21 — Production Installation](#part-21--production-installation)
- [Part 22 — Test Procedure](#part-22--test-procedure)
- [Part 23 — Troubleshooting](#part-23--troubleshooting)
- [Part 24 — Complete Data Flow](#part-24--complete-data-flow)
- [Part 25 — Operator Checklist](#part-25--operator-checklist)
- [Part 26 — Documentation Accuracy Legend](#part-26--documentation-accuracy-legend)

---

## Part 1 — Executive Summary

### What is an authoritative node?

An authoritative node — called a **DirAuth** (Directory Authority) in this
codebase — is a service that decides, and cryptographically attests to,
**which relays exist on the Zero network right now, what role each one
plays, and whether the network is allowed to trust them.** It does this by
publishing a **signed consensus document**: a JSON document listing every
admitted relay, dual-signed (ML-DSA-65 **and** Ed25519) by a threshold of
independent authorities, valid for a fixed window of time.

`IMPLEMENTED` — `src/dirauth/{consensus,vote,verify,trust,sr,intake,observation}.rs`.

### What does it do?

1. **Admits relays** — a relay submits a signed descriptor; the authority
   verifies the relay's own signature before considering it at all
   (`src/dirauth/intake.rs::ingest_relay_descriptor`).
2. **Votes** — each authority independently builds a `ConsensusVote` from
   what it has admitted.
3. **Aggregates** — votes from a threshold (`k`) of authorities are
   deterministically combined into one `ConsensusDocument`
   (`src/dirauth/consensus.rs::aggregate`).
4. **Signs** — the resulting document is dual-signed by `k` authorities.
5. **Publishes** — clients and relays fetch this document over HTTP and
   verify it themselves before trusting anything in it.

### Why can't DHT replace it?

Zero Protocol also has a DHT (`src/dht.rs`, `src/zero_dns.rs`) for
**discovery** — relays can self-publish a `NodeAd` record advertising
their own address/role/capability. But a `NodeAd` is **self-signed only**
— nothing independently attests that the claim is true. The DHT's record
schema (`ZeroDnsType`: `A`/`Aaaa`/`Cname`/`Txt`/`Mx`/`Srv`/`NodeAd`/`HiddenService`)
has **no consensus-document record type at all** — it structurally cannot
carry a threshold-signed, period-chained, revocation-aware artifact.
A malicious relay can self-publish a `NodeAd` claiming any role or
capability, and nothing in the DHT path checks it against a third party.

`IMPLEMENTED` (as a discovery-only mechanism) — full trace in
`docs/migration/V3_AUTHORITATIVE_NODE_DIRAUTH_DEPENDENCY_AUDIT.md` §9.

### Why does V3 need verified consensus?

Every V3 circuit-build call site — the client (`src/daemon.rs`) and every
relay role alike (`src/node_loop.rs`, one shared receive loop for
Guard/Mix/Exit) — reads a process-wide `live_consensus_tip()` value and
**fails closed, unconditionally, before contacting any hop**, if it is
empty. This gate does not distinguish HTTP-fetched consensus from
DHT-discovered relays: even a `--directory=dht` deployment still needs at
least one successful DirAuth fetch to have happened, or it produces zero
V3 circuits, permanently. The V3 handshake transcript is cryptographically
bound to this consensus hash — there is no path that skips it.

`IMPLEMENTED` — `src/daemon.rs:4176-4191`/`4548-4556` (client),
`src/node_loop.rs:1560-1566` (relay, all three roles).

### DHT = discovery. Authoritative consensus = trust / network state.

| | DHT | Authoritative consensus |
|---|---|---|
| Answers | "where is this relay?" | "is this relay real, admitted, and what may it do?" |
| Authenticates | Only the claimant's own signature over its own claim | k-of-n independent third-party attestation |
| Has admission | No | Yes (`intake::ingest_relay_descriptor`) |
| Has revocation | No | Yes (`doc.revocations`) |
| Has epoch/version control | No | Yes (`period`, `protocol_versions`, `min_client_version`) |
| Has diversity data (ASN/provider/country) | No | Yes (`network_attribution`, ADR 0010, DirAuth-measured only) |

---

## Part 2 — Architecture

The diagram in the task prompt describes the intended target shape. The
**current repository implementation** matches it structurally but with
one important caveat: the admin/trust-anchor split shown below exists
today **only as a DEV_TEST_ONLY harness** (`src/dirauth/dev_admin_da.rs`,
`dev_trust_anchor.rs`, `dev_pg5_service.rs`, `dev_pg5_config.rs`, added
this development cycle). Production DirAuth, per the frozen architecture
(§2.2), is a single combined role — the split is a governance target
(PG-5), not yet a production architecture.

```
                    ┌─────────────────────┐
                    │ Administrative DAs  │  DEV_TEST_ONLY split
                    │ (dev_admin_da.rs)   │  (production DirAuth is
Relay descriptors ─→│ admission           │   one combined role —
                    │ freshness/replay    │   see Part 3)
                    │ rate limiting       │
                    │ vote production     │
                    └──────────┬──────────┘
                               │
                         ConsensusVote            IMPLEMENTED (reused
                               │                   unchanged, both paths)
                            aggregate()
                               │
                    unsigned ConsensusDocument
                               │
                               ▼
                    ┌─────────────────────┐
                    │   Trust Anchors     │  DEV_TEST_ONLY split
                    │ (dev_trust_anchor.rs)│ (production trust-anchor
                    │ independent verify  │  independence is
                    │ re-derive + compare │  GOVERNANCE_GATED)
                    │ sign                │
                    └──────────┬──────────┘
                               │
                        signed consensus
                               │
                ┌──────────────┼──────────────┐
                ▼              ▼              ▼
             Client      Guard/Mix/Exit   (same DirectoryClient
       (directory.rs)     (node_loop.rs)   fetch path for all)
```

`IMPLEMENTED` (production, single-role DirAuth): `src/dirauth/{consensus,vote,verify,trust,sr,intake,observation}.rs`.
`DEV_TEST_ONLY` (the admin/trust-anchor split shown above): `src/dirauth/{dev_admin_da,dev_trust_anchor,dev_pg5_service,dev_pg5_config}.rs`, all gated `#![cfg(feature = "dev-fixtures")]`.

---

## Part 3 — Administrative DA

### Identity, key types

`DevAdminDaIdentity::dev_fixture(i)` (`src/dirauth/dev_admin_da.rs`) — a
dual keypair, ML-DSA-65 + Ed25519, the same primitive used everywhere
else in this codebase (`crate::crypto::dual_sign`). Key material is
derived deterministically from a domain-separated BLAKE2b seed
(label `zero-pg5-dev-admin-da-v1`) plus the 1-based fixture index `i` —
**never production key material**, and never persisted to disk. `key_id`
format: `"admin-da-0{i}"`.

`DEV_TEST_ONLY`.

### Descriptor intake, verification, freshness, replay, rate limiting

`DevAdminDaState::submit_descriptor(desc: &RelayDescriptor, now_unix: u64)`:

1. Global rate limit checked first (`DEV_TEST_ONLY_GLOBAL_MAX_PER_WINDOW = 100`
   submissions per `DEV_TEST_ONLY_GLOBAL_WINDOW_SECS = 60`).
2. Per-fingerprint rate limit (`DEV_TEST_ONLY_PER_FINGERPRINT_MIN_INTERVAL_SECS = 5`).
3. Signature verification via the existing, unmodified
   `crate::dirauth::intake::ingest_relay_descriptor` — rejects any
   descriptor whose own dual signature doesn't verify.
4. Freshness: `published` must be strictly newer (parsed via
   `crate::dirauth::verify::parse_rfc3339_z`) than the last accepted
   descriptor for that fingerprint, or it is rejected as `NotFresher`.

Rejection reasons are a typed enum, `SubmissionRejection`:
`InvalidSignature`, `NotFresher{fingerprint}`, `RateLimited{fingerprint}`,
`GlobalRateLimited`, `MalformedPublished`.

`DEV_TEST_ONLY` — all four numeric limits are explicitly named
`DEV_TEST_ONLY_*` and are not production decisions.

### Vote production, ADMIN_K, aggregation

`DevAdminDaState::produce_vote(period, protocol_versions, min_client_version, randomness)`
builds and dual-signs a `ConsensusVote` from currently-accepted listings.
`ADMIN_K` (the aggregation threshold) is `AggregateContext.k`, derived via
`crate::dirauth::dev_pg5_config::derive_threshold(n) = n/2 + 1` — ADR
0005's existing formula, reused unchanged (see Part 6).

`IMPLEMENTED` (`aggregate()` itself, reused unchanged from production
code) driving a `DEV_TEST_ONLY` vote-producing wrapper.

### State, inputs, outputs

- **State**: `DevAdminDaState` is in-memory only (`HashMap`s of accepted
  listings + rate-limit bookkeeping). **No disk persistence.**
- **Inputs**: `RelayDescriptor` (existing, already-specified §3.2 shape).
- **Outputs**: a signed `ConsensusVote` (existing, already-specified
  shape) — the admin-DA layer never produces or signs a
  `ConsensusDocument` itself; that is the trust anchor's exclusive
  responsibility (Part 4).

### Explicitly not implemented

| Capability | Status |
|---|---|
| Real capacity measurement (`measured_mbps`) | `NOT_IMPLEMENTED` — no probing code exists; a real admin DA would need to independently measure a relay's advertised bandwidth. This harness never fabricates a measured value; it simply carries through whatever the vote-producer supplies. |
| Real probing (reachability/liveness checks) | `NOT_IMPLEMENTED` |
| Slashing | `NOT_IMPLEMENTED` — no economic-penalty mechanism exists anywhere in `dirauth/` |
| Guard-set construction (bandwidth-weighted guard selection, ADR 0005/0013-adjacent) | `NOT_IMPLEMENTED` in the admin-DA layer — path-selection weighting exists client-side (`directory.rs::select_path`), not as an authority-side function |
| Self-service web onboarding portal (request → Developer review → Admin-issued access code → guided install → admission), replacing the current fingerprint-exchanged-out-of-band → `relay-admission admit` → `submit-descriptor --token` sequence | `NOT_IMPLEMENTED` — proposed only, `document/decisions/0041-node-onboarding-portal.md` (Status: Proposed). Would sit in front of, not replace, the `RelayAdmissionRoster` mechanism described above; ADR 0041 explicitly leaves two design decisions open (a new bootstrap secret vs. redesigning this section's token, and how a not-yet-generated fingerprint gets bound to an admission grant) |

---

## Part 4 — Trust Anchor

### Purpose, identity, key separation

The trust anchor's sole responsibility: **independently re-derive and
byte-compare a candidate consensus before ever signing it** — this is the
one security property the whole admin/trust-anchor split exists to
provide (an admin DA that also signed would be both the administrator and
the notary of its own work).

`DevTrustAnchorIdentity::dev_fixture(i)` (`src/dirauth/dev_trust_anchor.rs`)
uses a **separately domain-separated** BLAKE2b derivation
(label `zero-pg5-dev-trust-anchor-v1`, distinct from the admin-DA label)
— proven distinct by test (`test_key_isolation_across_pools_same_index`,
`src/dirauth/dev_pg5_service.rs`), not merely asserted in a comment.
`key_id` format: `"trust-anchor-0{i}"`.

`DEV_TEST_ONLY`.

### Trust-anchor inputs

`RawCandidate { unsigned_document: ConsensusDocument, vote_set: Vec<ConsensusVote> }`
— the trust anchor never trusts the unsigned document alone; it also
receives the **original admin vote set** the candidate claims to have
been built from.

### The exact current validation sequence (`validate_candidate`)

| # | Step | Status |
|---|---|---|
| 1 | Parse — `RawCandidate` is already a parsed `ConsensusDocument`, so Rust's type system provides this for free | `IMPLEMENTED` |
| 2 | Canonicalize — `doc.canonical_bytes()` (RFC 8785 JCS) | `IMPLEMENTED` |
| 3 | Structural validation — implicit in (2)'s successful canonicalization | `IMPLEMENTED` |
| 4 | Verify every admin vote signature | `IMPLEMENTED` — `v.verify(ml_pk, ed_pk)` per vote |
| 5 | Validate admin roster — `admin_roster.get(&v.voter)`, unknown voter rejected before signature check even runs | `IMPLEMENTED` |
| 6 | Validate ADMIN_K — built **only** from the trust anchor's own `TrustAnchorHeldState.admin_k`, never read from the candidate or caller | `IMPLEMENTED` — this is what makes "cannot reduce ADMIN_K" structurally true, proven by `test_38_trust_anchor_cannot_reduce_admin_k` |
| 7 | Re-run `aggregate()` on the **original vote set** | `IMPLEMENTED` |
| 8 | Byte-for-byte JCS comparison of re-derived vs. candidate | `IMPLEMENTED` — **THE load-bearing check**; mismatch → `ValidationError::AggregationMismatch`, refuse to sign |
| 9 | Verify period | `IMPLEMENTED`, but **subsumed by step 8** — `aggregate()` stamps `period` deterministically from `ctx.period`, so step 8's byte-compare already proves it |
| 10 | Verify prev_hash | `IMPLEMENTED` as an explicit structural assertion (`rederived.prev_hash != held.prev_hash`), in addition to being subsumed by step 8 |
| 11 | Verify validity window | `IMPLEMENTED` — the **one check step 8 cannot provide**, since `valid_from`/`valid_until` are pure functions of `held.period`, not of real wall-clock time; checked against `now_unix` ± `MAX_CLOCK_SKEW_SECS` |
| 12 | Verify protocol version | Subsumed by step 8 (deterministic output of `aggregate()`) |
| 13 | Verify parameter bounds | Subsumed by step 8 |
| 14 | Verify revocation consistency | Subsumed by step 8 — `aggregate()` folds `ctx.previous_revocations` into the union (see Part 6/consensus.rs change below) |
| 15 | Verify randomness commit/reveal | Subsumed by step 8 — `aggregate()` calls `aggregate_shared_random()` internally |
| 16 | Recompute shared_random | Subsumed by step 8 |
| 17 | Compare shared_random | Subsumed by step 8 |
| 18 | Schema/canonicalization | Already proven by step 8's own successful JCS round-trip |
| 19 | Trust-anchor policy | `IMPLEMENTED` as an extension point: `validate_candidate` takes a `policy: impl Fn(&ConsensusDocument) -> Result<(), String>` closure. The dev harness's own policy is always-accept — a real independent trust-anchor operator's internal rules are not this codebase's to define. |
| 20 | Construct `ValidatedConsensusBody` | `IMPLEMENTED` — the **only** place this type is ever constructed |
| 21 | Only `ValidatedConsensusBody` may reach `sign()` | `IMPLEMENTED` — enforced by the type system: `ValidatedConsensusBody` is a newtype with a **private** tuple field; `sign()`'s signature accepts only this type, never a bare `ConsensusDocument` |

Steps 9, 12–18 are marked "subsumed" deliberately: re-running the pure
function `aggregate()` and byte-comparing the result already proves every
one of those fields matches what this trust anchor's own held state would
independently produce. Re-checking them field-by-field would be redundant
with, not additional security beyond, step 8.

### Signing, publication

`sign(body: ValidatedConsensusBody, signers: &[&DevTrustAnchorIdentity]) -> Result<ConsensusDocument, String>`
dual-signs with `TRUST_K` real trust-anchor identities, reusing
`crate::crypto::dual_sign` unchanged. Publication is a separate HTTP layer
(Part 8/13).

`DEV_TEST_ONLY` (the wrapper + the whole admin/trust-anchor split);
`IMPLEMENTED` (`aggregate()`, `dual_sign`/`dual_verify`, JCS
canonicalization — every cryptographic primitive reused unchanged, no new
primitive introduced anywhere in this harness).

---

## Part 5 — Key Management

### Administrative DA keys

- **Algorithm**: ML-DSA-65 + Ed25519 (dual).
- **Generation**: `dev_admin_da_seeds(i)` — deterministic BLAKE2b derivation from a fixed, public domain label + index.
- **Location**: nowhere on disk — computed in-memory, per process, per call.
- **Configuration**: none — the index `i` (1..=5) is the only input.
- **Separation from trust-anchor keys**: proven by test (`test_key_isolation_across_pools_same_index`).
- **Rotation**: `NOT_IMPLEMENTED`.
- **Revocation**: `TrustedAuthority.revoked: bool` — the existing field, reused; setting it `true` on a roster entry removes it from `TrustedAuthoritySet::get()`'s results. No revocation *workflow* (who flips the flag, under what process) exists.

`DEV_TEST_ONLY` in full.

### Trust-anchor keys

Same shape as above, distinct domain label (`zero-pg5-dev-trust-anchor-v1`),
`DEV_TEST_ONLY` in full.

### Relay identity keys

- **Algorithm**: ML-DSA-65 + Ed25519 (dual signing), X25519 (transport), ML-KEM-768 (post-quantum KEM, C3-2).
- **Generation**: `zero node install --type <guard|mix|exit> --bind <addr>` → `node_install::install_node` → `generate_identity`.
- **Location**: `~/.zero_protocol/node.toml` (`node_install::NODE_TOML_PATH`).
- **Protection at rest**: `key_protect` module wraps secrets when `ZERO_KEY_PASSPHRASE` is set; **without it, secrets are written in plaintext** (the installer prints an explicit warning: `"no key protection available (set ZERO_KEY_PASSPHRASE); writing node.toml secrets in plaintext"`).
- **Rotation**: `NOT_IMPLEMENTED` beyond re-running install (which generates a new keypair).

`IMPLEMENTED` — production-live, this is the real relay identity used by real Guard/Mix/Exit nodes.

### DirAuth root/production keys

`PRODUCTION KEY CUSTODY = NOT IMPLEMENTED`. The architecture document
(§2.2) specifies "Root key type: SLH-DSA-128s (offline, hash-based,
conservative) + Ed25519" as the target — **no SLH-DSA implementation
exists anywhere in this repository** (verified: no `slh_dsa`/`SLH-DSA`
symbol anywhere in `src/`). Trust roots are read from
`~/.zero_protocol/dirauth_roots.toml` via `TrustedAuthoritySet::load()`
(`src/dirauth/trust.rs`) — **fails closed** (panics with "DirAuth trust
roots required") if that file is absent, unless built `--features
dev-fixtures` **and** `ZERO_DEV_DIRAUTH=1` is set, in which case it falls
back to `TrustedAuthoritySet::dev_fixture()` (public, fixed, dev-only
seeds — never production key material). **There is no tooling in this
repository that writes a production `dirauth_roots.toml`** — an operator
would have to hand-author it (it is a plain `Serialize`/`Deserialize`
struct, `{ authorities: Vec<TrustedAuthority>, k: usize }`, TOML-encoded).

`GOVERNANCE_GATED` / `NOT_IMPLEMENTED` — do not deploy a
production `dirauth_roots.toml` without a real key-custody process, which
does not exist in this repository.

---

## Part 6 — Authority Count / Thresholds

`src/dirauth/dev_pg5_config.rs` implements the **DEV/TEST authority
scaling model**:

```
DEV_TEST_ONLY_INITIAL_AUTHORITY_COUNT = 1
DEV_TEST_ONLY_MAX_AUTHORITY_COUNT     = 5
derive_threshold(n) = n / 2 + 1        // ADR 0005's formula, reused unchanged
```

| n | k | BFT status |
|---|---|---|
| 1 | 1 | `DEV_TEST_ONLY` — **not** production-safe; a single compromised or offline authority is a full compromise |
| 2 | 2 | `DEV_TEST_ONLY` — **not** production-safe; a single offline authority halts the pool |
| 3 | 2 | first n with any real fault tolerance |
| 4 | 3 | |
| 5 | 3 | **this program's MAXIMUM testnet population** — not a production default |

`AuthorityPoolConfig::is_below_bft_safe_minimum()` returns `true` for
`n < 3`, checked directly by test (`test_n1_production_guardrail`,
`test_n2_production_guardrail`).

**`ADMIN_DA_COUNT` and `TRUST_ANCHOR_COUNT` are independent** — the harness
never assumes they are equal. `AuthorityPoolConfig::new(n)` is constructed
separately for each pool inside `run_pg5_round(relay_descs, admin_n,
online_admin, trust_n, online_trust_anchor, period, now_unix)`
(`src/dirauth/dev_pg5_service.rs`). Mismatched sizes (e.g. 3 admin DAs / 5
trust anchors) are a first-class, tested configuration
(`test_mixed_admin_trust_populations`, matrix: 3/1, 3/2, 5/3, 3/5).

**This is separate from the production, single-combined-role `DIRAUTH_COUNT`**
in architecture §2.2 (`9` at maturity, `5` at launch, `DIRAUTH_THRESHOLD =
⌊n/2⌋+1`). That number describes production's single DirAuth role, not
PG-5's admin-DA/trust-anchor split headcounts, which remain `OPEN` per
`document/V3_MASTER.md`'s PG-5 governance-decision-package.

`DEV_TEST_ONLY` (the 1→5 growth program and every number in it);
`GOVERNANCE_GATED` (production PG-5 headcounts).

---

## Part 7 — How a Relay Joins

Traced end-to-end from actual code:

```
zero node install --type <guard|mix|exit> --bind <addr>
        ↓ (generate_identity: ML-DSA-65 + Ed25519 + X25519 + ML-KEM-768,
        ↓  written to ~/.zero_protocol/node.toml)
relay_publish::build_self_descriptor(identity)
        ↓ (dual-signs its own descriptor — the relay's OWN signature only)
RelayDescriptor
        ↓
   [production: no submission channel exists — see below]
   [DEV_TEST_ONLY: DevAdminDaState::submit_descriptor / AdminDaSubmissionServer POST /submit]
        ↓
dirauth::intake::ingest_relay_descriptor (verifies the relay's dual signature)
        ↓
RelayListing accepted into an admin DA's in-memory state
        ↓
ConsensusVote (Part 3)
```

**Production relay-submission endpoint**: `NOT_IMPLEMENTED`. Confirmed by
the prior audit (`V3_AUTHORITATIVE_NODE_DIRAUTH_DEPENDENCY_AUDIT.md` §4):
"No self-publication/submission channel to a DirAuth exists anywhere in
`src/`... no server-side `/api/v1/consensus` route registration, no
relay→DirAuth POST." Production relays advertise **only** into the DHT
(`NodeAd`, self-signed) today.

**DEV_TEST_ONLY submission endpoint**: `AdminDaSubmissionServer::start(bind, state)`
(`src/dirauth/dev_pg5_service.rs`) binds a real TCP listener and serves
`POST /submit` with a JSON `RelayDescriptor` body — the same wire shape
every existing intake path already accepts, no new field. It is a real,
working `async fn`, but it is compiled behind `#![cfg(feature =
"dev-fixtures")]` and is **not wired to any `zero` CLI subcommand** — the
only way to start it today is from Rust code (a test, or a program you
write yourself that calls it).

---

## Part 8 — How Consensus Is Created

```
descriptor
    ↓ ingest_relay_descriptor()
RelayListing
    ↓ DevAdminDaState::produce_vote()
ConsensusVote (signed)
    ↓ [ADMIN_K votes collected]
aggregate(votes, AggregateContext)     ← existing production primitive,
    ↓                                    reused unchanged
unsigned ConsensusDocument
    ↓ RawCandidate{unsigned_document, vote_set}
validate_candidate()                    ← Part 4's 21-step contract
    ↓
ValidatedConsensusBody
    ↓ sign()
signed ConsensusDocument
    ↓
publication (Part 13)
```

### `ConsensusDocument` fields actually supported by current code

(`src/dirauth/consensus.rs::ConsensusDocument`, exact struct — matches
architecture §2.3's frozen schema plus two additive fields):

| Field | Notes |
|---|---|
| `doc_type`, `schema`, `protocol_versions`, `min_client_version` | |
| `period` | `u64`, monotonic, `= unix_hour`. Rollback and jumps beyond `MAX_PERIOD_JUMP=720` rejected. |
| `valid_from`, `valid_until` | RFC3339Z, computed via `validity_window(period)` — 3h window |
| `prev_hash` | `"b2:" + hex(BLAKE2b-256(prev consensus))` |
| `params` | `BTreeMap<String, u64>` — network parameters |
| `relays` | `Vec<RelayListing>`, sorted by fingerprint, included only if `>= k` votes agree |
| `families`, `bandwidth_weights` | |
| `shared_random` | ADR 0007 commit/reveal beacon, computed by `aggregate_shared_random()` |
| `revocations` | fingerprints or DirAuth key_ids, undiscriminated array (matched by format at consumption time) |
| `network_attribution` | ADR 0010, `#[serde(default)]` — added after original schema |
| `merkle_knowledge_root` | ADR 0023, `Option<String>`, `#[serde(default, skip_serializing_if = "Option::is_none")]` — ZDIL knowledge-state Merkle root, added after original schema |
| `signatures` | `Vec<SignatureEntry>`, dual (ML-DSA-65 + Ed25519) per signer |

### Revocation carry-forward (this development cycle's addition)

`AggregateContext.previous_revocations: Vec<String>` is folded into the
current period's revocation union before aggregation — a revocation no
longer silently vanishes just because no admin DA re-votes it in a later
period. **No un-revocation mechanism exists or is implied** — this is
explicitly `DEV_TEST_ONLY / PROVISIONAL`; production revocation semantics
remain `GOVERNANCE_GATED`.

`IMPLEMENTED` (the reused `aggregate()`/schema); `DEV_TEST_ONLY` (the
admin-DA/trust-anchor split producing/consuming it); `PROVISIONAL`
(revocation carry-forward rule).

---

## Part 9 — How Clients Connect

```
DirectoryClient::new(base_url)
    ↓ load_trusted_authorities()   ← fails closed (panic) without
    ↓                                dirauth_roots.toml, unless
    ↓                                --features dev-fixtures AND
    ↓                                ZERO_DEV_DIRAUTH=1
dir.fetch_nodes()
    ↓ GET {base_url}/api/v1/consensus
    ↓ verify_consensus_raw(body, trusted, current_period, prev_hash, now_unix)
    ↓   step 2: JCS canonicalize
    ↓   step 3: count dual-valid signatures from distinct, authorised,
    ↓           non-revoked keys, must be >= k
    ↓   step 4: period > current; reject rollback/jumps > MAX_PERIOD_JUMP=720
    ↓   step 5: prev_hash match, if held
    ↓   step 6: now within [valid_from, valid_until] ± MAX_CLOCK_SKEW_SECS=300
    ↓ on success: writes live_consensus_tip AND live_consensus_freshness
    ↓            (period, hash, valid_until+skew) — the freshness store
    ↓            this session's earlier work added so a READ can also
    ↓            check expiry, not just the original fetch
nodelist_from_consensus(doc)
    ↓
select_path / select_path_require_v3
    ↓
build_one_circuit_v3
    ↓ every hop, every whole-circuit: fails closed if
    ↓ live_consensus_tip() is empty
V3 handshake
```

- **Endpoint used**: `GET {dir_url}/api/v1/consensus` (`dir_url` from
  `--dir <url>`, default `directory::DEFAULT_DIRECTORY_URL`).
- **Trust roots required**: `~/.zero_protocol/dirauth_roots.toml`
  (production) or `TrustedAuthoritySet::dev_fixture()` under the double
  gate described in Part 5.
- **Authority unavailable**: `fetch_nodes()` returns `DirectoryFetchError::Unreachable`
  — `live_consensus_tip` stays whatever it was (empty on first run); every
  V3 handshake fails closed with an explicit error before contacting any
  hop.
- **Stale consensus**: enforced at fetch time (step 6); `fresh_consensus_hash(now_unix)`
  (`src/dirauth/observation.rs`) additionally re-checks the held tip's
  `valid_until` on **read**, not just at fetch time — a fix made earlier
  in this development cycle to close a previously-open gap where an
  in-memory tip could be trusted indefinitely once accepted.
- **Insufficient signature threshold**: `ConsensusVerifyError::InsufficientThreshold`,
  fetch rejected, prior tip untouched.

`IMPLEMENTED`, production-live. This document does not, and this task did
not, change any of this behavior.

---

## Part 10 — How Guard / Mix / Exit Connect

**All three roles share one implementation path** — `src/node_loop.rs`,
one receive loop, no role differentiation in the consensus-dependency
code:

```
zero node <addr> <level> --type <guard|mix|exit>
        ↓
DirectoryClient::new(dir_url)          ← same trust-root gate as client
        ↓
let _ = dir.fetch_nodes().await;       ← one-shot, EXPLICITLY NON-FATAL
        ↓                                 ("Register with directory (non-fatal)")
consensus_tip = dir.consensus_tip()    ← captured ONCE; no periodic re-fetch loop
        ↓
process binds sockets and runs regardless of whether the fetch succeeded
        ↓
on receiving a V3 Create cell:
    if consensus_tip.read() is empty → silently drop, no response, no session
    else → proceed with handshake
```

- **Startup**: same trust-root panic gate as the client.
- **Consensus acquisition**: one-shot at startup, non-fatal to process start.
- **Verification**: identical `verify_consensus_raw` path.
- **Role selection**: `--type` flag to `zero node install`/`zero node`.
- **Operation**: relay accepts DHT `NodeAd` publication, answers KEEPALIVE,
  etc. regardless of consensus state — it is only V3 circuit traffic that
  is gated.
- **Failure behavior**: a relay with no verified consensus **starts and
  runs**, but is functionally dead for V3 traffic — every incoming
  `Create` cell is silently dropped.

`IMPLEMENTED`, production-live, unmodified by this task.

---

## Part 11 — DHT

**DHT is NOT authoritative consensus.** Grounded directly in source:

- `src/zero_dns.rs::ZeroDnsType` has exactly 8 variants
  (`A/Aaaa/Cname/Txt/Mx/Srv/NodeAd/HiddenService`) — **no consensus-document
  record type exists.**
- `src/node_ads.rs::NodeAd` is **self-signed only** (one Ed25519 key, the
  relay's own) — no period, no `prev_hash`, no k-of-n, no dual signature.
- `daemon.rs`'s `--directory=dht` path constructs candidate relays via
  `NodeAd::to_remote_node()` with **no equivalent admission check** to
  `intake::ingest_relay_descriptor` — a malicious relay can self-publish
  any role/capability claim and it enters the candidate pool unfiltered
  except by its own self-signature.

| DHT can provide | DHT cannot provide (authority-only) |
|---|---|
| Discovery (address, self-claimed role/capability) | Admission (third-party-checked before inclusion) |
| Peer information | Revocation |
| `NodeAd` records | Authoritative role assignment (k-of-n attested) |
| | Validity period / epoch control |
| | Diversity data (ASN/provider/country, ADR 0010) |

Even in a DHT-only deployment (`--directory=dht`), the V3 handshake's
fail-closed consensus-hash gate (Part 1/9/10) still applies identically —
a DHT-only client or relay still needs at least one successful DirAuth
fetch to have happened, or it produces zero V3 circuits.

`IMPLEMENTED` (as discovery-only); this is not something this task changed.

---

## Part 12 — B′ Payments Relationship

**PG-5 does not define payment accounting. B′ does not define authority
infrastructure.** They are kept architecturally separate, and this task
did not touch either boundary.

`src/payments_bprime/*.rs` has **zero direct imports** of
`dirauth::`/`directory::`/`ConsensusDocument`. The real dependency is
indirect: `src/bprime_bridge.rs::guard_id_from_hop(hop: &HopInfo)` checks
`hop.ml_dsa65_pk.is_empty() || hop.ed25519_pk.is_empty()` and returns
`None` (fails closed, fabricates nothing) for any hop sourced outside
verified consensus — i.e. a DHT-only-discovered Guard. Every call site
treats `None` as "skip credential establishment for this circuit," not a
hard circuit-build failure (the underlying V3 circuit build already
independently requires `live_consensus_tip`).

- **Guard identity**: consensus-sourced `ml_dsa65_pk`/`ed25519_pk`, used
  in per-Guard credential derivation — B′'s core security property is
  transitively dependent on consensus having authenticated the Guard,
  even though the module never imports DirAuth code directly.
- **Role, epoch, version**: consensus fields, consumed identically to how
  the client/relay path consumes them — B′ does not re-derive or
  duplicate this.
- **What B′ consumes from consensus**: only the Guard's authenticated
  identity keys, via `HopInfo`, nothing else.

`PRODUCTION_SETTLEMENT_ENABLED = false` (compile-time constant,
`payments_bprime::config`), `BPrimeConfig::default().enabled = false` —
re-verified by this development cycle's own test
(`test_b_prime_remains_unchanged`, `src/dirauth/dev_pg5_service.rs`) as
part of confirming this task's scope stayed clear of B′.

`IMPLEMENTED` (the dependency described above); `PRODUCTION_SETTLEMENT_ENABLED=false`
unchanged.

---

## Part 13 — Development Installation

**Important honesty note before the commands below**: there is **no
standalone runnable admin-DA or trust-anchor service binary**. The PG-5
dev harness exists as Rust library code plus tests
(`src/dirauth/{dev_pg5_config,dev_admin_da,dev_trust_anchor,dev_pg5_service}.rs`,
all `#![cfg(feature = "dev-fixtures")]`), invoked via `cargo test`, **not**
via any `zero <subcommand>`. Its HTTP-serving structs
(`AdminDaSubmissionServer`, `start_publication_server`) are real,
non-test `pub async fn`s that compile into a `--features dev-fixtures`
build, but **no CLI subcommand calls them** — they are reachable only from
Rust code you write or from the test suite. The orchestration function
that ties a full admin→trust-anchor round together, `run_pg5_round`, is
additionally `#[cfg(test)]`-gated — it exists **only inside the test
target**, not even in a `--features dev-fixtures` library build.

A separate, older, **single-authority (not PG-5-split)** dev consensus
tool, `zero dev-consensus-service`, **does** have a real CLI subcommand —
documented separately below so it is not confused with the PG-5 harness.

### Prerequisites

```bash
rustc --version   # this repository targets a recent stable toolchain
cargo --version
```

### Can this be run from a pre-built binary, without a repository checkout?

**No, not fully — checked directly against this repository's CI/CD
configuration as part of this revision.** This matters because
`document/NODE_INSTALLATION_AND_MIX_CONFIGURATION.md` §0 now documents a
no-clone binary install path for Guard/Mix/Exit relays; this section
states precisely why that path does **not** extend to the PG-5 harness:

- `run_pg5_round` — the function that actually ties one admin→trust-anchor
  round together — is `#[cfg(test)]`-gated in the source itself (Part 2's
  caveat, above). No binary, however it was built or distributed, can
  reach code that only exists inside the `cargo test` compilation target.
  Distributing a binary does not route around this; it is a compile-time
  boundary, not a packaging one.
- Today's two automated build pipelines
  (`.github/workflows/release.yml`'s tagged Releases and `ci.yml`'s
  `release-artifact` job, both described in
  `NODE_INSTALLATION_AND_MIX_CONFIGURATION.md` §0.1) build **default
  Cargo features only** — neither passes `--features dev-fixtures`. So
  even the separate, real, CLI-wired `dev-consensus-service` subcommand
  (single-authority, not PG-5-split — see below) is **not present** in
  any binary either pipeline currently produces; that subcommand requires
  a `--features dev-fixtures` build, which today means building from
  source.
- Exercising anything in this Part therefore still requires repository
  access and a Rust toolchain, exactly as stated below. `IMPLEMENTED`
  (the pipelines themselves); `NOT_IMPLEMENTED` (a `dev-fixtures`-enabled
  build in either pipeline); `NOT_IMPLEMENTED` (any binary-reachable path
  to the PG-5-split harness specifically, regardless of build flags).

### Checkout / build

```bash
git clone <this repository>
cd Distributed-autonomous-network-intelligence
cargo build --features dev-fixtures
```

### Run the PG-5 dev/test authority harness (the ONLY way to exercise it today)

```bash
# Full suite — 103 tests as of this development cycle, covering both the
# original PG-5 dev harness and the n=1..5 gradual-growth correction:
cargo test --lib --features dev-fixtures dirauth::

# Just the admin-DA tests (11 tests):
cargo test --lib --features dev-fixtures dirauth::dev_admin_da::

# Just the trust-anchor tests (16 tests):
cargo test --lib --features dev-fixtures dirauth::dev_trust_anchor::

# The service/topology/end-to-end/growth tests (the largest module):
cargo test --lib --features dev-fixtures dirauth::dev_pg5_service::

# One specific end-to-end scenario, with output:
cargo test --lib --features dev-fixtures \
  dirauth::dev_pg5_service::tests::test_e2e_full_5_of_5_participation \
  -- --nocapture
```

Running this **is** "installing and starting" the harness in the only
sense that exists today: each `#[tokio::test]` in
`dev_pg5_service.rs::tests` binds real ephemeral TCP listeners
(`AdminDaSubmissionServer::start("127.0.0.1:0", ...)`,
`start_publication_server("127.0.0.1:0", ...)`), performs real HTTP
requests against them, and tears them down when the test function
returns. There is no long-running process to leave up afterward.

### Generate dev identities

Not a separate step — `DevAdminDaIdentity::dev_fixture(i)` /
`DevTrustAnchorIdentity::dev_fixture(i)` (`i` in `1..=5`) are pure,
deterministic functions called wherever a test needs an identity. No key
file is ever written.

### Configure Admin DA / Trust Anchor / roster / thresholds

Configuration is a function argument, not a file:
`run_pg5_round(relay_descs, admin_n, online_admin, trust_n,
online_trust_anchor, period, now_unix)` — `admin_n`/`trust_n` set the
roster size (each validated via `AuthorityPoolConfig::new`), `online_*`
are the 1-based fixture indices participating this round.

### Submit a relay / generate consensus / publish consensus

```rust
// Illustrative — this is what a test does, not a CLI invocation.
let outcome = run_pg5_round(&relay_descriptors, admin_n, &online_admin,
                             trust_n, &online_trust_anchor,
                             period, now_unix)?;
let (addr, _handle) =
    start_publication_server("127.0.0.1:0", outcome.signed_doc).await?;
```

### Configure a client to fetch from a harness-published consensus

Tests do this by writing a `dirauth_roots.toml` built from the harness's
own trust-anchor roster (`trust_anchor_roster(trust_n)`) to a temporary
`$HOME`, then constructing `crate::directory::DirectoryClient::new(url)`
against the publication server's address — the **completely unmodified**
production client path, proven by
`test_31_directory_client_verifies_pg5_harness_document_unmodified_path`.

### The separate `dev-consensus-service` CLI tool (single-authority, NOT PG-5-split)

This is a real, runnable CLI command — but it is a different, older tool
(`src/dev_consensus_service.rs`) that signs a document it builds directly
(no independent re-derivation step, no admin/trust-anchor split):

```bash
ZERO_DEV_DIRAUTH=1 cargo run --features dev-fixtures -- \
  dev-consensus-service --bind 127.0.0.1:8080 \
  --relay /path/to/descriptor1.json --relay /path/to/descriptor2.json
```

Serves `GET /api/v1/consensus`, k=3-signed with
`TrustedAuthoritySet::dev_fixture()`'s well-known dev keys. Refuses to
start without `ZERO_DEV_DIRAUTH=1` even under `--features dev-fixtures`
(double-gated, same convention as everywhere else `dev_fixture()` is
reachable).

### Connect / verify against it

```bash
cargo run -- client 2 --dir http://127.0.0.1:8080
```

`DEV_TEST_ONLY` throughout this Part.

---

## Part 14 — Gradual Authority Growth

For each stage `n`, the harness's own tests are the practical procedure —
there is no separate "reconfigure a running service" step because there
is no running service (Part 13). Each test constructs the whole pool
fresh:

| n | k | Command | Restart/reload |
|---|---|---|---|
| 1 | 1 | `cargo test --lib --features dev-fixtures dirauth::dev_pg5_service::tests::test_consensus_verification_at_minimum_n` | `RESTART REQUIRED` (there is nothing to hot-reload; each round is a fresh function call) |
| 2 | 2 | `cargo test --lib --features dev-fixtures dirauth::dev_pg5_service::tests::test_scale_up_1_to_2` | `RESTART REQUIRED` |
| 3 | 2 | `cargo test --lib --features dev-fixtures dirauth::dev_pg5_service::tests::test_scale_up_2_to_3` | `RESTART REQUIRED` |
| 4 | 3 | `cargo test --lib --features dev-fixtures dirauth::dev_pg5_service::tests::test_scale_up_3_to_4` | `RESTART REQUIRED` |
| 5 | 3 | `cargo test --lib --features dev-fixtures dirauth::dev_pg5_service::tests::test_n5_full_operation_end_to_end` | `RESTART REQUIRED` |

For every stage:
- **Configuration change**: pass a different `admin_n`/`trust_n` to `run_pg5_round`.
- **Threshold**: recomputed automatically via `derive_threshold(n)`.
- **Key changes**: none — `dev_fixture(i)`'s key material for a given `i`
  is byte-identical regardless of `n`, proven directly by
  `test_scale_up_1_to_5_preserves_keys_and_updates_threshold` (compares
  admin-DA-1's public key bytes at every stage from n=1 through n=5).
- **Trust-root changes**: a client's `dirauth_roots.toml` must be rebuilt
  from `trust_anchor_roster(trust_n)` whenever `trust_n` changes, since
  the roster it contains is exactly `1..=trust_n`.
- **Validation**: `test_threshold_matrix_via_real_rounds` and
  `test_failure_matrix_per_stage_{admin,trust}_pool` exercise the exact
  succeed/fail boundary at every stage (see Part 15/22).

**No hot-join functionality exists or is implied.** An authority whose
index is outside the current roster (`i > n`) has its vote rejected by
`validate_candidate` as `UnknownVoter` even though its key is perfectly
valid — proven by `test_unadmitted_authority_cannot_sign`. Growing `n`
means constructing a new roster for the next round, not adding a member
to a running one.

`DEV_TEST_ONLY` throughout.

---

## Part 15 — Failure / Recovery

All entries below are actual tested behavior, not aspirational.

| Scenario | SYMPTOM | CAUSE | EXPECTED BEHAVIOR | RECOVERY |
|---|---|---|---|---|
| Admin DA down (below ADMIN_K) | `run_pg5_round` returns `Err` | `votes.len() < admin_pool.k` | `RoundError::InsufficientAdminVotes{got, need}` — no candidate built at all | Bring enough admin DAs back online (`online_admin.len() >= k`); proven for every n by `test_failure_matrix_per_stage_admin_pool` |
| Trust Anchor down (below TRUST_K) | `run_pg5_round` returns `Err` | `online_trust_anchor.len() < trust_pool.k` | `RoundError::InsufficientTrustAnchors{got, need}` — validated candidate exists but is never signed | Same as above, trust-anchor side; `test_failure_matrix_per_stage_trust_pool` |
| Threshold not reached | (same as above two rows) | | | |
| Authority restart | N/A in this harness | there is no persistent process to restart (Part 13) | each round is a fresh, self-contained function call | N/A |
| Publication failure | `AdminDaSubmissionServer`/`start_publication_server` bind error | port in use, or TCP bind failure | `std::io::Error` returned from `start()` | pick a different bind address; tests use `127.0.0.1:0` (OS-assigned ephemeral port) to avoid this entirely |
| Relay submission failure | HTTP `400`/`429` from `POST /submit` | malformed body (`400`) or rate-limited (`429`, see Part 3) — proven not to crash the server, `test_30_submission_endpoint_rejects_malformed_body_without_crashing` | connection stays usable for subsequent requests | resubmit after the rate-limit window, or fix the malformed body |
| Stale consensus | `DirectoryFetchError::Rejected` or, on read, `fresh_consensus_hash()` returns `None` | validity window (`valid_until + MAX_CLOCK_SKEW_SECS`) elapsed | fetch rejected at verify time; a held tip past its own `valid_until` is treated as absent on read (this cycle's freshness fix) | fetch a fresh consensus |
| Invalid signature | `Rejected` (client) / `VoteSignatureInvalid` (trust anchor) | below-threshold or forged signature | fail closed, prior tip untouched | n/a — this is a security-correct rejection, not a bug to "recover" from |
| Invalid candidate | `ValidationError::AggregationMismatch` | candidate doesn't match independent re-derivation (tampering, or a bug in the candidate builder) | refuse to sign; proven by `test_15_byte_mismatch_rejected_malicious_tampering` and `test_32_tampered_published_document_rejected_by_client` | fix the candidate builder / discard the tampered candidate |
| Modified consensus (post-signature, on the wire) | `DirectoryFetchError::Rejected` at the client | signature no longer matches tampered bytes | fetch rejected | re-fetch from a trustworthy source |
| DHT-only operation | Zero V3 circuits | no code path substitutes DHT data for the consensus-hash gate (Part 1/9/10/11) | permanent, not transient, until a real DirAuth fetch succeeds | point at a reachable DirAuth / publication endpoint |
| Client startup with no consensus | Every V3 handshake fails closed before contacting any hop | `live_consensus_tip()` empty | explicit error, no placeholder, no downgrade | successful `fetch_nodes()` call |

---

## Part 16 — Health Checks

**`NOT CURRENTLY IMPLEMENTED`** for the PG-5 harness — no `/health` or
`/status` endpoint exists for admin DAs or trust anchors (confirmed: no
such route in `dev_pg5_service.rs`, no such CLI subcommand anywhere in
`main.rs`). Do not invent one.

An operator can verify state using what already exists:

- **`RoundOutcome`'s fields** (`admin_pool`, `trust_pool`,
  `admin_votes_used`, `trust_anchor_signers`) — a post-hoc summary of one
  completed round, returned by `run_pg5_round`, not a live probe.
- **`zero directory status`** — an existing, real CLI subcommand
  (`src/main.rs::directory_status`), but it reports client-side directory
  state, not admin-DA/trust-anchor service health.
- **`zero metrics serve --port <n>`** / bare **`zero metrics`** — an
  existing, real, generic network-metrics tool
  (`src/metrics.rs`/`node_ops.rs`), unrelated to consensus/authority
  health specifically.
- **Test output** — `cargo test ... -- --nocapture` on any of the harness
  tests is, today, the closest thing to a health check: a passing test
  run is the evidence that a full round with the given `n`/`k` succeeds.

---

## Part 17 — Logging / Observability

- **Descriptor intake**: `DevAdminDaState::submit_descriptor` returns a
  typed `Result<(), SubmissionRejection>` — no logging call inside the
  library function itself; a caller (test, or future CLI wiring) decides
  what to print.
- **Dev-consensus-service** (the separate single-authority tool, Part 13)
  does log to stderr: `[dev-consensus] ingested relay fingerprint=...`,
  `[dev-consensus] serving period=... relays=... signatures=... on <addr>`,
  and an explicit `WARNING: serving a ...-signed dev_fixture() consensus —
  not for production` banner on every start.
- **`zero node install`** prints `[install] WARNING: no key protection
  available (set ZERO_KEY_PASSPHRASE); writing node.toml secrets in
  plaintext` when run without `ZERO_KEY_PASSPHRASE` — do not disable or
  suppress this warning; it is telling the truth.
- **CLAUDE.md's forbidden-telemetry list** (client IPs, destination
  addresses/ports, payload bytes, circuit IDs, session keys, per-packet
  timestamps, credential tokens, per-circuit byte counts) governs
  **every** log line in this codebase, CI-enforced by grep. The PG-5
  harness's own log lines (fingerprints, period numbers, relay counts,
  signature counts) do not touch any of these categories.
- **No metrics/telemetry** were added for the PG-5 harness — do not infer
  any exists.

`IMPLEMENTED` (the forbidden-telemetry CI gate, pre-existing);
`DEV_TEST_ONLY` (the dev-consensus-service log lines); `NOT_IMPLEMENTED`
(any PG-5-harness-specific logging beyond returned `Result` types).

---

## Part 18 — Security Model

| Property | Status |
|---|---|
| Below-threshold admin votes (`< ADMIN_K`) cannot produce a signed consensus | `PREVENTED` — structurally impossible; `RoundError::InsufficientAdminVotes` fires before any candidate is even built |
| Below-threshold trust-anchor signers (`< TRUST_K`) cannot produce a signed consensus | `PREVENTED` — `RoundError::InsufficientTrustAnchors` |
| A candidate tampered after aggregation | `PREVENTED` — step 8's byte-compare, `AggregationMismatch` |
| An admin signature mistaken for a trust-anchor signature | `PREVENTED` — the two rosters are never merged anywhere in this codebase; proven by `test_33_admin_signature_not_accepted_as_trust_anchor_signature` |
| Trust anchor silently reducing `ADMIN_K` | `PREVENTED` — `admin_k` comes only from `TrustAnchorHeldState`, never from the candidate; proven by `test_38_trust_anchor_cannot_reduce_admin_k` |
| An unadmitted authority signing | `PREVENTED` — `UnknownVoter`, proven by `test_unadmitted_authority_cannot_sign` |
| Stale consensus being trusted indefinitely | `BOUNDED` — this cycle's freshness fix re-checks `valid_until` on read (`fresh_consensus_hash`), not just at fetch time; still no periodic background re-fetch exists (Part 10) |
| A revoked authority's vote counting | `PREVENTED` — `TrustedAuthoritySet::get()` filters `revoked` entries |
| A revocation silently disappearing across periods | `PREVENTED` (this cycle's addition) — `previous_revocations` carry-forward, but **provisional**: no un-revocation mechanism exists, so a wrongly-carried revocation cannot currently be lifted by this harness |
| DHT record becoming authoritative | `PREVENTED` — no code path treats DHT data as a consensus substitute (Part 11) |
| Malicious relay descriptor | `PREVENTED` at intake — `ingest_relay_descriptor` verifies the relay's own signature; **NOT SOLVED**: nothing checks the relay's *claims* (capacity, etc.) against reality (Part 3's "not fabricated, not verified" measurement gap) |
| Malicious/compromised Admin DA (minority, below k) | `PREVENTED` — its vote alone cannot reach `ADMIN_K`, so it cannot force a candidate into existence |
| Malicious/compromised Admin DA (majority, at or above k) | `NOT SOLVED` — a colluding majority of admin DAs can produce any candidate they agree on; the trust anchor's re-derivation only proves internal consistency with the votes actually cast, not that those votes reflect a real, honest network |
| Malicious/compromised Trust Anchor (minority, below k) | `PREVENTED` — cannot reach `TRUST_K` signatures alone |
| Malicious/compromised Trust Anchor (majority, at or above k) | `NOT SOLVED` — a colluding majority of trust anchors that all run an always-accept `policy` closure could co-sign a candidate that technically passed re-derivation but represents a captured admin-DA majority; independence of trust-anchor operators from the admin-DA operators is a **governance** property (PG-5's whole point), not a cryptographic one this code enforces |
| Key separation across ALL admin-DA/trust-anchor pairs | `PREVENTED`, structurally — domain-separated derivation, proven by test at every index |

**Do not claim majority compromise is solved by this code.** The trust
anchor's re-derivation defends against a **single dishonest link in the
chain** (a candidate builder that lies about what the votes say), not
against a majority of either pool colluding honestly-according-to-the-
code but dishonestly-according-to-reality. That guarantee — independent,
non-colluding operators for both pools — is exactly what PG-5's
governance mandate (Option B, per `document/V3_MASTER.md`) is meant to
provide, and it is **not something code can enforce**.

---

## Part 19 — Current Limitations

| LIMITATION | CURRENT STATUS | DEV/TEST IMPACT | PRODUCTION IMPACT | REQUIRED FUTURE WORK |
|---|---|---|---|---|
| Production Admin DA count | `GOVERNANCE_GATED` — `OPEN` per V3_MASTER.md | None — dev harness caps at 5 for its own reasons | Cannot deploy without a ratified number | Governance decision |
| Production Trust Anchor count | `GOVERNANCE_GATED` — `OPEN`, only a DEFAULT RECOMMENDATION exists | None | Same | Governance decision |
| Transparency log | `NOT_IMPLEMENTED` — `validate_candidate`'s `policy` step is an explicit, deliberately-unimplemented extension point; ambiguity between ADR-0023's `merkle_knowledge_root` and ADR 0006 Part B's public consensus history is unresolved | None (dev policy is always-accept) | No production transparency exists at all | Resolve which concept PG-5 means, then implement |
| Revocation production semantics | `PROVISIONAL` — carry-forward only, no un-revocation | Sufficient for dev testing of the carry-forward property | Cannot un-revoke an authority in production | Governance-designed revocation workflow |
| Real capacity measurement | `NOT_IMPLEMENTED` | Votes carry whatever value a caller supplies, never fabricated | No real bandwidth-based weighting is possible | Implement measurement/probing |
| Real probing | `NOT_IMPLEMENTED` | | Cannot detect unreachable/misbehaving relays | Implement |
| Slashing | `NOT_IMPLEMENTED` | | No economic penalty for misbehavior | Design + implement, governance-gated |
| Relay submission production rate limits | `DEV_TEST_ONLY` values only, explicitly named as such | Fine for a dev harness | Not a production-approved policy | Governance/operations decision (V3_MASTER.md PG-5 package, Task 5) |
| Production key custody | `NOT_IMPLEMENTED` | Keys are ephemeral, in-memory, deterministic-from-index | No HSM/KMS, no root-key infrastructure | Design + implement, external security review |
| Authority operator independence | `GOVERNANCE_GATED` — a social/legal property, not code | N/A | The whole point of PG-5; not enforceable by this code | Governance/legal process |
| Multi-process deployment | `NOT_VALIDATED` — this harness runs every role in one Tokio runtime, not 10 separate OS processes | Sufficient to prove wire contracts + the security property | Real deployment topology unvalidated | Stand up a real multi-process testnet |
| Persistence | `NOT_IMPLEMENTED` — all admin-DA/trust-anchor state is in-memory only | Fine, one round at a time | No durability across restarts | Design + implement |
| Outage recovery | `NOT_VALIDATED` beyond within-round threshold failure tests | Covered by the failure matrix (Part 15) | Real outage/recovery procedures unvalidated | Design + rehearse |
| Key rotation | `NOT_IMPLEMENTED` for either dev-harness pool or relay identity keys | None | No rotation mechanism at all | Design + implement |
| Authority recruitment | `GOVERNANCE_GATED` | N/A | Blocks any production headcount decision | Governance/operations process |

---

## Part 20 — Production Requirements

**This dev harness is not production-ready, and nothing in this document
should be read as implying otherwise.**

### Implemented today
- Production-grade cryptographic primitives (`dual_sign`/`dual_verify`,
  JCS canonicalization, `aggregate()`), reused unchanged by the dev harness.
- The complete client/relay consumption path (`DirectoryClient`,
  `verify_consensus_raw`, fail-closed handshake gates) — production-live,
  unmodified.
- A working, tested (103 tests) DEV_TEST_ONLY proof that the admin/trust-anchor
  split, independent re-derivation, and n=1→5 gradual growth are all
  structurally sound.

### Required before production
- A ratified production admin-DA count and threshold.
- A ratified production trust-anchor count and threshold (with `TRUST_K > 1`,
  already decided by governance text, but the exact count still open).
- A real transparency-log design and implementation.
- A real, governance-designed revocation workflow (including un-revocation).
- Real capacity measurement and probing.
- A real relay-submission endpoint with production-approved rate limits.
- Production key custody (root keys, admin-DA keys, trust-anchor keys —
  none of the current dev-fixture derivation is appropriate).
- Multi-process deployment validation.
- Persistence and disaster-recovery design.

### Governance approval required
- Every item in Part 19 marked `GOVERNANCE_GATED`.
- Authority operator recruitment and independence verification (PG-5's
  Option B mandate).

### External security review required
- The full trust-anchor validation contract (Part 4), independent of this
  repository's own tests.
- Production key-custody design, once one exists.
- The eventual transparency-log design.

---

## Part 21 — Production Installation

**Production installation is not yet executable from this repository
because the following production mechanisms remain governance-gated or
unimplemented.** Providing fake production commands here would violate
this document's own accuracy requirement (Part 26). Before production
installation instructions can be considered authoritative, the following
must be completed:

1. A ratified production Admin-DA count and threshold (`GOVERNANCE_GATED`).
2. A ratified production Trust-Anchor count and threshold (`GOVERNANCE_GATED`).
3. A production transparency-log design and implementation (`NOT_IMPLEMENTED`).
4. A production revocation workflow, including un-revocation (`NOT_IMPLEMENTED`
   beyond the DEV_TEST_ONLY carry-forward rule).
5. Real capacity measurement and probing (`NOT_IMPLEMENTED`).
6. A production relay-submission endpoint and rate-limit policy
   (`NOT_IMPLEMENTED` / `GOVERNANCE_GATED`).
7. Production key custody for all three key classes (admin-DA,
   trust-anchor, DirAuth root) — currently `NOT_IMPLEMENTED`.
8. Multi-process deployment validation (`NOT_VALIDATED`).
9. Disaster-recovery / outage-recovery validation (`NOT_VALIDATED`).
10. Independent operator recruitment satisfying PG-5's mandate
    (`GOVERNANCE_GATED`).
11. External security review of the trust-anchor validation contract and
    whatever production key-custody design is eventually chosen.

Until all of the above are complete, the only executable installation
path for anything in this document is Part 13 (Development Installation).

---

## Part 22 — Test Procedure

All commands below are real and were run as part of validating this
document.

```bash
# Authority scaling (n=1..5 threshold matrix, via real rounds):
cargo test --lib --features dev-fixtures \
  dirauth::dev_pg5_service::tests::test_threshold_matrix_via_real_rounds

# Threshold failure matrix (every online-count boundary, both pools):
cargo test --lib --features dev-fixtures \
  dirauth::dev_pg5_service::tests::test_failure_matrix_per_stage_admin_pool
cargo test --lib --features dev-fixtures \
  dirauth::dev_pg5_service::tests::test_failure_matrix_per_stage_trust_pool

# Malformed vote / modified candidate:
cargo test --lib --features dev-fixtures \
  dirauth::dev_trust_anchor::tests::test_15_byte_mismatch_rejected_malicious_tampering
cargo test --lib --features dev-fixtures \
  dirauth::dev_pg5_service::tests::test_38_trust_anchor_cannot_reduce_admin_k

# Stale consensus / invalid signature (client-side, unmodified path):
cargo test --lib --features dev-fixtures \
  dirauth::dev_pg5_service::tests::test_32_tampered_published_document_rejected_by_client
cargo test --lib --features dev-fixtures \
  dirauth::observation::freshness_tests::

# DHT-only attempt: no PG-5-harness test exercises this directly — see
# Part 11's structural evidence (ZeroDnsType has no consensus record
# type) and the prior audit's §7/§9 for the DHT-only failure trace.

# Client verification (real DirectoryClient, unmodified path):
cargo test --lib --features dev-fixtures \
  dirauth::dev_pg5_service::tests::test_31_directory_client_verifies_pg5_harness_document_unmodified_path

# Relay (Guard/Mix/Exit) verification via the same shared fetch path:
cargo test --lib --features dev-fixtures \
  dirauth::dev_pg5_service::tests::test_client_and_relay_consumption_mixed_roles

# B′ compatibility (scope check — PG-5 harness never touches B′):
cargo test --lib --features "dev-fixtures,payments_bprime" \
  dirauth::dev_pg5_service::tests::test_b_prime_remains_unchanged

# Full suite:
cargo test --lib --features dev-fixtures dirauth::
```

Every command above was executed against this repository while writing
this document; all passed.

---

## Part 23 — Troubleshooting

| Issue | CHECK | EXPECTED RESULT | NEXT ACTION |
|---|---|---|---|
| "No consensus available" | Was `fetch_nodes()` ever called and did it succeed? Check `zero directory status`. | `live_consensus_tip()` non-empty after a successful fetch | Verify `--dir <url>` points to a reachable `/api/v1/consensus` endpoint; check network reachability |
| "Consensus signature rejected" | Compare the fetched document's signer `key_id`s against your `dirauth_roots.toml` (or `dev_fixture()` under the dev gate) | Signer keys must exist in the loaded `TrustedAuthoritySet` and be non-revoked | Rebuild trust roots from the correct roster; confirm you're not mixing dev-fixture keys with a real roster |
| "Threshold not reached" | Count valid dual signatures on the document vs. `TrustedAuthoritySet.k` | `valid >= k` required | Ensure enough authorities actually signed; re-check `k` matches the roster you intend |
| "Relay descriptor rejected" | Which `SubmissionRejection` variant? (`InvalidSignature`/`NotFresher`/`RateLimited`/`GlobalRateLimited`/`MalformedPublished`) | Descriptor must dual-verify, be strictly newer than the last accepted one for that fingerprint, and respect the DEV_TEST_ONLY rate limits | Regenerate the descriptor (fresh `published` timestamp), wait out the rate-limit window, or fix the signature |
| "Stale consensus" | Compare `now_unix` against `doc.valid_until + MAX_CLOCK_SKEW_SECS` (300s) | Fetch should be rejected past this window; a held tip should read back as `None` from `fresh_consensus_hash` past it | Fetch again |
| "Authority unavailable" | Is the publication/consensus endpoint reachable? | `DirectoryFetchError::Unreachable` | Check the service is actually running/bound; confirm firewall/network path |
| "Trust anchor rejects candidate" | Which `ValidationError` variant? | `UnknownVoter`/`VoteSignatureInvalid`/`AggregateFailed`/`AggregationMismatch`/`PrevHashMismatch`/`ValidityWindow`/`Policy` — each pinpoints a specific step in Part 4's contract | Match the variant to the corresponding step; `AggregationMismatch` in particular means the candidate does not match its claimed vote set — do not attempt to force a sign |
| "Client cannot build V3 circuit" | Is `live_consensus_tip()` populated? | Must be non-empty; the client fails closed with an explicit error otherwise | Successful `fetch_nodes()` call required first |
| "Relay cannot load authority configuration" | Does `~/.zero_protocol/dirauth_roots.toml` exist and parse? | `TrustedAuthoritySet::load()` must succeed, or `--features dev-fixtures` + `ZERO_DEV_DIRAUTH=1` must both be set | Author a valid roots file, or use the dev-fixture gate for testing only |

---

## Part 24 — Complete Data Flow

Matches the actual implementation traced in Parts 3–13:

```
RELAY
 ↓  (zero node install → node.toml → build_self_descriptor)
ADMIN DA                              DEV_TEST_ONLY split
 ↓  (submit_descriptor: signature/freshness/replay/rate-limit)
CONSENSUS VOTE
 ↓  (produce_vote, dual-signed)
ADMIN_K                               derive_threshold(admin_n)
 ↓
AGGREGATE                             aggregate() — reused, unmodified
 ↓
UNSIGNED CONSENSUS
 ↓  (RawCandidate{unsigned_document, vote_set})
TRUST ANCHOR                          DEV_TEST_ONLY split
 ↓
INDEPENDENT RE-DERIVATION             validate_candidate() steps 1-21
 ↓
VALIDATED BODY                        ValidatedConsensusBody (private ctor)
 ↓
TRUST_K                               derive_threshold(trust_n)
 ↓
SIGNED CONSENSUS                      sign()
 ↓
PUBLICATION                           GET /api/v1/consensus
 ↓
CLIENT / GUARD / MIX / EXIT           ONE shared DirectoryClient fetch path
 ↓
VERIFY                                verify_consensus_raw() — unmodified
 ↓
V3 NETWORK OPERATION                  live_consensus_tip() gate, unmodified
```

---

## Part 25 — Operator Checklist

### DEV/TEST

- [ ] `cargo build --features dev-fixtures` succeeds
- [ ] Admin DA keys exist — `DevAdminDaIdentity::dev_fixture(i)` for `i` in `1..=n` produces a keypair (no file to check; verify via `cargo test`)
- [ ] Trust-anchor keys exist — same, `DevTrustAnchorIdentity::dev_fixture(i)`
- [ ] No key reuse — `cargo test ... test_key_isolation_across_pools_same_index` passes
- [ ] Correct n — `admin_n`/`trust_n` match your intended stage (1..5)
- [ ] Correct k — matches `derive_threshold(n)`; confirmed by `test_threshold_matrix_via_real_rounds`
- [ ] Consensus published — `start_publication_server` bound and serving
- [ ] Client verifies — `test_31_directory_client_verifies_pg5_harness_document_unmodified_path` passes
- [ ] Relay verifies — `test_client_and_relay_consumption_mixed_roles` passes (Guard/Mix/Exit all typed correctly)
- [ ] V3 circuit works — this document does not certify this beyond the client-side `fetch_nodes()`/verify path; a full V3 circuit build additionally requires the (unmodified) handshake/WireCell stack, out of this task's scope
- [ ] Failure test passed — `test_failure_matrix_per_stage_admin_pool`/`_trust_pool` pass

### PRODUCTION

- [ ] Governance complete
- [ ] Operator roster approved
- [ ] Independent trust anchors (operator independence verified, not just code-separated)
- [ ] Admin DA count approved
- [ ] Trust-anchor count approved
- [ ] Key custody approved
- [ ] Transparency design approved
- [ ] Revocation design approved
- [ ] Capacity measurement implemented
- [ ] Submission policy approved
- [ ] Security review complete
- [ ] External crypto review complete
- [ ] Multi-process deployment validated
- [ ] Disaster recovery validated
- [ ] Only then enable production

**None of the PRODUCTION checklist items are checked off by anything in
this repository today.**

---

## Part 26 — Documentation Accuracy Legend

Every operational instruction in this document carries one of:

- **IMPLEMENTED** — exists in this repository, production-live, reused unchanged.
- **DEV_TEST_ONLY** — exists, but explicitly gated / labeled as non-production, not a governance decision.
- **PRODUCTION_READY** — not used anywhere in this document; nothing described here has reached this bar.
- **GOVERNANCE_GATED** — a decision has not been ratified; code cannot resolve it.
- **NOT_IMPLEMENTED** — no code exists for this capability; do not infer it does.

No hypothetical command, path, port, field, or endpoint appears in this
document. Every command was checked against `src/main.rs`'s actual CLI
dispatch; every path against actual constants (`node_install::NODE_TOML_PATH`,
`~/.zero_protocol/dirauth_roots.toml`); every field against the actual
`ConsensusDocument`/`ConsensusVote`/`TrustedAuthority` struct definitions;
every endpoint against actual server code
(`GET /api/v1/consensus`, `POST /submit`).
