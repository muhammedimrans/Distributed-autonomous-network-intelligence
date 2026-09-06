# Zero Protocol — Operator / Node Admission System: Architecture & Feasibility

**Status:** Research/design complete; governance decisions resolved. No source code, npm package, KYC service, database, credential, consensus schema, wire format, cryptography, node runtime, or B′ behavior was changed to produce this document or its governance follow-up. Nothing here is committed or pushed. See §30 for the resolved-decisions summary, and `zero_features/OPERATOR_ADMISSION_GOVERNANCE_POLICY.md` / `zero_features/OPERATOR_ADMISSION_ADR_PLAN.md` for the authoritative policy and required-ADR tracking.

**Method:** Every claim below about the *current* repository is grounded in direct source inspection (three parallel read-only research passes covering admission/reputation/revocation, installer/CLI/npm/monitoring, and PG-5 consensus-schema extensibility, cross-checked against this session's own earlier work on `node_install.rs`, `dirauth/*`, and the CI/installer pipeline) with file:line citations. Proposed *new* components are labeled explicitly as proposals, never presented as if they already exist.

---

## 1. Executive Summary

The requested lifecycle — KYC-verified human → cryptographic operator identity → locally-generated node identity → quarantine network → 7-day observation → main-network admission, with a hard cap on nodes per operator — **does not exist in any form in the current codebase**. No operator concept, no node certificate/lease/credential distinct from a self-signed relay descriptor, no quarantine network, no probation timer, and no npm installer exist today.

However, the pieces that *do* exist form an unusually good foundation for this specific shape of system: a directory-authority architecture (PG-5: Admin DA + Trust Anchor) that already separates "verify and vote" from "independently re-derive and sign," a proven, twice-reused roster type (`TrustedAuthority`) suited to a new operator-identity roster, a real extension point in the trust-anchor's signing path built for exactly this kind of policy injection, a precedented schema pattern (ADR 0010/0011) for adding DirAuth-attested facts about a relay without breaking the frozen consensus schema, a generic durable-storage primitive, and — critically — a *working, fixed, tested* binary-installer pipeline (`install.sh`/`install.ps1` + GitHub Releases, corrected earlier this session) that an npm launcher could wrap directly.

The gap is not "this architecture fights the proposal." The gap is that **five substantial, currently-nonexistent components** would need to be built: an operator-identity/KYC boundary, a node-delegation-certificate artifact and its intake path, a quarantine/probation consensus-state extension (a new ADR), a production-grade signed periodic health prober (the one candidate for this, `dev_measure.rs`, is explicitly dev-only and explicitly disclaimed as "not a basis for slashing"), and an npm enrollment launcher. None of these contradicts the existing architecture; all of them have a clean landing spot in it.

**Feasibility verdict: C — REQUIRES SIGNIFICANT AUTHORITY/IDENTITY ARCHITECTURE.** See §Feasibility Verdict at the end for the full reasoning and why this is not a pessimistic "C" — every new piece has a precedented pattern to follow, but "precedented pattern to follow" is still "does not exist yet."

---

## 2. Feasibility Assessment (at a glance)

| Subsystem needed | Exists today? | Grade |
|---|---|---|
| Node identity generation, local, authority-never-sees-private-key | **Yes, exactly as needed** (`node_install::generate_identity`) | Reusable as-is |
| Directory-authority split (verify/vote vs. independently-re-derive/sign) | **Yes, architecturally** (PG-5: Admin DA + Trust Anchor) — but 100% dev/test-only, no production deployment | Right shape, wrong maturity |
| Extension point for a new admission policy | **Yes** — trust anchor's `policy` closure | Reusable as-is |
| Reusable roster type for a new "operator identity" concept | **Yes** — `TrustedAuthority`/`TrustedAuthoritySet`, already reused twice for two different roles | Reusable as-is |
| Pattern for adding a new DirAuth-attested fact to the schema | **Yes** — ADR 0010 (categorical) / ADR 0011 (monotonic-numeric, unimplemented) | Reusable pattern, needs a new ADR |
| Operator identity concept (human ↔ node linkage) | **No — does not exist at all** | Net-new |
| Node certificate/lease/membership credential distinct from a self-signed descriptor | **No — does not exist at all** | Net-new |
| Quarantine/probation network state | **No — does not exist at all** (ADR 0011 designed a *single boolean window*, never implemented; a full state machine is larger than that) | Net-new |
| Production-grade signed periodic health measurement | **No** — the only candidate (`dev_measure.rs`) is dev-fixtures-gated and explicitly not production-ready | Net-new |
| npm installer / enrollment launcher | **No — does not exist at all** (only an unrelated web-dashboard mockup exists) | Net-new, but thin |
| Anti-multi-node enforcement | **No mechanism today** | Net-new, follows existing intake/vote/aggregate pattern |

---

## 3. Current Architecture Compatibility — Detailed Findings

### 3.1 Admission control (`src/admission.rs`)

Exists, but is **not** a network admission gate — it is a local, unwired publish-time allowlist:

```rust
pub struct AdmissionConfig {
    pub allowed_tokens: HashSet<String>,
    pub enabled: bool,
}
```
(`admission.rs:15-22`). `is_admitted()` (`admission.rs:59-64`) passes everything when `enabled == false` (the default). The sole call site is `node_ads::announce_self` (`node_ads.rs:394`) — a node checking its **own** token before publishing its **own** `NodeAd` to the DHT. `admission` never appears anywhere in `daemon.rs`, `handshake_engine.rs`, `handshake_runtime.rs`, `quic_transport.rs`, or `tls_transport.rs` — it plays no role in the connection-accept/handshake path, and it is not part of the `NodeAd` wire format at all. The CLI (`zero admission add|remove|list`, `main.rs:887-932`) manages this same local flat file (`~/.zero_protocol/admission.toml`), string-equality only, no expiry, no cryptographic binding to any identity. It is a reasonable **starting primitive** for "does this node have a token" but has none of the properties (single-use, time-bounded, cryptographically bound to an operator) the new design needs, and its weaknesses (permanent shared secret, no expiry) must not be inherited.

A second `admission_token` field exists on `node_install::NodeConfig` (`node_install.rs:71`), written into `node.toml` at install time but **never read back by anything** (confirmed: only `write_node_config` exists, no corresponding read) — dead data today.

### 3.2 Reputation (`src/reputation.rs`)

Real and wired into path selection (8 confirmed call sites in `path_selection.rs`), but purely reactive per-node scoring — `score`, `successes/failures/timeouts`, `avg_latency`, `last_seen`, `blacklisted`, `metrics: NodeMetrics`. `SCORE_BLACKLIST = 10.0`; `rep_weight()` and `ReputationStore::weight()` zero out blacklisted/low-score nodes in path selection. Blacklisting is **self-healing via score decay**, not an admin-revocable action — there is no `blacklist(node_id)`/`unblacklist(node_id)` API. Keyed strictly by node public key (`pubkey_to_rep_key`), with the module's own doc comment stating this is deliberate ("a node cannot change its identity without losing its reputation history") — there is zero notion of an operator entity that could own multiple nodes' reputation. This is a genuinely useful *signal* for a probation decision (behavior over time) but has no age/tenure field and no path into consensus/admission today.

### 3.3 Revocation

Two real, independently-wired mechanisms exist:

- **Authority-key revocation**: `TrustedAuthority.revoked: bool` (`dirauth/trust.rs:60-68`) — filters a DirAuth's signature out of k-of-n threshold counting. Confirmed reusable pattern (see §3.5).
- **Relay/node revocation**: `ConsensusDocument.revocations: Vec<String>` (`consensus.rs:109`), a "mixed, undiscriminated array" of relay fingerprints and DirAuth key_ids distinguished only by string format (fingerprints are always `"b2:" + 64 hex chars`; key_ids are short slugs) — confirmed by an explicit in-source comment at `directory.rs:593-599`. This **is** wired end-to-end into a real, tested path: `nodelist_from_consensus()` sets `RemoteNode.revoked`, which is excluded by `path_selection.rs`'s `.filter(|n| n.online && !n.revoked)` at all 8 call sites, with a dedicated regression test module (`f031_revocation_wiring_tests`, `directory.rs:1233+`). Revocation is **write-once, carry-forward, with no un-revocation mechanism** (`consensus.rs:484-495,556`) — once revoked, always revoked in every subsequent period. Important gap: a relay can appear in **both** `relays[]` and `revocations[]` simultaneously — `aggregate()` never cross-references the two arrays.
- **Caveat**: this protection only covers relays sourced from *verified consensus*. A DHT-discovered `NodeAd` hardcodes `revoked: false` (`node_ads.rs:365`) with an explicit comment that there is no verified consensus descriptor to check against on that path.

### 3.4 ADR 0011 — Probation / first-seen

Fully designed, dated 2026-08-14, status "Accepted" — and **zero lines of it exist in `src/`** (confirmed by a repo-wide grep for `first_seen_period`/`probation_period_days`, run fresh for this document). Its design is directly relevant and is reused extensively in §7 below: a `first_seen_period: u64` sibling-array field (same shape as `network_attribution`), a **k-th-order-statistic** aggregation rule (deliberately *not* `lower_median()`, because a monotonic numeric fact under adversarial minority pressure needs different math — the ADR explicitly warns future maintainers not to conflate the two justifications), consumed as a hard `.filter()` exclusion — never as a multiplicative weight, because the existing weighting chain's `.max(1.0)` floor (`path_selection.rs:356`) would silently neutralize a probation attempt if wired in that way. A new `probation_period_days` (default 7) parameter was scoped for `PARAM_DEFAULTS`.

### 3.5 PG-5 authority model (Admin DA + Trust Anchor)

Architecturally the right shape for this task, but **100% DEV/TEST ONLY** — gated behind `dev-fixtures`, no production relay-submission endpoint exists anywhere (`relay_publish.rs`'s own doc comment states this explicitly), `run_pg5_round` (the function tying one admin→trust-anchor round together) is `#[cfg(test)]`-gated — reachable only from `cargo test`, not from any built binary at all. This was independently re-confirmed multiple times earlier this session (see `document/AUTHORITATIVE_NODE_INSTALLATION_AND_OPERATIONS.md` Part 13).

Two facts make PG-5 a strong *architectural* fit despite its immaturity:

- **`intake::ingest_relay_descriptor`** (`intake.rs:53-72`) checks only `desc.verify()` (dual-signature) — a clean, minimal, single-purpose gate that a parallel "ingest operator delegation certificate" function could mirror exactly.
- **The trust anchor's `policy` closure** — `validate_candidate(..., policy: impl Fn(&ConsensusDocument) -> Result<(), String>)` (`dev_trust_anchor.rs:245`), invoked as step 19 of 21 (`dev_trust_anchor.rs:353`), *after* the load-bearing byte-compare re-derivation check and the validity-window check, *before* the document is allowed to reach `sign()`. This is a real, already-built extension point for exactly the kind of rule this task needs ("reject if this operator already has ≥ N nodes," "reject if this relay hasn't been listed ≥ 168 periods") — expressible purely as a function of the already-aggregated `ConsensusDocument`, with **zero modification to the 20-step core validation contract**.

### 3.6 `TrustedAuthority`/`TrustedAuthoritySet` as an operator-identity template

`TrustedAuthority { key_id: String, ml_dsa65_pk_hex: String, ed25519_pk_hex: String, revoked: bool }` (`trust.rs:60-68`) carries no authority-specific assumption in the type itself — no role tag, no authority-only field. It has **already been reused twice** in this exact codebase for two structurally distinct roles (admin-DA roster and trust-anchor roster), deliberately kept as separate, never-merged `TrustedAuthoritySet` instances (`dev_trust_anchor.rs:390-394`), with a dedicated test (`test_25_trust_anchor_key_separation`) proving cross-role signature incompatibility despite the shared struct shape. This is direct, proven precedent for a **third** roster — an operator-identity roster — using the identical pattern.

### 3.7 ADR 0010 — network attribution, as a general pattern

The implemented (not just designed) pattern is: each DirAuth independently computes a derived fact from data it already has (never relay-self-declared), the fact travels as a sibling array keyed by fingerprint (never a `RelayListing` field, keeping the frozen core schema untouched), aggregation is by **k-subset agreement** (≥ k voters must agree byte-identically), and **failing to reach quorum on this one axis never removes the relay from `relays[]`** — it's "axis-only omission," proven by test (`na_vector_disagreement_below_quorum`). This is the template for any new *categorical* DirAuth-attested fact (e.g., "this relay's operator delegation is currently valid"); ADR 0011's k-th-order-statistic is the template for any new *monotonic numeric* fact (e.g., "periods elapsed since first listing"). Both are schema-additive, not schema-breaking.

### 3.8 Node installation / identity (`node_install.rs`) — unchanged, reused as-is

`zero node install --type <role> --bind <addr>` generates four keypairs locally (Ed25519, ML-DSA-65, X25519, ML-KEM-768), key-protects them with Argon2id/XChaCha20-Poly1305 (Unix, passphrase-gated) or DPAPI (Windows), writes `node.toml`, generates and enables systemd units. **The authority never sees any of these private keys, today or in this proposal** — this exact mechanism is reused unchanged.

### 3.9 npm/installer infrastructure

`package.json`/`server.js` at repo root are an unrelated Express-based web-dashboard mockup (`visualization/index.html` with hardcoded fake node data) — no `bin` field, no subprocess/FFI bridge to the real `zero` Rust binary (`server.js` grepped clean of `spawn`/`exec`/`child_process`). **No npm-installable `zero-node` package exists in any form.** Separately, and directly useful: `install.sh`/`install.ps1` (fixed earlier this session) already implement exactly the "download, checksum-verify, run `zero node install`" flow an npm launcher would need to shell out to — this is a genuinely reusable, already-working foundation.

### 3.10 Monitoring / capacity measurement

Three tiers, only one production-adjacent:

- `node_monitor.rs`/`metrics.rs`: real, continuous, but **unsigned, self-reported** Prometheus-style HTTP endpoints, consumed by nothing beyond an operator's own dashboard.
- `operational_monitor.rs`: a **one-shot** readiness-report generator (PASS/PARTIAL/FAIL), not a background process, not signed, not consumed by admission.
- `dirauth/dev_measure.rs`'s `probe_capacity_dev_test_only`: the **only** signed (dual ML-DSA-65+Ed25519), periodic (background loop, `probe_interval_secs`), consensus-vote-feeding measurement in the codebase — but explicitly disclaimed in its own doc comment as a TCP-echo round-trip, "typically loopback or a LAN," never the real V3 wire protocol, "not, and must never become, a basis for slashing," and gated behind `dev-fixtures`.

**No multi-day rolling uptime/crash-rate tracking exists anywhere.**

### 3.11 Generic persistence

`payments_bprime/persistence.rs`'s `DurableStore<T: Clone>` trait and its `FileDurableStore<T>` implementation (atomic temp-file+fsync+rename writes, advisory directory lock, fail-closed on corruption) are **genuinely type-generic at the API level** — no B′-specific bound anywhere in the trait/impl signatures. It could store a new `CandidateEnrollmentState` record with zero changes to `persistence.rs` itself. The only real work is relocating it out from under the `payments_bprime` module (currently a submodule there) and rewording its B′-flavored doc comments/panic messages.

### 3.12 Directory/bootstrap swap for a quarantine network

`--dir <url>` is resolved once at process start (`main.rs:124-129`) and is **not** live-swappable — redirecting a running node to a different directory endpoint requires a restart with a new flag value. This is a real but manageable constraint: a node moving from quarantine to main network needs a restart (or an explicit reload mechanism, itself new work) to pick up the new endpoint. There is no existing isolated DHT keyspace/namespace concept for a "quarantine" network — the DHT (`--directory=dht`) is one global keyspace.

---

## 4. Proposed Lifecycle

```
1. Operator enrollment (KYC, off Zero's core trust computation)
2. Enrollment credential issuance (signed, time-bounded, single-use)
3. Local key generation (operator keypair, once; node keypair, per node)
4. Delegation certificate: operator signs "this node key is mine" — submitted to Admin DA
5. Admin DA ingest + vote (mirrors existing relay-descriptor intake exactly)
6. Trust Anchor: independent re-derivation + policy closure check
     (operator's delegation count <= N? node not already admitted elsewhere? etc.)
7. Quarantine consensus document publication (separate aggregate() call, separate --dir)
8. Node runs in quarantine: synthetic/self-traffic only, monitored
9. Probation clock: first_seen_period-style sibling field, k-th-order-statistic aggregated
10. At >= probation_period_days AND health signals pass: trust-anchor policy admits
       the relay's fingerprint into the MAIN consensus document (second, larger aggregate())
11. Node now serves real user traffic, indistinguishable on the wire from any other relay
12. Ongoing: reputation/blacklist/manual revocation can suspend or revoke at any time
13. Revocation propagates via the EXISTING revocations[] mechanism, already tested end-to-end
```

---

## 5. Operator Identity Model

Five distinct layers, deliberately never collapsed into one identity:

| Layer | What it is | Persistent? | Rotatable? | Revocable? | Public? |
|---|---|---|---|---|---|
| Human/Legal Identity | Government ID, legal name, address — lives at the KYC provider only | N/A (external system) | N/A | N/A (KYC provider's own policy) | Never |
| Verified Operator Record | Authority-side record: KYC-provider reference + "verified" boolean + minimal non-identifying attributes (region, verification date) | Yes, authority-side DB (new component) | N/A | Yes (flags the record; does not delete audit trail) | Never |
| Operator Cryptographic Identity (`OperatorID`) | A `TrustedAuthority`-shaped roster entry: `operator_id`, dual pubkeys (ML-DSA-65 + Ed25519), `revoked: bool` | Yes, long-lived by design | Operator can rotate the *keypair* while keeping the same `operator_id` (a re-delegation event) | Yes — flips `revoked`, propagates to all delegation certs | The public key/`operator_id` may be public (an opaque identifier); the KYC linkage behind it is never public |
| Node Identity | Existing `NodeIdentity` (4 keypairs), generated locally exactly as today | Yes, per-node | Reinstall generates a new one; old one can be revoked independently | Yes — existing `revocations[]` mechanism, unchanged | Yes, as today (public relay descriptor) |
| Network Membership | New consensus sibling field: candidate/quarantine/admitted/suspended/revoked, plus probation-elapsed tracking | Consensus-period-scoped (recomputed, not stored as history) | N/A | Directly is the revocation state | Yes — this is exactly the kind of fact ADR 0010/0011's pattern already puts in public consensus |

**Key design property (directly answers the task's stated goal):** an operator can replace a compromised or retired node without losing their verified-operator relationship — revoking a `NodeIdentity`'s descriptor (existing mechanism) does not touch the `OperatorID`'s roster entry or its delegation count. Conversely, revoking an `OperatorID` (operator misbehavior, KYC fraud discovered post-hoc) should cascade to revoke every node currently delegated under it — a new, one-directional propagation this design must implement (§9).

---

## 6. Node Identity Model

Unchanged from today. `node_install::generate_identity` already produces exactly what's needed: Ed25519 + ML-DSA-65 (dual signing), X25519 + ML-KEM-768 (handshake). The only proposed addition is a **new artifact alongside** the existing self-signed `RelayDescriptor`: a delegation certificate, signed by the *operator's* key over the *node's* public identity (fingerprint), submitted once at enrollment time and re-validated whenever the node's descriptor changes materially. This does not touch the descriptor's own wire format or signing — it is a second, independent signature by a second, independent key, submitted as its own artifact.

---

## 7. KYC Boundary

**Preferred model:** initially manual verification (option D) with a defined path to option A (external KYC provider integration) as volume grows; option B (an internal verification service) is explicitly discouraged — Zero Protocol has no compliance/legal infrastructure today and building one is a materially different, non-engineering undertaking (see §18, Legal/Privacy Boundary — marked as governance, not engineering).

**Data boundary, precisely:**

| Data | Authority stores | Installer receives | Node stores | Ordinary network nodes see | Public directory exposes |
|---|---|---|---|---|---|
| Raw KYC documents / legal name / address / ID numbers | **No** (stays at KYC provider only) | No | No | No | No |
| KYC-provider reference ID + "verified" boolean + verification date | Yes (new, access-controlled DB) | No | No | No | No |
| Operator public key(s) | Yes (roster entry) | Yes (generated locally, only public half ever sent) | No | Possibly (opaque identifier, if delegation-count auditability requires it) | Possibly, as an opaque key, never linked to a name |
| Coarse region (§17) | Yes, if collected | No | Possibly (self-reported, non-authoritative) | Possibly, following ADR 0010's existing AS/provider/country precedent | Possibly, coarse only |
| Node identity keys / descriptor | N/A (relay-generated) | N/A (generated by installer, never sent) | Yes (as today) | Yes (as today) | Yes (as today) |
| Enrollment/admission token | Issued, tracked for single-use | Received once, exchanged immediately | No (not retained after exchange) | No | No |

The model, exactly as the task requested:
```
KYC system  →  "operator verified"  →  cryptographic admission credential
```
never
```
KYC documents  →  Zero node
```

---

## 8. Anti-Multi-Node Mechanism

**Recommended mechanism: cryptographic operator-to-node delegation, count-capped by the trust-anchor policy closure.** Evaluated against the task's own list:

| Model | Verdict |
|---|---|
| IP address alone | **Rejected** — explicitly excluded by the task; also trivially defeated by any operator with multiple connections/VPNs, and actively harmful to legitimate operators behind CGNAT |
| MAC address alone | **Rejected** — explicitly excluded; spoofable, and meaningless across a fleet of cloud VPS instances (the codebase's own `deploy_nodes.sh` already targets remote VPS hosts, not physical machines) |
| Invasive hardware/machine fingerprinting | **Rejected** — not proposed; would conflict with running relays on ordinary rented VPS infrastructure (as this project already does) and adds a privacy/security liability with no real anti-Sybil benefit against a determined operator renting N separate VPSes |
| **Cryptographic operator-to-node delegation, count-capped** | **Recommended.** The operator's own key signs a delegation certificate per node; the trust-anchor `policy` closure (already-existing extension point) rejects any additional delegation once the operator's admitted+quarantined count reaches `N`. This binds the limit to the *verified identity*, not to any physical/network attribute — the only way to exceed it is to pass KYC verification again as a distinct human/entity, which is a KYC-provider-side Sybil-resistance question, not something this codebase's cryptography can solve alone (see Threat Model, §19, items 3/10). |
| Role-specific limits (e.g., N guards, M exits) | Directly supported by the same mechanism — the policy closure can apply separate counters per `role` on the delegation certificate. |
| Geographic/regional limits | Supported the same way, using the coarse-region data from §17, **as an additional axis**, not a replacement for the cryptographic count. |
| Capacity-based limits | Possible once a production-grade capacity prober exists (§10) — not available today. |
| Authority-approved exceptions | The policy closure can special-case a roster of pre-approved `operator_id`s (e.g., known infrastructure providers) with a raised `N` — this requires no new mechanism, just a richer policy function. |
| Admission leases (time-bounded, renewable) | Complementary, not alternative — see §5's `Network Membership` layer; a lease-style expiry can be layered onto the delegation certificate's validity window. |

---

## 9. Enrollment Token / Credential Model

**Recommendation: temporary single-use enrollment token → locally-generated keys → signed admission credential.** Comparing the task's six options:

| Option | Verdict |
|---|---|
| 1. Administrator-generated permanent password | **Rejected**, per the task's own stated preference, and because `admission.rs`'s existing token model already has exactly this weakness (permanent shared secret, string-equality, no expiry) — a weakness not to carry forward. |
| 2. Temporary enrollment token | **Recommended as the entry point** — short-lived, tied to one completed KYC verification session. |
| 3. One-time activation code | **Recommended, combined with #2** — the token is redeemed exactly once. |
| 4. Signed admission credential | **Recommended as the output** — what the token is exchanged *for*: a signed artifact binding the locally-generated operator/node public key(s) to the verified operator record. |
| 5. Public/private key enrollment | **Recommended, foundational** — the operator's and node's keypairs are both generated locally; only public halves are ever transmitted. |
| 6. Device-bound key generation | Not recommended as a *requirement* (would reintroduce hardware-fingerprinting concerns from §8) but naturally happens anyway since `node_install::generate_identity` already runs on the target machine — device-locality is a side effect of local keygen, not a separate enforced property. |

**Flow:** enrollment service issues a token bound to one KYC session → installer generates operator key (first enrollment) and/or node key (every install) locally → installer presents the token once to the enrollment service, receiving back a signed delegation/admission credential referencing the *public* keys it just generated → token is discarded, never reusable. The authority at no point sees, requests, or needs any private key — exactly matching `node_install.rs`'s existing guarantee, extended one layer up to the operator key.

---

## 10. npm / Installer Architecture

**Verdict: an npm package is appropriate as a thin UX launcher, never as the node itself.**

Correct separation of concerns:

```
npm installer (zero-node, new)
    - "npx zero-node enroll"
    - opens a browser to the enrollment service's URL
    - polls/receives the enrollment token
    - downloads + checksum-verifies the real `zero` binary
      (reusing install.sh/install.ps1's already-fixed logic)
    - shells out to: zero node install --type <role> --bind <addr> --enrollment-token <token>
         (a new, minimal CLI flag — see below)
    - reports success/failure back to the user

Zero CLI (existing `zero` binary, minimally extended)
    - new: accepts --enrollment-token on `zero node install`
    - existing: generate_identity(), key-protect, node.toml, systemd units — UNCHANGED
    - new: on receiving a token, makes ONE network call to the enrollment service to
      exchange (token, newly-generated public keys) for a signed admission credential,
      stored alongside node.toml
    - existing: normal `zero node <addr> <level> --type <role> --dir <url>` to run —
      UNCHANGED, except --dir now points at the quarantine endpoint initially

Enrollment Service (new, NOT part of this Rust crate)
    - KYC integration (external provider or manual review queue)
    - issues/redeems enrollment tokens
    - issues signed delegation/admission credentials
    - stores the Verified Operator Record (never raw KYC docs long-term, per §7)

Authority (PG-5: Admin DA + Trust Anchor, extended)
    - Admin DA: new intake function mirroring ingest_relay_descriptor, for delegation
      certificates instead of relay descriptors
    - Trust Anchor: existing policy closure enforces the N-node cap, probation-elapsed
      check, and any regional/role limits

Node runtime (zero node <addr> ...)
    - UNCHANGED — the actual relay process has no awareness of any of the above;
      it just runs against whichever consensus document its --dir currently serves
```

This mirrors the task's own required separation exactly: npm installer ≠ Zero CLI ≠ enrollment service ≠ authority ≠ node runtime — five genuinely distinct components, only one of which (the CLI's `--enrollment-token` flag and its one network call) touches the existing Rust binary at all, and that touch is additive, not a modification of any existing code path.

---

## 11. Quarantine Network Model

**Recommended name: Probationary Network** (avoids "quarantine"'s disease connotation while staying precise; "Staging Network" is also acceptable — this is a naming choice, not an architectural one).

Represented as a **second, separately-published consensus document** — produced by calling the existing, unmodified `aggregate()` function a second time against a partitioned vote-input set (relays whose delegation certificate is valid but whose probation clock hasn't elapsed), served at a distinct `--dir` endpoint. `aggregate()` itself needs zero code changes for this — the partitioning decision happens in vote construction, upstream of the function.

| Question | Answer |
|---|---|
| What traffic may it relay? | Recommend: **synthetic/self-generated test traffic and the operator's own traffic only** — not real third-party user circuits — during the probation window, mirroring the task's own suggested restriction. |
| What traffic may it NOT relay? | Real user circuits from the main client population — the probationary document should never be advertised to ordinary clients as a usable Guard/Mix/Exit. |
| Can it serve real users? | No, by design, during probation. |
| What measurements does it perform? | Reachability/uptime (extend `node_monitor.rs`'s existing counters), a production-grade signed capacity probe (§10 of the gap table — needs building, see §3.10), and passive reputation/blacklist signals (`reputation.rs`, already real). |
| What authority controls it? | The same Admin DA/Trust Anchor pair, via a second `aggregate()` call and the same trust-anchor policy closure — no separate authority needed. |
| How does membership expire? | Governed by the probation-elapsed sibling field (§3.4/§12) — once satisfied, the *next* trust-anchor round includes the relay's fingerprint in the *main* document's vote-input set instead of the probationary one. |

---

## 12. 7-Day Probation Model

**Is exactly 7 days technically justified?** No fixed number is inherently justified by anything in this codebase — it is a policy choice. The architecture should support **configurable, role-specific probation duration**, not hardcode 7 days:

- Represent it as a new `probation_period_days` consensus parameter (exactly as ADR 0011 already scoped, `PARAM_DEFAULTS`-shaped, default 7) — changeable by governance without a wire-format change, since `params: BTreeMap<String, u64>` already exists on `ConsensusDocument` (`consensus.rs:104`) as a general-purpose parameter bag.
- Role-specific duration (e.g., Exit nodes probated longer than Guards, given their higher-trust position) is a straightforward extension: multiple params (`probation_period_days_guard`, `..._mix`, `..._exit`) or a small role-keyed map, both fitting the existing `params` field shape without any schema change.

**What should be measured — grounded in what this codebase can actually collect today, extended only where explicitly marked:**

| Metric | Automatic today? | Signed today? | Feeds a decision today? | Recommendation |
|---|---|---|---|---|
| Uptime/reachability | Partial (`node_monitor.rs` self-reported; `dev_measure.rs` does real TCP probing) | Only `dev_measure.rs`'s output | Only in dev-fixtures PG-5 | Graduate `dev_measure.rs`'s *pattern* (signed, periodic, DirAuth-attested) to a production capability probing the real V3 wire protocol, not a TCP echo |
| Bandwidth/capacity | `dev_measure.rs` (dev-only, explicitly not slashing-grade) | Yes, within dev-fixtures | Yes, within dev-fixtures | Same — needs production-grade replacement before real use |
| Latency | `node_monitor.rs`/`metrics.rs` track some counters, self-reported | No | No | Usable as a soft signal only until externally attested |
| Protocol compliance / malformed-traffic handling | Not measured as a time series anywhere | — | — | New: a probationary-network prober sending adversarial/malformed test traffic and recording pass/fail is genuinely new work |
| Crash rate / restart-recovery | **Does not exist anywhere** | — | — | New — would need a durable counter (via the reusable `DurableStore`, §3.11) incremented on process restart detection |
| Fail-closed behavior | Verified at the protocol/test-suite level (CLAUDE.md's own invariant), not measured per-deployment | — | — | Out of scope for per-node probation; this is a code-correctness property, not an operational one |
| Reputation / abuse reports | `reputation.rs` — real, wired, per-node | No | No (local only) | Usable as-is as a soft signal; a hard "blacklisted" flag during probation is a reasonable automatic-reject input to the trust-anchor policy |
| Geographic diversity | ADR 0010's `network_attribution` — real, DirAuth-computed, signed, aggregated | Yes | Yes (for path-diversity scoring) | Directly reusable, same pattern |

**Do not invent metrics this project cannot actually collect** — the task's own instruction. The honest current state is: exactly one metric category (bandwidth/capacity via `dev_measure.rs`) has a signed, periodic, consensus-feeding implementation, and it explicitly disclaims production-readiness. A real probation system needs at least uptime/reachability and protocol-compliance probing built to that same standard before probation decisions can be called cryptographically trustworthy rather than merely "informational."

---

## 13. Authority Responsibilities

```
Operator Verification Authority (NEW — thin, KYC-adjacent, not part of PG-5)
        |
        | issues: enrollment tokens, Verified Operator Records
        v
Admin DA (existing PG-5 role, extended)
        |
        | new: ingest delegation certificates (mirrors ingest_relay_descriptor)
        | existing: ingest relay descriptors, produce vote
        v
Trust Anchor(s) (existing PG-5 role, extended)
        |
        | existing: independent re-derivation + byte-compare (unmodified)
        | NEW policy closure logic: enforce N-node cap, probation-elapsed,
        |   role/region limits — using the ALREADY-EXISTING extension point
        v
Directory / Consensus (existing, extended)
        |
        | existing: main ConsensusDocument (unchanged schema, mostly)
        | NEW: probationary ConsensusDocument (second aggregate() call)
        | NEW: probation-elapsed sibling field (new ADR, ADR 0010/0011-shaped)
        v
Network membership (Guard/Mix/Exit nodes, clients)
```

**Who does what, precisely:**

| Responsibility | Who | Mechanism |
|---|---|---|
| Verify operator (KYC) | Operator Verification Authority (new) | External KYC provider or manual review |
| Approve node (delegation valid, under cap) | Admin DA (intake) + Trust Anchor (policy closure) | Existing intake pattern + existing policy extension point |
| Issue membership credential | Trust Anchor, as part of signing the (probationary or main) consensus document | The relay's *presence in the signed document* already **is** the membership credential — no separate artifact needed beyond the existing consensus mechanism |
| Publish node | Trust Anchor / merge process | Existing publication server pattern |
| Revoke node | Any authority holding the roster, via the existing `revocations[]` carry-forward mechanism | Existing, tested (`f031_revocation_wiring_tests`) |
| Monitor node | New production-grade prober (§12), Admin DA-operated, mirroring `dev_measure.rs`'s role | New component, existing pattern |
| Override/reject | Trust Anchor's policy closure — a human-reviewable, auditable function, not a black box | Existing extension point |
| Audit trail | Every vote/candidate/signature is already dual-signed and, per PG-5's design, independently re-derivable — extend this unchanged to delegation certificates | Existing pattern |
| Quorum/threshold | `k = ⌊n/2⌋+1`, independently for the Admin pool and Trust pool, exactly as today (`dev_pg5_config.rs`) | Existing, unchanged |

**Deliberately not centralized**: KYC/human verification stays in a separate, upstream service — it never becomes part of the DirAuth trust computation itself. The DirAuth pipeline only ever sees "this public key has a valid, count-capped delegation from a verified operator" — a cryptographic fact, not a KYC fact.

---

## 14. PG-5 Compatibility

Structurally excellent fit (see §3.5) — but building this system *on* PG-5 means it inherits every one of PG-5's existing, already-documented production gaps: no production relay-submission channel, no production key custody, governance-gated authority headcount, `run_pg5_round` unreachable outside `cargo test`. **This is not a flaw in the admission design — it is a pre-existing, separately-tracked gap** (see `AUTHORITY_AND_CONSENSUS.md`, `document/AUTHORITATIVE_NODE_INSTALLATION_AND_OPERATIONS.md` Parts 19-21) that this proposal does not need to solve, but cannot avoid depending on. **The admission system cannot reach real production before PG-5 itself does.**

---

## 15. Membership Lifecycle

```
enrolled (delegation certificate accepted by Admin DA, node key registered)
    |
    v
probation (fingerprint in the probationary ConsensusDocument only)
    |
    | probation_period_days elapsed AND health signals pass
    v
admitted (fingerprint in the MAIN ConsensusDocument, serves real traffic)
    |
    +--> suspended (temporary — trust-anchor policy or reputation blacklist excludes
    |       from next aggregate() round without adding to revocations[]; reversible)
    |
    v
revoked (fingerprint added to revocations[], write-once, carry-forward, NOT reversible
          via the existing mechanism — matches CLAUDE.md's "no un-revocation" design)
```

`suspended` is proposed as **new** — today's schema only has "in `relays[]`" or "in `revocations[]`," nothing reversible in between. The cleanest implementation: a suspended relay simply fails the trust-anchor policy closure on the *next* round (excluded from `relays[]` for that period, without being added to the write-once `revocations[]`) — this requires no new field, just a policy decision, and is naturally reversible by including it again once the suspension condition clears.

---

## 16. Revocation

**Propagation** (using entirely existing, already-tested machinery):

```
Revocation decided (authority, or automated reputation blacklist crossing a threshold)
    |
    v
Fingerprint added to ConsensusDocument.revocations[]  (existing, tested)
    |
    +---> Directory: nodelist_from_consensus() sets RemoteNode.revoked   (existing)
    |
    +---> Guards/Mixes/Exits: path_selection.rs excludes via
    |       .filter(|n| n.online && !n.revoked) at all 8 call sites      (existing)
    |
    +---> Clients: same consensus-consuming path, same filter            (existing)
    |
    +---> The node itself: has no special awareness — it simply stops
            being selected into new circuits network-wide               (existing)
```

**Can a revoked operator create another node?** With the cryptographic count cap alone: the *revoked operator's own key* can no longer sign a delegation Admin DA will accept (revoked roster entries are excluded, same pattern as `TrustedAuthoritySet` filtering). But **nothing in this Rust codebase can stop a revoked human from re-enrolling under a fresh KYC identity** — that is fundamentally the KYC provider's Sybil-resistance responsibility, not a cryptographic one. This must be stated plainly rather than implied away: **the cryptographic layer only enforces "one delegation key → N nodes"; it cannot enforce "one human → one delegation key" on its own.** Real anti-Sybil strength depends on the KYC provider's own duplicate-identity detection.

---

## 17. Geolocation Handling

**Prefer coarse region over precise address, per the task's own instruction.** Recommended placement:

| Data | Where it belongs |
|---|---|
| Precise residential address (if collected for KYC/legal reasons at all) | KYC provider only — never reaches the authority's Verified Operator Record, never reaches any node, never reaches consensus |
| Coarse region/country (operator-declared, for diversity/limit purposes) | Verified Operator Record (authority-private), possibly surfaced as an input to the delegation-count policy (§8's regional limits) |
| Country/AS/provider (relay-level, network-observed) | **Already exists and is public**, via ADR 0010's `network_attribution` — DirAuth-computed from the relay's own dual-signed endpoint, never self-declared, already in the public consensus document |

Do not conflate operator-declared coarse region (a KYC/compliance input, private) with ADR 0010's network-observed attribution (already public, already DirAuth-attested, already serving path-diversity, not operator-identity purposes). Keeping these separate avoids accidentally linking a public, per-relay network fact to a private, per-operator KYC fact.

---

## 18. Privacy Boundary (Engineering Only — Not Legal Advice)

| Control | Recommendation |
|---|---|
| PII minimization | Authority never stores raw KYC documents past the verification transaction; only a provider reference ID + boolean + minimal derived attributes persist |
| Encryption at rest | Verified Operator Record store must use the same class of protection this codebase already applies to identity secrets (`key_protect.rs`'s Argon2id/XChaCha20-Poly1305 pattern is a reasonable template, though this is a new database, not a key file) |
| Access separation | KYC service, Verified Operator Record store, and DirAuth trust computation should be three separately-privileged systems/processes — a compromise of the DirAuth signing key must not expose KYC data, and vice versa |
| Retention period | A governance decision (§29), not an engineering one — but the architecture should make short retention *possible* (no design choice here should force indefinite raw-KYC retention) |
| Audit trail | Every admission/revocation decision should be as auditable as PG-5's existing consensus mechanism already makes relay admission — dual-signed, independently re-derivable |
| Deletion workflow | New, and must be designed alongside the KYC provider integration — out of scope for this Rust codebase's architecture beyond ensuring no raw PII is duplicated into it in the first place |
| Breach containment | The layered identity model (§5) is itself a containment control — a Verified Operator Record breach exposes operator-to-node linkage, never raw KYC docs (those never lived there); a node-key compromise never exposes operator identity at all |
| KYC/network separation | **Structural, not optional** — the KYC service and enrollment service must be architecturally incapable of writing directly into the consensus/directory data plane; they only ever produce inputs (delegation certificates, tokens) that pass through the existing intake→vote→aggregate→sign pipeline like any other artifact |

---

## 19. Threat Model

| # | Threat | Protection | Current implementation support | Missing component |
|---|---|---|---|---|
| 1 | Fake identity at KYC | KYC provider's own liveness/document verification | None (no KYC integration exists) | Entire KYC boundary |
| 2 | Stolen identity used to enroll | KYC provider's own anti-fraud tooling | None | Entire KYC boundary |
| 3 | Multiple accounts by the same person | KYC provider's duplicate-detection (biometric/document dedup) | None | Entire KYC boundary — **this codebase's cryptography cannot solve this alone** (§16) |
| 4 | Stolen enrollment token | Single-use, short-lived tokens; invalidate-on-issue if reported stolen before redemption | Partial — `admission.rs`'s token model has neither property today; must not be reused as-is | New enrollment-service token semantics |
| 5 | Leaked installer token | Same as #4 — bound to one redemption, useless after first exchange | Same gap | Same |
| 6 | Compromised node | Existing, tested revocation (`revocations[]` → `path_selection.rs` exclusion) leaves operator identity intact | **Fully supported today** | None |
| 7 | Compromised operator machine | Operator key compromise → revoke the `OperatorID` roster entry → cascades to all delegated nodes (§5) | Roster/revoked pattern exists (`TrustedAuthority`); cascade logic is new | Cascading revocation propagation (new) |
| 8 | Malicious operator (intentional abuse) | Reputation/blacklist signals feed the trust-anchor policy closure as a suspend/reject input | `reputation.rs` exists and is real; the policy-closure wiring to it is new | Policy-closure integration with reputation |
| 9 | Revoked operator re-enrolling | Cryptographic key revocation prevents the *same key* from re-delegating | **Only partial** — a fresh KYC pass under the same or different identity defeats this; fundamentally a KYC-side gap (#3) | KYC-side Sybil resistance |
| 10 | Sybil attack (many fake operators) | KYC verification cost/friction + cryptographic per-operator node cap | Node cap mechanism proposed (§8); KYC friction is external | KYC boundary, delegation-cap enforcement |
| 11 | Authority compromise (Admin DA or Trust Anchor key) | Same threat PG-5 already has to solve for relay admission generally — k-of-n threshold, independent re-derivation | Existing PG-5 design (dev/test maturity) | Production PG-5 deployment (pre-existing, larger, separately-tracked gap) |
| 12 | KYC provider compromise | Minimize what Zero stores from KYC (§7) so a provider breach doesn't cascade into Zero's own systems; provider selection/vetting is a governance decision | None (no provider integrated yet) | Provider vetting, minimal-data-retention discipline |
| 13 | Privacy leak from public directory | Keep KYC/PII data structurally out of anything that ever reaches consensus or descriptors (§7's data-boundary table) | Directory/consensus schema is already frozen and narrowly scoped; the discipline is in *not adding* PII fields to it | Design discipline, enforced by ADR review (CLAUDE.md rule 2: "no `spec/` change without an ADR") |
| 14 | Operator-to-node linkability leak | The layered identity model is itself the mitigation — node traffic carries no operator-identifying data on the wire, only the existing relay descriptor fields | Existing wire format already carries no operator data (confirmed: `RelayDescriptor`/`NodeAd` have no operator field) | Must remain true as new fields are added — an explicit constraint on the new schema work |
| 15 | Impersonation of authority | Existing dual-signature (ML-DSA-65 + Ed25519) verification against a known `TrustedAuthoritySet` — unchanged | **Fully supported today** for the authority layer; extending to an Operator Verification Authority needs the same pattern applied to a new roster | New roster following the existing pattern |
| 16 | Replay of enrollment credentials | Enrollment tokens single-use and time-bounded (§9); delegation certificates should carry a freshness/period binding, mirroring `intake.rs`'s existing freshness discipline for relay descriptors (noted: the *reusable* `intake::ingest_relay_descriptor` primitive itself does not check freshness — that logic currently lives one layer up, in `DevAdminDaState::submit_descriptor`'s dev-only wrapper — a production delegation-intake function would need its own freshness check, not inherited for free) | Partial precedent exists one layer up (dev-only) | Freshness/replay checks in the new delegation-intake function |

---

## 20. Data Flow (consolidated)

```
Human ---(KYC docs, never stored beyond verification txn)---> KYC Provider
                                                                    |
                                                          (verified: yes/no)
                                                                    v
Human <---(enrollment token, single-use)--- Operator Verification Authority
  |                                             ^
  | runs installer locally                      | (Verified Operator Record:
  v                                              |  reference ID + boolean +
Installer: generates OperatorID keypair          |  coarse region, encrypted)
  (once) + NodeIdentity keypair (per node)       |
  |                                              |
  +---(token + operator pubkey + node pubkey)----+
  |
  v
signed delegation certificate (operator key signs node key)
  |
  v
Admin DA: intake (mirrors ingest_relay_descriptor) ---> vote
  |
  v
Trust Anchor: independent re-derivation + policy closure
  (N-node cap, probation-elapsed, region/role limits)
  |
  +---(fails)---> rejected, operator notified, no consensus entry
  |
  v (passes)
Probationary ConsensusDocument (separate aggregate() call)
  |
  | probation_period_days elapsed + health signals pass
  v
Main ConsensusDocument (existing schema, mostly unchanged)
  |
  v
Clients / Guards / Mixes / Exits (existing, unmodified consumption path)
```

Note what never appears below the KYC Provider / Operator Verification Authority boundary: no raw KYC document, no legal name, no precise address, no ID number crosses into the Admin DA / Trust Anchor / consensus / node runtime layers at any point.

---

## 21. API / Service Boundaries

| Boundary | Direction | Carries |
|---|---|---|
| Human ↔ KYC Provider | Bidirectional | Raw KYC data (external system, out of this codebase's scope) |
| KYC Provider ↔ Operator Verification Authority | Provider → Authority | "verified: yes/no" + minimal reference, never raw documents |
| Installer ↔ Operator Verification Authority | Bidirectional | Enrollment token exchange; public keys only, ever |
| Installer ↔ `zero` binary (new CLI flag) | Local subprocess call | `--enrollment-token` value, locally, once |
| `zero` binary ↔ Admin DA (new network call) | Node → Admin DA | Delegation certificate (public keys + signature), mirroring existing descriptor submission shape |
| Admin DA ↔ Trust Anchor | Existing PG-5 mechanism | Votes, unchanged transport |
| Trust Anchor ↔ Directory/publication | Existing PG-5 mechanism | Signed `ConsensusDocument` (main + probationary), unchanged transport |
| Directory ↔ Clients/Relays | Existing `DirectoryClient` | Unchanged — this is the one boundary that must see **zero** difference from today's wire behavior |

---

## 22. Required New Components

1. **Operator Verification Authority / Enrollment Service** — KYC integration (or manual queue), token issuance/redemption, Verified Operator Record store. Entirely outside this Rust crate.
2. **Operator identity roster + delegation-certificate artifact + intake function** — new Rust module, reusing `TrustedAuthority`'s exact shape and `intake::ingest_relay_descriptor`'s exact pattern.
3. **Probation/quarantine consensus-schema extension** — a new ADR (extending ADR 0011's design, generalized from a single boolean window to enrolled/probation/admitted/suspended/revoked), a new sibling-array field, a k-th-order-statistic aggregation rule, a new `probation_period_days` parameter, and the corresponding `.filter()` exclusion in `path_selection.rs`.
4. **Production-grade signed periodic health/reachability prober** — graduating `dev_measure.rs`'s architecture (signed, periodic, vote-feeding) into something that actually probes the real V3 wire protocol and is not disclaimed as non-production.
5. **npm installer/launcher package** (`zero-node` or similar) — thin wrapper: browser-open, token receipt, binary download/verify (reusing `install.sh`/`install.ps1`), shell-out to `zero node install --enrollment-token`.
6. **Second, probationary consensus-publication path** — a second `aggregate()`/publication call against a partitioned vote set, served at a separate `--dir` endpoint.
7. **Cascading revocation from `OperatorID` to all delegated `NodeIdentity`s** — new propagation logic; the underlying per-node revocation mechanism is unchanged and already works.

---

## 23. Components That Can Be Reused As-Is

- `node_install::generate_identity` — local key generation, unchanged.
- `key_protect.rs` — at-rest key protection, unchanged (and, per the KYC data-boundary discipline, a reasonable pattern to imitate for the new Verified Operator Record store).
- `TrustedAuthority`/`TrustedAuthoritySet` — direct template for the operator roster.
- The trust anchor's `policy: impl Fn(&ConsensusDocument) -> Result<(), String>` closure — the primary admission-decision extension point, zero core-contract changes needed.
- `intake::ingest_relay_descriptor`'s pattern — template for a delegation-certificate intake function.
- ADR 0010's DirAuth-attested-sibling-array pattern — template for any new categorical fact.
- `aggregate()` — reusable unmodified for a second, probationary document, given a partitioned vote input.
- `path_selection.rs`'s `.filter(|n| n.online && !n.revoked)` pattern — template for the new probation-exclusion filter, at the same call sites.
- `revocations[]` end-to-end mechanism — reused unchanged for both node-level and (new) operator-cascade revocation.
- `payments_bprime/persistence.rs`'s `DurableStore<T>`/`FileDurableStore<T>` — reusable as-is (after relocation) for any new durable state (enrollment records, probation timers).
- `install.sh`/`install.ps1` + GitHub Releases pipeline (fixed this session) — direct foundation for the npm launcher's binary-fetch step.
- `dev_pg5_process.rs`'s interval-loop pattern — template for a new periodic prober's scheduling.
- `node_install.rs`'s systemd-timer-generation pattern — template for a new periodic prober's OS-level scheduling on Linux.

---

## 24. Migration Strategy

1. Build the Operator Verification Authority / enrollment service as a **standalone system**, integrating with the Rust codebase only via the new delegation-certificate intake API (§21) — no changes to existing node/client/relay code paths in this phase.
2. Land the new ADR (probation/quarantine schema extension) through the normal ADR process (CLAUDE.md rule 2), with test vectors written before implementation (CLAUDE.md rule 3), exactly as every other schema change in this codebase's history has been done.
3. Implement the probationary consensus-publication path as an *addition* alongside the existing main-consensus path — never replacing it, and never touching the frozen wire constants.
4. Graduate `dev_measure.rs`'s pattern into a production prober as an independent workstream, gated on PG-5's own production-readiness (§14) — this can proceed in parallel with 1-3 but cannot ship to real users before PG-5 does.
5. Build the npm launcher last, once the enrollment service and the extended CLI flag both exist to wrap.
6. At every step: no existing wire format, cryptographic primitive, or B′ behavior changes — this entire system is additive.

---

## 25. Implementation Phases

| Phase | Scope | Depends on |
|---|---|---|
| 0 | Write the new ADR for probation/quarantine schema + test vectors | Nothing (pure design) |
| 1 | Operator roster type + delegation-certificate type + intake function (library code, no network endpoint yet) | Phase 0's schema decisions for the fields it will eventually feed |
| 2 | Trust-anchor policy closure implementation (N-cap, probation check) — testable entirely with synthetic data, no real KYC needed | Phase 1 |
| 3 | Second `aggregate()` call + probationary publication endpoint | Phase 0-2 |
| 4 | Production-grade signed prober (independent track) | PG-5 production maturity (external dependency) |
| 5 | Enrollment service (KYC integration, token issuance) | Phase 1-3 (needs the intake API to call) |
| 6 | npm launcher | Phase 5 + existing installer scripts |
| 7 | End-to-end real multi-process testnet validation (mirroring this project's own established practice of never claiming a feature works without a real, multi-process test) | All prior phases |

---

## 26. Testing Strategy

Following this codebase's own established discipline (test vectors before implementation, real multi-process topologies over mocks, independent verification passes):

- **Unit**: delegation-certificate signing/verification, N-cap policy-closure logic (synthetic operator/node counts), probation-elapsed aggregation math (k-th-order-statistic, mirroring ADR 0011's own specified test shape).
- **Integration**: a real multi-process topology (Admin DA + Trust Anchor + several candidate relays, extending the existing `tests/pg5_*` pattern) exercising enroll → probation → admit → suspend → revoke end-to-end, with the probationary and main consensus documents both fetched and independently verified by a test client.
- **Adversarial**: attempt to exceed the N-node cap with a valid operator key (must reject); attempt to reuse a redeemed enrollment token (must reject); attempt to forge a delegation certificate without the operator key (must reject); attempt to skip probation by directly submitting to the main-document vote path (must reject); revoke an operator and confirm cascade to all delegated nodes.
- **Privacy**: confirm no PII/KYC data appears in any wire message, log line (respecting CLAUDE.md's forbidden-telemetry list), or consensus document field — a scripted grep-based check, following this project's own existing `scripts/check_privacy_log_fields.sh` precedent.

---

## 27. Operational Model

- Admin DA / Trust Anchor operation is unchanged from PG-5's existing (dev/test) operational model — same process types, same key-custody discipline, extended to a new intake type.
- The enrollment service is a new, separately-operated system (likely a small web service + queue), outside this repository's existing operational surface (`testnet/`, `deploy/`) — those directories remain scoped to the existing relay/authority fleet and should not be conflated with enrollment-service infrastructure.
- Probationary relays require monitoring capacity distinct from main-network relays (they're expected to fail/misbehave more often, by design — that's the point of probation) — operationally, this likely means a dedicated Admin DA instance or a clearly-separated probe fleet, not shared 1:1 with main-network measurement.

---

## 28. Security Controls

Summarized from §18-19: KYC/network structural separation, single-use time-bounded tokens (never permanent passwords), local-only private key generation at every layer (operator and node), cryptographic (not IP/MAC/hardware) anti-multi-node enforcement, existing dual-signature (ML-DSA-65 + Ed25519) verification extended unchanged to the new roster, existing write-once carry-forward revocation extended with a new cascading-from-operator path, and a hard architectural rule that no new field ever carries PII into the consensus/wire layer — enforced by the existing ADR-required-for-schema-change process (CLAUDE.md rule 2), which is itself a security control here, not just a process formality.

---

## 29. Governance Requirements

Explicitly **not** engineering decisions, flagged for a separate governance process (matching PG-5's own existing treatment of headcount/key-custody as governance-gated, per `AUTHORITY_AND_CONSENSUS.md`):

- Exact `probation_period_days` value and whether it should be role-specific.
- The per-operator node cap `N` (and whether it should vary by role/region/reputation tier).
- KYC provider selection, data-retention period, and jurisdiction/compliance posture (explicitly marked in the task as out of scope for engineering — deferred entirely here).
- Who operates the Operator Verification Authority (in-house team vs. contracted KYC processor vs. hybrid).
- Production PG-5 authority headcount and key-custody design — a pre-existing, larger, already-tracked governance item this proposal depends on but does not itself resolve.
- Appeals/dispute process for a rejected or revoked operator.

---

## 30. RESOLVED GOVERNANCE DECISIONS

**Status: resolved.** The seven open questions originally listed in this section (preserved below, unedited, for historical context) have each been converted into an explicit governance/architecture decision, validated against the current codebase, the current threat model, and the stated privacy principles. The authoritative decisions, their rationale, and their security/privacy/operational/Sybil/implementation implications live in:

**`zero_features/OPERATOR_ADMISSION_GOVERNANCE_POLICY.md`**

That document also resolves a further set of governance decisions this original open-questions list did not cover (operator classes, node-replacement rate limiting, operator-level revocation authority, public `OperatorID` disclosure, KYC re-verification/inactivity policy, membership lease/expiry policy, and others), and closes with a threat-model re-validation, a privacy re-validation, an operational-workload validation, and an implementation-readiness verdict.

Required ADRs before implementation may begin are tracked separately in **`zero_features/OPERATOR_ADMISSION_ADR_PLAN.md`**.

**Original open questions, preserved for historical reasoning (each now resolved — see the linked policy document's Canonical Decision Table, rows D1-D7, for the final answer to each):**

1. Should the N-node cap be a hard consensus-enforced number, or should it start as an off-chain/authority-side soft policy (easier to iterate) before hardening into the trust-anchor policy closure? *(Resolved: D1 — hard, consensus-parameter-enforced via the existing policy closure; initial N=5, global, subject to governance review.)*
2. Should probation-elapsed be purely time-based (168 hourly periods) or require a minimum number of *distinct* health-check successes, not just elapsed wall-clock time? *(Resolved: D2 — time + health (composition C); 7 days Guard/Mix, 14 days Exit; ≥3 independent health-check successes plus uptime/capacity/compliance thresholds.)*
3. Does the enrollment service need its own dual-signature (ML-DSA-65 + Ed25519) identity to be consistent with this codebase's "never a single classical signature for anything trust-relevant" posture, or is a conventional web-service TLS/OAuth model acceptable given it sits outside the anonymity-critical data plane? *(Resolved: D3 — hybrid; conventional web auth for the KYC-service interaction itself, but the only artifact Admin DA ever trusts cryptographically is the operator's own dual-signed delegation certificate — the enrollment service never becomes part of the trust root.)*
4. How should a legitimate operator recover from a lost operator private key (distinct from a compromised one) without re-doing KYC from scratch — is a KYC-provider-mediated re-attestation of the *same* verified human, binding a *new* operator key, an acceptable recovery path? *(Resolved: D4 — yes, re-attestation is the chosen path, human-gated, old key always revoked first, `operator_id` retained; an installer credential alone is explicitly insufficient to trigger recovery.)*
5. Should the probationary network's synthetic test traffic be generated by the Admin DA itself, by the operator's own client software, or by a dedicated third-party prober — each has different trust and cost implications. *(Resolved: D5 — hybrid; Admin DA-operated dedicated prober is primary, synthetic test-client traffic is secondary, operator self-test is permitted only as a non-sufficient informational signal.)*
6. Is a single global per-operator cap `N` sufficient, or does the abuse model actually require *both* a global cap and finer-grained role/region sub-caps from day one? *(Resolved: D6 — global only for v1, by explicit choice to avoid over-engineering an unproven mechanism; the policy closure is extensible to role/region sub-caps later without a schema change.)*
7. What is the actual, current relationship between this proposal and B′ payments' existing `GuardId`/per-Guard credential machinery — should an admitted, probation-cleared relay's `GuardId` (if B′ is ever enabled) be required to match its `NodeIdentity`, and does that require any new binding, or does it already fall out of both being derived from the same relay identity keys? *(Resolved: D7 — confirmed by direct source inspection that `GuardId` already equals the node's own relay identity keypair, with no operator concept anywhere in B′; no new binding is added, deliberately, to avoid creating a permanent public link between a KYC-verified identity and a payment-bearing relay identity.)*

---

## Feasibility Verdict

### **C — REQUIRES SIGNIFICANT AUTHORITY/IDENTITY ARCHITECTURE**

**Why not B (moderate extensions):** Five components have no existing analog at all in this codebase — an operator identity concept, a node delegation/membership credential, a quarantine/probation network state, a production-grade signed periodic prober, and any npm installer. "Moderate extension" would describe adding a field to an existing struct or a new CLI flag; this proposal needs new artifact types, a new roster, a new consensus-schema ADR, and an entirely new external service (KYC/enrollment) that doesn't exist in any form.

**Why not D (incompatible):** Every one of those five components has a **precedented, already-proven pattern to build on** — the `TrustedAuthority` roster shape (reused twice already), the trust-anchor `policy` closure (a real extension point built for exactly this kind of rule), the ADR 0010/0011 sibling-array schema pattern (implemented once, designed-but-not-built a second time, both directly transplantable), the `intake::ingest_relay_descriptor` pattern for a new artifact type, the generic `DurableStore<T>`, and a *working, already-fixed* binary-installer pipeline this session's own earlier work left in a genuinely good state. Nothing here fights the existing architecture; nothing here requires ripping out or redesigning anything that currently works.

**Why not A (fully compatible):** Because "fully compatible" would mean the lifecycle could be built with zero new components, which is plainly false — there is no operator concept, no admission credential, and no probation state anywhere in the current source.

The honest summary: this is a genuinely large body of new work, built on an unusually well-suited foundation. The core finding to carry forward is that **the extension points already exist and are well-designed** (the policy closure especially) — the work is building the new artifact types and the KYC/enrollment boundary around them, not fighting the existing consensus/authority machinery.

---

## Direct Answers to the 15 Required Questions

1. **Should the authoritative node/authority be the main admission point?** Yes for the cryptographic admission decision (Admin DA + Trust Anchor, extended) — but KYC verification itself must sit in a separate, upstream Operator Verification Authority, never merged into DirAuth's own trust computation.
2. **Should KYC information ever enter the normal Zero network?** No — never. Not the wire protocol, not the consensus document, not any node's local storage beyond a signed boolean-attestation credential.
3. **Should the installer receive a permanent password or a temporary enrollment credential?** A temporary, single-use enrollment token, exchanged once for a signed admission credential — never a permanent password.
4. **Should the node generate its own private key?** Yes, unconditionally, exactly as it already does today (`node_install::generate_identity`) — extended to the operator key as well.
5. **Can one operator be cryptographically limited to N nodes?** Yes, via a delegation-certificate count enforced in the trust-anchor's existing policy-closure extension point.
6. **Can a newly installed node be placed into a quarantine Zero domain?** Yes, via a second `aggregate()` call producing a separate consensus document served at a different `--dir` endpoint — the core aggregation function needs no modification.
7. **Can the existing PG-5 architecture govern admission?** Structurally, yes — but PG-5 itself is dev/test-only today with no production deployment, so admission built on it inherits that same non-production status until PG-5's own, separately-tracked production gaps are closed.
8. **Can the proposed 7-day probation be represented safely?** Yes, as a new consensus-schema sibling field (following ADR 0010/0011's precedented, un-implemented pattern) consumed as a hard exclusion filter — never as a multiplicative weight, per ADR 0011's own documented reasoning.
9. **Can an npm-based installer provide the desired UX?** Yes, as a thin launcher around the real `zero` binary and the already-fixed `install.sh`/`install.ps1` pipeline — an npm package cannot and should not try to be the node itself.
10. **What minimum new components are required?** Operator Verification Authority/enrollment service, operator-identity roster + delegation-certificate intake, probation consensus-schema ADR + extension, production-grade signed prober, npm launcher — five components, detailed in §22.
11. **What should remain private?** Raw KYC documents, legal name, address, ID numbers, and precise geolocation — none of these should ever leave the KYC provider / Verified Operator Record boundary.
12. **What should be visible in public consensus?** Node/relay identity and descriptors (as today), the new probation/admission state, coarse network-observed attribution (as today, via ADR 0010), and possibly an opaque operator public key/ID — never anything that links back to a real-world identity.
13. **What happens if an operator is revoked?** Their roster entry flips to `revoked` (blocking new delegations from that key), and — as a new cascade this proposal must add — every currently-delegated node's fingerprint is added to the existing `revocations[]` mechanism. Re-enrollment under a *different* verified identity is a KYC-provider-side gap this codebase's cryptography cannot close alone.
14. **What happens if a node key is compromised?** The existing, tested revocation mechanism removes that one node from trust immediately, without touching the operator's roster entry or delegation count — the operator identity survives node compromise by design.
15. **What happens if the installer token is stolen?** If unredeemed, the enrollment service can invalidate it before use (single-use, short-lived by design); if already redeemed, the resulting node can be revoked individually by the legitimate operator without needing to redo KYC, since node and operator identity are cryptographically separate layers.

---

**DESIGN COMPLETE**
**CODE CHANGES: NONE**
**COMMIT/PUSH: NONE**
