# 0029 — Operator Identity and Node Delegation Certificate

**Date:** 2026-09-06
**Status:** Accepted — D-A6 / ADR 0049 (2026-10-01). Build first, with ADR 0033: the foundation the rest of the cluster keys on.
**Affects:** new `OperatorID` type and roster (new module, e.g. `dirauth/operator.rs`, DirAuth-local/config-shaped like `TrustedAuthoritySet` — **not** a new `ConsensusDocument` field); new `DelegationCertificate` artifact; a new Admin DA intake function mirroring `intake::ingest_relay_descriptor` (`intake.rs:53-72`); no change to `RelayDescriptorContent`, `RelayListing` (`dirauth/vote.rs:18-32`), `ConsensusDocument`'s existing field set (`dirauth/consensus.rs:94-121`), `node_install::generate_identity` (`node_install.rs:219-262`), or any frozen wire constant
**Spec sections:** `zero_features/OPERATOR_AND_NODE_ADMISSION_ARCHITECTURE.md` §4-§10, §22 item 2; `zero_features/OPERATOR_ADMISSION_GOVERNANCE_POLICY.md` §5, §6, §9, §16, §17; `zero_features/OPERATOR_ADMISSION_ADR_PLAN.md` ADR-A
**Does not affect:** the V3 handshake, `EXTEND`/`EXTENDED` (ADR 0028), onion routing, traffic encryption, any frozen wire constant (Cell payload/Transport header/Routing header/Cell total/Inner MTU/Protocol version byte), `node_install::generate_identity`'s existing four-keypair generation (unchanged, reused as-is), B′'s `GuardId`/`identity.rs`/`guard_binding.rs` (see §9 below — explicitly no touch), or `revocations[]`'s existing write-once carry-forward semantics (extended by cascade in a new, additive way — see §8 — never modified)

---

## Context

`OPERATOR_AND_NODE_ADMISSION_ARCHITECTURE.md` and `OPERATOR_ADMISSION_GOVERNANCE_POLICY.md` establish that no operator concept exists anywhere in the current codebase (confirmed by fresh grep across `src/`: every "operator" hit is prose — "the human running a node" — never a data type; `admission.rs`'s `AdmissionConfig{allowed_tokens, enabled}` is a local, unwired, node-self-check token allowlist with none of the properties an admission credential needs). This ADR defines the artifact types that close that gap: `OperatorID` (the cryptographic identity of a verified human/entity) and `DelegationCertificate` (the artifact by which an operator claims a specific node).

The governance decision this ADR implements (policy §5, §16, §17): **operator identity and node identity are separate, non-collapsible layers.** Node identity is unchanged. Operator identity is new. The only connection between them is a signed, revocable, replaceable certificate — never a shared key, never a derived key, never a naming convention.

## Decision

### 1. `OperatorID` — type and roster

```rust
pub struct OperatorID {
    pub operator_id: String,       // opaque, stable identifier — see ADR 0033 for its
                                    // consensus-visible form and linkability analysis
    pub ml_dsa65_pk_hex: String,
    pub ed25519_pk_hex: String,
    pub class: OperatorClass,       // Individual | Organization — policy §3
    #[serde(default)]
    pub revoked: bool,
}

pub enum OperatorClass { Individual, Organization }
```

Directly modeled on the confirmed-reusable `TrustedAuthority` shape (`trust.rs:59-68`: `{key_id, ml_dsa65_pk_hex, ed25519_pk_hex, revoked}`), already proven reused twice for two structurally distinct roles (Admin DA roster, Trust Anchor roster — `dev_trust_anchor.rs:390-394`, kept as separate, never-merged `TrustedAuthoritySet` instances). `OperatorClass` is the only field with no `TrustedAuthority` precedent, and exists solely to route the cap-exception approval process (ADR 0031 §policy, governance policy §6/§26) — it carries no other behavior.

**Dual-key model:** yes, consistent with this codebase's existing authority cryptography — `TrustedAuthority` roster entries, relay identities, and Admin DA/Trust Anchor keys are all dual ML-DSA-65 + Ed25519 today. `OperatorID` follows the same discipline, both for consistency and because `intake::ingest_relay_descriptor`'s verification pattern (`desc.verify()`, dual-signature) is what `DelegationCertificate` intake mirrors (§4 below).

**Roster storage:** DirAuth-local/config-shaped, exactly like `TrustedAuthoritySet` today — **not** a new `ConsensusDocument` field. The roster is operational state the Admin DA/Trust Anchor consult to validate delegation certificates; it is not itself something clients or other relays need to fetch. What *is* consensus-visible is a much smaller, opaque reference — defined in ADR 0033, not here.

### 2. Operator key lifecycle

Generated **locally**, exactly matching `node_install::generate_identity`'s existing guarantee (`node_install.rs:219-262`) extended one layer up: the authority never sees, requests, or needs the operator's private key, at enrollment or at any later point. Only the public half is ever transmitted, exchanged once for a signed admission credential per the enrollment-token flow (governance policy §9).

**Rotation** happens exactly once per event, and only through the recovery flow (§7). There is no periodic mandatory rotation (governance policy §26: "KYC re-verification period: None").

### 3. `NodeIdentity` relationship — explicit and binding

**`OperatorIdentity != NodeIdentity`.** `NodeIdentity` (the existing Ed25519 + ML-DSA-65 + X25519 + ML-KEM-768 four-keypair set, `node_install.rs:219-262`) is completely unchanged by this ADR. **Node private keys are generated locally. The authority MUST NOT receive node private keys** — this was already true before this ADR and remains true; nothing here weakens or reroutes it. The only new relationship between the two identities is the `DelegationCertificate` (§4): a signature *by* the operator key *over* the node's public identity, never a shared secret, never a derivation, never a naming/namespacing scheme that would let one be computed from the other.

### 4. Delegation certificate — contents, signing, verification

```rust
pub struct DelegationCertificateContent {
    pub operator_id: String,
    pub node_fingerprint: String,      // same fingerprint format as everywhere
                                        // else in this codebase (b2: + 64 hex)
    pub role: String,                  // "guard" | "mix" | "exit" — informational
                                        // today; becomes policy-relevant only if a
                                        // future, separately-governed role-cap
                                        // decision is made (governance policy §7)
    pub issued_period: u64,            // consensus period at issuance, for freshness
    pub valid_until_period: u64,       // bounded validity window, see §5
    pub nonce: [u8; 16],               // replay-protection, see §6
}

pub struct DelegationCertificate {
    pub content: DelegationCertificateContent,
    pub operator_ml_dsa65_sig: Vec<u8>,
    pub operator_ed25519_sig: Vec<u8>,
}
```

**Signing:** the operator's key signs `DelegationCertificateContent`'s canonical bytes (same canonicalization discipline as every other signed artifact in this codebase — JCS, per ADR 0003's existing precedent) with both ML-DSA-65 and Ed25519, dual-signature, matching every other trust-relevant artifact here.

**Verification (Admin DA intake):** a new, minimal, single-purpose function directly mirroring `intake::ingest_relay_descriptor`'s existing shape (`intake.rs:53-72`, which checks only `desc.verify()`) — this new function checks only: (a) both signatures verify against the `operator_id`'s registered pubkeys in the roster (§1); (b) the operator's roster entry is not `revoked`; (c) the referenced `node_fingerprint` has a currently-valid, separately-verified relay descriptor (existing mechanism, unchanged). It does **not** reach into cap-counting, probation state, or policy decisions — those belong to the Trust Anchor's policy closure (ADR 0031), exactly as relay-descriptor intake today is a clean, minimal gate separate from `validate_candidate`'s later policy step.

### 5. Freshness and validity period

`issued_period`/`valid_until_period` bound the certificate to a consensus-period window, mirroring `intake.rs`'s own noted gap (governance-policy-cited: "the *reusable* `intake::ingest_relay_descriptor` primitive itself does not check freshness — that logic currently lives one layer up, in `DevAdminDaState::submit_descriptor`'s dev-only wrapper"). This ADR does not repeat that gap: freshness/expiry checking is specified as part of *this* certificate's own intake function, not deferred to an ad hoc wrapper. A certificate is re-validated whenever the node's descriptor changes materially (architecture §6), which naturally re-derives a fresh validity window at the same cadence relay descriptors already refresh.

### 6. Replay protection

The `nonce: [u8; 16]` field plus `issued_period` binding together prevent a captured, previously-submitted certificate from being replayed at a later period to, e.g., re-establish a delegation after the operator intended to let it lapse, or to attempt a duplicate-submission race (see ADR 0031 §concurrency for the cap-specific race analysis — this ADR only defines the artifact-level replay defense the cap logic depends on). Admin DA tracks `(operator_id, node_fingerprint, nonce)` tuples it has already ingested, same discipline as any other anti-replay bookkeeping in this codebase — rejecting an exact repeat.

### 7. Revocation, key rotation, and recovery

**Operator key revocation:** flips the `OperatorID.revoked` flag, using the exact same pattern as `TrustedAuthority.revoked` filtering a DirAuth's signature out of k-of-n threshold counting (`trust.rs:60-68`) — here, it filters *this operator's future delegation certificates* out of intake acceptance (§4b). It does **not**, by itself, revoke any already-delegated node — that is a separate, explicit cascade (§8), because a node's own descriptor-level revocation and an operator's key-level revocation are different events with different blast radii.

**Node replacement:** revoke the old `NodeIdentity`'s descriptor via the existing `revocations[]` mechanism (unchanged) → generate a new `NodeIdentity` locally (unchanged) → submit a new `DelegationCertificate` under the *same, still-valid* operator key. This does not touch `OperatorID` at all. Rate-limited to ≤2 per operator per rolling 30 days (governance policy §17) — enforcement lives in ADR 0031 (policy-closure logic), not here (this ADR defines the artifact; ADR 0031 defines the counting/rejection rule).

**Operator key recovery (lost or compromised — treated identically per governance policy §16):** the old key is revoked **immediately** on report (§7 above) — never a window where old and new are simultaneously valid. Recovery is a **re-attestation**: the operator re-proves control of the *same* underlying KYC-verified identity to the Operator Verification Authority (outside this Rust crate, §9 architecture doc), which then accepts a new operator keypair under the **same, retained** `operator_id`. Retaining `operator_id` is mandatory: it is what prevents an operator from laundering a revoked delegation-cap position or a suspended history by re-enrolling. **Recovery requires manual, human-gated approval at launch; possession of an installer credential, an enrollment token, or any secret recoverable from a compromised operator machine is explicitly insufficient to authorize it** — this directly closes the attack this task's governing instructions named.

### 8. Operator compromise vs. node compromise

**Node compromise:** existing, tested `revocations[]` mechanism (`f031_revocation_wiring_tests`) handles it unchanged — the compromised `NodeIdentity`'s fingerprint is revoked, `path_selection.rs`'s existing `.filter(|n| n.online && !n.revoked)` (all 8 call sites) excludes it immediately. The operator's roster entry and delegation count are **untouched** — compromising one node must not cost the operator their other, healthy nodes' slots.

**Operator compromise:** the new cascade this ADR introduces — revoking an `OperatorID` (§7) adds **every currently-delegated `NodeIdentity`'s fingerprint** to `revocations[]`, in the same or next signed period, one-directional. This is the one true new addition to the revocation mechanism; the underlying per-node propagation (`revocations[]` → `nodelist_from_consensus()` → `path_selection.rs` exclusion) is entirely reused, unmodified.

**Asymmetry, stated explicitly:** node revocation never cascades upward to the operator; operator revocation always cascades downward to every currently-delegated node. This asymmetry is the entire point of the two-layer identity model.

### 9. Privacy boundaries — data placement

| Data | Where |
|---|---|
| Raw KYC documents, legal name, address, ID numbers | Never reaches this ADR's scope at all — stays at the KYC provider / Operator Verification Authority boundary (governance policy §4) |
| `operator_id` value itself | Opaque; roster-local at Admin DA/Trust Anchor; consensus-visible form is defined by ADR 0033, not here |
| Operator public keys | Roster-visible (Admin DA/Trust Anchor); consensus visibility of any reference to them is ADR 0033's scope |
| `DelegationCertificateContent` | Submitted to Admin DA as an intake artifact — not itself a consensus document field; whether/how a *reference* to an active delegation becomes consensus-visible is ADR 0033's scope, not this ADR's |
| Node identity/descriptor | Unchanged, public as today |

**Data that MUST NEVER enter consensus, as a hard constraint on every future field this ADR's roster/certificate types might feed:** raw KYC data, legal name, precise address, ID numbers, and the operator's private key material — none of these have any field capable of carrying them anywhere in this ADR's types, by construction (`OperatorID`/`DelegationCertificateContent` above contain only public keys, an opaque identifier, a fingerprint, a role tag, and period/nonce integers).

### 10. Interaction with B′ — explicitly none

This ADR does not modify `GuardId` (`payments_bprime/guard_binding.rs:27-30`), `identity.rs`, `guard_binding.rs`, or any B′ persistence/accounting file. `GuardId` remains exactly what it already is by construction — `DualPublicKey` derived from the node's own relay identity keys, with the module's own doc comment stating plainly it "does not mint a new Guard-identity concept." **No `OperatorID`-to-`GuardId` binding is introduced, anywhere, by this ADR** — see governance policy §19/D7 for the full reasoning (binding them would create a permanent, public, cryptographic link between a KYC-verified identity and a payment-bearing relay identity, which the layered-identity model exists specifically to prevent). `PRODUCTION_SETTLEMENT_ENABLED` (`payments_bprime/config.rs:21-22`, compile-time `false`) is untouched.

### 11. Test-vector requirements

Per CLAUDE.md rule 3 (test vectors before implementation), the following must exist and pass before any `DelegationCertificate`/`OperatorID` code is considered landed:

1. Valid delegation certificate — construct, sign (dual ML-DSA-65+Ed25519), verify, round-trip.
2. Forged delegation — a certificate whose signature does not verify against the claimed `operator_id`'s roster pubkeys — must be rejected by intake.
3. Wrong operator key — a certificate signed by a *different*, valid-but-unrelated operator's key, claiming a different `operator_id` — must be rejected (signature verifies against the wrong roster entry, not the claimed one).
4. Wrong node key — a certificate whose `node_fingerprint` does not correspond to any currently-valid relay descriptor — must be rejected.
5. Expired delegation — `valid_until_period` in the past relative to the current period — must be rejected by the freshness check (§5).
6. Replayed delegation — an exact resubmission of a previously-ingested `(operator_id, node_fingerprint, nonce)` tuple — must be rejected (§6).
7. Revoked operator — a syntactically valid, correctly-signed certificate from an operator whose roster entry is `revoked: true` — must be rejected (§4b).
8. Revoked node — a certificate referencing a `node_fingerprint` already present in `revocations[]` — must be rejected.
9. Operator key rotation — the recovery flow (§7): old key revoked, new key accepted under the same `operator_id`; a certificate signed by the *old* (now-revoked) key after rotation must be rejected; a certificate signed by the *new* key must be accepted.
10. Node replacement — old `NodeIdentity` revoked, new `DelegationCertificate` submitted under the same operator key for a new `NodeIdentity`; confirm the operator's roster entry and delegation history are untouched by this sequence (verified jointly with ADR 0031's cap-neutrality test).

## Alternatives rejected

| Option | Why not |
|---|---|
| Single shared operator+node key (no separate `OperatorID`) | Directly violates the layered-identity model's core purpose — compromising or observing the node key would then also compromise the operator's KYC-linked identity, and vice versa |
| Deriving `NodeIdentity` from `OperatorID` (HKDF-style) | Creates exactly the operator-to-node linkability this system exists to avoid without a public delegation artifact; also removes the "revoke one node without touching the rest" property, since a derived key family can't be selectively revoked without ambiguity |
| Reusing `admission.rs`'s existing token model as the delegation artifact | Confirmed today to be a permanent shared secret, string-equality only, no expiry, no cryptographic binding to any identity — exactly the properties the task's own governance decisions reject |
| Single-signature (Ed25519 only) delegation certificate | Breaks this codebase's consistent "never a single classical signature for anything trust-relevant" posture, already applied to every other authority-adjacent artifact |

## Consequences

- **Before Accept:** Status remains Proposed; no roster type, certificate type, or intake function lands in `src/` until Accepted.
- **After Accept:** a new module (e.g. `dirauth/operator.rs`) gains `OperatorID`/`OperatorClass`/`DelegationCertificateContent`/`DelegationCertificate`; Admin DA gains a new intake function; test vectors per §11 land in `spec/vectors/` before the corresponding code, per CLAUDE.md rule 3.
- Enables ADR 0031 (cap enforcement, consumes the roster + certificate types defined here) and ADR 0033 (public identifier, consumes `OperatorID`'s public key).
- Does not, by itself, make anything visible in public consensus — see ADR 0033.

## Related ADRs

- **ADR 0011** (probation/first-seen) — unmodified; ADR 0030 extends it for membership state, this ADR does not touch it.
- **ADR 0028** (EXTEND next-hop identity) — unrelated and unmodified; `next_hop_fingerprint` remains a pure lookup key into the existing relay-identity space, not a delegation/attestation chain. This ADR's `DelegationCertificate` is explicitly **not** "a second relay-identity system," mirroring ADR 0028's own NON-GOALS language.
- **ADR 0030** (probationary/quarantine consensus) — consumes this ADR's `OperatorID`/`DelegationCertificate` types as inputs to membership-state transitions.
- **ADR 0031** (N-node cap enforcement) — consumes this ADR's roster and certificate types as the source of truth for cap counting.
- **ADR 0032** (production prober) — independent; no direct dependency on this ADR.
- **ADR 0033** (public operator identifier) — consumes `OperatorID`'s public key/`operator_id` value to define its consensus-visible, opaque form; this ADR does not itself define any consensus-visible field.

## Open for reviewers

1. Exact canonical-bytes/JCS scope for `DelegationCertificateContent` signing — draft recommends reusing ADR 0003's existing canonicalization scheme unmodified, no objection expected.
2. Whether `role` on the certificate should be a free-form string (matching `RelayListing.roles: Vec<String>`'s existing shape) or a closed enum — draft recommends matching the existing free-form shape for consistency, deferring any closed-set validation to policy (ADR 0031), not the artifact type itself.
