# Authoritative Nodes and the PG-5 Model

## What It Is

"PG-5" names this codebase's dev/test governance-gated directory-authority harness: an **Admin DA** role (descriptor intake, freshness/replay/rate-limit checks, vote production) and a **Trust Anchor** role (independently re-derives the aggregation and byte-compares it before signing) that together produce the signed consensus document `11-directory-and-relay-descriptors.md` and `12-consensus-fetch-and-distribution.md` describe clients consuming. This document covers the pipeline mechanics; see `AUTHORITY_AND_CONSENSUS.md` for the fuller narrative including governance status.

**This entire feature is explicitly DEV/TEST only** — gated behind the `dev-fixtures` Cargo feature, and every relevant module's own doc comment states "NOT production PG-5."

## Why Zero Protocol Uses It

A directory consensus needs to be produced by *someone*, and that production process itself needs integrity guarantees — otherwise the whole verified-consensus model (`04-v3-handshake-protocol.md`'s relay-key-handling invariant depends on it) has no root of trust. PG-5 is the current dev/test implementation of that production process, splitting responsibility between an Admin role (does the busywork of intake/measurement) and a Trust Anchor role (independently re-verifies before signing) so that a compromised or buggy Admin DA can't unilaterally produce a signed consensus.

## Why It Matters for Privacy

The Trust Anchor's independent re-derivation-and-byte-compare step (`validate_candidate`) is described in its own doc comment as "the load-bearing security control of the whole PG-5 split" — it's what prevents a compromised Admin DA from injecting a tampered relay list (which could, e.g., insert an attacker-controlled relay with a plausible-looking descriptor) into a document that still carries valid signatures.

## Advantages

- Deterministic aggregation (`consensus::aggregate`) means every Trust Anchor computes the *same* candidate document from the same input votes — proven by test under vote-order permutation — so "independently re-derive and compare" is actually meaningful, not just a formality.
- Threshold-based multi-signer support (`k = floor(n/2)+1`) via `partial-sign`/`merge-once`/`merge-start`, so no single authority process is a single point of failure for publication.
- Shared randomness (ADR 0007, commit-reveal) is scoped narrowly to hidden-service directory placement, with an explicit statement that path selection must never consume it — limiting the blast radius if the randomness generation is ever biased by colluding authorities.

## Where It Is Used

Admin DA, Trust Anchor (dev/test roles); Client (consumes the resulting published document, see `11-directory-and-relay-descriptors.md`).

## When It Is Used

Periodically, per consensus period — measurement → intake → vote → aggregate → validate → sign → publish, repeating on a schedule (`--interval-secs` for the long-running `start`/`merge-start` CLI forms).

## Protocol Flow

```
Relay descriptor (submitted, dev-fixtures only)
        |
        v
Admin DA: intake::ingest_relay_descriptor()   <- dual-sig verify, freshness/rate-limit check
        |
        v
dev_measure::probe_capacity_dev_test_only()   <- real TCP connect+echo, single-sample
        |
        v
Admin DA: produce_vote() -> dual-signed ConsensusVote
        |
        v
consensus::aggregate(sorted, admissible votes)  <- PURE function, deterministic
        |
        v
Trust Anchor: validate_candidate()   <- independently RE-RUNS aggregate(), byte-compares
        |
   mismatch? --> reject, do not sign
        |
       match
        v
Trust Anchor: sign()  <- only accepts a type-enforced ValidatedConsensusBody
        |
        v
dev_pg5_service: publication server serves GET /api/v1/consensus
        |
        v
Client: DirectoryClient::fetch_nodes() -> verify_consensus_raw() against TrustedAuthoritySet
```

## Traffic Lifecycle

Control-plane, network-wide (not per-circuit or per-cell) — a periodic batch process independent of any individual client's circuits.

## Cryptography

Dual ML-DSA-65 + Ed25519 signatures throughout (votes, descriptors, the final consensus document). Shared randomness (ADR 0007): `REVEAL = TIMESTAMP‖R_hash`, `COMMIT = TIMESTAMP‖BLAKE2b-256(REVEAL)`; combined `SRV = BLAKE2b-256("zero-shared-random"‖n‖version‖hashed_reveals‖previous_srv)`.

## Security Properties

- **Aggregation determinism** (tested under vote permutation) — makes the Trust Anchor's re-derivation check meaningful.
- **Equivocation detection** (ADR 0006, "Part A" — `dirauth/observation.rs`): two distinct observed hashes for one period from different sources fails closed with `DirectoryFetchError::Equivocation`. "Part B" (a public append-only transparency log) is explicitly deferred, not implemented — ADR 0006 states: "Do not land an empty/fixture `log.rs` that pretends to satisfy §2.4," and no `dirauth/log.rs` exists.
- **Anti-downgrade for revocations**: revocations union with the *previous* period's set (carry-forward), never silently dropped.
- **Network attribution (ADR 0010)**: DirAuth-computed only, never relay-declared; aggregated by k-subset agreement, not unanimity or plain union.

## Not Implemented / Design-Only

- **Probation/first-seen (ADR 0011)**: design-only. No `first_seen_period` field, no `probation_period_days` parameter, and no exclusion filter exist in the code as reviewed.
- **ADR 0023's Merkle knowledge root**: the `merkle_knowledge_root` field exists on `ConsensusDocument`, but `aggregate()` always sets it to `None` — no DirAuth code path populates a real value. This also means ZDIL's `synchronize_from_verified_consensus` (see `26-zdil-knowledge-and-telemetry.md`) can never succeed against a real consensus document as of this review.
- **Bandwidth measurement (ADR 0009)**: the *schema* is implemented, but `aggregate()`'s bandwidth field is a plain lower-median of voter-supplied integers with no requirement that a probe actually occurred — ADR 0009 states this explicitly.

## Failure Behavior

- Trust Anchor byte-mismatch on re-derivation: hard rejection, no signature produced (tested: `test_15_byte_mismatch_rejected_malicious_tampering`).
- Below-threshold participation at any pipeline stage: fails closed (tested end-to-end: `test_e2e_3_admin_offline_fails_closed`, `test_e2e_3_trust_anchor_offline_fails_closed`).
- A forged signature under a legitimate `key_id` is rejected (tested: `forged_authority_keys_rejected_even_under_trusted_key_id`).

## Configuration

`dev-fixtures` Cargo feature (mandatory for this entire feature to compile in); `~/.zero_protocol/dirauth_roots.toml` (client trust roots, separate from the authority processes' own keys); CLI: `zero admin-da keygen|start`, `zero trust-anchor keygen|run-once|start|partial-sign|merge-once|merge-start`.

## Production Status

**DEV/TEST only, explicitly.** Every relevant module in `src/dirauth/dev_*.rs` states "NOT production PG-5" in its own doc comment. Production headcount, key-custody policy, and rate-limit policy are repeatedly stated in code comments as governance-gated — not decided anywhere in this codebase.

## Tests and Validation

- `consensus.rs::aggregate_jcs_identical_under_vote_permutation` — aggregation determinism.
- `dev_trust_anchor.rs::test_15_byte_mismatch_rejected_malicious_tampering` — the load-bearing re-derivation check.
- `dev_trust_anchor.rs::test_38_trust_anchor_cannot_reduce_admin_k` — a Trust Anchor cannot smuggle in a weaker threshold via the candidate.
- `dev_pg5_service.rs::test_e2e_full_5_of_5_participation`, `test_threshold_matrix_via_real_rounds`, `test_failure_matrix_per_stage_admin_pool/trust_pool` — full n=1..5 threshold/liveness matrix.
- `dev_pg5_service.rs::test_31_directory_client_verifies_pg5_harness_document_unmodified_path`, `test_32_tampered_published_document_rejected_by_client` — end-to-end client verification against a real PG-5-produced document, including tamper rejection.

## Source Code

`src/dirauth/mod.rs`, `dev_admin_da.rs`, `dev_measure.rs`, `dev_pg5_config.rs`, `dev_pg5_process.rs`, `dev_pg5_service.rs`, `dev_trust_anchor.rs`, `intake.rs`, `observation.rs`, `sr.rs`, `trust.rs`, `verify.rs`, `vote.rs`, `consensus.rs`.

## Related ADRs / Documentation

`document/decisions/0004,0005,0006,0007,0008,0009,0010,0011,0023.md`; see `AUTHORITY_AND_CONSENSUS.md` for the consolidated narrative.

## Known Limitations / Gaps

See "Not Implemented / Design-Only" above; also see `AUTHORITY_AND_CONSENSUS.md` for the full governance-gap discussion.
