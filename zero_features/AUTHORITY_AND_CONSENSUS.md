# Authoritative Nodes and Consensus — Complete Reference

This is the consolidated reference for Zero Protocol V3's directory-authority system. `13-authoritative-nodes-and-pg5.md` covers the pipeline mechanics in feature-doc form; `11-directory-and-relay-descriptors.md` and `12-consensus-fetch-and-distribution.md` cover the client-consumption side. Read this document for the full governance and production-status picture.

## What "PG-5" Means Here

"PG-5" is this codebase's name for its **dev/test** directory-authority harness — two roles, **Admin DA** and **Trust Anchor**, that together produce the signed consensus document every client relies on for relay identity (see `PRIVACY_ARCHITECTURE.md`'s "consensus-sourced relay keys" layer). It is explicitly, repeatedly, and unambiguously **not** the production authority system: every relevant source file's own doc comment states "NOT production PG-5," and the entire feature is gated behind the `dev-fixtures` Cargo feature, which must never be a default feature (enforced structurally, not just by convention — `dev-fixtures` is absent from `Cargo.toml`'s `default = []`).

## The Two Roles

**Admin DA**: descriptor intake (dual-signature verification, freshness/replay/rate-limit checks), capacity measurement (a real but explicitly limited TCP-connect-and-echo probe — loopback/LAN-only, single-sample, "not sufficient for production anti-fraud... must never become a basis for slashing," per its own doc comment), and vote production (a dual-signed `ConsensusVote`).

**Trust Anchor**: the security-critical role. It does not merely re-sign whatever the Admin DA computed — it **independently re-runs the same deterministic aggregation function** over the original vote set and byte-compares the result before ever producing a signature. Its own doc comment calls this "the load-bearing security control of the whole PG-5 split." A byte mismatch (evidence of tampering, whether malicious or a bug) is a hard rejection — no signature is produced.

## Why Split Into Two Roles At All

If one role both aggregated votes into a candidate consensus *and* signed it, a compromise of that single role could produce an arbitrarily falsified, validly-signed consensus document — inserting attacker-controlled relays, removing legitimate ones, or altering bandwidth/capability claims. Splitting the "do the aggregation work" role from the "independently verify and sign" role means an attacker needs to compromise both — and specifically needs to make the Trust Anchor's independent re-derivation *also* produce the falsified result, which requires the same tampering to be reproducible from the same original vote inputs, a much harder bar than compromising one process.

## The Pipeline

```
Relay descriptor (dual-signed, ML-DSA-65 + Ed25519)
        |
        v  (dev-fixtures only: zero node submit-descriptor)
Admin DA: intake -> measurement -> vote production
        |
        v
consensus::aggregate()  <- PURE, deterministic function
   (proven identical output under vote-order permutation)
        |
        v
Trust Anchor: independently RE-RUNS aggregate(), byte-compares
        |
   mismatch -> reject, no signature
        |
   match -> sign() (type-system-enforced: only accepts an already-validated candidate)
        |
        v
Publication (dev HTTP server, GET /api/v1/consensus)
        |
        v
Client: verify_consensus_raw() against locally-held TrustedAuthoritySet
        |
        v
Verified relay list, usable for path selection (14-guard-selection-and-path-diversity.md)
```

## Threshold / Multi-Signer Support

`k = floor(n/2)+1` for both the Admin pool and the Trust Anchor pool (which may have different sizes — e.g., admin n=3/k=2, trust n=5/k=3). `partial-sign`/`merge-once`/`merge-start` support a genuinely distributed operation model: each Trust Anchor process independently re-derives the identical candidate and signs with only its own local key, publishes a partial result, and a merge step combines ≥k distinct valid partial signatures — never trusting a single process to hold or apply a threshold key.

## What's Implemented vs. Design-Only

**Implemented and tested**:
- Deterministic aggregation (median/lower-median anti-inflation for numeric fields, unanimous-or-omit for identity fields, k-subset agreement for network attribution, set-union-with-carry-forward for revocations, protocol-version intersection).
- Independent Trust-Anchor re-derivation and rejection on mismatch.
- Dual-signature descriptor/vote/document verification.
- Shared randomness via commit-reveal (ADR 0007), explicitly scoped to hidden-service directory placement only — the code contains no path-selection consumer of `shared_random`, matching the ADR's explicit prohibition.
- Equivocation detection "Part A" (`dirauth/observation.rs`) — two distinct observed hashes for one period from different sources fails closed.

**Design-only, no implementation found**:
- **ADR 0011 (probation/first-seen)**: no `first_seen_period` field, no `probation_period_days` parameter, no exclusion filter exists anywhere in the reviewed source.
- **ADR 0006 "Part B"** (public append-only transparency log for equivocation evidence): explicitly deferred to a future work item (F-020); the ADR itself warns against landing "an empty/fixture `log.rs` that pretends to satisfy §2.4," and indeed no `dirauth/log.rs` exists.
- **ADR 0023's Merkle knowledge root**: the `merkle_knowledge_root` field exists on `ConsensusDocument`, but `aggregate()` always sets it to `None` — no DirAuth code path populates a real value. (This is also why ZDIL's one designed integration point can never succeed against a real consensus document — see `26-zdil-knowledge-and-telemetry.md`.)
- **ADR 0009 bandwidth measurement**: the schema is real, but `aggregate()`'s bandwidth field is a plain lower-median of voter-supplied integers with no requirement a probe actually occurred — the ADR itself states this explicitly.

## Production Status and Governance Gaps

**Everything in this document is DEV/TEST only.** Production headcount, key-custody policy, and rate-limit policy are repeatedly stated in code comments as **governance-gated** — decided by neither this codebase nor any ADR reviewed. There is, additionally, **no in-repo network channel** from a relay's self-signed descriptor to a production directory authority: the only submission path (`zero node submit-descriptor`) talks exclusively to the `dev-fixtures`-gated dev Admin DA, and `relay_publish.rs` states this limitation outright in its own doc comment.

A reader evaluating whether Zero Protocol V3 "has a working directory authority" should answer precisely: **yes, a real, cryptographically sound, tested dev/test harness exists and correctly implements the PG-5 split-trust model** — but **no production deployment path or production key-custody decision exists in this codebase today.**

## Tests and Validation

See `13-authoritative-nodes-and-pg5.md`'s full test list, including the end-to-end threshold/liveness matrix (`test_threshold_matrix_via_real_rounds`, `test_failure_matrix_per_stage_admin_pool/trust_pool`) and the client-side verification-against-a-real-harness-produced-document tests (`test_31_directory_client_verifies_pg5_harness_document_unmodified_path`, `test_32_tampered_published_document_rejected_by_client`).

## Related Documents

`13-authoritative-nodes-and-pg5.md`, `11-directory-and-relay-descriptors.md`, `12-consensus-fetch-and-distribution.md`, `SECURITY_MODEL.md`, ADRs 0004-0011, 0023.
