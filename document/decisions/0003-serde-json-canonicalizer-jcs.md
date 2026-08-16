# 0003 — Adopt serde_json_canonicalizer for RFC 8785 JCS

Date: 2026-08-07
Status: Accepted
Affects: frozen (descriptor schema / signature containers — architecture
§2.3, §3.2); Phase 2 directory/consensus canonicalization

## Context
Architecture §2.3 requires consensus documents to be canonicalised with
RFC 8785 (JSON Canonicalization Scheme) before signature verification.
Relay descriptors (§3.2) use the same algorithm-agile signature container
and the same byte-exact signing input discipline. No JCS implementation
exists in this repository today: existing `canonical_bytes()` helpers
(`node_ads`, `zero_dns`, release signing) are ad-hoc binary layouts, not
RFC 8785. Phase 2 consensus code is still NEW (`dirauth/consensus.rs`).

## Decision
Adopt **`serde_json_canonicalizer` 0.3.2**
([evik42/serde-json-canonicalizer](https://github.com/evik42/serde-json-canonicalizer))
as the RFC 8785 JCS dependency for descriptor (and later consensus)
canonical bytes.

Gated on independently verifying the crate against the cyberphone
reference corpus and RFC 8785 Appendix B number-serialization samples
before any Zero Protocol signing code depends on it (same gate pattern
as ADR 0002 for Adiantum / ml-dsa ACVP).

## Alternatives rejected
| Option | Why not |
|---|---|
| `serde_jcs` | Historically the most-downloaded Rust JCS crate, but was abandoned and only recently revived. **That abandoned-then-recently-revived history is treated as a supply-chain risk signal, not just a maintenance-quality concern — this is a factor in choosing `serde_json_canonicalizer`, not an incidental detail.** `serde_json_canonicalizer` was also written specifically to address RFC-divergence issues reported against older `serde_jcs`. |
| `jcs-canonicalize` | Thin wrapper around `serde_jcs` (+ CLI); inherits the same underlying engine and risk profile. |
| Hand-rolled JCS | Easy to get UTF-16 key sort / ES number formatting wrong; the historical divergence class for JCS. Not worth the risk when verified crates + reference vectors exist. |

## Consequences
- New dependency outside the RustCrypto set (JCS is not a RustCrypto
  domain). Mitigated by cyberphone + RFC Appendix B independent
  verification before use.
- Descriptor and consensus signing share one JCS implementation — no
  dual-path canonicalizers.

## Verification required before use
1. Crate's own bundled suite (cyberphone `testdata` + RFC text examples +
   Appendix B number cases) must pass locally.
2. Standalone spot-check (outside the crate harness) must re-verify
   hand-picked cyberphone input→output pairs and Appendix B number
   edge cases against `to_vec`.
