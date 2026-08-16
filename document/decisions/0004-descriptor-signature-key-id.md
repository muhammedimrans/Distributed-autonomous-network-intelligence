# 0004 — Descriptor signatures use consensus §2.3 container (key_id = fingerprint)

Date: 2026-08-07
Status: Accepted
Affects: frozen (relay descriptor signature container — architecture §3.2
example abbreviated; schema aligned with §2.3)

## Context
Architecture §3.2 shows relay `signatures[]` abbreviated as
`{"alg":"ml-dsa-65",…}` without spelling `key_id`. Consensus §2.3 and the
algorithm-agile container rule (§12) require every signature entry to be
`{alg, key_id, sig}`. A relay descriptor currently has exactly one
identity (one fingerprint), so `key_id` appears redundant at first glance.

## Decision
**Option B:** Descriptor `signatures[]` entries include `key_id`, set to
this descriptor's `fingerprint` (`b2:` ‖ hex(BLAKE2b-256(ml-dsa-65 pk))).
Shape matches consensus §2.3 for schema consistency. Do not "simplify"
`key_id` away to match the abbreviated §3.2 example literally.

Signing input remains RFC 8785 JCS over content excluding `signatures[]`
(ADR 0003), then `dual_sign` (both ML-DSA-65 and Ed25519 required).

## Alternatives rejected
| Option | Why not |
|---|---|
| A — Omit `key_id` on descriptors | Creates a second signature-container shape; invites divergence when consensus/k-of-n code is written; fights the frozen algorithm-agile rule. |
| C — `key_id` = raw identity alg index | Non-portable; fingerprint is the stable relay id already used elsewhere. |

## Consequences
- `src/descriptor.rs` `SignatureEntry` has `alg` + `key_id` + `sig`.
- Verifiers reject entries whose `key_id` ≠ descriptor `fingerprint`.
- Vector: `spec/vectors/descriptor_relay.json`.
