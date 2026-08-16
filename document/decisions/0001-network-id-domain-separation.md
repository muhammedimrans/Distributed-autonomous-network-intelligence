# 0001 — Bind `network_id` into the transcript for domain separation

**Date:** 2026-08-03
**Status:** Proposed — awaiting sign-off before `spec/handshake.md` is written
**Affects:** frozen (transcript construction `TH`, consensus schema)
**Spec sections:** architecture §7.4 (transcript), §2.3 (consensus schema)

---

## Context

Nothing in the current handshake transcript (`TH`) or consensus schema
distinguishes one Zero Protocol network from another. Two consequences,
both real and both avoidable only before `TH` is specified:

1. **No safe testnet.** A canary/testnet deployment is not optional for a
   community-owned network — releases must be validated against real
   relay diversity before they reach operators who are financially
   depending on uptime and stake. But today, a testnet relay's descriptor
   is structurally indistinguishable from a mainnet one, and a handshake
   transcript computed against the testnet consensus is *cryptographically
   valid* against mainnet keys, and vice versa. There is no way to stand
   up a testnet without risking cross-network handshake confusion.

2. **No future fork/variant separation.** Any future network variant
   (regional deployment, enterprise-private instance, a hard fork) would
   need this exact fix, at that point as a breaking change instead of a
   free field.

This is a frozen-tier gap: `TH` is specified in architecture §7.4 as a
single fixed byte sequence, and Phase 1 is about to implement it in
`transcript.rs`. Adding a field to `TH` after vectors are hand-verified
and `transcript.rs` is tested means redoing that verification. Adding it
now costs one field.

---

## Decision

Add `network_id` (u32) as a **top-level field in the consensus document**
and bind it into `TH` as the **first field after the domain-separation
label string**, before `protocol_version`.

### Consensus schema change

```jsonc
{
  "doc_type": "zero-consensus",
  "schema": 3,
  "network_id": 1,              // NEW — 1 = mainnet, 2 = testnet, reserved thereafter
  "protocol_versions": ["3.0"],
  ...
}
```

| `network_id` | Network |
|---|---|
| `0` | Reserved — MUST NOT appear in any valid consensus |
| `1` | Mainnet |
| `2` | Public testnet |
| `3–99` | Reserved for future official networks |
| `100–65535` | Available for private/enterprise deployments |

### Transcript change

```
TH = BLAKE2b-256(
       "zero/v3.0/transcript"            ‖
       u32(network_id)                   ‖   // NEW — first field after the label
       u16(protocol_version)             ‖
       u16(suite_id)                     ‖
       u32(caps_requested)               ‖
       u32(caps_granted)                 ‖
       u8(hop_index)                     ‖
       lp(relay_fingerprint)             ‖
       lp(relay_static_x25519_pk)        ‖
       lp(relay_static_mlkem_ek)         ‖
       lp(client_x25519_pk)              ‖
       lp(relay_x25519_pk)               ‖
       lp(client_mlkem_ek)               ‖
       lp(relay_mlkem_ct)                ‖
       lp(consensus_hash)
     )
```

### Verification rule

A client or relay loaded with a mainnet consensus (`network_id = 1`) MUST
reject any handshake attempt whose computed `TH` does not match — which
happens automatically once `network_id` is part of `TH`, requiring no new
explicit check. A testnet client and a mainnet relay simply fail the
existing auth-tag verification (architecture §7.5) as an ordinary
handshake failure — no new error path, no new packet type, no new
information disclosed to an attacker about *why* it failed.

`network_id` is **not** placed in the handshake wire messages themselves
(`CREATE`/`EXTEND`, §7.3) — both sides already know it locally, from their
own loaded consensus, before any handshake begins. Putting it on the wire
would add bytes for information neither side needs to receive, and would
give a passive observer a free way to distinguish testnet traffic from
mainnet traffic by inspection instead of forcing them to already know
which network they're watching.

---

## Alternatives rejected

| Option | Why not |
|---|---|
| Separate suite ID per network (e.g. `ZP3-A-TESTNET`) | Suite IDs are for cryptographic primitive changes (§5.2), not deployment identity. Would require a new suite for every future network variant, and suite IDs are a scarcer, more precious namespace than a single u32. |
| Different bootstrap/consensus URLs only, no cryptographic binding | This was the state before this ADR — it relies entirely on operational hygiene (nobody points a mainnet client at a testnet URL by mistake) with zero cryptographic backstop. A single misconfigured bootstrap file, or a deliberately malicious one, produces silent cross-network handshake attempts with no defense. |
| Do nothing; testnet is out of scope for v3.0 | Rejected on the practical grounds stated in Context: a canary/testnet is not optional given community-run relays, and the cost of adding this now is a single field, versus a flag day if added after Phase 1 lands and is tested. |
| Bind `network_id` only into the consensus hash (already flows into `TH` via `consensus_hash`), not directly into `TH` | Rejected because it makes the separation indirect and one level removed — a bug in consensus-hash computation, or a future decision to derive `consensus_hash` differently, would silently remove the domain separation without anyone touching `network_id` at all. Binding it directly into `TH` makes the separation load-bearing and visible in the one place that matters most. |

---

## Consequences

**What gets harder:** none. This is additive to a not-yet-implemented
structure — there is no existing `transcript.rs` code to migrate, no
existing test vectors to regenerate under a new value. The cost is paid
entirely now, in this document, before implementation starts.

**What we can no longer do:** nothing. `network_id` values `100–65535`
are explicitly reserved for future private/enterprise deployments, so
this doesn't foreclose any known future need.

**What test proves this is implemented correctly:**

1. Two consensus documents identical in every field except `network_id`
   produce different `TH` for an otherwise-identical handshake — assert
   this directly in the transcript unit tests, not just implied by the
   formula.
2. A handshake attempt where client and relay have loaded consensuses
   with different `network_id` values fails auth-tag verification and
   produces the *same* observable failure (silent discard, per §9.7
   invariant 7) as any other handshake failure — assert that no
   distinguishing error, timing, or response is produced.
3. The transcript vector in `spec/vectors/transcript.json` includes
   `network_id: 1` explicitly in its inputs, and a second vector with
   `network_id: 2` and otherwise-identical inputs is included specifically
   to demonstrate the two produce different `TH` values.
