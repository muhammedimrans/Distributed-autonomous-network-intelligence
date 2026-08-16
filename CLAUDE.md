# CLAUDE.md — Zero Protocol

Operating rules for AI-assisted development on this repository.
Keep this file under one page. It holds invariants, not architecture.

---

## Source of truth

- **Wire format, handshake, key schedule, consensus schema:** `spec/` — normative.
- **Rationale and design:** `docs/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md` — explanatory, not normative.
- **Current module state:** `docs/migration/INVENTORY.md` — generated; do not hand-edit.
- **Why a decision was made:** `docs/decisions/` — append-only.

If `spec/` and any other document disagree, `spec/` wins and the other document is wrong.

## Rules for changes

1. **Nothing goes on the wire that is not specified in `spec/`.** No ad-hoc fields, no "temporary" format tweaks.
2. **No `spec/` change without an ADR** in `docs/decisions/`.
3. **Test vectors before implementation.** If `spec/vectors/` has no vector for what you are building, write the vector first and verify one entry by hand.
4. **One phase task per session.** Cite the spec section and the vector file.
5. **Delete the path you replaced.** No long-lived dual paths. A fast path that skips a security property is the defect class that produced TCP-bypasses-Sphinx.

## Cryptographic invariants — never violated

1. Never reuse a key across labels, hops, directions, or epochs.
2. Never reuse a `(key, nonce)` or `(key, tweak)` pair.
3. Never reuse a Circuit ID on a link.
4. Never authenticate with an encryption key, or encrypt with an identity key.
5. Never expose the master secret outside `HKDF-Expand`.
6. Never downgrade silently — any failure is teardown plus zeroize.
7. Never let a cryptographic failure produce an observable response: no error cell, no ICMP, no timing difference.

## Wire constants — frozen, do not change

| Constant | Value |
|---|---|
| Cell payload | 1280 B |
| Transport header | 16 B |
| Routing header | 24 B |
| Cell total | 1320 B |
| Max on wire (IPv6) | 1368 B |
| Inner MTU | 1220 B |
| Protocol version byte | `0x30` |

Anything computing a size other than these is a bug, not a variation.

## Relay key handling

Relay public keys come from the **verified consensus**, never from a handshake message. Code that reads a peer key off the wire and then verifies against it has verified nothing.

## Forbidden in logs, metrics, and telemetry

Client IPs in any form including hashed or truncated · destination addresses or ports · payload bytes · circuit IDs · session keys · per-packet timestamps · credential tokens · per-circuit byte counts.

CI greps for these. Adding one is a build failure, not a review comment.

## Hot-path rules

- No `.unwrap()` or `.expect()` in packet handling, parsing, or forwarding. A panic in a relay's forward loop is a remote denial of service.
- No unbounded allocation from network input.
- Constant-time comparison for keys, MACs, tags, cookies, and credentials — use `subtle`.
- Zeroize master secrets, session keys, ephemeral keys, credentials, and replay state on teardown and epoch rollover.

## Test that proves the protocol works

Capture two consecutive links of one circuit. Payload bytes MUST differ in >99% of positions. If they match, onion routing is not implemented, regardless of what else passes.
