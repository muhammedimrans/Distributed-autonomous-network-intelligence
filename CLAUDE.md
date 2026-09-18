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

## TEMPORARY V3 TEST OVERRIDE

**Why it exists:** the live Hetzner V3 integration testnet (Guard `89.167.84.13`, Mix1 `204.168.177.167`, Mix2 `204.168.174.147`, Exit `204.168.195.49`) has Mix1, Mix2, and Exit all in `204.168.0.0/16`, so `select_path_require_v3` cannot build a 4-hop L3 path — `DiversityValidator`'s mandatory IPv4 `/16` isolation rule (ADR 0013 §2, architecture §4.1) correctly and deterministically rejects it. This is intentional, working security policy, not a bug. To unblock V3 data-plane testing before the nodes are re-homed to distinct `/16`s, a narrow, explicit, opt-in bypass of only that one rule was added.

- **Env var:** `ZERO_V3_TEST_ALLOW_SAME_SUBNET` — must be set to exactly `"1"` to take effect. Absent, unset, or any other value: zero behavior change.
- **Scope:** `DiversityValidator::V3_TEST_ALLOW_SAME_SUBNET_ENV` / `same_subnet_test_override_enabled()`, `src/path_selection.rs`, inside `check_diversity`'s Rule 3 (IPv4 `/16`/IPv6 `/32`) branch only.
- **Client-side only.** Nothing in Authority/relay/consensus-generation/DHT code reads this variable. It is not deployed to any relay or DirAuth server — it only affects which paths a client is willing to select from an already-verified consensus.
- **NOT for production.** Every time it takes effect it prints a loud `[diversity] WARNING: ZERO_V3_TEST_ALLOW_SAME_SUBNET=1 — bypassing IPv4/16 same-subnet rule ...` line — this is deliberate, per "never downgrade silently."
- **Narrow bypass:** it skips only the `/16`/`/32` same-subnet check. Fingerprint uniqueness, operator-family exclusion, AS-number isolation, hosting-provider isolation, guard-exit country/AS separation, V3 capability filtering, revocation, online status, protocol-version/trust verification, and role-pool requirements are all unaffected and still fully enforced.
- **Must be removed** once Mix2 and Exit are re-homed to genuinely distinct IPv4 `/16` networks. At that point the override becomes dead code and should be deleted along with its tests in `tests/phase5_path_selection_tests.rs`, not left in place "just in case."
