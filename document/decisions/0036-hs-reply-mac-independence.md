# 0036 — Hidden-Service Reply-MAC Independence from `sphinx.rs`

**Date:** 2026-09-20
**Status:** **Implemented** (approved by the project owner and implemented on
branch `claude/zero-protocol-v3-audit-8kxac9`, in the commit that adds
`src/hs_crypto.rs`, removes `derive_relay_reply_key`/`compute_reply_mac`
from `src/sphinx.rs`, and updates this file — see that commit's diff for
the exact file list, and PR #22 for the branch this shipped on). This does
**not** make HS "V3-native" — see "What this ADR is not" below, unchanged
by implementation.
**Affects (implemented):** `src/hs_relay.rs:309,320` (call sites updated to
the new module path, signatures/call shape unchanged); new module
`src/hs_crypto.rs` (both functions moved verbatim, `pub` — same visibility
as before the move, since narrowing to `pub(crate)` was tried and reverted:
it introduced a real `dead_code` lint in the `zero_protocol` *library*
crate build, because `derive_relay_reply_key`'s only callers,
`hs_relay.rs`/`daemon.rs`, are binary-crate-only modules — `pub` avoids
that without changing anything meaningful about who can actually reach the
functions); `src/sphinx.rs` (both functions removed; `verify_reply_mac`
stays, now calls `crate::hs_crypto::compute_reply_mac`); `src/lib.rs`/
`src/main.rs` (`hs_crypto` declared in both, matching `sphinx`'s own
dual-crate declaration — `sphinx` is `pub mod` in `lib.rs` and `mod` in
`main.rs`, so `hs_crypto` needed the same shape or `sphinx.rs`'s own
internal call would fail to compile in the library target). Also updated:
`src/daemon.rs:337`, `src/node_loop.rs:3460`, `src/forwarder.rs:756,879`
(all four additional call sites the original ADR draft already
enumerated, plus `sphinx.rs:131`'s own internal call, found during
pre-implementation re-verification and not previously enumerated — see
implementation notes below).
**Spec sections:** none — this was a code relocation, not a protocol,
wire, or cryptographic design change. The relocated functions' behavior,
inputs, outputs, and call sites are byte-identical to before the move —
proven by a golden-value test (`src/hs_crypto.rs`'s `tests` module) and by
identical pass/fail results on every test exercising these functions,
before and after the move (see implementation notes below).
**Does not affect:** `sphinx.rs`'s remaining functions (`build_sphinx_packet`, `process_sphinx_packet`, `path_to_sphinx_hops`, etc. — untouched, `sphinx.rs` is not deleted by this ADR's implementation); `crypto.rs`'s classical session/onion family (`SessionKeys`, `onion_encrypt`/`decrypt`, `client_session`, `hybrid_derive_keys`) — HS's other, larger dependency on classical crypto is unaffected and unaddressed by this ADR; `handshake_engine.rs`, `kdf.rs`, or any V3-native mechanism — this ADR does not make HS "V3-native" in any sense, see "What this ADR is not" below.

## Implementation notes (added post-approval, not part of the original Proposed text)

Re-verification immediately before implementing (as instructed) found two
things the original ADR draft didn't anticipate, neither of which changed
the ADR's premise or required stopping:

1. **Line-number drift, not content drift.** The ADR's cited `forwarder.rs`
   line numbers (767, 890) had drifted to 756/879 by the time of
   implementation, from this session's own later, unrelated D3
   checksum-consolidation commit. The call sites themselves — same two
   functions, same call shape — were unaffected; only their line numbers
   moved.
2. **A sixth call site the ADR didn't enumerate:** `sphinx.rs`'s own
   `verify_reply_mac` (kept in `sphinx.rs`) calls `compute_reply_mac`
   internally. This needed repointing to `crate::hs_crypto::compute_reply_mac`
   alongside the five call sites the ADR did enumerate
   (`daemon.rs:337`, `node_loop.rs:3460`, `hs_relay.rs:309,320`,
   `forwarder.rs:756,879`).

No V3-native equivalent was found to have appeared since the ADR was
written (re-checked `handshake_engine.rs`, `kdf.rs`, and a broader
`relay_reply`/`reply_mac` grep across `src/`) — the ADR's premise still
held at implementation time.

Before/after test evidence: all 8 `tests/release10c_*.rs` files (119 tests
total), `hs_relay.rs`'s own 17 internal tests, and `tests/w2_crypto_fix_tests.rs`'s
9 tests were run against the pre-move code (via `git stash`) and the
post-move code — identical pass counts and identical individual results in
every case. A new golden-value test was added (`src/hs_crypto.rs`'s `tests`
module) since no existing test called the real (non-mirrored)
`derive_relay_reply_key`/`compute_reply_mac` with a fixed input and a fixed
expected output before this work.

---

## Problem

`document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md` §13 describes hidden services as already migrated and frozen under V3 (architecture §0.3, D-10: "Hidden services and .zero DNS moved from 'deferred' to frozen. They are already implemented."), with no stated dependency on `sphinx.rs`. Verified against source this session:

- `src/hs_relay.rs:309`: `let relay_reply_key = crate::sphinx::derive_relay_reply_key(&session.circuit_key);`
- `src/hs_relay.rs:320`: `let mac = crate::sphinx::compute_reply_mac(&relay_reply_key, &body);`

Both calls are **unconditional** — no `require_v3` gate, no feature gate, reachable regardless of any client's V3 setting, because hidden services are architecturally a third mechanism, independent of both the classical Sphinx data plane and the V3 `wire_cell`/`onion_fwd`/`onion_bwd` data plane (confirmed: zero `require_v3` references anywhere in `hs_circuit.rs`/`hs_relay.rs`, this session and the prior session's Legacy V2/Sphinx Runtime Audit).

Exhaustive grep of `hs_circuit.rs`/`hs_relay.rs` this session found no other `sphinx::` call sites beyond these two — the rest of HS's non-V3 dependency is on `crypto.rs`'s classical session/onion family (`SessionKeys`, `onion_encrypt`/`decrypt`, `encrypt_cell_with_nonce`, `client_session`, `hybrid_derive_keys`, `generate_keypair`, `pq_generate_keypair`, `pq_decapsulate`, `verify_confirmation_mac`), a separate, larger dependency this ADR does not address.

**Consequence:** `src/sphinx.rs` cannot be deleted — not merely "should not," but structurally cannot compile out — while `hs_relay.rs` calls two of its functions. This is true **regardless of any decision about `require_v3`'s default**, since HS never reads that flag. Retiring the classical Sphinx data plane (a separate, larger, unresolved question — see the prior V2→V3 Migration Archaeology report and the `require_v3=false` Retirement Audit, both this session) is blocked on this specific two-function dependency independent of everything else in that larger question.

**No V3-native equivalent exists.** `handshake_engine.rs` and `kdf.rs` implement V3's per-circuit hybrid handshake and HKDF-SHA-512 key schedule respectively — both are designed around V3's telescoping `WireCell` circuit model (per-hop `V3SessionKeys`, epoch/sequence-scoped), not around HS's fixed 3-hop, `crypto.rs`-classical-session circuit model. Adapting HS to consume either would be new cryptographic design work, which this ADR explicitly declines to propose (see "What this ADR is not").

## What this ADR is not

This ADR does **not** propose:
- Redesigning HS's reply-MAC scheme.
- Making HS "V3-native," in the sense of migrating it onto `wire_cell`/`onion_fwd`/`onion_bwd` or `handshake_engine.rs`/`kdf.rs`.
- Any change to HS's cryptographic behavior, wire format, or the two functions' inputs/outputs.
- Deleting `sphinx.rs`. `sphinx.rs` continues to exist, in full, after this ADR's implementation — it loses exactly two functions to relocation, and remains load-bearing for the classical/`require_v3=false` data plane, the CLI demo (`zero client`/`zero demo`/`zero sphinx`), and its own internal tests.

This ADR proposes exactly one thing: **relocate** `derive_relay_reply_key` and `compute_reply_mac` out of `src/sphinx.rs` into a new, standalone module, with identical signatures and identical behavior — a move, not a rewrite. This removes hidden services' incidental dependency on `sphinx.rs` *surviving*, which is a prerequisite for `sphinx.rs`'s eventual deletion (itself gated on a separate, much larger decision about `require_v3`'s default — see ADR 0035's scope boundary and the prior session's `require_v3=false` Retirement Audit, both of which this ADR does not reopen).

## Proposed option (the only one considered)

Move `derive_relay_reply_key` (`sphinx.rs`, currently called at `daemon.rs:337` in addition to `hs_relay.rs:309` — both call sites would be updated to the new module path) and `compute_reply_mac` (`sphinx.rs`, called at `node_loop.rs:3460`, `hs_relay.rs:320`, `forwarder.rs:767,890` — all four call sites would be updated) into a new module, proposed name `src/hs_crypto.rs` (open to a different name at review time — nothing about the function bodies depends on the module name).

No alternative options are proposed. The task instructions for this ADR are explicit that only one relocation option should be presented, not a menu of cryptographic redesigns.

## Why this is the right prerequisite, not scope creep

`compute_reply_mac`/`derive_relay_reply_key` are two small, self-contained functions (BLAKE2b-keyed MAC construction, confirmed in the prior session's audit of `sphinx.rs`'s crypto dependencies — no PQ primitives, no `sphinx.rs`-specific state). They do not depend on `SphinxPacket`, `build_sphinx_packet`, or any other Sphinx-packet-format-specific code in the same file — confirmed by reading their current implementations use only `blake2`, matching keys/MACs passed as parameters. Their location in `sphinx.rs` is historical (both files came from the same original module, per the V2→V3 Migration Archaeology report's finding that `sphinx.rs` was never split even when its role narrowed), not structural.

## Security model

Unchanged. The relocated functions retain identical inputs, outputs, and calling convention — this is a `mod`/`use` change, not a cryptographic change. `hs_relay.rs`'s own MAC verification (`hs_relay.rs:320` and its callers) is unaffected in behavior; only the fully-qualified path changes from `crate::sphinx::compute_reply_mac` to the new module's path.

## Compatibility

No wire, consensus, or protocol change. All five current call sites (`daemon.rs:337`, `node_loop.rs:3460`, `hs_relay.rs:309,320`, `forwarder.rs:767,890`) would need their import/call path updated in the same commit as the move, to avoid a broken intermediate state — implementation detail for whoever executes this ADR once approved, not specified further here since **this ADR does not authorize implementation**.

## Testing strategy (for the eventual implementation, not performed here)

The existing tests exercising these two functions (identified in the prior session's Legacy V2/Sphinx Runtime Audit: `sphinx.rs`'s own internal tests touching `compute_reply_mac`/`derive_relay_reply_key`, plus `hs_relay.rs`'s own tests) would need to continue passing unchanged after the move — a pure relocation should not change any test's expected output. No new tests are proposed by this ADR beyond "the existing suite still passes," since no behavior changes.

## Rejected alternatives

None formally evaluated — per this ADR's scope, only the relocation option was considered, as instructed. A redesign of HS's reply-MAC scheme onto a V3-native construction was explicitly out of scope for this ADR and is not evaluated here.

## Operational rollout

**Implemented, following explicit approval.** No staged rollout needed — this is a compile-time relocation with no runtime configuration, feature flag, or migration step. The implementing commit ships the relocation, the updated call sites, and a golden-value test in one change; see "Implementation notes" above for what re-verification found at implementation time and the before/after test evidence.

## Related ADRs

None directly — this ADR does not modify or depend on any other ADR's decision. It is procedurally related to the (not-yet-written) eventual decision on `sphinx.rs`'s fate and `require_v3`'s default, which remain out of scope here per this session's explicit instruction not to expand into product decisions requiring separate approval.
