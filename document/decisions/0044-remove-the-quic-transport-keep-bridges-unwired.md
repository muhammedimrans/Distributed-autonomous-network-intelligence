# 0044 — The "QUIC" Transport Is Removed; Bridges Stay Designed and Unwired

**Date:** 2026-09-29
**Status:** Accepted
**Affects:** `src/transports/quic_transport.rs` (**deleted**);
`src/transports/transport.rs` (`TransportId::Quic` documented as reserved);
`src/transports/transport_selector.rs` (`create_transport` is now fallible,
`FALLBACK_ORDER` drops to two tiers); `src/lib.rs`;
`tests/phase4_transport_bridge_tests.rs`;
`spec/vectors/transport_bridge.json` (QUIC entry and `TRYING_QUIC` step
removed, amendment recorded in `_meta`).
**Does not affect:** the cell format, the key schedule, the handshake, or any
relay behaviour. Nothing here was reachable from a running client.
**Spec sections:** `spec/wire.md` §11 places transport framing explicitly out
of scope ("A future `spec/transport.md` may formalize this"), so no normative
text changes. The one `spec/` artifact touched is the Phase 4 test vector,
which is why this ADR exists — CLAUDE.md requires an ADR for any `spec/`
change.
**Amends:** ADR 0012 (Proposed), which specified the QUIC tier.

---

## 1. Context

P5-4 carried three modules — `transport_selector.rs`, `quic_transport.rs`,
`bridge.rs`, 745 lines — as reachable only from each other. D-P4 deferred
them on 2026-09-26: "QUIC/bridges — keep as-is, not on the V3 critical path,
revisit after P3." P3 is now 13/13, so the revisit came due.

Unlike ZDIL (ADRs 0019–0026, Approved), ADR 0012 is **Proposed**. Nothing
here was pre-decided.

Reading the code to make that decision turned up something that changes it.

## 2. The finding: the QUIC transport was not QUIC

`quic_transport.rs` opened a plain `tokio::net::UdpSocket` and prefixed each
1320-byte cell with three constant bytes — `0x43 0x01 0x30` — for a fixed
1323-byte datagram. Its own module doc claimed it was "disguised as HTTP/3 /
QUIC traffic" and would traverse "UDP 443 middleboxes".

It would do neither. There is no QUIC Initial packet, no TLS handshake
inside it, no version negotiation, no connection-ID negotiation, no packet
number encryption, no header protection, no ACK frames, and no variable
datagram sizes. There is no QUIC library in `Cargo.toml` at all. A
middlebox parsing QUIC rejects this on the first packet.

Worse than not helping, it hurts. Every datagram is exactly 1323 bytes and
every one begins with the same three cleartext bytes. That is a distinctive
signature that essentially nothing else on the internet emits — *more*
identifying than the raw UDP transport it was layered above, which at least
carries no magic prefix.

So a user who selected "QUIC" for censorship resistance would have been made
easier to detect, in the name of being harder to detect. That is CLAUDE.md's
"a fast path that skips a security property" defect class, in obfuscation
form: the security property claimed is camouflage, and the implementation
inverts it.

The test that was supposed to cover this, `test_vector_quic_conformance`,
round-tripped the framing through itself. It conformed to nothing external,
because nothing external was ever involved.

## 3. Decision

**Delete the QUIC transport.** Not rename, not gate, not document-and-keep.
The module's only reason to exist was the camouflage claim; take the claim
away and what is left is `RawUdpTransport` plus three wasted bytes and a
fingerprint. There is no honest use for it, and leaving it invites someone
to wire it later believing the doc comment.

**Keep `TransportId::Quic = 0x04` reserved.** The identifier is vocabulary
shared with ZDIL's consensus-supplied transport rankings and with the bridge
descriptor schema, so removing the variant would ripple into formats that
cross the wire. Reserved-without-implementation is the correct state, and
`TransportSelector::create_transport` now **fails closed** on it.

**Make `create_transport` fallible.** It previously returned
`Box<dyn ZeroTransport>` infallibly. `TransportId` values arrive from
off-machine — a consensus ranking, a bridge descriptor — so a build can be
asked for a transport it does not have. Refusing and letting the caller fall
to the next tier is right; silently substituting a different carrier than
the one named would put a client on a transport it did not choose.

**Keep `bridge.rs`, unwired.** It is a descriptor schema plus offline dual
(ML-DSA-65 + Ed25519) signature verification over RFC 8785 canonical JSON,
and HMAC partition slicing. It reuses the project's real `dual_sign` /
`dual_verify` rather than rolling its own, and it has no serving path — so
ADR 0040 §4's hazard (a bridge answering the CREATE version/suite `RETRY`
on a raw port, turning an unlisted address into a scanning oracle) is not
present in this code. It becomes present the moment a bridge *server* is
written, and that constraint is restated in §5 below.

**Keep `transport_selector.rs`, unwired, minus the QUIC tier.**

## 4. Alternatives rejected

**Wire the selector as-is.** Would have shipped the fingerprinting tier as
tier 2 of the ladder every client walks.

**Rename it to what it is (`UdpWithConstantPrefix`).** Honest naming, but
the thing named is strictly worse than the `RawUdpTransport` already in the
ladder. Keeping a transport nobody should choose is a trap with a clearer
label on it.

**Replace it with real QUIC now, via `quinn`.** A genuinely useful project —
QUIC/443 camouflage is worth having — but it is a new dependency, a new
handshake surface, and a new fingerprinting analysis of its own (a QUIC
stack that does not look like a *browser's* QUIC stack is its own tell).
That is a feature with an ADR, not a cleanup. Removing the false one does
not block building the real one.

**Delete all three modules.** `bridge.rs`'s descriptor verification is
correct, reviewed work against a real threat (censored clients needing
unlisted guards), and ADR 0012 remains Proposed rather than rejected.
Deleting it would discard the design, not just the dead code.

## 5. Consequences

  * The fallback ladder is two tiers: raw UDP for throughput, TLS 1.3
    because HTTPS/443 is the carrier most likely to survive a middlebox.
    Falling between them is not a downgrade in CLAUDE.md's sense — every
    tier carries the same V3 cells with the same crypto, only the carrier
    differs.
  * `spec/vectors/transport_bridge.json` loses its QUIC entry and its
    `TRYING_QUIC` step; the remaining steps renumber. The amendment is
    recorded in the vector's own `_meta` so the change is legible from the
    artifact, not only from here.
  * **P5-4 is not closed by this.** `bridge.rs` and `transport_selector.rs`
    are still unwired, and wiring them is a feature (bridge distribution,
    a bridge server, and a decision about the selector's disk state — see
    below), not a cleanup. What this ADR closes is the question P5-4 asked:
    these are not all dead code to delete, and one of them was actively
    dangerous.
  * **Constraint carried forward for whoever builds a bridge server**
    (ADR 0040 §4): a bridge must either sit behind a pluggable transport
    that absorbs unrecognised input before it reaches the CREATE branch, or
    suppress the version/suite `RETRY` entirely. For a listed relay that
    `RETRY` leaks nothing, because the address is published. For an
    unlisted bridge the address's existence *is* the secret, and a
    deterministic reply turns the bridge into a reliable scanning oracle.

## 6. Open

### Two defaults that no longer agree

There are two transport orderings, and this ADR moved only one of them:

  * `TransportSelector::FALLBACK_ORDER` — the selector's own default, used
    when ZDIL is not consulted. Now `[RawUdp, Tls13]`.
  * `zdil::params::DEFAULT_TRANSPORT_RANKING` — ZDIL's answer for an ASN it
    has learned nothing about. Still `[RawUdp, Quic, Tls13]`.

That is deliberate, not an oversight, and the layering is the reason: ZDIL
validates the shared *vocabulary* (ADR 0024 §3.1's approved set, which a
consensus may legitimately name), while the selector validates what this
build can actually *construct*. A ranking naming `Quic` is well-formed; the
selector refuses to build it and falls through. Both halves are asserted in
`phase1g_zdil_params_tests`.

It is still an inconsistency worth closing. The cost today is nil — the
probe loop breaks out of an unconstructible tier immediately — but a
vocabulary default that names something no build implements is the kind of
thing that reads as a bug to the next person. Closing it properly means
deriving ZDIL's default from the implemented set rather than hardcoding it,
which is a ZDIL change and belongs with P5-6's remaining work.


`TransportSelector` persists `~/.zero/transport_state.json`: a durable map
from node id to `last_working_transport`, `last_success_ts` and
`consecutive_failures`. That is a per-relay contact history on the user's
disk, surviving reboots, for every node contacted — not only guards, which
are already persisted deliberately.

It is not covered by CLAUDE.md's forbidden-fields list, which governs logs
and telemetry rather than local state, so it is not a violation today. But
it is the kind of artifact that is read off a seized machine, and it wants
a decision — what is stored, for how long, and whether it should be
encrypted at rest with the rest of the client state — **before** this
selector is wired, not after. Flagged rather than changed here: nothing
reads or writes that file in a running client, so there is no live exposure
to fix, and the decision belongs with whoever wires the selector.
