# 0040 — Guard Liveness Probing via `RETRY` on an Unsupported Suite

**Date:** 2026-09-27
**Status:** Accepted
**Affects:** `src/path/guard.rs` (`is_reachable`, rewritten; new
`build_liveness_probe_cell`; three new tests in `v3_liveness_probe_tests`);
`src/relay/node_loop.rs` (the V3 CREATE branch — a version/suite check that answers
`RETRY`, placed after the existing `retry_cookie` gate and before any asymmetric work).
**Does not affect:** the CREATE/CREATED state machine, the key schedule, the transcript,
`retry::compute_cookie` or the cookie's own rules; `handshake_codec`'s parser (the probe
is rejected by the *existing* `UnknownSuiteId` check, which is unchanged); any cell
format; any consensus or directory logic.
**Spec sections:** `spec/handshake.md` §7 (relay step 1), §8 (`RETRY`). This ADR records
an *implementation* of behaviour those sections already permit and describe. No
normative text changed, and `spec/vectors/cookie.json` is untouched.

---

## 1. Context

P3-10 deleted the classical plane. `guard::is_reachable` — the probe behind guard
selection, the guard-set reachability filter, and the §4.3 `Unreachable` rotation
trigger — still sent a classical `MSG_HANDSHAKE` (0x01) datagram and treated any reply
as liveness. A V3-only relay never answers that byte, so after P3-10 the probe would
have reported **every live guard as unreachable**, silently breaking guard selection
and rotation. The bug was caught before the removal shipped; this ADR records what
replaced it.

The requirement is narrow and awkward: prove that *something* is listening at an
address, cheaply, without a completed handshake — because at probe time the client is
deciding whether to bother attempting one, may be probing several candidates at once,
and the persisted guard set may hold members whose keys it has not re-bound from the
current consensus.

## 2. Decision

**Client.** `is_reachable` sends one well-formed V3 `CREATE` cell whose `suite_id` is
`0xFFFF`, a value no Zero Protocol suite defines (`SUITE_ZP3_A` is `0x0001`).
`protocol_version` is the real `PROTOCOL_VERSION_ZP3`, so the relay rejects on the suite
field specifically. `retry_cookie` and `next_hop_fingerprint` are zero, as §3 requires
of a first-contact CREATE; the X25519 and ML-KEM fields are fresh random bytes and the
circuit id is fresh per probe, so two probes are not correlatable with each other and
neither reuses key material. Any reply within 3 s means reachable.

**Relay.** In the CREATE branch, after the existing `retry_cookie` verification and
before any asymmetric work, the relay reads `protocol_version` and `suite_id` straight
out of the payload (§3 offsets `1..3` and `3..5`). If either is unsupported it issues a
`RETRY` and discards the cell.

**This is what §7 relay step 1 already specifies:**

> an unsupported `protocol_version` or `suite_id` MAY be handled by RETRY (§8) rather
> than silent discard. […] Its role here is narrower: avoiding a silent discard that is
> indistinguishable from network loss for a legitimate but version-mismatched client.
> […] the `RETRY` tells it only that the relay is reachable at this address.

The spec names reachability signalling as this exchange's purpose. The client half is
an ordinary client doing what §3 allows; the relay half was simply not implemented yet.

## 3. Alternatives rejected

**A bare `MSG_KEEPALIVE` echo.** Cheapest, but `spec/wire.md` §5.1 defines KEEPALIVE as
a payload-carrying cell, not a ping, and relays currently drop it unprocessed. Making it
echo would be a genuine wire-behaviour change needing normative text — the opposite of
using what is already specified.

**A TCP connect to the guard's TLS port.** No new wire semantics, but the TLS listener
binds `tls_guard_port` and is conditional (`use_real_tls || L3`), so it is neither at
the advertised address nor always present. It would answer a different question.

**A real CREATE with a valid suite.** Proves more, but costs the relay an ML-KEM-768
decapsulation per probe — a CPU-amplification lever against every relay in the
candidate pool, which is precisely what §8's cookie exists to prevent.

**Consensus `online` flag only, no probe.** Already consulted, and insufficient: it is
network-wide state minutes old, not "can *this* client reach *this* address right now",
which is what the §4.3 `Unreachable` trigger is about.

## 4. Consequences

**Cost and amplification.** A mismatched CREATE costs one BLAKE2b-128 and one 1320-byte
reply against a 1320-byte input — exactly 1:1, never an amplifier, and strictly cheaper
than the handshake it replaces. The check precedes all asymmetric work.

**Reflection.** A spoofed source makes a relay send 1320 bytes to the spoofed address.
This is a 1:1 reflector, not an amplifier, and is a property `RETRY` already has under
load (§8 issues one to an unauthenticated, spoofable UDP source). No new class of abuse.

**The probe proves reachability, never identity.** A `RETRY` carries no signature and
the probe holds no key for the address, so anything on-path can produce one. Callers
MUST use it only to order and filter candidates the verified consensus already vouches
for, never as a trust decision. `is_reachable`'s doc comment says so; the guard-set
construction path it feeds re-binds every hop's keys from the consensus regardless.

**IPv4 only.** §8 leaves the IPv6 source serialization for the cookie unspecified, so
`retry::RetryCookieKeys::issue` refuses an IPv6 source and the relay stays silent. An
IPv6-only relay therefore reads as unreachable. This fails closed — a guard is skipped,
never wrongly trusted — and lifts when §8 specifies the IPv6 encoding.

**A version-mismatched client now learns the relay is up.** That is the intended effect
of §7 step 1, and it is the behaviour change here: previously such a client saw silence
indistinguishable from packet loss.

**Constraint on future bridge work — the one place this ADR departs from §7's own
reasoning.** §7 closes its note by arguing the exception "gives an attacker no
information that a stateless cookie exchange does not already leak for free". That
holds for a *listed* relay, whose address is published in the consensus: its existence
is not a secret, so confirming it reveals nothing. It does not hold for an **unlisted
bridge** (ADR 0012, "unlisted guards distributed out-of-band to censored clients"),
where the address's existence *is* the secret being protected. There the leak is not
free, and it is worse than the pre-existing load-gate `RETRY`, which only answers under
load and is therefore not a reliable oracle; this branch answers deterministically, on
every probe.

No bridge server mode exists today — `bridge` is a descriptor role (`node_ads.rs`) with
no serving path through `node_loop`, confirmed by grep over `src/relay/` and `main.rs` —
so nothing deployed is affected and this ADR does not withhold the change on that basis.
But **when bridges are implemented they MUST NOT expose this branch on a raw,
unobfuscated port.** Either reach a bridge only behind a pluggable transport whose outer
layer authenticates or absorbs unrecognised input before it reaches the CREATE branch,
or suppress the version/suite `RETRY` on a bridge and let a mismatched client see
silence — accepting §7's stated cost (indistinguishable from packet loss) in exchange
for not being scannable. A bridge that answers this probe is discoverable by scanning,
and that trade is the bridge's to make, not this probe's.

## 5. Tests

`src/path/guard.rs::v3_liveness_probe_tests` pins the probe's shape: it parses as a
1320-byte `CREATE`, carries the real protocol version so the relay rejects on the suite
field alone, is refused by `handshake_codec::parse` with `UnknownSuiteId(0xFFFF)`
specifically, holds the zero cookie and zero next-hop fingerprint §3 requires, and does
not repeat across calls. The relay half is exercised by the existing handshake
round-trip suite, which continues to pass unchanged — a conforming CREATE never reaches
the new branch.
