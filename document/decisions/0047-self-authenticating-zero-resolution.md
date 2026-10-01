# ADR 0047 — `.zero` resolution is self-authenticating, or it does not happen

Status: Accepted
Date: 2026-10-01
Builds on: ADR 0045 (the v3 address), ADR 0046 (dual-signed descriptors)
Advances: P4-5
Spec: architecture §13.1–13.2. No `spec/` change.

## 1. The step that could not be made safe

Resolving a `.zero` name went through two DHT lookups:

1. `dht_key_for_domain(domain)` → a `ZeroDnsRecord` whose value is the
   service's Ed25519 public key.
2. `HiddenServiceDescriptor::dht_key(service_pubkey)` → the descriptor.

Step 2 is fine. Step 1 is not, and no amount of signature checking fixes
it: a name record is **self-signed**. Its `owner_pubkey` is whoever signed
it, and nothing anywhere binds the string `blog.zero` to a particular key.
Anyone can publish a record claiming any name and pointing at their own
service, and conflict resolution is by `(version, timestamp)`, so a later
record with a higher version wins.

A client following that pointer would then fetch the attacker's
descriptor, verify it — successfully, because it is genuinely the
attacker's descriptor, correctly signed — and connect. Every signature
check along the way passes. The whole chain is sound except for its first
link, which is unauthenticated, and that is enough.

Both halves (`publish_hs_name_record`, `lookup_descriptor`) were dead
code: neither had a caller. So this is not a migration, it is removing a
trap before something falls into it.

## 2. Decision

**A v3 address resolves. Nothing else does.**

`resolve_hs_address(dht, &HsAddressV3)` takes the service's Ed25519 key
**from the address** (ADR 0045 carries it in full), derives the
descriptor's DHT location from that key, fetches, and verifies with
`verify_for_address` (ADR 0046: version floor, name binding, both
signatures). There is no step whose answer has to be believed. The old
two-step resolver is deleted rather than kept alongside — a safe path and
an unsafe path for the same job is just the unsafe path with extra steps.

**SOCKS5 refuses a name that is not a v3 address.** `blog.zero` gets
"host unreachable" and a log line saying why. This looks like a missing
feature and is the opposite: there is nothing to check such a name
against, so resolving it would mean asking the directory "who is this?"
and trusting the reply — exactly what ADRs 0045 and 0046 removed. Short
memorable names need a naming system with its own authority story
(registration, first-use pinning, a petname layer); inventing one
implicitly inside a resolver is how you get the step this ADR deletes.

**Being at the right DHT key is not evidence.** A DHT location is public
and anyone can write near it. The address binding is what makes a fetched
descriptor trustworthy, and a test plants a valid descriptor belonging to
another service and confirms it is still refused.

## 3. What is still missing, and why it is not fudged

The SOCKS5 CONNECT still fails after a successful resolution. The client
now holds everything a connection needs — the service's DH public key and
its verified introduction points — but carrying the SOCKS stream over the
rendezvous splice is not wired. `hs_v3_conn::connect` exchanges a single
request/response pair and the service side echoes; a tunnel needs a
duplex relay at both ends.

That could have been papered over by sending the client's first request
and returning one response. It would carry a plain `GET` with
`Connection: close` and silently break everything needing both directions
open, TLS included — and SOCKS5 cannot tell the caller which it is about
to get. A refusal with an accurate reason is worth more than a tunnel
that works for the demo.

**Intro-point proof of work is also not wired, and the reason is a
constraint rather than a choice.** `spec/wire.md` §5.11 is FROZEN and the
INTRODUCE message is `service_pubkey(32) ‖ u16(len) ‖ introduce_payload`,
with the payload explicitly opaque to the introduction point. There is
nowhere to put a PoW nonce that the intro point is allowed to read.
Wiring `IntroPointPow` therefore requires amending a frozen section of
the wire spec, with its own ADR and a `hs_control.json` vector update. It
is a protocol change, not a wiring job, and it should be decided as one.

## 4. Consequences

  * A client that resolves a `.zero` v3 address and gets a descriptor has
    verified it end to end from the name alone. No directory, DHT node or
    relay is trusted for identity at any point.
  * Vanity `.zero` names do not resolve. This is a deliberate capability
    reduction relative to what the (dead) code gestured at.
  * The remaining work for P4-5 is a duplex rendezvous relay at both ends,
    plus PoW as a separate frozen-spec amendment.
