# ADR 0048 — The duplex rendezvous relay, and the nonce reuse it had to fix first

Status: Accepted
Date: 2026-10-01
Builds on: ADR 0039 (HS on V3 DATA cells), ADR 0047 (self-authenticating `.zero` resolution)
Advances: P4-5
Spec: architecture §13.3. No `spec/` change — the splice is already FROZEN in `spec/wire.md` §5.12.

## 1. A bug found on the way in

Before any of the relay work: the service's reply was sealed under the
**client's** message nonce.

```rust
let Some((n, ct)) = unframe(&body);              // n comes off the wire
let req = decrypt_cs(&k_cs, n, ct)?;
encrypt_sc(&k_sc, n, &resp)                      // ... and is reused here
```

`n` is attacker-chosen. A client that sends two frames carrying the same
`n` makes the service produce two messages under `(k_sc, n)`.
XChaCha20-Poly1305 under a repeated nonce leaks the XOR of the plaintexts
and allows Poly1305 key recovery — confidentiality and integrity both
gone for that direction. This is a direct breach of the invariant against
reusing a `(key, nonce)` pair, and it was reachable by any client that
could complete a rendezvous.

There was also no replay protection: `decrypt_cs` accepted any `n`, so an
old frame spliced back into the stream decrypted and was acted on.

With a single request and a single reply this was survivable in practice.
A stream makes both fatal, so they are fixed first, and they would have
needed fixing regardless.

## 2. Decision

**Each direction counts for itself.** `hs_client::StreamCounters` holds a
send counter that is never derived from anything the peer sent, and a
receive side that accepts only strictly-increasing nonces. The client
seals with `k_cs` and the service with `k_sc`, so both counting from 1 is
safe — `(k_cs, 1)` and `(k_sc, 1)` are different pairs, and a test pins
that reading because it is the reason per-direction counters are correct
rather than merely tidy.

**Strictly increasing, not contiguous.** A repeat is a replay and a lower
value is a reorder, and neither is distinguishable from an attacker
splicing an old frame back in, so both are dropped. Gaps are allowed:
cells can be lost, and demanding contiguity would turn one lost cell into
a permanently stuck stream.

**Exhaustion stops the stream.** `next_send` returns `None` at the limit
instead of wrapping, because wrapping restarts at a nonce already used
under that key. (The first implementation of this had an off-by-one that
burned the last usable nonce — `checked_add` failed before the value was
returned. Caught by the test that drives the counter to the edge, which
is why that test constructs a counter at the limit rather than asserting
something vacuous.)

**The relay is two halves with a shared cancel.** `relay_stream` runs
uplink and downlink concurrently; either finishing notifies the other, so
a close in one direction cannot leave the stream half-open. Chunks are
`MAX_STREAM_CHUNK` = 1024 B, which with the 8-byte frame nonce and the
16-byte AEAD tag fits a 1264-byte control-cell body with headroom — and a
test asserts that, so a future framing field cannot silently push a
full-size chunk over the edge and fail only under load.

**Only the rendezvous is retried, never the relay.** Establishing a
rendezvous does not touch the client's socket, so a failed attempt costs
nothing and the next introduction point can be tried. Relaying consumes
the stream, so it happens once, after a meeting point exists. The first
version of the SOCKS5 loop moved the stream into the connect call inside
the `for` loop; it compiled only because both match arms returned, so the
"try each introduction point" comment described a loop that could never
iterate.

**The rendezvous point is chosen at random, and never equals the
introduction point.** Deterministic choice would send every client of a
given consensus to the same relay, concentrating both load and visibility
of hidden-service traffic. One relay serving as both intro and rendezvous
point would see both halves of the meeting.

## 3. What a rendezvous point learns

Nothing new. It holds two circuits and cross-connects ciphertext sealed
under the client↔service keys, exactly as `spec/wire.md` §5.12 already
specifies. The counters and chunking live above that layer; the splice
itself is unchanged.

## 4. Consequences

  * `.zero` CONNECT now opens a real bidirectional tunnel, so protocols
    needing both directions open — TLS above all — work over a hidden
    service.
  * The `(k_sc, n)` reuse is gone, and replayed frames are dropped rather
    than delivered.
  * `encrypt_cs`/`decrypt_cs`/`encrypt_sc`/`decrypt_sc` now delegate to one
    `seal_msg`/`open_msg` pair; the nonce derivation existed four times
    and is now written once.

## 5. Still open for P4-5

  * **The service side still echoes.** `serve` answers `echo:<data>`
    rather than relaying to a local port; its nonce bug is fixed and it
    uses the same counters, but a real hidden service needs a
    `serve`-to-`local_port` relay. `relay_stream` is written to be usable
    from both ends, so this is wiring, not design.
  * **Intro-point PoW** still needs an amendment to FROZEN `spec/wire.md`
    §5.11 before it can be wired (ADR 0047 §3).
  * **Vanguards** remain unwired.
