# ADR 0053: Real TCP at both ends, and mixing in both directions

**Status:** Accepted, 2026-12-25
**Affects:** the exit's TCP handling, the client's SOCKS5 proxy, the client's delivery of returning packets,
and what a mix does with returning cells. The wire format is unchanged.
**Replaces:** the synthetic SOCKS5 ports of ADR 0048, and the exit-side SYN-ACK bookkeeping of ADR 0047.

## Problem

The first live run with mixing switched on failed every HTTPS request with a TLS "bad record MAC". The exit
wrote TCP segments to the destination in the order they arrived, and mixes exist to change that order.
The hand-written TCP had more gaps: the exit never sent lost data again and ignored the client's window, and
the SOCKS5 proxy, which imitated a TCP client, had no ordering and dropped data when its queue was full.

Returning traffic was not mixed at all. Most traffic flows in that direction, and published attacks on
mixnets use it.

## Decision

1. **The exit runs a TCP stack**, smoltcp, one small instance per connection (`src/relay/tcp_endpoint.rs`).
   The exit still ends the client's connection and opens its own, so a destination never sees the client's
   TCP fingerprint, and the relay needs no extra privileges.
2. **The exit decides how much is under way.** smoltcp's controllers start with 2 KB, which costs a web page
   several round trips of three quarters of a second. `Window` starts at 64 KB, doubles each round trip until the first
   loss, then grows by a sixteenth, and shrinks by three tenths on a loss.
3. **The SOCKS5 proxy opens an ordinary kernel connection** bound to the tunnel's address and, on Linux, to
   the tunnel device. Without the tunnel the connection fails; it cannot leave another way.
4. **A mix delays returning cells too**, with the same distribution as forward ones.
5. **The client puts returning TCP packets back in order** (`src/v3/in_order.rs`), using the cell numbers the
   exit already assigns. It waits at most 250 ms for a missing one. Other protocols do not wait.
6. One circuit may hold at most 512 of the exit's 4096 connections.

## Measured

Simulated path, 330 ms round trip plus two mixes with a mean of 20 ms each, in the return direction:

| | 5 MB download |
|---|---|
| as they arrive | 47 KB/s (measured with 1 MB) |
| put back in order | 502 KB/s |
| the same with a relay limited to 295 KB/s | 263 KB/s |

A 100 KB page takes 1.4 s. The simulation is `speed_over_a_mixed_link` in `src/relay/tcp_endpoint.rs`.

## Consequences

- Mixing here is weaker than in a mixnet of single-use packets: a circuit keeps one identifier per link, so the
  delay blurs timing but does not hide which circuit a cell belongs to (architecture §12.5). Mixing only one
  direction made even that easy to avoid by watching the other.
- A round trip gains about 40 ms from mixing the replies.
- The forward direction is not put back in order: link padding uses the same number sequence, so the exit
  cannot tell a missing cell from padding. The client's kernel tolerates reordering on its own.
- A connection whose client vanishes ends after 150 s instead of 300 s; an idle live one is kept.
- smoltcp is a new dependency in the exit's path (0BSD licence; it denies unsafe code crate-wide).
