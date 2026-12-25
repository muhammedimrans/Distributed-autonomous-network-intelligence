# ADR 0054: Instant connections, and one window per circuit

**Status:** Accepted, 2026-12-25
**Affects:** how the client carries TCP (`src/client_runtime/tunnel_tcp.rs`), the TCP both ends share (`src/tcp/`), the
exit's handling of a connection's first packets, and the client's DNS proxy. Cells are unchanged; what the TCP
packets inside them may do is now in `spec/wire.md` §5.10a.
**Replaces:** in ADR 0053, decision 3 (SOCKS5 over a kernel connection), decision 5 (the in-order queue by cell
number and its 250 ms wait), and the client's table that tied a TCP flow to a circuit.

## Problem

A round trip takes 0.5 s at level 1 and 0.75 s at level 3, and that is geography: no code makes it shorter. What
code decides is how many round trips a task needs. An HTTPS request needed three before its first byte (TCP, TLS, the
request), a new connection began at the speed of a stranger although its neighbour had just learned what the circuit
can carry, and uploads depended on the operating system's TCP, which takes the changed order of packets for loss.

## Decision

1. **The client ends every program's TCP connection itself and answers at once.** Its own connection carries the
   data to the exit. The client chooses the exit's first sequence number and puts it into the unused
   acknowledgement field of the SYN, so data can follow right behind the SYN. This saves one round trip for every
   connection. The idea is that of Tor's optimistic data (proposal 174). Only IPv4 is answered in advance: programs try
   IPv6 and IPv4 at once and keep what answers first, and not every exit has IPv6.
2. **All connections over a circuit share one window, one rate and one measured round trip** (`Path`), as RFC 3124
   and RFC 9040 propose and as Tor does per circuit since proposal 324. A new connection starts with what is known.
3. **Uploads use the same sender as downloads**, whatever the operating system.
4. **A connection keeps its circuit from the SYN to its last packet.** At level 3 there are three circuits, and new
   connections take turns between them. Packets of a connection
   that arrive over another circuit are refused, so one exit cannot speak in a connection of another.
5. **Order and loss are told apart.** Mixes change the order of packets, with a tail that no fixed allowance covers.
   - Packets after a gap wait at the receiver until the gap closes, and are reported at most every 10 ms.
   - A packet counts as lost when one that left a quarter of a round trip later has arrived (RFC 8985). If the packets
     turn up after all, the slowdown is taken back (the idea of RFC 4015) and the allowance grows, up to half a round trip.
   - Up to 2% loss within a round trip does not slow the sender down (as in BBR). A round trip that has grown by a
     quarter does, because then packets are queueing.
   - After a silence of about a round trip the last packet is sent again, to learn what is missing (RFC 8985, tail loss
     probe).
6. **The exit refuses at once.** A connection that its policy forbids, or that is over its limits, is answered with a
   reset. Before, the exit said nothing, and with instant connections the program would wait for the answer.
7. **DNS keeps one HTTP/2 connection to its resolver**, opened when the tunnel comes up. A name in regular use is asked
   for again before its answer runs out.

`instant_connect = false` in `config.toml` turns decision 1 off.

## Defects found on the way, all in the code before this change

- At level 3 the client forgot a connection's circuit when the program had finished sending. What followed went over
  one of three circuits at random, and the exit ignored it on the other two. A program that ends its side
  before it reads the answer lost the connection two times out of three.
- smoltcp drops the data of a packet that a newer acknowledgement has overtaken. Behind a mix that hits every
  connection with data in both directions.
- The client's route to the Guard failed on machines whose default route is `onlink`, as on some cloud servers. Packets
  for the Guard then went into the tunnel. The client now copies the machine's real route, and does not connect
  without it.
- The DNS cache had no limit, and the DNS client used a proxy named in its environment, outside the tunnel.

## Measured

`scripts/lab` runs the real binaries in network namespaces with the delays of the 25 December testnet. The
figures are medians of three to five requests, before and after, on one machine.

| | Level 1 | Level 2 | Level 3 |
|---|---|---|---|
| Connection open | 0.48 → 0.00 s | 0.53 → 0.00 s | 0.71 → 0.00 s |
| HTTPS, first byte | 1.46 → 0.98 s | 1.61 → 1.08 s | 2.21 → 1.48 s |
| HTTPS page of 100 KB | 2.06 → 1.14 s | 2.39 → 1.28 s | 3.12 → 2.04 s |
| 24 objects of 40 KB, 6 at once | 3.45 → 2.80 s | 3.99 → 2.97 s | 5.28 → 4.47 s |
| 5 MB download | 1021 → 2292 KB/s | 864 → 2502 KB/s | 589 → 1194 KB/s |
| 20 MB download | 1709 → 3997 KB/s | 1413 → 2585 KB/s | 953 → 2258 KB/s |
| 2 MB upload | 286 → 1292 KB/s | 241 → 1127 KB/s | 216 → 402 KB/s |

The same with 0.5% of all packets lost on every link and 40 Mbit/s per link:

| | Level 1 | Level 3 |
|---|---|---|
| Connection open | 0.49 → 0.00 s | 0.69 → 0.00 s |
| HTTPS, first byte | 1.47 → 0.99 s | 2.78 → 1.47 s |
| HTTPS page of 100 KB | 2.89 → 2.42 s | 3.57 → 2.85 s |
| 24 objects of 40 KB, 6 at once | 6.85 → 5.80 s | 9.67 → 8.84 s |
| 5 MB download | 95 → 1039 KB/s | 35 → 410 KB/s |
| 20 MB download | 96 → 1382 KB/s | 16 → 319 KB/s |
| 2 MB upload | 159 → 582 KB/s | — |

Then on six real servers, 25 December 2026: guard in Mumbai, mixes in Belgium and South Carolina, exit in Iowa, client in
Oregon. The version before (`78e7ac6`) and this one (`7819a63`) ran on the same servers within half an hour, against
`speed.cloudflare.com`:

| | Level 1 | Level 2 | Level 3 |
|---|---|---|---|
| Round trip | 489, 477 ms | 555, 559 ms | 768, 774 ms |
| Connection open | 0.50 → 0.00 s | 0.56 → 0.00 s | 0.76 → 0.00 s |
| HTTPS, first byte | 1.55 → 1.04 s | 1.84 → 1.22 s | 2.53 → 1.70 s |
| HTTPS page of 100 KB | 2.17 → 1.20 s | 2.59 → 1.47 s | 3.55 → 2.60 s |
| 24 objects of 40 KB, 6 at once | 3.86 → 2.92 s | 5.29 → 3.76 s | 6.07 → 5.04 s |
| 5 MB download | 904 → 2179 KB/s | 737 → 1690 KB/s | 547 → 852 KB/s |
| 5 MB download, SOCKS5 | 660 → 1809 KB/s | 535 → 1468 KB/s | 404 → 1093 KB/s |
| 20 MB download | 1616 → 3057 KB/s | 1272 → 2589 KB/s | 950 → 1798 KB/s |
| 2 MB upload | 271 → 959 KB/s | 213 → 794 KB/s | 157 → 327 KB/s |

Level 3 of this version is the mean of two rounds. In the same run 40 of 40 fetches and 150 of 150 pings succeeded, the
two-link capture passed for all data cells, and none of about 253,000 packets at the exit contained the client's address.

## What was considered and left out

- **Splitting one connection over several circuits** (Conflux, Tor proposal 329). Worth about a third in Tor's tests, but
  it lets two guards or exits see parts of the same connection. Later, if at all.
- **Choosing relays by delay** (LASTor, ShorTor, LAMP). It shortens the round trip itself, which nothing here does. It
  also makes a client's relays depend on where the client is, and that is a clue (Tempest, 2018). Needs its own study.
- **New connections over the quickest of the three circuits.** Built, measured and taken out again: a relay could draw
  connections to itself by being quick, and the traffic would be spread less evenly.
- **Names resolved by the exit.** Would save the DNS round trip for a new name, and would show the exit every name.
- **Expired DNS answers** (RFC 8767). Fast, and sometimes wrong.

## Consequences

- **A connection that the exit cannot make breaks off after it seemed open.** Programs report "connection reset"
  instead of "connection refused". SOCKS5 clients are told of success in advance for the same reason.
- **Relays first, then clients.** An older exit does not know the instant SYN, and such a connection fails. An older
  client works with a new exit.
- The client's port inside the tunnel is random and rests for a minute after its connection. In the first version it did
  not, and one connection in a thousand met late packets of an earlier one and broke. 6,000 short connections in a row,
  4,200 at level 3 over SOCKS5, and 1,500 with 1% loss pass.
- The exit gets a program's first bytes before it has connected, so also when it then cannot. An honest exit gains
  nothing it would not see a moment later, and a dishonest one could always claim to have connected. It still sees only
  the relay before it, and the same inner address for every client.
- The number the client chooses is random and seen by nobody but the exit.
- The first request now follows the SYN immediately. The Guard already saw a burst when a connection opened; it now sees
  one burst where there were two or three.
- Each end reserves 4 MB of address space per connection, and uses as much memory as was under way at its peak. An
  exit with many busy clients needs a limit for all of them together; that is in `progress.md`.
- A client and an exit on one machine do not work together: the exit's own connections enter the client's tunnel and
  go round. Only the tests do this, and only towards addresses where it cannot happen.
- The daemon ends all TCP connections. When it stops, they break off.
