# ADR 0055: Steady circuits: constant rate in both directions, driven by the client's clock

**Status:** Accepted, 2026-12-25. Rate 2 is the default at level 3; levels 1 and 2 are not steady unless `steady_rate` is set.
**Affects:** `src/v3/steady.rs` (new), the client's sending path, the exit's replies, when a relay passes on a
`DESTROY`. Specified in `spec/wire.md` §5.9a and §5.7. Cells look as before.
**Replaces:** ADR 0042 (slot-scheduled emission, client to guard only, never on by default) and the rate ladder of
architecture §12.3. `emission_scheduler` and `emission_step` are gone from the configuration.

## Problem

Somebody who sees a user's line and the line of a website can compare when bytes pass and how many. That finds out who
visits what, without breaking any encryption. Tor calls it out of scope. Link padding (ADR 0038) does not help: it
fills silence with 50 cells a second, but a page still stands out as a burst on top. In the measurement below an
observer matched 95 to 100% of the recordings with it on.

ADR 0042 went half the way. It put the client's cells on a clock, but only up to the guard, which can tell padding
from data, and it left the replies alone. Most traffic is replies.

## Decision

1. **The client sends one cell per tick, always as far as the exit**: a waiting packet, or cover. Guard and mixes cannot
   tell the two apart, only the exit can.
2. **The exit answers every cell it receives with the same number of cells**: what is waiting, or cover. Replies follow the
   client's clock and not the website. The exit needs no timer, and no client can make it send more than 32 for one.
3. **Small packets share a cell.** Otherwise acknowledgements would use up the few cells that go to the exit. They also do
   not wait behind bulk data.
4. **Nothing falls back.** No data leaves before the exit has shown that it knows steady circuits. If it does not within
   10 s, the client does not connect; a circuit that replaces another later is given up in the same way.
5. **TCP follows the clock at both ends.** The speed of a steady circuit is known, so nobody looks for it: the client has set the
   clock, and the exit counts the client's cells once a second. The usual search put seconds of data in front of the
   cells, took what waited there for lost, and sent it again. At level 3 an upload of 1 MB never ended, and at rate 1 half of a
   download was repetitions.
6. **The rate is chosen by the user and never by the traffic.** It is divided among the circuits, so level 3 costs as much
   as level 1.
7. **Level 3 is steady by default, at rate 2.** People choose it for privacy, and without this it does not stop the attack
   below. Levels 1 and 2 stay as they were. A `steady_rate` in the configuration holds for every level, `0` turns it off. The
   client says what it costs when it connects and in `--status`.
8. **A relay waits up to 5 s, at random, before it passes a `DESTROY` on**, on every circuit. At once, the two showed which
   circuit on one link belongs to which on the next.

## Cost and speed

A cell is 1348 bytes on the line. What is not used for data is used for cover, so the cost is the same around the
clock:

| `steady_rate` | To the exit | Back for each | Uses | Down at most | Up at most |
|---|---|---|---|---|---|
| 1 | 60/s | 2 | 0.9 GB an hour | 140 KB/s | 70 KB/s |
| 2 | 240/s | 2 | 3.5 GB an hour | 560 KB/s | 280 KB/s |
| 3 | 480/s | 3 | 9.3 GB an hour | 1.7 MB/s | 560 KB/s |
| 4 | 960/s | 4 | 23.3 GB an hour | 4.5 MB/s | 1.1 MB/s |

**Many cells to the exit and few back for each.** The first version had it the other way round, with 60 and 8 at rate 2. Of nine
cells only one went to the exit, so uploads ran at 20 KB/s at level 3. Four times as many with 2 for each bring four times the
upload, the same download, and less waiting for the next tick, for a third more data (3.5 instead of 2.6 GB an hour).

For comparison, the link padding that is on by default uses 0.5 GB an hour per circuit, and 1.5 GB at level 3. The
architecture said 8 MB; its table was wrong by a factor of 30 and is corrected.

Measured in the lab (`scripts/lab`):

| | Not steady | Rate 1 | Rate 2 | Rate 3 | Rate 4 |
|---|---|---|---|---|---|
| Level 1: HTTPS, first byte | 0.98 s | 1.01 s | 0.98 s | 0.97 s | 0.97 s |
| Level 1: page of 100 KB | 1.15 s | 1.79 s | 1.17 s | 1.04 s | 1.00 s |
| Level 1: 24 objects of 40 KB | 2.8 s | 9.0 s | 4.1 s | 2.9 s | 2.6 s |
| Level 1: 20 MB download | 4000 KB/s | 135 KB/s | 532 KB/s | 1556 KB/s | 3888 KB/s |
| Level 1: 2 MB upload | 1292 KB/s | 65 KB/s | 239 KB/s | 428 KB/s | 710 KB/s |
| Level 3: HTTPS, first byte | 1.47 s | | 1.50 s | 1.41 s | |
| Level 3: page of 100 KB | 1.93 s | | 2.09 s | 1.70 s | |
| Level 3: 24 objects of 40 KB | 4.3 s | | 5.7 s | 4.4 s | |
| Level 3: 20 MB download | 2200 KB/s | 43 KB/s (1.5 MB) | 179 KB/s | 531 KB/s | |
| Level 3: 2 MB upload | 402 KB/s | | 84 KB/s | 160 KB/s | |

At level 3 one connection gets a third of the rate, because there are three circuits.

On six real servers (25 December 2026, Mumbai guard, Oregon client) with the first split, 60 and 8, and before TCP followed the clock:

| | Level 3, rate 2 | Level 3, not steady | Level 1, rate 2 | Level 1, not steady |
|---|---|---|---|---|
| HTTPS, first byte | 1.78 s | 1.65 s | 1.07 s | 1.06 s |
| Page of 100 KB | 2.92 s | 2.58 s | 1.26 s | 1.22 s |
| 24 objects of 40 KB | 5.8 s | 5.1 s | 3.6 s | 3.3 s |
| 20 MB download | 180 KB/s | 1642 KB/s | not noted | 3604 KB/s |

One client at rate 2 cost the guard 4% of a processor core in the lab, about half of it for running the relay at all. One core
should therefore carry 25 to 45 such clients; that is calculated, not tested with many clients. It was twice as much before
this change: every cell cost a key exchange with the neighbouring relay. The key is now kept as long as the consensus it
came from.

## Does it work?

`scripts/lab/attack.py` plays the observer. A script browses for seven minutes: pages of 2 to 8 files with pauses of 1 to
10 s. The observer records both lines in steps of a tenth of a second, cuts them into parts of 20 s, and matches every part at the
website with the most similar one at the client, at any delay up to 1.5 s.

Matched correctly, of 20 parts (guessing finds 1). In the two recordings of the final split somebody uploads a file of 50 to 440 KB
every half minute as well, and the observer tries downloads, uploads and both together:

| The observer sees | Link padding | Steady, 60 and 8 | Steady, 240 and 2 (final), first and second recording |
|---|---|---|---|
| Level 1, the client's line | 19 | 2 | not repeated |
| Level 3, the client's line | 20 | 0; on real servers 1 | 3, 2, 2 and 0, 1, 0 |
| Level 3, what the guard passes on, without its padding | 20 | 1; on real servers 1 | 2, 0, 2 and 0, 2, 0 |

With all seven minutes at once, the correlation at the right time is 0.60 to 0.81 with link padding. On steady circuits it is 0.01
to 0.05. In a few of the comparisons only 1 to 4% of the wrong times gave as much, which may be chance among so many or a very
faint trace. The two recordings do not show it at the same delay, and the evenness of the clock says nothing about the traffic
either. It has to be looked at again on real servers, where the programs do not share two processors.

The client's line varies by 0.6 to 2.8% from second to second. In busy and in quiet seconds it carries the same to within 1 KB/s
in 650.

This is one simple attack. It shows that the obvious signal is gone, not that there is none.

## What it does not do

- **Beginning and end stay visible.** Cells flow on every link of a circuit from the moment it is built until it is closed.
- **Interference.** A guard that holds a user's cells back for a moment and an exit that watches for a gap can still find each
  other. Loop cells (level 3) can show that this happens. They do not prevent it.
- **Patience.** Who is online whenever a certain account is active can be found out over weeks. Staying connected helps.
- **More comes back than goes in.** Up to 32 cells for one. They only go to the client that asked, over
  its own circuit, so nobody else can be flooded with them.
- **Relays pay as well.** Every relay on the path carries the cover. A network with many steady users needs more capacity.
- **Speed.** The rate is also the limit. Pages and photos are fine at rate 2, big files are not. Calls were not tested.

## What was considered

- **Padding that follows the traffic** (Maybenot and Mullvad's DAITA, RegulaTor, DeTorrent). Much cheaper, and an observer
  does worse, but still far better than by guessing; the papers report rates, not zero. A possible second mode.
- **A rate that rises while the user is active.** Costs little when idle, and shows when the user is active, to the minute.
  That is most of what the attack needs over time.
- **A clock at the exit.** One more thing for the two ends to agree on, and a relay would send without being asked.
- **Steady only to the first mix.** Cheaper for the exit; the exit side then shows the shape again to whoever watches there.
