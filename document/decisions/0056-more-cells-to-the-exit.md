# ADR 0056: More cells to the exit and fewer back for each

**Status:** Accepted, 2026-12-25. Changes the rates of ADR 0055; everything else there still holds.
**Affects:** `Rate::from_setting` and `Clock` in `src/v3/steady.rs`, `src/tcp/sender.rs`, the exit's `path_to`. Nothing changes on the wire.

## Problem

On a steady circuit at rate 2, 60 cells a second went to the exit and 8 came back for each. Of nine cells only one went to the exit,
so one upload ran at 20 KB/s at level 3.

The exit also still searched for the speed of the circuit, though the client's clock sets it. At rate 1 half of a download was
repetitions of what only waited for its cell.

## Decision

1. **Four times as many cells to the exit, 2 back for each at rate 2.** The same download, four times the upload, and less waiting for
   the next tick, for a third more data (3.5 instead of 2.6 GB an hour). The other rates change in the same direction.
2. **TCP follows the clock at the exit too.** The exit counts the client's cells once a second and sends as fast as they let it. After a
   pause, such as a laptop's sleep, it starts counting again. When a cell leaves is still decided by the client alone.

| `steady_rate` | To the exit | Back for each | Uses | Down at most | Up at most |
|---|---|---|---|---|---|
| 1 | 60/s | 2 | 0.9 GB an hour | 140 KB/s | 70 KB/s |
| 2 | 240/s | 2 | 3.5 GB an hour | 560 KB/s | 280 KB/s |
| 3 | 480/s | 3 | 9.3 GB an hour | 1.7 MB/s | 560 KB/s |
| 4 | 960/s | 4 | 23.3 GB an hour | 4.5 MB/s | 1.1 MB/s |


## Speed, in the lab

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


The guard spent 4% of a processor core on one client at rate 2, as before.

## Does it still stop the attack?

The attack is that of ADR 0055.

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

Two consecutive links: 99.61% of the payload bytes differ, none are identical, over 5,297 cells to the exit and 10,596 back.

## What was considered

- **180 and 2**: the price of before, three times the upload, a quarter less download.
- **One connection over several circuits.** Every circuit would see a part of everything, and they may have different exits.
- **More cells for the circuit that has something to send.** Its guard would see which one that is.
