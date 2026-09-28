# 0042 — Slot-Scheduled Emission: Arrival Enqueues, Only the Scheduler Transmits

**Date:** 2026-09-28
**Status:** Accepted
**Affects:** `src/v3/emission.rs` (new); `src/path/traffic_shaping.rs`
(`SlotKind`, `LinkShaper::next_slot`); `src/client_runtime/daemon.rs`
(`CircuitCore::emission`, `CircuitCore::v3_emit_slots`,
`spawn_emission_scheduler` replacing `spawn_link_padding`, the TUN arrival
path); `src/config.rs` (`emission_scheduler`, default `false`, env
`ZERO_EMISSION_SCHEDULER`; `emission_step`, default `0`, env
`ZERO_EMISSION_STEP`); `tests/phase6_emission_scheduler_tests.rs` (new);
`tests/pg5_v3_real_traffic_test.rs` (`SlotScheduled` pass);
`tests/regression_anchors.rs` (EDS-006-T02 re-pointed and closed, and
`OPEN_DEFECTS` is now empty); `scripts/run_integration_tests.sh`.
**Does not affect:** any wire format, the key schedule, the cell layout, the
handshake, or relay behaviour. A PADDING cell and a DATA cell are the same
1320 bytes they already were, and the relay cannot tell which scheduler
produced them.
**Spec sections:** none. Architecture §12.3 rules 1, 2, 4 and 5 are
explanatory, not normative; no `spec/` text changes, so CLAUDE.md's
"no `spec/` change without an ADR" is not the reason this ADR exists — it
records a default that is deliberately off, which is the kind of thing that
rots silently if it is only a comment.

---

## 1. Context

Architecture §12.3 rule 2 says:

> Every slot MUST carry a real cell if queued, otherwise PADDING.

P2-4 implemented half of that. `spawn_link_padding` counted the forward
cells a circuit had sent since the last slot boundary and topped the
shortfall up with PADDING, so the *average* rate never fell below the
ladder step. What it did not do is control *when* a real cell went out: a
packet arriving from the TUN device was onion-wrapped and written to the
socket in the same breath. So a burst of user traffic left as a burst, and
the padding merely filled the gaps afterwards.

That is the defect regression anchor EDS-006-T02 names: an arrival-to-
emission edge. Every cell is indistinguishable from every other cell, but
the *timing* between them is the arrival process, and an observer watching
one link sees the shape of what the user is doing even though they can read
none of it. Constant-rate cover traffic whose rate is constant but whose
phase is not is cover traffic with a hole in it.

## 2. Decision

A packet arriving from the TUN device is **enqueued and nothing else**. A
slot scheduler is the only thing that transmits.

  * `EmissionQueue` (`src/v3/emission.rs`) is a bounded FIFO of IP packets,
    one per circuit, held on `CircuitCore`.
  * `CircuitCore::v3_emit_slots` runs one scheduler wake-up: for each slot
    the circuit still owes, it pops the queue and sends that packet if
    there is one, and sends a PADDING cell if there is not.
  * `LinkShaper::next_slot(has_real, is_loop_due)` makes that choice and
    keeps the link-aggregate counts. It already enforced §12.3 rule 4's 60 s
    minimum hold on a ladder-step change; it had been written for P2-4 and
    left unwired, which P5-7 recorded.

### The queue holds packets, not cells

A V3 cell's epoch and sequence number are drawn when the cell is built. If
cells were built at enqueue time and transmitted later, a PADDING cell
built in an idle moment could be transmitted *before* a queued data cell
that had already been assigned a lower sequence — forward sequence numbers
would arrive out of order, which the relay's replay window would have to
tolerate for no good reason. Building at emission time makes emission order
and wire order the same thing.

### Bounded, dropping from the tail

CLAUDE.md forbids unbounded allocation from network input, and an emission
queue is exactly the structure that grows when the sender is faster than
the link. `MAX_EMISSION_QUEUE_CELLS = 64` is ~1.3 s of backlog at ladder
step 0. A full queue refuses the newest packet: dropping from the head
would reorder a TCP flow, which costs more than the drop. There is
deliberately **no fallback send** when the queue is full — a direct
transmit is the precise edge this change removes, so a drop is the correct
outcome and the transport above retransmits.

### Off by default

`emission_scheduler` defaults to `false`.

Turning it on caps the tunnel at the ladder step's cell rate. At step 0
that is 50 cells/s — roughly 0.5 Mbit/s, once the 1280-byte payload is
accounted for — which is not a tunnel anyone would use for general
browsing. Steps 1–3 (200, 800, 3200 cells/s) trade that back for a
proportionally higher constant cover cost that is paid whether or not the
user is sending anything. That is a real trade and P2-14's own done-when
requires it to be measured per step before the default moves.

What the default-off state does **not** mean is that the link is
unprotected: `spawn_emission_scheduler` still runs, still holds the link to
the ladder's constant rate, and still pads every idle slot. Off means only
that a real packet leaves on arrival instead of on its slot — exactly the
P2-4 behaviour, unchanged.

## 3. Alternatives rejected

**Shape at the socket with a token bucket.** A bucket smooths the average
but lets a burst through as long as tokens accumulated, which is the
property being removed. The ladder is a fixed slot clock, not a budget.

**Delay each packet by a random jitter.** The daemon already does this
(0–5 ms) and it is not the same thing: jitter blurs the arrival process,
it does not replace it. Averaged over enough packets the shape comes back.

**Let the queue depth raise the ladder step automatically.** This is the
obvious way to recover throughput and it is forbidden by §12.3 rule 4 for
a good reason: a rate that tracks demand *is* a side channel, and a finer
one than the burst pattern it replaced. The step is a session-fixed
configuration value, and `try_step_transition` refuses to move it more than
once a minute even so.

**Make the queue per link rather than per circuit.** Slot accounting is
already per circuit (each circuit has its own forward sequence and its own
guard link in the multipath case), and ADR 0038 §4's padding is per
circuit. A shared queue would have to decide which circuit a packet belongs
to before the round-robin does, which is a routing change, not a shaping
one. The `LinkShaper` — step, hold, counters — is shared; the queues are
not.

## 4. Consequences

  * **Throughput is bounded by the step when the scheduler is on.** This is
    the point of it, not a regression, but it is why the default is off.
  * **Latency gains a slot.** A packet waits up to one slot interval
    (20 ms at step 0, 1.25 ms at step 3) before it can leave, plus one slot
    per packet ahead of it in the queue. The real-traffic test prints the
    measured round trip so the number is on the record.
  * **A full queue drops.** Under sustained load above the step's rate the
    queue fills and the tail is dropped, counted, and logged at
    power-of-two intervals as an aggregate — never per packet, per flow or
    per destination.
  * **Loop cells are unchanged.** `spawn_loop_cells` still schedules them,
    and they consume emission slots through the same `sends_total`
    accounting, so they substitute for padding rather than adding to it
    (§12.3 rule 5). The shaper is therefore never told a loop is due and
    its loop counter stays at zero on this path; the loop cells' own
    counters live in `ClientEpochs`.
  * **B′ forward-cell observation does not follow the scheduled path.**
    `observe_forward_cell` hangs off the TUN arrival path, immediately
    after the direct send, and the scheduled path bypasses that send
    entirely, so with both B′ and the scheduler enabled B′ would stop
    counting forward cells. Neither is on by default (B′ needs the
    `payments_bprime` feature *and* `ZERO_BPRIME_DEV_TEST`), so nothing
    shipped is affected; the daemon prints a `[security] ERROR` line when
    it sees both, rather than leaving it to be discovered, and moving the
    observation onto `v3_emit_slots` is a precondition for the scheduler's
    default flipping.
  * **Nothing about this is visible on the wire as a new thing.** No cell
    type, field, flag or size changes. An observer sees the same constant
    stream of 1320-byte cells either way; what changes is that the gaps no
    longer encode anything.
  * **EDS-006-T02 closes, and `OPEN_DEFECTS` becomes empty.** The register
    guard `anchor_open_defects_match_register` now fails the build for any
    anchored defect that comes back, with none currently excused.

## 5. Open

The measurement that would let the default flip: round-trip latency and
sustained throughput at each of the four ladder steps, against the cover
cost each step imposes on an idle client. `test_real_traffic_over_slot_
scheduled_emission` prints the step-0 round trip today; the rest is P1-8's
live-traffic work, which is where a throughput number can honestly be
taken.
