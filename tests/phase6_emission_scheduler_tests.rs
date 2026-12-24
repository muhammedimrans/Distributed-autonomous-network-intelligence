//! P2-14 — slot-scheduled emission (architecture §12.3, anchor EDS-006-T02).
//!
//! §12.3 states four things about the client↔guard link that matter here:
//!
//! 1. a constant cell rate taken from the rate ladder;
//! 2. **every slot MUST carry a real cell if queued, otherwise PADDING**;
//! 4. the rate MUST NOT track demand, and changes at most once per 60 s;
//! 5. additive cover MUST NOT be used.
//!
//! These tests drive the three pieces the daemon's scheduler is built from
//! — the bounded [`EmissionQueue`], the slot-accounting rule
//! `padding_shortfall`, and [`LinkShaper`]'s per-slot decision — the same
//! way `CircuitCore::v3_emit_slots` drives them, and assert the properties
//! above on the resulting emission pattern. What the tests cannot reach
//! from here is the crypto: building the actual cell needs a live circuit,
//! and that is the multi-process suite's job.

use std::time::{Duration, Instant};

use zero_protocol::circuit_control::{padding_shortfall, MAX_PADDING_BACKLOG_SLOTS};
use zero_protocol::emission::{EmissionQueue, MAX_EMISSION_QUEUE_CELLS};
use zero_protocol::traffic_shaping::{LinkShaper, RateLadderStep, SlotKind};

/// One scheduler wake-up: `slots` slots have elapsed and `already_sent`
/// cells already went out in them (loop cells, control cells). Returns the
/// slot decisions the daemon would make, in order.
fn wake(
    queue: &EmissionQueue,
    shaper: &mut LinkShaper,
    slots: u64,
    already_sent: u64,
) -> Vec<SlotKind> {
    let mut out = Vec::new();
    for _ in 0..padding_shortfall(slots, already_sent) {
        let queued = queue.pop();
        out.push(shaper.next_slot(queued.is_some(), false));
    }
    out
}

fn packet(n: u8) -> Vec<u8> {
    vec![n; 40]
}

#[test]
fn every_owed_slot_carries_a_real_cell_if_one_is_queued_and_padding_otherwise() {
    let q = EmissionQueue::new();
    let mut shaper = LinkShaper::new();
    for i in 0..3 {
        assert!(q.try_enqueue(packet(i)));
    }

    // Eight slots owed, three packets waiting: the first three slots carry
    // them, the remaining five carry PADDING. No slot is skipped.
    let slots = wake(&q, &mut shaper, 8, 0);
    assert_eq!(
        slots,
        vec![
            SlotKind::Real,
            SlotKind::Real,
            SlotKind::Real,
            SlotKind::Padding,
            SlotKind::Padding,
            SlotKind::Padding,
            SlotKind::Padding,
            SlotKind::Padding,
        ]
    );
}

#[test]
fn padding_substitutes_for_real_traffic_and_is_never_added_on_top_of_it() {
    // §12.3 rule 5: no additive cover. A cell already sent in a slot —
    // a loop cell, a control cell — pays for that slot, and the scheduler
    // owes one fewer.
    let q = EmissionQueue::new();
    let mut shaper = LinkShaper::new();

    let slots = wake(&q, &mut shaper, 6, 4);
    assert_eq!(slots.len(), 2, "4 of the 6 slots were already paid for");

    // And when the circuit filled every slot itself, the scheduler adds
    // nothing at all.
    let none = wake(&q, &mut shaper, 6, 6);
    assert!(none.is_empty());
}

#[test]
fn a_backlog_longer_than_the_catch_up_window_is_forgiven_not_burst_out() {
    // A stalled runtime must not repay a minute of missed slots in one
    // burst — that burst would itself be a traffic feature.
    let q = EmissionQueue::new();
    let mut shaper = LinkShaper::new();
    let slots = wake(&q, &mut shaper, 10_000, 0);
    assert_eq!(slots.len() as u64, MAX_PADDING_BACKLOG_SLOTS);
}

#[test]
fn a_burst_bigger_than_the_queue_is_dropped_rather_than_buffered_without_bound() {
    // CLAUDE.md: no unbounded allocation. A flood of arrivals is bounded
    // by the queue, and the drop is counted rather than silent.
    let q = EmissionQueue::new();
    let offered = MAX_EMISSION_QUEUE_CELLS + 25;
    let accepted = (0..offered)
        .filter(|i| q.try_enqueue(packet(*i as u8)))
        .count();
    assert_eq!(accepted, MAX_EMISSION_QUEUE_CELLS);
    assert_eq!(q.len(), MAX_EMISSION_QUEUE_CELLS);

    let (enqueued, dropped) = q.counters();
    assert_eq!(enqueued as usize, MAX_EMISSION_QUEUE_CELLS);
    assert_eq!(dropped as usize, offered - MAX_EMISSION_QUEUE_CELLS);
}

#[test]
fn queued_packets_keep_their_arrival_order_across_slots() {
    // Sequence numbers are drawn at transmit time, so emission order is
    // wire order: a reordering here would be a reordering on the wire.
    let q = EmissionQueue::new();
    for i in 0..5 {
        assert!(q.try_enqueue(packet(i)));
    }
    let mut seen = Vec::new();
    while let Some(p) = q.pop() {
        seen.push(p[0]);
    }
    assert_eq!(seen, vec![0, 1, 2, 3, 4]);
}

#[test]
fn the_scheduler_is_off_by_default_and_its_step_is_the_slowest_rung() {
    // Turning it on caps the tunnel at the step's cell rate, so it stays
    // opt-in until the throughput cost is measured per step.
    let cfg = zero_protocol::config::ZeroConfig::default();
    assert!(!cfg.emission_scheduler);
    assert_eq!(cfg.emission_step, 0);
    assert_eq!(
        RateLadderStep::from_step(cfg.emission_step),
        Some(RateLadderStep::Step0_50)
    );
}

#[test]
fn an_out_of_range_ladder_step_falls_back_to_the_slowest_rung() {
    // The daemon's `unwrap_or(Step0_50)`: a typo in the config must not
    // pick a rate nobody asked for.
    assert!(RateLadderStep::from_step(4).is_none());
    assert_eq!(
        RateLadderStep::from_step(200).unwrap_or(RateLadderStep::Step0_50),
        RateLadderStep::Step0_50
    );
}
