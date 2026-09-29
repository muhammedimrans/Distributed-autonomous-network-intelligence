//! Traffic Shaping, Link-Level Padding, and Rate Ladder Subsystem (§12 / ADR 0014).
//!
//! Provides:
//! 1. 4-step Link Rate Ladder (50, 200, 800, 3200 cells/s) with 60s minimum hold times.
//! 2. Memoryless Poisson Delay Generator ($Δt = -\ln(U)/\lambda$).
//! 3. Link-level slot pacer injecting real packets, L3 loop cells, or constant dummy padding.
//! 4. Synthetic Chaff & Loop Cell Generator adhering to 1320-byte wire geometry.

use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

use crate::packet::{RELAY_COVER, RELAY_LOOP};
use crate::wire_cell::CELL_TOTAL_LEN;

/// Minimum hold time (seconds) required before switching rate ladder steps (§12.3).
pub const MIN_RATE_STEP_HOLD_SECS: u64 = 60;

// ---------------------------------------------------------------------------
// Rate Ladder (§12.3)
// ---------------------------------------------------------------------------

/// The standard 4-step rate ladder for link-level constant-rate shaping.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RateLadderStep {
    /// Step 0: 50 cells/s (~0.5 Mbit/s) — Mobile / metered links (~8 MB/h idle cost)
    Step0_50 = 0,
    /// Step 1: 200 cells/s (~2.0 Mbit/s) — Default standard (~33 MB/h idle cost)
    #[default]
    Step1_200 = 1,
    /// Step 2: 800 cells/s (~8.0 Mbit/s) — High bandwidth (~130 MB/h idle cost)
    Step2_800 = 2,
    /// Step 3: 3200 cells/s (~32.0 Mbit/s) — Ultra performance (~520 MB/h idle cost)
    Step3_3200 = 3,
}

impl RateLadderStep {
    /// Decode from step integer (0..=3).
    pub fn from_step(step: u8) -> Option<Self> {
        match step {
            0 => Some(Self::Step0_50),
            1 => Some(Self::Step1_200),
            2 => Some(Self::Step2_800),
            3 => Some(Self::Step3_3200),
            _ => None,
        }
    }

    /// Step number (0..=3).
    pub fn step_number(&self) -> u8 {
        *self as u8
    }

    /// Number of 1320-byte cells emitted per second at this step.
    pub fn cells_per_sec(&self) -> u32 {
        match self {
            Self::Step0_50 => 50,
            Self::Step1_200 => 200,
            Self::Step2_800 => 800,
            Self::Step3_3200 => 3200,
        }
    }

    /// Time interval between consecutive slot emissions.
    pub fn slot_interval(&self) -> Duration {
        match self {
            Self::Step0_50 => Duration::from_micros(20_000), // 20.0 ms
            Self::Step1_200 => Duration::from_micros(5_000), // 5.0 ms
            Self::Step2_800 => Duration::from_micros(1_250), // 1.25 ms
            Self::Step3_3200 => Duration::from_nanos(312_500), // 312.5 µs
        }
    }

    /// Nominal shaped throughput in Megabits per second (Mbps).
    pub fn nominal_mbps(&self) -> f64 {
        // 1320 bytes * 8 bits * cells/s / 1,000,000
        (CELL_TOTAL_LEN as f64 * 8.0 * self.cells_per_sec() as f64) / 1_000_000.0
    }
}

// ---------------------------------------------------------------------------
// Poisson Delay Generator (§12.5)
// ---------------------------------------------------------------------------

/// Memoryless Poisson / Exponential delay generator.
pub struct PoissonDelay;

impl PoissonDelay {
    /// Sample an exponential delay given mean delay parameter `mean_ms` (i.e. 1/lambda)
    /// using inverse transform sampling: $Δt = -\ln(U) \cdot \text{mean\_ms}$.
    ///
    /// The resulting duration is clamped to `max_clamp`.
    pub fn sample_delay(mean_ms: f64, max_clamp: Duration, uniform_sample: f64) -> Duration {
        if mean_ms <= 0.0 {
            return Duration::ZERO;
        }

        // Clamp uniform sample to (0, 1) exclusive to avoid ln(0) or ln(1)=0
        let u = uniform_sample.clamp(1e-9, 1.0 - 1e-9);
        let sample_ms = -u.ln() * mean_ms;

        let dur = Duration::from_secs_f64(sample_ms / 1000.0);
        if max_clamp.is_zero() {
            dur
        } else {
            dur.min(max_clamp)
        }
    }

    /// Sample delay from OS randomness.
    pub fn sample_from_os(mean_ms: f64, max_clamp: Duration) -> Duration {
        if mean_ms <= 0.0 {
            return Duration::ZERO;
        }
        let mut rng = OsRng;
        let u = ((rng.next_u64() as f64) + 1.0) / ((u64::MAX as f64) + 2.0);
        Self::sample_delay(mean_ms, max_clamp, u)
    }

    /// Sample delay using a strongly-typed, bounded ZDIL Poisson parameter.
    pub fn sample_with_bounded_lambda(
        lambda: crate::zdil::params::BoundedPoissonLambda,
        max_clamp: Duration,
    ) -> Duration {
        Self::sample_from_os(lambda.as_f64(), max_clamp)
    }

    /// Sample delay directly from active ZDIL runtime parameter snapshot.
    pub fn sample_with_zdil_params(
        params: &crate::zdil::params::ActiveZdilParameters,
        max_clamp: Duration,
    ) -> Duration {
        Self::sample_from_os(params.poisson_mean_delay_f64(), max_clamp)
    }
}

// ---------------------------------------------------------------------------
// Loop Traffic Scheduler (§12.4)
// ---------------------------------------------------------------------------

/// Memoryless Poisson scheduler for client-originated L3 loop packets (`RELAY_LOOP`).
#[derive(Debug, Clone)]
pub struct LoopScheduler {
    /// Target emission rate (packets per minute, default 4, bounds 0..=60).
    pub rate_per_minute: u32,
    /// Next scheduled emission time.
    next_due: Instant,
    /// Mean inter-arrival interval in milliseconds.
    mean_interval_ms: f64,
}

impl LoopScheduler {
    /// Create a new loop scheduler with given target rate (per minute).
    pub fn new(rate_per_minute: u32, now: Instant) -> Self {
        let rate_clamped = rate_per_minute.min(60);
        let mean_interval_ms = if rate_clamped == 0 {
            0.0
        } else {
            60_000.0 / (rate_clamped as f64)
        };

        let mut scheduler = Self {
            rate_per_minute: rate_clamped,
            next_due: now,
            mean_interval_ms,
        };
        scheduler.schedule_next(now);
        scheduler
    }

    /// Schedule the next event timestamp using exponential sampling.
    pub fn schedule_next(&mut self, now: Instant) {
        if self.rate_per_minute == 0 {
            self.next_due = now + Duration::from_secs(86400 * 365); // Far future
            return;
        }

        let delay = PoissonDelay::sample_from_os(self.mean_interval_ms, Duration::from_secs(300));
        self.next_due = now + delay;
    }

    /// Deterministically schedule next event given explicit uniform float $U \in (0, 1)$.
    pub fn schedule_next_deterministic(&mut self, now: Instant, u: f64) {
        if self.rate_per_minute == 0 {
            self.next_due = now + Duration::from_secs(86400 * 365);
            return;
        }

        let delay = PoissonDelay::sample_delay(self.mean_interval_ms, Duration::from_secs(300), u);
        self.next_due = now + delay;
    }

    /// Check if a loop cell is due for emission. If due, reschedules the next event.
    pub fn check_and_trigger(&mut self, now: Instant) -> bool {
        if self.rate_per_minute == 0 {
            return false;
        }
        if now >= self.next_due {
            self.schedule_next(now);
            true
        } else {
            false
        }
    }

    /// Time until next loop emission.
    pub fn time_until_due(&self, now: Instant) -> Duration {
        if now >= self.next_due {
            Duration::ZERO
        } else {
            self.next_due - now
        }
    }
}

// ---------------------------------------------------------------------------
// Chaff & Synthetic Cell Generator (§12.1, §12.3)
// ---------------------------------------------------------------------------

/// Generates dummy padding cells (`RELAY_COVER`) and loop verification cells (`RELAY_LOOP`).
pub struct ChaffGenerator;

impl ChaffGenerator {
    /// Build a 1320-byte dummy cover cell (`RELAY_COVER = 0x07`).
    /// Filled with cryptographically secure pseudo-random bytes to be wire-indistinguishable from Sphinx ciphertext.
    pub fn build_dummy_cell() -> Vec<u8> {
        let mut cell = vec![0u8; CELL_TOTAL_LEN];
        OsRng.fill_bytes(&mut cell);
        // Mark type byte at relay payload offset (offset 40)
        cell[40] = RELAY_COVER;
        cell
    }

    /// Build a 1320-byte authenticated loop cell (`RELAY_LOOP = 0x06`) embedding a 16-byte return tag.
    pub fn build_loop_cell(return_tag: &[u8; 16]) -> Vec<u8> {
        let mut cell = vec![0u8; CELL_TOTAL_LEN];
        OsRng.fill_bytes(&mut cell);
        cell[40] = RELAY_LOOP;
        // Embed the 16-byte client return authentication tag at payload body
        cell[41..57].copy_from_slice(return_tag);
        cell
    }
}

// ---------------------------------------------------------------------------
// Link Shaper Slot Decision
// ---------------------------------------------------------------------------

/// What a shaping slot carries, as a decision separate from the bytes.
///
/// The V3 data plane builds its own wire cells (`circuit_control`,
/// `onion_fwd`) with the epoch and sequence drawn at transmit time, so it
/// needs the §12.3 rule-2 decision without [`ShapedSlot`]'s pre-built
/// chaff. [`LinkShaper::next_slot`] is that decision; [`ShapedSlot`] is
/// the same decision with the legacy chaff bytes attached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotKind {
    /// A real user cell was queued, so the slot carries it.
    Real,
    /// Nothing real was queued and a loop cell is due.
    Loop,
    /// Nothing real was queued and no loop is due: PADDING.
    Padding,
}

/// The payload dispatched into a link-level shaping slot.
#[derive(Debug, PartialEq, Eq)]
pub enum ShapedSlot {
    /// Real user payload cell.
    RealData(Vec<u8>),
    /// L3 client loop verification cell (occupies padding slot).
    LoopChaff(Vec<u8>),
    /// Dummy cover cell (occupies idle slot).
    DummyPadding(Vec<u8>),
}

// ---------------------------------------------------------------------------
// Link Shaper (§12.3)
// ---------------------------------------------------------------------------

/// Constant-rate link shaper pacing outbound packets onto the physical link.
#[derive(Debug)]
pub struct LinkShaper {
    /// Active rate ladder step.
    current_step: RateLadderStep,
    /// Timestamp when current rate step was set.
    step_set_time: Instant,
    /// Total real data cells transmitted.
    real_cells_count: u64,
    /// Total dummy padding cells transmitted.
    padding_cells_count: u64,
    /// Total loop cells transmitted.
    loop_cells_count: u64,
}

impl LinkShaper {
    /// Initialize shaper at specified rate step.
    pub fn new(initial_step: RateLadderStep, now: Instant) -> Self {
        Self {
            current_step: initial_step,
            step_set_time: now,
            real_cells_count: 0,
            padding_cells_count: 0,
            loop_cells_count: 0,
        }
    }

    /// Get active rate ladder step.
    pub fn current_step(&self) -> RateLadderStep {
        self.current_step
    }

    /// Duration required between slots at current rate.
    pub fn slot_interval(&self) -> Duration {
        self.current_step.slot_interval()
    }

    /// Request a transition to a new rate ladder step.
    /// Fails closed if attempted before `MIN_RATE_STEP_HOLD_SECS` (60s) has elapsed (§12.3).
    pub fn try_step_transition(
        &mut self,
        new_step: RateLadderStep,
        now: Instant,
    ) -> Result<(), &'static str> {
        if new_step == self.current_step {
            return Ok(());
        }

        let elapsed = now.duration_since(self.step_set_time);
        if elapsed < Duration::from_secs(MIN_RATE_STEP_HOLD_SECS) {
            return Err("Rate ladder step transition rejected: 60s minimum hold time not met");
        }

        self.current_step = new_step;
        self.step_set_time = now;
        Ok(())
    }

    /// Force a step transition (e.g. at initial connection setup).
    pub fn force_step_transition(&mut self, new_step: RateLadderStep, now: Instant) {
        self.current_step = new_step;
        self.step_set_time = now;
    }

    /// Process the next transmission slot.
    ///
    /// Scheduling Priority:
    /// 1. Real user data (if present)
    /// 2. Loop cell (if loop is due)
    /// 3. Dummy padding cell (idle slot)
    pub fn schedule_slot(
        &mut self,
        queued_data: Option<Vec<u8>>,
        is_loop_due: bool,
        loop_return_tag: Option<[u8; 16]>,
    ) -> ShapedSlot {
        // Taken apart this way so there is no arm in which a `Real`
        // decision has no bytes to go with it.
        if let Some(data) = queued_data {
            self.next_slot(true, is_loop_due);
            return ShapedSlot::RealData(data);
        }
        match self.next_slot(false, is_loop_due) {
            SlotKind::Loop => {
                let tag = loop_return_tag.unwrap_or([0u8; 16]);
                ShapedSlot::LoopChaff(ChaffGenerator::build_loop_cell(&tag))
            }
            SlotKind::Real | SlotKind::Padding => {
                ShapedSlot::DummyPadding(ChaffGenerator::build_dummy_cell())
            }
        }
    }

    /// Decide what this slot carries, and count it.
    ///
    /// This is §12.3 rule 2 on its own: a slot carries a real cell when one
    /// is queued, and otherwise it still carries something. There is no
    /// branch in which a slot goes empty, and none in which the queue's
    /// depth changes *when* the slot happens — the rate comes from the
    /// ladder, never from demand (rule 4).
    ///
    /// Priority: real user data, then a due loop cell, then PADDING.
    pub fn next_slot(&mut self, has_real: bool, is_loop_due: bool) -> SlotKind {
        if has_real {
            self.real_cells_count += 1;
            SlotKind::Real
        } else if is_loop_due {
            self.loop_cells_count += 1;
            SlotKind::Loop
        } else {
            self.padding_cells_count += 1;
            SlotKind::Padding
        }
    }

    /// Summary metrics of shaped link traffic.
    pub fn metrics(&self) -> (u64, u64, u64) {
        (
            self.real_cells_count,
            self.loop_cells_count,
            self.padding_cells_count,
        )
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rate_ladder_intervals_and_rates() {
        assert_eq!(RateLadderStep::Step0_50.cells_per_sec(), 50);
        assert_eq!(
            RateLadderStep::Step0_50.slot_interval(),
            Duration::from_millis(20)
        );
        assert_eq!(RateLadderStep::Step1_200.cells_per_sec(), 200);
        assert_eq!(
            RateLadderStep::Step1_200.slot_interval(),
            Duration::from_millis(5)
        );
        assert_eq!(RateLadderStep::Step2_800.cells_per_sec(), 800);
        assert_eq!(
            RateLadderStep::Step2_800.slot_interval(),
            Duration::from_micros(1250)
        );
        assert_eq!(RateLadderStep::Step3_3200.cells_per_sec(), 3200);
        assert_eq!(
            RateLadderStep::Step3_3200.slot_interval(),
            Duration::from_nanos(312500)
        );
    }

    #[test]
    fn test_rate_ladder_step_codec() {
        for s in 0u8..=3 {
            let step = RateLadderStep::from_step(s).expect("valid step");
            assert_eq!(step.step_number(), s);
        }
        assert!(RateLadderStep::from_step(4).is_none());
    }

    #[test]
    fn test_poisson_delay_formula() {
        // Mean = 20ms, U = 0.5 -> sample = -ln(0.5) * 20 = 0.693147 * 20 = ~13.86ms
        let d = PoissonDelay::sample_delay(20.0, Duration::from_millis(50), 0.5);
        let ms = d.as_secs_f64() * 1000.0;
        assert!((ms - 13.8629).abs() < 0.01);

        // Clamping test: U = 0.001 -> sample = -ln(0.001) * 20 = 6.907 * 20 = ~138ms -> clamped to 50ms
        let clamped = PoissonDelay::sample_delay(20.0, Duration::from_millis(50), 0.001);
        assert_eq!(clamped, Duration::from_millis(50));
    }

    #[test]
    fn next_slot_prefers_real_data_and_never_leaves_a_slot_empty() {
        let t0 = Instant::now();
        let mut shaper = LinkShaper::new(RateLadderStep::Step0_50, t0);

        // §12.3 rule 2: a real cell when one is queued ...
        assert_eq!(shaper.next_slot(true, false), SlotKind::Real);
        assert_eq!(shaper.next_slot(true, true), SlotKind::Real);
        // ... a loop cell when one is due and nothing real is queued ...
        assert_eq!(shaper.next_slot(false, true), SlotKind::Loop);
        // ... and PADDING otherwise. There is no fourth answer, so no slot
        // goes empty and the gaps carry the ladder, not the user.
        assert_eq!(shaper.next_slot(false, false), SlotKind::Padding);

        let (real, loops, padding) = shaper.metrics();
        assert_eq!((real, loops, padding), (2, 1, 1));
    }

    #[test]
    fn a_slot_is_accounted_the_same_whether_the_caller_wants_bytes_or_a_decision() {
        let t0 = Instant::now();
        let mut decisions = LinkShaper::new(RateLadderStep::Step0_50, t0);
        let mut bytes = LinkShaper::new(RateLadderStep::Step0_50, t0);

        for (has_real, loop_due) in [(true, false), (false, true), (false, false)] {
            decisions.next_slot(has_real, loop_due);
            let queued = has_real.then(|| vec![0u8; 8]);
            bytes.schedule_slot(queued, loop_due, None);
        }
        assert_eq!(decisions.metrics(), bytes.metrics());
    }

    #[test]
    fn test_rate_step_hold_time_enforcement() {
        let t0 = Instant::now();
        let mut shaper = LinkShaper::new(RateLadderStep::Step1_200, t0);

        // Transition at t0 + 10s must fail
        let res =
            shaper.try_step_transition(RateLadderStep::Step2_800, t0 + Duration::from_secs(10));
        assert!(res.is_err());
        assert_eq!(shaper.current_step(), RateLadderStep::Step1_200);

        // Transition at t0 + 61s must succeed
        let res =
            shaper.try_step_transition(RateLadderStep::Step2_800, t0 + Duration::from_secs(61));
        assert!(res.is_ok());
        assert_eq!(shaper.current_step(), RateLadderStep::Step2_800);
    }

    #[test]
    fn test_link_shaper_slot_priorities() {
        let t0 = Instant::now();
        let mut shaper = LinkShaper::new(RateLadderStep::Step1_200, t0);

        // 1. Real data queued
        let real_payload = vec![1, 2, 3, 4];
        let slot1 = shaper.schedule_slot(Some(real_payload.clone()), false, None);
        assert_eq!(slot1, ShapedSlot::RealData(real_payload));

        // 2. No real data, but loop is due
        let tag = [7u8; 16];
        let slot2 = shaper.schedule_slot(None, true, Some(tag));
        match slot2 {
            ShapedSlot::LoopChaff(cell) => {
                assert_eq!(cell.len(), CELL_TOTAL_LEN);
                assert_eq!(cell[40], RELAY_LOOP);
                assert_eq!(&cell[41..57], &tag);
            }
            _ => panic!("Expected LoopChaff"),
        }

        // 3. No real data, no loop -> Dummy cover
        let slot3 = shaper.schedule_slot(None, false, None);
        match slot3 {
            ShapedSlot::DummyPadding(cell) => {
                assert_eq!(cell.len(), CELL_TOTAL_LEN);
                assert_eq!(cell[40], RELAY_COVER);
            }
            _ => panic!("Expected DummyPadding"),
        }

        let (real, loops, padding) = shaper.metrics();
        assert_eq!(real, 1);
        assert_eq!(loops, 1);
        assert_eq!(padding, 1);
    }
}
