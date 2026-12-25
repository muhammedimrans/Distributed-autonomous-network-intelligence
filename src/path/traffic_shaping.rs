//! Random delays that have no memory: the client's optional hold, and the times
//! of loop cells (architecture §12.4, §12.5).

use rand::{rngs::OsRng, RngCore};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Poisson Delay Generator (§12.5)
// ---------------------------------------------------------------------------

/// Mean of the optional client-side Poisson hold (`ZeroConfig::poisson_mixing`), in milliseconds.
pub const POISSON_HOLD_MEAN_MS: u64 = 40;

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
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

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
}
