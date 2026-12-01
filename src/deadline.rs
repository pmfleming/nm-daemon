use std::time::{Duration, Instant};

use anyhow::{Context, Result};

/// Milliseconds as a JSON-friendly `u64`, saturating instead of wrapping.
pub(crate) fn saturating_ms(millis: u128) -> u64 {
    u64::try_from(millis).unwrap_or(u64::MAX)
}

pub(crate) fn duration_ms(duration: Duration) -> u64 {
    saturating_ms(duration.as_millis())
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Deadline(Instant);

impl Deadline {
    pub(crate) fn at(instant: Instant) -> Self {
        Self(instant)
    }

    pub(crate) fn from_now(timeout: Duration) -> Result<Self> {
        Instant::now()
            .checked_add(timeout)
            .map(Self)
            .context("timeout is too large to represent as a monotonic deadline")
    }

    pub(crate) fn expired(self) -> bool {
        Instant::now() >= self.0
    }

    pub(crate) fn wait(self, max: Duration) -> Duration {
        self.wait_at(Instant::now(), max)
    }

    pub(crate) fn wait_at(self, now: Instant, max: Duration) -> Duration {
        max.min(self.0.saturating_duration_since(now))
    }
}
