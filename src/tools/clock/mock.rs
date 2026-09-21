use std::time::SystemTime;

use super::ClockProvider;

/// Test double for [`ClockProvider`] that always returns the same, fixed
/// time from [`now`](ClockProvider::now), so tests can assert on a known
/// value instead of the real, ever-advancing clock.
#[derive(Debug, Clone, Copy)]
pub struct MockClockProvider {
    now: SystemTime,
}

impl MockClockProvider {
    pub fn new(now: SystemTime) -> Self {
        Self { now }
    }
}

impl Default for MockClockProvider {
    fn default() -> Self {
        Self::new(SystemTime::now())
    }
}

impl ClockProvider for MockClockProvider {
    fn now(&self) -> SystemTime {
        self.now
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn always_returns_the_configured_time() {
        let now = SystemTime::now();
        let provider = MockClockProvider::new(now);

        assert_eq!(provider.now(), now);
        assert_eq!(provider.now(), now);
    }
}
