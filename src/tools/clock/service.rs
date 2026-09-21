use std::time::SystemTime;

use super::ClockProvider;

/// [`ClockProvider`] implementation backed by [`SystemTime::now`].
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultClockProvider;

impl ClockProvider for DefaultClockProvider {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returns_a_time_close_to_now() {
        let provider = DefaultClockProvider;

        let before = SystemTime::now();
        let now = provider.now();
        let after = SystemTime::now();

        assert!(now >= before && now <= after);
    }
}
