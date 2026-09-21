#[cfg(test)]
mod mock;
mod service;

#[cfg(test)]
pub(crate) use mock::MockClockProvider;
pub use service::DefaultClockProvider;

use std::time::SystemTime;

/// Provides the current time, abstracted so callers can substitute a
/// deterministic test double instead of depending on `SystemTime::now`
/// directly.
pub trait ClockProvider: Send + Sync {
    /// Returns the current time.
    fn now(&self) -> SystemTime;
}
