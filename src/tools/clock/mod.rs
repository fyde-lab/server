mod service;

#[cfg(test)]
use mockall::automock;
pub use service::DefaultClockProvider;

use std::time::SystemTime;

/// Provides the current time, abstracted so callers can substitute a
/// deterministic test double instead of depending on `SystemTime::now`
/// directly.
#[cfg_attr(test, automock)]
pub trait ClockProvider: Send + Sync {
    /// Returns the current time.
    fn now(&self) -> SystemTime;
}
