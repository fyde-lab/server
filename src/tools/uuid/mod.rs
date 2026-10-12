mod service;

#[cfg(test)]
use mockall::automock;
pub use service::DefaultUuidProvider;

use uuid::Uuid;

/// Generates UUIDs, abstracted so callers can substitute a deterministic
/// test double instead of depending on `uuid::Uuid` directly.
#[cfg_attr(test, automock)]
pub trait UuidProvider: Send + Sync {
    /// Generates a new, unique UUID.
    fn generate(&self) -> Uuid;
}
