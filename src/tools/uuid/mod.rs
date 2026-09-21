#[cfg(test)]
mod mock;
mod service;

#[cfg(test)]
pub(crate) use mock::MockUuidProvider;
pub use service::DefaultUuidProvider;

use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum UuidError {
    #[error("invalid uuid: {0}")]
    InvalidFormat(String),
}

pub type Result<T> = std::result::Result<T, UuidError>;

/// Generates and parses UUIDs, abstracted so callers can substitute a
/// deterministic test double instead of depending on `uuid::Uuid` directly.
pub trait UuidProvider: Send + Sync {
    /// Generates a new, random UUID.
    fn generate(&self) -> Uuid;

    /// Parses a UUID from its canonical string representation.
    fn parse(&self, value: &str) -> Result<Uuid>;
}
