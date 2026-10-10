mod service;

#[cfg(test)]
use mockall::automock;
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
#[cfg_attr(test, automock)]
pub trait UuidProvider: Send + Sync {
    /// Generates a new, unique UUID.
    fn generate(&self) -> Uuid;

    /// Parses a UUID from its canonical string representation.
    fn parse(&self, value: &str) -> Result<Uuid>;
}
