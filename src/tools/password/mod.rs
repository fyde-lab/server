mod service;

pub use service::DefaultPasswordHasher;

#[cfg(test)]
use mockall::automock;

#[derive(Debug, thiserror::Error)]
pub enum PasswordError {
    #[error("failed to hash password: {0}")]
    Hash(String),
    #[error("failed to verify password: {0}")]
    Verify(String),
}

pub type Result<T> = std::result::Result<T, PasswordError>;

/// Hashes and verifies passwords, abstracted so callers can substitute a
/// deterministic test double instead of depending on Argon2 directly.
#[cfg_attr(test, automock)]
pub trait PasswordHasher: Send + Sync {
    /// Hashes `password`, returning the encoded hash (algorithm, parameters
    /// and salt included) to persist alongside the user.
    fn hash(&self, password: &str) -> Result<String>;

    /// Verifies `password` against a previously produced `hash`, returning
    /// `true` when it matches.
    fn verify(&self, password: &str, hash: &str) -> Result<bool>;
}
