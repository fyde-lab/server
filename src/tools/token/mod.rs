#[cfg(test)]
mod mock;
mod service;

#[cfg(test)]
pub(crate) use mock::MockTokenProvider;
pub use service::DefaultTokenProvider;

/// Generates opaque, unpredictable authentication tokens (e.g. for session
/// tokens), abstracted so callers can substitute a deterministic test double
/// instead of depending on a CSPRNG directly.
pub trait TokenProvider: Send + Sync {
    /// Generates a new random token. Per OWASP's Session Management Cheat
    /// Sheet, the token must come from a cryptographically secure
    /// pseudo-random number generator and carry at least 128 bits of
    /// entropy.
    fn generate(&self) -> String;
}
