mod service;
mod storage_postgres;

#[cfg(test)]
use mockall::automock;
pub use service::DefaultOpaqueServer;
#[cfg(test)]
pub(crate) use service::FydeCipherSuite;
pub use storage_postgres::load_or_create_server_setup;

#[derive(Debug, thiserror::Error, Clone)]
pub enum OpaqueError {
    #[error("opaque protocol error: {0}")]
    Protocol(String),
    /// A message the client sent doesn't deserialize: the caller's fault,
    /// not the server's.
    #[error("invalid opaque message: {0}")]
    InvalidMessage(String),
    #[error("invalid login")]
    InvalidLogin,
    #[error("storage error: {0}")]
    Storage(String),
}

pub type Result<T> = std::result::Result<T, OpaqueError>;

/// Server-side participant of the OPAQUE asymmetric password-authenticated
/// key exchange (RFC 9807), abstracted so `users::service` can be tested
/// against a mock instead of driving real cryptographic operations. Every
/// method takes and returns serialized protocol messages (`Vec<u8>`) rather
/// than typed `opaque-ke` values, keeping this trait free of that crate's
/// generic ciphersuite machinery and object-safe for `Arc<dyn OpaqueServer>`.
/// Synchronous, not `#[async_trait]`: none of these operations are CPU-heavy
/// enough to be worth offloading to a blocking thread — key stretching, the
/// one deliberately expensive OPAQUE operation, only ever happens client-side.
#[cfg_attr(test, automock)]
pub trait OpaqueServer: Send + Sync {
    /// Computes the server's registration response for `credential_identifier`
    /// (the username) from the client's serialized `RegistrationRequest`.
    /// Purely a function of the server's static setup material — nothing
    /// needs to be persisted or correlated with the later `registration_finish`
    /// call for the same account.
    fn registration_start(&self, credential_identifier: &[u8], request: &[u8]) -> Result<Vec<u8>>;

    /// Finalizes registration: turns the client's serialized
    /// `RegistrationUpload` into the opaque record to persist for the
    /// account in place of a password hash. A pure data transform — doesn't
    /// touch the server's setup material at all.
    fn registration_finish(&self, upload: &[u8]) -> Result<Vec<u8>>;

    /// Computes the server's credential response for `credential_identifier`
    /// (the username) from the client's serialized `CredentialRequest`, plus
    /// serialized protocol state the caller must round-trip back into
    /// `login_finish` to complete the exchange. `record` is `None` for an
    /// unknown username: a fake response is generated internally (a real
    /// `opaque-ke` behavior, not something this trait implements itself) so
    /// the two cases are indistinguishable to the caller.
    // The explicit lifetime (rather than eliding it, as clippy would
    // otherwise suggest) is required for `#[automock]` to expand: it can't
    // infer a higher-ranked bound for `Option<&[u8]>` on its own.
    #[allow(clippy::needless_lifetimes)]
    fn login_start<'a>(
        &self,
        credential_identifier: &[u8],
        record: Option<&'a [u8]>,
        request: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>)>;

    /// Verifies the client's final login message against the `state`
    /// produced by the matching `login_start` call. Fails with
    /// [`OpaqueError::InvalidLogin`] if the credentials don't check out.
    fn login_finish(&self, state: &[u8], finalization: &[u8]) -> Result<()>;
}
