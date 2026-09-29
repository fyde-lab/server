mod grpc_handler;
mod models;
mod service;
mod storage_sqlite;

pub use grpc_handler::server;
pub use models::{LoggedInUser, NewUser, User};
pub use service::DefaultUsersService;
pub use storage_sqlite::SqliteUsersStorage;

#[cfg(test)]
pub(crate) use models::FakeUser;

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use uuid::Uuid;

#[derive(Debug, thiserror::Error, Clone)]
pub enum UsersError {
    #[error("storage error: {0}")]
    Storage(String),
    #[error("username already taken")]
    UsernameTaken,
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error("user not found")]
    NotFound,
    #[error("invalid input: {0}")]
    InvalidInput(String),
}

pub type Result<T> = std::result::Result<T, UsersError>;

/// Manages storage and authentication of user accounts through the OPAQUE
/// asymmetric password-authenticated key exchange protocol (see
/// [`crate::tools::opaque`]). Registration and login are each a two-step
/// exchange split across two trait methods — `start_*`/`finish_*` — because
/// OPAQUE requires a response from the other party before the final
/// message of either exchange can be computed; the server never receives
/// anything password-equivalent at any point.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait UsersService: Send + Sync {
    /// Computes the server's registration response for `username` from the
    /// client's serialized OPAQUE `RegistrationRequest`. Stateless: reveals
    /// nothing about whether `username` is already taken, and nothing needs
    /// to be persisted or correlated with the later `finish_registration`
    /// call.
    async fn start_registration(&self, username: &str, opaque_request: &[u8]) -> Result<Vec<u8>>;

    /// Turns `user.opaque_upload` into the OPAQUE registration record
    /// persisted in place of a password hash, and opens a new session for
    /// the device named `user.device_name`. Fails with
    /// [`UsersError::UsernameTaken`] if the username is already in use.
    async fn finish_registration(&self, user: NewUser) -> Result<LoggedInUser>;

    /// Fetches a user by username, or `None` if it doesn't exist.
    async fn fetch_by_username(&self, username: &str) -> Result<Option<User>>;

    /// Computes the server's credential response for `username` from the
    /// client's serialized OPAQUE `CredentialRequest`, returning it
    /// alongside a `login_id` correlating this call with the matching
    /// `finish_login` call. Indistinguishable whether or not `username` is
    /// registered.
    async fn start_login(&self, username: &str, opaque_request: &[u8])
    -> Result<(String, Vec<u8>)>;

    /// Verifies the client's final OPAQUE login message against the state
    /// produced by the `start_login` call identified by `login_id`, and
    /// opens a new session for the device named `device_name` on success.
    /// `login_id` is single-use: consumed by this call whether it succeeds
    /// or fails. Fails with [`UsersError::InvalidCredentials`] if
    /// `login_id` is unknown/already used, or the credentials don't check
    /// out.
    async fn finish_login(
        &self,
        login_id: &str,
        opaque_upload: &[u8],
        device_name: &str,
    ) -> Result<LoggedInUser>;

    /// Atomically adds `delta_bytes` to `user_id`'s [`User::total_size`].
    /// Called by `changelog::DefaultService::record` as each new entry is
    /// recorded, never computed by summing changelog entries on read.
    async fn add_to_total_size(&self, user_id: Uuid, delta_bytes: u64) -> Result<()>;

    /// Computes the server's registration response for `user_id`'s account
    /// from the client's serialized OPAQUE `RegistrationRequest` derived
    /// from the new password. Like `start_registration`, but for an
    /// account that already exists — the caller is authenticated via an
    /// active session (see `tools::auth`), not a username field. Fails if
    /// `user_id` doesn't match a known account.
    async fn start_change_password(&self, user_id: Uuid, opaque_request: &[u8]) -> Result<Vec<u8>>;

    /// Turns `opaque_upload` into the OPAQUE registration record that
    /// replaces `user_id`'s previous one, and persists `encrypted_master_key`
    /// (the master key, re-encrypted client-side under a key derived from
    /// the new password's export key) in place of the old value. Fails if
    /// `user_id` doesn't match a known account.
    async fn finish_change_password(
        &self,
        user_id: Uuid,
        opaque_upload: &[u8],
        encrypted_master_key: Vec<u8>,
    ) -> Result<()>;
}
