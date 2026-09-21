mod service;
mod storage_sqlite;

pub use service::DefaultSessionsService;
pub use storage_sqlite::SqliteSessionsStorage;

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use uuid::Uuid;

/// A device's authenticated connection to a user account, identified by an
/// opaque `token` the device presents on subsequent requests in place of
/// its username/password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub id: Uuid,
    pub user_id: Uuid,
    /// A user-facing label for the device, e.g. "Pierre's iPhone".
    pub name: String,
    pub token: String,
    pub created_at: i64,
}

/// A new session to be created by the sessions service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSession {
    pub user_id: Uuid,
    pub name: String,
}

#[derive(Debug, thiserror::Error)]
pub enum SessionsError {
    #[error("storage error: {0}")]
    Storage(String),
    #[error("session not found")]
    NotFound,
}

pub type Result<T> = std::result::Result<T, SessionsError>;

/// Manages device sessions: creating them at login, authenticating requests
/// by token, and revoking them at logout.
///
/// Not exposed as its own gRPC service: exposing `create`/`revoke` directly
/// would let any caller mint or drop a session for an arbitrary user without
/// proving their identity first. Instead, other domains (e.g. `users` at
/// login, `changelog` to authenticate a call) depend on this trait
/// in-process.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait SessionsService: Send + Sync {
    /// Creates a new session for `session.user_id` on the named device,
    /// generating a fresh authentication token.
    async fn create(&self, session: NewSession) -> Result<Session>;

    /// Fetches the session matching `token`, or `None` if it doesn't exist
    /// (e.g. it was revoked).
    async fn fetch_by_token(&self, token: &str) -> Result<Option<Session>>;

    /// Revokes (logs out) the session matching `token`. Fails with
    /// [`SessionsError::NotFound`] if it doesn't exist.
    async fn revoke(&self, token: &str) -> Result<()>;
}
