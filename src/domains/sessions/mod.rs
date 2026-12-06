mod models;
mod service;
mod storage_postgres;

#[cfg(test)]
pub(crate) use models::FakeSession;
pub use models::{
    DeleteUserSessions, ListAccountSessions, ListAllSessions, ListMyAccountSessions,
    ListUserSessions, NewSession, RevokeAdminSessions, RevokeSessionById, RevokeUserSessions,
    Session, SessionsPage,
};
pub use service::DefaultSessionsService;
#[cfg(test)]
pub(crate) use service::token_digest;
pub use storage_postgres::PostgresSessionsStorage;

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;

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
/// Sessions are soft-deleted: a revoked session keeps its row (its id is
/// never reused and stays a valid reference), but not its token, and is
/// left out of every read. Rows go away only with their user
/// ([`SessionsService::delete_all_for_user`]).
///
/// Not exposed as its own gRPC service: exposing `create`/`revoke` directly
/// would let any caller mint or drop a session for an arbitrary user without
/// proving their identity first. Instead, other code (e.g. `users` at
/// login, `tools::auth::AuthLayer` to authenticate a call) depends on this
/// trait in-process.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait SessionsService: Send + Sync {
    /// Creates a new session for `session.user_id` on the named device,
    /// generating a fresh authentication token.
    async fn create(&self, session: NewSession) -> Result<Session>;

    /// Fetches the session matching `token`, or `None` if it doesn't exist
    /// (e.g. it was revoked).
    async fn fetch_by_token(&self, token: &str) -> Result<Option<Session>>;

    /// Revokes (logs out) the open session matching `token`. Fails with
    /// [`SessionsError::NotFound`] if there's none.
    async fn revoke(&self, token: &str) -> Result<()>;

    /// Lists every open session of every user of the account the
    /// authenticated `input.user_id` belongs to, oldest first.
    async fn list_my_account(&self, input: ListMyAccountSessions) -> Result<Vec<Session>>;

    /// Revokes the open session identified by `input.session_id`. Fails
    /// with [`SessionsError::NotFound`] if there's none.
    async fn revoke_by_id(&self, input: RevokeSessionById) -> Result<()>;

    /// Lists every open session of `input.user_id`, oldest first.
    async fn list_by_user(&self, input: ListUserSessions) -> Result<Vec<Session>>;

    /// Revokes every open session of `input.user_id`, returning how many
    /// were revoked (possibly none).
    async fn revoke_all_for_user(&self, input: RevokeUserSessions) -> Result<u64>;

    /// Revokes every admin session (see [`Session::is_admin`]) of
    /// `input.user_id`, returning how many were revoked (possibly none).
    async fn revoke_admin_sessions_for_user(&self, input: RevokeAdminSessions) -> Result<u64>;

    /// Deletes every session of `input.user_id`, revoked ones included,
    /// returning how many were deleted. Only for deleting the user, once
    /// every row referencing their sessions is gone.
    async fn delete_all_for_user(&self, input: DeleteUserSessions) -> Result<u64>;

    /// Counts every open session, across every user.
    async fn count(&self) -> Result<u64>;

    /// Lists every open session of every user of `input.account_id`,
    /// oldest first.
    async fn list_by_account(&self, input: ListAccountSessions) -> Result<Vec<Session>>;

    /// Lists open sessions across every user, newest first, a page at a
    /// time, filtered as [`ListAllSessions`] says.
    async fn list(&self, input: ListAllSessions) -> Result<SessionsPage>;
}
