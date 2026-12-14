mod grpc_handler;
mod models;
mod service;
mod storage_postgres;

pub use grpc_handler::server;
pub use models::{
    AddToTotalSize, AdminBootstrap, DeleteRecoveryKey, DeleteUser, FetchByUsername,
    FetchRecoveryKeyStatus, FetchUserById, FinishChangePassword, FinishLogin, FinishPasswordCheck,
    FinishRecovery, ListDeletedUsers, ListSessions, ListUsers, LoggedInUser, LoginOutcome,
    MAX_LIST_DELETED_LIMIT, MarkUserDeleted, MoveToAccount, NewUser, RecoveryKey, RecoveryStarted,
    RemoveFromTotalSize, RevokeSession, Role, SessionLimitReached, SetRecoveryKey, SetRole,
    StartChangePassword, StartLogin, StartPasswordCheck, StartRecovery, StartRegistration, User,
    UserSort, UsersPage, UsersStats,
};
pub use service::DefaultUsersService;
pub use storage_postgres::PostgresUsersStorage;

#[cfg(test)]
pub(crate) use models::FakeUser;

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use uuid::Uuid;

use crate::domains::errors;
use crate::domains::sessions::Session;
use crate::tools::transactor::TransactorError;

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
    #[error("invalid input")]
    Validation(errors::Error),
    #[error("quota exceeded: {0}")]
    QuotaExceeded(String),
    /// An admin session was asked for a user that isn't an admin.
    #[error("not an admin")]
    NotAdmin,
}

pub type Result<T> = std::result::Result<T, UsersError>;

impl From<TransactorError> for UsersError {
    fn from(err: TransactorError) -> Self {
        UsersError::Storage(err.to_string())
    }
}

/// Sanitizes `error` for a client: a [`UsersError::Validation`] already
/// carries its own sanitized [`errors::Error`], so it's passed through
/// as-is; every other variant collapses to its matching [`errors::ErrorType`]
/// with no details, since none of them are safe to detail further (a storage
/// failure in particular must never reach a client).
impl From<UsersError> for errors::Error {
    fn from(err: UsersError) -> Self {
        match err {
            UsersError::Validation(error) => error,
            UsersError::UsernameTaken => errors::Error {
                code: errors::ErrorType::Conflict,
                details: None,
            },
            UsersError::InvalidCredentials => errors::Error {
                code: errors::ErrorType::Unauthorized,
                details: None,
            },
            UsersError::NotFound => errors::Error {
                code: errors::ErrorType::NotFound,
                details: None,
            },
            UsersError::QuotaExceeded(_) | UsersError::NotAdmin => errors::Error {
                code: errors::ErrorType::Forbidden,
                details: None,
            },
            UsersError::Storage(_) => errors::Error {
                code: errors::ErrorType::Unknown,
                details: None,
            },
        }
    }
}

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
    /// Computes the server's registration response for `input.username` from
    /// the client's serialized OPAQUE `RegistrationRequest`. Stateless:
    /// reveals nothing about whether the username is already taken, and
    /// nothing needs to be persisted or correlated with the later
    /// `finish_registration` call.
    async fn start_registration(&self, input: StartRegistration) -> Result<Vec<u8>>;

    /// Turns `user.opaque_upload` into the OPAQUE registration record
    /// persisted in place of a password hash, and opens a new session for
    /// the device named `user.device_name`. Fails with
    /// [`UsersError::UsernameTaken`] if the username is already in use.
    async fn finish_registration(&self, user: NewUser) -> Result<LoggedInUser>;

    /// Fetches a user by username, or `None` if it doesn't exist.
    async fn fetch_by_username(&self, input: FetchByUsername) -> Result<Option<User>>;

    /// Fetches a user by id, or `None` if it doesn't exist.
    async fn fetch_by_id(&self, input: FetchUserById) -> Result<Option<User>>;

    /// Computes the server's credential response for `input.username` from
    /// the client's serialized OPAQUE `CredentialRequest`, returning it
    /// alongside a `login_id` correlating this call with the matching
    /// `finish_login` call. Indistinguishable whether or not the username is
    /// registered.
    async fn start_login(&self, input: StartLogin) -> Result<(String, Vec<u8>)>;

    /// Verifies the client's final OPAQUE login message against the state
    /// produced by the `start_login` call identified by `input.login_id`,
    /// and opens a new session for the device named `input.device_name` on
    /// success. `login_id` is single-use: consumed by this call whether it
    /// succeeds or fails. Fails with [`UsersError::InvalidCredentials`] if
    /// `login_id` is unknown/already used, or the credentials don't check
    /// out.
    ///
    /// The account's plan bounds how many sessions it may have open at once
    /// (`max_sessions`): if opening one more would exceed it, nothing is
    /// written and [`LoginOutcome::SessionLimitReached`] lists the account's
    /// open sessions instead. `input.replace_session_id` names one of them to
    /// close in favor of the new session, atomically; it fails with
    /// [`UsersError::NotFound`] if it isn't one of the account's sessions.
    async fn finish_login(&self, input: FinishLogin) -> Result<LoginOutcome>;

    /// First step of checking the password of `input.user_id`, already
    /// signed in, before an action that needs it proven again (deleting the
    /// account): an OPAQUE login exchange like `start_login`'s, for the
    /// session's own user rather than a username field. Returns the
    /// `login_id` correlating it with `finish_password_check`, and the
    /// server's credential response. Its `login_id` can't finish a login,
    /// so the check never opens a session. Fails with
    /// [`UsersError::NotFound`] if `user_id` doesn't exist.
    async fn start_password_check(&self, input: StartPasswordCheck) -> Result<(String, Vec<u8>)>;

    /// Verifies the client's final OPAQUE message against the exchange
    /// `input.login_id` names, which must be a `start_password_check` of
    /// the same `input.user_id`. Single-use, like `finish_login`'s. Fails
    /// with [`UsersError::InvalidCredentials`] if the `login_id` is unknown,
    /// expired, another user's or a login's, or the password doesn't check
    /// out. Writes nothing.
    async fn finish_password_check(&self, input: FinishPasswordCheck) -> Result<()>;

    /// Atomically adds `input.delta_bytes` to `input.user_id`'s
    /// [`User::total_size`] and to its account's, after checking the
    /// account's plan allows it (see
    /// `accounts::AccountsService::reserve_size`): fails with
    /// [`UsersError::QuotaExceeded`], adding nothing, if it doesn't, or
    /// [`UsersError::NotFound`] if the user doesn't exist. Called by
    /// `changelog::DefaultService::record` before each new entry is
    /// recorded, never computed by summing changelog entries on read.
    async fn add_to_total_size(&self, input: AddToTotalSize) -> Result<()>;

    /// Atomically subtracts `input.delta_bytes` from `input.user_id`'s
    /// [`User::total_size`] and from its account's (see
    /// `accounts::AccountsService::release_size`), neither going below `0`:
    /// the reverse of [`Self::add_to_total_size`], called by
    /// `changelog::DefaultService::prune` once it has deleted entries. Fails
    /// with [`UsersError::NotFound`] if the user doesn't exist.
    async fn remove_from_total_size(&self, input: RemoveFromTotalSize) -> Result<()>;

    /// Computes the server's registration response for `input.user_id`'s
    /// account from the client's serialized OPAQUE `RegistrationRequest`
    /// derived from the new password. Like `start_registration`, but for an
    /// account that already exists — the caller is authenticated via an
    /// active session (see `tools::auth`), not a username field. Fails if
    /// `user_id` doesn't match a known account.
    async fn start_change_password(&self, input: StartChangePassword) -> Result<Vec<u8>>;

    /// Turns `input.opaque_upload` into the OPAQUE registration record that
    /// replaces `input.user_id`'s previous one, and persists
    /// `input.encrypted_master_key` (the master key, re-encrypted
    /// client-side under a key derived from the new password's export key)
    /// in place of the old value. Fails if `user_id` doesn't match a known
    /// account.
    async fn finish_change_password(&self, input: FinishChangePassword) -> Result<()>;

    /// Sets up `input.user_id`'s recovery key. A user has at most one, so
    /// this replaces (regenerates) the previous one, if any: persists the SHA-256 digest of
    /// `input.recovery_auth_key` (never the key itself) and
    /// `input.recovery_encrypted_master_key` as-is. Fails with
    /// [`UsersError::NotFound`] if `user_id` doesn't match a known account.
    async fn set_recovery_key(&self, input: SetRecoveryKey) -> Result<()>;

    /// Deletes `input.user_id`'s recovery key, if any: the account can no
    /// longer be recovered with it.
    async fn delete_recovery_key(&self, input: DeleteRecoveryKey) -> Result<()>;

    /// Returns when `input.user_id`'s current recovery key was set up, or
    /// `None` if it has none.
    async fn fetch_recovery_key_status(
        &self,
        input: FetchRecoveryKeyStatus,
    ) -> Result<Option<std::time::SystemTime>>;

    /// First step of recovering `input.username`'s account with its
    /// recovery key: checks `input.recovery_auth_key` against it, then
    /// computes the server's OPAQUE registration response for the new
    /// password from `input.opaque_request`, like `start_registration`.
    /// Returns it alongside the master key encrypted under the recovery key.
    /// Stateless. Fails with [`UsersError::InvalidCredentials`], whichever
    /// the reason, if the username is unknown, has no recovery key, or the
    /// key doesn't match.
    async fn start_recovery(&self, input: StartRecovery) -> Result<RecoveryStarted>;

    /// Second and final step of recovering an account: checks
    /// `input.recovery_auth_key` again like `start_recovery`, then, in one
    /// unit of work, replaces the account's OPAQUE record and master key
    /// with the ones derived from the new password, closes every session the
    /// user had open, and opens a new one for `input.device_name`. The
    /// recovery key itself is kept.
    async fn finish_recovery(&self, input: FinishRecovery) -> Result<LoggedInUser>;

    /// Lists every session open on the account `input.user_id` belongs to,
    /// across all of its users, oldest first — the sessions its plan's
    /// `max_sessions` counts.
    async fn list_sessions(&self, input: ListSessions) -> Result<Vec<Session>>;

    /// Closes `input.session_id`, which must be one of the sessions
    /// [`UsersService::list_sessions`] lists for `input.user_id`: fails with
    /// [`UsersError::NotFound`] otherwise, so a caller can't close another
    /// account's session.
    async fn revoke_session(&self, input: RevokeSession) -> Result<()>;

    /// Lists users a page at a time, filtered and ordered as
    /// [`ListUsers`] says.
    async fn list(&self, input: ListUsers) -> Result<UsersPage>;

    /// Counts every user, and how many of them are admins.
    async fn stats(&self) -> Result<UsersStats>;

    /// Changes `input.user_id`'s role. Fails with [`UsersError::NotFound`]
    /// if the user doesn't exist.
    async fn set_role(&self, input: SetRole) -> Result<()>;

    /// Moves `input.user_id` into `input.account_id`, as one of its
    /// [`Role::AccountUser`]s, or, with no `account_id`, into a new account
    /// on the free plan, which it then holds ([`Role::AccountHolder`]), in
    /// one unit of work. What the user stores moves with it: its
    /// [`User::total_size`] is released from its previous account and added
    /// to the new one, even past the new plan's limits (which then only
    /// block further writes). Returns the id of the account it now belongs
    /// to. The caller vets the move first (an admin is never moved, nor the
    /// holder of an account that still has other users) and deals with the
    /// account it leaves. Fails with [`UsersError::NotFound`] if the user
    /// doesn't exist.
    async fn move_to_account(&self, input: MoveToAccount) -> Result<Uuid>;

    /// Deletes `input.user_id`. Fails with [`UsersError::NotFound`] if the
    /// user doesn't exist. Everything referencing the user (its sessions,
    /// scripts, changelog entries) must be deleted first, by their own
    /// domains — see `user_deletion::UserDeletionService::delete_user`.
    async fn delete(&self, input: DeleteUser) -> Result<()>;

    /// Marks `input.user_id` as having asked to delete itself: from then
    /// on it can't sign in or recover its account (its username reads as
    /// unknown, to `finish_login`'s re-check inside its unit of work too),
    /// until `user_deletion`'s purge job deletes it. Its sessions are not
    /// closed here: `user_deletion` revokes them in the same unit of work. A user marked already
    /// keeps its first mark. Fails with [`UsersError::NotFound`] if the user
    /// doesn't exist.
    async fn mark_deleted(&self, input: MarkUserDeleted) -> Result<()>;

    /// Lists the ids of up to `input.limit` users marked deleted, earliest
    /// mark first, leaving out those in `input.excluding`.
    async fn list_deleted(&self, input: ListDeletedUsers) -> Result<Vec<Uuid>>;
}
