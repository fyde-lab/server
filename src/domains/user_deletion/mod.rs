//! Deleting a user and everything it holds on the server. A user holding
//! its account (an account holder or an admin) takes the account along: its
//! account users are first moved to an account of their own each (see
//! `users::UsersService::move_to_account`); an account user's account is
//! kept. A user asking for it (`user_deletion.v1`, after proving its password again) is
//! only marked deleted (`users::UsersService::mark_deleted`), which signs it
//! out everywhere at once; the purge job ([`start_purge_job`]) then erases
//! each marked user, in one unit of work per user. An admin deleting a user
//! (`admin::AdminService::delete_user`) erases it right away. No storage of
//! its own: every row belongs to another domain, which deletes it.

mod grpc_handler;
mod job;
mod models;
mod service;

pub use grpc_handler::server;
pub use job::{PURGE_INTERVAL, start_purge_job};
pub use models::{DeleteUserData, FinishDeleteUser, PurgeDeletedUsers, StartDeleteUser};
pub use service::DefaultUserDeletionService;

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;

use crate::tools::transactor::TransactorError;

#[derive(Debug, thiserror::Error)]
pub enum UserDeletionError {
    #[error("storage error: {0}")]
    Storage(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    /// The password didn't check out, or the deletion id is unknown,
    /// expired or another user's.
    #[error("invalid password")]
    InvalidPassword,
    #[error("user not found")]
    NotFound,
    /// An admin asked to delete itself.
    #[error("an admin can't delete itself")]
    AdminUser,
}

pub type Result<T> = std::result::Result<T, UserDeletionError>;

impl From<TransactorError> for UserDeletionError {
    fn from(err: TransactorError) -> Self {
        UserDeletionError::Storage(format!("user deletion unit of work failed: {err}"))
    }
}

#[cfg_attr(test, automock)]
#[async_trait]
pub trait UserDeletionService: Send + Sync {
    /// First step of `input.user_id` deleting itself: starts the OPAQUE
    /// exchange proving its password (`users`' password check), and returns
    /// its id and the server's credential response. Fails with
    /// [`UserDeletionError::AdminUser`] for an admin, and
    /// [`UserDeletionError::NotFound`] for an unknown user.
    async fn start_delete_user(&self, input: StartDeleteUser) -> Result<(String, Vec<u8>)>;

    /// Second step: finishes the password check `input.deletion_id` names,
    /// then marks the user deleted (it can no longer sign in nor use its
    /// sessions), for [`UserDeletionService::purge_deleted_users`] to erase.
    /// Fails with [`UserDeletionError::InvalidPassword`], marking nothing,
    /// if the password doesn't check out.
    async fn finish_delete_user(&self, input: FinishDeleteUser) -> Result<()>;

    /// Deletes `input.user_id` and everything it holds, children first, and
    /// releases its size from its account, in one unit of work (nested in
    /// the caller's, if any): a failure partway through deletes nothing. If
    /// the user holds its account (`users::Role::holds_account`), the
    /// account is deleted too, once each of its account users has moved to
    /// a new account on the free plan, which it holds, taking what it
    /// stores along; an account user's account is kept. Fails with
    /// [`UserDeletionError::NotFound`] if the user doesn't exist.
    async fn delete_user(&self, input: DeleteUserData) -> Result<()>;

    /// Erases every user marked deleted, earliest first, listing them
    /// `input.limit` at a time, each like
    /// [`UserDeletionService::delete_user`] in a unit of work of its own.
    /// One that fails is logged, skipped for the rest of the pass, so it
    /// never holds back the users after it, and stays marked for the next.
    /// Returns how many were erased. Run by the purge job.
    async fn purge_deleted_users(&self, input: PurgeDeletedUsers) -> Result<usize>;
}
