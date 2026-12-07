//! Deleting a user and everything it holds on the server. A user asking
//! for it (`account_deletion.v1`, after proving its password again) is only
//! marked deleted (`users::UsersService::mark_deleted`), which signs it out
//! everywhere at once; the purge job ([`start_purge_job`]) then erases each
//! marked user, in one unit of work per user. An admin deleting a user
//! (`admin::AdminService::delete_user`) erases it right away. No storage of
//! its own: every row belongs to another domain, which deletes it.

mod grpc_handler;
mod job;
mod models;
mod service;

pub use grpc_handler::server;
pub use job::{PURGE_INTERVAL, start_purge_job};
pub use models::{DeleteUserData, FinishDeleteAccount, PurgeDeletedAccounts, StartDeleteAccount};
pub use service::DefaultAccountDeletionService;

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;

use crate::tools::transactor::TransactorError;

#[derive(Debug, thiserror::Error)]
pub enum AccountDeletionError {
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
    /// An admin asked to delete its own account.
    #[error("an admin account can't delete itself")]
    AdminAccount,
}

pub type Result<T> = std::result::Result<T, AccountDeletionError>;

impl From<TransactorError> for AccountDeletionError {
    fn from(err: TransactorError) -> Self {
        AccountDeletionError::Storage(format!("account deletion unit of work failed: {err}"))
    }
}

#[cfg_attr(test, automock)]
#[async_trait]
pub trait AccountDeletionService: Send + Sync {
    /// First step of `input.user_id` deleting its own account: starts the
    /// OPAQUE exchange proving its password (`users`' password check), and
    /// returns its id and the server's credential response. Fails with
    /// [`AccountDeletionError::AdminAccount`] for an admin, and
    /// [`AccountDeletionError::NotFound`] for an unknown user.
    async fn start_delete_account(&self, input: StartDeleteAccount) -> Result<(String, Vec<u8>)>;

    /// Second step: finishes the password check `input.deletion_id` names,
    /// then marks the user deleted (it can no longer sign in nor use its
    /// sessions), for [`AccountDeletionService::purge_deleted_accounts`] to
    /// erase. Fails with [`AccountDeletionError::InvalidPassword`], marking
    /// nothing, if the password doesn't check out.
    async fn finish_delete_account(&self, input: FinishDeleteAccount) -> Result<()>;

    /// Deletes `input.user_id` and everything it holds, children first, then
    /// its account unless another user still belongs to it, in one unit of
    /// work: a failure partway through deletes nothing. Fails with
    /// [`AccountDeletionError::NotFound`] if the user doesn't exist.
    async fn delete_user(&self, input: DeleteUserData) -> Result<()>;

    /// Erases every user marked deleted, earliest first, listing them
    /// `input.limit` at a time, each like
    /// [`AccountDeletionService::delete_user`] in a unit of work of its own.
    /// One that fails is logged, skipped for the rest of the pass, so it
    /// never holds back the users after it, and stays marked for the next.
    /// Returns how many were erased. Run by the purge job.
    async fn purge_deleted_accounts(&self, input: PurgeDeletedAccounts) -> Result<usize>;
}
