mod models;
mod service;
mod storage_sqlite;

#[cfg(test)]
pub(crate) use models::FakeAccount;
pub use models::{Account, DeleteAccount, FetchAccountById, NewAccount, Plan};
pub use service::DefaultAccountsService;
pub use storage_sqlite::SqliteAccountsStorage;

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;

#[derive(Debug, thiserror::Error)]
pub enum AccountsError {
    #[error("storage error: {0}")]
    Storage(String),
    #[error("account not found")]
    NotFound,
    #[error("account still has users")]
    HasUsers,
}

pub type Result<T> = std::result::Result<T, AccountsError>;

/// Manages accounts: the unit every user belongs to (via
/// `users.account_id`), carrying the plan and storage quota shared by its
/// users.
///
/// Not exposed as its own gRPC service: an account is only ever created as
/// part of registering its first, principal user (see
/// `users::UsersService::finish_registration`), so other code depends on
/// this trait in-process instead.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait AccountsService: Send + Sync {
    /// Creates a new account owned by `input.principal_user_id`, on the
    /// [`Plan::Free`] plan, with no size limit and a `total_size` of `0`.
    /// The principal user is expected to be inserted right after, with its
    /// `account_id` pointing back at the returned account.
    async fn create(&self, input: NewAccount) -> Result<Account>;

    /// Fetches an account by id, or `None` if it doesn't exist.
    // No production caller yet: part of the accounts API ahead of its first
    // consumer (e.g. enforcing `max_size`).
    #[allow(dead_code)]
    async fn fetch_by_id(&self, input: FetchAccountById) -> Result<Option<Account>>;

    /// Deletes an account. Fails with [`AccountsError::NotFound`] if it
    /// doesn't exist, or [`AccountsError::HasUsers`] if any user still
    /// belongs to it (users must be removed first).
    // No production caller yet: `users::UsersService::finish_registration`
    // used to call this to clean up after a failed user insert, but now
    // rolls the account back with its transaction instead. Kept as part of
    // the accounts API ahead of its next consumer (e.g. account removal).
    #[allow(dead_code)]
    async fn delete(&self, input: DeleteAccount) -> Result<()>;
}
