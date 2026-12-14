mod models;
mod service;
mod storage_postgres;

#[cfg(test)]
pub(crate) use models::FakeAccount;
pub use models::{
    Account, AccountsPage, AccountsStats, AddSize, DeleteAccount, FetchAccountById,
    FetchAccountPlan, ListAccounts, ListAccountsByIds, NewAccount, ReleaseSize, ReserveSize,
    SetAccountPlan,
};
pub use service::DefaultAccountsService;
pub use storage_postgres::PostgresAccountsStorage;

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;

use crate::domains::plans::Plan;
use crate::tools::transactor::TransactorError;

#[derive(Debug, thiserror::Error)]
pub enum AccountsError {
    #[error("storage error: {0}")]
    Storage(String),
    #[error("account not found")]
    NotFound,
    #[error("account still has users")]
    HasUsers,
    #[error("account size quota exceeded: {0}")]
    SizeQuotaExceeded(String),
    #[error("plan not found")]
    PlanNotFound,
}

pub type Result<T> = std::result::Result<T, AccountsError>;

impl From<TransactorError> for AccountsError {
    fn from(err: TransactorError) -> Self {
        AccountsError::Storage(err.to_string())
    }
}

/// Manages accounts: the unit every user belongs to (via
/// `users.account_id`), carrying the [`Plan`] whose quotas its users
/// share.
///
/// Not exposed as its own gRPC service: an account is only ever created for
/// the user holding it, its principal user, as it registers (see
/// `users::UsersService::finish_registration`) or moves out of another
/// account (`users::UsersService::move_to_account`), and only ever managed
/// through `admin`, so other code depends on this trait in-process instead.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait AccountsService: Send + Sync {
    /// Creates a new account owned by `input.principal_user_id`, on the
    /// plan `input.plan_id`, with a `total_size` of `0`.
    /// The principal user is expected to be inserted right after, with its
    /// `account_id` pointing back at the returned account.
    async fn create(&self, input: NewAccount) -> Result<Account>;

    /// Fetches an account by id, or `None` if it doesn't exist.
    async fn fetch_by_id(&self, input: FetchAccountById) -> Result<Option<Account>>;

    /// Fetches the [`Plan`] `input.account_id` is on. Fails with
    /// [`AccountsError::NotFound`] if the account doesn't exist.
    async fn fetch_plan(&self, input: FetchAccountPlan) -> Result<Plan>;

    /// Adds `input.delta_bytes` to `input.account_id`'s total size, after
    /// checking the result stays within its plan's
    /// [`Plan::max_size`]: fails with [`AccountsError::SizeQuotaExceeded`]
    /// (reserving nothing) if it wouldn't, or [`AccountsError::NotFound`] if
    /// the account doesn't exist. Meant to be called before what's being
    /// stored is persisted, in the same transaction.
    async fn reserve_size(&self, input: ReserveSize) -> Result<()>;

    /// Adds `input.delta_bytes` to `input.account_id`'s total size without
    /// checking its plan: for what's already stored elsewhere and moves to
    /// this account with its user (see `users::UsersService::move_to_account`),
    /// which is kept even past the plan's limits, which then only block
    /// further writes. Unlike [`Self::reserve_size`], never for new data.
    async fn add_size(&self, input: AddSize) -> Result<()>;

    /// Deletes an account. Fails with [`AccountsError::NotFound`] if it
    /// doesn't exist, or [`AccountsError::HasUsers`] if any user still
    /// belongs to it (users must be removed first). Called by
    /// `user_deletion` once it has deleted the account's holder (and moved
    /// its other users out), and by `admin` for an account its holder
    /// leaves.
    async fn delete(&self, input: DeleteAccount) -> Result<()>;

    /// Fetches every account in `input.account_ids`, in no particular
    /// order, skipping unknown ids.
    async fn list_by_ids(&self, input: ListAccountsByIds) -> Result<Vec<Account>>;

    /// Moves `input.account_id` to the plan `input.plan_id`. Fails with
    /// [`AccountsError::PlanNotFound`] if the plan doesn't exist, or
    /// [`AccountsError::NotFound`] if the account doesn't. Whatever the
    /// account already stores is kept even if it's over the new plan's
    /// quotas, which then only block further writes.
    async fn set_plan(&self, input: SetAccountPlan) -> Result<()>;

    /// Subtracts `input.delta_bytes` from `input.account_id`'s total size,
    /// never going below `0` — the reverse of [`Self::reserve_size`], for
    /// when what was stored is deleted.
    async fn release_size(&self, input: ReleaseSize) -> Result<()>;

    /// Counts every account, and sums what they store.
    async fn stats(&self) -> Result<AccountsStats>;

    /// Lists accounts, oldest first, a page at a time, filtered as
    /// [`ListAccounts`] says.
    async fn list(&self, input: ListAccounts) -> Result<AccountsPage>;
}
