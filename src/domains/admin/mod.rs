mod grpc_handler;
mod models;
mod service;

pub use grpc_handler::{PATH_PREFIX, server};
pub use models::{SetAccountPlan, Stats};
pub use service::DefaultAdminService;

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;

use crate::domains::plans::Plan;
use crate::tools::transactor::TransactorError;

#[derive(Debug, thiserror::Error)]
pub enum AdminError {
    #[error("storage error: {0}")]
    Storage(String),
    /// What wasn't found, e.g. "user not found".
    #[error("{0}")]
    NotFound(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
}

pub type Result<T> = std::result::Result<T, AdminError>;

impl From<TransactorError> for AdminError {
    fn from(err: TransactorError) -> Self {
        AdminError::Storage(err.to_string())
    }
}

/// Server administration: inspects and manages every user, account,
/// session and script, whoever owns them, by orchestrating the other
/// domains' services — `admin` has no storage of its own.
///
/// Only admins may reach it: `tools::auth::AuthLayer` refuses every call to
/// its gRPC service (`admin.v1.AdminService`, kept apart from the public
/// ones) from a session whose user isn't [`crate::domains::users::Role::Admin`],
/// before it reaches a handler. Nothing here re-checks the caller's role.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait AdminService: Send + Sync {
    /// Gathers server-wide counters, for an administration dashboard.
    async fn stats(&self) -> Result<Stats>;

    /// Lists every plan an account can be on.
    async fn list_plans(&self) -> Result<Vec<Plan>>;

    /// Moves `input.account_id` to the plan `input.plan_id`. Fails with
    /// [`AdminError::NotFound`] if either doesn't exist.
    async fn set_account_plan(&self, input: SetAccountPlan) -> Result<()>;
}
