mod models;
mod service;
mod storage_postgres;

#[cfg(test)]
pub(crate) use models::FakePlan;
pub use models::{ADMIN_PLAN_ID, FREE_PLAN_ID, FetchPlanById, Plan, SetPlan};
pub use service::DefaultPlansService;
pub use storage_postgres::PostgresPlansStorage;

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;

#[derive(Debug, thiserror::Error)]
pub enum PlansError {
    #[error("storage error: {0}")]
    Storage(String),
}

pub type Result<T> = std::result::Result<T, PlansError>;

/// Exposes the subscription plans (free, basic, ...) accounts can be on,
/// each bounding its accounts' quotas: users, enabled scripts, and stored
/// size.
///
/// Not exposed as its own gRPC service: plans are only used in-process, by
/// `accounts` resolving an account's quotas and by `admin` listing and
/// setting them.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait PlansService: Send + Sync {
    /// Fetches a plan by id, or `None` if it doesn't exist.
    async fn fetch_by_id(&self, input: FetchPlanById) -> Result<Option<Plan>>;

    /// Lists every plan, smallest `max_size` first.
    async fn list(&self) -> Result<Vec<Plan>>;

    /// Creates the plan `input.id`, or replaces every quota of the existing
    /// one, returning it as stored.
    async fn set(&self, input: SetPlan) -> Result<Plan>;
}
