mod grpc_handler;
mod models;
mod service;

pub use grpc_handler::server;
pub use models::{AccountUsage, GetUsage};
pub use service::DefaultUsageService;

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;

#[derive(Debug, thiserror::Error)]
pub enum UsageError {
    #[error("storage error: {0}")]
    Storage(String),
}

pub type Result<T> = std::result::Result<T, UsageError>;

/// Reports the plan a user's account is on and how much of each of its
/// quotas the account currently uses, by orchestrating the other domains'
/// services — `usage` has no storage of its own.
///
/// Read-only, and only ever about the caller's own account: its gRPC
/// service (`usage.v1.UsageService`) derives the user from the session
/// `tools::auth::AuthLayer` authenticated the call against.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait UsageService: Send + Sync {
    /// Gathers `input.user_id`'s account's plan and current usage.
    async fn get(&self, input: GetUsage) -> Result<AccountUsage>;
}
