mod grpc_handler;
mod models;
mod service;

pub use grpc_handler::server;
pub use models::{GetUsage, UserUsage};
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

/// Reports a user's quotas and how much of each it currently uses, by
/// orchestrating the other domains' services — `usage` has no storage of
/// its own.
///
/// Read-only, and only ever about the caller itself: its gRPC
/// service (`usage.v1.UsageService`) derives the user from the session
/// `tools::auth::AuthLayer` authenticated the call against.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait UsageService: Send + Sync {
    /// Gathers `input.user_id`'s quotas and current usage.
    async fn get(&self, input: GetUsage) -> Result<UserUsage>;
}
