//! The history of the server-wide counters admins see on their dashboard
//! ([`Stats`]): one sample a day (UTC), taken by a background job
//! (`lib.rs`, through `admin::AdminService::record_stats_sample`) whether
//! or not anyone looks, so trends have no gaps.

mod models;
mod service;
mod storage_postgres;

pub use models::{ListStatsSamples, RecordStatsSample, Stats, StatsSample};
pub use service::DefaultStatsService;
pub use storage_postgres::PostgresStatsStorage;

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;

#[derive(Debug, thiserror::Error)]
pub enum StatsError {
    #[error("storage error: {0}")]
    Storage(String),
}

pub type Result<T> = std::result::Result<T, StatsError>;

#[cfg_attr(test, automock)]
#[async_trait]
pub trait StatsService: Send + Sync {
    /// Records `input.stats` as today's sample (UTC), taken now, unless
    /// today already has one. Returns whether it was recorded.
    async fn record(&self, input: RecordStatsSample) -> Result<bool>;

    /// Whether today (UTC) already has a sample, so a caller can skip
    /// gathering stats [`Self::record`] would only discard.
    async fn has_todays_sample(&self) -> Result<bool>;

    /// Lists the samples taken within `input`'s bounds, oldest first: the
    /// most recent [`models::MAX_SAMPLES`] of them at most. Its input is
    /// validated by its caller (`admin::AdminService::stats_history`).
    async fn list(&self, input: ListStatsSamples) -> Result<Vec<StatsSample>>;
}
