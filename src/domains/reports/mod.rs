mod grpc_handler;
mod models;
mod service;
mod storage_postgres;

pub use grpc_handler::server;
#[cfg(test)]
pub(crate) use models::FakeReport;
pub use models::{DeviceType, Report, UploadReport};
pub use service::DefaultReportsService;
pub use storage_postgres::PostgresReportsStorage;

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum ReportsError {
    #[error("storage error: {0}")]
    Storage(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
}

pub type Result<T> = std::result::Result<T, ReportsError>;

/// Collects the reports clients generate locally after running a script.
/// A report is never linked to the user who uploaded it.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait ReportsService: Send + Sync {
    /// Stores `input` as a new report, unless a report of its run
    /// (`run_id`) is stored already, and returns the id of the report
    /// stored for its run: the new one, or the one stored first. Fails with
    /// [`ReportsError::InvalidInput`] if a field is missing or malformed.
    async fn upload(&self, input: UploadReport) -> Result<Uuid>;
}
