mod grpc_handler;
mod models;
mod service;
mod storage_postgres;

pub use grpc_handler::server;
pub use models::{
    DeviceType, FetchReport, ListReports, Report, ReportSummary, ReportsPage, StoredReport,
    UploadReport,
};
#[cfg(test)]
pub(crate) use models::{FakeReport, FakeReportSummary};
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
    /// The uploading session already uploaded as many reports as it may in
    /// the current window (see `DefaultReportsService`).
    #[error("too many reports uploaded, retry later")]
    TooManyUploads,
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
    /// [`ReportsError::InvalidInput`] if a field is missing or malformed,
    /// and with [`ReportsError::TooManyUploads`] once
    /// `input.uploader_session_id` has uploaded too many reports lately.
    async fn upload(&self, input: UploadReport) -> Result<Uuid>;

    /// Lists a page of the reports matching `input`'s filters, most
    /// recently uploaded first, without their content. Fails with
    /// [`ReportsError::InvalidInput`] if the page or a filter is out of
    /// bounds.
    async fn list(&self, input: ListReports) -> Result<ReportsPage>;

    /// Fetches `input.report_id` with its content, `None` if it doesn't
    /// exist.
    async fn fetch(&self, input: FetchReport) -> Result<Option<StoredReport>>;
}
