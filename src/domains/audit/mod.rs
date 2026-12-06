//! The audit trail: every admin action the server answered, whoever made
//! it and however (`admin.v1`/`clients.v1` over gRPC, or the admin MCP
//! server), so admins can see who changed what even outside the admin panel.
//!
//! Recorded by the transports, once a call is answered: `tools::auth`'s
//! middleware for gRPC (which already sees every admin call) and
//! `mcp::AdminTools::call_tool` for MCP. Which calls are recorded is decided
//! here, by [`AuditService::record`]. Listed by admins through
//! `admin::AdminService::list_audit_events`.

mod models;
mod service;
mod storage_postgres;

#[cfg(test)]
pub(crate) use models::FakeAuditEvent;
pub use models::{AuditEvent, AuditEventsPage, ListAuditEvents, RecordAuditEvent};
pub use service::DefaultAuditService;
pub use storage_postgres::PostgresAuditStorage;

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;

#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("storage error: {0}")]
    Storage(String),
}

pub type Result<T> = std::result::Result<T, AuditError>;

#[cfg_attr(test, automock)]
#[async_trait]
pub trait AuditService: Send + Sync {
    /// Records `input` as answered now, unless its method only reads
    /// (a gRPC `Get*`/`List*` method, an MCP `get_*`/`list_*` tool), which
    /// isn't an action. Returns whether it was recorded.
    async fn record(&self, input: RecordAuditEvent) -> Result<bool>;

    /// Lists a page of recorded events, newest first, matching every
    /// filter given. Its input is validated by its caller
    /// (`admin::AdminService::list_audit_events`).
    async fn list(&self, input: ListAuditEvents) -> Result<AuditEventsPage>;
}
