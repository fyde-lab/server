mod grpc_handler;
mod service;
mod storage_sqlite;

pub use grpc_handler::server;
pub use service::DefaultChangelogService;
pub use storage_sqlite::SqliteChangelogStorage;

use async_trait::async_trait;
use uuid::Uuid;

/// The kind of write operation a [`ChangelogEntry`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventType {
    Created,
    Updated,
    Deleted,
}

/// A single logged write operation on a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangelogEntry {
    /// The entry's auto-incrementing offset in the changelog.
    pub offset: i64,
    pub document_id: Uuid,
    pub event_type: EventType,
    pub created_at: i64,
}

#[derive(Debug, thiserror::Error)]
pub enum ChangelogError {
    #[error("storage error: {0}")]
    Storage(String),
}

pub type Result<T> = std::result::Result<T, ChangelogError>;

/// Records write operations performed on documents.
#[async_trait]
pub trait ChangelogService: Send + Sync {
    /// Logs that `event_type` happened to the document identified by
    /// `document_id`, and returns the stored entry.
    async fn record(&self, document_id: Uuid, event_type: EventType) -> Result<ChangelogEntry>;

    /// Lists every logged entry for a document, oldest first.
    async fn list_for_document(&self, document_id: Uuid) -> Result<Vec<ChangelogEntry>>;

    /// Lists up to `limit` entries recorded after `offset`, oldest first.
    ///
    /// An `offset` of 0 lists from the beginning of the changelog. A nonzero
    /// `offset` must correspond to an existing entry; if it doesn't, `None`
    /// is returned.
    async fn list_since(&self, offset: i64, limit: u32) -> Result<Option<Vec<ChangelogEntry>>>;

    /// Subscribes to entries as they're recorded, starting from the moment
    /// of the call (it does not replay past entries).
    fn subscribe(&self) -> tokio::sync::broadcast::Receiver<ChangelogEntry>;
}
