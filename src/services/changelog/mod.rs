mod grpc_handler;
mod service;
mod storage_sqlite;

pub use grpc_handler::server;
pub use service::DefaultService;
pub use storage_sqlite::SqliteChangelogStorage;

use std::pin::Pin;

use async_trait::async_trait;
use tokio_stream::Stream;

/// A single logged, opaque write event. The server never reads
/// `encrypted_content` — only the client that wrote it and clients
/// consuming the changelog can decrypt it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangelogEntry {
    /// The entry's auto-incrementing offset in the changelog.
    pub offset: i64,
    pub encrypted_content: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum ChangelogError {
    #[error("storage error: {0}")]
    Storage(String),
    #[error("offset must not be negative")]
    NegativeOffset,
    #[error("subscriber fell behind and missed changelog entries: {0}")]
    Lagged(String),
}

pub type Result<T> = std::result::Result<T, ChangelogError>;

/// Relays opaque, client-encrypted write events. The server has no
/// visibility into their contents.
#[async_trait]
pub trait Service: Send + Sync {
    /// Persists `encrypted_content` and returns the stored entry, including
    /// its assigned offset.
    async fn record(&self, encrypted_content: Vec<u8>) -> Result<ChangelogEntry>;

    /// Streams every entry from `offset` onward, oldest first: replays
    /// persisted history first, then continues with entries recorded live.
    /// Subscribes before reading history so nothing recorded during the
    /// replay is missed, and skips anything already covered by the replay
    /// once the live tail starts. Rejects a negative `offset`.
    async fn consume_since(
        &self,
        offset: i64,
    ) -> Result<Pin<Box<dyn Stream<Item = Result<ChangelogEntry>> + Send>>>;
}
