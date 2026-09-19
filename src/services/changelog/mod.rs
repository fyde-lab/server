mod grpc_handler;
mod service;
mod storage_sqlite;

pub use grpc_handler::server;
pub use service::DefaultService;
pub use storage_sqlite::SqliteChangelogStorage;

use async_trait::async_trait;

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
}

pub type Result<T> = std::result::Result<T, ChangelogError>;

/// Relays opaque, client-encrypted write events. The server has no
/// visibility into their contents.
#[async_trait]
pub trait Service: Send + Sync {
    /// Persists `encrypted_content` and returns the stored entry, including
    /// its assigned offset.
    async fn record(&self, encrypted_content: Vec<u8>) -> Result<ChangelogEntry>;

    /// Lists up to `limit` entries with an offset greater than or equal to
    /// `offset`, oldest first. Used internally by `grpc_handler` to build
    /// the replay portion of `ConsumeSince`; unlike the old client-facing
    /// `ListEventsSince` RPC, an `offset` that doesn't (yet) exist is not an
    /// error, it just yields nothing.
    async fn list_since(&self, offset: i64, limit: u32) -> Result<Vec<ChangelogEntry>>;

    /// Subscribes to entries as they're recorded, starting from the moment
    /// of the call (it does not replay past entries).
    fn subscribe(&self) -> tokio::sync::broadcast::Receiver<ChangelogEntry>;
}
