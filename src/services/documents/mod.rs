mod grpc_handler;
mod service;
mod storage_sqlite;

pub use grpc_handler::server;
pub use service::DefaultService;
pub use storage_sqlite::SqliteDocumentsStorage;

use async_trait::async_trait;
use uuid::Uuid;

/// A file stored by the documents service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    pub id: Uuid,
    pub content: Vec<u8>,
    /// The data encryption key used to encrypt `content` and `metadatas`.
    pub dek: Vec<u8>,
    /// Encrypted, opaque document metadata (e.g. content type, checksum).
    pub metadatas: Vec<u8>,
}

/// A file to be stored by the documents service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewDocument {
    pub content: Vec<u8>,
    pub dek: Vec<u8>,
    pub metadatas: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum DocumentsError {
    #[error("storage error: {0}")]
    Storage(String),
}

pub type Result<T> = std::result::Result<T, DocumentsError>;

/// Manages storage and retrieval of files.
#[async_trait]
pub trait Service: Send + Sync {
    /// Saves a new document and returns the stored record, including its
    /// generated id.
    async fn save(&self, document: NewDocument) -> Result<Document>;

    /// Fetches a document by id, or `None` if it doesn't exist.
    async fn fetch(&self, id: Uuid) -> Result<Option<Document>>;

    /// Fetches multiple documents by id in a single call. Ids that don't
    /// exist are omitted from the result.
    async fn fetch_many(&self, ids: Vec<Uuid>) -> Result<Vec<Document>>;
}
