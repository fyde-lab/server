mod http_handler;
mod service;
mod storage_sqlite;

pub use http_handler::router;
pub use service::DefaultDocumentsService;
pub use storage_sqlite::SqliteDocumentsStorage;

use async_trait::async_trait;
use serde::Serialize;
use uuid::Uuid;

/// A file stored by the documents service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    pub id: Uuid,
    pub name: String,
    pub content: Vec<u8>,
    /// The data encryption key used to encrypt `content` and `metadatas`.
    pub dek: Vec<u8>,
    /// Encrypted, opaque document metadata (e.g. content type, checksum).
    pub metadatas: Vec<u8>,
}

/// A document's metadata, without its file content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DocumentMeta {
    pub id: Uuid,
    pub name: String,
    #[serde(with = "serde_bytes")]
    pub dek: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub metadatas: Vec<u8>,
}

/// A file to be stored by the documents service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewDocument {
    pub name: String,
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
pub trait DocumentsService: Send + Sync {
    /// Saves a new document and returns the stored record, including its
    /// generated id.
    async fn save(&self, document: NewDocument) -> Result<Document>;

    /// Fetches a document by id, or `None` if it doesn't exist.
    async fn fetch(&self, id: Uuid) -> Result<Option<Document>>;

    /// Lists the metadata of every stored document, without file content.
    async fn list(&self) -> Result<Vec<DocumentMeta>>;
}
