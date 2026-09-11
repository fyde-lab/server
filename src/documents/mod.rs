mod sqlite;

pub use sqlite::SqliteDocumentsService;

use async_trait::async_trait;
use serde::Serialize;
use uuid::Uuid;

/// A file stored by the documents service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    pub id: Uuid,
    pub name: String,
    pub content_type: String,
    pub content: Vec<u8>,
    pub checksum: String,
    pub created_at: i64,
}

/// A document's metadata, without its file content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DocumentMeta {
    pub id: Uuid,
    pub name: String,
    pub content_type: String,
    pub checksum: String,
    pub created_at: i64,
}

/// A file to be stored by the documents service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewDocument {
    pub name: String,
    pub content_type: String,
    pub content: Vec<u8>,
    pub checksum: String,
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
