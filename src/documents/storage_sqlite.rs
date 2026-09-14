use std::sync::Arc;

use async_trait::async_trait;
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::tools::uuid::UuidProvider;

use super::{Document, DocumentsError, Result};

fn storage_err(err: impl std::fmt::Display) -> DocumentsError {
    DocumentsError::Storage(err.to_string())
}

/// Low-level persistence operations for documents, independent of any
/// business logic.
#[async_trait]
pub trait DocumentsStorage: Send + Sync {
    /// Persists a fully-formed document.
    async fn insert(&self, document: &Document) -> Result<()>;

    /// Fetches a document by id, or `None` if it doesn't exist.
    async fn fetch(&self, id: Uuid) -> Result<Option<Document>>;
}

/// A [`DocumentsStorage`] backed by a SQLite database.
pub struct SqliteDocumentsStorage {
    pool: SqlitePool,
    uuid_provider: Arc<dyn UuidProvider>,
}

impl SqliteDocumentsStorage {
    /// `pool` is expected to already have the `documents` table migrated
    /// onto it (see [`crate::db::connect`]), and to be shared with the
    /// other storages persisting to the same SQLite database.
    pub fn new(pool: SqlitePool, uuid_provider: Arc<dyn UuidProvider>) -> Self {
        Self {
            pool,
            uuid_provider,
        }
    }
}

#[async_trait]
impl DocumentsStorage for SqliteDocumentsStorage {
    async fn insert(&self, document: &Document) -> Result<()> {
        sqlx::query(
            "INSERT INTO documents (id, content, dek, metadatas)
             VALUES (?, ?, ?, ?)",
        )
        .bind(document.id.to_string())
        .bind(&document.content)
        .bind(&document.dek)
        .bind(&document.metadatas)
        .execute(&self.pool)
        .await
        .map_err(storage_err)?;

        Ok(())
    }

    async fn fetch(&self, id: Uuid) -> Result<Option<Document>> {
        let row = sqlx::query("SELECT id, content, dek, metadatas FROM documents WHERE id = ?")
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(storage_err)?;

        let Some(row) = row else {
            return Ok(None);
        };

        let id: String = row.try_get("id").map_err(storage_err)?;
        Ok(Some(Document {
            id: self.uuid_provider.parse(&id).map_err(storage_err)?,
            content: row.try_get("content").map_err(storage_err)?,
            dek: row.try_get("dek").map_err(storage_err)?,
            metadatas: row.try_get("metadatas").map_err(storage_err)?,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::uuid::DefaultUuidProvider;

    async fn storage() -> SqliteDocumentsStorage {
        let pool = crate::db::connect("sqlite::memory:").await.unwrap();
        SqliteDocumentsStorage::new(pool, Arc::new(DefaultUuidProvider))
    }

    fn document(id: Uuid) -> Document {
        Document {
            id,
            content: b"hello world".to_vec(),
            dek: b"dek".to_vec(),
            metadatas: b"metadatas".to_vec(),
        }
    }

    #[tokio::test]
    async fn inserts_and_fetches_a_document() {
        let storage = storage().await;
        let document = document(Uuid::new_v4());

        storage.insert(&document).await.unwrap();

        let fetched = storage.fetch(document.id).await.unwrap();

        assert_eq!(fetched, Some(document));
    }

    #[tokio::test]
    async fn fetching_an_unknown_id_returns_none() {
        let storage = storage().await;

        let fetched = storage.fetch(Uuid::new_v4()).await.unwrap();

        assert_eq!(fetched, None);
    }
}
