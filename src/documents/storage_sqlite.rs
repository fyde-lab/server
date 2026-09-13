use async_trait::async_trait;
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use super::{Document, DocumentMeta, DocumentsError, Result};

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

    /// Lists the metadata of every stored document, without file content.
    async fn list(&self) -> Result<Vec<DocumentMeta>>;
}

/// A [`DocumentsStorage`] backed by a SQLite database.
pub struct SqliteDocumentsStorage {
    pool: SqlitePool,
}

impl SqliteDocumentsStorage {
    /// `pool` is expected to already have the `documents` table migrated
    /// onto it (see [`crate::db::connect`]), and to be shared with the
    /// other storages persisting to the same SQLite database.
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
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
            id: Uuid::parse_str(&id).map_err(storage_err)?,
            content: row.try_get("content").map_err(storage_err)?,
            dek: row.try_get("dek").map_err(storage_err)?,
            metadatas: row.try_get("metadatas").map_err(storage_err)?,
        }))
    }

    async fn list(&self) -> Result<Vec<DocumentMeta>> {
        let rows = sqlx::query("SELECT id, dek, metadatas FROM documents")
            .fetch_all(&self.pool)
            .await
            .map_err(storage_err)?;

        rows.into_iter()
            .map(|row| {
                let id: String = row.try_get("id").map_err(storage_err)?;
                Ok(DocumentMeta {
                    id: Uuid::parse_str(&id).map_err(storage_err)?,
                    dek: row.try_get("dek").map_err(storage_err)?,
                    metadatas: row.try_get("metadatas").map_err(storage_err)?,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn storage() -> SqliteDocumentsStorage {
        let pool = crate::db::connect("sqlite::memory:").await.unwrap();
        SqliteDocumentsStorage::new(pool)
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

    #[tokio::test]
    async fn lists_document_metadata_without_content() {
        let storage = storage().await;

        let a = Document {
            id: Uuid::new_v4(),
            content: b"a".to_vec(),
            dek: b"dek-a".to_vec(),
            metadatas: b"metadatas-a".to_vec(),
        };
        let b = Document {
            id: Uuid::new_v4(),
            content: b"b".to_vec(),
            dek: b"dek-b".to_vec(),
            metadatas: b"metadatas-b".to_vec(),
        };
        storage.insert(&a).await.unwrap();
        storage.insert(&b).await.unwrap();

        let mut listed = storage.list().await.unwrap();
        listed.sort_by_key(|doc| doc.id);

        let mut expected = vec![
            DocumentMeta {
                id: a.id,
                dek: a.dek,
                metadatas: a.metadatas,
            },
            DocumentMeta {
                id: b.id,
                dek: b.dek,
                metadatas: b.metadatas,
            },
        ];
        expected.sort_by_key(|doc| doc.id);

        assert_eq!(listed, expected);
    }

    #[tokio::test]
    async fn listing_with_no_documents_returns_an_empty_vec() {
        let storage = storage().await;

        let listed = storage.list().await.unwrap();

        assert_eq!(listed, Vec::new());
    }
}
