use std::str::FromStr;

use async_trait::async_trait;
use sqlx::{
    Row, SqlitePool,
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
};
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
    /// Connects to the SQLite database at `url`, creating the database file
    /// and the `documents` table if they don't already exist.
    ///
    /// `url` accepts any `sqlx` SQLite connection string, e.g.
    /// `sqlite://fyde.db` or `sqlite::memory:`.
    pub async fn connect(url: &str) -> Result<Self> {
        let options = SqliteConnectOptions::from_str(url)
            .map_err(storage_err)?
            .create_if_missing(true);

        // SQLite only supports a single writer at a time, so a single pooled
        // connection avoids lock-contention errors under concurrent writes.
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .map_err(storage_err)?;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS documents (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                content BLOB NOT NULL,
                dek BLOB NOT NULL,
                metadatas BLOB NOT NULL
            )",
        )
        .execute(&pool)
        .await
        .map_err(storage_err)?;

        Ok(Self { pool })
    }
}

#[async_trait]
impl DocumentsStorage for SqliteDocumentsStorage {
    async fn insert(&self, document: &Document) -> Result<()> {
        sqlx::query(
            "INSERT INTO documents (id, name, content, dek, metadatas)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(document.id.to_string())
        .bind(&document.name)
        .bind(&document.content)
        .bind(&document.dek)
        .bind(&document.metadatas)
        .execute(&self.pool)
        .await
        .map_err(storage_err)?;

        Ok(())
    }

    async fn fetch(&self, id: Uuid) -> Result<Option<Document>> {
        let row =
            sqlx::query("SELECT id, name, content, dek, metadatas FROM documents WHERE id = ?")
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
            name: row.try_get("name").map_err(storage_err)?,
            content: row.try_get("content").map_err(storage_err)?,
            dek: row.try_get("dek").map_err(storage_err)?,
            metadatas: row.try_get("metadatas").map_err(storage_err)?,
        }))
    }

    async fn list(&self) -> Result<Vec<DocumentMeta>> {
        let rows = sqlx::query("SELECT id, name, dek, metadatas FROM documents")
            .fetch_all(&self.pool)
            .await
            .map_err(storage_err)?;

        rows.into_iter()
            .map(|row| {
                let id: String = row.try_get("id").map_err(storage_err)?;
                Ok(DocumentMeta {
                    id: Uuid::parse_str(&id).map_err(storage_err)?,
                    name: row.try_get("name").map_err(storage_err)?,
                    dek: row.try_get("dek").map_err(storage_err)?,
                    metadatas: row.try_get("metadatas").map_err(storage_err)?,
                })
            })
            .collect()
    }
}
