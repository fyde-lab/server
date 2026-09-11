use std::{
    str::FromStr,
    time::{SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use sqlx::{
    Row, SqlitePool,
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
};
use uuid::Uuid;

use super::{Document, DocumentMeta, DocumentsError, DocumentsService, NewDocument, Result};

fn storage_err(err: impl std::fmt::Display) -> DocumentsError {
    DocumentsError::Storage(err.to_string())
}

/// A [`DocumentsService`] backed by a SQLite database.
pub struct SqliteDocumentsService {
    pool: SqlitePool,
}

impl SqliteDocumentsService {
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
                content_type TEXT NOT NULL,
                content BLOB NOT NULL,
                checksum TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )",
        )
        .execute(&pool)
        .await
        .map_err(storage_err)?;

        Ok(Self { pool })
    }
}

#[async_trait]
impl DocumentsService for SqliteDocumentsService {
    async fn save(&self, document: NewDocument) -> Result<Document> {
        let id = Uuid::new_v4();
        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock is before the unix epoch")
            .as_secs() as i64;

        sqlx::query(
            "INSERT INTO documents (id, name, content_type, content, checksum, created_at)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(id.to_string())
        .bind(&document.name)
        .bind(&document.content_type)
        .bind(&document.content)
        .bind(&document.checksum)
        .bind(created_at)
        .execute(&self.pool)
        .await
        .map_err(storage_err)?;

        Ok(Document {
            id,
            name: document.name,
            content_type: document.content_type,
            content: document.content,
            checksum: document.checksum,
            created_at,
        })
    }

    async fn fetch(&self, id: Uuid) -> Result<Option<Document>> {
        let row = sqlx::query(
            "SELECT id, name, content_type, content, checksum, created_at FROM documents WHERE id = ?",
        )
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
            content_type: row.try_get("content_type").map_err(storage_err)?,
            content: row.try_get("content").map_err(storage_err)?,
            checksum: row.try_get("checksum").map_err(storage_err)?,
            created_at: row.try_get("created_at").map_err(storage_err)?,
        }))
    }

    async fn list(&self) -> Result<Vec<DocumentMeta>> {
        let rows = sqlx::query(
            "SELECT id, name, content_type, checksum, created_at FROM documents ORDER BY created_at DESC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(storage_err)?;

        rows.into_iter()
            .map(|row| {
                let id: String = row.try_get("id").map_err(storage_err)?;
                Ok(DocumentMeta {
                    id: Uuid::parse_str(&id).map_err(storage_err)?,
                    name: row.try_get("name").map_err(storage_err)?,
                    content_type: row.try_get("content_type").map_err(storage_err)?,
                    checksum: row.try_get("checksum").map_err(storage_err)?,
                    created_at: row.try_get("created_at").map_err(storage_err)?,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn saves_and_fetches_a_document() {
        let service = SqliteDocumentsService::connect("sqlite::memory:")
            .await
            .unwrap();

        let saved = service
            .save(NewDocument {
                name: "hello.txt".to_string(),
                content_type: "text/plain".to_string(),
                content: b"hello world".to_vec(),
                checksum: "checksum".to_string(),
            })
            .await
            .unwrap();

        let fetched = service.fetch(saved.id).await.unwrap();

        assert_eq!(fetched, Some(saved));
    }

    #[tokio::test]
    async fn fetching_an_unknown_id_returns_none() {
        let service = SqliteDocumentsService::connect("sqlite::memory:")
            .await
            .unwrap();

        let fetched = service.fetch(Uuid::new_v4()).await.unwrap();

        assert_eq!(fetched, None);
    }

    #[tokio::test]
    async fn lists_document_metadata_without_content() {
        let service = SqliteDocumentsService::connect("sqlite::memory:")
            .await
            .unwrap();

        let a = service
            .save(NewDocument {
                name: "a.txt".to_string(),
                content_type: "text/plain".to_string(),
                content: b"a".to_vec(),
                checksum: "checksum-a".to_string(),
            })
            .await
            .unwrap();
        let b = service
            .save(NewDocument {
                name: "b.txt".to_string(),
                content_type: "text/plain".to_string(),
                content: b"b".to_vec(),
                checksum: "checksum-b".to_string(),
            })
            .await
            .unwrap();

        let mut listed = service.list().await.unwrap();
        listed.sort_by_key(|doc| doc.id);

        let mut expected = vec![
            DocumentMeta {
                id: a.id,
                name: a.name,
                content_type: a.content_type,
                checksum: a.checksum,
                created_at: a.created_at,
            },
            DocumentMeta {
                id: b.id,
                name: b.name,
                content_type: b.content_type,
                checksum: b.checksum,
                created_at: b.created_at,
            },
        ];
        expected.sort_by_key(|doc| doc.id);

        assert_eq!(listed, expected);
    }
}
