use async_trait::async_trait;
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use super::{ChangelogEntry, ChangelogError, EventType, Result};

fn storage_err(err: impl std::fmt::Display) -> ChangelogError {
    ChangelogError::Storage(err.to_string())
}

impl EventType {
    fn as_str(self) -> &'static str {
        match self {
            EventType::Created => "created",
            EventType::Updated => "updated",
            EventType::Deleted => "deleted",
        }
    }

    fn parse(value: &str) -> Result<Self> {
        match value {
            "created" => Ok(EventType::Created),
            "updated" => Ok(EventType::Updated),
            "deleted" => Ok(EventType::Deleted),
            other => Err(storage_err(format!(
                "unknown changelog event type: {other}"
            ))),
        }
    }
}

/// Low-level persistence operations for the changelog, independent of any
/// business logic.
#[async_trait]
pub trait ChangelogStorage: Send + Sync {
    /// Persists a changelog entry and returns its auto-assigned offset.
    async fn insert(
        &self,
        document_id: Uuid,
        event_type: EventType,
        created_at: i64,
    ) -> Result<i64>;

    /// Lists every logged entry for a document, oldest first.
    async fn list_for_document(&self, document_id: Uuid) -> Result<Vec<ChangelogEntry>>;

    /// Lists up to `limit` entries with an offset greater than or equal to
    /// `offset`, oldest first.
    async fn list_since(&self, offset: i64, limit: i64) -> Result<Vec<ChangelogEntry>>;
}

/// A [`ChangelogStorage`] backed by a SQLite database.
pub struct SqliteChangelogStorage {
    pool: SqlitePool,
}

impl SqliteChangelogStorage {
    /// Creates the `changelog` table if it doesn't already exist on `pool`.
    ///
    /// `pool` is expected to be shared with the other storages persisting to
    /// the same SQLite database (see [`crate::db::connect`]).
    pub async fn new(pool: SqlitePool) -> Result<Self> {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS changelog (
                offset INTEGER PRIMARY KEY AUTOINCREMENT,
                document_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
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
impl ChangelogStorage for SqliteChangelogStorage {
    async fn insert(
        &self,
        document_id: Uuid,
        event_type: EventType,
        created_at: i64,
    ) -> Result<i64> {
        let result = sqlx::query(
            "INSERT INTO changelog (document_id, event_type, created_at)
             VALUES (?, ?, ?)",
        )
        .bind(document_id.to_string())
        .bind(event_type.as_str())
        .bind(created_at)
        .execute(&self.pool)
        .await
        .map_err(storage_err)?;

        Ok(result.last_insert_rowid())
    }

    async fn list_for_document(&self, document_id: Uuid) -> Result<Vec<ChangelogEntry>> {
        let rows = sqlx::query(
            "SELECT offset, document_id, event_type, created_at FROM changelog
             WHERE document_id = ? ORDER BY created_at ASC",
        )
        .bind(document_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(storage_err)?;

        rows.into_iter().map(entry_from_row).collect()
    }

    async fn list_since(&self, offset: i64, limit: i64) -> Result<Vec<ChangelogEntry>> {
        let rows = sqlx::query(
            "SELECT offset, document_id, event_type, created_at FROM changelog
             WHERE offset >= ? ORDER BY offset ASC LIMIT ?",
        )
        .bind(offset)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(storage_err)?;

        rows.into_iter().map(entry_from_row).collect()
    }
}

fn entry_from_row(row: sqlx::sqlite::SqliteRow) -> Result<ChangelogEntry> {
    let document_id: String = row.try_get("document_id").map_err(storage_err)?;
    let event_type: String = row.try_get("event_type").map_err(storage_err)?;
    Ok(ChangelogEntry {
        offset: row.try_get("offset").map_err(storage_err)?,
        document_id: Uuid::parse_str(&document_id).map_err(storage_err)?,
        event_type: EventType::parse(&event_type)?,
        created_at: row.try_get("created_at").map_err(storage_err)?,
    })
}
