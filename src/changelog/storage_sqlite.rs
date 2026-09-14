use std::sync::Arc;

use async_trait::async_trait;
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::tools::uuid::UuidProvider;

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
    uuid_provider: Arc<dyn UuidProvider>,
}

impl SqliteChangelogStorage {
    /// `pool` is expected to already have the `changelog` table migrated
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

        rows.into_iter()
            .map(|row| self.entry_from_row(row))
            .collect()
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

        rows.into_iter()
            .map(|row| self.entry_from_row(row))
            .collect()
    }
}

impl SqliteChangelogStorage {
    fn entry_from_row(&self, row: sqlx::sqlite::SqliteRow) -> Result<ChangelogEntry> {
        let document_id: String = row.try_get("document_id").map_err(storage_err)?;
        let event_type: String = row.try_get("event_type").map_err(storage_err)?;
        Ok(ChangelogEntry {
            offset: row.try_get("offset").map_err(storage_err)?,
            document_id: self
                .uuid_provider
                .parse(&document_id)
                .map_err(storage_err)?,
            event_type: EventType::parse(&event_type)?,
            created_at: row.try_get("created_at").map_err(storage_err)?,
        })
    }
}
