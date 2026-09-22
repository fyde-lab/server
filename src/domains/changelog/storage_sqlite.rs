use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use sqlx::{Row, SqlitePool};

use super::{ChangelogEntry, ChangelogError, Result};

fn storage_err(err: impl std::fmt::Display) -> ChangelogError {
    ChangelogError::Storage(err.to_string())
}

/// Low-level persistence operations for the changelog, independent of any
/// business logic. Entries are opaque blobs; this layer never inspects
/// `encrypted_content`.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait ChangelogStorage: Send + Sync {
    /// Persists an entry and returns its auto-assigned offset.
    async fn insert(&self, encrypted_content: Vec<u8>) -> Result<i64>;

    /// Lists up to `limit` entries with an offset greater than or equal to
    /// `offset`, oldest first.
    async fn list_since(&self, offset: i64, limit: i64) -> Result<Vec<ChangelogEntry>>;
}

/// A [`ChangelogStorage`] backed by a SQLite database.
pub struct SqliteChangelogStorage {
    pool: SqlitePool,
}

impl SqliteChangelogStorage {
    /// `pool` is expected to already have the `changelog` table migrated
    /// onto it (see [`crate::db::connect`]), and to be shared with the
    /// other storages persisting to the same SQLite database.
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl ChangelogStorage for SqliteChangelogStorage {
    async fn insert(&self, encrypted_content: Vec<u8>) -> Result<i64> {
        let result = sqlx::query("INSERT INTO changelog (encrypted_content) VALUES (?)")
            .bind(encrypted_content)
            .execute(&self.pool)
            .await
            .map_err(storage_err)?;

        Ok(result.last_insert_rowid())
    }

    async fn list_since(&self, offset: i64, limit: i64) -> Result<Vec<ChangelogEntry>> {
        let rows = sqlx::query(
            "SELECT offset, encrypted_content FROM changelog
             WHERE offset >= ? ORDER BY offset ASC LIMIT ?",
        )
        .bind(offset)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(storage_err)?;

        rows.into_iter()
            .map(|row| {
                Ok(ChangelogEntry {
                    offset: row.try_get("offset").map_err(storage_err)?,
                    encrypted_content: row.try_get("encrypted_content").map_err(storage_err)?,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn storage() -> SqliteChangelogStorage {
        let pool = crate::db::connect("sqlite::memory:").await.unwrap();
        SqliteChangelogStorage::new(pool)
    }

    #[tokio::test]
    async fn inserts_and_lists_entries() {
        let storage = storage().await;

        let offset = storage.insert(b"hello".to_vec()).await.unwrap();

        let page = storage.list_since(0, 10).await.unwrap();

        assert_eq!(
            page,
            vec![ChangelogEntry {
                offset,
                encrypted_content: b"hello".to_vec(),
            }]
        );
    }

    #[tokio::test]
    async fn list_since_excludes_entries_before_the_requested_offset() {
        let storage = storage().await;

        let first_offset = storage.insert(b"one".to_vec()).await.unwrap();
        storage.insert(b"two".to_vec()).await.unwrap();

        let page = storage.list_since(first_offset + 1, 10).await.unwrap();

        assert_eq!(page.len(), 1);
        assert_eq!(page[0].encrypted_content, b"two");
    }

    #[tokio::test]
    async fn list_since_honors_the_limit() {
        let storage = storage().await;

        storage.insert(b"one".to_vec()).await.unwrap();
        storage.insert(b"two".to_vec()).await.unwrap();
        storage.insert(b"three".to_vec()).await.unwrap();

        let page = storage.list_since(0, 2).await.unwrap();

        assert_eq!(page.len(), 2);
    }
}
