use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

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
    /// Persists a fully-formed entry. Its id is assigned before this is
    /// called — see [`ChangelogEntry::id`] for why it must be a UUIDv7.
    async fn insert(&self, entry: &ChangelogEntry) -> Result<()>;

    /// Lists up to `limit` entries with an id greater than or equal to
    /// `id`, oldest first. `None` lists from the beginning of the
    /// changelog.
    async fn list_since(&self, id: Option<Uuid>, limit: i64) -> Result<Vec<ChangelogEntry>>;
}

/// A [`ChangelogStorage`] backed by a SQLite database.
pub struct SqliteChangelogStorage {
    pool: SqlitePool,
}

impl SqliteChangelogStorage {
    /// `pool` is expected to already have the `changelog` table migrated
    /// onto it (see [`crate::tools::sqlite::connect`]), and to be shared with the
    /// other storages persisting to the same SQLite database.
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl ChangelogStorage for SqliteChangelogStorage {
    async fn insert(&self, entry: &ChangelogEntry) -> Result<()> {
        sqlx::query(
            "INSERT INTO changelog (id, user_id, encrypted_content, size_byte) VALUES (?, ?, ?, ?)",
        )
        .bind(entry.id.to_string())
        .bind(entry.user_id.to_string())
        .bind(&entry.encrypted_content)
        .bind(entry.size_byte as i64)
        .execute(&self.pool)
        .await
        .map_err(storage_err)?;

        Ok(())
    }

    async fn list_since(&self, id: Option<Uuid>, limit: i64) -> Result<Vec<ChangelogEntry>> {
        let rows = sqlx::query(
            "SELECT id, user_id, encrypted_content, size_byte FROM changelog
             WHERE id >= ? ORDER BY id ASC LIMIT ?",
        )
        .bind(id.unwrap_or(Uuid::nil()).to_string())
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(storage_err)?;

        rows.into_iter()
            .map(|row| {
                let id: String = row.try_get("id").map_err(storage_err)?;
                let user_id: String = row.try_get("user_id").map_err(storage_err)?;
                let size_byte: i64 = row.try_get("size_byte").map_err(storage_err)?;
                Ok(ChangelogEntry {
                    id: Uuid::parse_str(&id).map_err(storage_err)?,
                    user_id: Uuid::parse_str(&user_id).map_err(storage_err)?,
                    encrypted_content: row.try_get("encrypted_content").map_err(storage_err)?,
                    size_byte: size_byte as u64,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn storage() -> SqliteChangelogStorage {
        let pool = crate::tools::sqlite::connect("sqlite::memory:")
            .await
            .unwrap();
        SqliteChangelogStorage::new(pool)
    }

    fn entry(id: Uuid, encrypted_content: &[u8]) -> ChangelogEntry {
        ChangelogEntry {
            id,
            user_id: Uuid::new_v4(),
            size_byte: encrypted_content.len() as u64,
            encrypted_content: encrypted_content.to_vec(),
        }
    }

    #[tokio::test]
    async fn inserts_and_lists_entries() {
        let storage = storage().await;
        let inserted = entry(Uuid::now_v7(), b"hello");

        storage.insert(&inserted).await.unwrap();

        let page = storage.list_since(None, 10).await.unwrap();

        assert_eq!(page, vec![inserted]);
    }

    #[tokio::test]
    async fn list_since_excludes_entries_before_the_requested_id() {
        let storage = storage().await;
        let first = entry(Uuid::now_v7(), b"one");
        storage.insert(&first).await.unwrap();
        let second = entry(Uuid::from_u128(first.id.as_u128() + 1), b"two");
        storage.insert(&second).await.unwrap();

        let page = storage.list_since(Some(second.id), 10).await.unwrap();

        assert_eq!(page, vec![second]);
    }

    #[tokio::test]
    async fn list_since_honors_the_limit() {
        let storage = storage().await;
        let base = Uuid::now_v7().as_u128();
        for (offset, content) in [(0, "one"), (1, "two"), (2, "three")] {
            storage
                .insert(&entry(Uuid::from_u128(base + offset), content.as_bytes()))
                .await
                .unwrap();
        }

        let page = storage
            .list_since(Some(Uuid::from_u128(base)), 2)
            .await
            .unwrap();

        assert_eq!(page.len(), 2);
    }
}
