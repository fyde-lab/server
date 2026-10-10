use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::tools::transactor::{self, Connection};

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

    /// The id of the most recently inserted entry recorded by `user_id`, or
    /// `None` if that user has no entries yet. Used by
    /// `DefaultService::record` to fill in a new entry's `previous_id`,
    /// scoped per user so one user's entries never chain off another's.
    async fn latest_id_for_user(&self, user_id: Uuid) -> Result<Option<Uuid>>;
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

    /// The connection every query in this storage runs on — see
    /// [`transactor::acquire`] for why it isn't `self.pool` directly.
    async fn connection(&self) -> Result<Connection> {
        transactor::acquire(&self.pool).await.map_err(|err| {
            ChangelogError::Storage(format!("failed to acquire a database connection: {err}"))
        })
    }
}

#[async_trait]
impl ChangelogStorage for SqliteChangelogStorage {
    async fn insert(&self, entry: &ChangelogEntry) -> Result<()> {
        let mut conn = self.connection().await?;
        sqlx::query(
            "INSERT INTO changelog (id, user_id, encrypted_content, size_byte, previous_id) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(entry.id.to_string())
        .bind(entry.user_id.to_string())
        .bind(&entry.encrypted_content)
        .bind(entry.size_byte as i64)
        .bind(entry.previous_id.map(|id| id.to_string()))
        .execute(&mut *conn)
        .await
        .map_err(storage_err)?;

        Ok(())
    }

    async fn list_since(&self, id: Option<Uuid>, limit: i64) -> Result<Vec<ChangelogEntry>> {
        let mut conn = self.connection().await?;
        let rows = sqlx::query(
            "SELECT id, user_id, encrypted_content, size_byte, previous_id FROM changelog
             WHERE id >= ? ORDER BY id ASC LIMIT ?",
        )
        .bind(id.unwrap_or(Uuid::nil()).to_string())
        .bind(limit)
        .fetch_all(&mut *conn)
        .await
        .map_err(storage_err)?;

        rows.into_iter()
            .map(|row| {
                let id: String = row.try_get("id").map_err(storage_err)?;
                let user_id: String = row.try_get("user_id").map_err(storage_err)?;
                let size_byte: i64 = row.try_get("size_byte").map_err(storage_err)?;
                let previous_id: Option<String> =
                    row.try_get("previous_id").map_err(storage_err)?;
                Ok(ChangelogEntry {
                    id: Uuid::parse_str(&id).map_err(storage_err)?,
                    user_id: Uuid::parse_str(&user_id).map_err(storage_err)?,
                    encrypted_content: row.try_get("encrypted_content").map_err(storage_err)?,
                    size_byte: size_byte as u64,
                    previous_id: previous_id
                        .map(|id| Uuid::parse_str(&id).map_err(storage_err))
                        .transpose()?,
                })
            })
            .collect()
    }

    async fn latest_id_for_user(&self, user_id: Uuid) -> Result<Option<Uuid>> {
        let mut conn = self.connection().await?;
        let row =
            sqlx::query("SELECT id FROM changelog WHERE user_id = ? ORDER BY id DESC LIMIT 1")
                .bind(user_id.to_string())
                .fetch_optional(&mut *conn)
                .await
                .map_err(storage_err)?;

        row.map(|row| {
            let id: String = row.try_get("id").map_err(storage_err)?;
            Uuid::parse_str(&id).map_err(storage_err)
        })
        .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn storage() -> (SqliteChangelogStorage, SqlitePool) {
        let pool = crate::tools::sqlite::connect("sqlite::memory:")
            .await
            .unwrap();
        (SqliteChangelogStorage::new(pool.clone()), pool)
    }

    /// Inserts a fixture user row so entries referencing `id` satisfy the
    /// `changelog.user_id` foreign key.
    async fn insert_user(pool: &SqlitePool, id: Uuid) {
        crate::testing::insert_fixture_user(pool, id).await;
    }

    fn entry(id: Uuid, user_id: Uuid, encrypted_content: &[u8]) -> ChangelogEntry {
        ChangelogEntry {
            id,
            user_id,
            size_byte: encrypted_content.len() as u64,
            encrypted_content: encrypted_content.to_vec(),
            previous_id: None,
        }
    }

    #[tokio::test]
    async fn inserts_and_lists_entries() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::new_v4();
        insert_user(&pool, user_id).await;
        let inserted = entry(Uuid::now_v7(), user_id, b"hello");

        storage.insert(&inserted).await.unwrap();

        let page = storage.list_since(None, 10).await.unwrap();

        assert_eq!(page, vec![inserted]);
    }

    #[tokio::test]
    async fn inserts_and_lists_an_entry_with_a_previous_id() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::new_v4();
        insert_user(&pool, user_id).await;
        let first = entry(Uuid::now_v7(), user_id, b"one");
        storage.insert(&first).await.unwrap();
        let mut second = entry(Uuid::from_u128(first.id.as_u128() + 1), user_id, b"two");
        second.previous_id = Some(first.id);
        storage.insert(&second).await.unwrap();

        let page = storage.list_since(Some(second.id), 10).await.unwrap();

        assert_eq!(page, vec![second]);
    }

    #[tokio::test]
    async fn latest_id_for_user_is_none_when_that_user_has_no_entries() {
        let (storage, _pool) = storage().await;

        assert_eq!(
            storage.latest_id_for_user(Uuid::new_v4()).await.unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn latest_id_for_user_is_that_users_most_recently_inserted_entry() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::new_v4();
        insert_user(&pool, user_id).await;
        let first = entry(Uuid::now_v7(), user_id, b"one");
        storage.insert(&first).await.unwrap();
        let second = entry(Uuid::from_u128(first.id.as_u128() + 1), user_id, b"two");
        storage.insert(&second).await.unwrap();

        assert_eq!(
            storage.latest_id_for_user(user_id).await.unwrap(),
            Some(second.id)
        );
    }

    #[tokio::test]
    async fn latest_id_for_user_ignores_other_users_entries() {
        let (storage, pool) = storage().await;
        let other_user_id = Uuid::new_v4();
        let this_user_id = Uuid::new_v4();
        insert_user(&pool, other_user_id).await;
        insert_user(&pool, this_user_id).await;
        let other_user = entry(Uuid::now_v7(), other_user_id, b"one");
        storage.insert(&other_user).await.unwrap();
        let this_user = entry(
            Uuid::from_u128(other_user.id.as_u128() + 1),
            this_user_id,
            b"two",
        );
        storage.insert(&this_user).await.unwrap();

        assert_eq!(
            storage.latest_id_for_user(this_user_id).await.unwrap(),
            Some(this_user.id)
        );
    }

    #[tokio::test]
    async fn list_since_excludes_entries_before_the_requested_id() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::new_v4();
        insert_user(&pool, user_id).await;
        let first = entry(Uuid::now_v7(), user_id, b"one");
        storage.insert(&first).await.unwrap();
        let second = entry(Uuid::from_u128(first.id.as_u128() + 1), user_id, b"two");
        storage.insert(&second).await.unwrap();

        let page = storage.list_since(Some(second.id), 10).await.unwrap();

        assert_eq!(page, vec![second]);
    }

    #[tokio::test]
    async fn list_since_honors_the_limit() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::new_v4();
        insert_user(&pool, user_id).await;
        let base = Uuid::now_v7().as_u128();
        for (offset, content) in [(0, "one"), (1, "two"), (2, "three")] {
            storage
                .insert(&entry(
                    Uuid::from_u128(base + offset),
                    user_id,
                    content.as_bytes(),
                ))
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
