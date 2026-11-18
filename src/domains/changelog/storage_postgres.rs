use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use sqlx::{PgPool, Row};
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

    /// Lists up to `limit` of `user_id`'s entries with an id strictly
    /// greater than `id`, oldest first. `None` lists from the beginning of
    /// that user's changelog.
    async fn list_since(
        &self,
        user_id: Uuid,
        id: Option<Uuid>,
        limit: i64,
    ) -> Result<Vec<ChangelogEntry>>;

    /// Counts `user_id`'s entries with an id strictly greater than `id`:
    /// every one [`Self::list_since`] would page through from the same id.
    /// `None` counts all of that user's entries.
    async fn count_since(&self, user_id: Uuid, id: Option<Uuid>) -> Result<u64>;

    /// The id of the most recently inserted entry recorded by `user_id`, or
    /// `None` if that user has no entries yet. Used by
    /// `DefaultService::record` to fill in a new entry's `previous_id`,
    /// scoped per user so one user's entries never chain off another's.
    async fn latest_id_for_user(&self, user_id: Uuid) -> Result<Option<Uuid>>;

    /// Deletes every entry recorded by `user_id`, returning how many were
    /// deleted. A user's entries only ever chain off each other (see
    /// `previous_id`), so deleting all of them at once never leaves another
    /// user's entry pointing at a deleted one.
    async fn delete_all_for_user(&self, user_id: Uuid) -> Result<u64>;

    /// Counts every entry.
    async fn count(&self) -> Result<u64>;
}

/// A [`ChangelogStorage`] backed by a Postgres database.
pub struct PostgresChangelogStorage {
    pool: PgPool,
}

impl PostgresChangelogStorage {
    /// `pool` is expected to already have the `changelog` table migrated
    /// onto it (see [`crate::tools::postgres::connect`]), and to be shared with the
    /// other storages persisting to the same Postgres database.
    pub fn new(pool: PgPool) -> Self {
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
impl ChangelogStorage for PostgresChangelogStorage {
    async fn insert(&self, entry: &ChangelogEntry) -> Result<()> {
        let mut conn = self.connection().await?;
        sqlx::query(
            "INSERT INTO changelog (id, user_id, encrypted_content, size_byte, previous_id) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(entry.id)
        .bind(entry.user_id)
        .bind(&entry.encrypted_content)
        .bind(entry.size_byte as i64)
        .bind(entry.previous_id)
        .execute(&mut *conn)
        .await
        .map_err(storage_err)?;

        Ok(())
    }

    async fn list_since(
        &self,
        user_id: Uuid,
        id: Option<Uuid>,
        limit: i64,
    ) -> Result<Vec<ChangelogEntry>> {
        let mut conn = self.connection().await?;
        let rows = sqlx::query(
            "SELECT id, user_id, encrypted_content, size_byte, previous_id FROM changelog
             WHERE user_id = $1 AND id > $2 ORDER BY id ASC LIMIT $3",
        )
        .bind(user_id)
        .bind(id.unwrap_or(Uuid::nil()))
        .bind(limit)
        .fetch_all(&mut *conn)
        .await
        .map_err(storage_err)?;

        rows.into_iter()
            .map(|row| {
                let size_byte: i64 = row.try_get("size_byte").map_err(storage_err)?;
                Ok(ChangelogEntry {
                    id: row.try_get("id").map_err(storage_err)?,
                    user_id: row.try_get("user_id").map_err(storage_err)?,
                    encrypted_content: row.try_get("encrypted_content").map_err(storage_err)?,
                    size_byte: size_byte as u64,
                    previous_id: row.try_get("previous_id").map_err(storage_err)?,
                })
            })
            .collect()
    }

    async fn count_since(&self, user_id: Uuid, id: Option<Uuid>) -> Result<u64> {
        let mut conn = self.connection().await?;
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM changelog WHERE user_id = $1 AND id > $2",
        )
        .bind(user_id)
        .bind(id.unwrap_or(Uuid::nil()))
        .fetch_one(&mut *conn)
        .await
        .map_err(|err| {
            ChangelogError::Storage(format!(
                "failed to count the changelog entries of user {user_id} since {id:?}: {err}"
            ))
        })?;

        Ok(count as u64)
    }

    async fn latest_id_for_user(&self, user_id: Uuid) -> Result<Option<Uuid>> {
        let mut conn = self.connection().await?;
        let row =
            sqlx::query("SELECT id FROM changelog WHERE user_id = $1 ORDER BY id DESC LIMIT 1")
                .bind(user_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(storage_err)?;

        row.map(|row| row.try_get("id").map_err(storage_err))
            .transpose()
    }

    async fn delete_all_for_user(&self, user_id: Uuid) -> Result<u64> {
        let mut conn = self.connection().await?;
        // One statement, so the `previous_id` foreign key is only checked
        // once every one of the user's entries is gone.
        let result = sqlx::query("DELETE FROM changelog WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *conn)
            .await
            .map_err(|err| {
                ChangelogError::Storage(format!(
                    "failed to delete the changelog entries of user {user_id}: {err}"
                ))
            })?;

        Ok(result.rows_affected())
    }

    async fn count(&self) -> Result<u64> {
        let mut conn = self.connection().await?;
        let row = sqlx::query("SELECT COUNT(*) AS count FROM changelog")
            .fetch_one(&mut *conn)
            .await
            .map_err(|err| {
                ChangelogError::Storage(format!("failed to count changelog entries: {err}"))
            })?;

        let count: i64 = row.try_get("count").map_err(storage_err)?;
        Ok(count as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::postgres::TestDatabase;

    async fn storage() -> (PostgresChangelogStorage, TestDatabase) {
        let pool = TestDatabase::create().await.unwrap();
        (PostgresChangelogStorage::new(pool.clone()), pool)
    }

    /// Inserts a fixture user row so entries referencing `id` satisfy the
    /// `changelog.user_id` foreign key.
    async fn insert_user(pool: &PgPool, id: Uuid) {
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

        let page = storage.list_since(user_id, None, 10).await.unwrap();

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

        let page = storage
            .list_since(user_id, Some(first.id), 10)
            .await
            .unwrap();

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
    async fn list_since_excludes_the_requested_id_and_earlier_entries() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::new_v4();
        insert_user(&pool, user_id).await;
        let first = entry(Uuid::now_v7(), user_id, b"one");
        storage.insert(&first).await.unwrap();
        let second = entry(Uuid::from_u128(first.id.as_u128() + 1), user_id, b"two");
        storage.insert(&second).await.unwrap();

        let page = storage
            .list_since(user_id, Some(first.id), 10)
            .await
            .unwrap();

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

        let page = storage.list_since(user_id, None, 2).await.unwrap();

        assert_eq!(page.len(), 2);
    }

    #[tokio::test]
    async fn deletes_a_users_chained_entries_and_keeps_everyone_elses() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        let other_user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        insert_user(&pool, other_user_id).await;
        let first = entry(Uuid::now_v7(), user_id, b"one");
        let mut second = entry(Uuid::now_v7(), user_id, b"two");
        second.previous_id = Some(first.id);
        let others = entry(Uuid::now_v7(), other_user_id, b"three");
        for entry in [&first, &second, &others] {
            storage.insert(entry).await.unwrap();
        }
        assert_eq!(storage.count().await.unwrap(), 3);

        let deleted = storage.delete_all_for_user(user_id).await.unwrap();

        assert_eq!(deleted, 2);
        assert_eq!(storage.count().await.unwrap(), 1);
        assert_eq!(
            storage.list_since(other_user_id, None, 10).await.unwrap(),
            vec![others]
        );
    }

    #[tokio::test]
    async fn list_since_ignores_other_users_entries() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::new_v4();
        let other_user_id = Uuid::new_v4();
        insert_user(&pool, user_id).await;
        insert_user(&pool, other_user_id).await;
        let others = entry(Uuid::now_v7(), other_user_id, b"one");
        storage.insert(&others).await.unwrap();
        let own = entry(Uuid::from_u128(others.id.as_u128() + 1), user_id, b"two");
        storage.insert(&own).await.unwrap();

        let page = storage.list_since(user_id, None, 10).await.unwrap();

        assert_eq!(page, vec![own]);
    }

    /// Inserts `user_id`'s three entries, in id order, with another user's
    /// entry between each of them.
    async fn insert_interleaved_entries(
        storage: &PostgresChangelogStorage,
        pool: &PgPool,
        user_id: Uuid,
    ) -> Vec<ChangelogEntry> {
        let other_user_id = Uuid::new_v4();
        insert_user(pool, user_id).await;
        insert_user(pool, other_user_id).await;
        let base = Uuid::now_v7().as_u128();
        let mut own = Vec::new();
        for offset in 0..3 {
            let mine = entry(Uuid::from_u128(base + 2 * offset), user_id, b"mine");
            storage.insert(&mine).await.unwrap();
            own.push(mine);
            let theirs = entry(
                Uuid::from_u128(base + 2 * offset + 1),
                other_user_id,
                b"theirs",
            );
            storage.insert(&theirs).await.unwrap();
        }
        own
    }

    #[tokio::test]
    async fn count_since_counts_only_the_users_entries_after_the_id() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::new_v4();
        let own = insert_interleaved_entries(&storage, &pool, user_id).await;

        let count = storage.count_since(user_id, Some(own[0].id)).await.unwrap();

        assert_eq!(count, 2);
    }

    #[tokio::test]
    async fn count_since_counts_all_the_users_entries_for_none() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::new_v4();
        insert_interleaved_entries(&storage, &pool, user_id).await;

        let count = storage.count_since(user_id, None).await.unwrap();

        assert_eq!(count, 3);
    }

    #[tokio::test]
    async fn count_since_is_zero_after_the_users_latest_entry() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::new_v4();
        let own = insert_interleaved_entries(&storage, &pool, user_id).await;

        let count = storage.count_since(user_id, Some(own[2].id)).await.unwrap();

        assert_eq!(count, 0);
    }

    /// An id no entry has is a cursor like any other: what comes after it.
    /// One newer than every entry counts none.
    #[tokio::test]
    async fn count_since_is_zero_for_an_unknown_id_newer_than_every_entry() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::new_v4();
        let own = insert_interleaved_entries(&storage, &pool, user_id).await;
        let unknown = Uuid::from_u128(own[2].id.as_u128() + 100);

        let count = storage.count_since(user_id, Some(unknown)).await.unwrap();

        assert_eq!(count, 0);
    }

    #[tokio::test]
    async fn count_since_is_zero_for_a_user_with_no_entries() {
        let (storage, _pool) = storage().await;

        let count = storage.count_since(Uuid::new_v4(), None).await.unwrap();

        assert_eq!(count, 0);
    }
}
