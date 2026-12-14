use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use sqlx::PgPool;
use uuid::Uuid;

use crate::tools::transactor::{self, Connection};

use super::{Result, ScriptsCursor, ScriptsError};

/// Converts a [`SystemTime`] to the Unix-seconds representation stored in
/// the `enabled_at` column.
fn to_unix_secs(time: SystemTime) -> Result<i64> {
    let secs = time
        .duration_since(UNIX_EPOCH)
        .map_err(|err| ScriptsError::Storage(format!("time before the Unix epoch: {err}")))?
        .as_secs();
    i64::try_from(secs).map_err(|err| ScriptsError::Storage(format!("time out of range: {err}")))
}

/// Converts an `enabled_at` column value back into a [`SystemTime`].
fn from_unix_secs(secs: i64) -> SystemTime {
    UNIX_EPOCH + std::time::Duration::from_secs(u64::try_from(secs).unwrap_or_default())
}

/// Low-level persistence of which scripts each user enabled
/// (`user_scripts`). The scripts themselves live in the store
/// (`tools::store`), so a `script_id` here references nothing in this
/// database.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait ScriptsStorage: Send + Sync {
    /// Records that `user_id` has enabled `script_id` as of `enabled_at`.
    /// Idempotent: enabling an already-enabled script leaves the existing
    /// row untouched.
    async fn enable(&self, user_id: Uuid, script_id: Uuid, enabled_at: SystemTime) -> Result<()>;

    /// Whether `user_id` currently has `script_id` enabled.
    async fn is_enabled(&self, user_id: Uuid, script_id: Uuid) -> Result<bool>;

    /// Counts the scripts `user_id` currently has enabled.
    async fn count_enabled_for_user(&self, user_id: Uuid) -> Result<u64>;

    /// Counts the users who currently have `script_id` enabled.
    async fn count_enabled_by(&self, script_id: Uuid) -> Result<u64>;

    /// Removes the record of `user_id` having enabled `script_id`, if any.
    async fn disable(&self, user_id: Uuid, script_id: Uuid) -> Result<()>;

    /// Lists up to `limit` of the scripts currently enabled for `user_id`,
    /// most recently enabled first, starting right after `after` (from the
    /// first one if `None`), each as the cursor resuming right after it
    /// (which names the script).
    async fn list_enabled(
        &self,
        user_id: Uuid,
        after: Option<ScriptsCursor>,
        limit: u32,
    ) -> Result<Vec<ScriptsCursor>>;

    /// Disables every script `user_id` has enabled, returning how many.
    async fn delete_all_for_user(&self, user_id: Uuid) -> Result<u64>;
}

/// A [`ScriptsStorage`] backed by a Postgres database.
pub struct PostgresScriptsStorage {
    pool: PgPool,
}

impl PostgresScriptsStorage {
    /// `pool` is expected to already have the `user_scripts` table migrated
    /// onto it (see [`crate::tools::postgres::connect`]), and to be shared
    /// with the other storages persisting to the same Postgres database.
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The connection every query in this storage runs on — see
    /// [`transactor::acquire`] for why it isn't `self.pool` directly.
    async fn connection(&self) -> Result<Connection> {
        transactor::acquire(&self.pool).await.map_err(|err| {
            ScriptsError::Storage(format!("failed to acquire a database connection: {err}"))
        })
    }
}

#[async_trait]
impl ScriptsStorage for PostgresScriptsStorage {
    async fn enable(&self, user_id: Uuid, script_id: Uuid, enabled_at: SystemTime) -> Result<()> {
        let mut conn = self.connection().await?;
        sqlx::query(
            "INSERT INTO user_scripts (user_id, script_id, enabled_at) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
        )
        .bind(user_id)
        .bind(script_id)
        .bind(to_unix_secs(enabled_at)?)
        .execute(&mut *conn)
        .await
        .map_err(|err| {
            ScriptsError::Storage(format!(
                "failed to enable script {script_id} for user {user_id}: {err}"
            ))
        })?;

        Ok(())
    }

    async fn is_enabled(&self, user_id: Uuid, script_id: Uuid) -> Result<bool> {
        let mut conn = self.connection().await?;
        let row = sqlx::query("SELECT 1 FROM user_scripts WHERE user_id = $1 AND script_id = $2")
            .bind(user_id)
            .bind(script_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|err| {
                ScriptsError::Storage(format!(
                    "failed to check whether user {user_id} enabled script {script_id}: {err}"
                ))
            })?;

        Ok(row.is_some())
    }

    async fn count_enabled_for_user(&self, user_id: Uuid) -> Result<u64> {
        let mut conn = self.connection().await?;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_scripts WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&mut *conn)
            .await
            .map_err(|err| {
                ScriptsError::Storage(format!(
                    "failed to count the scripts user {user_id} enabled: {err}"
                ))
            })?;

        Ok(count.unsigned_abs())
    }

    async fn count_enabled_by(&self, script_id: Uuid) -> Result<u64> {
        let mut conn = self.connection().await?;
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM user_scripts WHERE script_id = $1")
                .bind(script_id)
                .fetch_one(&mut *conn)
                .await
                .map_err(|err| {
                    ScriptsError::Storage(format!(
                        "failed to count the users who enabled script {script_id}: {err}"
                    ))
                })?;

        Ok(count.unsigned_abs())
    }

    async fn disable(&self, user_id: Uuid, script_id: Uuid) -> Result<()> {
        let mut conn = self.connection().await?;
        sqlx::query("DELETE FROM user_scripts WHERE user_id = $1 AND script_id = $2")
            .bind(user_id)
            .bind(script_id)
            .execute(&mut *conn)
            .await
            .map_err(|err| {
                ScriptsError::Storage(format!(
                    "failed to disable script {script_id} for user {user_id}: {err}"
                ))
            })?;

        Ok(())
    }

    async fn list_enabled(
        &self,
        user_id: Uuid,
        after: Option<ScriptsCursor>,
        limit: u32,
    ) -> Result<Vec<ScriptsCursor>> {
        let mut conn = self.connection().await?;
        let (after_secs, after_id) = match after {
            Some(cursor) => (Some(to_unix_secs(cursor.sorted_at)?), Some(cursor.id)),
            None => (None, None),
        };
        // `script_id` breaks ties between scripts enabled within the same
        // second, so pages never overlap.
        let rows: Vec<(Uuid, i64)> = sqlx::query_as(
            "SELECT script_id, enabled_at FROM user_scripts \
             WHERE user_id = $1 \
             AND ($2::BIGINT IS NULL OR (enabled_at, script_id) < ($2::BIGINT, $3::UUID)) \
             ORDER BY enabled_at DESC, script_id DESC \
             LIMIT $4",
        )
        .bind(user_id)
        .bind(after_secs)
        .bind(after_id)
        .bind(i64::from(limit))
        .fetch_all(&mut *conn)
        .await
        .map_err(|err| {
            ScriptsError::Storage(format!(
                "failed to list the scripts enabled for user {user_id}: {err}"
            ))
        })?;

        Ok(rows
            .into_iter()
            .map(|(id, enabled_at)| ScriptsCursor {
                sorted_at: from_unix_secs(enabled_at),
                id,
            })
            .collect())
    }

    async fn delete_all_for_user(&self, user_id: Uuid) -> Result<u64> {
        let mut conn = self.connection().await?;
        let result = sqlx::query("DELETE FROM user_scripts WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *conn)
            .await
            .map_err(|err| {
                ScriptsError::Storage(format!(
                    "failed to disable the scripts of user {user_id}: {err}"
                ))
            })?;

        Ok(result.rows_affected())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::postgres::TestDatabase;

    async fn storage() -> (PostgresScriptsStorage, TestDatabase) {
        let pool = TestDatabase::create().await.unwrap();
        let storage = PostgresScriptsStorage::new(pool.clone());
        (storage, pool)
    }

    /// Inserts a fixture user row so
    /// `user_scripts` rows referencing `id` satisfy their foreign key.
    async fn insert_user(pool: &PgPool, id: Uuid) {
        crate::testing::insert_fixture_user(pool, id).await;
    }

    async fn is_enabled(pool: &PgPool, user_id: Uuid, script_id: Uuid) -> bool {
        sqlx::query("SELECT 1 FROM user_scripts WHERE user_id = $1 AND script_id = $2")
            .bind(user_id)
            .bind(script_id)
            .fetch_optional(pool)
            .await
            .unwrap()
            .is_some()
    }

    fn cursor(id: Uuid, enabled_at: i64) -> ScriptsCursor {
        ScriptsCursor {
            sorted_at: from_unix_secs(enabled_at),
            id,
        }
    }

    #[tokio::test]
    async fn enables_a_script_the_database_knows_nothing_about() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        // Scripts live in the store: no `scripts` row backs this id.
        let script_id = Uuid::now_v7();

        storage
            .enable(user_id, script_id, from_unix_secs(1_700_000_000))
            .await
            .unwrap();

        assert!(is_enabled(&pool, user_id, script_id).await);
    }

    #[tokio::test]
    async fn enabling_an_already_enabled_script_keeps_when_it_was_enabled() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        let script_id = Uuid::now_v7();
        storage
            .enable(user_id, script_id, from_unix_secs(1_700_000_000))
            .await
            .unwrap();

        storage
            .enable(user_id, script_id, from_unix_secs(1_800_000_000))
            .await
            .unwrap();

        assert_eq!(
            storage.list_enabled(user_id, None, 10).await.unwrap(),
            vec![cursor(script_id, 1_700_000_000)]
        );
    }

    #[tokio::test]
    async fn is_enabled_reflects_whether_a_script_is_enabled() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        let script_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;

        assert!(!storage.is_enabled(user_id, script_id).await.unwrap());

        storage
            .enable(user_id, script_id, from_unix_secs(1_700_000_000))
            .await
            .unwrap();

        assert!(storage.is_enabled(user_id, script_id).await.unwrap());
    }

    #[tokio::test]
    async fn counts_only_the_scripts_a_user_enabled() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        let other_user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        insert_user(&pool, other_user_id).await;
        for owner in [user_id, user_id, other_user_id] {
            storage
                .enable(owner, Uuid::now_v7(), from_unix_secs(1_700_000_000))
                .await
                .unwrap();
        }

        assert_eq!(storage.count_enabled_for_user(user_id).await.unwrap(), 2);
        assert_eq!(
            storage.count_enabled_for_user(other_user_id).await.unwrap(),
            1
        );
        assert_eq!(
            storage
                .count_enabled_for_user(Uuid::now_v7())
                .await
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn counts_the_users_who_enabled_a_script() {
        let (storage, pool) = storage().await;
        let script_id = Uuid::now_v7();
        for _ in 0..2 {
            let user_id = Uuid::now_v7();
            insert_user(&pool, user_id).await;
            storage
                .enable(user_id, script_id, from_unix_secs(1_700_000_000))
                .await
                .unwrap();
        }

        assert_eq!(storage.count_enabled_by(script_id).await.unwrap(), 2);
        assert_eq!(storage.count_enabled_by(Uuid::now_v7()).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn disables_an_enabled_script() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        let script_id = Uuid::now_v7();
        storage
            .enable(user_id, script_id, from_unix_secs(1_700_000_000))
            .await
            .unwrap();

        storage.disable(user_id, script_id).await.unwrap();

        assert!(!is_enabled(&pool, user_id, script_id).await);
    }

    #[tokio::test]
    async fn disabling_a_script_that_isnt_enabled_is_a_no_op() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        let script_id = Uuid::now_v7();

        storage.disable(user_id, script_id).await.unwrap();

        assert!(!is_enabled(&pool, user_id, script_id).await);
    }

    #[tokio::test]
    async fn pages_through_the_scripts_enabled_for_a_user_most_recently_enabled_first() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        let other_user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        insert_user(&pool, other_user_id).await;
        let (first, second, third) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        for (script_id, enabled_at) in [
            (first, 1_700_000_000),
            (second, 1_700_000_100),
            (third, 1_700_000_100),
        ] {
            storage
                .enable(user_id, script_id, from_unix_secs(enabled_at))
                .await
                .unwrap();
        }
        storage
            .enable(other_user_id, Uuid::now_v7(), from_unix_secs(1_700_000_200))
            .await
            .unwrap();

        let page = storage.list_enabled(user_id, None, 2).await.unwrap();
        let after = *page.last().unwrap();
        let next_page = storage.list_enabled(user_id, Some(after), 2).await.unwrap();

        // `second` and `third` were enabled within the same second: the
        // larger (later UUIDv7) id comes first.
        assert_eq!(
            page,
            vec![cursor(third, 1_700_000_100), cursor(second, 1_700_000_100)]
        );
        assert_eq!(next_page, vec![cursor(first, 1_700_000_000)]);
    }

    #[tokio::test]
    async fn listing_enabled_scripts_for_a_user_with_none_returns_empty() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;

        assert!(
            storage
                .list_enabled(user_id, None, 10)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn disables_every_script_of_a_user_and_only_its_own() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        let other_user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        insert_user(&pool, other_user_id).await;
        let shared = Uuid::now_v7();
        for script_id in [shared, Uuid::now_v7()] {
            storage
                .enable(user_id, script_id, from_unix_secs(1_700_000_000))
                .await
                .unwrap();
        }
        storage
            .enable(other_user_id, shared, from_unix_secs(1_700_000_000))
            .await
            .unwrap();

        assert_eq!(storage.delete_all_for_user(user_id).await.unwrap(), 2);

        assert!(
            storage
                .list_enabled(user_id, None, 10)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(is_enabled(&pool, other_user_id, shared).await);
    }
}
