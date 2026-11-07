use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use sqlx::{PgPool, Row};

use crate::tools::transactor::{self, Connection};

use uuid::Uuid;

use super::{Result, Session, SessionsError};

fn storage_err(err: impl std::fmt::Display) -> SessionsError {
    SessionsError::Storage(err.to_string())
}

/// Converts a [`SystemTime`] to the Unix-seconds representation stored in
/// the `created_at` column.
fn to_unix_secs(time: SystemTime) -> Result<i64> {
    Ok(time
        .duration_since(UNIX_EPOCH)
        .map_err(storage_err)?
        .as_secs() as i64)
}

/// Converts a `created_at` column value back into a [`SystemTime`].
fn from_unix_secs(secs: i64) -> SystemTime {
    UNIX_EPOCH + std::time::Duration::from_secs(secs as u64)
}

/// Low-level persistence operations for sessions, independent of any
/// business logic (token/id generation, ...).
#[cfg_attr(test, automock)]
#[async_trait]
pub trait SessionsStorage: Send + Sync {
    /// Persists a fully-formed session, whose `token` must already be its
    /// token's digest.
    async fn insert(&self, session: &Session) -> Result<()>;

    /// Fetches the session whose token has `digest` (see
    /// [`super::token_digest`]), or `None` if it doesn't exist. The
    /// returned session's `token` is that digest.
    async fn fetch_by_token_digest(&self, digest: &str) -> Result<Option<Session>>;

    /// Deletes the session whose token has `digest`, returning whether a session was
    /// actually deleted.
    async fn delete_by_token_digest(&self, digest: &str) -> Result<bool>;

    /// Lists every session of every user of the account `user_id` belongs
    /// to, oldest first.
    async fn list_by_user_account(&self, user_id: Uuid) -> Result<Vec<Session>>;

    /// Deletes the session matching `id`, returning whether a session was
    /// actually deleted.
    async fn delete_by_id(&self, id: Uuid) -> Result<bool>;

    /// Lists every session of `user_id`, oldest first.
    async fn list_by_user(&self, user_id: Uuid) -> Result<Vec<Session>>;

    /// Deletes every session of `user_id`, returning how many were deleted.
    async fn delete_by_user(&self, user_id: Uuid) -> Result<u64>;

    /// Deletes every admin session of `user_id`, returning how many were
    /// deleted.
    async fn delete_admin_by_user(&self, user_id: Uuid) -> Result<u64>;

    /// Counts every open session.
    async fn count(&self) -> Result<u64>;
}

/// A [`SessionsStorage`] backed by a Postgres database.
pub struct PostgresSessionsStorage {
    pool: PgPool,
}

impl PostgresSessionsStorage {
    /// `pool` is expected to already have the `sessions` table migrated onto
    /// it (see [`crate::tools::postgres::connect`]), and to be shared with the other
    /// storages persisting to the same Postgres database.
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The connection every query in this storage runs on — see
    /// [`transactor::acquire`] for why it isn't `self.pool` directly.
    async fn connection(&self) -> Result<Connection> {
        transactor::acquire(&self.pool).await.map_err(|err| {
            SessionsError::Storage(format!("failed to acquire a database connection: {err}"))
        })
    }
}

#[async_trait]
impl SessionsStorage for PostgresSessionsStorage {
    async fn insert(&self, session: &Session) -> Result<()> {
        let mut conn = self.connection().await?;
        sqlx::query(
            "INSERT INTO sessions (id, user_id, name, token_digest, created_at, admin) VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(session.id)
        .bind(session.user_id)
        .bind(&session.name)
        .bind(&session.token)
        .bind(to_unix_secs(session.created_at)?)
        .bind(session.admin)
        .execute(&mut *conn)
        .await
        .map_err(storage_err)?;

        Ok(())
    }

    async fn fetch_by_token_digest(&self, digest: &str) -> Result<Option<Session>> {
        let mut conn = self.connection().await?;
        let row = sqlx::query(
            "SELECT id, user_id, name, token_digest, created_at, admin FROM sessions WHERE token_digest = $1",
        )
        .bind(digest)
        .fetch_optional(&mut *conn)
        .await
        .map_err(storage_err)?;

        let Some(row) = row else {
            return Ok(None);
        };

        Ok(Some(row_to_session(row)?))
    }

    async fn delete_by_token_digest(&self, digest: &str) -> Result<bool> {
        let mut conn = self.connection().await?;
        let result = sqlx::query("DELETE FROM sessions WHERE token_digest = $1")
            .bind(digest)
            .execute(&mut *conn)
            .await
            .map_err(storage_err)?;

        Ok(result.rows_affected() > 0)
    }

    async fn list_by_user_account(&self, user_id: Uuid) -> Result<Vec<Session>> {
        let mut conn = self.connection().await?;
        // `id` breaks ties between sessions opened within the same second:
        // ids are UUIDv7, so they sort by creation time too.
        let rows = sqlx::query(
            "SELECT s.id, s.user_id, s.name, s.token_digest, s.created_at, s.admin FROM sessions s \
             JOIN users u ON u.id = s.user_id \
             WHERE u.account_id = (SELECT account_id FROM users WHERE id = $1) \
             ORDER BY s.created_at, s.id",
        )
        .bind(user_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|err| {
            SessionsError::Storage(format!(
                "failed to list sessions of user {user_id}'s account: {err}"
            ))
        })?;

        rows.into_iter().map(row_to_session).collect()
    }

    async fn delete_by_id(&self, id: Uuid) -> Result<bool> {
        let mut conn = self.connection().await?;
        let result = sqlx::query("DELETE FROM sessions WHERE id = $1")
            .bind(id)
            .execute(&mut *conn)
            .await
            .map_err(|err| SessionsError::Storage(format!("failed to delete session: {err}")))?;

        Ok(result.rows_affected() > 0)
    }

    async fn list_by_user(&self, user_id: Uuid) -> Result<Vec<Session>> {
        let mut conn = self.connection().await?;
        // `id` breaks ties, as in `list_by_user_account`.
        let rows = sqlx::query(
            "SELECT id, user_id, name, token_digest, created_at, admin FROM sessions \
             WHERE user_id = $1 ORDER BY created_at, id",
        )
        .bind(user_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|err| {
            SessionsError::Storage(format!("failed to list sessions of user {user_id}: {err}"))
        })?;

        rows.into_iter().map(row_to_session).collect()
    }

    async fn delete_by_user(&self, user_id: Uuid) -> Result<u64> {
        let mut conn = self.connection().await?;
        let result = sqlx::query("DELETE FROM sessions WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *conn)
            .await
            .map_err(|err| {
                SessionsError::Storage(format!(
                    "failed to delete sessions of user {user_id}: {err}"
                ))
            })?;

        Ok(result.rows_affected())
    }

    async fn delete_admin_by_user(&self, user_id: Uuid) -> Result<u64> {
        let mut conn = self.connection().await?;
        let result = sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND admin")
            .bind(user_id)
            .execute(&mut *conn)
            .await
            .map_err(|err| {
                SessionsError::Storage(format!(
                    "failed to delete admin sessions of user {user_id}: {err}"
                ))
            })?;

        Ok(result.rows_affected())
    }

    async fn count(&self) -> Result<u64> {
        let mut conn = self.connection().await?;
        let row = sqlx::query("SELECT COUNT(*) AS count FROM sessions")
            .fetch_one(&mut *conn)
            .await
            .map_err(|err| SessionsError::Storage(format!("failed to count sessions: {err}")))?;

        let count: i64 = row.try_get("count").map_err(storage_err)?;
        Ok(count as u64)
    }
}

fn row_to_session(row: sqlx::postgres::PgRow) -> Result<Session> {
    Ok(Session {
        id: row.try_get("id").map_err(storage_err)?,
        user_id: row.try_get("user_id").map_err(storage_err)?,
        name: row.try_get("name").map_err(storage_err)?,
        token: row.try_get("token_digest").map_err(storage_err)?,
        created_at: from_unix_secs(row.try_get("created_at").map_err(storage_err)?),
        admin: row.try_get("admin").map_err(storage_err)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::postgres::TestDatabase;

    async fn storage() -> (PostgresSessionsStorage, TestDatabase) {
        let pool = TestDatabase::create().await.unwrap();
        let storage = PostgresSessionsStorage::new(pool.clone());
        (storage, pool)
    }

    /// Inserts a fixture user row so sessions referencing `id` satisfy the
    /// `sessions.user_id` foreign key.
    async fn insert_user(pool: &PgPool, id: Uuid) {
        crate::testing::insert_fixture_user(pool, id).await;
    }

    fn session(token: &str, user_id: Uuid) -> Session {
        Session {
            id: Uuid::now_v7(),
            user_id,
            name: "Pierre's iPhone".to_string(),
            token: token.to_string(),
            created_at: from_unix_secs(1_700_000_000),
            admin: false,
        }
    }

    fn admin_session(token: &str, user_id: Uuid) -> Session {
        Session {
            admin: true,
            ..session(token, user_id)
        }
    }

    #[tokio::test]
    async fn inserts_and_fetches_a_session_by_token() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        let session = session("a-token", user_id);

        storage.insert(&session).await.unwrap();

        let fetched = storage.fetch_by_token_digest("a-token").await.unwrap();

        assert_eq!(fetched, Some(session));
    }

    #[tokio::test]
    async fn fetching_an_unknown_token_returns_none() {
        let (storage, _pool) = storage().await;

        let fetched = storage.fetch_by_token_digest("nope").await.unwrap();

        assert_eq!(fetched, None);
    }

    #[tokio::test]
    async fn deletes_a_session_by_token() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        storage.insert(&session("a-token", user_id)).await.unwrap();

        let deleted = storage.delete_by_token_digest("a-token").await.unwrap();

        assert!(deleted);
        assert_eq!(
            storage.fetch_by_token_digest("a-token").await.unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn deleting_an_unknown_token_returns_false() {
        let (storage, _pool) = storage().await;

        let deleted = storage.delete_by_token_digest("nope").await.unwrap();

        assert!(!deleted);
    }

    #[tokio::test]
    async fn lists_a_users_account_sessions_oldest_first() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        let teammate_id = Uuid::now_v7();
        let other_user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        insert_user(&pool, other_user_id).await;
        // `insert_fixture_user` gives each user an account sharing its id:
        // the teammate joins `user_id`'s account instead.
        sqlx::query(
            "INSERT INTO users (id, username, opaque_record, created_at, account_id) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(teammate_id)
        .bind(format!("user-{teammate_id}"))
        .bind(vec![1u8, 2, 3])
        .bind(1_700_000_000_i64)
        .bind(user_id)
        .execute(&*pool)
        .await
        .unwrap();
        let mut newer = session("newer", user_id);
        newer.created_at = from_unix_secs(1_700_000_200);
        let mut teammates = session("teammates", teammate_id);
        teammates.created_at = from_unix_secs(1_700_000_100);
        let older = session("older", user_id);
        storage.insert(&newer).await.unwrap();
        storage.insert(&teammates).await.unwrap();
        storage.insert(&older).await.unwrap();
        storage
            .insert(&session("someone-elses", other_user_id))
            .await
            .unwrap();

        let listed = storage.list_by_user_account(user_id).await.unwrap();

        assert_eq!(listed, vec![older, teammates, newer]);
    }

    #[tokio::test]
    async fn deletes_a_session_by_id() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        let session = session("a-token", user_id);
        storage.insert(&session).await.unwrap();

        let deleted = storage.delete_by_id(session.id).await.unwrap();

        assert!(deleted);
        assert_eq!(
            storage.fetch_by_token_digest("a-token").await.unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn deleting_an_unknown_id_returns_false() {
        let (storage, _pool) = storage().await;

        let deleted = storage.delete_by_id(Uuid::now_v7()).await.unwrap();

        assert!(!deleted);
    }

    #[tokio::test]
    async fn lists_only_a_users_own_sessions_oldest_first() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        let other_user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        insert_user(&pool, other_user_id).await;
        let mut newer = session("newer", user_id);
        newer.created_at = from_unix_secs(1_700_000_100);
        let older = session("older", user_id);
        storage.insert(&newer).await.unwrap();
        storage.insert(&older).await.unwrap();
        storage
            .insert(&session("someone-elses", other_user_id))
            .await
            .unwrap();

        let listed = storage.list_by_user(user_id).await.unwrap();

        assert_eq!(listed, vec![older, newer]);
    }

    #[tokio::test]
    async fn deletes_every_session_of_a_user_and_counts_the_rest() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        let other_user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        insert_user(&pool, other_user_id).await;
        storage.insert(&session("one", user_id)).await.unwrap();
        storage.insert(&session("two", user_id)).await.unwrap();
        storage
            .insert(&session("someone-elses", other_user_id))
            .await
            .unwrap();
        assert_eq!(storage.count().await.unwrap(), 3);

        let deleted = storage.delete_by_user(user_id).await.unwrap();

        assert_eq!(deleted, 2);
        assert_eq!(storage.count().await.unwrap(), 1);
        assert!(
            storage
                .fetch_by_token_digest("someone-elses")
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn persists_whether_a_session_is_an_admin_one() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        let regular = session("regular", user_id);
        let admin = admin_session("admin", user_id);
        storage.insert(&regular).await.unwrap();
        storage.insert(&admin).await.unwrap();

        let fetched = storage.fetch_by_token_digest("admin").await.unwrap();
        assert_eq!(fetched, Some(admin.clone()));
        let listed = storage.list_by_user_account(user_id).await.unwrap();
        assert_eq!(listed.iter().filter(|s| s.admin).count(), 1);
        let listed = storage.list_by_user(user_id).await.unwrap();
        assert_eq!(listed.iter().filter(|s| s.admin).count(), 1);
    }

    #[tokio::test]
    async fn deletes_only_a_users_admin_sessions() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        let other_user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        insert_user(&pool, other_user_id).await;
        storage.insert(&session("regular", user_id)).await.unwrap();
        storage
            .insert(&admin_session("admin-1", user_id))
            .await
            .unwrap();
        storage
            .insert(&admin_session("admin-2", user_id))
            .await
            .unwrap();
        storage
            .insert(&admin_session("someone-elses", other_user_id))
            .await
            .unwrap();

        let deleted = storage.delete_admin_by_user(user_id).await.unwrap();

        assert_eq!(deleted, 2);
        let left = storage.list_by_user(user_id).await.unwrap();
        assert_eq!(left.len(), 1);
        assert!(!left[0].admin);
        assert_eq!(storage.list_by_user(other_user_id).await.unwrap().len(), 1);
    }
}
