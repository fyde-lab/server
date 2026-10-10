use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use sqlx::{Row, SqlitePool};

use crate::tools::transactor::{self, Connection};
use crate::tools::uuid::UuidProvider;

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
    /// Persists a fully-formed session.
    async fn insert(&self, session: &Session) -> Result<()>;

    /// Fetches a session by token, or `None` if it doesn't exist.
    async fn fetch_by_token(&self, token: &str) -> Result<Option<Session>>;

    /// Deletes the session matching `token`, returning whether a session was
    /// actually deleted.
    async fn delete_by_token(&self, token: &str) -> Result<bool>;
}

/// A [`SessionsStorage`] backed by a SQLite database.
pub struct SqliteSessionsStorage {
    pool: SqlitePool,
    uuid_provider: Arc<dyn UuidProvider>,
}

impl SqliteSessionsStorage {
    /// `pool` is expected to already have the `sessions` table migrated onto
    /// it (see [`crate::tools::sqlite::connect`]), and to be shared with the other
    /// storages persisting to the same SQLite database.
    pub fn new(pool: SqlitePool, uuid_provider: Arc<dyn UuidProvider>) -> Self {
        Self {
            pool,
            uuid_provider,
        }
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
impl SessionsStorage for SqliteSessionsStorage {
    async fn insert(&self, session: &Session) -> Result<()> {
        let mut conn = self.connection().await?;
        sqlx::query(
            "INSERT INTO sessions (id, user_id, name, token, created_at) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(session.id.to_string())
        .bind(session.user_id.to_string())
        .bind(&session.name)
        .bind(&session.token)
        .bind(to_unix_secs(session.created_at)?)
        .execute(&mut *conn)
        .await
        .map_err(storage_err)?;

        Ok(())
    }

    async fn fetch_by_token(&self, token: &str) -> Result<Option<Session>> {
        let mut conn = self.connection().await?;
        let row = sqlx::query(
            "SELECT id, user_id, name, token, created_at FROM sessions WHERE token = ?",
        )
        .bind(token)
        .fetch_optional(&mut *conn)
        .await
        .map_err(storage_err)?;

        let Some(row) = row else {
            return Ok(None);
        };

        Ok(Some(self.row_to_session(row)?))
    }

    async fn delete_by_token(&self, token: &str) -> Result<bool> {
        let mut conn = self.connection().await?;
        let result = sqlx::query("DELETE FROM sessions WHERE token = ?")
            .bind(token)
            .execute(&mut *conn)
            .await
            .map_err(storage_err)?;

        Ok(result.rows_affected() > 0)
    }
}

impl SqliteSessionsStorage {
    fn row_to_session(&self, row: sqlx::sqlite::SqliteRow) -> Result<Session> {
        let id: String = row.try_get("id").map_err(storage_err)?;
        let user_id: String = row.try_get("user_id").map_err(storage_err)?;
        Ok(Session {
            id: self.uuid_provider.parse(&id).map_err(storage_err)?,
            user_id: self.uuid_provider.parse(&user_id).map_err(storage_err)?,
            name: row.try_get("name").map_err(storage_err)?,
            token: row.try_get("token").map_err(storage_err)?,
            created_at: from_unix_secs(row.try_get("created_at").map_err(storage_err)?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::uuid::DefaultUuidProvider;
    use uuid::Uuid;

    async fn storage() -> (SqliteSessionsStorage, SqlitePool) {
        let pool = crate::tools::sqlite::connect("sqlite::memory:")
            .await
            .unwrap();
        let storage = SqliteSessionsStorage::new(pool.clone(), Arc::new(DefaultUuidProvider));
        (storage, pool)
    }

    /// Inserts a fixture user row so sessions referencing `id` satisfy the
    /// `sessions.user_id` foreign key.
    async fn insert_user(pool: &SqlitePool, id: Uuid) {
        crate::testing::insert_fixture_user(pool, id).await;
    }

    fn session(token: &str, user_id: Uuid) -> Session {
        Session {
            id: Uuid::now_v7(),
            user_id,
            name: "Pierre's iPhone".to_string(),
            token: token.to_string(),
            created_at: from_unix_secs(1_700_000_000),
        }
    }

    #[tokio::test]
    async fn inserts_and_fetches_a_session_by_token() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        let session = session("a-token", user_id);

        storage.insert(&session).await.unwrap();

        let fetched = storage.fetch_by_token("a-token").await.unwrap();

        assert_eq!(fetched, Some(session));
    }

    #[tokio::test]
    async fn fetching_an_unknown_token_returns_none() {
        let (storage, _pool) = storage().await;

        let fetched = storage.fetch_by_token("nope").await.unwrap();

        assert_eq!(fetched, None);
    }

    #[tokio::test]
    async fn deletes_a_session_by_token() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        storage.insert(&session("a-token", user_id)).await.unwrap();

        let deleted = storage.delete_by_token("a-token").await.unwrap();

        assert!(deleted);
        assert_eq!(storage.fetch_by_token("a-token").await.unwrap(), None);
    }

    #[tokio::test]
    async fn deleting_an_unknown_token_returns_false() {
        let (storage, _pool) = storage().await;

        let deleted = storage.delete_by_token("nope").await.unwrap();

        assert!(!deleted);
    }
}
