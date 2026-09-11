use async_trait::async_trait;
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use super::{Result, User, UsersError};

fn storage_err(err: impl std::fmt::Display) -> UsersError {
    UsersError::Storage(err.to_string())
}

fn is_unique_violation(err: &sqlx::Error) -> bool {
    matches!(
        err.as_database_error().map(|db_err| db_err.kind()),
        Some(sqlx::error::ErrorKind::UniqueViolation)
    )
}

/// Low-level persistence operations for users, independent of any business
/// logic (password hashing, id/timestamp generation, ...).
#[async_trait]
pub trait UsersStorage: Send + Sync {
    /// Persists a fully-formed user. Fails with
    /// [`UsersError::UsernameTaken`] if the username is already in use.
    async fn insert(&self, user: &User) -> Result<()>;

    /// Fetches a user by username, or `None` if it doesn't exist.
    async fn fetch_by_username(&self, username: &str) -> Result<Option<User>>;
}

/// A [`UsersStorage`] backed by a SQLite database.
pub struct SqliteUsersStorage {
    pool: SqlitePool,
}

impl SqliteUsersStorage {
    /// Creates the `users` table if it doesn't already exist on `pool`.
    ///
    /// `pool` is expected to be shared with the other storages persisting to
    /// the same SQLite database (see [`crate::db::connect`]).
    pub async fn new(pool: SqlitePool) -> Result<Self> {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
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
impl UsersStorage for SqliteUsersStorage {
    async fn insert(&self, user: &User) -> Result<()> {
        sqlx::query(
            "INSERT INTO users (id, username, password_hash, created_at) VALUES (?, ?, ?, ?)",
        )
        .bind(user.id.to_string())
        .bind(&user.username)
        .bind(&user.password_hash)
        .bind(user.created_at)
        .execute(&self.pool)
        .await
        .map_err(|err| {
            if is_unique_violation(&err) {
                UsersError::UsernameTaken
            } else {
                storage_err(err)
            }
        })?;

        Ok(())
    }

    async fn fetch_by_username(&self, username: &str) -> Result<Option<User>> {
        let row = sqlx::query(
            "SELECT id, username, password_hash, created_at FROM users WHERE username = ?",
        )
        .bind(username)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_err)?;

        let Some(row) = row else {
            return Ok(None);
        };

        let id: String = row.try_get("id").map_err(storage_err)?;
        Ok(Some(User {
            id: Uuid::parse_str(&id).map_err(storage_err)?,
            username: row.try_get("username").map_err(storage_err)?,
            password_hash: row.try_get("password_hash").map_err(storage_err)?,
            created_at: row.try_get("created_at").map_err(storage_err)?,
        }))
    }
}
