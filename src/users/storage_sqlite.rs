use std::str::FromStr;

use async_trait::async_trait;
use sqlx::{
    Row, SqlitePool,
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
};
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
    /// Connects to the SQLite database at `url`, creating the database file
    /// and the `users` table if they don't already exist.
    ///
    /// `url` accepts any `sqlx` SQLite connection string, e.g.
    /// `sqlite://fyde.db` or `sqlite::memory:`.
    pub async fn connect(url: &str) -> Result<Self> {
        let options = SqliteConnectOptions::from_str(url)
            .map_err(storage_err)?
            .create_if_missing(true);

        // SQLite only supports a single writer at a time, so a single pooled
        // connection avoids lock-contention errors under concurrent writes.
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .map_err(storage_err)?;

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
