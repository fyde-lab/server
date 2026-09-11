use std::{
    str::FromStr,
    time::{SystemTime, UNIX_EPOCH},
};

use argon2::{
    Argon2, PasswordHash, PasswordHasher, PasswordVerifier,
    password_hash::{SaltString, rand_core::OsRng},
};
use async_trait::async_trait;
use sqlx::{
    Row, SqlitePool,
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
};
use uuid::Uuid;

use super::{NewUser, Result, User, UsersError, UsersService};

fn storage_err(err: impl std::fmt::Display) -> UsersError {
    UsersError::Storage(err.to_string())
}

fn is_unique_violation(err: &sqlx::Error) -> bool {
    matches!(
        err.as_database_error().map(|db_err| db_err.kind()),
        Some(sqlx::error::ErrorKind::UniqueViolation)
    )
}

// OWASP-recommended Argon2id parameters (`Argon2::default()`: 19 MiB
// memory, 2 iterations, 1 degree of parallelism) with a fresh random salt
// per password.
fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(storage_err)
}

fn verify_password_hash(password: &str, hash: &str) -> Result<bool> {
    let parsed_hash = PasswordHash::new(hash).map_err(storage_err)?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed_hash)
        .is_ok())
}

/// A [`UsersService`] backed by a SQLite database.
pub struct SqliteUsersService {
    pool: SqlitePool,
}

impl SqliteUsersService {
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
impl UsersService for SqliteUsersService {
    async fn create(&self, user: NewUser) -> Result<User> {
        let NewUser { username, password } = user;

        // Argon2id hashing is CPU-intensive by design; run it on a blocking
        // thread so it doesn't stall the async runtime.
        let password_hash = tokio::task::spawn_blocking(move || hash_password(&password))
            .await
            .map_err(storage_err)??;

        let id = Uuid::new_v4();
        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock is before the unix epoch")
            .as_secs() as i64;

        sqlx::query(
            "INSERT INTO users (id, username, password_hash, created_at) VALUES (?, ?, ?, ?)",
        )
        .bind(id.to_string())
        .bind(&username)
        .bind(&password_hash)
        .bind(created_at)
        .execute(&self.pool)
        .await
        .map_err(|err| {
            if is_unique_violation(&err) {
                UsersError::UsernameTaken
            } else {
                storage_err(err)
            }
        })?;

        Ok(User {
            id,
            username,
            password_hash,
            created_at,
        })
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

    async fn verify_password(&self, username: &str, password: &str) -> Result<User> {
        let user = self
            .fetch_by_username(username)
            .await?
            .ok_or(UsersError::InvalidCredentials)?;

        let password = password.to_string();
        let hash = user.password_hash.clone();
        let valid = tokio::task::spawn_blocking(move || verify_password_hash(&password, &hash))
            .await
            .map_err(storage_err)??;

        if valid {
            Ok(user)
        } else {
            Err(UsersError::InvalidCredentials)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn creates_and_fetches_a_user() {
        let service = SqliteUsersService::connect("sqlite::memory:")
            .await
            .unwrap();

        let created = service
            .create(NewUser {
                username: "alice".to_string(),
                password: "correct horse battery staple".to_string(),
            })
            .await
            .unwrap();

        assert_ne!(created.password_hash, "correct horse battery staple");

        let fetched = service.fetch_by_username("alice").await.unwrap();

        assert_eq!(fetched, Some(created));
    }

    #[tokio::test]
    async fn fetching_an_unknown_username_returns_none() {
        let service = SqliteUsersService::connect("sqlite::memory:")
            .await
            .unwrap();

        let fetched = service.fetch_by_username("nobody").await.unwrap();

        assert_eq!(fetched, None);
    }

    #[tokio::test]
    async fn rejects_a_duplicate_username() {
        let service = SqliteUsersService::connect("sqlite::memory:")
            .await
            .unwrap();

        service
            .create(NewUser {
                username: "alice".to_string(),
                password: "first-password".to_string(),
            })
            .await
            .unwrap();

        let err = service
            .create(NewUser {
                username: "alice".to_string(),
                password: "second-password".to_string(),
            })
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::UsernameTaken));
    }

    #[tokio::test]
    async fn verifies_a_correct_password() {
        let service = SqliteUsersService::connect("sqlite::memory:")
            .await
            .unwrap();

        let created = service
            .create(NewUser {
                username: "alice".to_string(),
                password: "correct horse battery staple".to_string(),
            })
            .await
            .unwrap();

        let verified = service
            .verify_password("alice", "correct horse battery staple")
            .await
            .unwrap();

        assert_eq!(verified, created);
    }

    #[tokio::test]
    async fn rejects_an_incorrect_password() {
        let service = SqliteUsersService::connect("sqlite::memory:")
            .await
            .unwrap();

        service
            .create(NewUser {
                username: "alice".to_string(),
                password: "correct horse battery staple".to_string(),
            })
            .await
            .unwrap();

        let err = service
            .verify_password("alice", "wrong password")
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::InvalidCredentials));
    }

    #[tokio::test]
    async fn rejects_a_password_for_an_unknown_username() {
        let service = SqliteUsersService::connect("sqlite::memory:")
            .await
            .unwrap();

        let err = service
            .verify_password("nobody", "whatever")
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::InvalidCredentials));
    }
}
