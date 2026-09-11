mod http_handler;
mod service;
mod storage_sqlite;

pub use http_handler::router;
pub use service::DefaultUsersService;
pub use storage_sqlite::SqliteUsersStorage;

use async_trait::async_trait;
use serde::Serialize;
use uuid::Uuid;

/// A user account managed by the users service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct User {
    pub id: Uuid,
    pub username: String,
    /// An Argon2id hash of the user's password (see OWASP's Password
    /// Storage Cheat Sheet). Never serialized in API responses.
    #[serde(skip_serializing)]
    pub password_hash: String,
    pub created_at: i64,
}

/// A new user to be created by the users service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewUser {
    pub username: String,
    /// The user's plaintext password. Hashed before storage and never kept
    /// around otherwise.
    pub password: String,
}

#[derive(Debug, thiserror::Error)]
pub enum UsersError {
    #[error("storage error: {0}")]
    Storage(String),
    #[error("username already taken")]
    UsernameTaken,
    #[error("invalid credentials")]
    InvalidCredentials,
}

pub type Result<T> = std::result::Result<T, UsersError>;

/// Manages storage and authentication of user accounts.
#[async_trait]
pub trait UsersService: Send + Sync {
    /// Creates a new user, hashing `password` with Argon2id (OWASP's
    /// recommended algorithm and parameters for password storage) before it
    /// is persisted. Fails with [`UsersError::UsernameTaken`] if the
    /// username is already in use.
    async fn create(&self, user: NewUser) -> Result<User>;

    /// Fetches a user by username, or `None` if it doesn't exist.
    async fn fetch_by_username(&self, username: &str) -> Result<Option<User>>;

    /// Verifies `password` against the stored hash for `username`, returning
    /// the user on success or [`UsersError::InvalidCredentials`] otherwise.
    async fn verify_password(&self, username: &str, password: &str) -> Result<User>;
}
