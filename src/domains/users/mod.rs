mod grpc_handler;
mod models;
mod service;
mod storage_sqlite;

pub use grpc_handler::server;
pub use models::{LoggedInUser, NewUser, User};
pub use service::DefaultUsersService;
pub use storage_sqlite::SqliteUsersStorage;

#[cfg(test)]
pub(crate) use models::FakeUser;

use async_trait::async_trait;

#[derive(Debug, thiserror::Error, Clone)]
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
    /// is persisted, and opens a new session for the device named
    /// `user.device_name`. Fails with [`UsersError::UsernameTaken`] if the
    /// username is already in use.
    async fn create(&self, user: NewUser) -> Result<LoggedInUser>;

    /// Fetches a user by username, or `None` if it doesn't exist.
    async fn fetch_by_username(&self, username: &str) -> Result<Option<User>>;

    /// Verifies `password` against the stored hash for `username` and opens
    /// a new session for the device named `device_name`, returning both on
    /// success or [`UsersError::InvalidCredentials`] if they don't match.
    async fn login(
        &self,
        username: &str,
        password: &str,
        device_name: &str,
    ) -> Result<LoggedInUser>;
}
