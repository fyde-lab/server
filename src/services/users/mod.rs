mod grpc_handler;
mod service;
mod storage_sqlite;

pub use grpc_handler::server;
pub use service::DefaultUsersService;
pub use storage_sqlite::SqliteUsersStorage;

use async_trait::async_trait;
use uuid::Uuid;

use crate::services::sessions::Session;

/// A user account managed by the users service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub id: Uuid,
    pub username: String,
    /// An Argon2id hash of the user's password (see OWASP's Password
    /// Storage Cheat Sheet). Never exposed by the API.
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
    /// Name of the device opening the session created for this new user,
    /// chosen by the SDK/caller.
    pub device_name: String,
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

/// The outcome of a successful login: the authenticated user and the new
/// session opened for their device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoggedInUser {
    pub user: User,
    pub session: Session,
}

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
