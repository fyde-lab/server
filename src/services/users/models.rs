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

/// The outcome of a successful login: the authenticated user and the new
/// session opened for their device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoggedInUser {
    pub user: User,
    pub session: Session,
}
