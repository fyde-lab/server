use uuid::Uuid;

/// A device's authenticated connection to a user account, identified by an
/// opaque `token` the device presents on subsequent requests in place of
/// its username/password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub id: Uuid,
    pub user_id: Uuid,
    /// A user-facing label for the device, e.g. "Pierre's iPhone".
    pub name: String,
    pub token: String,
    pub created_at: i64,
}

/// A new session to be created by the sessions service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSession {
    pub user_id: Uuid,
    pub name: String,
}
