use std::time::SystemTime;

use uuid::Uuid;

use crate::domains::sessions::Session;

/// A user account managed by the users service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub(super) id: Uuid,
    pub(super) username: String,
    /// The account's OPAQUE registration record (an `opaque-ke`
    /// `RegistrationUpload`, serialized), persisted in place of a password
    /// hash. Opaque to the server: never inspected outside the OPAQUE
    /// protocol exchange itself, which only ever needs it as an opaque
    /// blob — see [`crate::tools::opaque`].
    pub(super) opaque_record: Vec<u8>,
    /// The user's master key, encrypted client-side. Opaque to the server:
    /// stored and returned as-is, never inspected or decrypted here.
    pub(super) encrypted_master_key: Vec<u8>,
    /// The total size, in bytes, of every changelog entry this user has
    /// recorded. `0` at account creation, and kept in sync by
    /// `changelog::DefaultService::record` adding each new entry's size as
    /// it's recorded — never computed here from a `SUM` query.
    pub(super) total_size: u64,
    /// The user's preferred interface language (e.g. "en", "fr"), given by
    /// the SDK at account creation.
    pub(super) language: String,
    pub(super) created_at: SystemTime,
}

impl User {
    pub fn id(&self) -> Uuid {
        self.id
    }

    /// Read by `start_change_password` to recover the OPAQUE credential
    /// identifier for an account looked up by id rather than username.
    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn opaque_record(&self) -> &[u8] {
        &self.opaque_record
    }

    pub fn encrypted_master_key(&self) -> &[u8] {
        &self.encrypted_master_key
    }

    /// Only read by tests today — production code never needs a user's
    /// language back.
    #[cfg(test)]
    pub fn language(&self) -> &str {
        &self.language
    }

    /// Only read by tests today — production code never needs a user's
    /// creation time back.
    #[cfg(test)]
    pub fn created_at(&self) -> SystemTime {
        self.created_at
    }
}

/// A new user to be created by the users service, once the client has
/// driven OPAQUE registration to its final step (see
/// [`super::UsersService::finish_registration`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewUser {
    pub username: String,
    /// The client's serialized OPAQUE `RegistrationUpload`, to be turned
    /// into the record persisted in place of a password hash via
    /// `tools::opaque::OpaqueServer::registration_finish`.
    pub opaque_upload: Vec<u8>,
    /// Name of the device opening the session created for this new user,
    /// chosen by the SDK/caller.
    pub device_name: String,
    /// The user's master key, encrypted client-side. Opaque to the server:
    /// persisted as-is alongside the new user.
    pub encrypted_master_key: Vec<u8>,
    /// The user's preferred interface language (e.g. "en", "fr"), chosen by
    /// the SDK/caller.
    pub language: String,
}

/// The outcome of a successful login: the authenticated user and the new
/// session opened for their device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoggedInUser {
    pub(super) user: User,
    pub(super) session: Session,
}

/// Builds a [`User`] filled with random-but-plausible data, overridable
/// field by field, for use in tests.
#[cfg(test)]
pub struct FakeUser {
    user: User,
}

#[cfg(test)]
impl FakeUser {
    pub fn new() -> Self {
        Self {
            user: User {
                id: Uuid::now_v7(),
                username: crate::testing::random_username(),
                opaque_record: crate::testing::random_bytes(192),
                encrypted_master_key: crate::testing::random_bytes(32),
                total_size: 0,
                language: crate::testing::random_language(),
                created_at: crate::testing::random_past_time(),
            },
        }
    }

    pub fn with_id(mut self, id: Uuid) -> Self {
        self.user.id = id;
        self
    }

    pub fn with_username(mut self, username: impl Into<String>) -> Self {
        self.user.username = username.into();
        self
    }

    pub fn with_opaque_record(mut self, opaque_record: impl Into<Vec<u8>>) -> Self {
        self.user.opaque_record = opaque_record.into();
        self
    }

    pub fn with_encrypted_master_key(mut self, encrypted_master_key: impl Into<Vec<u8>>) -> Self {
        self.user.encrypted_master_key = encrypted_master_key.into();
        self
    }

    pub fn with_total_size(mut self, total_size: u64) -> Self {
        self.user.total_size = total_size;
        self
    }

    pub fn with_language(mut self, language: impl Into<String>) -> Self {
        self.user.language = language.into();
        self
    }

    pub fn with_created_at(mut self, created_at: SystemTime) -> Self {
        self.user.created_at = created_at;
        self
    }

    pub fn build(self) -> User {
        self.user
    }
}

/// Builds a [`LoggedInUser`] filled with random-but-plausible data, keeping
/// `session.user_id` in sync with `user.id` by default so the pair stays
/// coherent, for use in tests.
#[cfg(test)]
pub(crate) struct FakeLoggedInUser {
    logged_in_user: LoggedInUser,
}

#[cfg(test)]
impl FakeLoggedInUser {
    pub(crate) fn new() -> Self {
        let user = FakeUser::new().build();
        let session = crate::domains::sessions::FakeSession::new()
            .with_user_id(user.id)
            .build();

        Self {
            logged_in_user: LoggedInUser { user, session },
        }
    }

    /// Replaces the user, and re-syncs `session.user_id` to the new user's
    /// id so the pair stays coherent.
    pub(crate) fn with_user(mut self, user: User) -> Self {
        let session = self.logged_in_user.session;
        self.logged_in_user.session = crate::domains::sessions::FakeSession::new()
            .with_id(session.id())
            .with_user_id(user.id)
            .with_name(session.name().to_string())
            .with_token(session.token().to_string())
            .with_created_at(session.created_at())
            .build();
        self.logged_in_user.user = user;
        self
    }

    pub(crate) fn with_session(mut self, session: Session) -> Self {
        self.logged_in_user.session = session;
        self
    }

    pub(crate) fn build(self) -> LoggedInUser {
        self.logged_in_user
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::sessions::FakeSession;

    #[test]
    fn fake_user_builds_with_plausible_defaults() {
        let user = FakeUser::new().build();

        assert!(!user.username.is_empty());
        assert!(!user.opaque_record.is_empty());
    }

    #[test]
    fn fake_user_with_methods_override_defaults() {
        let id = Uuid::now_v7();
        let created_at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);

        let user = FakeUser::new()
            .with_id(id)
            .with_username("pierre")
            .with_opaque_record(vec![9, 9, 9])
            .with_encrypted_master_key(vec![1, 2, 3])
            .with_total_size(42)
            .with_language("fr")
            .with_created_at(created_at)
            .build();

        assert_eq!(
            user,
            User {
                id,
                username: "pierre".to_string(),
                opaque_record: vec![9, 9, 9],
                encrypted_master_key: vec![1, 2, 3],
                total_size: 42,
                language: "fr".to_string(),
                created_at,
            }
        );
    }

    #[test]
    fn fake_logged_in_user_keeps_the_session_user_id_in_sync_by_default() {
        let logged_in_user = FakeLoggedInUser::new().build();

        assert_eq!(logged_in_user.session.user_id(), logged_in_user.user.id);
    }

    #[test]
    fn with_user_resyncs_the_session_user_id() {
        let user = FakeUser::new().build();

        let logged_in_user = FakeLoggedInUser::new().with_user(user.clone()).build();

        assert_eq!(logged_in_user.user, user);
        assert_eq!(logged_in_user.session.user_id(), user.id);
    }

    #[test]
    fn with_session_overrides_the_default_session() {
        let session = FakeSession::new().build();

        let logged_in_user = FakeLoggedInUser::new()
            .with_session(session.clone())
            .build();

        assert_eq!(logged_in_user.session, session);
    }
}
