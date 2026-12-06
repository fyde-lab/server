use std::time::SystemTime;

use uuid::Uuid;

/// A device's authenticated connection to a user account, identified by an
/// opaque `token` the device presents on subsequent requests in place of
/// its username/password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub(super) id: Uuid,
    pub(super) user_id: Uuid,
    /// A user-facing label for the device, e.g. "Pierre's iPhone".
    pub(super) name: String,
    /// The token itself for a session just created or fetched by its token;
    /// for one listed (`list_*`), the digest the database keeps in its place
    /// (see [`super::token_digest`]), which authenticates nothing.
    pub(super) token: String,
    pub(super) created_at: SystemTime,
    /// Whether this is an admin session: opened by an admin for
    /// administration, it doesn't count toward the account's plan session
    /// limit, and is closed when its user stops being an admin.
    pub(super) admin: bool,
}

impl Session {
    pub fn id(&self) -> Uuid {
        self.id
    }

    pub fn user_id(&self) -> Uuid {
        self.user_id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn created_at(&self) -> SystemTime {
        self.created_at
    }

    pub fn is_admin(&self) -> bool {
        self.admin
    }
}

/// A new session to be created by the sessions service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSession {
    pub user_id: Uuid,
    pub name: String,
    /// See [`Session::is_admin`]. Only `users::finish_login` sets it, and
    /// only for a user it checked is an admin.
    pub admin: bool,
}

/// Input to [`super::SessionsService::list_my_account`]. Not validated:
/// `user_id` is never client-supplied, only ever the authenticated caller's
/// (e.g. the user `users::finish_login` just authenticated).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListMyAccountSessions {
    pub user_id: Uuid,
}

/// Input to [`super::SessionsService::revoke_by_id`]. Not validated here:
/// callers check `session_id` belongs to the right account first (see
/// `users::finish_login`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeSessionById {
    pub session_id: Uuid,
}

/// Input to [`super::SessionsService::list_by_user`]. Not validated here:
/// only reachable through `admin::AdminService`, which parses `user_id`
/// from its request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListUserSessions {
    pub user_id: Uuid,
}

/// Input to [`super::SessionsService::revoke_all_for_user`]. Not validated
/// here, for the same reason as [`ListUserSessions`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeUserSessions {
    pub user_id: Uuid,
}

/// Input to [`super::SessionsService::delete_all_for_user`]. Not
/// validated here: only reachable through `admin::AdminService`'s
/// `delete_user`, which parses `user_id` from its request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteUserSessions {
    pub user_id: Uuid,
}

/// Input to [`super::SessionsService::revoke_admin_sessions_for_user`]. Not
/// validated here: only reachable through `admin::AdminService`, which
/// parses `user_id` from its request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeAdminSessions {
    pub user_id: Uuid,
}

/// Input to [`super::SessionsService::list_by_account`]. Not validated
/// here: only reachable through `admin::AdminService::get_account`, which
/// parses `account_id` from its request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListAccountSessions {
    pub account_id: Uuid,
}

/// Input to [`super::SessionsService::list`]. Not validated here: only
/// reachable through `admin::AdminService::list_sessions`, which validates
/// its own input first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListAllSessions {
    pub offset: u64,
    pub limit: u32,
    /// Only lists sessions whose device name contains this, ignoring case.
    pub device_name_contains: Option<String>,
}

/// A page of sessions returned by [`super::SessionsService::list`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionsPage {
    pub sessions: Vec<Session>,
    /// How many sessions match the listing in total, across every page.
    pub total: u64,
}

/// Builds a [`Session`] filled with random-but-plausible data, overridable
/// field by field, for use in tests.
#[cfg(test)]
pub(crate) struct FakeSession {
    session: Session,
}

#[cfg(test)]
impl FakeSession {
    pub(crate) fn new() -> Self {
        Self {
            session: Session {
                id: Uuid::now_v7(),
                user_id: Uuid::now_v7(),
                name: crate::testing::random_device_name(),
                token: crate::testing::random_hex(32),
                created_at: crate::testing::random_past_time(),
                admin: false,
            },
        }
    }

    pub(crate) fn with_id(mut self, id: Uuid) -> Self {
        self.session.id = id;
        self
    }

    pub(crate) fn with_user_id(mut self, user_id: Uuid) -> Self {
        self.session.user_id = user_id;
        self
    }

    pub(crate) fn with_name(mut self, name: impl Into<String>) -> Self {
        self.session.name = name.into();
        self
    }

    pub(crate) fn with_token(mut self, token: impl Into<String>) -> Self {
        self.session.token = token.into();
        self
    }

    pub(crate) fn with_created_at(mut self, created_at: SystemTime) -> Self {
        self.session.created_at = created_at;
        self
    }

    pub(crate) fn with_admin(mut self, admin: bool) -> Self {
        self.session.admin = admin;
        self
    }

    pub(crate) fn build(self) -> Session {
        self.session
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_session_builds_with_plausible_defaults() {
        let session = FakeSession::new().build();

        assert_eq!(session.token.len(), 64);
        assert!(!session.name.is_empty());
    }

    #[test]
    fn with_methods_override_defaults() {
        let id = Uuid::now_v7();
        let user_id = Uuid::now_v7();
        let created_at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);

        let session = FakeSession::new()
            .with_id(id)
            .with_user_id(user_id)
            .with_name("Pierre's iPhone")
            .with_token("deadbeef")
            .with_created_at(created_at)
            .with_admin(true)
            .build();

        assert_eq!(
            session,
            Session {
                id,
                user_id,
                name: "Pierre's iPhone".to_string(),
                token: "deadbeef".to_string(),
                created_at,
                admin: true,
            }
        );
    }
}
