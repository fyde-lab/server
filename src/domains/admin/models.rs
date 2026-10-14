use uuid::Uuid;
use validator::Validate;

use crate::domains::accounts::Account;
use crate::domains::plans::Plan;
use crate::domains::sessions::Session;
use crate::domains::users::{Role, User};

/// The most items a listing returns per page.
const MAX_PAGE_SIZE: u32 = 100;

/// The largest `offset` a listing accepts: storage binds it as a Postgres
/// `BIGINT`.
const MAX_OFFSET: u64 = i64::MAX as u64;

/// Generous upper bound on a username filter: no username is longer than
/// `users`' own 32-character limit, so a longer filter can't match anything.
const MAX_USERNAME_FILTER_LEN: u64 = 32;

const MAX_PLAN_ID_LEN: u64 = 64;

/// Input to [`super::AdminService::list_users`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct ListUsers {
    #[validate(range(max = MAX_OFFSET))]
    pub offset: u64,
    #[validate(range(min = 1, max = MAX_PAGE_SIZE))]
    pub limit: u32,
    /// Only lists users whose username contains this, ignoring case.
    #[validate(length(min = 1, max = MAX_USERNAME_FILTER_LEN))]
    pub username_contains: Option<String>,
}

/// Input to [`super::AdminService::get_user`]. Nothing to validate beyond
/// `user_id` being a UUID, which its type already guarantees.
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct GetUser {
    pub user_id: Uuid,
}

/// Input to [`super::AdminService::set_user_role`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct SetUserRole {
    /// The admin making the change, from its authenticated session — never
    /// a request field.
    pub actor_id: Uuid,
    pub user_id: Uuid,
    pub role: Role,
}

/// Input to [`super::AdminService::delete_user`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct DeleteUser {
    /// The admin making the change, from its authenticated session — never
    /// a request field.
    pub actor_id: Uuid,
    pub user_id: Uuid,
}

/// Input to [`super::AdminService::set_account_plan`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct SetAccountPlan {
    pub account_id: Uuid,
    #[validate(length(min = 1, max = MAX_PLAN_ID_LEN))]
    pub plan_id: String,
}

/// Input to [`super::AdminService::revoke_session`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct RevokeSession {
    pub session_id: Uuid,
}

/// Input to [`super::AdminService::revoke_user_sessions`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct RevokeUserSessions {
    pub user_id: Uuid,
}

/// Input to [`super::AdminService::list_scripts`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct ListScripts {
    #[validate(range(max = MAX_OFFSET))]
    pub offset: u64,
    #[validate(range(min = 1, max = MAX_PAGE_SIZE))]
    pub limit: u32,
}

/// Input to [`super::AdminService::set_script_visibility`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct SetScriptVisibility {
    pub script_id: Uuid,
    pub is_public: bool,
}

/// Input to [`super::AdminService::delete_script`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct DeleteScript {
    pub script_id: Uuid,
}

/// Server-wide counters, returned by [`super::AdminService::stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    pub user_count: u64,
    pub admin_count: u64,
    pub account_count: u64,
    pub open_session_count: u64,
    pub script_count: u64,
    pub public_script_count: u64,
    pub changelog_entry_count: u64,
    /// Total size, in bytes, of everything stored by every account.
    pub total_size: u64,
}

/// A user as listed by [`super::AdminService::list_users`], alongside the
/// plan its account is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserSummary {
    pub user: User,
    pub plan_id: String,
}

/// A page of users returned by [`super::AdminService::list_users`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsersPage {
    pub users: Vec<UserSummary>,
    /// How many users match the listing in total, across every page.
    pub total: u64,
}

/// Everything [`super::AdminService::get_user`] returns about one user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserDetails {
    pub user: User,
    pub account: Account,
    pub plan: Plan,
    /// The user's open sessions, oldest first.
    pub sessions: Vec<Session>,
}
