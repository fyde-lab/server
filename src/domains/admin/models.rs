use std::time::SystemTime;

use uuid::Uuid;
use validator::{Validate, ValidationError};

use crate::domains::reports::DeviceType;
use crate::domains::sessions::Session;
use crate::domains::users::{Role, User, UserSort};

/// The most items a listing returns per page.
const MAX_PAGE_SIZE: u32 = 100;

/// The largest `offset` a listing accepts: storage binds it as a Postgres
/// `BIGINT`.
const MAX_OFFSET: u64 = i64::MAX as u64;

/// Generous upper bound on a username filter: no username is longer than
/// `users`' own 32-character limit, so a longer filter can't match anything.
const MAX_USERNAME_FILTER_LEN: u64 = 32;

/// Bounds on a device name filter: `users` caps device names at 128
/// characters itself, so a longer filter can't match anything.
const MAX_DEVICE_NAME_FILTER_LEN: u64 = 128;

/// The largest `max_size` a user can have: storage keeps it as a Postgres
/// `BIGINT`.
const MAX_USER_SIZE: u64 = i64::MAX as u64;

/// Bounds on a target id filter: the audit trail keeps at most 128
/// characters of one.
const MAX_AUDIT_TARGET_FILTER_LEN: u64 = 128;

/// `reports`' own bound on an outcome filter.
const MAX_REPORT_OUTCOME_FILTER_LEN: u64 = 32;

fn invalid(code: &'static str, message: String) -> ValidationError {
    ValidationError::new(code).with_message(message.into())
}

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
    /// Only lists users with this role.
    pub role: Option<Role>,
    pub sort: UserSort,
}

impl ListUsers {
    /// Every user, oldest first, `limit` at a time from `offset`.
    #[cfg(test)]
    pub fn all(offset: u64, limit: u32) -> Self {
        Self {
            offset,
            limit,
            username_contains: None,
            role: None,
            sort: UserSort::CreatedAsc,
        }
    }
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

/// Input to [`super::AdminService::set_user_limits`]: the quotas
/// `user_id` gets, each replacing the current one. A limit below what the
/// user already uses is accepted: it only refuses further writes.
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct SetUserLimits {
    pub user_id: Uuid,
    /// Sessions the user may have open at once, admin sessions aside.
    pub max_sessions: u32,
    /// Bytes the user may store.
    #[validate(range(max = MAX_USER_SIZE))]
    pub max_size: u64,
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

/// Input to [`super::AdminService::list_sessions`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct ListSessions {
    #[validate(range(max = MAX_OFFSET))]
    pub offset: u64,
    #[validate(range(min = 1, max = MAX_PAGE_SIZE))]
    pub limit: u32,
    /// Only lists sessions whose device name contains this, ignoring case.
    #[validate(length(min = 1, max = MAX_DEVICE_NAME_FILTER_LEN))]
    pub device_name_contains: Option<String>,
}

/// Input to [`super::AdminService::list_audit_events`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
#[validate(schema(function = "audit_bounds_in_order"))]
pub struct ListAuditEvents {
    #[validate(range(max = MAX_OFFSET))]
    pub offset: u64,
    #[validate(range(min = 1, max = MAX_PAGE_SIZE))]
    pub limit: u32,
    /// Only actions of this user.
    pub actor_user_id: Option<Uuid>,
    /// Only actions on this target.
    #[validate(length(min = 1, max = MAX_AUDIT_TARGET_FILTER_LEN))]
    pub target_id: Option<String>,
    /// Only actions answered at or after this.
    pub since: Option<SystemTime>,
    /// Only actions answered before this.
    pub until: Option<SystemTime>,
}

fn audit_bounds_in_order(input: &ListAuditEvents) -> Result<(), ValidationError> {
    bounds_in_order(input.since, input.until)
}

/// Input to [`super::AdminService::stats_history`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
#[validate(schema(function = "history_bounds_in_order"))]
pub struct GetStatsHistory {
    /// Only samples taken at or after this.
    pub since: Option<SystemTime>,
    /// Only samples taken before this.
    pub until: Option<SystemTime>,
}

fn history_bounds_in_order(input: &GetStatsHistory) -> Result<(), ValidationError> {
    bounds_in_order(input.since, input.until)
}

fn bounds_in_order(
    since: Option<SystemTime>,
    until: Option<SystemTime>,
) -> Result<(), ValidationError> {
    match (since, until) {
        (Some(since), Some(until)) if until < since => Err(invalid(
            "range",
            "until must not be before since".to_string(),
        )),
        _ => Ok(()),
    }
}

/// Input to [`super::AdminService::list_reports`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct ListReports {
    #[validate(range(max = MAX_OFFSET))]
    pub offset: u64,
    #[validate(range(min = 1, max = MAX_PAGE_SIZE))]
    pub limit: u32,
    /// Only reports of this script's runs.
    pub script_id: Option<Uuid>,
    /// Only reports uploaded from this kind of device.
    pub device_type: Option<DeviceType>,
    /// Only reports whose content's top-level `outcome` is this string.
    #[validate(length(min = 1, max = MAX_REPORT_OUTCOME_FILTER_LEN))]
    pub outcome: Option<String>,
}

/// Input to [`super::AdminService::get_report`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct GetReport {
    pub report_id: Uuid,
}

/// Everything [`super::AdminService::get_user`] returns about one user:
/// its limits come with it ([`User::limits`]), and these say how much of
/// each it uses (its size is [`User::total_size`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserDetails {
    pub user: User,
    /// The user's open sessions, admin ones included, oldest first.
    pub sessions: Vec<Session>,
    /// How many of its sessions count toward its `max_sessions` (admin
    /// sessions don't).
    pub open_sessions: u64,
}
