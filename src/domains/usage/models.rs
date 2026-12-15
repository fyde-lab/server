use uuid::Uuid;

use crate::domains::users::UserLimits;

/// Input to [`super::UsageService::get`]. Not validated: `user_id` is never
/// client-supplied, only ever read from the caller's authenticated session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetUsage {
    pub user_id: Uuid,
}

/// A user's quotas, and what it currently uses of each. A figure may
/// exceed its limit after an admin lowered it (see
/// `users::UsersService::set_limits`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserUsage {
    pub limits: UserLimits,
    /// Scripts the user has enabled, bounded by
    /// [`UserLimits::max_scripts`].
    pub enabled_scripts: u64,
    /// Sessions the user has open, admin ones aside, bounded by
    /// [`UserLimits::max_sessions`].
    pub open_sessions: u64,
    /// Bytes the user stores, bounded by [`UserLimits::max_size`].
    pub total_size: u64,
}
