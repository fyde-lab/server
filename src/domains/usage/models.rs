use uuid::Uuid;

use crate::domains::plans::Plan;

/// Input to [`super::UsageService::get`]. Not validated: `user_id` is never
/// client-supplied, only ever read from the caller's authenticated session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetUsage {
    pub user_id: Uuid,
}

/// An account's plan, and what the account currently uses of each of its
/// quotas. A figure may exceed its limit after the account moved to a
/// smaller plan (see `accounts::AccountsService::set_plan`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountUsage {
    pub plan: Plan,
    /// Scripts enabled across the account's users, bounded by
    /// [`Plan::max_scripts`].
    pub enabled_scripts: u64,
    /// Sessions open across the account's users, bounded by
    /// [`Plan::max_sessions`].
    pub open_sessions: u64,
    /// Bytes stored across the account's users, bounded by
    /// [`Plan::max_size`].
    pub total_size: u64,
}
