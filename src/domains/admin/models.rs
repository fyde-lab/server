use uuid::Uuid;
use validator::Validate;

const MAX_PLAN_ID_LEN: u64 = 64;

/// Input to [`super::AdminService::set_account_plan`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct SetAccountPlan {
    pub account_id: Uuid,
    #[validate(length(min = 1, max = MAX_PLAN_ID_LEN))]
    pub plan_id: String,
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
