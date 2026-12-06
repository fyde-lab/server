use std::time::SystemTime;

/// The most samples [`super::StatsService::list`] returns: ten years of
/// daily ones.
pub const MAX_SAMPLES: u32 = 3660;

/// Server-wide counters, for an administration dashboard.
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

/// [`Stats`] as they were at `at`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatsSample {
    pub at: SystemTime,
    pub stats: Stats,
}

/// Input to [`super::StatsService::record`]. Not validated: gathered by
/// the server itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordStatsSample {
    pub stats: Stats,
}

/// Input to [`super::StatsService::list`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListStatsSamples {
    /// Only samples taken at or after this.
    pub since: Option<SystemTime>,
    /// Only samples taken before this.
    pub until: Option<SystemTime>,
}
