/// The id of the plan every new account starts on, unless its principal
/// user is an admin (see [`ADMIN_PLAN_ID`]).
pub const FREE_PLAN_ID: &str = "free";

/// The id of the plan an admin user's account starts on.
pub const ADMIN_PLAN_ID: &str = "admin";

/// A subscription plan, bounding the quotas of every account on it.
/// Seeded by migrations (see `migrations/0001_create_users.sql`); admins
/// create or change them at runtime (`admin::AdminService::set_plan`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// A stable, human-readable identifier, e.g. `"free"`, `"basic"`.
    pub(super) id: String,
    /// Upper bound on the number of users an account on this plan may have.
    pub(super) max_users: u32,
    /// Upper bound on the number of scripts an account on this plan may
    /// have enabled at once, across all of its users.
    pub(super) max_scripts: u32,
    /// Upper bound on the number of sessions (logged-in devices) an account
    /// on this plan may have open at once, across all of its users.
    pub(super) max_sessions: u32,
    /// Upper bound, in bytes, on an account's total stored size.
    pub(super) max_size: u64,
}

impl Plan {
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Not enforced yet: every registration creates a fresh, single-user
    /// account, so there's no flow adding a user to an existing one. Only
    /// read by `admin` to display it.
    pub fn max_users(&self) -> u32 {
        self.max_users
    }

    pub fn max_scripts(&self) -> u32 {
        self.max_scripts
    }

    pub fn max_sessions(&self) -> u32 {
        self.max_sessions
    }

    pub fn max_size(&self) -> u64 {
        self.max_size
    }
}

/// Input to [`super::PlansService::fetch_by_id`]. Not validated: `plan_id`
/// is never client-supplied, only ever read back from an already-persisted
/// [`crate::domains::accounts::Account`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchPlanById {
    pub plan_id: String,
}

/// Input to [`super::PlansService::set`]. Not validated here: only
/// reachable through `admin::AdminService::set_plan`, which validates its
/// own input first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetPlan {
    pub id: String,
    pub max_users: u32,
    pub max_scripts: u32,
    pub max_sessions: u32,
    pub max_size: u64,
}

/// Builds a [`Plan`] filled with random-but-plausible data, overridable
/// field by field, for use in tests.
#[cfg(test)]
pub(crate) struct FakePlan {
    plan: Plan,
}

#[cfg(test)]
impl FakePlan {
    pub(crate) fn new() -> Self {
        Self {
            plan: Plan {
                id: crate::testing::random_hex(8),
                max_users: crate::testing::random_u64(10) as u32 + 1,
                max_scripts: crate::testing::random_u64(50) as u32 + 1,
                max_sessions: crate::testing::random_u64(10) as u32 + 1,
                max_size: crate::testing::random_u64(1 << 30) + 1,
            },
        }
    }

    pub(crate) fn with_id(mut self, id: &str) -> Self {
        self.plan.id = id.to_string();
        self
    }

    pub(crate) fn with_max_users(mut self, max_users: u32) -> Self {
        self.plan.max_users = max_users;
        self
    }

    pub(crate) fn with_max_scripts(mut self, max_scripts: u32) -> Self {
        self.plan.max_scripts = max_scripts;
        self
    }

    pub(crate) fn with_max_sessions(mut self, max_sessions: u32) -> Self {
        self.plan.max_sessions = max_sessions;
        self
    }

    pub(crate) fn with_max_size(mut self, max_size: u64) -> Self {
        self.plan.max_size = max_size;
        self
    }

    pub(crate) fn build(self) -> Plan {
        self.plan
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn with_methods_override_defaults() {
        let plan = FakePlan::new()
            .with_id("basic")
            .with_max_users(1)
            .with_max_scripts(20)
            .with_max_sessions(3)
            .with_max_size(100)
            .build();

        assert_eq!(
            plan,
            Plan {
                id: "basic".to_string(),
                max_users: 1,
                max_scripts: 20,
                max_sessions: 3,
                max_size: 100,
            }
        );
    }
}
