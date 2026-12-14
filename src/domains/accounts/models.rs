use std::time::SystemTime;

use uuid::Uuid;

/// The billing/quota unit every user belongs to. Created for the user
/// holding it: at registration (see
/// `users::UsersService::finish_registration`), or when it's moved out of
/// another account (`users::UsersService::move_to_account`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub(super) id: Uuid,
    /// The total size, in bytes, of everything stored by this account's
    /// users. `0` at account creation, bounded by its plan's
    /// [`crate::domains::plans::Plan::max_size`].
    pub(super) total_size: u64,
    /// The id of the account's [`crate::domains::plans::Plan`], bounding
    /// its quotas.
    pub(super) plan_id: String,
    pub(super) created_at: SystemTime,
    /// The user holding this account (a `users::Role::AccountHolder` or
    /// `users::Role::Admin`): deleting it deletes the account.
    pub(super) principal_user_id: Uuid,
}

impl Account {
    pub fn id(&self) -> Uuid {
        self.id
    }

    pub fn total_size(&self) -> u64 {
        self.total_size
    }

    pub fn plan_id(&self) -> &str {
        &self.plan_id
    }

    pub fn principal_user_id(&self) -> Uuid {
        self.principal_user_id
    }

    pub fn created_at(&self) -> SystemTime {
        self.created_at
    }
}

/// Input to [`super::AccountsService::create`]. Not validated: neither
/// field is client-supplied — `principal_user_id` is the id
/// `users::DefaultUsersService::finish_registration` generates for the user
/// it's about to create, or the user `move_to_account` moves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAccount {
    pub principal_user_id: Uuid,
    /// The id of the [`crate::domains::plans::Plan`] the account starts on,
    /// chosen by `users::DefaultUsersService` (from the principal user's
    /// role at registration), never client-supplied.
    pub plan_id: String,
}

/// Input to [`super::AccountsService::fetch_by_id`]. Not validated:
/// `account_id` is never client-supplied, only ever read back from an
/// already-persisted [`crate::domains::users::User`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchAccountById {
    pub account_id: Uuid,
}

/// Input to [`super::AccountsService::fetch_plan`]. Not validated, for the
/// same reason as [`FetchAccountById`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchAccountPlan {
    pub account_id: Uuid,
}

/// Input to [`super::AccountsService::reserve_size`]. Not validated:
/// `account_id` is read back from an already-persisted user, and
/// `delta_bytes` is computed server-side from the size of what's being
/// stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReserveSize {
    pub account_id: Uuid,
    pub delta_bytes: u64,
}

/// Input to [`super::AccountsService::add_size`]. Not validated, for the
/// same reason as [`ReserveSize`]: `delta_bytes` is a user's own
/// `total_size`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddSize {
    pub account_id: Uuid,
    pub delta_bytes: u64,
}

/// Input to [`super::AccountsService::delete`]. Not validated, for the same
/// reason as [`FetchAccountById`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteAccount {
    pub account_id: Uuid,
}

/// Input to [`super::AccountsService::list_by_ids`]. Not validated: the ids
/// are read back from already-persisted users.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListAccountsByIds {
    pub account_ids: Vec<Uuid>,
}

/// Input to [`super::AccountsService::set_plan`]. Not validated here: only
/// reachable through `admin::AdminService::set_account_plan`, which
/// validates its own input first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetAccountPlan {
    pub account_id: Uuid,
    pub plan_id: String,
}

/// Input to [`super::AccountsService::list`]. Not validated here: only
/// reachable through `admin::AdminService::list_accounts`, which validates
/// its own input first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListAccounts {
    pub offset: u64,
    pub limit: u32,
    /// Only lists accounts on this plan.
    pub plan_id: Option<String>,
}

/// A page of accounts returned by [`super::AccountsService::list`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountsPage {
    pub accounts: Vec<Account>,
    /// How many accounts match the listing in total, across every page.
    pub total: u64,
}

/// Input to [`super::AccountsService::release_size`]. Not validated, for
/// the same reason as [`ReserveSize`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseSize {
    pub account_id: Uuid,
    pub delta_bytes: u64,
}

/// Server-wide account counters, returned by
/// [`super::AccountsService::stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountsStats {
    pub account_count: u64,
    /// Total size, in bytes, of everything stored by every account.
    pub total_size: u64,
}

/// Builds an [`Account`] filled with random-but-plausible data, overridable
/// field by field, for use in tests.
#[cfg(test)]
pub(crate) struct FakeAccount {
    account: Account,
}

#[cfg(test)]
impl FakeAccount {
    pub(crate) fn new() -> Self {
        Self {
            account: Account {
                id: Uuid::now_v7(),
                total_size: crate::testing::random_u64(1 << 30),
                plan_id: crate::testing::random_hex(8),
                created_at: crate::testing::random_past_time(),
                principal_user_id: Uuid::now_v7(),
            },
        }
    }

    pub(crate) fn with_id(mut self, id: Uuid) -> Self {
        self.account.id = id;
        self
    }

    pub(crate) fn with_total_size(mut self, total_size: u64) -> Self {
        self.account.total_size = total_size;
        self
    }

    pub(crate) fn with_plan_id(mut self, plan_id: &str) -> Self {
        self.account.plan_id = plan_id.to_string();
        self
    }

    pub(crate) fn with_created_at(mut self, created_at: SystemTime) -> Self {
        self.account.created_at = created_at;
        self
    }

    pub(crate) fn with_principal_user_id(mut self, principal_user_id: Uuid) -> Self {
        self.account.principal_user_id = principal_user_id;
        self
    }

    pub(crate) fn build(self) -> Account {
        self.account
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn with_methods_override_defaults() {
        let id = Uuid::now_v7();
        let principal_user_id = Uuid::now_v7();
        let created_at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);

        let account = FakeAccount::new()
            .with_id(id)
            .with_total_size(42)
            .with_plan_id("basic")
            .with_created_at(created_at)
            .with_principal_user_id(principal_user_id)
            .build();

        assert_eq!(
            account,
            Account {
                id,
                total_size: 42,
                plan_id: "basic".to_string(),
                created_at,
                principal_user_id,
            }
        );
    }
}
