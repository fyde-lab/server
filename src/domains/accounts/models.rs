use std::time::SystemTime;

use uuid::Uuid;

/// An account's subscription plan. Every account starts on [`Plan::Free`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Plan {
    #[default]
    Free,
}

impl Plan {
    fn as_str(&self) -> &'static str {
        match self {
            Plan::Free => "free",
        }
    }
}

impl std::fmt::Display for Plan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for Plan {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "free" => Ok(Plan::Free),
            other => Err(format!("unknown plan: {other}")),
        }
    }
}

/// The billing/quota unit every user belongs to. Created alongside its
/// first user at registration (see
/// `users::UsersService::finish_registration`), which becomes the account's
/// principal user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub(super) id: Uuid,
    /// The total size, in bytes, of everything stored by this account's
    /// users. `0` at account creation.
    pub(super) total_size: u64,
    /// Upper bound on `total_size`, in bytes, or `None` for no limit.
    pub(super) max_size: Option<u64>,
    pub(super) plan: Plan,
    pub(super) created_at: SystemTime,
    /// The user owning this account: the one whose registration created it.
    pub(super) principal_user_id: Uuid,
}

impl Account {
    pub fn id(&self) -> Uuid {
        self.id
    }

    /// Only read by tests today — production code never needs an account's
    /// principal back.
    #[cfg(test)]
    pub fn principal_user_id(&self) -> Uuid {
        self.principal_user_id
    }

    /// Only read by tests today.
    #[cfg(test)]
    pub fn created_at(&self) -> SystemTime {
        self.created_at
    }
}

/// Input to [`super::AccountsService::create`]. Not validated:
/// `principal_user_id` is never client-supplied — it's the id
/// `users::DefaultUsersService::finish_registration` generates for the user
/// it's about to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAccount {
    pub principal_user_id: Uuid,
}

/// Input to [`super::AccountsService::fetch_by_id`]. Not validated:
/// `account_id` is never client-supplied, only ever read back from an
/// already-persisted [`crate::domains::users::User`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchAccountById {
    pub account_id: Uuid,
}

/// Input to [`super::AccountsService::delete`]. Not validated, for the same
/// reason as [`FetchAccountById`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteAccount {
    pub account_id: Uuid,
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
                max_size: crate::testing::random_bool().then(|| 1 << 30),
                plan: Plan::Free,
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

    pub(crate) fn with_max_size(mut self, max_size: Option<u64>) -> Self {
        self.account.max_size = max_size;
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
    fn plan_round_trips_through_its_string_form() {
        assert_eq!("free".parse::<Plan>().unwrap(), Plan::Free);
        assert_eq!(Plan::Free.to_string(), "free");
        assert!("gold".parse::<Plan>().is_err());
    }

    #[test]
    fn plan_defaults_to_free() {
        assert_eq!(Plan::default(), Plan::Free);
    }

    #[test]
    fn with_methods_override_defaults() {
        let id = Uuid::now_v7();
        let principal_user_id = Uuid::now_v7();
        let created_at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);

        let account = FakeAccount::new()
            .with_id(id)
            .with_total_size(42)
            .with_max_size(Some(100))
            .with_created_at(created_at)
            .with_principal_user_id(principal_user_id)
            .build();

        assert_eq!(
            account,
            Account {
                id,
                total_size: 42,
                max_size: Some(100),
                plan: Plan::Free,
                created_at,
                principal_user_id,
            }
        );
    }
}
