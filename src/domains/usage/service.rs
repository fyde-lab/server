use std::sync::Arc;

use async_trait::async_trait;

use crate::domains::accounts::{AccountsService, FetchAccountById, FetchAccountPlan};
use crate::domains::scripts::{CountAccountEnabledScripts, ScriptsService};
use crate::domains::sessions::{ListMyAccountSessions, SessionsService};
use crate::domains::users::{FetchUserById, UsersService};

use super::{AccountUsage, GetUsage, Result, UsageError, UsageService};

/// Wraps another domain's failure as a [`UsageError::Storage`], prefixed
/// with what was being attempted.
fn storage_err<E: std::fmt::Display>(
    context: impl std::fmt::Display,
) -> impl FnOnce(E) -> UsageError {
    move |err| UsageError::Storage(format!("{context}: {err}"))
}

/// The default [`UsageService`] implementation, reading each figure from
/// the domain that owns it.
pub struct DefaultUsageService {
    users: Arc<dyn UsersService>,
    accounts: Arc<dyn AccountsService>,
    sessions: Arc<dyn SessionsService>,
    scripts: Arc<dyn ScriptsService>,
}

impl DefaultUsageService {
    pub fn new(
        users: Arc<dyn UsersService>,
        accounts: Arc<dyn AccountsService>,
        sessions: Arc<dyn SessionsService>,
        scripts: Arc<dyn ScriptsService>,
    ) -> Self {
        Self {
            users,
            accounts,
            sessions,
            scripts,
        }
    }
}

#[async_trait]
impl UsageService for DefaultUsageService {
    async fn get(&self, input: GetUsage) -> Result<AccountUsage> {
        let GetUsage { user_id } = input;

        // The session the caller authenticated with references this user,
        // so a missing one means inconsistent data, not a bad request.
        let user = self
            .users
            .fetch_by_id(FetchUserById { user_id })
            .await
            .map_err(storage_err(format!("failed to fetch user {user_id}")))?
            .ok_or_else(|| UsageError::Storage(format!("user {user_id} not found")))?;
        let account_id = user.account_id();

        let account = self
            .accounts
            .fetch_by_id(FetchAccountById { account_id })
            .await
            .map_err(storage_err(format!("failed to fetch account {account_id}")))?
            .ok_or_else(|| {
                UsageError::Storage(format!(
                    "user {user_id} references unknown account {account_id}"
                ))
            })?;
        let plan = self
            .accounts
            .fetch_plan(FetchAccountPlan { account_id })
            .await
            .map_err(storage_err(format!(
                "failed to fetch the plan of account {account_id}"
            )))?;
        let open_sessions = self
            .sessions
            .list_my_account(ListMyAccountSessions { user_id })
            .await
            .map_err(storage_err(format!(
                "failed to list the sessions of account {account_id}"
            )))?
            .iter()
            // Admin sessions don't count toward the plan's session limit.
            .filter(|session| !session.is_admin())
            .count() as u64;
        let enabled_scripts = self
            .scripts
            .count_enabled_for_account(CountAccountEnabledScripts { account_id })
            .await
            .map_err(storage_err(format!(
                "failed to count the enabled scripts of account {account_id}"
            )))?;

        Ok(AccountUsage {
            plan,
            enabled_scripts,
            open_sessions,
            total_size: account.total_size(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::accounts::{FakeAccount, MockAccountsService};
    use crate::domains::plans::FakePlan;
    use crate::domains::scripts::{MockScriptsService, ScriptsError};
    use crate::domains::sessions::{FakeSession, MockSessionsService};
    use crate::domains::users::{FakeUser, MockUsersService};
    use mockall::predicate::*;
    use uuid::Uuid;

    /// Every dependency of [`DefaultUsageService`], as bare mocks each test
    /// sets its own expectations on.
    struct Mocks {
        users: MockUsersService,
        accounts: MockAccountsService,
        sessions: MockSessionsService,
        scripts: MockScriptsService,
    }

    impl Mocks {
        fn new() -> Self {
            Self {
                users: MockUsersService::new(),
                accounts: MockAccountsService::new(),
                sessions: MockSessionsService::new(),
                scripts: MockScriptsService::new(),
            }
        }

        fn service(self) -> DefaultUsageService {
            DefaultUsageService::new(
                Arc::new(self.users),
                Arc::new(self.accounts),
                Arc::new(self.sessions),
                Arc::new(self.scripts),
            )
        }
    }

    #[tokio::test]
    async fn gathers_the_accounts_plan_and_usage() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let account = FakeAccount::new().with_total_size(1234).build();
        let user = FakeUser::new().with_account_id(account.id()).build();
        let plan = FakePlan::new().build();
        // The admin session doesn't count toward the plan's session limit,
        // so it isn't reported either.
        let sessions = vec![
            FakeSession::new().with_user_id(user.id()).build(),
            FakeSession::new().build(),
            FakeSession::new()
                .with_user_id(user.id())
                .with_admin(true)
                .build(),
        ];

        // Mocks
        let returned = user.clone();
        mocks
            .users
            .expect_fetch_by_id()
            .with(eq(FetchUserById { user_id: user.id() }))
            .times(1)
            .return_once(move |_| Ok(Some(returned)));
        let returned = account.clone();
        mocks
            .accounts
            .expect_fetch_by_id()
            .with(eq(FetchAccountById {
                account_id: account.id(),
            }))
            .times(1)
            .return_once(move |_| Ok(Some(returned)));
        let returned = plan.clone();
        mocks
            .accounts
            .expect_fetch_plan()
            .with(eq(FetchAccountPlan {
                account_id: account.id(),
            }))
            .times(1)
            .return_once(move |_| Ok(returned));
        mocks
            .sessions
            .expect_list_my_account()
            .with(eq(ListMyAccountSessions { user_id: user.id() }))
            .times(1)
            .return_once(move |_| Ok(sessions));
        mocks
            .scripts
            .expect_count_enabled_for_account()
            .with(eq(CountAccountEnabledScripts {
                account_id: account.id(),
            }))
            .times(1)
            .return_once(|_| Ok(3));

        // Run
        let usage = mocks
            .service()
            .get(GetUsage { user_id: user.id() })
            .await
            .unwrap();

        // Asserts
        assert_eq!(
            usage,
            AccountUsage {
                plan,
                enabled_scripts: 3,
                open_sessions: 2,
                total_size: 1234,
            }
        );
    }

    #[tokio::test]
    async fn fails_for_an_unknown_user() {
        // Init
        let mut mocks = Mocks::new();

        // Mocks
        mocks
            .users
            .expect_fetch_by_id()
            .times(1)
            .return_once(|_| Ok(None));

        // Run
        let err = mocks
            .service()
            .get(GetUsage {
                user_id: Uuid::now_v7(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, UsageError::Storage(_)));
    }

    #[tokio::test]
    async fn wraps_another_domains_failure_with_context() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let account = FakeAccount::new().build();
        let user = FakeUser::new().with_account_id(account.id()).build();

        // Mocks
        mocks
            .users
            .expect_fetch_by_id()
            .return_once(move |_| Ok(Some(user)));
        mocks
            .accounts
            .expect_fetch_by_id()
            .return_once(move |_| Ok(Some(account)));
        mocks
            .accounts
            .expect_fetch_plan()
            .return_once(|_| Ok(FakePlan::new().build()));
        mocks
            .sessions
            .expect_list_my_account()
            .return_once(|_| Ok(vec![]));
        mocks
            .scripts
            .expect_count_enabled_for_account()
            .return_once(|_| Err(ScriptsError::Storage("boom".to_string())));

        // Run
        let err = mocks
            .service()
            .get(GetUsage {
                user_id: Uuid::now_v7(),
            })
            .await
            .unwrap_err();

        // Asserts
        let UsageError::Storage(message) = err;
        assert!(message.starts_with("failed to count the enabled scripts of account"));
        assert!(message.ends_with("boom"));
    }
}
