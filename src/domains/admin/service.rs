use std::sync::Arc;

use async_trait::async_trait;
use validator::{Validate, ValidationErrors};

use super::{AdminError, AdminService, Result, SetAccountPlan, Stats};
use crate::domains::accounts::{self, AccountsError, AccountsService};
use crate::domains::changelog;
use crate::domains::plans::{Plan, PlansService};
use crate::domains::scripts::ScriptsService;
use crate::domains::sessions::SessionsService;
use crate::domains::users::UsersService;
fn invalid_input(errors: ValidationErrors) -> AdminError {
    AdminError::InvalidInput(errors.to_string())
}

/// Wraps another domain's failure as an [`AdminError::Storage`], prefixed
/// with what was being attempted.
fn storage_err<E: std::fmt::Display>(
    context: impl std::fmt::Display,
) -> impl FnOnce(E) -> AdminError {
    move |err| AdminError::Storage(format!("{context}: {err}"))
}

/// The default [`AdminService`] implementation: validates each request,
/// delegating everything else to the other domains' services.
pub struct DefaultAdminService {
    users: Arc<dyn UsersService>,
    accounts: Arc<dyn AccountsService>,
    plans: Arc<dyn PlansService>,
    sessions: Arc<dyn SessionsService>,
    scripts: Arc<dyn ScriptsService>,
    changelog: Arc<dyn changelog::Service>,
}

impl DefaultAdminService {
    pub fn new(
        users: Arc<dyn UsersService>,
        accounts: Arc<dyn AccountsService>,
        plans: Arc<dyn PlansService>,
        sessions: Arc<dyn SessionsService>,
        scripts: Arc<dyn ScriptsService>,
        changelog: Arc<dyn changelog::Service>,
    ) -> Self {
        Self {
            users,
            accounts,
            plans,
            sessions,
            scripts,
            changelog,
        }
    }
}

#[async_trait]
impl AdminService for DefaultAdminService {
    async fn stats(&self) -> Result<Stats> {
        let users = self
            .users
            .stats()
            .await
            .map_err(storage_err("failed to count users"))?;
        let accounts = self
            .accounts
            .stats()
            .await
            .map_err(storage_err("failed to count accounts"))?;
        let open_session_count = self
            .sessions
            .count()
            .await
            .map_err(storage_err("failed to count sessions"))?;
        let scripts = self
            .scripts
            .stats()
            .await
            .map_err(storage_err("failed to count scripts"))?;
        let changelog_entry_count = self
            .changelog
            .count()
            .await
            .map_err(storage_err("failed to count changelog entries"))?;

        Ok(Stats {
            user_count: users.user_count,
            admin_count: users.admin_count,
            account_count: accounts.account_count,
            open_session_count,
            script_count: scripts.script_count,
            public_script_count: scripts.public_script_count,
            changelog_entry_count,
            total_size: accounts.total_size,
        })
    }

    async fn list_plans(&self) -> Result<Vec<Plan>> {
        self.plans
            .list()
            .await
            .map_err(storage_err("failed to list plans"))
    }

    async fn set_account_plan(&self, input: SetAccountPlan) -> Result<()> {
        input.validate().map_err(invalid_input)?;
        let SetAccountPlan {
            account_id,
            plan_id,
        } = input;

        self.accounts
            .set_plan(accounts::SetAccountPlan {
                account_id,
                plan_id: plan_id.clone(),
            })
            .await
            .map_err(|err| match err {
                AccountsError::NotFound => AdminError::NotFound("account not found".to_string()),
                AccountsError::PlanNotFound => AdminError::NotFound("plan not found".to_string()),
                err => AdminError::Storage(format!(
                    "failed to move account {account_id} to plan {plan_id}: {err}"
                )),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::accounts::{AccountsStats, MockAccountsService};
    use crate::domains::changelog::MockService as MockChangelogService;
    use crate::domains::plans::{FakePlan, MockPlansService};
    use crate::domains::scripts::{MockScriptsService, ScriptsStats};
    use crate::domains::sessions::MockSessionsService;
    use crate::domains::users::{MockUsersService, UsersStats};
    use mockall::predicate::*;
    use uuid::Uuid;

    /// Every dependency of [`DefaultAdminService`], as bare mocks each test
    /// sets its own expectations on.
    struct Mocks {
        users: MockUsersService,
        accounts: MockAccountsService,
        plans: MockPlansService,
        sessions: MockSessionsService,
        scripts: MockScriptsService,
        changelog: MockChangelogService,
    }

    impl Mocks {
        fn new() -> Self {
            Self {
                users: MockUsersService::new(),
                accounts: MockAccountsService::new(),
                plans: MockPlansService::new(),
                sessions: MockSessionsService::new(),
                scripts: MockScriptsService::new(),
                changelog: MockChangelogService::new(),
            }
        }

        fn service(self) -> DefaultAdminService {
            DefaultAdminService::new(
                Arc::new(self.users),
                Arc::new(self.accounts),
                Arc::new(self.plans),
                Arc::new(self.sessions),
                Arc::new(self.scripts),
                Arc::new(self.changelog),
            )
        }
    }

    #[tokio::test]
    async fn stats_gathers_every_domains_counters() {
        // Init
        let mut mocks = Mocks::new();

        // Mocks
        mocks.users.expect_stats().times(1).return_once(|| {
            Ok(UsersStats {
                user_count: 10,
                admin_count: 2,
            })
        });
        mocks.accounts.expect_stats().times(1).return_once(|| {
            Ok(AccountsStats {
                account_count: 9,
                total_size: 4096,
            })
        });
        mocks.sessions.expect_count().times(1).return_once(|| Ok(7));
        mocks.scripts.expect_stats().times(1).return_once(|| {
            Ok(ScriptsStats {
                script_count: 5,
                public_script_count: 3,
            })
        });
        mocks
            .changelog
            .expect_count()
            .times(1)
            .return_once(|| Ok(42));

        // Run
        let stats = mocks.service().stats().await.unwrap();

        // Asserts
        assert_eq!(
            stats,
            Stats {
                user_count: 10,
                admin_count: 2,
                account_count: 9,
                open_session_count: 7,
                script_count: 5,
                public_script_count: 3,
                changelog_entry_count: 42,
                total_size: 4096,
            }
        );
    }

    #[tokio::test]
    async fn lists_every_plan() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let plans = vec![FakePlan::new().build(), FakePlan::new().build()];

        // Mocks
        let returned = plans.clone();
        mocks
            .plans
            .expect_list()
            .times(1)
            .return_once(move || Ok(returned));

        // Run
        let listed = mocks.service().list_plans().await.unwrap();

        // Asserts
        assert_eq!(listed, plans);
    }

    #[tokio::test]
    async fn sets_an_accounts_plan() {
        // Init
        let mut mocks = Mocks::new();
        let account_id = Uuid::now_v7();

        // Mocks
        mocks
            .accounts
            .expect_set_plan()
            .with(eq(accounts::SetAccountPlan {
                account_id,
                plan_id: "basic".to_string(),
            }))
            .times(1)
            .return_once(|_| Ok(()));

        // Run
        mocks
            .service()
            .set_account_plan(SetAccountPlan {
                account_id,
                plan_id: "basic".to_string(),
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn setting_an_unknown_plan_fails_with_not_found() {
        // Init
        let mut mocks = Mocks::new();

        // Mocks
        mocks
            .accounts
            .expect_set_plan()
            .times(1)
            .return_once(|_| Err(AccountsError::PlanNotFound));

        // Run
        let err = mocks
            .service()
            .set_account_plan(SetAccountPlan {
                account_id: Uuid::now_v7(),
                plan_id: "gold".to_string(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AdminError::NotFound(_)));
    }

    #[tokio::test]
    async fn setting_an_empty_plan_id_fails_validation() {
        let err = Mocks::new()
            .service()
            .set_account_plan(SetAccountPlan {
                account_id: Uuid::now_v7(),
                plan_id: String::new(),
            })
            .await
            .unwrap_err();

        assert!(matches!(err, AdminError::InvalidInput(_)));
    }
}
