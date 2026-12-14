use std::sync::Arc;

use async_trait::async_trait;

use crate::domains::plans::{FetchPlanById, Plan, PlansService};
use crate::tools::{clock::ClockProvider, transactor::Transactor, uuid::UuidProvider};

use super::{
    Account, AccountsError, AccountsPage, AccountsService, AccountsStats, AddSize, DeleteAccount,
    FetchAccountById, FetchAccountPlan, ListAccounts, ListAccountsByIds, NewAccount, ReleaseSize,
    ReserveSize, Result, SetAccountPlan, storage_postgres::AccountsStorage,
};

/// The default [`AccountsService`] implementation: generates account ids,
/// applies the defaults every new account starts with, and enforces each
/// account's plan quotas, delegating persistence to an injected
/// [`AccountsStorage`] (through an injected [`Transactor`] where several
/// storage calls must be atomic) and plan lookups to an injected
/// [`PlansService`].
pub struct DefaultAccountsService {
    storage: Arc<dyn AccountsStorage>,
    plans: Arc<dyn PlansService>,
    uuid_provider: Arc<dyn UuidProvider>,
    clock_provider: Arc<dyn ClockProvider>,
    transactor: Arc<dyn Transactor>,
}

impl DefaultAccountsService {
    pub fn new(
        storage: Arc<dyn AccountsStorage>,
        plans: Arc<dyn PlansService>,
        uuid_provider: Arc<dyn UuidProvider>,
        clock_provider: Arc<dyn ClockProvider>,
        transactor: Arc<dyn Transactor>,
    ) -> Self {
        Self {
            storage,
            plans,
            uuid_provider,
            clock_provider,
            transactor,
        }
    }

    /// Resolves `account`'s plan. A missing plan is a storage error rather
    /// than [`AccountsError::NotFound`]: `accounts.plan_id` is a foreign key
    /// to `plans`, so it means the data is inconsistent, not that the
    /// caller asked for something that doesn't exist.
    async fn plan_of(&self, account: &Account) -> Result<Plan> {
        self.plans
            .fetch_by_id(FetchPlanById {
                plan_id: account.plan_id.clone(),
            })
            .await
            .map_err(|err| {
                AccountsError::Storage(format!(
                    "failed to fetch plan {} of account {}: {err}",
                    account.plan_id, account.id
                ))
            })?
            .ok_or_else(|| {
                AccountsError::Storage(format!(
                    "account {} references unknown plan {}",
                    account.id, account.plan_id
                ))
            })
    }
}

#[async_trait]
impl AccountsService for DefaultAccountsService {
    async fn create(&self, input: NewAccount) -> Result<Account> {
        let NewAccount {
            principal_user_id,
            plan_id,
        } = input;

        let account = Account {
            id: self.uuid_provider.generate(),
            total_size: 0,
            plan_id,
            created_at: self.clock_provider.now(),
            principal_user_id,
        };

        self.storage.insert(&account).await?;

        Ok(account)
    }

    async fn fetch_by_id(&self, input: FetchAccountById) -> Result<Option<Account>> {
        self.storage.fetch_by_id(input.account_id).await
    }

    async fn fetch_plan(&self, input: FetchAccountPlan) -> Result<Plan> {
        let account = self
            .storage
            .fetch_by_id(input.account_id)
            .await?
            .ok_or(AccountsError::NotFound)?;

        self.plan_of(&account).await
    }

    async fn reserve_size(&self, input: ReserveSize) -> Result<()> {
        let ReserveSize {
            account_id,
            delta_bytes,
        } = input;

        // Read-check-write in one transaction, so two concurrent
        // reservations can't both pass the check against the same total.
        self.transactor
            .transaction(async {
                let account = self
                    .storage
                    .fetch_by_id(account_id)
                    .await?
                    .ok_or(AccountsError::NotFound)?;
                let plan = self.plan_of(&account).await?;

                let new_total = account.total_size.saturating_add(delta_bytes);
                if new_total > plan.max_size() {
                    return Err(AccountsError::SizeQuotaExceeded(format!(
                        "storing {delta_bytes} more bytes would bring account {account_id} to {new_total} bytes, over its {} plan's {}-byte limit",
                        plan.id(),
                        plan.max_size()
                    )));
                }

                self.storage
                    .add_to_total_size(account_id, delta_bytes)
                    .await
            })
            .await
    }

    async fn add_size(&self, input: AddSize) -> Result<()> {
        self.storage
            .add_to_total_size(input.account_id, input.delta_bytes)
            .await
    }

    async fn delete(&self, input: DeleteAccount) -> Result<()> {
        if self.storage.delete(input.account_id).await? {
            Ok(())
        } else {
            Err(AccountsError::NotFound)
        }
    }

    async fn list_by_ids(&self, input: ListAccountsByIds) -> Result<Vec<Account>> {
        if input.account_ids.is_empty() {
            return Ok(Vec::new());
        }
        self.storage.list_by_ids(&input.account_ids).await
    }

    async fn set_plan(&self, input: SetAccountPlan) -> Result<()> {
        let SetAccountPlan {
            account_id,
            plan_id,
        } = input;

        self.plans
            .fetch_by_id(FetchPlanById {
                plan_id: plan_id.clone(),
            })
            .await
            .map_err(|err| {
                AccountsError::Storage(format!("failed to fetch plan {plan_id}: {err}"))
            })?
            .ok_or(AccountsError::PlanNotFound)?;

        if self.storage.set_plan(account_id, &plan_id).await? {
            Ok(())
        } else {
            Err(AccountsError::NotFound)
        }
    }

    async fn release_size(&self, input: ReleaseSize) -> Result<()> {
        self.storage
            .release_size(input.account_id, input.delta_bytes)
            .await
    }

    async fn stats(&self) -> Result<AccountsStats> {
        let (account_count, total_size) = self.storage.stats().await?;
        Ok(AccountsStats {
            account_count,
            total_size,
        })
    }

    async fn list(&self, input: ListAccounts) -> Result<AccountsPage> {
        let (accounts, total) = self.storage.list(&input).await?;
        Ok(AccountsPage { accounts, total })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::accounts::FakeAccount;
    use crate::domains::accounts::storage_postgres::MockAccountsStorage;
    use crate::domains::plans::{FakePlan, MockPlansService, PlansError};
    use crate::tools::clock::MockClockProvider;
    use crate::tools::transactor::FakeTransactor;
    use crate::tools::uuid::MockUuidProvider;
    use mockall::predicate::*;
    use uuid::Uuid;

    fn service(
        storage: MockAccountsStorage,
        uuid_provider: MockUuidProvider,
        clock_provider: MockClockProvider,
    ) -> DefaultAccountsService {
        service_with_plans(
            storage,
            MockPlansService::new(),
            uuid_provider,
            clock_provider,
            Arc::new(FakeTransactor::new()),
        )
    }

    fn service_with_plans(
        storage: MockAccountsStorage,
        plans: MockPlansService,
        uuid_provider: MockUuidProvider,
        clock_provider: MockClockProvider,
        transactor: Arc<FakeTransactor>,
    ) -> DefaultAccountsService {
        DefaultAccountsService::new(
            Arc::new(storage),
            Arc::new(plans),
            Arc::new(uuid_provider),
            Arc::new(clock_provider),
            transactor,
        )
    }

    /// A storage mock returning `account` from `fetch_by_id`, and a plans
    /// mock returning `plan` for `account`'s plan id.
    fn account_on_plan(account: &Account, plan: &Plan) -> (MockAccountsStorage, MockPlansService) {
        let mut storage = MockAccountsStorage::new();
        let mut plans = MockPlansService::new();

        let returned = account.clone();
        storage
            .expect_fetch_by_id()
            .with(eq(account.id()))
            .times(1)
            .return_once(move |_| Ok(Some(returned)));
        let returned = plan.clone();
        plans
            .expect_fetch_by_id()
            .with(eq(FetchPlanById {
                plan_id: account.plan_id.clone(),
            }))
            .times(1)
            .return_once(move |_| Ok(Some(returned)));

        (storage, plans)
    }

    #[tokio::test]
    async fn creates_an_account_on_the_given_plan_with_nothing_stored() {
        // Init
        let mut storage = MockAccountsStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut clock_provider = MockClockProvider::new();

        // Variables
        let account = FakeAccount::new()
            .with_total_size(0)
            .with_plan_id("basic")
            .build();

        // Mocks
        uuid_provider
            .expect_generate()
            .times(1)
            .return_const(account.id());
        clock_provider
            .expect_now()
            .times(1)
            .return_const(account.created_at());
        storage
            .expect_insert()
            .with(eq(account.clone()))
            .times(1)
            .return_once(|_| Ok(()));

        // Run
        let created = service(storage, uuid_provider, clock_provider)
            .create(NewAccount {
                principal_user_id: account.principal_user_id(),
                plan_id: "basic".to_string(),
            })
            .await
            .unwrap();

        // Asserts
        assert_eq!(created, account);
        assert_eq!(created.plan_id, "basic");
    }

    #[tokio::test]
    async fn create_propagates_a_storage_failure() {
        // Init
        let mut storage = MockAccountsStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut clock_provider = MockClockProvider::new();

        // Mocks
        uuid_provider
            .expect_generate()
            .times(1)
            .return_const(Uuid::now_v7());
        clock_provider
            .expect_now()
            .times(1)
            .return_const(std::time::SystemTime::now());
        storage
            .expect_insert()
            .times(1)
            .return_once(|_| Err(AccountsError::Storage("boom".to_string())));

        // Run
        let err = service(storage, uuid_provider, clock_provider)
            .create(NewAccount {
                principal_user_id: Uuid::now_v7(),
                plan_id: "free".to_string(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AccountsError::Storage(_)));
    }

    #[tokio::test]
    async fn fetches_an_account_by_id() {
        // Init
        let mut storage = MockAccountsStorage::new();

        // Variables
        let account = FakeAccount::new().build();

        // Mocks
        let returned = account.clone();
        storage
            .expect_fetch_by_id()
            .with(eq(account.id()))
            .times(1)
            .return_once(move |_| Ok(Some(returned)));

        // Run
        let fetched = service(storage, MockUuidProvider::new(), MockClockProvider::new())
            .fetch_by_id(FetchAccountById {
                account_id: account.id(),
            })
            .await
            .unwrap();

        // Asserts
        assert_eq!(fetched, Some(account));
    }

    #[tokio::test]
    async fn fetching_an_unknown_account_returns_none() {
        // Init
        let mut storage = MockAccountsStorage::new();
        let account_id = Uuid::now_v7();

        // Mocks
        storage
            .expect_fetch_by_id()
            .with(eq(account_id))
            .times(1)
            .return_once(|_| Ok(None));

        // Run
        let fetched = service(storage, MockUuidProvider::new(), MockClockProvider::new())
            .fetch_by_id(FetchAccountById { account_id })
            .await
            .unwrap();

        // Asserts
        assert_eq!(fetched, None);
    }

    #[tokio::test]
    async fn fetches_an_accounts_plan() {
        // Init
        let account = FakeAccount::new().build();
        let plan = FakePlan::new().with_id(&account.plan_id).build();
        let (storage, plans) = account_on_plan(&account, &plan);

        // Run
        let fetched = service_with_plans(
            storage,
            plans,
            MockUuidProvider::new(),
            MockClockProvider::new(),
            Arc::new(FakeTransactor::new()),
        )
        .fetch_plan(FetchAccountPlan {
            account_id: account.id(),
        })
        .await
        .unwrap();

        // Asserts
        assert_eq!(fetched, plan);
    }

    #[tokio::test]
    async fn fetching_the_plan_of_an_unknown_account_fails_with_not_found() {
        // Init
        let mut storage = MockAccountsStorage::new();

        // Mocks
        storage
            .expect_fetch_by_id()
            .times(1)
            .return_once(|_| Ok(None));

        // Run
        let err = service(storage, MockUuidProvider::new(), MockClockProvider::new())
            .fetch_plan(FetchAccountPlan {
                account_id: Uuid::now_v7(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AccountsError::NotFound));
    }

    #[tokio::test]
    async fn fetching_a_plan_that_doesnt_exist_fails_with_a_storage_error() {
        // Init
        let mut storage = MockAccountsStorage::new();
        let mut plans = MockPlansService::new();

        // Variables
        let account = FakeAccount::new().build();

        // Mocks
        let returned = account.clone();
        storage
            .expect_fetch_by_id()
            .times(1)
            .return_once(move |_| Ok(Some(returned)));
        plans
            .expect_fetch_by_id()
            .times(1)
            .return_once(|_| Ok(None));

        // Run
        let err = service_with_plans(
            storage,
            plans,
            MockUuidProvider::new(),
            MockClockProvider::new(),
            Arc::new(FakeTransactor::new()),
        )
        .fetch_plan(FetchAccountPlan {
            account_id: account.id(),
        })
        .await
        .unwrap_err();

        // Asserts
        assert!(matches!(err, AccountsError::Storage(_)));
    }

    #[tokio::test]
    async fn fetching_a_plan_propagates_a_plans_failure() {
        // Init
        let mut storage = MockAccountsStorage::new();
        let mut plans = MockPlansService::new();

        // Variables
        let account = FakeAccount::new().build();

        // Mocks
        let returned = account.clone();
        storage
            .expect_fetch_by_id()
            .times(1)
            .return_once(move |_| Ok(Some(returned)));
        plans
            .expect_fetch_by_id()
            .times(1)
            .return_once(|_| Err(PlansError::Storage("boom".to_string())));

        // Run
        let err = service_with_plans(
            storage,
            plans,
            MockUuidProvider::new(),
            MockClockProvider::new(),
            Arc::new(FakeTransactor::new()),
        )
        .fetch_plan(FetchAccountPlan {
            account_id: account.id(),
        })
        .await
        .unwrap_err();

        // Asserts
        assert!(matches!(err, AccountsError::Storage(_)));
    }

    #[tokio::test]
    async fn reserves_size_within_the_plans_limit() {
        // Init
        let account = FakeAccount::new().with_total_size(60).build();
        let plan = FakePlan::new()
            .with_id(&account.plan_id)
            .with_max_size(100)
            .build();
        let (mut storage, plans) = account_on_plan(&account, &plan);
        let transactor = Arc::new(FakeTransactor::new());

        // Mocks
        storage
            .expect_add_to_total_size()
            .with(eq(account.id()), eq(40))
            .times(1)
            .return_once(|_, _| Ok(()));

        // Run
        service_with_plans(
            storage,
            plans,
            MockUuidProvider::new(),
            MockClockProvider::new(),
            transactor.clone(),
        )
        .reserve_size(ReserveSize {
            account_id: account.id(),
            delta_bytes: 40,
        })
        .await
        .unwrap();

        // Asserts
        assert_eq!(transactor.commits(), 1);
    }

    #[tokio::test]
    async fn reserving_size_over_the_plans_limit_fails_without_reserving_anything() {
        // Init
        let account = FakeAccount::new().with_total_size(60).build();
        let plan = FakePlan::new()
            .with_id(&account.plan_id)
            .with_max_size(100)
            .build();
        // No `expect_add_to_total_size()`: nothing must be reserved.
        let (storage, plans) = account_on_plan(&account, &plan);
        let transactor = Arc::new(FakeTransactor::new());

        // Run
        let err = service_with_plans(
            storage,
            plans,
            MockUuidProvider::new(),
            MockClockProvider::new(),
            transactor.clone(),
        )
        .reserve_size(ReserveSize {
            account_id: account.id(),
            delta_bytes: 41,
        })
        .await
        .unwrap_err();

        // Asserts
        assert!(matches!(err, AccountsError::SizeQuotaExceeded(_)));
        assert_eq!(transactor.rollbacks(), 1);
    }

    #[tokio::test]
    async fn reserving_size_for_an_unknown_account_fails_with_not_found() {
        // Init
        let mut storage = MockAccountsStorage::new();

        // Mocks
        storage
            .expect_fetch_by_id()
            .times(1)
            .return_once(|_| Ok(None));

        // Run
        let err = service(storage, MockUuidProvider::new(), MockClockProvider::new())
            .reserve_size(ReserveSize {
                account_id: Uuid::now_v7(),
                delta_bytes: 1,
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AccountsError::NotFound));
    }

    #[tokio::test]
    async fn deletes_an_account() {
        // Init
        let mut storage = MockAccountsStorage::new();
        let account_id = Uuid::now_v7();

        // Mocks
        storage
            .expect_delete()
            .with(eq(account_id))
            .times(1)
            .return_once(|_| Ok(true));

        // Run
        service(storage, MockUuidProvider::new(), MockClockProvider::new())
            .delete(DeleteAccount { account_id })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn deleting_an_unknown_account_fails_with_not_found() {
        // Init
        let mut storage = MockAccountsStorage::new();
        let account_id = Uuid::now_v7();

        // Mocks
        storage
            .expect_delete()
            .with(eq(account_id))
            .times(1)
            .return_once(|_| Ok(false));

        // Run
        let err = service(storage, MockUuidProvider::new(), MockClockProvider::new())
            .delete(DeleteAccount { account_id })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AccountsError::NotFound));
    }

    #[tokio::test]
    async fn deleting_an_account_with_users_fails_with_has_users() {
        // Init
        let mut storage = MockAccountsStorage::new();
        let account_id = Uuid::now_v7();

        // Mocks
        storage
            .expect_delete()
            .with(eq(account_id))
            .times(1)
            .return_once(|_| Err(AccountsError::HasUsers));

        // Run
        let err = service(storage, MockUuidProvider::new(), MockClockProvider::new())
            .delete(DeleteAccount { account_id })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AccountsError::HasUsers));
    }

    #[tokio::test]
    async fn lists_accounts_by_ids() {
        // Init
        let mut storage = MockAccountsStorage::new();

        // Variables
        let accounts = vec![FakeAccount::new().build(), FakeAccount::new().build()];
        let ids: Vec<Uuid> = accounts.iter().map(Account::id).collect();

        // Mocks
        let returned = accounts.clone();
        storage
            .expect_list_by_ids()
            .withf({
                let ids = ids.clone();
                move |requested| requested == ids.as_slice()
            })
            .times(1)
            .return_once(move |_| Ok(returned));

        // Run
        let listed = service(storage, MockUuidProvider::new(), MockClockProvider::new())
            .list_by_ids(ListAccountsByIds { account_ids: ids })
            .await
            .unwrap();

        // Asserts
        assert_eq!(listed, accounts);
    }

    #[tokio::test]
    async fn listing_no_account_ids_skips_storage() {
        // No `expect_list_by_ids()`: storage must not be reached.
        let listed = service(
            MockAccountsStorage::new(),
            MockUuidProvider::new(),
            MockClockProvider::new(),
        )
        .list_by_ids(ListAccountsByIds {
            account_ids: Vec::new(),
        })
        .await
        .unwrap();

        assert!(listed.is_empty());
    }

    #[tokio::test]
    async fn sets_an_accounts_plan() {
        // Init
        let mut storage = MockAccountsStorage::new();
        let mut plans = MockPlansService::new();

        // Variables
        let account_id = Uuid::now_v7();
        let plan = FakePlan::new().with_id("basic").build();

        // Mocks
        plans
            .expect_fetch_by_id()
            .with(eq(FetchPlanById {
                plan_id: "basic".to_string(),
            }))
            .times(1)
            .return_once(move |_| Ok(Some(plan)));
        storage
            .expect_set_plan()
            .withf(move |id, plan_id| *id == account_id && plan_id == "basic")
            .times(1)
            .return_once(|_, _| Ok(true));

        // Run
        service_with_plans(
            storage,
            plans,
            MockUuidProvider::new(),
            MockClockProvider::new(),
            Arc::new(FakeTransactor::new()),
        )
        .set_plan(SetAccountPlan {
            account_id,
            plan_id: "basic".to_string(),
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn setting_an_unknown_plan_fails_with_plan_not_found() {
        // Init
        let mut plans = MockPlansService::new();

        // Mocks
        plans
            .expect_fetch_by_id()
            .times(1)
            .return_once(|_| Ok(None));
        // No `expect_set_plan()`: nothing must be updated.

        // Run
        let err = service_with_plans(
            MockAccountsStorage::new(),
            plans,
            MockUuidProvider::new(),
            MockClockProvider::new(),
            Arc::new(FakeTransactor::new()),
        )
        .set_plan(SetAccountPlan {
            account_id: Uuid::now_v7(),
            plan_id: "gold".to_string(),
        })
        .await
        .unwrap_err();

        // Asserts
        assert!(matches!(err, AccountsError::PlanNotFound));
    }

    #[tokio::test]
    async fn setting_the_plan_of_an_unknown_account_fails_with_not_found() {
        // Init
        let mut storage = MockAccountsStorage::new();
        let mut plans = MockPlansService::new();

        // Mocks
        let plan = FakePlan::new().build();
        plans
            .expect_fetch_by_id()
            .times(1)
            .return_once(move |_| Ok(Some(plan)));
        storage
            .expect_set_plan()
            .times(1)
            .return_once(|_, _| Ok(false));

        // Run
        let err = service_with_plans(
            storage,
            plans,
            MockUuidProvider::new(),
            MockClockProvider::new(),
            Arc::new(FakeTransactor::new()),
        )
        .set_plan(SetAccountPlan {
            account_id: Uuid::now_v7(),
            plan_id: "basic".to_string(),
        })
        .await
        .unwrap_err();

        // Asserts
        assert!(matches!(err, AccountsError::NotFound));
    }

    #[tokio::test]
    async fn releases_size() {
        // Init
        let mut storage = MockAccountsStorage::new();
        let account_id = Uuid::now_v7();

        // Mocks
        storage
            .expect_release_size()
            .with(eq(account_id), eq(42))
            .times(1)
            .return_once(|_, _| Ok(()));

        // Run
        service(storage, MockUuidProvider::new(), MockClockProvider::new())
            .release_size(ReleaseSize {
                account_id,
                delta_bytes: 42,
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn adds_size_without_checking_the_plan() {
        // Init: no plan is fetched, so a `MockPlansService` call would fail.
        let mut storage = MockAccountsStorage::new();
        let account_id = Uuid::now_v7();

        // Mocks
        storage
            .expect_add_to_total_size()
            .with(eq(account_id), eq(1 << 40))
            .times(1)
            .return_once(|_, _| Ok(()));

        // Run
        service(storage, MockUuidProvider::new(), MockClockProvider::new())
            .add_size(AddSize {
                account_id,
                delta_bytes: 1 << 40,
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn stats_count_accounts_and_sum_their_sizes() {
        // Init
        let mut storage = MockAccountsStorage::new();

        // Mocks
        storage
            .expect_stats()
            .times(1)
            .return_once(|| Ok((3, 1024)));

        // Run
        let stats = service(storage, MockUuidProvider::new(), MockClockProvider::new())
            .stats()
            .await
            .unwrap();

        // Asserts
        assert_eq!(
            stats,
            AccountsStats {
                account_count: 3,
                total_size: 1024
            }
        );
    }

    #[tokio::test]
    async fn lists_a_page_of_accounts() {
        // Init
        let mut storage = MockAccountsStorage::new();

        // Variables
        let accounts = vec![FakeAccount::new().build()];
        let input = ListAccounts {
            offset: 5,
            limit: 1,
            plan_id: Some("basic".to_string()),
        };

        // Mocks
        let returned = accounts.clone();
        storage
            .expect_list()
            .with(eq(input.clone()))
            .times(1)
            .return_once(move |_| Ok((returned, 6)));

        // Run
        let page = service(storage, MockUuidProvider::new(), MockClockProvider::new())
            .list(input)
            .await
            .unwrap();

        // Asserts
        assert_eq!(page, AccountsPage { accounts, total: 6 });
    }
}
