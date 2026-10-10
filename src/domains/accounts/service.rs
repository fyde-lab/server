use std::sync::Arc;

use async_trait::async_trait;

use crate::tools::{clock::ClockProvider, uuid::UuidProvider};

use super::{
    Account, AccountsError, AccountsService, DeleteAccount, FetchAccountById, NewAccount, Plan,
    Result, storage_sqlite::AccountsStorage,
};

/// The default [`AccountsService`] implementation: generates account ids and
/// applies the defaults every new account starts with, delegating
/// persistence to an injected [`AccountsStorage`].
pub struct DefaultAccountsService {
    storage: Arc<dyn AccountsStorage>,
    uuid_provider: Arc<dyn UuidProvider>,
    clock_provider: Arc<dyn ClockProvider>,
}

impl DefaultAccountsService {
    pub fn new(
        storage: Arc<dyn AccountsStorage>,
        uuid_provider: Arc<dyn UuidProvider>,
        clock_provider: Arc<dyn ClockProvider>,
    ) -> Self {
        Self {
            storage,
            uuid_provider,
            clock_provider,
        }
    }
}

#[async_trait]
impl AccountsService for DefaultAccountsService {
    async fn create(&self, input: NewAccount) -> Result<Account> {
        let NewAccount { principal_user_id } = input;

        let account = Account {
            id: self.uuid_provider.generate(),
            total_size: 0,
            max_size: None,
            plan: Plan::default(),
            created_at: self.clock_provider.now(),
            principal_user_id,
        };

        self.storage.insert(&account).await?;

        Ok(account)
    }

    async fn fetch_by_id(&self, input: FetchAccountById) -> Result<Option<Account>> {
        self.storage.fetch_by_id(input.account_id).await
    }

    async fn delete(&self, input: DeleteAccount) -> Result<()> {
        if self.storage.delete(input.account_id).await? {
            Ok(())
        } else {
            Err(AccountsError::NotFound)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::accounts::FakeAccount;
    use crate::domains::accounts::storage_sqlite::MockAccountsStorage;
    use crate::tools::clock::MockClockProvider;
    use crate::tools::uuid::MockUuidProvider;
    use mockall::predicate::*;
    use uuid::Uuid;

    fn service(
        storage: MockAccountsStorage,
        uuid_provider: MockUuidProvider,
        clock_provider: MockClockProvider,
    ) -> DefaultAccountsService {
        DefaultAccountsService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(clock_provider),
        )
    }

    #[tokio::test]
    async fn creates_a_free_account_with_no_limit_and_nothing_stored() {
        // Init
        let mut storage = MockAccountsStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut clock_provider = MockClockProvider::new();

        // Variables
        let account = FakeAccount::new()
            .with_total_size(0)
            .with_max_size(None)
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
            })
            .await
            .unwrap();

        // Asserts
        assert_eq!(created, account);
        assert_eq!(created.plan, Plan::Free);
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
}
