use std::sync::Arc;

use async_trait::async_trait;

use crate::tools::{clock::ClockProvider, token::TokenProvider, uuid::UuidProvider};

use super::{
    ListMyAccountSessions, ListUserSessions, NewSession, Result, RevokeSessionById,
    RevokeUserSessions, Session, SessionsError, SessionsService, storage_postgres::SessionsStorage,
};

/// The default [`SessionsService`] implementation: generates session ids and
/// authentication tokens, delegating persistence to an injected
/// [`SessionsStorage`].
pub struct DefaultSessionsService {
    storage: Arc<dyn SessionsStorage>,
    uuid_provider: Arc<dyn UuidProvider>,
    token_provider: Arc<dyn TokenProvider>,
    clock_provider: Arc<dyn ClockProvider>,
}

impl DefaultSessionsService {
    pub fn new(
        storage: Arc<dyn SessionsStorage>,
        uuid_provider: Arc<dyn UuidProvider>,
        token_provider: Arc<dyn TokenProvider>,
        clock_provider: Arc<dyn ClockProvider>,
    ) -> Self {
        Self {
            storage,
            uuid_provider,
            token_provider,
            clock_provider,
        }
    }
}

#[async_trait]
impl SessionsService for DefaultSessionsService {
    async fn create(&self, session: NewSession) -> Result<Session> {
        let NewSession { user_id, name } = session;

        let session = Session {
            id: self.uuid_provider.generate(),
            user_id,
            name,
            token: self.token_provider.generate(),
            created_at: self.clock_provider.now(),
        };

        self.storage.insert(&session).await?;

        Ok(session)
    }

    async fn fetch_by_token(&self, token: &str) -> Result<Option<Session>> {
        self.storage.fetch_by_token(token).await
    }

    async fn revoke(&self, token: &str) -> Result<()> {
        if self.storage.delete_by_token(token).await? {
            Ok(())
        } else {
            Err(SessionsError::NotFound)
        }
    }

    async fn list_my_account(&self, input: ListMyAccountSessions) -> Result<Vec<Session>> {
        self.storage.list_by_user_account(input.user_id).await
    }

    async fn revoke_by_id(&self, input: RevokeSessionById) -> Result<()> {
        if self.storage.delete_by_id(input.session_id).await? {
            Ok(())
        } else {
            Err(SessionsError::NotFound)
        }
    }

    async fn list_by_user(&self, input: ListUserSessions) -> Result<Vec<Session>> {
        self.storage.list_by_user(input.user_id).await
    }

    async fn revoke_all_for_user(&self, input: RevokeUserSessions) -> Result<u64> {
        self.storage.delete_by_user(input.user_id).await
    }

    async fn count(&self) -> Result<u64> {
        self.storage.count().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::sessions::FakeSession;
    use crate::domains::sessions::storage_postgres::MockSessionsStorage;
    use crate::tools::clock::MockClockProvider;
    use crate::tools::token::MockTokenProvider;
    use crate::tools::uuid::MockUuidProvider;
    use mockall::predicate::*;
    use uuid::Uuid;

    #[tokio::test]
    async fn creates_a_session_successfully() {
        // Init
        let mut storage = MockSessionsStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut token_provider = MockTokenProvider::new();
        let mut clock_provider = MockClockProvider::new();

        // Variables
        let session = FakeSession::new().build();

        // Mocks
        uuid_provider
            .expect_generate()
            .times(1)
            .return_const(session.id());
        token_provider
            .expect_generate()
            .times(1)
            .return_const(session.token().to_string());
        clock_provider
            .expect_now()
            .times(1)
            .return_const(session.created_at());
        storage
            .expect_insert()
            .with(eq(session.clone()))
            .times(1)
            .return_once(|_| Ok(()));

        // Run
        let created = DefaultSessionsService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(token_provider),
            Arc::new(clock_provider),
        )
        .create(NewSession {
            user_id: session.user_id(),
            name: session.name().to_string(),
        })
        .await
        .unwrap();

        // Asserts
        assert_eq!(created, session);
    }

    #[tokio::test]
    async fn fetches_a_session_by_token() {
        // Init
        let mut storage = MockSessionsStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let token_provider = MockTokenProvider::new();
        let clock_provider = MockClockProvider::new();

        // Variables
        let session = FakeSession::new().build();

        // Mocks
        let returned_session = session.clone();
        storage
            .expect_fetch_by_token()
            .with(eq(session.token().to_string()))
            .times(1)
            .return_once(move |_| Ok(Some(returned_session)));

        // Run
        let fetched = DefaultSessionsService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(token_provider),
            Arc::new(clock_provider),
        )
        .fetch_by_token(session.token())
        .await
        .unwrap();

        // Asserts
        assert_eq!(fetched, Some(session));
    }

    #[tokio::test]
    async fn fetching_an_unknown_token_returns_none() {
        // Init
        let mut storage = MockSessionsStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let token_provider = MockTokenProvider::new();
        let clock_provider = MockClockProvider::new();

        // Mocks
        storage
            .expect_fetch_by_token()
            .with(eq("nope"))
            .times(1)
            .return_once(|_| Ok(None));

        // Run
        let fetched = DefaultSessionsService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(token_provider),
            Arc::new(clock_provider),
        )
        .fetch_by_token("nope")
        .await
        .unwrap();

        // Asserts
        assert_eq!(fetched, None);
    }

    #[tokio::test]
    async fn revokes_a_session() {
        // Init
        let mut storage = MockSessionsStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let token_provider = MockTokenProvider::new();
        let clock_provider = MockClockProvider::new();

        // Variables
        let session = FakeSession::new().build();

        // Mocks
        storage
            .expect_delete_by_token()
            .with(eq(session.token().to_string()))
            .times(1)
            .return_once(|_| Ok(true));

        // Run
        DefaultSessionsService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(token_provider),
            Arc::new(clock_provider),
        )
        .revoke(session.token())
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn revoking_an_unknown_token_fails_with_not_found() {
        // Init
        let mut storage = MockSessionsStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let token_provider = MockTokenProvider::new();
        let clock_provider = MockClockProvider::new();

        // Mocks
        storage
            .expect_delete_by_token()
            .with(eq("nope"))
            .times(1)
            .return_once(|_| Ok(false));

        // Run
        let err = DefaultSessionsService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(token_provider),
            Arc::new(clock_provider),
        )
        .revoke("nope")
        .await
        .unwrap_err();

        // Asserts
        assert!(matches!(err, SessionsError::NotFound));
    }

    #[tokio::test]
    async fn lists_an_accounts_sessions() {
        // Init
        let mut storage = MockSessionsStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let token_provider = MockTokenProvider::new();
        let clock_provider = MockClockProvider::new();

        // Variables
        let user_id = Uuid::now_v7();
        let sessions = vec![FakeSession::new().build(), FakeSession::new().build()];

        // Mocks
        let returned = sessions.clone();
        storage
            .expect_list_by_user_account()
            .with(eq(user_id))
            .times(1)
            .return_once(move |_| Ok(returned));

        // Run
        let listed = DefaultSessionsService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(token_provider),
            Arc::new(clock_provider),
        )
        .list_my_account(ListMyAccountSessions { user_id })
        .await
        .unwrap();

        // Asserts
        assert_eq!(listed, sessions);
    }

    #[tokio::test]
    async fn revokes_a_session_by_id() {
        // Init
        let mut storage = MockSessionsStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let token_provider = MockTokenProvider::new();
        let clock_provider = MockClockProvider::new();

        // Variables
        let session = FakeSession::new().build();

        // Mocks
        storage
            .expect_delete_by_id()
            .with(eq(session.id()))
            .times(1)
            .return_once(|_| Ok(true));

        // Run
        DefaultSessionsService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(token_provider),
            Arc::new(clock_provider),
        )
        .revoke_by_id(RevokeSessionById {
            session_id: session.id(),
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn revoking_an_unknown_id_fails_with_not_found() {
        // Init
        let mut storage = MockSessionsStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let token_provider = MockTokenProvider::new();
        let clock_provider = MockClockProvider::new();

        // Mocks
        storage
            .expect_delete_by_id()
            .times(1)
            .return_once(|_| Ok(false));

        // Run
        let err = DefaultSessionsService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(token_provider),
            Arc::new(clock_provider),
        )
        .revoke_by_id(RevokeSessionById {
            session_id: Uuid::now_v7(),
        })
        .await
        .unwrap_err();

        // Asserts
        assert!(matches!(err, SessionsError::NotFound));
    }

    fn service(storage: MockSessionsStorage) -> DefaultSessionsService {
        DefaultSessionsService::new(
            Arc::new(storage),
            Arc::new(MockUuidProvider::new()),
            Arc::new(MockTokenProvider::new()),
            Arc::new(MockClockProvider::new()),
        )
    }

    #[tokio::test]
    async fn lists_a_users_sessions() {
        // Init
        let mut storage = MockSessionsStorage::new();

        // Variables
        let user_id = Uuid::now_v7();
        let sessions = vec![
            FakeSession::new().with_user_id(user_id).build(),
            FakeSession::new().with_user_id(user_id).build(),
        ];

        // Mocks
        let returned = sessions.clone();
        storage
            .expect_list_by_user()
            .with(eq(user_id))
            .times(1)
            .return_once(move |_| Ok(returned));

        // Run
        let listed = service(storage)
            .list_by_user(ListUserSessions { user_id })
            .await
            .unwrap();

        // Asserts
        assert_eq!(listed, sessions);
    }

    #[tokio::test]
    async fn revokes_every_session_of_a_user() {
        // Init
        let mut storage = MockSessionsStorage::new();
        let user_id = Uuid::now_v7();

        // Mocks
        storage
            .expect_delete_by_user()
            .with(eq(user_id))
            .times(1)
            .return_once(|_| Ok(3));

        // Run
        let revoked = service(storage)
            .revoke_all_for_user(RevokeUserSessions { user_id })
            .await
            .unwrap();

        // Asserts
        assert_eq!(revoked, 3);
    }

    #[tokio::test]
    async fn counts_every_open_session() {
        // Init
        let mut storage = MockSessionsStorage::new();

        // Mocks
        storage.expect_count().times(1).return_once(|| Ok(4));

        // Run
        let count = service(storage).count().await.unwrap();

        // Asserts
        assert_eq!(count, 4);
    }
}
