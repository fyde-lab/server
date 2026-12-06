use std::sync::Arc;

use async_trait::async_trait;
use sha2::{Digest, Sha256};

use crate::tools::{clock::ClockProvider, token::TokenProvider, uuid::UuidProvider};

use super::{
    DeleteUserSessions, ListAccountSessions, ListAllSessions, ListMyAccountSessions,
    ListUserSessions, NewSession, Result, RevokeAdminSessions, RevokeSessionById,
    RevokeUserSessions, Session, SessionsError, SessionsPage, SessionsService,
    storage_postgres::SessionsStorage,
};

/// What the database keeps in place of a session's `token`: its SHA-256,
/// hex-encoded. Whoever reads the `sessions` table (a backup, a leaked
/// dump, an injection elsewhere) mustn't be able to act as every signed-in
/// user. A plain, fast hash is enough: tokens are 256 random bits (see
/// `tools::token`), not passwords, so there's nothing to brute-force.
pub(crate) fn token_digest(token: &str) -> String {
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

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
        let NewSession {
            user_id,
            name,
            admin,
        } = session;

        let token = self.token_provider.generate();
        let stored = Session {
            id: self.uuid_provider.generate(),
            user_id,
            name,
            token: token_digest(&token),
            created_at: self.clock_provider.now(),
            admin,
        };

        self.storage.insert(&stored).await?;

        // The token itself only ever leaves through this return value, for
        // the caller to hand to the device.
        Ok(Session { token, ..stored })
    }

    async fn fetch_by_token(&self, token: &str) -> Result<Option<Session>> {
        let session = self
            .storage
            .fetch_by_token_digest(&token_digest(token))
            .await?;

        // The caller presented the token, so it may have it back (e.g. to
        // revoke it at logout).
        Ok(session.map(|session| Session {
            token: token.to_string(),
            ..session
        }))
    }

    async fn revoke(&self, token: &str) -> Result<()> {
        if self
            .storage
            .revoke_by_token_digest(&token_digest(token), self.clock_provider.now())
            .await?
        {
            Ok(())
        } else {
            Err(SessionsError::NotFound)
        }
    }

    async fn list_my_account(&self, input: ListMyAccountSessions) -> Result<Vec<Session>> {
        self.storage.list_by_user_account(input.user_id).await
    }

    async fn revoke_by_id(&self, input: RevokeSessionById) -> Result<()> {
        if self
            .storage
            .revoke_by_id(input.session_id, self.clock_provider.now())
            .await?
        {
            Ok(())
        } else {
            Err(SessionsError::NotFound)
        }
    }

    async fn list_by_user(&self, input: ListUserSessions) -> Result<Vec<Session>> {
        self.storage.list_by_user(input.user_id).await
    }

    async fn revoke_all_for_user(&self, input: RevokeUserSessions) -> Result<u64> {
        self.storage
            .revoke_by_user(input.user_id, self.clock_provider.now())
            .await
    }

    async fn revoke_admin_sessions_for_user(&self, input: RevokeAdminSessions) -> Result<u64> {
        self.storage
            .revoke_admin_by_user(input.user_id, self.clock_provider.now())
            .await
    }

    async fn delete_all_for_user(&self, input: DeleteUserSessions) -> Result<u64> {
        self.storage.purge_by_user(input.user_id).await
    }

    async fn count(&self) -> Result<u64> {
        self.storage.count().await
    }

    async fn list_by_account(&self, input: ListAccountSessions) -> Result<Vec<Session>> {
        self.storage.list_by_account(input.account_id).await
    }

    async fn list(&self, input: ListAllSessions) -> Result<SessionsPage> {
        let (sessions, total) = self.storage.list(&input).await?;
        Ok(SessionsPage { sessions, total })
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

        // Variables: an admin session, so the flag is checked to be stored too.
        let session = FakeSession::new().with_admin(true).build();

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
        // Only the token's digest is stored...
        let stored = FakeSession::new()
            .with_id(session.id())
            .with_user_id(session.user_id())
            .with_name(session.name())
            .with_token(token_digest(session.token()))
            .with_created_at(session.created_at())
            .with_admin(true)
            .build();
        storage
            .expect_insert()
            .with(eq(stored))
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
            admin: session.is_admin(),
        })
        .await
        .unwrap();

        // Asserts: ...and the token itself handed back.
        assert_eq!(created, session);
    }

    #[test]
    fn a_token_digest_is_its_hex_sha256() {
        assert_eq!(
            token_digest("hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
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
        let stored = FakeSession::new()
            .with_id(session.id())
            .with_user_id(session.user_id())
            .with_name(session.name())
            .with_token(token_digest(session.token()))
            .with_created_at(session.created_at())
            .build();
        storage
            .expect_fetch_by_token_digest()
            .with(eq(token_digest(session.token())))
            .times(1)
            .return_once(move |_| Ok(Some(stored)));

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
            .expect_fetch_by_token_digest()
            .with(eq(token_digest("nope")))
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
        let mut clock_provider = MockClockProvider::new();

        // Variables
        let session = FakeSession::new().build();
        let now = crate::testing::random_past_time();

        // Mocks
        clock_provider.expect_now().times(1).return_const(now);
        storage
            .expect_revoke_by_token_digest()
            .with(eq(token_digest(session.token())), eq(now))
            .times(1)
            .return_once(|_, _| Ok(true));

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
        let mut clock_provider = MockClockProvider::new();
        let now = crate::testing::random_past_time();

        // Mocks
        clock_provider.expect_now().times(1).return_const(now);
        storage
            .expect_revoke_by_token_digest()
            .with(eq(token_digest("nope")), eq(now))
            .times(1)
            .return_once(|_, _| Ok(false));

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
        let mut clock_provider = MockClockProvider::new();

        // Variables
        let session = FakeSession::new().build();
        let now = crate::testing::random_past_time();

        // Mocks
        clock_provider.expect_now().times(1).return_const(now);
        storage
            .expect_revoke_by_id()
            .with(eq(session.id()), eq(now))
            .times(1)
            .return_once(|_, _| Ok(true));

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
        let mut clock_provider = MockClockProvider::new();

        // Mocks
        clock_provider
            .expect_now()
            .times(1)
            .return_const(crate::testing::random_past_time());
        storage
            .expect_revoke_by_id()
            .times(1)
            .return_once(|_, _| Ok(false));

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
        service_at(storage, MockClockProvider::new())
    }

    fn service_at(
        storage: MockSessionsStorage,
        clock_provider: MockClockProvider,
    ) -> DefaultSessionsService {
        DefaultSessionsService::new(
            Arc::new(storage),
            Arc::new(MockUuidProvider::new()),
            Arc::new(MockTokenProvider::new()),
            Arc::new(clock_provider),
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
        let mut clock_provider = MockClockProvider::new();
        let user_id = Uuid::now_v7();
        let now = crate::testing::random_past_time();

        // Mocks
        clock_provider.expect_now().times(1).return_const(now);
        storage
            .expect_revoke_by_user()
            .with(eq(user_id), eq(now))
            .times(1)
            .return_once(|_, _| Ok(3));

        // Run
        let revoked = service_at(storage, clock_provider)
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

    #[tokio::test]
    async fn revokes_a_users_admin_sessions() {
        // Init
        let mut storage = MockSessionsStorage::new();
        let mut clock_provider = MockClockProvider::new();
        let user_id = Uuid::now_v7();
        let now = crate::testing::random_past_time();

        // Mocks
        clock_provider.expect_now().times(1).return_const(now);
        storage
            .expect_revoke_admin_by_user()
            .with(eq(user_id), eq(now))
            .times(1)
            .return_once(|_, _| Ok(2));

        // Run
        let revoked = service_at(storage, clock_provider)
            .revoke_admin_sessions_for_user(RevokeAdminSessions { user_id })
            .await
            .unwrap();

        // Asserts
        assert_eq!(revoked, 2);
    }

    #[tokio::test]
    async fn deleting_a_users_sessions_purges_their_rows() {
        // Init
        let mut storage = MockSessionsStorage::new();
        let user_id = Uuid::now_v7();

        // Mocks
        storage
            .expect_purge_by_user()
            .with(eq(user_id))
            .times(1)
            .return_once(|_| Ok(5));

        // Run
        let deleted = service(storage)
            .delete_all_for_user(DeleteUserSessions { user_id })
            .await
            .unwrap();

        // Asserts
        assert_eq!(deleted, 5);
    }

    #[tokio::test]
    async fn lists_sessions_by_account_id() {
        // Init
        let mut storage = MockSessionsStorage::new();

        // Variables
        let account_id = Uuid::now_v7();
        let sessions = vec![FakeSession::new().build()];

        // Mocks
        let returned = sessions.clone();
        storage
            .expect_list_by_account()
            .with(eq(account_id))
            .times(1)
            .return_once(move |_| Ok(returned));

        // Run
        let listed = service(storage)
            .list_by_account(ListAccountSessions { account_id })
            .await
            .unwrap();

        // Asserts
        assert_eq!(listed, sessions);
    }

    #[tokio::test]
    async fn lists_a_page_of_every_session() {
        // Init
        let mut storage = MockSessionsStorage::new();

        // Variables
        let sessions = vec![FakeSession::new().build()];
        let input = ListAllSessions {
            offset: 3,
            limit: 1,
            device_name_contains: Some("pixel".to_string()),
        };

        // Mocks
        let returned = sessions.clone();
        storage
            .expect_list()
            .with(eq(input.clone()))
            .times(1)
            .return_once(move |_| Ok((returned, 4)));

        // Run
        let page = service(storage).list(input).await.unwrap();

        // Asserts
        assert_eq!(page, SessionsPage { sessions, total: 4 });
    }
}
