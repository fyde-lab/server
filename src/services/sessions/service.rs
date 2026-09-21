use std::{sync::Arc, time::UNIX_EPOCH};

use async_trait::async_trait;

use crate::tools::{clock::ClockProvider, token::TokenProvider, uuid::UuidProvider};

use super::{
    NewSession, Result, Session, SessionsError, SessionsService, storage_sqlite::SessionsStorage,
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
            created_at: self
                .clock_provider
                .now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock is before the unix epoch")
                .as_secs() as i64,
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
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::*;
    use crate::services::sessions::storage_sqlite::MockSessionsStorage;
    use crate::tools::clock::{DefaultClockProvider, MockClockProvider};
    use crate::tools::token::{DefaultTokenProvider, MockTokenProvider};
    use crate::tools::uuid::{DefaultUuidProvider, MockUuidProvider};
    use uuid::Uuid;

    /// Builds a [`MockSessionsStorage`] backed by an in-memory map keyed by
    /// token, faking the real SQLite storage's insert/fetch/delete
    /// semantics so [`DefaultSessionsService`]'s business logic (id/token
    /// generation, not-found handling, ...) can be exercised without
    /// touching real storage.
    fn mock_storage() -> MockSessionsStorage {
        let sessions: Arc<Mutex<HashMap<String, Session>>> = Arc::new(Mutex::new(HashMap::new()));
        let mut storage = MockSessionsStorage::new();

        let insert_sessions = sessions.clone();
        storage.expect_insert().returning(move |session| {
            insert_sessions
                .lock()
                .unwrap()
                .insert(session.token.clone(), session.clone());
            Ok(())
        });

        let fetch_sessions = sessions.clone();
        storage
            .expect_fetch_by_token()
            .returning(move |token| Ok(fetch_sessions.lock().unwrap().get(token).cloned()));

        let delete_sessions = sessions.clone();
        storage
            .expect_delete_by_token()
            .returning(move |token| Ok(delete_sessions.lock().unwrap().remove(token).is_some()));

        storage
    }

    fn service() -> DefaultSessionsService {
        let uuid_provider: Arc<dyn UuidProvider> = Arc::new(DefaultUuidProvider);
        DefaultSessionsService::new(
            Arc::new(mock_storage()),
            uuid_provider,
            Arc::new(DefaultTokenProvider),
            Arc::new(DefaultClockProvider),
        )
    }

    #[tokio::test]
    async fn creates_a_session_linked_to_a_user_with_a_generated_token() {
        let session_id = Uuid::new_v4();
        let token = "generated-token".to_string();
        let mut uuid_provider = MockUuidProvider::new();
        uuid_provider.expect_generate().return_const(session_id);
        let mut token_provider = MockTokenProvider::new();
        token_provider.expect_generate().return_const(token.clone());
        let now = UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let mut clock_provider = MockClockProvider::new();
        clock_provider.expect_now().return_const(now);
        let service = DefaultSessionsService::new(
            Arc::new(mock_storage()),
            Arc::new(uuid_provider),
            Arc::new(token_provider),
            Arc::new(clock_provider),
        );
        let user_id = Uuid::new_v4();

        let created = service
            .create(NewSession {
                user_id,
                name: "Pierre's iPhone".to_string(),
            })
            .await
            .unwrap();

        assert_eq!(
            created,
            Session {
                id: session_id,
                user_id,
                name: "Pierre's iPhone".to_string(),
                token,
                created_at: 1_700_000_000,
            }
        );
    }

    #[tokio::test]
    async fn creating_two_sessions_generates_distinct_tokens() {
        let service = service();
        let (user_id_1, user_id_2) = (Uuid::new_v4(), Uuid::new_v4());

        let first = service
            .create(NewSession {
                user_id: user_id_1,
                name: "device-1".to_string(),
            })
            .await
            .unwrap();
        let second = service
            .create(NewSession {
                user_id: user_id_2,
                name: "device-2".to_string(),
            })
            .await
            .unwrap();

        assert_ne!(first.token, second.token);
    }

    #[tokio::test]
    async fn fetches_a_session_by_token() {
        let service = service();
        let user_id = Uuid::new_v4();
        let created = service
            .create(NewSession {
                user_id,
                name: "device".to_string(),
            })
            .await
            .unwrap();

        let fetched = service.fetch_by_token(&created.token).await.unwrap();

        assert_eq!(fetched, Some(created));
    }

    #[tokio::test]
    async fn fetching_an_unknown_token_returns_none() {
        let service = service();

        let fetched = service.fetch_by_token("nope").await.unwrap();

        assert_eq!(fetched, None);
    }

    #[tokio::test]
    async fn revokes_a_session() {
        let service = service();
        let user_id = Uuid::new_v4();
        let created = service
            .create(NewSession {
                user_id,
                name: "device".to_string(),
            })
            .await
            .unwrap();

        service.revoke(&created.token).await.unwrap();

        assert_eq!(service.fetch_by_token(&created.token).await.unwrap(), None);
    }

    #[tokio::test]
    async fn revoking_an_unknown_token_fails_with_not_found() {
        let service = service();

        let err = service.revoke("nope").await.unwrap_err();

        assert!(matches!(err, SessionsError::NotFound));
    }
}
