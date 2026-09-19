use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;

use crate::tools::{token::TokenProvider, uuid::UuidProvider};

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
}

impl DefaultSessionsService {
    pub fn new(
        storage: Arc<dyn SessionsStorage>,
        uuid_provider: Arc<dyn UuidProvider>,
        token_provider: Arc<dyn TokenProvider>,
    ) -> Self {
        Self {
            storage,
            uuid_provider,
            token_provider,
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
            created_at: SystemTime::now()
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
    use super::*;
    use crate::services::sessions::storage_sqlite::SqliteSessionsStorage;
    use crate::tools::token::DefaultTokenProvider;
    use crate::tools::uuid::DefaultUuidProvider;
    use uuid::Uuid;

    async fn service() -> DefaultSessionsService {
        let pool = crate::db::connect("sqlite::memory:").await.unwrap();
        let uuid_provider: Arc<dyn UuidProvider> = Arc::new(DefaultUuidProvider);
        let storage = SqliteSessionsStorage::new(pool, uuid_provider.clone());
        DefaultSessionsService::new(
            Arc::new(storage),
            uuid_provider,
            Arc::new(DefaultTokenProvider),
        )
    }

    #[tokio::test]
    async fn creates_a_session_linked_to_a_user_with_a_generated_token() {
        let service = service().await;
        let user_id = Uuid::new_v4();

        let created = service
            .create(NewSession {
                user_id,
                name: "Pierre's iPhone".to_string(),
            })
            .await
            .unwrap();

        assert_eq!(created.user_id, user_id);
        assert_eq!(created.name, "Pierre's iPhone");
        assert!(!created.token.is_empty());
    }

    #[tokio::test]
    async fn creating_two_sessions_generates_distinct_tokens() {
        let service = service().await;

        let first = service
            .create(NewSession {
                user_id: Uuid::new_v4(),
                name: "device-1".to_string(),
            })
            .await
            .unwrap();
        let second = service
            .create(NewSession {
                user_id: Uuid::new_v4(),
                name: "device-2".to_string(),
            })
            .await
            .unwrap();

        assert_ne!(first.token, second.token);
    }

    #[tokio::test]
    async fn fetches_a_session_by_token() {
        let service = service().await;
        let created = service
            .create(NewSession {
                user_id: Uuid::new_v4(),
                name: "device".to_string(),
            })
            .await
            .unwrap();

        let fetched = service.fetch_by_token(&created.token).await.unwrap();

        assert_eq!(fetched, Some(created));
    }

    #[tokio::test]
    async fn fetching_an_unknown_token_returns_none() {
        let service = service().await;

        let fetched = service.fetch_by_token("nope").await.unwrap();

        assert_eq!(fetched, None);
    }

    #[tokio::test]
    async fn revokes_a_session() {
        let service = service().await;
        let created = service
            .create(NewSession {
                user_id: Uuid::new_v4(),
                name: "device".to_string(),
            })
            .await
            .unwrap();

        service.revoke(&created.token).await.unwrap();

        assert_eq!(service.fetch_by_token(&created.token).await.unwrap(), None);
    }

    #[tokio::test]
    async fn revoking_an_unknown_token_fails_with_not_found() {
        let service = service().await;

        let err = service.revoke("nope").await.unwrap_err();

        assert!(matches!(err, SessionsError::NotFound));
    }
}
