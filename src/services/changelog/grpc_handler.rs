use std::{pin::Pin, sync::Arc};

use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status};

use super::{ChangelogEntry, ChangelogError, Service};
use crate::services::sessions::SessionsService;

pub mod proto {
    tonic::include_proto!("changelog");
}

use proto::{
    ChangelogEvent, ConsumeSinceRequest, RecordEventRequest, RecordEventResponse,
    changelog_server::{Changelog, ChangelogServer},
};

/// Builds the gRPC server for the changelog API. `service` is the sole
/// business-logic dependency; `sessions` authenticates every call against
/// the bearer token carried in its `authorization` metadata.
pub fn server(
    service: Arc<dyn Service>,
    sessions: Arc<dyn SessionsService>,
) -> ChangelogServer<impl Changelog> {
    ChangelogServer::new(GrpcService { service, sessions })
}

struct GrpcService {
    service: Arc<dyn Service>,
    sessions: Arc<dyn SessionsService>,
}

impl GrpcService {
    /// Validates the bearer token carried by `request`'s `authorization`
    /// metadata against an active session, failing with `UNAUTHENTICATED`
    /// if it's missing, malformed, or doesn't match a session.
    async fn authenticate<T>(&self, request: &Request<T>) -> Result<(), Status> {
        let header = request
            .metadata()
            .get("authorization")
            .ok_or_else(|| Status::unauthenticated("missing authorization token"))?
            .to_str()
            .map_err(|_| Status::unauthenticated("malformed authorization token"))?;

        let token = header
            .strip_prefix("Bearer ")
            .ok_or_else(|| Status::unauthenticated("malformed authorization token"))?;

        match self.sessions.fetch_by_token(token).await {
            Ok(Some(_)) => Ok(()),
            Ok(None) => Err(Status::unauthenticated("invalid authorization token")),
            Err(err) => {
                tracing::error!("failed to authenticate request: {err}");
                Err(Status::internal("failed to authenticate request"))
            }
        }
    }
}

#[tonic::async_trait]
impl Changelog for GrpcService {
    type ConsumeSinceStream = Pin<Box<dyn Stream<Item = Result<ChangelogEvent, Status>> + Send>>;

    /// Submits a new, already-encrypted event, returning its assigned
    /// offset. The server never reads `encrypted_content`.
    async fn record_event(
        &self,
        request: Request<RecordEventRequest>,
    ) -> Result<Response<RecordEventResponse>, Status> {
        self.authenticate(&request).await?;

        let encrypted_content = request.into_inner().encrypted_content;

        match self.service.record(encrypted_content).await {
            Ok(entry) => Ok(Response::new(RecordEventResponse {
                offset: entry.offset,
            })),
            Err(err) => {
                tracing::error!("failed to record changelog event: {err}");
                Err(Status::internal("failed to record changelog event"))
            }
        }
    }

    /// Streams every entry from the requested offset onward. See
    /// [`Service::consume_since`] for the replay/live-tail semantics.
    async fn consume_since(
        &self,
        request: Request<ConsumeSinceRequest>,
    ) -> Result<Response<Self::ConsumeSinceStream>, Status> {
        self.authenticate(&request).await?;

        let offset = request.into_inner().offset;

        let stream = self.service.consume_since(offset).await.map_err(|err| {
            if let ChangelogError::NegativeOffset = err {
                Status::invalid_argument(err.to_string())
            } else {
                tracing::error!("failed to consume changelog since {offset}: {err}");
                Status::internal("failed to consume changelog")
            }
        })?;

        let events = stream.map(|entry| match entry {
            Ok(entry) => Ok(ChangelogEvent::from(entry)),
            Err(ChangelogError::Lagged(message)) => Err(Status::data_loss(message)),
            Err(err) => {
                tracing::error!("failed to consume changelog: {err}");
                Err(Status::internal("failed to consume changelog"))
            }
        });

        Ok(Response::new(Box::pin(events)))
    }
}

impl From<ChangelogEntry> for ChangelogEvent {
    fn from(entry: ChangelogEntry) -> Self {
        Self {
            offset: entry.offset(),
            encrypted_content: entry.encrypted_content().to_vec(),
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio_stream::StreamExt as _;

    use super::*;
    use crate::services::changelog::{DefaultService, SqliteChangelogStorage};
    use crate::services::sessions::{DefaultSessionsService, NewSession, SqliteSessionsStorage};
    use crate::tools::clock::DefaultClockProvider;
    use crate::tools::token::DefaultTokenProvider;
    use crate::tools::uuid::{DefaultUuidProvider, UuidProvider};

    async fn grpc_service() -> (GrpcService, sqlx::SqlitePool) {
        let pool = crate::db::connect("sqlite::memory:").await.unwrap();

        let storage = SqliteChangelogStorage::new(pool.clone());
        let service: Arc<dyn Service> = Arc::new(DefaultService::new(Arc::new(storage)));

        let uuid_provider: Arc<dyn UuidProvider> = Arc::new(DefaultUuidProvider);
        let sessions_storage = SqliteSessionsStorage::new(pool.clone(), uuid_provider.clone());
        let sessions: Arc<dyn SessionsService> = Arc::new(DefaultSessionsService::new(
            Arc::new(sessions_storage),
            uuid_provider,
            Arc::new(DefaultTokenProvider),
            Arc::new(DefaultClockProvider),
        ));

        (GrpcService { service, sessions }, pool)
    }

    /// Inserts a fixture user row so a session referencing `id` satisfies
    /// the `sessions.user_id` foreign key.
    async fn insert_user(pool: &sqlx::SqlitePool, id: uuid::Uuid) {
        sqlx::query(
            "INSERT INTO users (id, username, password_hash, created_at) VALUES (?, ?, ?, ?)",
        )
        .bind(id.to_string())
        .bind(format!("user-{id}"))
        .bind("hash")
        .bind(1_700_000_000_i64)
        .execute(pool)
        .await
        .unwrap();
    }

    /// Builds a request carrying a valid `authorization` bearer token for a
    /// freshly created session.
    async fn authenticated_request<T>(
        grpc: &GrpcService,
        pool: &sqlx::SqlitePool,
        message: T,
    ) -> Request<T> {
        let user_id = uuid::Uuid::new_v4();
        insert_user(pool, user_id).await;

        let session = grpc
            .sessions
            .create(NewSession {
                user_id,
                name: "test device".to_string(),
            })
            .await
            .unwrap();

        let mut request = Request::new(message);
        request.metadata_mut().insert(
            "authorization",
            format!("Bearer {}", session.token()).parse().unwrap(),
        );
        request
    }

    #[tokio::test]
    async fn record_event_returns_the_assigned_offset() {
        let (grpc, pool) = grpc_service().await;

        let first = grpc
            .record_event(
                authenticated_request(
                    &grpc,
                    &pool,
                    RecordEventRequest {
                        encrypted_content: b"one".to_vec(),
                    },
                )
                .await,
            )
            .await
            .unwrap()
            .into_inner();
        let second = grpc
            .record_event(
                authenticated_request(
                    &grpc,
                    &pool,
                    RecordEventRequest {
                        encrypted_content: b"two".to_vec(),
                    },
                )
                .await,
            )
            .await
            .unwrap()
            .into_inner();

        assert_eq!(second.offset, first.offset + 1);
    }

    #[tokio::test]
    async fn record_event_rejects_a_request_without_a_token() {
        let (grpc, _pool) = grpc_service().await;

        let err = grpc
            .record_event(Request::new(RecordEventRequest {
                encrypted_content: b"one".to_vec(),
            }))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[tokio::test]
    async fn record_event_rejects_an_invalid_token() {
        let (grpc, _pool) = grpc_service().await;

        let mut request = Request::new(RecordEventRequest {
            encrypted_content: b"one".to_vec(),
        });
        request
            .metadata_mut()
            .insert("authorization", "Bearer not-a-real-token".parse().unwrap());

        let err = grpc.record_event(request).await.unwrap_err();

        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[tokio::test]
    async fn consume_since_rejects_a_negative_offset() {
        let (grpc, pool) = grpc_service().await;

        let result = grpc
            .consume_since(
                authenticated_request(&grpc, &pool, ConsumeSinceRequest { offset: -1 }).await,
            )
            .await;

        let err = match result {
            Ok(_) => panic!("a negative offset must be rejected"),
            Err(err) => err,
        };
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn consume_since_rejects_a_request_without_a_token() {
        let (grpc, _pool) = grpc_service().await;

        let result = grpc
            .consume_since(Request::new(ConsumeSinceRequest { offset: 0 }))
            .await;

        let err = match result {
            Ok(_) => panic!("a request without a token must be rejected"),
            Err(err) => err,
        };
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[tokio::test]
    async fn consume_since_replays_history_oldest_first() {
        let (grpc, pool) = grpc_service().await;
        grpc.service.record(b"one".to_vec()).await.unwrap();
        grpc.service.record(b"two".to_vec()).await.unwrap();

        let mut stream = grpc
            .consume_since(
                authenticated_request(&grpc, &pool, ConsumeSinceRequest { offset: 0 }).await,
            )
            .await
            .unwrap()
            .into_inner();

        let first = stream.next().await.unwrap().unwrap();
        let second = stream.next().await.unwrap().unwrap();

        assert_eq!(first.encrypted_content, b"one");
        assert_eq!(second.encrypted_content, b"two");
    }

    #[tokio::test]
    async fn consume_since_excludes_entries_before_the_requested_offset() {
        let (grpc, pool) = grpc_service().await;
        let first = grpc.service.record(b"one".to_vec()).await.unwrap();
        grpc.service.record(b"two".to_vec()).await.unwrap();

        let mut stream = grpc
            .consume_since(
                authenticated_request(
                    &grpc,
                    &pool,
                    ConsumeSinceRequest {
                        offset: first.offset + 1,
                    },
                )
                .await,
            )
            .await
            .unwrap()
            .into_inner();

        let only = stream.next().await.unwrap().unwrap();
        assert_eq!(only.encrypted_content, b"two");
    }

    #[tokio::test]
    async fn consume_since_continues_with_live_entries_after_the_replay() {
        let (grpc, pool) = grpc_service().await;
        grpc.service.record(b"one".to_vec()).await.unwrap();

        let mut stream = grpc
            .consume_since(
                authenticated_request(&grpc, &pool, ConsumeSinceRequest { offset: 0 }).await,
            )
            .await
            .unwrap()
            .into_inner();

        let replayed = stream.next().await.unwrap().unwrap();
        assert_eq!(replayed.encrypted_content, b"one");

        grpc.service.record(b"two".to_vec()).await.unwrap();

        let live = stream.next().await.unwrap().unwrap();
        assert_eq!(live.encrypted_content, b"two");
    }
}
