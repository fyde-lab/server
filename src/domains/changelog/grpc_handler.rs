use std::{pin::Pin, sync::Arc};

use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status};
use uuid::Uuid;

use super::{
    ChangelogEntry, ChangelogError, ConsumeSince, CountSince, PruneEntries, RecordEntry, Service,
};
use crate::tools::auth;

pub mod proto {
    tonic::include_proto!("changelog.v1");
}

use proto::{
    ConsumeSinceRequest, ConsumeSinceResponse, CountSinceRequest, CountSinceResponse,
    PruneEntriesRequest, PruneEntriesResponse, RecordEventRequest, RecordEventResponse,
    changelog_service_server::{ChangelogService as ChangelogServiceTrait, ChangelogServiceServer},
};

/// Builds the gRPC server for the changelog API. `service` is the sole
/// dependency: authentication is handled once for every RPC, in every
/// domain, by the `tools::auth::AuthLayer` middleware wired into the
/// transport server in `lib.rs` — not here.
pub fn server(service: Arc<dyn Service>) -> ChangelogServiceServer<impl ChangelogServiceTrait> {
    ChangelogServiceServer::new(GrpcService { service })
}

struct GrpcService {
    service: Arc<dyn Service>,
}

#[tonic::async_trait]
impl ChangelogServiceTrait for GrpcService {
    type ConsumeSinceStream =
        Pin<Box<dyn Stream<Item = Result<ConsumeSinceResponse, Status>> + Send>>;

    /// Submits a new, already-encrypted event, returning its assigned id.
    /// The server never reads `encrypted_content`.
    async fn record_event(
        &self,
        request: Request<RecordEventRequest>,
    ) -> Result<Response<RecordEventResponse>, Status> {
        let session = auth::session(&request)?;
        let (user_id, session_id) = (session.user_id(), session.id());
        let encrypted_content = request.into_inner().encrypted_content;

        match self
            .service
            .record(RecordEntry {
                user_id,
                session_id,
                encrypted_content,
            })
            .await
        {
            Ok(entry) => Ok(Response::new(RecordEventResponse {
                id: entry.id().to_string(),
            })),
            Err(ChangelogError::QuotaExceeded(message)) => Err(Status::resource_exhausted(message)),
            Err(ChangelogError::InvalidInput(message)) => Err(Status::invalid_argument(message)),
            Err(err) => {
                tracing::error!(error = %err, "failed to record changelog event");
                Err(Status::internal("failed to record changelog event"))
            }
        }
    }

    /// Streams every entry the authenticated user recorded after the
    /// requested id. See [`Service::consume_since`] for the replay/live-tail
    /// semantics. An empty `id` means "from the beginning".
    async fn consume_since(
        &self,
        request: Request<ConsumeSinceRequest>,
    ) -> Result<Response<Self::ConsumeSinceStream>, Status> {
        let session = auth::session(&request)?;
        let (user_id, session_token) = (session.user_id(), session.token().to_string());
        let id = parse_since(&request.into_inner().id)?;

        let stream = self
            .service
            .consume_since(ConsumeSince {
                user_id,
                session_token,
                since: id,
            })
            .await
            .map_err(|err| {
                tracing::error!(error = %err, since = ?id, "failed to consume changelog");
                Status::internal("failed to consume changelog")
            })?;

        let events = stream.map(|entry| match entry {
            Ok(entry) => Ok(ConsumeSinceResponse::from(entry)),
            Err(ChangelogError::Lagged(message)) => Err(Status::data_loss(message)),
            // The same answer `tools::auth` gives a revoked token, so the
            // client ends its session locally.
            Err(ChangelogError::SessionRevoked) => {
                Err(Status::unauthenticated("invalid authorization token"))
            }
            Err(err) => {
                tracing::error!(error = %err, "failed to consume changelog");
                Err(Status::internal("failed to consume changelog"))
            }
        });

        Ok(Response::new(Box::pin(events)))
    }

    /// Counts the entries the authenticated user recorded after the
    /// requested id: how many a `ConsumeSince` from it would replay. An
    /// empty `id` means "from the beginning".
    async fn count_since(
        &self,
        request: Request<CountSinceRequest>,
    ) -> Result<Response<CountSinceResponse>, Status> {
        let user_id = auth::session(&request)?.user_id();
        let since = parse_since(&request.into_inner().id)?;

        let count = self
            .service
            .count_since(CountSince { user_id, since })
            .await
            .map_err(|err| {
                tracing::error!(error = %err, ?since, "failed to count changelog entries");
                Status::internal("failed to count changelog entries")
            })?;

        Ok(Response::new(CountSinceResponse { count }))
    }

    /// Hard-deletes the authenticated user's entries among the requested
    /// ids. See [`Service::prune`].
    async fn prune_entries(
        &self,
        request: Request<PruneEntriesRequest>,
    ) -> Result<Response<PruneEntriesResponse>, Status> {
        let user_id = auth::session(&request)?.user_id();
        let ids = request
            .into_inner()
            .ids
            .iter()
            .map(|id| Uuid::parse_str(id))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| Status::invalid_argument(format!("invalid id: {err}")))?;

        match self.service.prune(PruneEntries { user_id, ids }).await {
            Ok(pruned) => Ok(Response::new(PruneEntriesResponse {
                pruned: pruned.count,
                released_bytes: pruned.released_bytes,
            })),
            Err(ChangelogError::InvalidInput(message)) => Err(Status::invalid_argument(message)),
            Err(err) => {
                tracing::error!(error = %err, "failed to prune changelog entries");
                Err(Status::internal("failed to prune changelog entries"))
            }
        }
    }
}

/// Parses a request's cursor: a canonical UUID string, or empty for "from
/// the beginning".
fn parse_since(id: &str) -> Result<Option<Uuid>, Status> {
    if id.is_empty() {
        return Ok(None);
    }
    Uuid::parse_str(id)
        .map(Some)
        .map_err(|err| Status::invalid_argument(format!("invalid id: {err}")))
}

impl From<ChangelogEntry> for ConsumeSinceResponse {
    fn from(entry: ChangelogEntry) -> Self {
        Self {
            id: entry.id().to_string(),
            encrypted_content: entry.encrypted_content().to_vec(),
            // Empty only for entries recorded before sessions were kept.
            session_id: entry
                .session_id()
                .map(|id| id.to_string())
                .unwrap_or_default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::tools::postgres::TestDatabase;
    use sqlx::PgPool;

    use super::*;
    use crate::domains::changelog::{DefaultService, MockService, PostgresChangelogStorage};
    use crate::domains::sessions::{
        DefaultSessionsService, FakeSession, PostgresSessionsStorage, Session,
    };
    use crate::domains::users::MockUsersService;
    use crate::tools::clock::DefaultClockProvider;
    use crate::tools::token::DefaultTokenProvider;
    use crate::tools::transactor::PostgresTransactor;
    use crate::tools::uuid::DefaultUuidProvider;

    async fn grpc_service() -> (GrpcService, TestDatabase) {
        let pool = TestDatabase::create().await.unwrap();

        let storage = PostgresChangelogStorage::new(pool.clone());
        let mut users = MockUsersService::new();
        users.expect_add_to_total_size().returning(|_| Ok(()));
        users.expect_remove_from_total_size().returning(|_| Ok(()));
        let sessions = DefaultSessionsService::new(
            Arc::new(PostgresSessionsStorage::new(pool.clone())),
            Arc::new(DefaultUuidProvider),
            Arc::new(DefaultTokenProvider),
            Arc::new(DefaultClockProvider),
        );
        let service: Arc<dyn Service> = Arc::new(DefaultService::new(
            Arc::new(storage),
            Arc::new(DefaultUuidProvider),
            Arc::new(users),
            Arc::new(sessions),
            Arc::new(PostgresTransactor::new(pool.clone())),
        ));

        (GrpcService { service }, pool)
    }

    /// Inserts a fixture user row so entries referencing `id` satisfy the
    /// `changelog.user_id` foreign key.
    async fn insert_user(pool: &PgPool, id: Uuid) {
        crate::testing::insert_fixture_user(pool, id).await;
    }

    /// Inserts `session`'s row, so entries it records satisfy the
    /// `changelog.session_id` foreign key.
    async fn insert_session(pool: &PgPool, session: &Session) {
        crate::testing::insert_fixture_session(pool, session.id(), session.user_id()).await;
    }

    /// Records `content` as `user_id` (whose row must exist), from a fresh
    /// session of theirs.
    async fn record(
        grpc: &GrpcService,
        pool: &PgPool,
        user_id: Uuid,
        content: &[u8],
    ) -> ChangelogEntry {
        let session_id = Uuid::now_v7();
        crate::testing::insert_fixture_session(pool, session_id, user_id).await;
        grpc.service
            .record(RecordEntry {
                user_id,
                session_id,
                encrypted_content: content.to_vec(),
            })
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn record_event_rejects_an_empty_event() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        insert_user(&pool, session.user_id()).await;

        let mut request = Request::new(RecordEventRequest {
            encrypted_content: Vec::new(),
        });
        request.extensions_mut().insert(session);
        let status = grpc.record_event(request).await.unwrap_err();

        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM changelog")
            .fetch_one(&*pool)
            .await
            .unwrap();
        assert_eq!(count, 0);
    }

    #[tokio::test]
    async fn record_event_returns_a_uuidv7_id() {
        let (grpc, pool) = grpc_service().await;

        let first_session = FakeSession::new().build();
        insert_user(&pool, first_session.user_id()).await;
        insert_session(&pool, &first_session).await;
        let mut first_request = Request::new(RecordEventRequest {
            encrypted_content: b"one".to_vec(),
        });
        first_request.extensions_mut().insert(first_session);
        let first = grpc.record_event(first_request).await.unwrap().into_inner();

        let second_session = FakeSession::new().build();
        insert_user(&pool, second_session.user_id()).await;
        insert_session(&pool, &second_session).await;
        let mut second_request = Request::new(RecordEventRequest {
            encrypted_content: b"two".to_vec(),
        });
        second_request.extensions_mut().insert(second_session);
        let second = grpc
            .record_event(second_request)
            .await
            .unwrap()
            .into_inner();

        let first_id = Uuid::parse_str(&first.id).unwrap();
        let second_id = Uuid::parse_str(&second.id).unwrap();

        assert_eq!(first_id.get_version_num(), 7);
        assert!(second_id > first_id);
    }

    /// A `ConsumeSince` request from `session`'s user, after `id`.
    fn consume_request(session: &Session, id: impl Into<String>) -> Request<ConsumeSinceRequest> {
        let mut request = Request::new(ConsumeSinceRequest { id: id.into() });
        request.extensions_mut().insert(session.clone());
        request
    }

    #[tokio::test]
    async fn consume_since_rejects_a_malformed_id() {
        let (grpc, _pool) = grpc_service().await;
        let session = FakeSession::new().build();

        let result = grpc
            .consume_since(consume_request(&session, "not-a-uuid"))
            .await;

        let err = match result {
            Ok(_) => panic!("a malformed id must be rejected"),
            Err(err) => err,
        };
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn consume_since_requires_a_session() {
        let (grpc, _pool) = grpc_service().await;

        let result = grpc
            .consume_since(Request::new(ConsumeSinceRequest { id: String::new() }))
            .await;

        let err = match result {
            Ok(_) => panic!("an unauthenticated request must be rejected"),
            Err(err) => err,
        };
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[tokio::test]
    async fn consume_since_replays_history_oldest_first() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        let user_id = session.user_id();
        insert_user(&pool, user_id).await;
        record(&grpc, &pool, user_id, b"one").await;
        record(&grpc, &pool, user_id, b"two").await;

        let mut stream = grpc
            .consume_since(consume_request(&session, ""))
            .await
            .unwrap()
            .into_inner();

        let first = stream.next().await.unwrap().unwrap();
        let second = stream.next().await.unwrap().unwrap();

        assert_eq!(first.encrypted_content, b"one");
        assert_eq!(second.encrypted_content, b"two");
    }

    #[tokio::test]
    async fn consume_since_names_the_session_that_recorded_each_entry() {
        let (grpc, pool) = grpc_service().await;
        let laptop = FakeSession::new().build();
        let user_id = laptop.user_id();
        let phone = FakeSession::new().with_user_id(user_id).build();
        insert_user(&pool, user_id).await;
        insert_session(&pool, &laptop).await;
        insert_session(&pool, &phone).await;
        for (session, content) in [(&laptop, b"from the laptop"), (&phone, b"from the phone ")] {
            let mut request = Request::new(RecordEventRequest {
                encrypted_content: content.to_vec(),
            });
            request.extensions_mut().insert(session.clone());
            grpc.record_event(request).await.unwrap();
        }

        let mut stream = grpc
            .consume_since(consume_request(&laptop, ""))
            .await
            .unwrap()
            .into_inner();
        let first = stream.next().await.unwrap().unwrap();
        let second = stream.next().await.unwrap().unwrap();

        assert_eq!(first.session_id, laptop.id().to_string());
        assert_eq!(second.session_id, phone.id().to_string());
    }

    #[tokio::test]
    async fn consume_since_excludes_the_requested_id_and_earlier_entries() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        let user_id = session.user_id();
        insert_user(&pool, user_id).await;
        let first = record(&grpc, &pool, user_id, b"one").await;
        record(&grpc, &pool, user_id, b"two").await;

        let mut stream = grpc
            .consume_since(consume_request(&session, first.id().to_string()))
            .await
            .unwrap()
            .into_inner();

        let only = stream.next().await.unwrap().unwrap();
        assert_eq!(only.encrypted_content, b"two");
    }

    #[tokio::test]
    async fn consume_since_continues_with_live_entries_after_the_replay() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        let user_id = session.user_id();
        insert_user(&pool, user_id).await;
        record(&grpc, &pool, user_id, b"one").await;

        let mut stream = grpc
            .consume_since(consume_request(&session, ""))
            .await
            .unwrap()
            .into_inner();

        let replayed = stream.next().await.unwrap().unwrap();
        assert_eq!(replayed.encrypted_content, b"one");

        record(&grpc, &pool, user_id, b"two").await;

        let live = stream.next().await.unwrap().unwrap();
        assert_eq!(live.encrypted_content, b"two");
    }

    /// The handler's side of a revoked session (see the service's tests for
    /// the periodic check itself): the stream ends with UNAUTHENTICATED,
    /// which makes the client end its session locally.
    #[tokio::test]
    async fn consume_since_reports_a_revoked_session_as_unauthenticated() {
        let mut service = MockService::new();
        service.expect_consume_since().times(1).return_once(|_| {
            Ok(Box::pin(tokio_stream::iter(vec![Err(
                ChangelogError::SessionRevoked,
            )])))
        });
        let grpc = GrpcService {
            service: Arc::new(service),
        };
        let session = FakeSession::new().build();

        let mut stream = grpc
            .consume_since(consume_request(&session, ""))
            .await
            .unwrap()
            .into_inner();

        let status = stream.next().await.unwrap().unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unauthenticated);
    }

    #[tokio::test]
    async fn consume_since_streams_only_the_callers_entries() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        let user_id = session.user_id();
        let other_user_id = Uuid::new_v4();
        insert_user(&pool, user_id).await;
        insert_user(&pool, other_user_id).await;
        record(&grpc, &pool, other_user_id, b"theirs").await;
        record(&grpc, &pool, user_id, b"mine").await;

        let mut stream = grpc
            .consume_since(consume_request(&session, ""))
            .await
            .unwrap()
            .into_inner();

        let replayed = stream.next().await.unwrap().unwrap();
        assert_eq!(replayed.encrypted_content, b"mine");

        // Live too: another user's entry is skipped, the caller's comes through.
        record(&grpc, &pool, other_user_id, b"theirs, live").await;
        record(&grpc, &pool, user_id, b"mine, live").await;

        let live = stream.next().await.unwrap().unwrap();
        assert_eq!(live.encrypted_content, b"mine, live");
    }

    /// A `CountSince` request from `session`'s user, after `id`.
    fn count_request(session: &Session, id: impl Into<String>) -> Request<CountSinceRequest> {
        let mut request = Request::new(CountSinceRequest { id: id.into() });
        request.extensions_mut().insert(session.clone());
        request
    }

    #[tokio::test]
    async fn count_since_rejects_a_malformed_id() {
        let (grpc, _pool) = grpc_service().await;
        let session = FakeSession::new().build();

        let status = grpc
            .count_since(count_request(&session, "not-a-uuid"))
            .await
            .unwrap_err();

        assert_eq!(status.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn count_since_requires_a_session() {
        let (grpc, _pool) = grpc_service().await;

        let status = grpc
            .count_since(Request::new(CountSinceRequest { id: String::new() }))
            .await
            .unwrap_err();

        assert_eq!(status.code(), tonic::Code::Unauthenticated);
    }

    #[tokio::test]
    async fn count_since_counts_the_callers_entries_after_the_id() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        let user_id = session.user_id();
        let other_user_id = Uuid::new_v4();
        insert_user(&pool, user_id).await;
        insert_user(&pool, other_user_id).await;
        let first = record(&grpc, &pool, user_id, b"one").await;
        record(&grpc, &pool, other_user_id, b"theirs").await;
        record(&grpc, &pool, user_id, b"two").await;
        let last = record(&grpc, &pool, user_id, b"three").await;

        let count_after = |id: String| {
            let request = count_request(&session, id);
            let grpc = &grpc;
            async move { grpc.count_since(request).await.unwrap().into_inner().count }
        };

        assert_eq!(count_after(String::new()).await, 3);
        assert_eq!(count_after(first.id().to_string()).await, 2);
        assert_eq!(count_after(last.id().to_string()).await, 0);
    }

    /// A `PruneEntries` request from `session`'s user, for `ids`.
    fn prune_request(session: &Session, ids: &[String]) -> Request<PruneEntriesRequest> {
        let mut request = Request::new(PruneEntriesRequest { ids: ids.to_vec() });
        request.extensions_mut().insert(session.clone());
        request
    }

    #[tokio::test]
    async fn prune_entries_deletes_only_the_callers_named_entries() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        let user_id = session.user_id();
        let other_user_id = Uuid::new_v4();
        insert_user(&pool, user_id).await;
        insert_user(&pool, other_user_id).await;
        let first = record(&grpc, &pool, user_id, b"one").await;
        let theirs = record(&grpc, &pool, other_user_id, b"theirs").await;
        let kept = record(&grpc, &pool, user_id, b"two").await;

        let response = grpc
            .prune_entries(prune_request(
                &session,
                &[first.id().to_string(), theirs.id().to_string()],
            ))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(response.pruned, 1);
        assert_eq!(response.released_bytes, 3);
        let mut stream = grpc
            .consume_since(consume_request(&session, ""))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            stream.next().await.unwrap().unwrap().id,
            kept.id().to_string()
        );
        let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM changelog")
            .fetch_one(&*pool)
            .await
            .unwrap();
        assert_eq!(remaining, 2);
    }

    #[tokio::test]
    async fn prune_entries_rejects_a_malformed_id_or_no_id() {
        let (grpc, _pool) = grpc_service().await;
        let session = FakeSession::new().build();

        for ids in [vec!["not-a-uuid".to_string()], Vec::new()] {
            let status = grpc
                .prune_entries(prune_request(&session, &ids))
                .await
                .unwrap_err();

            assert_eq!(status.code(), tonic::Code::InvalidArgument, "{ids:?}");
        }
    }

    #[tokio::test]
    async fn prune_entries_requires_a_session() {
        let (grpc, _pool) = grpc_service().await;

        let status = grpc
            .prune_entries(Request::new(PruneEntriesRequest {
                ids: vec![Uuid::now_v7().to_string()],
            }))
            .await
            .unwrap_err();

        assert_eq!(status.code(), tonic::Code::Unauthenticated);
    }

    /// The server's request timeout (`ServerLimits::request_timeout`)
    /// bounds how long a handler takes to answer, not how long a stream
    /// flows: a live tail outlives it.
    #[tokio::test]
    async fn a_live_stream_outlives_the_servers_request_timeout() {
        use proto::changelog_service_client::ChangelogServiceClient;

        let database = TestDatabase::create().await.unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let pool = database.pool().clone();
        let limits = crate::ServerLimits {
            request_timeout: std::time::Duration::from_millis(200),
            ..crate::ServerLimits::default()
        };
        tokio::spawn(async move {
            crate::serve_with_limits(
                listener,
                None,
                pool,
                crate::unreachable_store(),
                // The user is inserted directly: none is made by registering.
                crate::domains::users::AdminBootstrap::Nobody,
                limits,
            )
            .await
            .unwrap()
        });
        let user_id = Uuid::now_v7();
        insert_user(&database, user_id).await;
        // The real users service reads the user back, language included.
        sqlx::query("UPDATE users SET language = 'en' WHERE id = $1")
            .bind(user_id)
            .execute(&*database)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO sessions (id, user_id, name, token_digest, created_at) VALUES ($1, $2, 'laptop', $3, 1700000000)",
        )
        .bind(Uuid::now_v7())
        .bind(user_id)
        .bind(crate::domains::sessions::token_digest("the-token"))
        .execute(&*database)
        .await
        .unwrap();
        fn authorized<T>(message: T) -> Request<T> {
            let mut request = Request::new(message);
            request
                .metadata_mut()
                .insert("authorization", "Bearer the-token".parse().unwrap());
            request
        }
        let mut client = ChangelogServiceClient::connect(url).await.unwrap();

        let mut stream = client
            .consume_since(authorized(ConsumeSinceRequest { id: String::new() }))
            .await
            .unwrap()
            .into_inner();
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let recorded = client
            .record_event(authorized(RecordEventRequest {
                encrypted_content: b"late".to_vec(),
            }))
            .await
            .unwrap()
            .into_inner();

        let received = stream.message().await.unwrap().unwrap();
        assert_eq!(received.id, recorded.id);
        assert_eq!(received.encrypted_content, b"late");
    }
}
