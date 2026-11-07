use std::sync::Arc;

use tonic::{Request, Response, Status};
use uuid::Uuid;

use super::{CreateIcon, FetchIcon, Icon, IconsError, IconsService};
use crate::tools::auth;

pub mod proto {
    tonic::include_proto!("icons.v1");
}

use proto::{
    CreateIconRequest, CreateIconResponse, FetchIconRequest, FetchIconResponse,
    icons_service_server::{IconsService as IconsServiceTrait, IconsServiceServer},
};

/// Builds the gRPC server for the icons API. `service` is the sole
/// dependency: authentication is handled once for every RPC, in every
/// domain, by the `tools::auth::AuthLayer` middleware wired into the
/// transport server in `lib.rs` — not here.
pub fn server(service: Arc<dyn IconsService>) -> IconsServiceServer<impl IconsServiceTrait> {
    IconsServiceServer::new(GrpcService { service })
}

struct GrpcService {
    service: Arc<dyn IconsService>,
}

#[tonic::async_trait]
impl IconsServiceTrait for GrpcService {
    /// Stores an icon created by the authenticated user, or returns the
    /// existing one with the same content.
    async fn create_icon(
        &self,
        request: Request<CreateIconRequest>,
    ) -> Result<Response<CreateIconResponse>, Status> {
        let user_id = auth::session(&request)?.user_id();
        let request = request.into_inner();

        let icon = self
            .service
            .create(CreateIcon {
                content: request.content,
                created_by: user_id,
            })
            .await
            .map_err(|err| match err {
                IconsError::InvalidInput(message) => Status::invalid_argument(message),
                IconsError::QuotaExceeded(message) => Status::resource_exhausted(message),
                err => {
                    tracing::error!(error = %err, %user_id, "failed to create icon");
                    Status::internal("failed to create icon")
                }
            })?;

        Ok(Response::new(CreateIconResponse {
            icon: Some(icon.into()),
        }))
    }

    /// Fetches the icon matching `id`. Fails with NOT_FOUND if it doesn't
    /// exist.
    async fn fetch_icon(
        &self,
        request: Request<FetchIconRequest>,
    ) -> Result<Response<FetchIconResponse>, Status> {
        auth::session(&request)?;
        let icon_id = parse_uuid("id", &request.into_inner().id)?;

        let icon = self
            .service
            .fetch(FetchIcon { icon_id })
            .await
            .map_err(|err| match err {
                IconsError::NotFound => Status::not_found("icon not found"),
                err => {
                    tracing::error!(error = %err, %icon_id, "failed to fetch icon");
                    Status::internal("failed to fetch icon")
                }
            })?;

        Ok(Response::new(FetchIconResponse {
            icon: Some(icon.into()),
        }))
    }
}

fn parse_uuid(field: &str, value: &str) -> Result<Uuid, Status> {
    Uuid::parse_str(value)
        .map_err(|err| Status::invalid_argument(format!("invalid {field}: {err}")))
}

impl From<Icon> for proto::Icon {
    fn from(icon: Icon) -> Self {
        Self {
            id: icon.id().to_string(),
            content: icon.content().to_vec(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::models::MAX_ICON_SIZE;
    use super::*;
    use crate::domains::icons::{DefaultIconsService, PostgresIconsStorage};
    use crate::domains::sessions::{FakeSession, Session};
    use crate::tools::clock::DefaultClockProvider;
    use crate::tools::postgres::TestDatabase;
    use crate::tools::transactor::PostgresTransactor;
    use crate::tools::uuid::DefaultUuidProvider;

    async fn grpc_service() -> (GrpcService, TestDatabase) {
        let pool = TestDatabase::create().await.unwrap();
        let service: Arc<dyn IconsService> = Arc::new(DefaultIconsService::new(
            Arc::new(PostgresIconsStorage::new(pool.clone())),
            Arc::new(DefaultUuidProvider),
            Arc::new(DefaultClockProvider),
            Arc::new(PostgresTransactor::new(pool.clone())),
        ));

        (GrpcService { service }, pool)
    }

    /// A session for a user inserted into `pool`, as `icons.created_by`
    /// references `users`.
    async fn session(pool: &TestDatabase) -> Session {
        let session = FakeSession::new().build();
        crate::testing::insert_fixture_user(pool, session.user_id()).await;
        session
    }

    fn create_request(session: &Session, content: Vec<u8>) -> Request<CreateIconRequest> {
        let mut request = Request::new(CreateIconRequest { content });
        request.extensions_mut().insert(session.clone());
        request
    }

    fn fetch_request(session: &Session, id: &str) -> Request<FetchIconRequest> {
        let mut request = Request::new(FetchIconRequest { id: id.to_string() });
        request.extensions_mut().insert(session.clone());
        request
    }

    #[tokio::test]
    async fn fetches_a_created_icon() {
        let (grpc, pool) = grpc_service().await;
        let session = session(&pool).await;

        let created = grpc
            .create_icon(create_request(&session, vec![1, 2, 3]))
            .await
            .unwrap()
            .into_inner()
            .icon
            .unwrap();
        let fetched = grpc
            .fetch_icon(fetch_request(&session, &created.id))
            .await
            .unwrap()
            .into_inner()
            .icon
            .unwrap();

        assert!(Uuid::parse_str(&created.id).is_ok());
        assert_eq!(created.content, vec![1, 2, 3]);
        assert_eq!(fetched, created);
    }

    #[tokio::test]
    async fn records_the_authenticated_user_as_the_icons_creator() {
        let (grpc, pool) = grpc_service().await;
        let session = session(&pool).await;

        let created = grpc
            .create_icon(create_request(&session, vec![1, 2, 3]))
            .await
            .unwrap()
            .into_inner()
            .icon
            .unwrap();
        // Storing the same content again from another user keeps the
        // original creator.
        grpc.create_icon(create_request(&self::session(&pool).await, vec![1, 2, 3]))
            .await
            .unwrap();

        let created_by: Uuid = sqlx::query_scalar("SELECT created_by FROM icons WHERE id = $1")
            .bind(Uuid::parse_str(&created.id).unwrap())
            .fetch_one(&*pool)
            .await
            .unwrap();
        assert_eq!(created_by, session.user_id());
    }

    #[tokio::test]
    async fn creating_the_same_icon_twice_returns_the_same_id() {
        let (grpc, pool) = grpc_service().await;
        let session = session(&pool).await;
        let other_session = self::session(&pool).await;

        let first = grpc
            .create_icon(create_request(&session, vec![1, 2, 3]))
            .await
            .unwrap()
            .into_inner()
            .icon
            .unwrap();
        let second = grpc
            .create_icon(create_request(&other_session, vec![1, 2, 3]))
            .await
            .unwrap()
            .into_inner()
            .icon
            .unwrap();
        let other = grpc
            .create_icon(create_request(&session, vec![4, 5, 6]))
            .await
            .unwrap()
            .into_inner()
            .icon
            .unwrap();

        assert_eq!(second.id, first.id);
        assert_ne!(other.id, first.id);
    }

    #[tokio::test]
    async fn creating_an_empty_or_too_large_icon_fails_with_invalid_argument() {
        let (grpc, pool) = grpc_service().await;
        let session = session(&pool).await;

        for content in [vec![], vec![0; MAX_ICON_SIZE as usize + 1]] {
            let status = grpc
                .create_icon(create_request(&session, content))
                .await
                .unwrap_err();

            assert_eq!(status.code(), tonic::Code::InvalidArgument);
        }
    }

    #[tokio::test]
    async fn fetching_an_unknown_icon_returns_not_found() {
        let (grpc, _pool) = grpc_service().await;
        let session = FakeSession::new().build();

        let status = grpc
            .fetch_icon(fetch_request(&session, &Uuid::now_v7().to_string()))
            .await
            .unwrap_err();

        assert_eq!(status.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn fetching_an_icon_with_a_malformed_id_is_rejected() {
        let (grpc, _pool) = grpc_service().await;
        let session = FakeSession::new().build();

        let status = grpc
            .fetch_icon(fetch_request(&session, "not-a-uuid"))
            .await
            .unwrap_err();

        assert_eq!(status.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn creating_an_icon_without_a_session_fails_with_unauthenticated() {
        let (grpc, _pool) = grpc_service().await;

        let status = grpc
            .create_icon(Request::new(CreateIconRequest {
                content: vec![1, 2, 3],
            }))
            .await
            .unwrap_err();

        assert_eq!(status.code(), tonic::Code::Unauthenticated);
    }
}
