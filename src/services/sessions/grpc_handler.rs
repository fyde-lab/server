use std::sync::Arc;

use tonic::{Request, Response, Status};

use super::{NewSession, Session, SessionsError, SessionsService};
use crate::tools::uuid::UuidProvider;

pub mod proto {
    tonic::include_proto!("sessions");
}

use proto::{
    CreateSessionRequest, FetchSessionByTokenRequest, RevokeSessionRequest, RevokeSessionResponse,
    sessions_server::{Sessions, SessionsServer},
};

/// Builds the gRPC server for the sessions API, with `service` injected as
/// the sole dependency. `uuid_provider` parses the `user_id` string carried
/// by [`CreateSessionRequest`] into the domain's [`uuid::Uuid`].
pub fn server(
    service: Arc<dyn SessionsService>,
    uuid_provider: Arc<dyn UuidProvider>,
) -> SessionsServer<impl Sessions> {
    SessionsServer::new(SessionsGrpcService {
        service,
        uuid_provider,
    })
}

struct SessionsGrpcService {
    service: Arc<dyn SessionsService>,
    uuid_provider: Arc<dyn UuidProvider>,
}

#[tonic::async_trait]
impl Sessions for SessionsGrpcService {
    /// Creates a new session for a user on a named device, failing with
    /// `INVALID_ARGUMENT` if `user_id` isn't a valid id.
    async fn create_session(
        &self,
        request: Request<CreateSessionRequest>,
    ) -> Result<Response<proto::Session>, Status> {
        let request = request.into_inner();

        let user_id = self
            .uuid_provider
            .parse(&request.user_id)
            .map_err(|err| Status::invalid_argument(format!("invalid user_id: {err}")))?;

        match self
            .service
            .create(NewSession {
                user_id,
                name: request.name,
            })
            .await
        {
            Ok(session) => Ok(Response::new(session.into())),
            Err(err) => {
                tracing::error!("failed to create session: {err}");
                Err(Status::internal("failed to create session"))
            }
        }
    }

    /// Fetches the session matching an authentication token, failing with
    /// `NOT_FOUND` if it doesn't exist.
    async fn fetch_session_by_token(
        &self,
        request: Request<FetchSessionByTokenRequest>,
    ) -> Result<Response<proto::Session>, Status> {
        let token = request.into_inner().token;

        match self.service.fetch_by_token(&token).await {
            Ok(Some(session)) => Ok(Response::new(session.into())),
            Ok(None) => Err(Status::not_found("session not found")),
            Err(err) => {
                tracing::error!("failed to fetch session: {err}");
                Err(Status::internal("failed to fetch session"))
            }
        }
    }

    /// Revokes (logs out) the session matching an authentication token,
    /// failing with `NOT_FOUND` if it doesn't exist.
    async fn revoke_session(
        &self,
        request: Request<RevokeSessionRequest>,
    ) -> Result<Response<RevokeSessionResponse>, Status> {
        let token = request.into_inner().token;

        match self.service.revoke(&token).await {
            Ok(()) => Ok(Response::new(RevokeSessionResponse {})),
            Err(SessionsError::NotFound) => Err(Status::not_found("session not found")),
            Err(err) => {
                tracing::error!("failed to revoke session: {err}");
                Err(Status::internal("failed to revoke session"))
            }
        }
    }
}

impl From<Session> for proto::Session {
    fn from(session: Session) -> Self {
        Self {
            id: session.id.to_string(),
            user_id: session.user_id.to_string(),
            name: session.name,
            token: session.token,
            created_at: session.created_at,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::services::sessions::{DefaultSessionsService, SqliteSessionsStorage};
    use crate::tools::token::DefaultTokenProvider;
    use crate::tools::uuid::{DefaultUuidProvider, UuidProvider};

    async fn grpc_service() -> SessionsGrpcService {
        let pool = crate::db::connect("sqlite::memory:").await.unwrap();
        let uuid_provider: Arc<dyn UuidProvider> = Arc::new(DefaultUuidProvider);
        let storage = SqliteSessionsStorage::new(pool, uuid_provider.clone());
        let service: Arc<dyn SessionsService> = Arc::new(DefaultSessionsService::new(
            Arc::new(storage),
            uuid_provider.clone(),
            Arc::new(DefaultTokenProvider),
        ));
        SessionsGrpcService {
            service,
            uuid_provider,
        }
    }

    #[tokio::test]
    async fn create_session_returns_the_created_session() {
        let grpc = grpc_service().await;
        let user_id = uuid::Uuid::new_v4();

        let response = grpc
            .create_session(Request::new(CreateSessionRequest {
                user_id: user_id.to_string(),
                name: "Pierre's iPhone".to_string(),
            }))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(response.user_id, user_id.to_string());
        assert_eq!(response.name, "Pierre's iPhone");
        assert!(!response.token.is_empty());
        assert!(uuid::Uuid::parse_str(&response.id).is_ok());
    }

    #[tokio::test]
    async fn create_session_rejects_an_invalid_user_id() {
        let grpc = grpc_service().await;

        let err = grpc
            .create_session(Request::new(CreateSessionRequest {
                user_id: "not-a-uuid".to_string(),
                name: "device".to_string(),
            }))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn fetch_session_by_token_returns_the_session() {
        let grpc = grpc_service().await;
        let created = grpc
            .create_session(Request::new(CreateSessionRequest {
                user_id: uuid::Uuid::new_v4().to_string(),
                name: "device".to_string(),
            }))
            .await
            .unwrap()
            .into_inner();

        let fetched = grpc
            .fetch_session_by_token(Request::new(FetchSessionByTokenRequest {
                token: created.token.clone(),
            }))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(fetched, created);
    }

    #[tokio::test]
    async fn fetch_session_by_token_fails_with_not_found_for_an_unknown_token() {
        let grpc = grpc_service().await;

        let err = grpc
            .fetch_session_by_token(Request::new(FetchSessionByTokenRequest {
                token: "nope".to_string(),
            }))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn revoke_session_removes_it() {
        let grpc = grpc_service().await;
        let created = grpc
            .create_session(Request::new(CreateSessionRequest {
                user_id: uuid::Uuid::new_v4().to_string(),
                name: "device".to_string(),
            }))
            .await
            .unwrap()
            .into_inner();

        grpc.revoke_session(Request::new(RevokeSessionRequest {
            token: created.token.clone(),
        }))
        .await
        .unwrap();

        let err = grpc
            .fetch_session_by_token(Request::new(FetchSessionByTokenRequest {
                token: created.token,
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn revoke_session_fails_with_not_found_for_an_unknown_token() {
        let grpc = grpc_service().await;

        let err = grpc
            .revoke_session(Request::new(RevokeSessionRequest {
                token: "nope".to_string(),
            }))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::NotFound);
    }
}
