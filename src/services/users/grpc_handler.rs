use std::sync::Arc;

use tonic::{Request, Response, Status};

use super::{LoggedInUser, NewUser, User, UsersError, UsersService};
use crate::services::sessions::{SessionsError, SessionsService};

pub mod proto {
    tonic::include_proto!("users");
}

use proto::{
    LoginResponse, LogoutRequest, LogoutResponse, UserCredentials,
    users_server::{Users, UsersServer},
};

/// Builds the gRPC server for the users API. `service` is the sole
/// business-logic dependency; `sessions` opens a session at login and
/// closes it at logout.
pub fn server(
    service: Arc<dyn UsersService>,
    sessions: Arc<dyn SessionsService>,
) -> UsersServer<impl Users> {
    UsersServer::new(UsersGrpcService { service, sessions })
}

struct UsersGrpcService {
    service: Arc<dyn UsersService>,
    sessions: Arc<dyn SessionsService>,
}

/// Extracts the bearer token carried by `request`'s `authorization`
/// metadata, failing with `UNAUTHENTICATED` if it's missing or malformed.
fn bearer_token<T>(request: &Request<T>) -> Result<&str, Status> {
    request
        .metadata()
        .get("authorization")
        .ok_or_else(|| Status::unauthenticated("missing authorization token"))?
        .to_str()
        .map_err(|_| Status::unauthenticated("malformed authorization token"))?
        .strip_prefix("Bearer ")
        .ok_or_else(|| Status::unauthenticated("malformed authorization token"))
}

#[tonic::async_trait]
impl Users for UsersGrpcService {
    /// Creates a new user account and opens a new session for it, named
    /// from `request.device_name`, failing with `ALREADY_EXISTS` if the
    /// username is already taken.
    async fn create_user(
        &self,
        request: Request<UserCredentials>,
    ) -> Result<Response<LoginResponse>, Status> {
        let request = request.into_inner();

        let new_user = NewUser {
            username: request.username,
            password: request.password,
            device_name: request.device_name,
        };

        match self.service.create(new_user).await {
            Ok(LoggedInUser { user, session }) => Ok(Response::new(LoginResponse {
                user: Some(user.into()),
                session_token: session.token().to_string(),
            })),
            Err(UsersError::UsernameTaken) => Err(Status::already_exists("username already taken")),
            Err(err) => {
                tracing::error!("failed to create user: {err}");
                Err(Status::internal("failed to create user"))
            }
        }
    }

    /// Verifies a username/password pair and opens a new session linked to
    /// the authenticated user, named from `request.device_name`, failing
    /// with `UNAUTHENTICATED` if the credentials are invalid.
    async fn login(
        &self,
        request: Request<UserCredentials>,
    ) -> Result<Response<LoginResponse>, Status> {
        let request = request.into_inner();

        match self
            .service
            .login(&request.username, &request.password, &request.device_name)
            .await
        {
            Ok(LoggedInUser { user, session }) => Ok(Response::new(LoginResponse {
                user: Some(user.into()),
                session_token: session.token().to_string(),
            })),
            Err(UsersError::InvalidCredentials) => {
                Err(Status::unauthenticated("invalid credentials"))
            }
            Err(err) => {
                tracing::error!("failed to log in: {err}");
                Err(Status::internal("failed to log in"))
            }
        }
    }

    /// Closes the session identified by the bearer token carried in the
    /// call's `authorization` metadata, failing with `UNAUTHENTICATED` if
    /// it doesn't match an active session.
    async fn logout(
        &self,
        request: Request<LogoutRequest>,
    ) -> Result<Response<LogoutResponse>, Status> {
        let token = bearer_token(&request)?;

        match self.sessions.revoke(token).await {
            Ok(()) => Ok(Response::new(LogoutResponse {})),
            Err(SessionsError::NotFound) => {
                Err(Status::unauthenticated("invalid authorization token"))
            }
            Err(err) => {
                tracing::error!("failed to close session: {err}");
                Err(Status::internal("failed to close session"))
            }
        }
    }
}

impl From<User> for proto::User {
    fn from(user: User) -> Self {
        Self {
            id: user.id().to_string(),
            username: user.username().to_string(),
            created_at: user.created_at(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::services::sessions::{DefaultSessionsService, SqliteSessionsStorage};
    use crate::services::users::{DefaultUsersService, SqliteUsersStorage};
    use crate::tools::clock::DefaultClockProvider;
    use crate::tools::password::DefaultPasswordHasher;
    use crate::tools::token::DefaultTokenProvider;
    use crate::tools::uuid::{DefaultUuidProvider, UuidProvider};

    async fn grpc_service() -> UsersGrpcService {
        let pool = crate::db::connect("sqlite::memory:").await.unwrap();
        let uuid_provider: Arc<dyn UuidProvider> = Arc::new(DefaultUuidProvider);

        let sessions_storage = SqliteSessionsStorage::new(pool.clone(), uuid_provider.clone());
        let sessions: Arc<dyn SessionsService> = Arc::new(DefaultSessionsService::new(
            Arc::new(sessions_storage),
            uuid_provider.clone(),
            Arc::new(DefaultTokenProvider),
            Arc::new(DefaultClockProvider),
        ));

        let users_storage = SqliteUsersStorage::new(pool, uuid_provider.clone());
        let service: Arc<dyn UsersService> = Arc::new(DefaultUsersService::new(
            Arc::new(users_storage),
            uuid_provider,
            sessions.clone(),
            Arc::new(DefaultClockProvider),
            Arc::new(DefaultPasswordHasher),
        ));

        UsersGrpcService { service, sessions }
    }

    #[tokio::test]
    async fn create_user_returns_the_created_user_and_a_session_token() {
        let grpc = grpc_service().await;

        let response = grpc
            .create_user(Request::new(UserCredentials {
                username: "alice".to_string(),
                password: "correct horse battery staple".to_string(),
                device_name: "Pierre's iPhone".to_string(),
            }))
            .await
            .unwrap()
            .into_inner();

        let user = response.user.unwrap();
        assert_eq!(user.username, "alice");
        assert!(uuid::Uuid::parse_str(&user.id).is_ok());
        assert!(!response.session_token.is_empty());
    }

    #[tokio::test]
    async fn create_user_names_the_session_from_the_device_name_field() {
        let grpc = grpc_service().await;

        let token = grpc
            .create_user(Request::new(UserCredentials {
                username: "alice".to_string(),
                password: "correct horse battery staple".to_string(),
                device_name: "Pierre's iPhone".to_string(),
            }))
            .await
            .unwrap()
            .into_inner()
            .session_token;
        let session = grpc.sessions.fetch_by_token(&token).await.unwrap().unwrap();

        assert_eq!(session.name(), "Pierre's iPhone");
    }

    #[tokio::test]
    async fn create_user_rejects_a_duplicate_username() {
        let grpc = grpc_service().await;
        grpc.create_user(Request::new(UserCredentials {
            username: "alice".to_string(),
            password: "first-password".to_string(),
            device_name: "device".to_string(),
        }))
        .await
        .unwrap();

        let err = grpc
            .create_user(Request::new(UserCredentials {
                username: "alice".to_string(),
                password: "second-password".to_string(),
                device_name: "device".to_string(),
            }))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::AlreadyExists);
    }

    #[tokio::test]
    async fn login_returns_the_user_and_a_session_token_on_correct_credentials() {
        let grpc = grpc_service().await;
        grpc.create_user(Request::new(UserCredentials {
            username: "alice".to_string(),
            password: "correct horse battery staple".to_string(),
            device_name: "device".to_string(),
        }))
        .await
        .unwrap();

        let response = grpc
            .login(Request::new(UserCredentials {
                username: "alice".to_string(),
                password: "correct horse battery staple".to_string(),
                device_name: "device".to_string(),
            }))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(response.user.unwrap().username, "alice");
        assert!(!response.session_token.is_empty());
    }

    #[tokio::test]
    async fn login_names_the_session_from_the_device_name_field() {
        let grpc = grpc_service().await;
        grpc.create_user(Request::new(UserCredentials {
            username: "alice".to_string(),
            password: "correct horse battery staple".to_string(),
            device_name: "device".to_string(),
        }))
        .await
        .unwrap();

        let token = grpc
            .login(Request::new(UserCredentials {
                username: "alice".to_string(),
                password: "correct horse battery staple".to_string(),
                device_name: "fyde-cli/1.0".to_string(),
            }))
            .await
            .unwrap()
            .into_inner()
            .session_token;
        let session = grpc.sessions.fetch_by_token(&token).await.unwrap().unwrap();

        assert_eq!(session.name(), "fyde-cli/1.0");
    }

    #[tokio::test]
    async fn login_rejects_incorrect_credentials() {
        let grpc = grpc_service().await;
        grpc.create_user(Request::new(UserCredentials {
            username: "alice".to_string(),
            password: "correct horse battery staple".to_string(),
            device_name: "device".to_string(),
        }))
        .await
        .unwrap();

        let err = grpc
            .login(Request::new(UserCredentials {
                username: "alice".to_string(),
                password: "wrong password".to_string(),
                device_name: "device".to_string(),
            }))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[tokio::test]
    async fn logout_revokes_the_session() {
        let grpc = grpc_service().await;
        grpc.create_user(Request::new(UserCredentials {
            username: "alice".to_string(),
            password: "correct horse battery staple".to_string(),
            device_name: "device".to_string(),
        }))
        .await
        .unwrap();
        let login = grpc
            .login(Request::new(UserCredentials {
                username: "alice".to_string(),
                password: "correct horse battery staple".to_string(),
                device_name: "device".to_string(),
            }))
            .await
            .unwrap()
            .into_inner();

        let mut request = Request::new(LogoutRequest {});
        request.metadata_mut().insert(
            "authorization",
            format!("Bearer {}", login.session_token).parse().unwrap(),
        );
        grpc.logout(request).await.unwrap();

        let session = grpc
            .sessions
            .fetch_by_token(&login.session_token)
            .await
            .unwrap();
        assert_eq!(session, None);
    }

    #[tokio::test]
    async fn logout_rejects_a_request_without_a_token() {
        let grpc = grpc_service().await;

        let err = grpc
            .logout(Request::new(LogoutRequest {}))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[tokio::test]
    async fn logout_rejects_an_invalid_token() {
        let grpc = grpc_service().await;

        let mut request = Request::new(LogoutRequest {});
        request
            .metadata_mut()
            .insert("authorization", "Bearer not-a-real-token".parse().unwrap());

        let err = grpc.logout(request).await.unwrap_err();

        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[test]
    fn user_conversion_preserves_id_username_and_created_at() {
        let user = User {
            id: uuid::Uuid::new_v4(),
            username: "alice".to_string(),
            password_hash: "should-not-be-exposed".to_string(),
            created_at: 1_700_000_000,
        };

        let proto: proto::User = user.clone().into();

        assert_eq!(proto.id, user.id.to_string());
        assert_eq!(proto.username, user.username);
        assert_eq!(proto.created_at, user.created_at);
    }
}
