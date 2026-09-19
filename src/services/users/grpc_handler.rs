use std::sync::Arc;

use tonic::{Request, Response, Status};

use super::{NewUser, User, UsersError, UsersService};

pub mod proto {
    tonic::include_proto!("users");
}

use proto::{
    UserCredentials,
    users_server::{Users, UsersServer},
};

/// Builds the gRPC server for the users API, with `service` injected as the
/// sole dependency.
pub fn server(service: Arc<dyn UsersService>) -> UsersServer<impl Users> {
    UsersServer::new(UsersGrpcService { service })
}

struct UsersGrpcService {
    service: Arc<dyn UsersService>,
}

#[tonic::async_trait]
impl Users for UsersGrpcService {
    /// Creates a new user account, failing with `ALREADY_EXISTS` if the
    /// username is already taken.
    async fn create_user(
        &self,
        request: Request<UserCredentials>,
    ) -> Result<Response<proto::User>, Status> {
        let request = request.into_inner();

        let new_user = NewUser {
            username: request.username,
            password: request.password,
        };

        match self.service.create(new_user).await {
            Ok(user) => Ok(Response::new(user.into())),
            Err(UsersError::UsernameTaken) => Err(Status::already_exists("username already taken")),
            Err(err) => {
                tracing::error!("failed to create user: {err}");
                Err(Status::internal("failed to create user"))
            }
        }
    }

    /// Verifies a username/password pair, failing with `UNAUTHENTICATED` if
    /// the credentials are invalid.
    async fn login(
        &self,
        request: Request<UserCredentials>,
    ) -> Result<Response<proto::User>, Status> {
        let request = request.into_inner();

        match self
            .service
            .verify_password(&request.username, &request.password)
            .await
        {
            Ok(user) => Ok(Response::new(user.into())),
            Err(UsersError::InvalidCredentials) => {
                Err(Status::unauthenticated("invalid credentials"))
            }
            Err(err) => {
                tracing::error!("failed to verify credentials: {err}");
                Err(Status::internal("failed to verify credentials"))
            }
        }
    }
}

impl From<User> for proto::User {
    fn from(user: User) -> Self {
        Self {
            id: user.id.to_string(),
            username: user.username,
            created_at: user.created_at,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::services::users::{DefaultUsersService, SqliteUsersStorage};
    use crate::tools::uuid::{DefaultUuidProvider, UuidProvider};

    async fn grpc_service() -> UsersGrpcService {
        let pool = crate::db::connect("sqlite::memory:").await.unwrap();
        let uuid_provider: Arc<dyn UuidProvider> = Arc::new(DefaultUuidProvider);
        let storage = SqliteUsersStorage::new(pool, uuid_provider.clone());
        let service: Arc<dyn UsersService> =
            Arc::new(DefaultUsersService::new(Arc::new(storage), uuid_provider));
        UsersGrpcService { service }
    }

    #[tokio::test]
    async fn create_user_returns_the_created_user() {
        let grpc = grpc_service().await;

        let response = grpc
            .create_user(Request::new(UserCredentials {
                username: "alice".to_string(),
                password: "correct horse battery staple".to_string(),
            }))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(response.username, "alice");
        assert!(uuid::Uuid::parse_str(&response.id).is_ok());
    }

    #[tokio::test]
    async fn create_user_rejects_a_duplicate_username() {
        let grpc = grpc_service().await;
        grpc.create_user(Request::new(UserCredentials {
            username: "alice".to_string(),
            password: "first-password".to_string(),
        }))
        .await
        .unwrap();

        let err = grpc
            .create_user(Request::new(UserCredentials {
                username: "alice".to_string(),
                password: "second-password".to_string(),
            }))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::AlreadyExists);
    }

    #[tokio::test]
    async fn login_returns_the_user_on_correct_credentials() {
        let grpc = grpc_service().await;
        grpc.create_user(Request::new(UserCredentials {
            username: "alice".to_string(),
            password: "correct horse battery staple".to_string(),
        }))
        .await
        .unwrap();

        let response = grpc
            .login(Request::new(UserCredentials {
                username: "alice".to_string(),
                password: "correct horse battery staple".to_string(),
            }))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(response.username, "alice");
    }

    #[tokio::test]
    async fn login_rejects_incorrect_credentials() {
        let grpc = grpc_service().await;
        grpc.create_user(Request::new(UserCredentials {
            username: "alice".to_string(),
            password: "correct horse battery staple".to_string(),
        }))
        .await
        .unwrap();

        let err = grpc
            .login(Request::new(UserCredentials {
                username: "alice".to_string(),
                password: "wrong password".to_string(),
            }))
            .await
            .unwrap_err();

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
