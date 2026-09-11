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
            Err(UsersError::UsernameTaken) => {
                Err(Status::already_exists("username already taken"))
            }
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
