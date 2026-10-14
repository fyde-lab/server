use std::sync::Arc;

use tonic::{Request, Response, Status};
use uuid::Uuid;

use super::{AdminError, AdminService, SetAccountPlan};
use crate::domains::plans::Plan;

pub mod proto {
    tonic::include_proto!("admin.v1");
}

use proto::{
    DeleteScriptRequest, DeleteScriptResponse, DeleteUserRequest, DeleteUserResponse,
    GetStatsRequest, GetStatsResponse, GetUserRequest, GetUserResponse, ListPlansRequest,
    ListPlansResponse, ListScriptsRequest, ListScriptsResponse, ListUsersRequest,
    ListUsersResponse, RevokeSessionRequest, RevokeSessionResponse, RevokeUserSessionsRequest,
    RevokeUserSessionsResponse, SetAccountPlanRequest, SetAccountPlanResponse,
    SetScriptVisibilityRequest, SetScriptVisibilityResponse, SetUserRoleRequest,
    SetUserRoleResponse,
    admin_service_server::{AdminService as AdminServiceTrait, AdminServiceServer},
};

/// The gRPC path prefix every RPC of this service shares, which
/// `tools::auth::AuthLayer` reserves for admins.
pub const PATH_PREFIX: &str = "/admin.v1.AdminService/";

/// Builds the gRPC server for the admin API, a separate service from the
/// public ones. `service` is the sole dependency: authentication — and the
/// check that the caller is an admin, specific to this service — is
/// handled once for every RPC by the `tools::auth::AuthLayer` middleware
/// wired into the transport server in `lib.rs`, not here.
pub fn server(service: Arc<dyn AdminService>) -> AdminServiceServer<impl AdminServiceTrait> {
    AdminServiceServer::new(GrpcService { service })
}

struct GrpcService {
    service: Arc<dyn AdminService>,
}

/// Converts `err` into the `tonic::Status` sent back to the caller, logging
/// the detail of a server fault first, since it never reaches the caller.
fn to_status(err: AdminError, action: &str) -> Status {
    match err {
        AdminError::NotFound(message) => Status::not_found(message),
        AdminError::InvalidInput(message) => Status::invalid_argument(message),
        AdminError::Storage(message) => {
            tracing::error!(error = %message, "failed to {action}");
            Status::internal(format!("failed to {action}"))
        }
    }
}

fn parse_uuid(field: &str, value: &str) -> Result<Uuid, Status> {
    Uuid::parse_str(value)
        .map_err(|err| Status::invalid_argument(format!("invalid {field}: {err}")))
}

#[tonic::async_trait]
impl AdminServiceTrait for GrpcService {
    async fn get_stats(
        &self,
        _request: Request<GetStatsRequest>,
    ) -> Result<Response<GetStatsResponse>, Status> {
        let stats = self
            .service
            .stats()
            .await
            .map_err(|err| to_status(err, "get stats"))?;

        Ok(Response::new(GetStatsResponse {
            user_count: stats.user_count,
            admin_count: stats.admin_count,
            account_count: stats.account_count,
            open_session_count: stats.open_session_count,
            script_count: stats.script_count,
            public_script_count: stats.public_script_count,
            changelog_entry_count: stats.changelog_entry_count,
            total_size: stats.total_size,
        }))
    }

    async fn list_users(
        &self,
        _request: Request<ListUsersRequest>,
    ) -> Result<Response<ListUsersResponse>, Status> {
        Err(Status::unimplemented("list_users is not implemented yet"))
    }

    async fn get_user(
        &self,
        _request: Request<GetUserRequest>,
    ) -> Result<Response<GetUserResponse>, Status> {
        Err(Status::unimplemented("get_user is not implemented yet"))
    }

    async fn set_user_role(
        &self,
        _request: Request<SetUserRoleRequest>,
    ) -> Result<Response<SetUserRoleResponse>, Status> {
        Err(Status::unimplemented(
            "set_user_role is not implemented yet",
        ))
    }

    async fn delete_user(
        &self,
        _request: Request<DeleteUserRequest>,
    ) -> Result<Response<DeleteUserResponse>, Status> {
        Err(Status::unimplemented("delete_user is not implemented yet"))
    }

    async fn list_plans(
        &self,
        _request: Request<ListPlansRequest>,
    ) -> Result<Response<ListPlansResponse>, Status> {
        let plans = self
            .service
            .list_plans()
            .await
            .map_err(|err| to_status(err, "list plans"))?;

        Ok(Response::new(ListPlansResponse {
            plans: plans.into_iter().map(Into::into).collect(),
        }))
    }

    async fn set_account_plan(
        &self,
        request: Request<SetAccountPlanRequest>,
    ) -> Result<Response<SetAccountPlanResponse>, Status> {
        let request = request.into_inner();
        let account_id = parse_uuid("account_id", &request.account_id)?;

        self.service
            .set_account_plan(SetAccountPlan {
                account_id,
                plan_id: request.plan_id,
            })
            .await
            .map_err(|err| to_status(err, "set account plan"))?;

        Ok(Response::new(SetAccountPlanResponse {}))
    }

    async fn revoke_session(
        &self,
        _request: Request<RevokeSessionRequest>,
    ) -> Result<Response<RevokeSessionResponse>, Status> {
        Err(Status::unimplemented(
            "revoke_session is not implemented yet",
        ))
    }

    async fn revoke_user_sessions(
        &self,
        _request: Request<RevokeUserSessionsRequest>,
    ) -> Result<Response<RevokeUserSessionsResponse>, Status> {
        Err(Status::unimplemented(
            "revoke_user_sessions is not implemented yet",
        ))
    }

    async fn list_scripts(
        &self,
        _request: Request<ListScriptsRequest>,
    ) -> Result<Response<ListScriptsResponse>, Status> {
        Err(Status::unimplemented("list_scripts is not implemented yet"))
    }

    async fn set_script_visibility(
        &self,
        _request: Request<SetScriptVisibilityRequest>,
    ) -> Result<Response<SetScriptVisibilityResponse>, Status> {
        Err(Status::unimplemented(
            "set_script_visibility is not implemented yet",
        ))
    }

    async fn delete_script(
        &self,
        _request: Request<DeleteScriptRequest>,
    ) -> Result<Response<DeleteScriptResponse>, Status> {
        Err(Status::unimplemented(
            "delete_script is not implemented yet",
        ))
    }
}

impl From<Plan> for proto::Plan {
    fn from(plan: Plan) -> Self {
        Self {
            id: plan.id().to_string(),
            max_users: plan.max_users(),
            max_scripts: plan.max_scripts(),
            max_sessions: plan.max_sessions(),
            max_size: plan.max_size(),
        }
    }
}

/// End-to-end: a real server — `tools::auth::AuthLayer`, every real
/// service and Postgres storage — wired exactly as `lib.rs` does, driven
/// over the network with fixture users and sessions inserted straight into
/// its database, since what's under test is who may reach this service, not
/// how a session is opened.
#[cfg(test)]
mod tests {
    use super::proto::admin_service_client::AdminServiceClient;
    use super::*;
    use crate::tools::postgres::TestDatabase;
    use sqlx::PgPool;
    use tonic::transport::Channel;

    async fn start_server() -> (String, TestDatabase) {
        let database = TestDatabase::create().await.unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let pool = database.pool().clone();
        tokio::spawn(async move { crate::serve(listener, pool).await.unwrap() });
        (url, database)
    }

    async fn client(url: &str) -> AdminServiceClient<Channel> {
        AdminServiceClient::connect(url.to_string()).await.unwrap()
    }

    /// Inserts a user with `role` (and its own account), plus a session for
    /// it, returning the user's id and the session's token.
    async fn insert_user(pool: &PgPool, username: &str, role: &str) -> (Uuid, String) {
        let user_id = Uuid::now_v7();
        crate::testing::insert_fixture_account(pool, user_id).await;
        sqlx::query(
            "INSERT INTO users (id, username, opaque_record, created_at, account_id, role, total_size, language) \
             VALUES ($1, $2, $3, 1700000000, $1, $4, 3, 'en')",
        )
        .bind(user_id)
        .bind(username)
        .bind(vec![1u8, 2, 3])
        .bind(role)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query("UPDATE accounts SET total_size = 3 WHERE id = $1")
            .bind(user_id)
            .execute(pool)
            .await
            .unwrap();

        let token = format!("token-{username}");
        sqlx::query(
            "INSERT INTO sessions (id, user_id, name, token, created_at) VALUES ($1, $2, 'laptop', $3, 1700000000)",
        )
        .bind(Uuid::now_v7())
        .bind(user_id)
        .bind(&token)
        .execute(pool)
        .await
        .unwrap();

        (user_id, token)
    }

    fn authorized<T>(message: T, token: &str) -> Request<T> {
        let mut request = Request::new(message);
        request
            .metadata_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
        request
    }

    #[tokio::test]
    async fn a_regular_user_is_denied_every_admin_rpc() {
        let (url, database) = start_server().await;
        let (_, token) = insert_user(&database, "alice", "user").await;
        let mut client = client(&url).await;

        let err = client
            .get_stats(authorized(GetStatsRequest {}, &token))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        let err = client
            .list_plans(authorized(ListPlansRequest {}, &token))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }

    #[tokio::test]
    async fn a_call_without_a_session_is_unauthenticated() {
        let (url, _database) = start_server().await;

        let err = client(&url)
            .await
            .get_stats(Request::new(GetStatsRequest {}))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }
}
