use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tonic::{Request, Response, Status};
use uuid::Uuid;

use super::{
    AdminError, AdminService, DeleteScript, DeleteUser, GetUser, ListScripts, ListUsers,
    RevokeSession, RevokeUserSessions, SetAccountPlan, SetScriptVisibility, SetUserRole,
    UserSummary,
};
use crate::domains::accounts::Account;
use crate::domains::plans::Plan;
use crate::domains::scripts::Script;
use crate::domains::sessions::Session;
use crate::domains::users::Role;
use crate::tools::auth;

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
    SetUserRoleResponse, UserRole,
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
        AdminError::FailedPrecondition(message) => Status::failed_precondition(message),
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

fn unix_secs(time: SystemTime) -> i64 {
    time.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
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
        request: Request<ListUsersRequest>,
    ) -> Result<Response<ListUsersResponse>, Status> {
        let request = request.into_inner();
        let page = request.page.unwrap_or_default();

        let page = self
            .service
            .list_users(ListUsers {
                offset: page.offset,
                limit: page.limit,
                username_contains: (!request.username_contains.is_empty())
                    .then_some(request.username_contains),
            })
            .await
            .map_err(|err| to_status(err, "list users"))?;

        Ok(Response::new(ListUsersResponse {
            users: page.users.into_iter().map(Into::into).collect(),
            total: page.total,
        }))
    }

    async fn get_user(
        &self,
        request: Request<GetUserRequest>,
    ) -> Result<Response<GetUserResponse>, Status> {
        let user_id = parse_uuid("user_id", &request.into_inner().user_id)?;

        let details = self
            .service
            .get_user(GetUser { user_id })
            .await
            .map_err(|err| to_status(err, "get user"))?;

        let plan_id = details.plan.id().to_string();
        Ok(Response::new(GetUserResponse {
            user: Some(
                UserSummary {
                    user: details.user,
                    plan_id,
                }
                .into(),
            ),
            account: Some(details.account.into()),
            plan: Some(details.plan.into()),
            sessions: details.sessions.into_iter().map(Into::into).collect(),
        }))
    }

    async fn set_user_role(
        &self,
        request: Request<SetUserRoleRequest>,
    ) -> Result<Response<SetUserRoleResponse>, Status> {
        let actor_id = auth::session(&request)?.user_id();
        let request = request.into_inner();
        let user_id = parse_uuid("user_id", &request.user_id)?;
        let role = match UserRole::try_from(request.role) {
            Ok(UserRole::User) => Role::User,
            Ok(UserRole::Admin) => Role::Admin,
            Ok(UserRole::Unspecified) | Err(_) => {
                return Err(Status::invalid_argument("invalid role"));
            }
        };

        self.service
            .set_user_role(SetUserRole {
                actor_id,
                user_id,
                role,
            })
            .await
            .map_err(|err| to_status(err, "set user role"))?;

        Ok(Response::new(SetUserRoleResponse {}))
    }

    async fn delete_user(
        &self,
        request: Request<DeleteUserRequest>,
    ) -> Result<Response<DeleteUserResponse>, Status> {
        let actor_id = auth::session(&request)?.user_id();
        let user_id = parse_uuid("user_id", &request.into_inner().user_id)?;

        self.service
            .delete_user(DeleteUser { actor_id, user_id })
            .await
            .map_err(|err| to_status(err, "delete user"))?;

        Ok(Response::new(DeleteUserResponse {}))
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
        request: Request<RevokeSessionRequest>,
    ) -> Result<Response<RevokeSessionResponse>, Status> {
        let session_id = parse_uuid("session_id", &request.into_inner().session_id)?;

        self.service
            .revoke_session(RevokeSession { session_id })
            .await
            .map_err(|err| to_status(err, "revoke session"))?;

        Ok(Response::new(RevokeSessionResponse {}))
    }

    async fn revoke_user_sessions(
        &self,
        request: Request<RevokeUserSessionsRequest>,
    ) -> Result<Response<RevokeUserSessionsResponse>, Status> {
        let user_id = parse_uuid("user_id", &request.into_inner().user_id)?;

        let revoked = self
            .service
            .revoke_user_sessions(RevokeUserSessions { user_id })
            .await
            .map_err(|err| to_status(err, "revoke user sessions"))?;

        Ok(Response::new(RevokeUserSessionsResponse { revoked }))
    }

    async fn list_scripts(
        &self,
        request: Request<ListScriptsRequest>,
    ) -> Result<Response<ListScriptsResponse>, Status> {
        let page = request.into_inner().page.unwrap_or_default();

        let page = self
            .service
            .list_scripts(ListScripts {
                offset: page.offset,
                limit: page.limit,
            })
            .await
            .map_err(|err| to_status(err, "list scripts"))?;

        Ok(Response::new(ListScriptsResponse {
            scripts: page.scripts.into_iter().map(Into::into).collect(),
            total: page.total,
        }))
    }

    async fn set_script_visibility(
        &self,
        request: Request<SetScriptVisibilityRequest>,
    ) -> Result<Response<SetScriptVisibilityResponse>, Status> {
        let request = request.into_inner();
        let script_id = parse_uuid("script_id", &request.script_id)?;

        self.service
            .set_script_visibility(SetScriptVisibility {
                script_id,
                is_public: request.is_public,
            })
            .await
            .map_err(|err| to_status(err, "set script visibility"))?;

        Ok(Response::new(SetScriptVisibilityResponse {}))
    }

    async fn delete_script(
        &self,
        request: Request<DeleteScriptRequest>,
    ) -> Result<Response<DeleteScriptResponse>, Status> {
        let script_id = parse_uuid("script_id", &request.into_inner().script_id)?;

        self.service
            .delete_script(DeleteScript { script_id })
            .await
            .map_err(|err| to_status(err, "delete script"))?;

        Ok(Response::new(DeleteScriptResponse {}))
    }
}

impl From<UserSummary> for proto::User {
    fn from(summary: UserSummary) -> Self {
        let UserSummary { user, plan_id } = summary;
        Self {
            id: user.id().to_string(),
            username: user.username().to_string(),
            role: match user.role() {
                Role::User => UserRole::User,
                Role::Admin => UserRole::Admin,
            } as i32,
            language: user.language().to_string(),
            created_at: unix_secs(user.created_at()),
            total_size: user.total_size(),
            account_id: user.account_id().to_string(),
            plan_id,
        }
    }
}

impl From<Account> for proto::Account {
    fn from(account: Account) -> Self {
        Self {
            id: account.id().to_string(),
            plan_id: account.plan_id().to_string(),
            total_size: account.total_size(),
            created_at: unix_secs(account.created_at()),
            principal_user_id: account.principal_user_id().to_string(),
        }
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

impl From<Session> for proto::Session {
    fn from(session: Session) -> Self {
        Self {
            id: session.id().to_string(),
            user_id: session.user_id().to_string(),
            device_name: session.name().to_string(),
            created_at: unix_secs(session.created_at()),
        }
    }
}

impl From<Script> for proto::Script {
    fn from(script: Script) -> Self {
        Self {
            id: script.id().to_string(),
            owner_user_id: script.user_id().to_string(),
            name: script.name().to_string(),
            short_description: script.short_description().to_string(),
            is_public: script.is_public(),
            r#type: script.r#type().to_string(),
            version: script.version(),
            last_updated: unix_secs(script.last_updated()),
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

    fn page(limit: u32) -> Option<proto::Page> {
        Some(proto::Page { offset: 0, limit })
    }

    #[tokio::test]
    async fn an_admin_lists_every_user_with_its_plan() {
        let (url, database) = start_server().await;
        let (admin_id, admin_token) = insert_user(&database, "root", "admin").await;
        let (user_id, _) = insert_user(&database, "alice", "user").await;

        let response = client(&url)
            .await
            .list_users(authorized(
                ListUsersRequest {
                    page: page(10),
                    username_contains: String::new(),
                },
                &admin_token,
            ))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(response.total, 2);
        let ids: Vec<_> = response.users.iter().map(|user| user.id.clone()).collect();
        assert_eq!(ids, vec![admin_id.to_string(), user_id.to_string()]);
        assert_eq!(response.users[0].role, UserRole::Admin as i32);
        assert_eq!(response.users[1].plan_id, "free");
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

    #[tokio::test]
    async fn a_demoted_admin_loses_access_on_its_next_call() {
        let (url, database) = start_server().await;
        let (_, root_token) = insert_user(&database, "root", "admin").await;
        let (other_id, other_token) = insert_user(&database, "other", "admin").await;
        let mut client = client(&url).await;
        client
            .get_stats(authorized(GetStatsRequest {}, &other_token))
            .await
            .unwrap();

        client
            .set_user_role(authorized(
                SetUserRoleRequest {
                    user_id: other_id.to_string(),
                    role: UserRole::User as i32,
                },
                &root_token,
            ))
            .await
            .unwrap();

        let err = client
            .get_stats(authorized(GetStatsRequest {}, &other_token))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }

    #[tokio::test]
    async fn an_admin_cant_demote_itself() {
        let (url, database) = start_server().await;
        let (root_id, root_token) = insert_user(&database, "root", "admin").await;

        let err = client(&url)
            .await
            .set_user_role(authorized(
                SetUserRoleRequest {
                    user_id: root_id.to_string(),
                    role: UserRole::User as i32,
                },
                &root_token,
            ))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
    }

    #[tokio::test]
    async fn deleting_a_user_removes_everything_it_owns() {
        let (url, database) = start_server().await;
        let (_, admin_token) = insert_user(&database, "root", "admin").await;
        let (user_id, user_token) = insert_user(&database, "alice", "user").await;
        let (bystander_id, _) = insert_user(&database, "bob", "user").await;
        let script_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO scripts (id, user_id, version, script, last_updated, is_public) VALUES ($1, $2, 1, 'return {}', 1700000000, TRUE)",
        )
        .bind(script_id)
        .bind(user_id)
        .execute(&*database)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO user_scripts (user_id, script_id, enabled_at) VALUES ($1, $2, 1700000000)",
        )
        .bind(bystander_id)
        .bind(script_id)
        .execute(&*database)
        .await
        .unwrap();
        let first = Uuid::now_v7();
        let second = Uuid::now_v7();
        for (id, previous_id) in [(first, None), (second, Some(first))] {
            sqlx::query(
                "INSERT INTO changelog (id, user_id, encrypted_content, size_byte, previous_id) VALUES ($1, $2, 'x', 1, $3)",
            )
            .bind(id)
            .bind(user_id)
            .bind(previous_id)
            .execute(&*database)
            .await
            .unwrap();
        }
        let mut client = client(&url).await;

        client
            .delete_user(authorized(
                DeleteUserRequest {
                    user_id: user_id.to_string(),
                },
                &admin_token,
            ))
            .await
            .unwrap();

        let stats = client
            .get_stats(authorized(GetStatsRequest {}, &admin_token))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            stats,
            GetStatsResponse {
                user_count: 2,
                admin_count: 1,
                account_count: 2,
                open_session_count: 2,
                script_count: 0,
                public_script_count: 0,
                changelog_entry_count: 0,
                total_size: 6,
            }
        );
        let err = client
            .get_user(authorized(
                GetUserRequest {
                    user_id: user_id.to_string(),
                },
                &admin_token,
            ))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
        // The deleted user's session went with it.
        let err = client
            .get_stats(authorized(GetStatsRequest {}, &user_token))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[tokio::test]
    async fn an_admin_moves_an_account_to_another_plan() {
        let (url, database) = start_server().await;
        let (_, admin_token) = insert_user(&database, "root", "admin").await;
        let (user_id, _) = insert_user(&database, "alice", "user").await;
        let mut client = client(&url).await;

        client
            .set_account_plan(authorized(
                SetAccountPlanRequest {
                    account_id: user_id.to_string(),
                    plan_id: "basic".to_string(),
                },
                &admin_token,
            ))
            .await
            .unwrap();

        let details = client
            .get_user(authorized(
                GetUserRequest {
                    user_id: user_id.to_string(),
                },
                &admin_token,
            ))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(details.plan.unwrap().id, "basic");
        assert_eq!(details.user.unwrap().plan_id, "basic");
        assert_eq!(details.sessions.len(), 1);

        let err = client
            .set_account_plan(authorized(
                SetAccountPlanRequest {
                    account_id: user_id.to_string(),
                    plan_id: "gold".to_string(),
                },
                &admin_token,
            ))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn an_admin_revokes_every_session_of_a_user() {
        let (url, database) = start_server().await;
        let (_, admin_token) = insert_user(&database, "root", "admin").await;
        let (user_id, _) = insert_user(&database, "alice", "user").await;

        let response = client(&url)
            .await
            .revoke_user_sessions(authorized(
                RevokeUserSessionsRequest {
                    user_id: user_id.to_string(),
                },
                &admin_token,
            ))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(response.revoked, 1);
    }

    #[tokio::test]
    async fn rejects_an_invalid_page() {
        let (url, database) = start_server().await;
        let (_, admin_token) = insert_user(&database, "root", "admin").await;

        let err = client(&url)
            .await
            .list_scripts(authorized(ListScriptsRequest { page: None }, &admin_token))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    /// Inserts an icon created by `created_by`, returning its id.
    async fn insert_icon(pool: &PgPool, created_by: Uuid) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO icons (id, content, checksum, created_at, created_by) VALUES ($1, $2, $3, 1700000000, $4)",
        )
        .bind(id)
        .bind(id.as_bytes().to_vec())
        .bind(id.to_string())
        .bind(created_by)
        .execute(pool)
        .await
        .unwrap();
        id
    }

    #[tokio::test]
    async fn deleting_a_user_who_created_icons_keeps_the_ones_still_in_use() {
        let (url, database) = start_server().await;
        let (_, admin_token) = insert_user(&database, "root", "admin").await;
        let (user_id, _) = insert_user(&database, "alice", "user").await;
        let (bob_id, _) = insert_user(&database, "bob", "user").await;
        // Alice uploaded both; Bob's script uses one (icons are deduplicated
        // across users, so the first uploader stays their creator).
        let unused_icon = insert_icon(&database, user_id).await;
        let shared_icon = insert_icon(&database, user_id).await;
        sqlx::query(
            "INSERT INTO scripts (id, user_id, version, script, last_updated, icon_id) VALUES ($1, $2, 1, 'return {}', 1700000000, $3)",
        )
        .bind(Uuid::now_v7())
        .bind(bob_id)
        .bind(shared_icon)
        .execute(&*database)
        .await
        .unwrap();
        let mut client = client(&url).await;

        client
            .delete_user(authorized(
                DeleteUserRequest {
                    user_id: user_id.to_string(),
                },
                &admin_token,
            ))
            .await
            .unwrap();

        let icons: Vec<(Uuid, Uuid)> = sqlx::query_as("SELECT id, created_by FROM icons")
            .fetch_all(&*database)
            .await
            .unwrap();
        // The unused one is gone; the shared one now counts as Bob's.
        assert_eq!(icons, vec![(shared_icon, bob_id)]);
        assert!(!icons.iter().any(|(id, _)| *id == unused_icon));
    }
}
