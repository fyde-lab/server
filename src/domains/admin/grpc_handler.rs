use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tonic::{Request, Response, Status};
use uuid::Uuid;

use super::{
    AdminError, AdminService, DeleteUser, GetReport, GetStatsHistory, GetUser, ListAuditEvents,
    ListReports, ListSessions, ListUsers, RevokeSession, RevokeUserSessions, SetUserLimits,
    SetUserRole, Stats,
};
use crate::domains::audit::AuditEvent;
use crate::domains::reports::{DeviceType, ReportSummary};
use crate::domains::sessions::Session;
use crate::domains::users::{Role, User, UserLimits, UserSort as DomainUserSort};
use crate::tools::auth;

pub mod proto {
    tonic::include_proto!("admin.v1");
}

use proto::{
    DeleteUserRequest, DeleteUserResponse, GetReportRequest, GetReportResponse,
    GetStatsHistoryRequest, GetStatsHistoryResponse, GetStatsRequest, GetStatsResponse,
    GetUserRequest, GetUserResponse, ListAuditEventsRequest, ListAuditEventsResponse,
    ListReportsRequest, ListReportsResponse, ListSessionsRequest, ListSessionsResponse,
    ListUsersRequest, ListUsersResponse, ReportDeviceType, RevokeSessionRequest,
    RevokeSessionResponse, RevokeUserSessionsRequest, RevokeUserSessionsResponse,
    SetUserLimitsRequest, SetUserLimitsResponse, SetUserRoleRequest, SetUserRoleResponse,
    StatsSample, UserRole, UserSort,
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

/// Like [`parse_uuid`], but an empty `value` (an unset optional field)
/// reads as `None`.
fn parse_optional_uuid(field: &str, value: &str) -> Result<Option<Uuid>, Status> {
    if value.is_empty() {
        return Ok(None);
    }

    parse_uuid(field, value).map(Some)
}

fn device_type_filter(device_type: i32) -> Result<Option<DeviceType>, Status> {
    match ReportDeviceType::try_from(device_type) {
        Ok(ReportDeviceType::Unspecified) => Ok(None),
        Ok(ReportDeviceType::Android) => Ok(Some(DeviceType::Android)),
        Ok(ReportDeviceType::Ios) => Ok(Some(DeviceType::Ios)),
        Ok(ReportDeviceType::Desktop) => Ok(Some(DeviceType::Desktop)),
        Ok(ReportDeviceType::Web) => Ok(Some(DeviceType::Web)),
        Err(_) => Err(Status::invalid_argument(format!(
            "invalid device_type: unknown value {device_type}"
        ))),
    }
}

/// Maps a proto role filter to the domain's: `None` (no filter) for
/// USER_ROLE_UNSPECIFIED, INVALID_ARGUMENT for a value this server doesn't
/// know.
fn role_filter(role: i32) -> Result<Option<Role>, Status> {
    match UserRole::try_from(role) {
        Ok(UserRole::Unspecified) => Ok(None),
        Ok(UserRole::User) => Ok(Some(Role::User)),
        Ok(UserRole::Admin) => Ok(Some(Role::Admin)),
        Err(_) => Err(Status::invalid_argument(format!(
            "invalid role: unknown value {role}"
        ))),
    }
}

fn user_sort(sort: i32) -> Result<DomainUserSort, Status> {
    match UserSort::try_from(sort) {
        Ok(UserSort::Unspecified) => Ok(DomainUserSort::CreatedAsc),
        Ok(UserSort::CreatedDesc) => Ok(DomainUserSort::CreatedDesc),
        Ok(UserSort::TotalSizeDesc) => Ok(DomainUserSort::TotalSizeDesc),
        Ok(UserSort::UsernameAsc) => Ok(DomainUserSort::UsernameAsc),
        Err(_) => Err(Status::invalid_argument(format!(
            "invalid sort: unknown value {sort}"
        ))),
    }
}

/// An optional string filter: empty reads as unset.
fn non_empty(value: String) -> Option<String> {
    (!value.is_empty()).then_some(value)
}

/// An optional Unix-seconds bound: `0` reads as unset, a negative one is
/// INVALID_ARGUMENT.
fn time_bound(field: &str, secs: i64) -> Result<Option<SystemTime>, Status> {
    match u64::try_from(secs) {
        Ok(0) => Ok(None),
        Ok(secs) => Ok(Some(UNIX_EPOCH + std::time::Duration::from_secs(secs))),
        Err(_) => Err(Status::invalid_argument(format!(
            "invalid {field}: must not be negative"
        ))),
    }
}

fn unix_secs(time: SystemTime) -> i64 {
    time.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Saturates instead of wrapping: a count above `u32::MAX` can't happen
/// under any `u32` limit, and the proto's `uint32` only has to hold one.
fn saturating_u32(value: u64) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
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

        Ok(Response::new(stats.into()))
    }

    async fn list_users(
        &self,
        request: Request<ListUsersRequest>,
    ) -> Result<Response<ListUsersResponse>, Status> {
        let request = request.into_inner();
        let page = request.page.unwrap_or_default();
        let role = role_filter(request.role)?;
        let sort = user_sort(request.sort)?;

        let page = self
            .service
            .list_users(ListUsers {
                offset: page.offset,
                limit: page.limit,
                username_contains: non_empty(request.username_contains),
                role,
                sort,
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

        Ok(Response::new(GetUserResponse {
            user: Some(details.user.into()),
            sessions: details.sessions.into_iter().map(Into::into).collect(),
            open_sessions: saturating_u32(details.open_sessions),
        }))
    }

    async fn set_user_role(
        &self,
        request: Request<SetUserRoleRequest>,
    ) -> Result<Response<SetUserRoleResponse>, Status> {
        let actor_id = auth::session(&request)?.user_id();
        auth::audit_target(&request, &request.get_ref().user_id);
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
        auth::audit_target(&request, &request.get_ref().user_id);
        let user_id = parse_uuid("user_id", &request.into_inner().user_id)?;

        self.service
            .delete_user(DeleteUser { actor_id, user_id })
            .await
            .map_err(|err| to_status(err, "delete user"))?;

        Ok(Response::new(DeleteUserResponse {}))
    }

    async fn set_user_limits(
        &self,
        request: Request<SetUserLimitsRequest>,
    ) -> Result<Response<SetUserLimitsResponse>, Status> {
        auth::audit_target(&request, &request.get_ref().user_id);
        let request = request.into_inner();
        let user_id = parse_uuid("user_id", &request.user_id)?;
        let limits = request
            .limits
            .ok_or_else(|| Status::invalid_argument("missing limits"))?;

        self.service
            .set_user_limits(SetUserLimits {
                user_id,
                max_sessions: limits.max_sessions,
                max_size: limits.max_size,
            })
            .await
            .map_err(|err| to_status(err, "set user limits"))?;

        Ok(Response::new(SetUserLimitsResponse {}))
    }

    async fn revoke_session(
        &self,
        request: Request<RevokeSessionRequest>,
    ) -> Result<Response<RevokeSessionResponse>, Status> {
        auth::audit_target(&request, &request.get_ref().session_id);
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
        auth::audit_target(&request, &request.get_ref().user_id);
        let user_id = parse_uuid("user_id", &request.into_inner().user_id)?;

        let revoked = self
            .service
            .revoke_user_sessions(RevokeUserSessions { user_id })
            .await
            .map_err(|err| to_status(err, "revoke user sessions"))?;

        Ok(Response::new(RevokeUserSessionsResponse { revoked }))
    }

    async fn list_reports(
        &self,
        request: Request<ListReportsRequest>,
    ) -> Result<Response<ListReportsResponse>, Status> {
        let request = request.into_inner();
        let page = request.page.unwrap_or_default();
        let script_id = parse_optional_uuid("script_id", &request.script_id)?;
        let device_type = device_type_filter(request.device_type)?;
        let outcome = (!request.outcome.is_empty()).then_some(request.outcome);

        let page = self
            .service
            .list_reports(ListReports {
                offset: page.offset,
                limit: page.limit,
                script_id,
                device_type,
                outcome,
            })
            .await
            .map_err(|err| to_status(err, "list reports"))?;

        Ok(Response::new(ListReportsResponse {
            reports: page.reports.into_iter().map(Into::into).collect(),
            total: page.total,
        }))
    }

    async fn get_report(
        &self,
        request: Request<GetReportRequest>,
    ) -> Result<Response<GetReportResponse>, Status> {
        let report_id = parse_uuid("report_id", &request.into_inner().report_id)?;

        let stored = self
            .service
            .get_report(GetReport { report_id })
            .await
            .map_err(|err| to_status(err, "get report"))?;

        Ok(Response::new(GetReportResponse {
            summary: Some(stored.summary.into()),
            report: stored.report,
        }))
    }

    async fn list_sessions(
        &self,
        request: Request<ListSessionsRequest>,
    ) -> Result<Response<ListSessionsResponse>, Status> {
        let request = request.into_inner();
        let page = request.page.unwrap_or_default();

        let page = self
            .service
            .list_sessions(ListSessions {
                offset: page.offset,
                limit: page.limit,
                device_name_contains: non_empty(request.device_name_contains),
            })
            .await
            .map_err(|err| to_status(err, "list sessions"))?;

        Ok(Response::new(ListSessionsResponse {
            sessions: page.sessions.into_iter().map(Into::into).collect(),
            total: page.total,
        }))
    }

    async fn list_audit_events(
        &self,
        request: Request<ListAuditEventsRequest>,
    ) -> Result<Response<ListAuditEventsResponse>, Status> {
        let request = request.into_inner();
        let page = request.page.unwrap_or_default();
        let actor_user_id = parse_optional_uuid("actor_user_id", &request.actor_user_id)?;
        let since = time_bound("since", request.since)?;
        let until = time_bound("until", request.until)?;

        let page = self
            .service
            .list_audit_events(ListAuditEvents {
                offset: page.offset,
                limit: page.limit,
                actor_user_id,
                target_id: non_empty(request.target_id),
                since,
                until,
            })
            .await
            .map_err(|err| to_status(err, "list audit events"))?;

        Ok(Response::new(ListAuditEventsResponse {
            events: page.events.into_iter().map(Into::into).collect(),
            total: page.total,
        }))
    }

    async fn get_stats_history(
        &self,
        request: Request<GetStatsHistoryRequest>,
    ) -> Result<Response<GetStatsHistoryResponse>, Status> {
        let request = request.into_inner();
        let since = time_bound("since", request.since)?;
        let until = time_bound("until", request.until)?;

        let samples = self
            .service
            .stats_history(GetStatsHistory { since, until })
            .await
            .map_err(|err| to_status(err, "get stats history"))?;

        Ok(Response::new(GetStatsHistoryResponse {
            samples: samples
                .into_iter()
                .map(|sample| StatsSample {
                    at: unix_secs(sample.at),
                    stats: Some(sample.stats.into()),
                })
                .collect(),
        }))
    }
}

impl From<Stats> for GetStatsResponse {
    fn from(stats: Stats) -> Self {
        Self {
            user_count: stats.user_count,
            admin_count: stats.admin_count,
            open_session_count: stats.open_session_count,
            changelog_entry_count: stats.changelog_entry_count,
            total_size: stats.total_size,
        }
    }
}

impl From<AuditEvent> for proto::AuditEvent {
    fn from(event: AuditEvent) -> Self {
        Self {
            id: event.id().to_string(),
            at: unix_secs(event.at()),
            actor_user_id: event.actor_user_id().to_string(),
            method: event.method().to_string(),
            target_id: event.target_id().unwrap_or_default().to_string(),
            status_code: event.status_code().to_string(),
        }
    }
}

impl From<ReportSummary> for proto::ReportSummary {
    fn from(summary: ReportSummary) -> Self {
        let device_type = match summary.device_type {
            DeviceType::Android => ReportDeviceType::Android,
            DeviceType::Ios => ReportDeviceType::Ios,
            DeviceType::Desktop => ReportDeviceType::Desktop,
            DeviceType::Web => ReportDeviceType::Web,
        };
        Self {
            id: summary.id.to_string(),
            user_note: summary.user_note,
            device_type: device_type as i32,
            client_id: summary.client_id,
            script_id: summary.script_id.to_string(),
            script_version: summary.script_version,
            duration_ms: u64::try_from(summary.duration.as_millis()).unwrap_or(u64::MAX),
            created_at: unix_secs(summary.created_at),
            size: summary.size,
            outcome: summary.outcome,
            error_code: summary.error_code,
        }
    }
}

impl From<User> for proto::User {
    fn from(user: User) -> Self {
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
            limits: Some(user.limits().into()),
        }
    }
}

impl From<UserLimits> for proto::UserLimits {
    fn from(limits: UserLimits) -> Self {
        Self {
            max_sessions: limits.max_sessions,
            max_size: limits.max_size,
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
            admin: session.is_admin(),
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
        // Admins are inserted directly: none is made by registering.
        tokio::spawn(async move {
            crate::serve(
                listener,
                pool,
                crate::domains::users::AdminBootstrap::Nobody,
            )
            .await
            .unwrap()
        });
        (url, database)
    }

    async fn client(url: &str) -> AdminServiceClient<Channel> {
        AdminServiceClient::connect(url.to_string()).await.unwrap()
    }

    /// Inserts a user with `role` (and the default limits), storing 3
    /// bytes, plus a session for it, returning the user's id and the
    /// session's token.
    async fn insert_user(pool: &PgPool, username: &str, role: &str) -> (Uuid, String) {
        let user_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO users (id, username, opaque_record, created_at, role, total_size, language) \
             VALUES ($1, $2, $3, 1700000000, $4, 3, 'en')",
        )
        .bind(user_id)
        .bind(username)
        .bind(vec![1u8, 2, 3])
        .bind(role)
        .execute(pool)
        .await
        .unwrap();

        let token = format!("token-{username}");
        sqlx::query(
            "INSERT INTO sessions (id, user_id, name, token_digest, created_at) VALUES ($1, $2, 'laptop', $3, 1700000000)",
        )
        .bind(Uuid::now_v7())
        .bind(user_id)
        .bind(crate::domains::sessions::token_digest(&token))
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
    async fn an_admin_lists_every_user_with_its_limits() {
        let (url, database) = start_server().await;
        let (admin_id, admin_token) = insert_user(&database, "root", "admin").await;
        let (user_id, _) = insert_user(&database, "alice", "user").await;

        let response = client(&url)
            .await
            .list_users(authorized(
                ListUsersRequest {
                    page: page(10),
                    ..Default::default()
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
        assert_eq!(
            response.users[1].limits,
            Some(proto::UserLimits {
                max_sessions: 1,
                max_size: 5 * 1024 * 1024,
            })
        );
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
            .set_user_limits(authorized(
                SetUserLimitsRequest {
                    user_id: Uuid::now_v7().to_string(),
                    limits: Some(proto::UserLimits::default()),
                },
                &token,
            ))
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
        insert_user(&database, "bob", "user").await;
        let first = Uuid::now_v7();
        let second = Uuid::now_v7();
        for id in [first, second] {
            sqlx::query(
                "INSERT INTO changelog (id, user_id, session_id, encrypted_content, size_byte) \
                 VALUES ($1, $2, (SELECT id FROM sessions WHERE user_id = $2), 'x', 1)",
            )
            .bind(id)
            .bind(user_id)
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
                open_session_count: 2,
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
    async fn an_admin_sets_a_users_limits_then_reads_them_with_its_usage() {
        let (url, database) = start_server().await;
        let (_, admin_token) = insert_user(&database, "root", "admin").await;
        let (user_id, _) = insert_user(&database, "alice", "user").await;
        // An admin session of alice's: listed, but not counted.
        crate::testing::insert_fixture_session(&database, Uuid::now_v7(), user_id).await;
        sqlx::query(
            "UPDATE sessions SET admin = TRUE WHERE user_id = $1 AND name = 'fixture device'",
        )
        .bind(user_id)
        .execute(&*database)
        .await
        .unwrap();
        let mut client = client(&url).await;
        let limits = proto::UserLimits {
            max_sessions: 3,
            max_size: 100 * 1024 * 1024,
        };

        client
            .set_user_limits(authorized(
                SetUserLimitsRequest {
                    user_id: user_id.to_string(),
                    limits: Some(limits),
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
        let user = details.user.unwrap();
        assert_eq!(user.limits, Some(limits));
        assert_eq!(user.total_size, 3);
        assert_eq!(details.sessions.len(), 2);
        assert_eq!(details.open_sessions, 1);
        // The change is audited, naming the user.
        let response = client
            .list_audit_events(authorized(
                ListAuditEventsRequest {
                    page: page(10),
                    target_id: user_id.to_string(),
                    ..Default::default()
                },
                &admin_token,
            ))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.total, 1);
        assert_eq!(
            response.events[0].method,
            "/admin.v1.AdminService/SetUserLimits"
        );
    }

    #[tokio::test]
    async fn setting_limits_refuses_an_unknown_user_a_bad_id_and_missing_limits() {
        let (url, database) = start_server().await;
        let (_, admin_token) = insert_user(&database, "root", "admin").await;
        let mut client = client(&url).await;

        let err = client
            .set_user_limits(authorized(
                SetUserLimitsRequest {
                    user_id: Uuid::now_v7().to_string(),
                    limits: Some(proto::UserLimits::default()),
                },
                &admin_token,
            ))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);

        for request in [
            SetUserLimitsRequest {
                user_id: "not-a-uuid".to_string(),
                limits: Some(proto::UserLimits::default()),
            },
            SetUserLimitsRequest {
                user_id: Uuid::now_v7().to_string(),
                limits: None,
            },
            SetUserLimitsRequest {
                user_id: Uuid::now_v7().to_string(),
                limits: Some(proto::UserLimits {
                    max_size: u64::MAX,
                    ..Default::default()
                }),
            },
        ] {
            let err = client
                .set_user_limits(authorized(request, &admin_token))
                .await
                .unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument);
        }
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
            .list_users(authorized(ListUsersRequest::default(), &admin_token))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    async fn insert_report(
        pool: &PgPool,
        content: &str,
        device_type: &str,
        created_at: i64,
    ) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO reports (id, report, user_note, device_type, client_id, script_id, \
             script_version, duration_ms, created_at, run_id) \
             VALUES ($1, $2, 'It hung', $3, 'fyde-android', $4, 2, 1500, $5, $6)",
        )
        .bind(id)
        .bind(content)
        .bind(device_type)
        .bind(Uuid::now_v7())
        .bind(created_at)
        .bind(Uuid::new_v4())
        .execute(pool)
        .await
        .unwrap();
        id
    }

    #[tokio::test]
    async fn an_admin_lists_reports_newest_first_and_fetches_one() {
        let (url, database) = start_server().await;
        let (_, admin_token) = insert_user(&database, "root", "admin").await;
        let content = r#"{"outcome":"failed","error_code":5002}"#;
        let older = insert_report(
            &database,
            r#"{"outcome":"succeeded"}"#,
            "ios",
            1_700_000_000,
        )
        .await;
        let newer = insert_report(&database, content, "android", 1_700_000_100).await;
        let mut client = client(&url).await;

        let listed = client
            .list_reports(authorized(
                ListReportsRequest {
                    page: page(10),
                    ..Default::default()
                },
                &admin_token,
            ))
            .await
            .unwrap()
            .into_inner();
        let failed = client
            .list_reports(authorized(
                ListReportsRequest {
                    page: page(10),
                    outcome: "failed".to_string(),
                    device_type: ReportDeviceType::Android as i32,
                    ..Default::default()
                },
                &admin_token,
            ))
            .await
            .unwrap()
            .into_inner();
        let fetched = client
            .get_report(authorized(
                GetReportRequest {
                    report_id: newer.to_string(),
                },
                &admin_token,
            ))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(listed.total, 2);
        let ids: Vec<_> = listed
            .reports
            .iter()
            .map(|report| report.id.clone())
            .collect();
        assert_eq!(ids, [newer.to_string(), older.to_string()]);
        let summary = &listed.reports[0];
        assert_eq!(summary.device_type, ReportDeviceType::Android as i32);
        assert_eq!(summary.user_note.as_deref(), Some("It hung"));
        assert_eq!(summary.duration_ms, 1500);
        assert_eq!(summary.created_at, 1_700_000_100);
        assert_eq!(summary.size, content.len() as u64);
        assert_eq!(summary.outcome.as_deref(), Some("failed"));
        assert_eq!(summary.error_code, Some(5002));
        assert_eq!(failed.total, 1);
        assert_eq!(failed.reports[0].id, newer.to_string());
        assert_eq!(fetched.report, content);
        assert_eq!(fetched.summary.unwrap().id, newer.to_string());
    }

    #[tokio::test]
    async fn get_report_fails_with_not_found_for_an_unknown_report() {
        let (url, database) = start_server().await;
        let (_, admin_token) = insert_user(&database, "root", "admin").await;

        let err = client(&url)
            .await
            .get_report(authorized(
                GetReportRequest {
                    report_id: Uuid::now_v7().to_string(),
                },
                &admin_token,
            ))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn a_regular_user_cant_list_reports() {
        let (url, database) = start_server().await;
        let (_, token) = insert_user(&database, "alice", "user").await;

        let err = client(&url)
            .await
            .list_reports(authorized(
                ListReportsRequest {
                    page: page(10),
                    ..Default::default()
                },
                &token,
            ))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }

    #[tokio::test]
    async fn every_admin_action_is_audited_with_its_target_and_outcome() {
        let (url, database) = start_server().await;
        let (admin_id, admin_token) = insert_user(&database, "root", "admin").await;
        let (user_id, user_token) = insert_user(&database, "alice", "user").await;
        let mut client = client(&url).await;

        client
            .set_user_role(authorized(
                SetUserRoleRequest {
                    user_id: user_id.to_string(),
                    role: UserRole::User as i32,
                },
                &admin_token,
            ))
            .await
            .unwrap();
        // Refused by the service: still recorded, with its code.
        client
            .delete_user(authorized(
                DeleteUserRequest {
                    user_id: admin_id.to_string(),
                },
                &admin_token,
            ))
            .await
            .unwrap_err();
        // Refused by the middleware: recorded, with no target.
        client
            .delete_user(authorized(
                DeleteUserRequest {
                    user_id: admin_id.to_string(),
                },
                &user_token,
            ))
            .await
            .unwrap_err();
        // Reads aren't recorded.
        client
            .get_stats(authorized(GetStatsRequest {}, &admin_token))
            .await
            .unwrap();

        let response = client
            .list_audit_events(authorized(
                ListAuditEventsRequest {
                    page: page(10),
                    ..Default::default()
                },
                &admin_token,
            ))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(response.total, 3);
        let events: Vec<_> = response
            .events
            .iter()
            .map(|event| {
                (
                    event.actor_user_id.clone(),
                    event.method.as_str(),
                    event.target_id.as_str(),
                    event.status_code.as_str(),
                )
            })
            .collect();
        assert_eq!(
            events,
            vec![
                (
                    user_id.to_string(),
                    "/admin.v1.AdminService/DeleteUser",
                    "",
                    "PERMISSION_DENIED",
                ),
                (
                    admin_id.to_string(),
                    "/admin.v1.AdminService/DeleteUser",
                    admin_id.to_string().as_str(),
                    "FAILED_PRECONDITION",
                ),
                (
                    admin_id.to_string(),
                    "/admin.v1.AdminService/SetUserRole",
                    user_id.to_string().as_str(),
                    "OK",
                ),
            ]
        );

        let response = client
            .list_audit_events(authorized(
                ListAuditEventsRequest {
                    page: page(10),
                    target_id: user_id.to_string(),
                    ..Default::default()
                },
                &admin_token,
            ))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.total, 1);
    }

    #[tokio::test]
    async fn an_admin_filters_and_sorts_users() {
        let (url, database) = start_server().await;
        let (admin_id, admin_token) = insert_user(&database, "root", "admin").await;
        let (alice_id, _) = insert_user(&database, "alice", "user").await;
        let mut client = client(&url).await;

        let response = client
            .list_users(authorized(
                ListUsersRequest {
                    page: page(10),
                    role: UserRole::User as i32,
                    ..Default::default()
                },
                &admin_token,
            ))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.total, 1);
        assert_eq!(response.users[0].id, alice_id.to_string());

        let response = client
            .list_users(authorized(
                ListUsersRequest {
                    page: page(10),
                    sort: proto::UserSort::UsernameAsc as i32,
                    ..Default::default()
                },
                &admin_token,
            ))
            .await
            .unwrap()
            .into_inner();
        let ids: Vec<_> = response.users.iter().map(|user| user.id.clone()).collect();
        assert_eq!(ids, vec![alice_id.to_string(), admin_id.to_string()]);
    }

    #[tokio::test]
    async fn an_admin_lists_every_session() {
        let (url, database) = start_server().await;
        let (_, admin_token) = insert_user(&database, "root", "admin").await;
        insert_user(&database, "alice", "user").await;

        let response = client(&url)
            .await
            .list_sessions(authorized(
                ListSessionsRequest {
                    page: page(10),
                    device_name_contains: "LAP".to_string(),
                },
                &admin_token,
            ))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.total, 2);
    }
}
