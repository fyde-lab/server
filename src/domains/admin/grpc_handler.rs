use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tonic::{Request, Response, Status};
use uuid::Uuid;

use super::{
    AdminError, AdminService, CreateIcon, CreateScript, DeleteAccount, DeleteScript, DeleteUser,
    GetAccount, GetReport, GetScript, GetStatsHistory, GetUser, ListAccounts, ListAuditEvents,
    ListReports, ListScripts, ListSessions, ListUsers, RevokeSession, RevokeUserSessions,
    ScriptContent, SetAccountPlan, SetPlan, SetScriptVisibility, SetUserRole, Stats, UpdateScript,
    UserSummary,
};
use crate::domains::accounts::Account;
use crate::domains::audit::AuditEvent;
use crate::domains::plans::Plan;
use crate::domains::reports::{DeviceType, ReportSummary};
use crate::domains::scripts::{
    Script, ScriptParameter, ScriptParameterChoice, ScriptParameterType,
};
use crate::domains::sessions::Session;
use crate::domains::users::{Role, User, UserSort as DomainUserSort};
use crate::tools::auth;

pub mod proto {
    tonic::include_proto!("admin.v1");
}

use proto::{
    CreateIconRequest, CreateIconResponse, CreateScriptRequest, CreateScriptResponse,
    DeleteAccountRequest, DeleteAccountResponse, DeleteScriptRequest, DeleteScriptResponse,
    DeleteUserRequest, DeleteUserResponse, GetAccountRequest, GetAccountResponse, GetReportRequest,
    GetReportResponse, GetScriptRequest, GetScriptResponse, GetStatsHistoryRequest,
    GetStatsHistoryResponse, GetStatsRequest, GetStatsResponse, GetUserRequest, GetUserResponse,
    ListAccountsRequest, ListAccountsResponse, ListAuditEventsRequest, ListAuditEventsResponse,
    ListPlansRequest, ListPlansResponse, ListReportsRequest, ListReportsResponse,
    ListScriptsRequest, ListScriptsResponse, ListSessionsRequest, ListSessionsResponse,
    ListUsersRequest, ListUsersResponse, ReportDeviceType, RevokeSessionRequest,
    RevokeSessionResponse, RevokeUserSessionsRequest, RevokeUserSessionsResponse,
    SetAccountPlanRequest, SetAccountPlanResponse, SetPlanRequest, SetPlanResponse,
    SetScriptVisibilityRequest, SetScriptVisibilityResponse, SetUserRoleRequest,
    SetUserRoleResponse, StatsSample, UpdateScriptRequest, UpdateScriptResponse, UserRole,
    UserSort,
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

/// Converts a request's script content into the domain's. An unspecified
/// (or unknown) parameter type reads as a string, the most permissive form
/// control, rather than failing the whole request.
fn content_into_domain(content: Option<proto::ScriptContent>) -> Result<ScriptContent, Status> {
    let content = content.ok_or_else(|| Status::invalid_argument("missing content"))?;

    Ok(ScriptContent {
        icon_id: parse_optional_uuid("content.icon_id", &content.icon_id)?,
        name: content.name,
        description: content.description,
        short_description: content.short_description,
        is_public: content.is_public,
        script: content.script,
        allowed_domains: content.allowed_domains,
        parameters: parameters_into_domain(content.parameters),
        script_type: content.r#type,
        uses_browser: content.uses_browser,
    })
}

fn parameters_into_domain(
    parameters: HashMap<String, proto::ScriptParameter>,
) -> HashMap<String, ScriptParameter> {
    parameters
        .into_iter()
        .map(|(key, parameter)| {
            let parameter_type = match proto::script_parameter::Type::try_from(parameter.r#type) {
                Ok(proto::script_parameter::Type::Number) => ScriptParameterType::Number,
                Ok(proto::script_parameter::Type::Boolean) => ScriptParameterType::Boolean,
                _ => ScriptParameterType::String,
            };
            (
                key,
                ScriptParameter {
                    label: parameter.label,
                    placeholder: parameter.placeholder,
                    parameter_type,
                    required: parameter.required,
                    secret: parameter.secret,
                    choices: parameter
                        .choices
                        .into_iter()
                        .map(|choice| ScriptParameterChoice {
                            value: choice.value,
                            label: choice.label,
                        })
                        .collect(),
                },
            )
        })
        .collect()
}

/// Maps a proto device type filter to the domain's: `None` (no filter) for
/// REPORT_DEVICE_TYPE_UNSPECIFIED, INVALID_ARGUMENT for a value this server
/// doesn't know.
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
                plan_id: non_empty(request.plan_id),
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

    async fn delete_account(
        &self,
        request: Request<DeleteAccountRequest>,
    ) -> Result<Response<DeleteAccountResponse>, Status> {
        let actor_id = auth::session(&request)?.user_id();
        auth::audit_target(&request, &request.get_ref().account_id);
        let account_id = parse_uuid("account_id", &request.into_inner().account_id)?;

        self.service
            .delete_account(DeleteAccount {
                actor_id,
                account_id,
            })
            .await
            .map_err(|err| to_status(err, "delete account"))?;

        Ok(Response::new(DeleteAccountResponse {}))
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
        auth::audit_target(&request, &request.get_ref().account_id);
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

    async fn list_scripts(
        &self,
        request: Request<ListScriptsRequest>,
    ) -> Result<Response<ListScriptsResponse>, Status> {
        let request = request.into_inner();
        let page = request.page.unwrap_or_default();
        let owner_user_id = parse_optional_uuid("owner_user_id", &request.owner_user_id)?;

        let page = self
            .service
            .list_scripts(ListScripts {
                offset: page.offset,
                limit: page.limit,
                owner_user_id,
                script_type: non_empty(request.r#type),
                is_public: request.is_public,
                name_contains: non_empty(request.name_contains),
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
        auth::audit_target(&request, &request.get_ref().script_id);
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
        auth::audit_target(&request, &request.get_ref().script_id);
        let script_id = parse_uuid("script_id", &request.into_inner().script_id)?;

        self.service
            .delete_script(DeleteScript { script_id })
            .await
            .map_err(|err| to_status(err, "delete script"))?;

        Ok(Response::new(DeleteScriptResponse {}))
    }

    async fn create_script(
        &self,
        request: Request<CreateScriptRequest>,
    ) -> Result<Response<CreateScriptResponse>, Status> {
        let actor_id = auth::session(&request)?.user_id();
        let audit_target = auth::AuditTarget::of(&request);
        let content = content_into_domain(request.into_inner().content)?;

        let script = self
            .service
            .create_script(CreateScript { actor_id, content })
            .await
            .map_err(|err| to_status(err, "create script"))?;
        // Only now is there something to name: the script just created.
        audit_target.set(&script.id().to_string());

        Ok(Response::new(CreateScriptResponse {
            script: Some(script.into()),
        }))
    }

    async fn update_script(
        &self,
        request: Request<UpdateScriptRequest>,
    ) -> Result<Response<UpdateScriptResponse>, Status> {
        auth::audit_target(&request, &request.get_ref().script_id);
        let request = request.into_inner();
        let script_id = parse_uuid("script_id", &request.script_id)?;
        let content = content_into_domain(request.content)?;

        let script = self
            .service
            .update_script(UpdateScript { script_id, content })
            .await
            .map_err(|err| to_status(err, "update script"))?;

        Ok(Response::new(UpdateScriptResponse {
            script: Some(script.into()),
        }))
    }

    async fn create_icon(
        &self,
        request: Request<CreateIconRequest>,
    ) -> Result<Response<CreateIconResponse>, Status> {
        let audit_target = auth::AuditTarget::of(&request);
        let content = request.into_inner().content;

        let icon = self
            .service
            .create_icon(CreateIcon { content })
            .await
            .map_err(|err| to_status(err, "create icon"))?;
        audit_target.set(&icon.id().to_string());

        Ok(Response::new(CreateIconResponse {
            icon_id: icon.id().to_string(),
        }))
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

    async fn get_script(
        &self,
        request: Request<GetScriptRequest>,
    ) -> Result<Response<GetScriptResponse>, Status> {
        let script_id = parse_uuid("script_id", &request.into_inner().script_id)?;

        let details = self
            .service
            .get_script(GetScript { script_id })
            .await
            .map_err(|err| to_status(err, "get script"))?;

        let content = script_content(&details.script);
        Ok(Response::new(GetScriptResponse {
            script: Some(details.script.into()),
            enabled_by_count: details.enabled_by_count,
            content: Some(content),
        }))
    }

    async fn list_accounts(
        &self,
        request: Request<ListAccountsRequest>,
    ) -> Result<Response<ListAccountsResponse>, Status> {
        let request = request.into_inner();
        let page = request.page.unwrap_or_default();

        let page = self
            .service
            .list_accounts(ListAccounts {
                offset: page.offset,
                limit: page.limit,
                plan_id: non_empty(request.plan_id),
            })
            .await
            .map_err(|err| to_status(err, "list accounts"))?;

        Ok(Response::new(ListAccountsResponse {
            accounts: page.accounts.into_iter().map(Into::into).collect(),
            total: page.total,
        }))
    }

    async fn get_account(
        &self,
        request: Request<GetAccountRequest>,
    ) -> Result<Response<GetAccountResponse>, Status> {
        let account_id = parse_uuid("account_id", &request.into_inner().account_id)?;

        let details = self
            .service
            .get_account(GetAccount { account_id })
            .await
            .map_err(|err| to_status(err, "get account"))?;

        let plan_id = details.plan.id().to_string();
        Ok(Response::new(GetAccountResponse {
            users: details
                .users
                .into_iter()
                .map(|user: User| {
                    UserSummary {
                        user,
                        plan_id: plan_id.clone(),
                    }
                    .into()
                })
                .collect(),
            account: Some(details.account.into()),
            plan: Some(details.plan.into()),
            enabled_scripts: u32::try_from(details.enabled_scripts).unwrap_or(u32::MAX),
            open_sessions: u32::try_from(details.open_sessions).unwrap_or(u32::MAX),
            sessions: details.sessions.into_iter().map(Into::into).collect(),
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

    async fn set_plan(
        &self,
        request: Request<SetPlanRequest>,
    ) -> Result<Response<SetPlanResponse>, Status> {
        if let Some(plan) = &request.get_ref().plan {
            auth::audit_target(&request, &plan.id);
        }
        let plan = request
            .into_inner()
            .plan
            .ok_or_else(|| Status::invalid_argument("missing plan"))?;

        self.service
            .set_plan(SetPlan {
                id: plan.id,
                max_users: plan.max_users,
                max_scripts: plan.max_scripts,
                max_sessions: plan.max_sessions,
                max_size: plan.max_size,
            })
            .await
            .map_err(|err| to_status(err, "set plan"))?;

        Ok(Response::new(SetPlanResponse {}))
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
            account_count: stats.account_count,
            open_session_count: stats.open_session_count,
            script_count: stats.script_count,
            public_script_count: stats.public_script_count,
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

/// Everything `UpdateScript` takes, as `script` currently stores it.
fn script_content(script: &Script) -> proto::ScriptContent {
    proto::ScriptContent {
        name: script.name().to_string(),
        is_public: script.is_public(),
        script: script.script().to_string(),
        description: script.description().to_string(),
        short_description: script.short_description().to_string(),
        allowed_domains: script.allowed_domains().to_vec(),
        r#type: script.r#type().to_string(),
        parameters: script
            .parameters()
            .iter()
            .map(|(key, parameter)| {
                let r#type = match parameter.parameter_type {
                    ScriptParameterType::String => proto::script_parameter::Type::String,
                    ScriptParameterType::Number => proto::script_parameter::Type::Number,
                    ScriptParameterType::Boolean => proto::script_parameter::Type::Boolean,
                };
                (
                    key.clone(),
                    proto::ScriptParameter {
                        label: parameter.label.clone(),
                        placeholder: parameter.placeholder.clone(),
                        r#type: r#type as i32,
                        required: parameter.required,
                        secret: parameter.secret,
                        choices: parameter
                            .choices
                            .iter()
                            .map(|choice| proto::script_parameter::Choice {
                                value: choice.value.clone(),
                                label: choice.label.clone(),
                            })
                            .collect(),
                    },
                )
            })
            .collect(),
        icon_id: script
            .icon_id()
            .map(|icon_id| icon_id.to_string())
            .unwrap_or_default(),
        uses_browser: script.uses_browser(),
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
            admin: session.is_admin(),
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
            uses_browser: script.uses_browser(),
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
    async fn an_admin_lists_every_user_with_its_plan() {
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
        for id in [first, second] {
            sqlx::query(
                "INSERT INTO changelog (id, user_id, encrypted_content, size_byte) VALUES ($1, $2, 'x', 1)",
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
                // Alice's account stays.
                account_count: 3,
                open_session_count: 2,
                script_count: 0,
                public_script_count: 0,
                changelog_entry_count: 0,
                total_size: 6,
            }
        );
        // Without alice, nor what she stored.
        let account = client
            .get_account(authorized(
                GetAccountRequest {
                    account_id: user_id.to_string(),
                },
                &admin_token,
            ))
            .await
            .unwrap()
            .into_inner();
        assert!(account.users.is_empty());
        assert_eq!(account.account.unwrap().total_size, 0);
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
    async fn deleting_an_account_removes_it_and_every_user_it_holds() {
        let (url, database) = start_server().await;
        let (_, admin_token) = insert_user(&database, "root", "admin").await;
        let (alice_id, alice_token) = insert_user(&database, "alice", "user").await;
        let (bob_id, _) = insert_user(&database, "bob", "user").await;
        // A second user on alice's account.
        let carol_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO users (id, username, opaque_record, created_at, account_id, role, total_size, language) \
             VALUES ($1, 'carol', $2, 1700000000, $3, 'user', 0, 'en')",
        )
        .bind(carol_id)
        .bind(vec![1u8, 2, 3])
        .bind(alice_id)
        .execute(&*database)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO changelog (id, user_id, encrypted_content, size_byte) VALUES ($1, $2, 'x', 1)",
        )
        .bind(Uuid::now_v7())
        .bind(carol_id)
        .execute(&*database)
        .await
        .unwrap();
        let mut client = client(&url).await;

        client
            .delete_account(authorized(
                DeleteAccountRequest {
                    account_id: alice_id.to_string(),
                },
                &admin_token,
            ))
            .await
            .unwrap();

        let err = client
            .get_account(authorized(
                GetAccountRequest {
                    account_id: alice_id.to_string(),
                },
                &admin_token,
            ))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
        for user_id in [alice_id, carol_id] {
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
        }
        // Another account is untouched.
        client
            .get_user(authorized(
                GetUserRequest {
                    user_id: bob_id.to_string(),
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
        assert_eq!(stats.user_count, 2);
        assert_eq!(stats.account_count, 2);
        assert_eq!(stats.changelog_entry_count, 0);
        // Alice's session went with her.
        let err = client
            .get_stats(authorized(GetStatsRequest {}, &alice_token))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[tokio::test]
    async fn deleting_an_unknown_account_is_not_found_and_audited() {
        let (url, database) = start_server().await;
        let (_, admin_token) = insert_user(&database, "root", "admin").await;
        let account_id = Uuid::now_v7().to_string();
        let mut client = client(&url).await;

        let err = client
            .delete_account(authorized(
                DeleteAccountRequest {
                    account_id: account_id.clone(),
                },
                &admin_token,
            ))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::NotFound);
        let response = client
            .list_audit_events(authorized(
                ListAuditEventsRequest {
                    page: page(10),
                    target_id: account_id,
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
            "/admin.v1.AdminService/DeleteAccount"
        );
        assert_eq!(response.events[0].status_code, "NOT_FOUND");
    }

    #[tokio::test]
    async fn an_admin_cant_delete_its_own_account_and_nothing_is_deleted() {
        let (url, database) = start_server().await;
        let (root_id, root_token) = insert_user(&database, "root", "admin").await;
        // Another user on root's account, which must survive the refusal.
        let other_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO users (id, username, opaque_record, created_at, account_id, role, total_size, language) \
             VALUES ($1, 'aaron', $2, 1600000000, $3, 'user', 0, 'en')",
        )
        .bind(other_id)
        .bind(vec![1u8, 2, 3])
        .bind(root_id)
        .execute(&*database)
        .await
        .unwrap();
        let mut client = client(&url).await;

        let err = client
            .delete_account(authorized(
                DeleteAccountRequest {
                    account_id: root_id.to_string(),
                },
                &root_token,
            ))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        let account = client
            .get_account(authorized(
                GetAccountRequest {
                    account_id: root_id.to_string(),
                },
                &root_token,
            ))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(account.users.len(), 2);
    }

    #[tokio::test]
    async fn deleting_an_account_with_an_invalid_id_is_invalid_argument() {
        let (url, database) = start_server().await;
        let (_, admin_token) = insert_user(&database, "root", "admin").await;

        let err = client(&url)
            .await
            .delete_account(authorized(
                DeleteAccountRequest {
                    account_id: "not-a-uuid".to_string(),
                },
                &admin_token,
            ))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::InvalidArgument);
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
            .list_scripts(authorized(ListScriptsRequest::default(), &admin_token))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    fn script_content(name: &str, icon_id: &str) -> Option<proto::ScriptContent> {
        Some(proto::ScriptContent {
            name: name.to_string(),
            is_public: true,
            script: "return { run = function(parameters) end }".to_string(),
            description: "Fetches statements".to_string(),
            short_description: "Statements".to_string(),
            allowed_domains: vec!["example.com".to_string()],
            r#type: "scraper".to_string(),
            parameters: HashMap::from([(
                "password".to_string(),
                proto::ScriptParameter {
                    label: "Mot de passe".to_string(),
                    placeholder: String::new(),
                    r#type: proto::script_parameter::Type::String as i32,
                    required: true,
                    secret: true,
                    choices: Vec::new(),
                },
            )]),
            icon_id: icon_id.to_string(),
            uses_browser: true,
        })
    }

    #[tokio::test]
    async fn an_admin_creates_an_icon_and_a_script_then_updates_the_script() {
        let (url, database) = start_server().await;
        let (admin_id, admin_token) = insert_user(&database, "root", "admin").await;
        let mut client = client(&url).await;

        let icon_id = client
            .create_icon(authorized(
                CreateIconRequest {
                    content: vec![1, 2, 3],
                },
                &admin_token,
            ))
            .await
            .unwrap()
            .into_inner()
            .icon_id;
        // The same image again is the same icon.
        let same_icon_id = client
            .create_icon(authorized(
                CreateIconRequest {
                    content: vec![1, 2, 3],
                },
                &admin_token,
            ))
            .await
            .unwrap()
            .into_inner()
            .icon_id;
        assert_eq!(same_icon_id, icon_id);

        let created = client
            .create_script(authorized(
                CreateScriptRequest {
                    content: script_content("Ameli", &icon_id),
                },
                &admin_token,
            ))
            .await
            .unwrap()
            .into_inner()
            .script
            .unwrap();
        assert_eq!(created.owner_user_id, admin_id.to_string());
        assert_eq!(created.version, 1);
        assert!(created.is_public);
        assert!(created.uses_browser);

        let updated = client
            .update_script(authorized(
                UpdateScriptRequest {
                    script_id: created.id.clone(),
                    content: script_content("Ameli v2", "").map(|content| proto::ScriptContent {
                        uses_browser: false,
                        ..content
                    }),
                },
                &admin_token,
            ))
            .await
            .unwrap()
            .into_inner()
            .script
            .unwrap();
        assert_eq!(updated.id, created.id);
        assert_eq!(updated.name, "Ameli v2");
        assert_eq!(updated.version, 2);
        assert!(!updated.uses_browser);

        let (settings, stored_icon_id, stored_uses_browser): (String, Option<Uuid>, bool) =
            sqlx::query_as(
                "SELECT settings::text, icon_id, uses_browser FROM scripts WHERE id = $1",
            )
            .bind(Uuid::parse_str(&created.id).unwrap())
            .fetch_one(&*database)
            .await
            .unwrap();
        assert!(settings.contains("Mot de passe"), "{settings}");
        assert_eq!(stored_icon_id, None);
        assert!(!stored_uses_browser);
    }

    #[tokio::test]
    async fn an_admin_updates_a_script_another_user_owns() {
        let (url, database) = start_server().await;
        let (_, admin_token) = insert_user(&database, "root", "admin").await;
        let (other_admin_id, other_admin_token) = insert_user(&database, "other", "admin").await;
        let mut client = client(&url).await;

        let created = client
            .create_script(authorized(
                CreateScriptRequest {
                    content: script_content("Ameli", ""),
                },
                &other_admin_token,
            ))
            .await
            .unwrap()
            .into_inner()
            .script
            .unwrap();

        let updated = client
            .update_script(authorized(
                UpdateScriptRequest {
                    script_id: created.id,
                    content: script_content("Ameli v2", ""),
                },
                &admin_token,
            ))
            .await
            .unwrap()
            .into_inner()
            .script
            .unwrap();

        assert_eq!(updated.owner_user_id, other_admin_id.to_string());
        assert_eq!(updated.version, 2);
    }

    #[tokio::test]
    async fn a_regular_user_cant_write_scripts_or_icons() {
        let (url, database) = start_server().await;
        let (_, token) = insert_user(&database, "alice", "user").await;
        let mut client = client(&url).await;

        let err = client
            .create_icon(authorized(
                CreateIconRequest {
                    content: vec![1, 2, 3],
                },
                &token,
            ))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        let err = client
            .create_script(authorized(
                CreateScriptRequest {
                    content: script_content("Ameli", ""),
                },
                &token,
            ))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        let err = client
            .update_script(authorized(
                UpdateScriptRequest {
                    script_id: Uuid::now_v7().to_string(),
                    content: script_content("Ameli", ""),
                },
                &token,
            ))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        let (scripts, icons): (i64, i64) =
            sqlx::query_as("SELECT (SELECT COUNT(*) FROM scripts), (SELECT COUNT(*) FROM icons)")
                .fetch_one(&*database)
                .await
                .unwrap();
        assert_eq!((scripts, icons), (0, 0));
    }

    #[tokio::test]
    async fn rejects_invalid_script_and_icon_writes() {
        let (url, database) = start_server().await;
        let (_, admin_token) = insert_user(&database, "root", "admin").await;
        let mut client = client(&url).await;

        for content in [
            None,
            script_content("", ""),
            script_content("Ameli", "not-a-uuid"),
            script_content("Ameli", &Uuid::now_v7().to_string()),
            script_content("Ameli", "").map(|content| proto::ScriptContent {
                r#type: "unknown".to_string(),
                ..content
            }),
        ] {
            let err = client
                .create_script(authorized(CreateScriptRequest { content }, &admin_token))
                .await
                .unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument);
        }

        let err = client
            .update_script(authorized(
                UpdateScriptRequest {
                    script_id: Uuid::now_v7().to_string(),
                    content: script_content("Ameli", ""),
                },
                &admin_token,
            ))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);

        // The size bound itself is tested by `icons`' own models.
        let err = client
            .create_icon(authorized(
                CreateIconRequest {
                    content: Vec::new(),
                },
                &admin_token,
            ))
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

        let response = client
            .list_users(authorized(
                ListUsersRequest {
                    page: page(10),
                    plan_id: "basic".to_string(),
                    ..Default::default()
                },
                &admin_token,
            ))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.total, 0);
    }

    #[tokio::test]
    async fn an_admin_reads_an_account_and_every_session() {
        let (url, database) = start_server().await;
        let (_, admin_token) = insert_user(&database, "root", "admin").await;
        let (alice_id, _) = insert_user(&database, "alice", "user").await;
        let mut client = client(&url).await;

        // `insert_user` gives each user an account with its own id.
        let response = client
            .get_account(authorized(
                GetAccountRequest {
                    account_id: alice_id.to_string(),
                },
                &admin_token,
            ))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.account.unwrap().id, alice_id.to_string());
        assert_eq!(response.plan.unwrap().id, "free");
        assert_eq!(response.users.len(), 1);
        assert_eq!(response.users[0].username, "alice");
        assert_eq!(response.open_sessions, 1);
        assert_eq!(response.sessions.len(), 1);
        assert_eq!(response.enabled_scripts, 0);

        let err = client
            .get_account(authorized(
                GetAccountRequest {
                    account_id: Uuid::now_v7().to_string(),
                },
                &admin_token,
            ))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);

        let response = client
            .list_accounts(authorized(
                ListAccountsRequest {
                    page: page(10),
                    plan_id: "free".to_string(),
                },
                &admin_token,
            ))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.total, 2);

        let response = client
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

    #[tokio::test]
    async fn an_admin_creates_and_edits_a_plan() {
        let (url, database) = start_server().await;
        let (_, admin_token) = insert_user(&database, "root", "admin").await;
        let mut client = client(&url).await;
        let plan = proto::Plan {
            id: "pro".to_string(),
            max_users: 1,
            max_scripts: 50,
            max_sessions: 10,
            max_size: 1 << 30,
        };

        client
            .set_plan(authorized(
                SetPlanRequest {
                    plan: Some(plan.clone()),
                },
                &admin_token,
            ))
            .await
            .unwrap();
        client
            .set_plan(authorized(
                SetPlanRequest {
                    plan: Some(proto::Plan {
                        max_scripts: 60,
                        ..plan.clone()
                    }),
                },
                &admin_token,
            ))
            .await
            .unwrap();

        let plans = client
            .list_plans(authorized(ListPlansRequest {}, &admin_token))
            .await
            .unwrap()
            .into_inner()
            .plans;
        let pro = plans.iter().find(|plan| plan.id == "pro").unwrap();
        assert_eq!(pro.max_scripts, 60);

        for invalid in [
            None,
            Some(proto::Plan {
                max_users: 2,
                ..plan.clone()
            }),
            Some(proto::Plan {
                id: "Pro".to_string(),
                ..plan
            }),
        ] {
            let err = client
                .set_plan(authorized(SetPlanRequest { plan: invalid }, &admin_token))
                .await
                .unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument);
        }
    }

    #[tokio::test]
    async fn get_script_tells_how_many_users_enabled_it() {
        let (url, database) = start_server().await;
        let (_, admin_token) = insert_user(&database, "root", "admin").await;
        let (alice_id, _) = insert_user(&database, "alice", "user").await;
        let mut client = client(&url).await;

        let created = client
            .create_script(authorized(
                CreateScriptRequest {
                    content: script_content("Ameli", ""),
                },
                &admin_token,
            ))
            .await
            .unwrap()
            .into_inner()
            .script
            .unwrap();
        sqlx::query(
            "INSERT INTO user_scripts (user_id, script_id, enabled_at) VALUES ($1, $2, 1700000000)",
        )
        .bind(alice_id)
        .bind(Uuid::parse_str(&created.id).unwrap())
        .execute(&*database)
        .await
        .unwrap();

        let response = client
            .get_script(authorized(
                GetScriptRequest {
                    script_id: created.id.clone(),
                },
                &admin_token,
            ))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(response.enabled_by_count, 1);
        assert_eq!(response.content.unwrap().name, "Ameli");

        // The audit trail names what was created.
        let events = client
            .list_audit_events(authorized(
                ListAuditEventsRequest {
                    page: page(10),
                    ..Default::default()
                },
                &admin_token,
            ))
            .await
            .unwrap()
            .into_inner()
            .events;
        assert_eq!(events[0].method, "/admin.v1.AdminService/CreateScript");
        assert_eq!(events[0].target_id, created.id);
    }
}
