//! The MCP tools: each translates its JSON input into a domain call on an
//! admin-only service (`admin`, `clients`) or one the admin panel reads
//! (`attributes`, `icons`), and the result back into JSON. No business
//! rules: validation and decisions stay in those services.

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use http::request::Parts;
use rmcp::handler::server::tool::{Extension, ToolCallContext};
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    ServerCapabilities, ServerConfig,
};
use rmcp::service::RequestContext;
use rmcp::{ErrorData, Json, RoleServer, ServerHandler, tool, tool_router};
use uuid::Uuid;

use super::models::{
    AccountDetailsOutput, AccountIdInput, AccountsPageOutput, AttributeOutput, AttributesOutput,
    AuditEventsPageOutput, ClientIdInput, ClientOutput, ClientsOutput, CreateIconInput,
    CreateScriptInput, DoneOutput, GetStatsHistoryInput, IconCreatedOutput, IconIdInput,
    ListAccountsInput, ListAuditEventsInput, ListReportsInput, ListScriptsInput, ListSessionsInput,
    ListUsersInput, PlanOutput, PlansOutput, ReportIdInput, ReportOutput, ReportsPageOutput,
    RevokedOutput, ScriptContentInput, ScriptIdInput, ScriptOutput, ScriptsPageOutput,
    SessionIdInput, SessionsPageOutput, SetAccountPlanInput, SetClientInput,
    SetDefaultAttributeInput, SetPlanInput, SetScriptVisibilityInput, SetUserRoleInput,
    StatsHistoryOutput, StatsOutput, UpdateScriptInput, UserDetailsOutput, UserIdInput, UserOutput,
    UsersPageOutput, parse_timestamp,
};
use crate::domains::admin::{
    AdminError, AdminService, CreateIcon, CreateScript, DeleteScript, DeleteUser, GetAccount,
    GetReport, GetScript, GetStatsHistory, GetUser, ListAccounts, ListAuditEvents, ListReports,
    ListScripts, ListSessions, ListUserAttributes, ListUsers, RevokeSession, RevokeUserSessions,
    ScriptContent, SetAccountPlan, SetDefaultAttribute, SetPlan, SetScriptVisibility, SetUserRole,
    UpdateScript, UserSummary,
};
use crate::domains::attributes::{AttributesError, AttributesService, ListAttributes};
use crate::domains::audit::{AuditService, RecordAuditEvent};
use crate::domains::clients::{ClientsError, ClientsService, DeleteClient, GetClient, SetClient};
use crate::domains::icons::{FetchIcon, IconsError, IconsService};
use crate::domains::sessions::Session;

/// Told to every client at initialization, so a model knows what it's
/// connected to before it lists the tools.
const INSTRUCTIONS: &str = "Administration of a fyde server: users, accounts and their plans, \
sessions, scripts and their icons, client applications, default attributes, and the reports \
clients upload after running a script. `list_audit_events` tells who changed what, \
`get_stats_history` how the server grew. Every call acts as the signed-in admin. The server never sees anything users \
encrypted (documents, master keys), so no tool can read or return it. Listings are paginated \
with `offset`/`limit` (at most 100) and return a `total`. To investigate failing scripts, start \
with `list_reports` (filter on `outcome: \"failed\"`, a `script_id` or a `device_type`), then \
read the reports themselves with `get_report`. Changes take effect immediately and can't be \
undone: `delete_user` and `delete_script` are permanent.";

/// A tool's result: its JSON output, or an error the model is shown
/// (`isError`), as MCP wants for a call that ran but failed.
type ToolResult<T> = Result<Json<T>, CallToolResult>;

fn tool_error(message: impl Into<String>) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(message.into())])
}

/// A server fault, logged with its detail, which the model never sees.
fn internal_error(detail: &str, action: &str) -> CallToolResult {
    tracing::error!(error = %detail, "failed to {action}");
    tool_error(format!("failed to {action}: internal error"))
}

fn admin_error(action: &'static str) -> impl FnOnce(AdminError) -> CallToolResult {
    move |err| match err {
        AdminError::NotFound(message)
        | AdminError::InvalidInput(message)
        | AdminError::FailedPrecondition(message) => tool_error(message),
        AdminError::Storage(detail) => internal_error(&detail, action),
    }
}

fn clients_error(action: &'static str) -> impl FnOnce(ClientsError) -> CallToolResult {
    move |err| match err {
        ClientsError::NotFound(message) | ClientsError::InvalidInput(message) => {
            tool_error(message)
        }
        ClientsError::Storage(detail) => internal_error(&detail, action),
    }
}

fn parse_uuid(field: &str, value: &str) -> Result<Uuid, CallToolResult> {
    Uuid::parse_str(value).map_err(|err| tool_error(format!("invalid {field}: {err}")))
}

/// An optional string filter: absent or empty reads as unset.
fn non_empty(value: Option<String>) -> Option<String> {
    value.filter(|value| !value.is_empty())
}

/// An optional RFC 3339 bound: absent or empty reads as unset.
fn parse_optional_timestamp(
    field: &str,
    value: Option<&str>,
) -> Result<Option<std::time::SystemTime>, CallToolResult> {
    match value {
        None | Some("") => Ok(None),
        Some(value) => parse_timestamp(field, value).map(Some).map_err(tool_error),
    }
}

/// The arguments a tool call may name its target with, in the order
/// they're looked for: what the audit trail records the call targeted.
const TARGET_ARGUMENTS: [&str; 6] = [
    "user_id",
    "account_id",
    "session_id",
    "script_id",
    "id",
    "name",
];

/// What a tool call targets, from its arguments (see [`TARGET_ARGUMENTS`]).
fn call_target(arguments: Option<&serde_json::Map<String, serde_json::Value>>) -> Option<String> {
    let arguments = arguments?;
    TARGET_ARGUMENTS
        .iter()
        .find_map(|key| arguments.get(*key)?.as_str().map(str::to_string))
}

/// Like [`parse_uuid`], but an absent or empty `value` reads as `None`.
fn parse_optional_uuid(field: &str, value: Option<&str>) -> Result<Option<Uuid>, CallToolResult> {
    match value {
        None | Some("") => Ok(None),
        Some(value) => parse_uuid(field, value).map(Some),
    }
}

/// The signed-in admin's session, which `super::server`'s middleware
/// attached to the HTTP request before any tool runs.
fn caller(parts: &Parts) -> Result<&Session, CallToolResult> {
    parts
        .extensions
        .get::<Session>()
        .ok_or_else(|| tool_error("unauthenticated"))
}

fn content_into_domain(content: ScriptContentInput) -> Result<ScriptContent, CallToolResult> {
    Ok(ScriptContent {
        icon_id: parse_optional_uuid("content.icon_id", content.icon_id.as_deref())?,
        name: content.name,
        description: content.description,
        short_description: content.short_description,
        is_public: content.is_public,
        script: content.script,
        allowed_domains: content.allowed_domains,
        parameters: content
            .parameters
            .into_iter()
            .map(|(key, parameter)| (key, parameter.into()))
            .collect(),
        script_type: content.script_type,
        uses_browser: content.uses_browser,
    })
}

/// The MIME type of an image, from its magic bytes, for the formats an icon
/// is expected in. `None` for anything else.
fn image_mime_type(content: &[u8]) -> Option<&'static str> {
    if content.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if content.starts_with(&[0xff, 0xd8, 0xff]) {
        Some("image/jpeg")
    } else if content.starts_with(b"GIF87a") || content.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if content.len() >= 12 && &content[..4] == b"RIFF" && &content[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        let head = String::from_utf8_lossy(&content[..content.len().min(256)]);
        let head = head.trim_start();
        (head.starts_with("<svg") || head.starts_with("<?xml")).then_some("image/svg+xml")
    }
}

/// The admin MCP server's tools. Cloned for each request (stateless
/// streamable HTTP), so it only holds shared handles.
#[derive(Clone)]
pub struct AdminTools {
    admin: Arc<dyn AdminService>,
    clients: Arc<dyn ClientsService>,
    attributes: Arc<dyn AttributesService>,
    icons: Arc<dyn IconsService>,
    audit: Arc<dyn AuditService>,
}

#[tool_router]
impl AdminTools {
    pub fn new(
        admin: Arc<dyn AdminService>,
        clients: Arc<dyn ClientsService>,
        attributes: Arc<dyn AttributesService>,
        icons: Arc<dyn IconsService>,
        audit: Arc<dyn AuditService>,
    ) -> Self {
        Self {
            admin,
            clients,
            attributes,
            icons,
            audit,
        }
    }

    // ----- Dashboard -----

    #[tool(
        description = "Server-wide counters: users, admins, accounts, open sessions, scripts \
        (and how many are public), changelog entries, and the total bytes stored.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn get_stats(&self) -> ToolResult<StatsOutput> {
        let stats = self.admin.stats().await.map_err(admin_error("get stats"))?;
        Ok(Json(stats.into()))
    }

    // ----- Users, accounts, plans, sessions -----

    #[tool(
        description = "Lists users, each with its role, account and plan, oldest first unless \
        `sort` says otherwise (\"created_desc\", \"total_size_desc\" for the largest accounts, \
        \"username_asc\"), optionally only those whose username contains `username_contains` \
        (ignoring case), with a `role` (\"user\" or \"admin\") or on a `plan_id`.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn list_users(
        &self,
        Parameters(input): Parameters<ListUsersInput>,
    ) -> ToolResult<UsersPageOutput> {
        let page = self
            .admin
            .list_users(ListUsers {
                offset: input.page.offset,
                limit: input.page.limit,
                username_contains: non_empty(input.username_contains),
                role: input.role.map(Into::into),
                plan_id: non_empty(input.plan_id),
                sort: input.sort.into(),
            })
            .await
            .map_err(admin_error("list users"))?;

        Ok(Json(UsersPageOutput {
            users: page.users.into_iter().map(Into::into).collect(),
            total: page.total,
        }))
    }

    #[tool(
        description = "Fetches one user with its account, the account's plan (and its quotas), \
        and its open sessions (devices).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn get_user(
        &self,
        Parameters(input): Parameters<UserIdInput>,
    ) -> ToolResult<UserDetailsOutput> {
        let user_id = parse_uuid("user_id", &input.user_id)?;

        let details = self
            .admin
            .get_user(GetUser { user_id })
            .await
            .map_err(admin_error("get user"))?;

        let plan_id = details.plan.id().to_string();
        Ok(Json(UserDetailsOutput {
            user: UserOutput::from(UserSummary {
                user: details.user,
                plan_id,
            }),
            account: details.account.into(),
            plan: details.plan.into(),
            sessions: details.sessions.into_iter().map(Into::into).collect(),
        }))
    }

    #[tool(
        description = "Changes a user's role to \"user\" or \"admin\", effective on its very next \
        call. Demoting an admin also closes its admin sessions. An admin can't change its own role.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn set_user_role(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<SetUserRoleInput>,
    ) -> ToolResult<DoneOutput> {
        let actor_id = caller(&parts)?.user_id();
        let user_id = parse_uuid("user_id", &input.user_id)?;

        self.admin
            .set_user_role(SetUserRole {
                actor_id,
                user_id,
                role: input.role.into(),
            })
            .await
            .map_err(admin_error("set user role"))?;

        Ok(Json(DoneOutput::new("role changed")))
    }

    #[tool(
        description = "Permanently deletes a user and everything it owns on the server: its \
        sessions, changelog entries (its encrypted documents), scripts (disabled for every user \
        that had them enabled), and its account once no other user belongs to it. Can't be \
        undone. An admin can't delete itself.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn delete_user(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<UserIdInput>,
    ) -> ToolResult<DoneOutput> {
        let actor_id = caller(&parts)?.user_id();
        let user_id = parse_uuid("user_id", &input.user_id)?;

        self.admin
            .delete_user(DeleteUser { actor_id, user_id })
            .await
            .map_err(admin_error("delete user"))?;

        Ok(Json(DoneOutput::new("user deleted")))
    }

    #[tool(
        description = "Lists every plan an account can be on, with its quotas.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn list_plans(&self) -> ToolResult<PlansOutput> {
        let plans = self
            .admin
            .list_plans()
            .await
            .map_err(admin_error("list plans"))?;

        Ok(Json(PlansOutput {
            plans: plans.into_iter().map(Into::into).collect(),
        }))
    }

    #[tool(
        description = "Moves an account onto another plan. Its quotas change immediately; what it \
        already stores is kept even over the new limits, which then only block further writes.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn set_account_plan(
        &self,
        Parameters(input): Parameters<SetAccountPlanInput>,
    ) -> ToolResult<DoneOutput> {
        let account_id = parse_uuid("account_id", &input.account_id)?;

        self.admin
            .set_account_plan(SetAccountPlan {
                account_id,
                plan_id: input.plan_id,
            })
            .await
            .map_err(admin_error("set account plan"))?;

        Ok(Json(DoneOutput::new("plan changed")))
    }

    #[tool(
        description = "Closes one session, logging its device out on its next call.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn revoke_session(
        &self,
        Parameters(input): Parameters<SessionIdInput>,
    ) -> ToolResult<DoneOutput> {
        let session_id = parse_uuid("session_id", &input.session_id)?;

        self.admin
            .revoke_session(RevokeSession { session_id })
            .await
            .map_err(admin_error("revoke session"))?;

        Ok(Json(DoneOutput::new("session revoked")))
    }

    #[tool(
        description = "Closes every session of a user, logging it out of every device. Returns \
        how many were closed.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn revoke_user_sessions(
        &self,
        Parameters(input): Parameters<UserIdInput>,
    ) -> ToolResult<RevokedOutput> {
        let user_id = parse_uuid("user_id", &input.user_id)?;

        let revoked = self
            .admin
            .revoke_user_sessions(RevokeUserSessions { user_id })
            .await
            .map_err(admin_error("revoke user sessions"))?;

        Ok(Json(RevokedOutput { revoked }))
    }

    // ----- Scripts and icons -----

    #[tool(
        description = "Lists scripts, public or not, most recently updated first, without their \
        source (see `get_script`), optionally only those owned by `owner_user_id`, of a `type` \
        (\"scraper\" or \"parser\"), public or not (`is_public`), or whose name contains \
        `name_contains` (ignoring case).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn list_scripts(
        &self,
        Parameters(input): Parameters<ListScriptsInput>,
    ) -> ToolResult<ScriptsPageOutput> {
        let owner_user_id = parse_optional_uuid("owner_user_id", input.owner_user_id.as_deref())?;

        let page = self
            .admin
            .list_scripts(ListScripts {
                offset: input.page.offset,
                limit: input.page.limit,
                owner_user_id,
                script_type: non_empty(input.script_type),
                is_public: input.is_public,
                name_contains: non_empty(input.name_contains),
            })
            .await
            .map_err(admin_error("list scripts"))?;

        Ok(Json(ScriptsPageOutput {
            scripts: page.scripts.iter().map(Into::into).collect(),
            total: page.total,
        }))
    }

    #[tool(
        description = "Fetches one script, public or not, with its Lua source, description, \
        allowed domains and parameters (everything `update_script` takes), and how many users \
        have it enabled (`enabled_by_count`: who'd lose it if it were deleted).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn get_script(
        &self,
        Parameters(input): Parameters<ScriptIdInput>,
    ) -> ToolResult<ScriptOutput> {
        let script_id = parse_uuid("script_id", &input.script_id)?;

        let script = self
            .admin
            .get_script(GetScript { script_id })
            .await
            .map_err(admin_error("get script"))?;

        Ok(Json(script.into()))
    }

    #[tool(
        description = "Publishes (every user can find and enable it) or unpublishes a script, \
        whoever owns it, without changing its version.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn set_script_visibility(
        &self,
        Parameters(input): Parameters<SetScriptVisibilityInput>,
    ) -> ToolResult<DoneOutput> {
        let script_id = parse_uuid("script_id", &input.script_id)?;

        self.admin
            .set_script_visibility(SetScriptVisibility {
                script_id,
                is_public: input.is_public,
            })
            .await
            .map_err(admin_error("set script visibility"))?;

        Ok(Json(DoneOutput::new(if input.is_public {
            "script published"
        } else {
            "script unpublished"
        })))
    }

    #[tool(
        description = "Permanently deletes a script, whoever owns it, disabling it for every user \
        that had it enabled. Can't be undone.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn delete_script(
        &self,
        Parameters(input): Parameters<ScriptIdInput>,
    ) -> ToolResult<DoneOutput> {
        let script_id = parse_uuid("script_id", &input.script_id)?;

        self.admin
            .delete_script(DeleteScript { script_id })
            .await
            .map_err(admin_error("delete script"))?;

        Ok(Json(DoneOutput::new("script deleted")))
    }

    #[tool(
        description = "Creates a script owned by the calling admin, at version 1. Upload its icon \
        first with `create_icon` to set `icon_id`.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn create_script(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<CreateScriptInput>,
    ) -> ToolResult<ScriptOutput> {
        let actor_id = caller(&parts)?.user_id();
        let content = content_into_domain(input.content)?;

        let script = self
            .admin
            .create_script(CreateScript { actor_id, content })
            .await
            .map_err(admin_error("create script"))?;

        Ok(Json(script.into()))
    }

    #[tool(
        description = "Replaces a script's content and metadata, whoever owns it, incrementing its \
        version. Every field is replaced: read the current ones with `get_script` first.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn update_script(
        &self,
        Parameters(input): Parameters<UpdateScriptInput>,
    ) -> ToolResult<ScriptOutput> {
        let script_id = parse_uuid("script_id", &input.script_id)?;
        let content = content_into_domain(input.content)?;

        let script = self
            .admin
            .update_script(UpdateScript { script_id, content })
            .await
            .map_err(admin_error("update script"))?;

        Ok(Json(script.into()))
    }

    #[tool(
        description = "Stores an image (e.g. a PNG), base64-encoded, as an icon a script can point \
        at, and returns its id. The very same image twice returns the same id. At most 1 MiB.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn create_icon(
        &self,
        Parameters(input): Parameters<CreateIconInput>,
    ) -> ToolResult<IconCreatedOutput> {
        let content = BASE64
            .decode(input.content_base64.trim())
            .map_err(|err| tool_error(format!("invalid content_base64: {err}")))?;

        let icon = self
            .admin
            .create_icon(CreateIcon { content })
            .await
            .map_err(admin_error("create icon"))?;

        Ok(Json(IconCreatedOutput {
            icon_id: icon.id().to_string(),
        }))
    }

    #[tool(
        description = "Fetches an icon (a script's `icon_id`) as an image.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn get_icon(
        &self,
        Parameters(input): Parameters<IconIdInput>,
    ) -> Result<CallToolResult, CallToolResult> {
        let icon_id = parse_uuid("icon_id", &input.icon_id)?;

        let icon = self
            .icons
            .fetch(FetchIcon { icon_id })
            .await
            .map_err(|err| match err {
                IconsError::NotFound => tool_error("icon not found"),
                IconsError::InvalidInput(message) => tool_error(message),
                IconsError::Storage(detail) => internal_error(&detail, "get icon"),
            })?;

        let content = icon.content();
        let encoded = BASE64.encode(content);
        Ok(CallToolResult::success(vec![
            match image_mime_type(content) {
                Some(mime_type) => ContentBlock::image(encoded, mime_type),
                None => ContentBlock::text(format!(
                    "icon {icon_id} isn't an image format this server recognizes ({} bytes), \
                 base64: {encoded}",
                    content.len()
                )),
            },
        ]))
    }

    // ----- Reports -----

    #[tool(
        description = "Lists the reports clients uploaded after running a script, most recently \
        uploaded first, without their content (see `get_report`). Each tells which script and \
        version ran, on which device type and client, how long it took, how it ended (`outcome`: \
        \"succeeded\", \"failed\", \"stopped\" or \"running\", and `error_code` for a failure) and \
        the user's note if any. Filter on `script_id`, `device_type` and/or `outcome`; `total` is \
        how many match, so a `limit: 1` call counts them. Reports carry nothing about the user \
        who uploaded them.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn list_reports(
        &self,
        Parameters(input): Parameters<ListReportsInput>,
    ) -> ToolResult<ReportsPageOutput> {
        let script_id = parse_optional_uuid("script_id", input.script_id.as_deref())?;

        let page = self
            .admin
            .list_reports(ListReports {
                offset: input.page.offset,
                limit: input.page.limit,
                script_id,
                device_type: input.device_type.map(Into::into),
                outcome: input.outcome.filter(|outcome| !outcome.is_empty()),
            })
            .await
            .map_err(admin_error("list reports"))?;

        Ok(Json(ReportsPageOutput {
            reports: page.reports.into_iter().map(Into::into).collect(),
            total: page.total,
        }))
    }

    #[tool(
        description = "Fetches one report with its content: the JSON object the client generated \
        for its run (steps, logs, errors...), to find out what happened and why a run failed.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn get_report(
        &self,
        Parameters(input): Parameters<ReportIdInput>,
    ) -> ToolResult<ReportOutput> {
        let report_id = parse_uuid("report_id", &input.report_id)?;

        let stored = self
            .admin
            .get_report(GetReport { report_id })
            .await
            .map_err(admin_error("get report"))?;

        // Stored as the client sent it; `reports` only accepts JSON objects,
        // but a row that somehow isn't one is still shown, as a string.
        let report = serde_json::from_str(&stored.report)
            .unwrap_or(serde_json::Value::String(stored.report));
        Ok(Json(ReportOutput {
            summary: stored.summary.into(),
            report,
        }))
    }

    // ----- Clients -----

    #[tool(
        description = "Lists the client applications known to talk to this server (the Android, \
        iOS and desktop apps, the CLI...), the `client_id` reports carry.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn list_clients(&self) -> ToolResult<ClientsOutput> {
        let clients = self
            .clients
            .list()
            .await
            .map_err(clients_error("list clients"))?;

        Ok(Json(ClientsOutput {
            clients: clients.into_iter().map(Into::into).collect(),
        }))
    }

    #[tool(
        description = "Fetches one client application by id, e.g. \"fyde-android\".",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn get_client(
        &self,
        Parameters(input): Parameters<ClientIdInput>,
    ) -> ToolResult<ClientOutput> {
        let client = self
            .clients
            .get(GetClient { id: input.id })
            .await
            .map_err(clients_error("get client"))?;

        Ok(Json(client.into()))
    }

    #[tool(
        description = "Registers a client application, or replaces every field of the one with \
        the same id.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn set_client(
        &self,
        Parameters(input): Parameters<SetClientInput>,
    ) -> ToolResult<ClientOutput> {
        let client = self
            .clients
            .set(SetClient {
                id: input.id,
                display_name: input.display_name,
                source_url: input.source_url,
                contact_email: input.contact_email,
            })
            .await
            .map_err(clients_error("set client"))?;

        Ok(Json(client.into()))
    }

    // ----- Attributes -----

    #[tool(
        description = "Lists the attribute definitions (name, type, description) documents can \
        carry: the defaults every user shares, then the calling admin's own. Attribute values \
        stay inside documents' encrypted metadata.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn list_attributes(
        &self,
        Extension(parts): Extension<Parts>,
    ) -> ToolResult<AttributesOutput> {
        let user_id = caller(&parts)?.user_id();

        let attributes = self
            .attributes
            .list(ListAttributes { user_id })
            .await
            .map_err(|err| match err {
                AttributesError::Storage(detail) => internal_error(&detail, "list attributes"),
                err => tool_error(err.to_string()),
            })?;

        Ok(Json(AttributesOutput {
            attributes: attributes.into_iter().map(Into::into).collect(),
        }))
    }

    #[tool(
        description = "Deletes a client application from the registry. Reports it uploaded keep \
        its id.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn delete_client(
        &self,
        Parameters(input): Parameters<ClientIdInput>,
    ) -> ToolResult<DoneOutput> {
        self.clients
            .delete(DeleteClient { id: input.id })
            .await
            .map_err(clients_error("delete client"))?;

        Ok(Json(DoneOutput::new("client deleted")))
    }

    // ----- Accounts, sessions and plans, server-wide -----

    #[tool(
        description = "Lists accounts, oldest first, optionally only those on a `plan_id`.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn list_accounts(
        &self,
        Parameters(input): Parameters<ListAccountsInput>,
    ) -> ToolResult<AccountsPageOutput> {
        let page = self
            .admin
            .list_accounts(ListAccounts {
                offset: input.page.offset,
                limit: input.page.limit,
                plan_id: non_empty(input.plan_id),
            })
            .await
            .map_err(admin_error("list accounts"))?;

        Ok(Json(AccountsPageOutput {
            accounts: page.accounts.into_iter().map(Into::into).collect(),
            total: page.total,
        }))
    }

    #[tool(
        description = "Fetches one account with its plan (and quotas), its users, its open \
        sessions, and its usage of each quota (enabled scripts, open sessions; storage is the \
        account's `total_size`).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn get_account(
        &self,
        Parameters(input): Parameters<AccountIdInput>,
    ) -> ToolResult<AccountDetailsOutput> {
        let account_id = parse_uuid("account_id", &input.account_id)?;

        let details = self
            .admin
            .get_account(GetAccount { account_id })
            .await
            .map_err(admin_error("get account"))?;

        let plan_id = details.plan.id().to_string();
        Ok(Json(AccountDetailsOutput {
            account: details.account.into(),
            plan: details.plan.into(),
            users: details
                .users
                .into_iter()
                .map(|user| {
                    UserOutput::from(UserSummary {
                        user,
                        plan_id: plan_id.clone(),
                    })
                })
                .collect(),
            enabled_scripts: details.enabled_scripts,
            open_sessions: details.open_sessions,
            sessions: details.sessions.into_iter().map(Into::into).collect(),
        }))
    }

    #[tool(
        description = "Lists every open session (logged-in device) on the server, newest first, \
        optionally only those whose device name contains `device_name_contains` (ignoring case).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn list_sessions(
        &self,
        Parameters(input): Parameters<ListSessionsInput>,
    ) -> ToolResult<SessionsPageOutput> {
        let page = self
            .admin
            .list_sessions(ListSessions {
                offset: input.page.offset,
                limit: input.page.limit,
                device_name_contains: non_empty(input.device_name_contains),
            })
            .await
            .map_err(admin_error("list sessions"))?;

        Ok(Json(SessionsPageOutput {
            sessions: page.sessions.into_iter().map(Into::into).collect(),
            total: page.total,
        }))
    }

    #[tool(
        description = "Creates a plan, or replaces every quota of the existing one with the same \
        id. Accounts on it get the new quotas immediately; what they already store is kept even \
        over them, which then only block further writes.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn set_plan(
        &self,
        Parameters(input): Parameters<SetPlanInput>,
    ) -> ToolResult<PlanOutput> {
        let plan = self
            .admin
            .set_plan(SetPlan {
                id: input.id,
                max_users: input.max_users,
                max_scripts: input.max_scripts,
                max_sessions: input.max_sessions,
                max_size: input.max_size,
            })
            .await
            .map_err(admin_error("set plan"))?;

        Ok(Json(plan.into()))
    }

    // ----- Attributes, as an admin -----

    #[tool(
        description = "Creates a default attribute (one every user shares), or changes the \
        description of the existing default with the same name. Its type can't change once \
        created (documents' encrypted metadata may hold values of it), a name a user already \
        defined for itself can't become a default, and defaults can't be retired.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn set_default_attribute(
        &self,
        Parameters(input): Parameters<SetDefaultAttributeInput>,
    ) -> ToolResult<AttributeOutput> {
        let attribute = self
            .admin
            .set_default_attribute(SetDefaultAttribute {
                name: input.name,
                r#type: Some(input.attribute_type.into()),
                description: input.description,
            })
            .await
            .map_err(admin_error("set default attribute"))?;

        Ok(Json(attribute.into()))
    }

    #[tool(
        description = "Lists the attributes a user defined for itself, on top of the defaults, \
        by name.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn list_user_attributes(
        &self,
        Parameters(input): Parameters<UserIdInput>,
    ) -> ToolResult<AttributesOutput> {
        let user_id = parse_uuid("user_id", &input.user_id)?;

        let attributes = self
            .admin
            .list_user_attributes(ListUserAttributes { user_id })
            .await
            .map_err(admin_error("list user attributes"))?;

        Ok(Json(AttributesOutput {
            attributes: attributes.into_iter().map(Into::into).collect(),
        }))
    }

    // ----- History -----

    #[tool(
        description = "Lists the admin actions the server recorded, newest first: every call \
        that changed something, through the admin API or this server's tools, with who made it, \
        what it targeted and how it ended. Filter on `actor_user_id`, `target_id` (e.g. a user \
        id, to see everything done to it) and a `since`/`until` time range (RFC 3339).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn list_audit_events(
        &self,
        Parameters(input): Parameters<ListAuditEventsInput>,
    ) -> ToolResult<AuditEventsPageOutput> {
        let actor_user_id = parse_optional_uuid("actor_user_id", input.actor_user_id.as_deref())?;
        let since = parse_optional_timestamp("since", input.since.as_deref())?;
        let until = parse_optional_timestamp("until", input.until.as_deref())?;

        let page = self
            .admin
            .list_audit_events(ListAuditEvents {
                offset: input.page.offset,
                limit: input.page.limit,
                actor_user_id,
                target_id: non_empty(input.target_id),
                since,
                until,
            })
            .await
            .map_err(admin_error("list audit events"))?;

        Ok(Json(AuditEventsPageOutput {
            events: page.events.into_iter().map(Into::into).collect(),
            total: page.total,
        }))
    }

    #[tool(
        description = "Returns a daily sample of every `get_stats` counter, oldest first, \
        optionally within a `since`/`until` time range (RFC 3339): how the server grew.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn get_stats_history(
        &self,
        Parameters(input): Parameters<GetStatsHistoryInput>,
    ) -> ToolResult<StatsHistoryOutput> {
        let since = parse_optional_timestamp("since", input.since.as_deref())?;
        let until = parse_optional_timestamp("until", input.until.as_deref())?;

        let samples = self
            .admin
            .stats_history(GetStatsHistory { since, until })
            .await
            .map_err(admin_error("get stats history"))?;

        Ok(Json(StatsHistoryOutput {
            samples: samples.into_iter().map(Into::into).collect(),
        }))
    }
}

impl ServerHandler for AdminTools {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("fyde-admin", env!("CARGO_PKG_VERSION")))
            .with_instructions(INSTRUCTIONS)
    }

    /// Routes the call to its tool, logging which one ran first: with the
    /// HTTP request's span (and its `user_id`), that's who did what.
    ///
    /// Then records the call in the audit trail, like `tools::auth` does
    /// for the gRPC admin API (`audit` keeps only the tools that change
    /// something): there's no other way to tell what was done here.
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        tracing::info!(tool = %request.name, "mcp tool called");
        let method = format!("mcp/{}", request.name);
        let mut target_id = call_target(request.arguments.as_ref());
        let actor_user_id = context
            .extensions
            .get::<Parts>()
            .and_then(|parts| parts.extensions.get::<Session>())
            .map(Session::user_id);

        let call = ToolCallContext::new(self, request, context);
        let result = Self::tool_router().call(call).await;

        if let Some(actor_user_id) = actor_user_id {
            let status_code = match &result {
                Ok(CallToolResponse::Complete(response)) if response.is_error != Some(true) => {
                    // What a creation targets only exists once it's done:
                    // the new script's or icon's id, as the gRPC handlers
                    // record it.
                    let created = match method.as_str() {
                        "mcp/create_script" => Some("id"),
                        "mcp/create_icon" => Some("icon_id"),
                        _ => None,
                    };
                    if let Some(key) = created {
                        target_id = response
                            .structured_content
                            .as_ref()
                            .and_then(|content| content.get(key)?.as_str())
                            .map(str::to_string);
                    }
                    "OK"
                }
                _ => "ERROR",
            };
            let recorded = self
                .audit
                .record(RecordAuditEvent {
                    actor_user_id,
                    method,
                    target_id,
                    status_code: status_code.to_string(),
                })
                .await;
            if let Err(err) = recorded {
                tracing::error!(error = %err, "failed to record an audit event");
            }
        }
        result
    }

    async fn list_tools(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::ListToolsResult, ErrorData> {
        Ok(rmcp::model::ListToolsResult::with_all_items(
            Self::tool_router().list_all(),
        ))
    }

    fn get_tool(&self, name: &str) -> Option<rmcp::model::Tool> {
        Self::tool_router().get(name).cloned()
    }
}
