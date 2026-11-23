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
    AttributesOutput, ClientIdInput, ClientOutput, ClientsOutput, CreateIconInput,
    CreateScriptInput, DoneOutput, IconCreatedOutput, IconIdInput, ListReportsInput,
    ListScriptsInput, ListUsersInput, PlansOutput, ReportIdInput, ReportOutput, ReportsPageOutput,
    RevokedOutput, ScriptContentInput, ScriptIdInput, ScriptOutput, ScriptsPageOutput,
    SessionIdInput, SetAccountPlanInput, SetClientInput, SetScriptVisibilityInput,
    SetUserRoleInput, StatsOutput, UpdateScriptInput, UserDetailsOutput, UserIdInput, UserOutput,
    UsersPageOutput,
};
use crate::domains::admin::{
    AdminError, AdminService, CreateIcon, CreateScript, DeleteScript, DeleteUser, GetReport,
    GetScript, GetUser, ListReports, ListScripts, ListUsers, RevokeSession, RevokeUserSessions,
    ScriptContent, SetAccountPlan, SetScriptVisibility, SetUserRole, UpdateScript, UserSummary,
};
use crate::domains::attributes::{AttributesError, AttributesService, ListAttributes};
use crate::domains::clients::{ClientsError, ClientsService, GetClient, SetClient};
use crate::domains::icons::{FetchIcon, IconsError, IconsService};
use crate::domains::sessions::Session;

/// Told to every client at initialization, so a model knows what it's
/// connected to before it lists the tools.
const INSTRUCTIONS: &str = "Administration of a fyde server: users, accounts and their plans, \
sessions, scripts and their icons, client applications, and the reports clients upload after \
running a script. Every call acts as the signed-in admin. The server never sees anything users \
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
}

#[tool_router]
impl AdminTools {
    pub fn new(
        admin: Arc<dyn AdminService>,
        clients: Arc<dyn ClientsService>,
        attributes: Arc<dyn AttributesService>,
        icons: Arc<dyn IconsService>,
    ) -> Self {
        Self {
            admin,
            clients,
            attributes,
            icons,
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
        description = "Lists users, oldest first, each with its role, account and plan, \
        optionally only those whose username contains `username_contains` (ignoring case).",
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
                username_contains: input.username_contains.filter(|filter| !filter.is_empty()),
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
        description = "Lists every script, public or not, most recently updated first, without \
        its source (see `get_script`).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn list_scripts(
        &self,
        Parameters(input): Parameters<ListScriptsInput>,
    ) -> ToolResult<ScriptsPageOutput> {
        let page = self
            .admin
            .list_scripts(ListScripts {
                offset: input.page.offset,
                limit: input.page.limit,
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
        allowed domains and parameters: everything `update_script` takes.",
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
}

impl ServerHandler for AdminTools {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("fyde-admin", env!("CARGO_PKG_VERSION")))
            .with_instructions(INSTRUCTIONS)
    }

    /// Routes the call to its tool, logging which one ran first: with the
    /// HTTP request's span (and its `user_id`), that's who did what.
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        tracing::info!(tool = %request.name, "mcp tool called");
        let call = ToolCallContext::new(self, request, context);
        Self::tool_router().call(call).await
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
