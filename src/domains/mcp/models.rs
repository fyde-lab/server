//! The JSON shapes MCP tools take and return, with the JSON Schemas
//! (`schemars`) clients are handed for them. Plain data: translating them to
//! and from domain types is [`super::handler`]'s job.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::domains::accounts::Account;
use crate::domains::admin::{ScriptDetails, Stats, UserSummary};
use crate::domains::attributes::{Attribute, AttributeType};
use crate::domains::audit::AuditEvent;
use crate::domains::clients::Client;
use crate::domains::plans::Plan;
use crate::domains::reports::{DeviceType, ReportSummary};
use crate::domains::scripts::{
    Script, ScriptParameter, ScriptParameterChoice, ScriptParameterType,
};
use crate::domains::sessions::Session;
use crate::domains::stats::StatsSample;
use crate::domains::users::{Role, UserSort};

/// How many items a listing returns when the call doesn't say.
pub(super) const DEFAULT_PAGE_LIMIT: u32 = 20;

/// `time` as an RFC 3339 UTC timestamp, e.g. `2026-11-23T08:30:00Z`: what a
/// model reads reliably, unlike Unix seconds.
pub(super) fn timestamp(time: SystemTime) -> String {
    let secs = time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    OffsetDateTime::from_unix_timestamp(i64::try_from(secs).unwrap_or(i64::MAX))
        .ok()
        .and_then(|time| time.format(&Rfc3339).ok())
        .unwrap_or_else(|| format!("@{secs}"))
}

/// Parses an RFC 3339 timestamp a tool was given, e.g.
/// `2026-11-23T08:30:00Z`.
pub(super) fn parse_timestamp(field: &str, value: &str) -> Result<SystemTime, String> {
    let time = OffsetDateTime::parse(value, &Rfc3339)
        .map_err(|err| format!("invalid {field}: {err} (expected RFC 3339)"))?;
    let secs = u64::try_from(time.unix_timestamp())
        .map_err(|_| format!("invalid {field}: before 1970"))?;
    Ok(UNIX_EPOCH + std::time::Duration::from_secs(secs))
}

fn default_limit() -> u32 {
    DEFAULT_PAGE_LIMIT
}

/// Pagination shared by every listing.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
pub struct PageInput {
    /// How many items to skip. Defaults to 0.
    #[serde(default)]
    pub offset: u64,
    /// How many items to return at most, from 1 to 100. Defaults to 20.
    #[serde(default = "default_limit")]
    pub limit: u32,
}

impl Default for PageInput {
    fn default() -> Self {
        Self {
            offset: 0,
            limit: DEFAULT_PAGE_LIMIT,
        }
    }
}

// ----- Inputs -----

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
pub struct ListUsersInput {
    #[serde(flatten)]
    pub page: PageInput,
    /// Only lists users whose username contains this, ignoring case.
    #[serde(default)]
    pub username_contains: Option<String>,
    /// Only lists users with this role.
    #[serde(default)]
    pub role: Option<RoleValue>,
    /// Only lists users whose account is on this plan, e.g. "basic".
    #[serde(default)]
    pub plan_id: Option<String>,
    /// The order to list them in. Defaults to "created_asc" (oldest first).
    #[serde(default)]
    pub sort: UserSortValue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum UserSortValue {
    /// Oldest first.
    #[default]
    CreatedAsc,
    /// Newest first.
    CreatedDesc,
    /// Largest storage first.
    TotalSizeDesc,
    /// By username.
    UsernameAsc,
}

impl From<UserSortValue> for UserSort {
    fn from(sort: UserSortValue) -> Self {
        match sort {
            UserSortValue::CreatedAsc => Self::CreatedAsc,
            UserSortValue::CreatedDesc => Self::CreatedDesc,
            UserSortValue::TotalSizeDesc => Self::TotalSizeDesc,
            UserSortValue::UsernameAsc => Self::UsernameAsc,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
pub struct UserIdInput {
    /// The user's id, a UUID.
    pub user_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RoleValue {
    User,
    Admin,
}

impl From<Role> for RoleValue {
    fn from(role: Role) -> Self {
        match role {
            Role::User => Self::User,
            Role::Admin => Self::Admin,
        }
    }
}

impl From<RoleValue> for Role {
    fn from(role: RoleValue) -> Self {
        match role {
            RoleValue::User => Self::User,
            RoleValue::Admin => Self::Admin,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
pub struct SetUserRoleInput {
    /// The user's id, a UUID.
    pub user_id: String,
    pub role: RoleValue,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
pub struct SetAccountPlanInput {
    /// The account's id, a UUID (a user's `account_id`).
    pub account_id: String,
    /// The plan's id, as `list_plans` returns it, e.g. "basic".
    pub plan_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
pub struct SessionIdInput {
    /// The session's id, a UUID (from `get_user`'s `sessions`).
    pub session_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
pub struct ListScriptsInput {
    #[serde(flatten)]
    pub page: PageInput,
    /// Only lists scripts owned by this user, a UUID.
    #[serde(default)]
    pub owner_user_id: Option<String>,
    /// Only lists scripts of this type: "scraper" or "parser".
    #[serde(default, rename = "type")]
    pub script_type: Option<String>,
    /// Only lists public scripts when true, private ones when false.
    #[serde(default)]
    pub is_public: Option<bool>,
    /// Only lists scripts whose name contains this, ignoring case.
    #[serde(default)]
    pub name_contains: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
pub struct ListAccountsInput {
    #[serde(flatten)]
    pub page: PageInput,
    /// Only lists accounts on this plan, e.g. "basic".
    #[serde(default)]
    pub plan_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
pub struct AccountIdInput {
    /// The account's id, a UUID (a user's `account_id`).
    pub account_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
pub struct ListSessionsInput {
    #[serde(flatten)]
    pub page: PageInput,
    /// Only lists sessions whose device name contains this, ignoring case.
    #[serde(default)]
    pub device_name_contains: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
pub struct SetPlanInput {
    /// The plan's id: lowercase ASCII letters, digits and '-', from 1 to 64
    /// characters, e.g. "basic". An existing plan is replaced.
    pub id: String,
    /// Must be 1: every account has a single user.
    pub max_users: u32,
    /// Scripts an account may have enabled at once, across its users.
    pub max_scripts: u32,
    /// Sessions an account may have open at once (admin sessions aside).
    pub max_sessions: u32,
    /// Bytes an account may store, across its users.
    pub max_size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AttributeTypeValue {
    String,
    Integer,
    Float,
    Boolean,
    /// An ISO 8601 YYYY-MM-DD calendar date.
    Date,
    /// An amount of money, in an ISO 4217 currency's minor unit.
    Amount,
    /// One value picked among a closed list of options.
    Select,
}

impl From<AttributeTypeValue> for AttributeType {
    fn from(attribute_type: AttributeTypeValue) -> Self {
        match attribute_type {
            AttributeTypeValue::String => Self::String,
            AttributeTypeValue::Integer => Self::Integer,
            AttributeTypeValue::Float => Self::Float,
            AttributeTypeValue::Boolean => Self::Boolean,
            AttributeTypeValue::Date => Self::Date,
            AttributeTypeValue::Amount => Self::Amount,
            AttributeTypeValue::Select => Self::Select,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
pub struct SetDefaultAttributeInput {
    /// snake_case ASCII, from 1 to 64 characters, e.g. "net_pay".
    pub name: String,
    /// Can't change for an existing default.
    #[serde(rename = "type")]
    pub attribute_type: AttributeTypeValue,
    /// What the attribute means. At most 1024 bytes.
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
pub struct ListAuditEventsInput {
    #[serde(flatten)]
    pub page: PageInput,
    /// Only actions of this admin, a UUID.
    #[serde(default)]
    pub actor_user_id: Option<String>,
    /// Only actions on this target (a user, account, session, script, plan,
    /// client id or attribute name).
    #[serde(default)]
    pub target_id: Option<String>,
    /// Only actions at or after this time, RFC 3339.
    #[serde(default)]
    pub since: Option<String>,
    /// Only actions before this time, RFC 3339.
    #[serde(default)]
    pub until: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
pub struct GetStatsHistoryInput {
    /// Only samples taken at or after this time, RFC 3339.
    #[serde(default)]
    pub since: Option<String>,
    /// Only samples taken before this time, RFC 3339.
    #[serde(default)]
    pub until: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
pub struct ScriptIdInput {
    /// The script's id, a UUID.
    pub script_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
pub struct SetScriptVisibilityInput {
    /// The script's id, a UUID.
    pub script_id: String,
    /// Whether every user may find and enable the script.
    pub is_public: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum ParameterTypeValue {
    #[default]
    String,
    Number,
    Boolean,
}

impl From<ScriptParameterType> for ParameterTypeValue {
    fn from(parameter_type: ScriptParameterType) -> Self {
        match parameter_type {
            ScriptParameterType::String => Self::String,
            ScriptParameterType::Number => Self::Number,
            ScriptParameterType::Boolean => Self::Boolean,
        }
    }
}

impl From<ParameterTypeValue> for ScriptParameterType {
    fn from(parameter_type: ParameterTypeValue) -> Self {
        match parameter_type {
            ParameterTypeValue::String => Self::String,
            ParameterTypeValue::Number => Self::Number,
            ParameterTypeValue::Boolean => Self::Boolean,
        }
    }
}

/// One of the values a parameter with `choices` accepts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ParameterChoiceValue {
    /// What the script receives when this choice is picked, e.g. "sms".
    /// From 1 to 128 characters, unique within the parameter.
    pub value: String,
    /// What the form shows for it, e.g. "SMS". From 1 to 128 characters.
    pub label: String,
}

/// A parameter a script needs from the user before it can run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ParameterValue {
    /// Human-readable label for the form control. From 1 to 128 characters.
    pub label: String,
    /// Example value shown in the empty form control. At most 256 characters.
    #[serde(default)]
    pub placeholder: String,
    /// Defaults to "string".
    #[serde(default, rename = "type")]
    pub parameter_type: ParameterTypeValue,
    #[serde(default)]
    pub required: bool,
    /// Whether the value is sensitive (e.g. a password) and masked by clients.
    #[serde(default)]
    pub secret: bool,
    /// The only values a "string" parameter accepts, offered as a select, in
    /// this order. Empty means free input. At most 32.
    #[serde(default)]
    pub choices: Vec<ParameterChoiceValue>,
}

impl From<ScriptParameter> for ParameterValue {
    fn from(parameter: ScriptParameter) -> Self {
        Self {
            label: parameter.label,
            placeholder: parameter.placeholder,
            parameter_type: parameter.parameter_type.into(),
            required: parameter.required,
            secret: parameter.secret,
            choices: parameter
                .choices
                .into_iter()
                .map(|choice| ParameterChoiceValue {
                    value: choice.value,
                    label: choice.label,
                })
                .collect(),
        }
    }
}

impl From<ParameterValue> for ScriptParameter {
    fn from(parameter: ParameterValue) -> Self {
        Self {
            label: parameter.label,
            placeholder: parameter.placeholder,
            parameter_type: parameter.parameter_type.into(),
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
        }
    }
}

/// The content and metadata of a script, as `create_script` and
/// `update_script` write them (whole: `update_script` replaces every field).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
pub struct ScriptContentInput {
    /// From 1 to 128 characters.
    pub name: String,
    /// At most 4096 characters.
    #[serde(default)]
    pub description: String,
    /// At most 256 characters.
    #[serde(default)]
    pub short_description: String,
    #[serde(default)]
    pub is_public: bool,
    /// The script's Lua source. From 1 byte to 1 MiB.
    pub script: String,
    /// "scraper" or "parser".
    #[serde(rename = "type")]
    pub script_type: String,
    /// The only hosts (or subdomains of them) the script's HTTP/browser calls
    /// may reach. At most 64.
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    /// Keyed by the parameter's machine name (e.g. "username"), from 1 to 64
    /// characters. At most 64 parameters.
    #[serde(default)]
    pub parameters: HashMap<String, ParameterValue>,
    /// The id of an icon created beforehand with `create_icon`, a UUID.
    #[serde(default)]
    pub icon_id: Option<String>,
    /// Whether the script drives the embedded browser (`fyde.browser`).
    #[serde(default)]
    pub uses_browser: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
pub struct CreateScriptInput {
    pub content: ScriptContentInput,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
pub struct UpdateScriptInput {
    /// The script's id, a UUID.
    pub script_id: String,
    pub content: ScriptContentInput,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
pub struct CreateIconInput {
    /// The encoded image (e.g. a PNG), base64-encoded (standard alphabet,
    /// padded). At most 1 MiB once decoded.
    pub content_base64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
pub struct IconIdInput {
    /// The icon's id, a UUID (a script's `icon_id`).
    pub icon_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeviceTypeValue {
    Android,
    Ios,
    Desktop,
    Web,
}

impl From<DeviceType> for DeviceTypeValue {
    fn from(device_type: DeviceType) -> Self {
        match device_type {
            DeviceType::Android => Self::Android,
            DeviceType::Ios => Self::Ios,
            DeviceType::Desktop => Self::Desktop,
            DeviceType::Web => Self::Web,
        }
    }
}

impl From<DeviceTypeValue> for DeviceType {
    fn from(device_type: DeviceTypeValue) -> Self {
        match device_type {
            DeviceTypeValue::Android => Self::Android,
            DeviceTypeValue::Ios => Self::Ios,
            DeviceTypeValue::Desktop => Self::Desktop,
            DeviceTypeValue::Web => Self::Web,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
pub struct ListReportsInput {
    #[serde(flatten)]
    pub page: PageInput,
    /// Only reports of this script's runs, a UUID.
    #[serde(default)]
    pub script_id: Option<String>,
    /// Only reports uploaded from this kind of device.
    #[serde(default)]
    pub device_type: Option<DeviceTypeValue>,
    /// Only reports whose content's top-level "outcome" is this, e.g.
    /// "failed" (fyde-sdk writes "succeeded", "failed", "stopped" or
    /// "running"). At most 32 characters.
    #[serde(default)]
    pub outcome: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
pub struct ReportIdInput {
    /// The report's id, a UUID.
    pub report_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
pub struct ClientIdInput {
    /// The client's id, e.g. "fyde-android".
    pub id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
pub struct SetClientInput {
    /// A stable identifier: lowercase ASCII letters, digits and '-', from 1
    /// to 64 characters, e.g. "fyde-cli".
    pub id: String,
    /// A human-readable name, from 1 to 100 characters.
    pub display_name: String,
    /// An http(s) URL to the client's source code.
    pub source_url: String,
    /// The address to reach whoever maintains the client.
    pub contact_email: String,
}

// ----- Outputs -----

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct StatsOutput {
    pub user_count: u64,
    pub admin_count: u64,
    pub account_count: u64,
    pub open_session_count: u64,
    pub script_count: u64,
    pub public_script_count: u64,
    pub changelog_entry_count: u64,
    /// Total size, in bytes, of everything stored by every account.
    pub total_size: u64,
}

impl From<Stats> for StatsOutput {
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

/// A user, never with anything secret (OPAQUE record, master key).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct UserOutput {
    pub id: String,
    pub username: String,
    pub role: RoleValue,
    /// The user's interface language, e.g. "en".
    pub language: String,
    /// When the user registered, RFC 3339.
    pub created_at: String,
    /// Total size, in bytes, of everything the user stored.
    pub total_size: u64,
    pub account_id: String,
    /// The plan the user's account is on, e.g. "free".
    pub plan_id: String,
}

impl From<UserSummary> for UserOutput {
    fn from(summary: UserSummary) -> Self {
        let UserSummary { user, plan_id } = summary;
        Self {
            id: user.id().to_string(),
            username: user.username().to_string(),
            role: user.role().into(),
            language: user.language().to_string(),
            created_at: timestamp(user.created_at()),
            total_size: user.total_size(),
            account_id: user.account_id().to_string(),
            plan_id,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct UsersPageOutput {
    pub users: Vec<UserOutput>,
    /// How many users match in total, across every page.
    pub total: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct AccountOutput {
    pub id: String,
    pub plan_id: String,
    /// Total size, in bytes, of everything the account's users stored.
    pub total_size: u64,
    /// RFC 3339.
    pub created_at: String,
    pub principal_user_id: String,
}

impl From<Account> for AccountOutput {
    fn from(account: Account) -> Self {
        Self {
            id: account.id().to_string(),
            plan_id: account.plan_id().to_string(),
            total_size: account.total_size(),
            created_at: timestamp(account.created_at()),
            principal_user_id: account.principal_user_id().to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct PlanOutput {
    pub id: String,
    pub max_users: u32,
    /// Scripts an account may have enabled at once, across its users.
    pub max_scripts: u32,
    /// Sessions an account may have open at once, across its users.
    pub max_sessions: u32,
    /// Bytes an account may store, across its users.
    pub max_size: u64,
}

impl From<Plan> for PlanOutput {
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct PlansOutput {
    pub plans: Vec<PlanOutput>,
}

/// An open session (a device logged in), never with its token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct SessionOutput {
    pub id: String,
    pub user_id: String,
    pub device_name: String,
    /// RFC 3339.
    pub created_at: String,
    /// Whether it's an admin session, outside the plan's session limit.
    pub admin: bool,
}

impl From<Session> for SessionOutput {
    fn from(session: Session) -> Self {
        Self {
            id: session.id().to_string(),
            user_id: session.user_id().to_string(),
            device_name: session.name().to_string(),
            created_at: timestamp(session.created_at()),
            admin: session.is_admin(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct UserDetailsOutput {
    pub user: UserOutput,
    pub account: AccountOutput,
    pub plan: PlanOutput,
    /// The user's open sessions, oldest first.
    pub sessions: Vec<SessionOutput>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct AccountsPageOutput {
    /// Oldest first.
    pub accounts: Vec<AccountOutput>,
    /// How many accounts match in total, across every page.
    pub total: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct AccountDetailsOutput {
    pub account: AccountOutput,
    pub plan: PlanOutput,
    /// Every user of the account, oldest first.
    pub users: Vec<UserOutput>,
    /// Scripts its users have enabled, which the plan's `max_scripts` bounds.
    pub enabled_scripts: u64,
    /// Sessions its users have open, which the plan's `max_sessions` bounds
    /// (admin sessions don't count).
    pub open_sessions: u64,
    /// Every session its users have open, admin ones included, oldest first.
    pub sessions: Vec<SessionOutput>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct SessionsPageOutput {
    /// Newest first.
    pub sessions: Vec<SessionOutput>,
    /// How many sessions match in total, across every page.
    pub total: u64,
}

/// An admin action the server recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct AuditEventOutput {
    pub id: String,
    /// When the action was answered, RFC 3339.
    pub at: String,
    /// The admin who made it.
    pub actor_user_id: String,
    /// The gRPC method called (e.g. "/admin.v1.AdminService/DeleteUser"), or
    /// "mcp/<tool>".
    pub method: String,
    /// What it targeted, if anything.
    pub target_id: Option<String>,
    /// "OK", the gRPC code it failed with (e.g. "NOT_FOUND"), or "ERROR" for
    /// a failed MCP tool.
    pub status_code: String,
}

impl From<AuditEvent> for AuditEventOutput {
    fn from(event: AuditEvent) -> Self {
        Self {
            id: event.id().to_string(),
            at: timestamp(event.at()),
            actor_user_id: event.actor_user_id().to_string(),
            method: event.method().to_string(),
            target_id: event.target_id().map(str::to_string),
            status_code: event.status_code().to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct AuditEventsPageOutput {
    /// Newest first.
    pub events: Vec<AuditEventOutput>,
    /// How many events match in total, across every page.
    pub total: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct StatsSampleOutput {
    /// When the sample was taken, RFC 3339.
    pub at: String,
    pub stats: StatsOutput,
}

impl From<StatsSample> for StatsSampleOutput {
    fn from(sample: StatsSample) -> Self {
        Self {
            at: timestamp(sample.at),
            stats: sample.stats.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct StatsHistoryOutput {
    /// One a day, oldest first.
    pub samples: Vec<StatsSampleOutput>,
}

/// What a change returns once done.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct DoneOutput {
    /// What was done, e.g. "user deleted".
    pub done: String,
}

impl DoneOutput {
    pub(super) fn new(done: impl Into<String>) -> Self {
        Self { done: done.into() }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct RevokedOutput {
    /// How many sessions were closed.
    pub revoked: u64,
}

/// A script as listed: everything but its source and settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ScriptSummaryOutput {
    pub id: String,
    pub owner_user_id: String,
    pub name: String,
    pub short_description: String,
    pub is_public: bool,
    /// "scraper" or "parser".
    #[serde(rename = "type")]
    pub script_type: String,
    pub version: u64,
    /// When the script was last updated, RFC 3339.
    pub last_updated: String,
    pub uses_browser: bool,
}

impl From<&Script> for ScriptSummaryOutput {
    fn from(script: &Script) -> Self {
        Self {
            id: script.id().to_string(),
            owner_user_id: script.user_id().to_string(),
            name: script.name().to_string(),
            short_description: script.short_description().to_string(),
            is_public: script.is_public(),
            script_type: script.r#type().to_string(),
            version: script.version(),
            last_updated: timestamp(script.last_updated()),
            uses_browser: script.uses_browser(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ScriptsPageOutput {
    pub scripts: Vec<ScriptSummaryOutput>,
    /// How many scripts exist in total, across every page.
    pub total: u64,
}

/// A script with everything `update_script` takes, so it can be edited and
/// written back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ScriptOutput {
    #[serde(flatten)]
    pub summary: ScriptSummaryOutput,
    pub description: String,
    /// The script's Lua source.
    pub script: String,
    pub allowed_domains: Vec<String>,
    pub parameters: HashMap<String, ParameterValue>,
    pub icon_id: Option<String>,
    /// How many users have the script enabled (`get_script` only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled_by_count: Option<u64>,
}

impl From<ScriptDetails> for ScriptOutput {
    fn from(details: ScriptDetails) -> Self {
        Self {
            enabled_by_count: Some(details.enabled_by_count),
            ..details.script.into()
        }
    }
}

impl From<Script> for ScriptOutput {
    fn from(script: Script) -> Self {
        Self {
            enabled_by_count: None,
            summary: (&script).into(),
            description: script.description().to_string(),
            script: script.script().to_string(),
            allowed_domains: script.allowed_domains().to_vec(),
            parameters: script
                .parameters()
                .iter()
                .map(|(key, parameter)| (key.clone(), parameter.clone().into()))
                .collect(),
            icon_id: script.icon_id().map(|id| id.to_string()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct IconCreatedOutput {
    /// The icon's id, for a script's `icon_id`.
    pub icon_id: String,
}

/// A report a client uploaded after running a script, without its content.
/// Reports carry nothing about the user who uploaded them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ReportSummaryOutput {
    pub id: String,
    /// The note the user wrote to go with the report, if any.
    pub user_note: Option<String>,
    pub device_type: DeviceTypeValue,
    /// The client application that uploaded it, e.g. "fyde-android".
    pub client_id: String,
    /// The script whose run it's about (it may have been deleted since).
    pub script_id: String,
    pub script_version: u64,
    /// How long the run took, in milliseconds.
    pub duration_ms: u64,
    /// When the report was uploaded, RFC 3339.
    pub created_at: String,
    /// The content's size, in bytes.
    pub size: u64,
    /// The content's top-level "outcome" ("succeeded", "failed", "stopped",
    /// "running"), when it's a string.
    pub outcome: Option<String>,
    /// The content's top-level "error_code" (fyde-sdk's error code of a
    /// failed run), when it's an integer.
    pub error_code: Option<u32>,
}

impl From<ReportSummary> for ReportSummaryOutput {
    fn from(summary: ReportSummary) -> Self {
        Self {
            id: summary.id.to_string(),
            user_note: summary.user_note,
            device_type: summary.device_type.into(),
            client_id: summary.client_id,
            script_id: summary.script_id.to_string(),
            script_version: summary.script_version,
            duration_ms: u64::try_from(summary.duration.as_millis()).unwrap_or(u64::MAX),
            created_at: timestamp(summary.created_at),
            size: summary.size,
            outcome: summary.outcome,
            error_code: summary.error_code,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ReportsPageOutput {
    /// Most recently uploaded first.
    pub reports: Vec<ReportSummaryOutput>,
    /// How many reports match in total, across every page.
    pub total: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
pub struct ReportOutput {
    pub summary: ReportSummaryOutput,
    /// The report itself, the JSON object the client uploaded (its run's
    /// steps, logs, errors...).
    pub report: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ClientOutput {
    pub id: String,
    pub display_name: String,
    pub source_url: String,
    pub contact_email: String,
}

impl From<Client> for ClientOutput {
    fn from(client: Client) -> Self {
        Self {
            id: client.id().to_string(),
            display_name: client.display_name().to_string(),
            source_url: client.source_url().to_string(),
            contact_email: client.contact_email().to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ClientsOutput {
    /// Ordered by id.
    pub clients: Vec<ClientOutput>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct AttributeOutput {
    pub id: String,
    pub name: String,
    /// "string", "integer", "float", "boolean", "date", "amount" or "select".
    #[serde(rename = "type")]
    pub attribute_type: String,
    pub description: String,
    /// Whether it's a default attribute, shared by every user, rather than
    /// one a user defined.
    pub is_default: bool,
    /// The user who defined it, absent for a default.
    pub user_id: Option<String>,
}

impl From<Attribute> for AttributeOutput {
    fn from(attribute: Attribute) -> Self {
        Self {
            user_id: attribute.user_id().map(|user_id| user_id.to_string()),
            id: attribute.id().to_string(),
            name: attribute.name().to_string(),
            attribute_type: attribute.r#type().as_str().to_string(),
            description: attribute.description().to_string(),
            is_default: attribute.is_default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct AttributesOutput {
    /// By name (`list_attributes`: the defaults first).
    pub attributes: Vec<AttributeOutput>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn timestamps_are_rfc3339_utc() {
        let time = UNIX_EPOCH + Duration::from_secs(1_700_000_000);

        assert_eq!(timestamp(time), "2023-11-14T22:13:20Z");
    }

    #[test]
    fn a_page_defaults_to_the_first_twenty_items() {
        let input: ListScriptsInput = serde_json::from_str("{}").unwrap();

        assert_eq!(
            input.page,
            PageInput {
                offset: 0,
                limit: 20
            }
        );
    }

    #[test]
    fn script_content_reads_type_and_defaults_the_rest() {
        let content: ScriptContentInput = serde_json::from_value(serde_json::json!({
            "name": "Impots",
            "script": "return 1",
            "type": "scraper",
            "parameters": { "username": { "label": "Identifiant" } },
        }))
        .unwrap();

        assert_eq!(content.script_type, "scraper");
        assert!(!content.is_public);
        assert_eq!(content.icon_id, None);
        let parameter = &content.parameters["username"];
        assert_eq!(parameter.parameter_type, ParameterTypeValue::String);
        assert!(parameter.choices.is_empty());
    }
}
