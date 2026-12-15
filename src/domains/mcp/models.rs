//! The JSON shapes MCP tools take and return, with the JSON Schemas
//! (`schemars`) clients are handed for them. Plain data: translating them to
//! and from domain types is [`super::handler`]'s job.

use std::time::{SystemTime, UNIX_EPOCH};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::domains::admin::Stats;
use crate::domains::audit::AuditEvent;
use crate::domains::clients::Client;
use crate::domains::reports::{DeviceType, ReportSummary};
use crate::domains::sessions::Session;
use crate::domains::stats::StatsSample;
use crate::domains::users::{Role, User, UserLimits, UserSort};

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

/// A user's quotas, each bounding what it alone may have at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LimitsValue {
    /// Sessions the user may have open at once (admin sessions aside).
    pub max_sessions: u32,
    /// Bytes the user may store.
    pub max_size: u64,
}

impl From<UserLimits> for LimitsValue {
    fn from(limits: UserLimits) -> Self {
        Self {
            max_sessions: limits.max_sessions,
            max_size: limits.max_size,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
pub struct SetUserLimitsInput {
    /// The user's id, a UUID.
    pub user_id: String,
    /// Every quota, each replacing the current one.
    pub limits: LimitsValue,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
pub struct SessionIdInput {
    /// The session's id, a UUID (from `get_user`'s `sessions`).
    pub session_id: String,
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
pub struct ListAuditEventsInput {
    #[serde(flatten)]
    pub page: PageInput,
    /// Only actions of this admin, a UUID.
    #[serde(default)]
    pub actor_user_id: Option<String>,
    /// Only actions on this target (a user, session or client id).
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
    pub open_session_count: u64,
    pub changelog_entry_count: u64,
    /// Total size, in bytes, of everything stored by every user.
    pub total_size: u64,
}

impl From<Stats> for StatsOutput {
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
    /// Total size, in bytes, of everything the user stored, which
    /// `limits.max_size` bounds.
    pub total_size: u64,
    pub limits: LimitsValue,
}

impl From<User> for UserOutput {
    fn from(user: User) -> Self {
        Self {
            id: user.id().to_string(),
            username: user.username().to_string(),
            role: user.role().into(),
            language: user.language().to_string(),
            created_at: timestamp(user.created_at()),
            total_size: user.total_size(),
            limits: user.limits().into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct UsersPageOutput {
    pub users: Vec<UserOutput>,
    /// How many users match in total, across every page.
    pub total: u64,
}

/// An open session (a device logged in), never with its token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct SessionOutput {
    pub id: String,
    pub user_id: String,
    pub device_name: String,
    /// RFC 3339.
    pub created_at: String,
    /// Whether it's an admin session, outside the user's session limit.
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
    /// The user's open sessions, admin ones included, oldest first.
    pub sessions: Vec<SessionOutput>,
    /// Sessions the user has open, which `user.limits.max_sessions` bounds
    /// (admin sessions don't count).
    pub open_sessions: u64,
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
        let input: ListSessionsInput = serde_json::from_str("{}").unwrap();

        assert_eq!(
            input.page,
            PageInput {
                offset: 0,
                limit: 20
            }
        );
    }
}
