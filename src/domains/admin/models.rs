use std::collections::{HashMap, HashSet};
use std::time::SystemTime;

use uuid::Uuid;
use validator::{Validate, ValidationError};

use crate::domains::reports::DeviceType;
use crate::domains::scripts::{Script, ScriptParameter, ScriptParameterType};
use crate::domains::sessions::Session;
use crate::domains::users::{Role, User, UserSort};

/// The most items a listing returns per page.
const MAX_PAGE_SIZE: u32 = 100;

/// The largest `offset` a listing accepts: storage binds it as a Postgres
/// `BIGINT`.
const MAX_OFFSET: u64 = i64::MAX as u64;

/// Generous upper bound on a username filter: no username is longer than
/// `users`' own 32-character limit, so a longer filter can't match anything.
const MAX_USERNAME_FILTER_LEN: u64 = 32;

/// Bounds on a device name filter: `users` caps device names at 128
/// characters itself, so a longer filter can't match anything.
const MAX_DEVICE_NAME_FILTER_LEN: u64 = 128;

/// The largest `max_size` a user can have: storage keeps it as a Postgres
/// `BIGINT`.
const MAX_USER_SIZE: u64 = i64::MAX as u64;

/// Bounds on a target id filter: the audit trail keeps at most 128
/// characters of one.
const MAX_AUDIT_TARGET_FILTER_LEN: u64 = 128;

/// `reports`' own bound on an outcome filter.
const MAX_REPORT_OUTCOME_FILTER_LEN: u64 = 32;

const MAX_SCRIPT_NAME_LEN: u64 = 128;
const MAX_SCRIPT_DESCRIPTION_LEN: u64 = 4096;
const MAX_SCRIPT_SHORT_DESCRIPTION_LEN: u64 = 256;
/// The largest a script's source can be, in bytes (1 MiB).
const MAX_SCRIPT_SOURCE_SIZE: usize = 1024 * 1024;
/// `scripts` checks the type is a known one; this only bounds its length.
const MAX_SCRIPT_TYPE_LEN: u64 = 32;
const MAX_ALLOWED_DOMAINS: usize = 64;
/// The longest a DNS name can be.
const MAX_DOMAIN_LEN: usize = 253;
const MAX_PARAMETERS: usize = 64;
const MAX_PARAMETER_KEY_LEN: usize = 64;
const MAX_PARAMETER_LABEL_LEN: usize = 128;
const MAX_PARAMETER_PLACEHOLDER_LEN: usize = 256;
const MAX_PARAMETER_CHOICES: usize = 32;
const MAX_PARAMETER_CHOICE_LEN: usize = 128;

fn invalid(code: &'static str, message: String) -> ValidationError {
    ValidationError::new(code).with_message(message.into())
}

fn script_source_size(script: &str) -> Result<(), ValidationError> {
    if script.is_empty() || script.len() > MAX_SCRIPT_SOURCE_SIZE {
        return Err(invalid(
            "length",
            format!("must be from 1 to {MAX_SCRIPT_SOURCE_SIZE} bytes"),
        ));
    }
    Ok(())
}

fn allowed_domains_bounds(domains: &[String]) -> Result<(), ValidationError> {
    if domains.len() > MAX_ALLOWED_DOMAINS {
        return Err(invalid(
            "length",
            format!("must hold at most {MAX_ALLOWED_DOMAINS} domains"),
        ));
    }
    if domains
        .iter()
        .any(|domain| domain.is_empty() || domain.chars().count() > MAX_DOMAIN_LEN)
    {
        return Err(invalid(
            "length",
            format!("each domain must be from 1 to {MAX_DOMAIN_LEN} characters"),
        ));
    }
    Ok(())
}

fn parameters_bounds(parameters: &HashMap<String, ScriptParameter>) -> Result<(), ValidationError> {
    if parameters.len() > MAX_PARAMETERS {
        return Err(invalid(
            "length",
            format!("must hold at most {MAX_PARAMETERS} parameters"),
        ));
    }
    for (key, parameter) in parameters {
        if key.is_empty() || key.chars().count() > MAX_PARAMETER_KEY_LEN {
            return Err(invalid(
                "length",
                format!("each name must be from 1 to {MAX_PARAMETER_KEY_LEN} characters"),
            ));
        }
        if parameter.label.is_empty() || parameter.label.chars().count() > MAX_PARAMETER_LABEL_LEN {
            return Err(invalid(
                "length",
                format!(
                    "the label of {key:?} must be from 1 to {MAX_PARAMETER_LABEL_LEN} characters"
                ),
            ));
        }
        if parameter.placeholder.chars().count() > MAX_PARAMETER_PLACEHOLDER_LEN {
            return Err(invalid(
                "length",
                format!(
                    "the placeholder of {key:?} must be at most {MAX_PARAMETER_PLACEHOLDER_LEN} characters"
                ),
            ));
        }
        choices_bounds(key, parameter)?;
    }
    Ok(())
}

/// A parameter's choices: only on a string parameter, at most
/// [`MAX_PARAMETER_CHOICES`], each value and label from 1 to
/// [`MAX_PARAMETER_CHOICE_LEN`] characters and each value unique.
fn choices_bounds(key: &str, parameter: &ScriptParameter) -> Result<(), ValidationError> {
    if parameter.choices.is_empty() {
        return Ok(());
    }
    if parameter.parameter_type != ScriptParameterType::String {
        return Err(invalid(
            "choices",
            format!("only a string parameter can have choices, not {key:?}"),
        ));
    }
    if parameter.choices.len() > MAX_PARAMETER_CHOICES {
        return Err(invalid(
            "length",
            format!("{key:?} must have at most {MAX_PARAMETER_CHOICES} choices"),
        ));
    }
    let within_bounds =
        |text: &str| !text.is_empty() && text.chars().count() <= MAX_PARAMETER_CHOICE_LEN;
    let mut values = HashSet::new();
    for choice in &parameter.choices {
        if !within_bounds(&choice.value) || !within_bounds(&choice.label) {
            return Err(invalid(
                "length",
                format!(
                    "each choice of {key:?} must have a value and a label from 1 to {MAX_PARAMETER_CHOICE_LEN} characters"
                ),
            ));
        }
        if !values.insert(choice.value.as_str()) {
            return Err(invalid(
                "choices",
                format!("{key:?} has the choice {:?} more than once", choice.value),
            ));
        }
    }
    Ok(())
}

/// Input to [`super::AdminService::list_users`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct ListUsers {
    #[validate(range(max = MAX_OFFSET))]
    pub offset: u64,
    #[validate(range(min = 1, max = MAX_PAGE_SIZE))]
    pub limit: u32,
    /// Only lists users whose username contains this, ignoring case.
    #[validate(length(min = 1, max = MAX_USERNAME_FILTER_LEN))]
    pub username_contains: Option<String>,
    /// Only lists users with this role.
    pub role: Option<Role>,
    pub sort: UserSort,
}

impl ListUsers {
    /// Every user, oldest first, `limit` at a time from `offset`.
    #[cfg(test)]
    pub fn all(offset: u64, limit: u32) -> Self {
        Self {
            offset,
            limit,
            username_contains: None,
            role: None,
            sort: UserSort::CreatedAsc,
        }
    }
}

/// Input to [`super::AdminService::get_user`]. Nothing to validate beyond
/// `user_id` being a UUID, which its type already guarantees.
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct GetUser {
    pub user_id: Uuid,
}

/// Input to [`super::AdminService::set_user_role`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct SetUserRole {
    /// The admin making the change, from its authenticated session — never
    /// a request field.
    pub actor_id: Uuid,
    pub user_id: Uuid,
    pub role: Role,
}

/// Input to [`super::AdminService::delete_user`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct DeleteUser {
    /// The admin making the change, from its authenticated session — never
    /// a request field.
    pub actor_id: Uuid,
    pub user_id: Uuid,
}

/// Input to [`super::AdminService::set_user_limits`]: the quotas
/// `user_id` gets, each replacing the current one. A limit below what the
/// user already uses is accepted: it only refuses further writes.
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct SetUserLimits {
    pub user_id: Uuid,
    /// Scripts the user may have enabled at once.
    pub max_scripts: u32,
    /// Sessions the user may have open at once, admin sessions aside.
    pub max_sessions: u32,
    /// Bytes the user may store.
    #[validate(range(max = MAX_USER_SIZE))]
    pub max_size: u64,
}

/// Input to [`super::AdminService::revoke_session`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct RevokeSession {
    pub session_id: Uuid,
}

/// Input to [`super::AdminService::revoke_user_sessions`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct RevokeUserSessions {
    pub user_id: Uuid,
}

/// Input to [`super::AdminService::list_scripts`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct ListScripts {
    #[validate(range(max = MAX_OFFSET))]
    pub offset: u64,
    #[validate(range(min = 1, max = MAX_PAGE_SIZE))]
    pub limit: u32,
    /// Only lists scripts owned by this user.
    pub owner_user_id: Option<Uuid>,
    /// Only lists scripts of this type.
    #[validate(length(min = 1, max = MAX_SCRIPT_TYPE_LEN))]
    pub script_type: Option<String>,
    /// Only lists public scripts when `true`, private ones when `false`.
    pub is_public: Option<bool>,
    /// Only lists scripts whose name contains this, ignoring case.
    #[validate(length(min = 1, max = MAX_SCRIPT_NAME_LEN))]
    pub name_contains: Option<String>,
}

impl ListScripts {
    /// Every script, `limit` at a time from `offset`.
    #[cfg(test)]
    pub fn all(offset: u64, limit: u32) -> Self {
        Self {
            offset,
            limit,
            owner_user_id: None,
            script_type: None,
            is_public: None,
            name_contains: None,
        }
    }
}

/// Input to [`super::AdminService::list_sessions`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct ListSessions {
    #[validate(range(max = MAX_OFFSET))]
    pub offset: u64,
    #[validate(range(min = 1, max = MAX_PAGE_SIZE))]
    pub limit: u32,
    /// Only lists sessions whose device name contains this, ignoring case.
    #[validate(length(min = 1, max = MAX_DEVICE_NAME_FILTER_LEN))]
    pub device_name_contains: Option<String>,
}

/// Input to [`super::AdminService::list_audit_events`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
#[validate(schema(function = "audit_bounds_in_order"))]
pub struct ListAuditEvents {
    #[validate(range(max = MAX_OFFSET))]
    pub offset: u64,
    #[validate(range(min = 1, max = MAX_PAGE_SIZE))]
    pub limit: u32,
    /// Only actions of this user.
    pub actor_user_id: Option<Uuid>,
    /// Only actions on this target.
    #[validate(length(min = 1, max = MAX_AUDIT_TARGET_FILTER_LEN))]
    pub target_id: Option<String>,
    /// Only actions answered at or after this.
    pub since: Option<SystemTime>,
    /// Only actions answered before this.
    pub until: Option<SystemTime>,
}

fn audit_bounds_in_order(input: &ListAuditEvents) -> Result<(), ValidationError> {
    bounds_in_order(input.since, input.until)
}

/// Input to [`super::AdminService::stats_history`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
#[validate(schema(function = "history_bounds_in_order"))]
pub struct GetStatsHistory {
    /// Only samples taken at or after this.
    pub since: Option<SystemTime>,
    /// Only samples taken before this.
    pub until: Option<SystemTime>,
}

fn history_bounds_in_order(input: &GetStatsHistory) -> Result<(), ValidationError> {
    bounds_in_order(input.since, input.until)
}

fn bounds_in_order(
    since: Option<SystemTime>,
    until: Option<SystemTime>,
) -> Result<(), ValidationError> {
    match (since, until) {
        (Some(since), Some(until)) if until < since => Err(invalid(
            "range",
            "until must not be before since".to_string(),
        )),
        _ => Ok(()),
    }
}

/// Input to [`super::AdminService::list_reports`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct ListReports {
    #[validate(range(max = MAX_OFFSET))]
    pub offset: u64,
    #[validate(range(min = 1, max = MAX_PAGE_SIZE))]
    pub limit: u32,
    /// Only reports of this script's runs.
    pub script_id: Option<Uuid>,
    /// Only reports uploaded from this kind of device.
    pub device_type: Option<DeviceType>,
    /// Only reports whose content's top-level `outcome` is this string.
    #[validate(length(min = 1, max = MAX_REPORT_OUTCOME_FILTER_LEN))]
    pub outcome: Option<String>,
}

/// Input to [`super::AdminService::get_report`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct GetReport {
    pub report_id: Uuid,
}

/// Input to [`super::AdminService::get_script`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct GetScript {
    pub script_id: Uuid,
}

/// Input to [`super::AdminService::set_script_visibility`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct SetScriptVisibility {
    pub script_id: Uuid,
    pub is_public: bool,
}

/// Input to [`super::AdminService::delete_script`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct DeleteScript {
    pub script_id: Uuid,
}

/// A script's content and metadata, as [`super::AdminService::create_script`]
/// and [`super::AdminService::update_script`] write them.
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct ScriptContent {
    #[validate(length(min = 1, max = MAX_SCRIPT_NAME_LEN))]
    pub name: String,
    #[validate(length(max = MAX_SCRIPT_DESCRIPTION_LEN))]
    pub description: String,
    #[validate(length(max = MAX_SCRIPT_SHORT_DESCRIPTION_LEN))]
    pub short_description: String,
    pub is_public: bool,
    /// An icon created beforehand, which `scripts` checks exists.
    pub icon_id: Option<Uuid>,
    /// The script's source.
    #[validate(custom(function = "script_source_size"))]
    pub script: String,
    #[validate(custom(function = "allowed_domains_bounds"))]
    pub allowed_domains: Vec<String>,
    /// Keyed by the parameter's machine name.
    #[validate(custom(function = "parameters_bounds"))]
    pub parameters: HashMap<String, ScriptParameter>,
    /// `"scraper"` or `"parser"`, which `scripts` checks.
    #[validate(length(min = 1, max = MAX_SCRIPT_TYPE_LEN))]
    pub script_type: String,
    /// Whether the script drives the embedded browser (`fyde.browser`), so
    /// a client can start it while setting a run up.
    pub uses_browser: bool,
}

/// Input to [`super::AdminService::create_script`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct CreateScript {
    /// The admin creating the script, its owner, from its authenticated
    /// session — never a request field.
    pub actor_id: Uuid,
    #[validate(nested)]
    pub content: ScriptContent,
}

/// Input to [`super::AdminService::update_script`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct UpdateScript {
    pub script_id: Uuid,
    #[validate(nested)]
    pub content: ScriptContent,
}

/// Input to [`super::AdminService::create_icon`]. `icons` bounds the
/// content's size itself.
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct CreateIcon {
    pub content: Vec<u8>,
}

/// Everything [`super::AdminService::get_user`] returns about one user:
/// its limits come with it ([`User::limits`]), and these say how much of
/// each it uses (its size is [`User::total_size`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserDetails {
    pub user: User,
    /// The user's open sessions, admin ones included, oldest first.
    pub sessions: Vec<Session>,
    /// How many scripts the user has enabled (bounded by its
    /// `max_scripts`).
    pub enabled_scripts: u64,
    /// How many of its sessions count toward its `max_sessions` (admin
    /// sessions don't).
    pub open_sessions: u64,
}

/// Everything [`super::AdminService::get_script`] returns about one script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptDetails {
    pub script: Script,
    /// How many users have it enabled.
    pub enabled_by_count: u64,
}
