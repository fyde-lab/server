use std::collections::{HashMap, HashSet};

use uuid::Uuid;
use validator::{Validate, ValidationError};

use crate::domains::accounts::Account;
use crate::domains::plans::Plan;
use crate::domains::reports::DeviceType;
use crate::domains::scripts::{ScriptParameter, ScriptParameterType};
use crate::domains::sessions::Session;
use crate::domains::users::{Role, User};

/// The most items a listing returns per page.
const MAX_PAGE_SIZE: u32 = 100;

/// The largest `offset` a listing accepts: storage binds it as a Postgres
/// `BIGINT`.
const MAX_OFFSET: u64 = i64::MAX as u64;

/// Generous upper bound on a username filter: no username is longer than
/// `users`' own 32-character limit, so a longer filter can't match anything.
const MAX_USERNAME_FILTER_LEN: u64 = 32;

const MAX_PLAN_ID_LEN: u64 = 64;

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

/// Input to [`super::AdminService::set_account_plan`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct SetAccountPlan {
    pub account_id: Uuid,
    #[validate(length(min = 1, max = MAX_PLAN_ID_LEN))]
    pub plan_id: String,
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

/// Server-wide counters, returned by [`super::AdminService::stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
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

/// A user as listed by [`super::AdminService::list_users`], alongside the
/// plan its account is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserSummary {
    pub user: User,
    pub plan_id: String,
}

/// A page of users returned by [`super::AdminService::list_users`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsersPage {
    pub users: Vec<UserSummary>,
    /// How many users match the listing in total, across every page.
    pub total: u64,
}

/// Everything [`super::AdminService::get_user`] returns about one user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserDetails {
    pub user: User,
    pub account: Account,
    pub plan: Plan,
    /// The user's open sessions, oldest first.
    pub sessions: Vec<Session>,
}
