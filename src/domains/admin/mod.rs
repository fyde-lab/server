mod grpc_handler;
mod models;
mod service;

pub use grpc_handler::{PATH_PREFIX, server};
pub use models::{
    CreateIcon, CreateScript, DeleteScript, DeleteUser, GetReport, GetScript, GetUser, ListReports,
    ListScripts, ListUsers, RevokeSession, RevokeUserSessions, ScriptContent, SetAccountPlan,
    SetScriptVisibility, SetUserRole, Stats, UpdateScript, UserDetails, UserSummary, UsersPage,
};
pub use service::DefaultAdminService;

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;

use crate::domains::icons::Icon;
use crate::domains::plans::Plan;
use crate::domains::reports::{ReportsPage, StoredReport};
use crate::domains::scripts::{Script, ScriptsPage};
use crate::tools::transactor::TransactorError;

#[derive(Debug, thiserror::Error)]
pub enum AdminError {
    #[error("storage error: {0}")]
    Storage(String),
    /// What wasn't found, e.g. "user not found".
    #[error("{0}")]
    NotFound(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    /// The request is well-formed, but refused in the current state, e.g.
    /// an admin deleting itself.
    #[error("{0}")]
    FailedPrecondition(String),
}

pub type Result<T> = std::result::Result<T, AdminError>;

impl From<TransactorError> for AdminError {
    fn from(err: TransactorError) -> Self {
        AdminError::Storage(err.to_string())
    }
}

/// Server administration: inspects and manages every user, account,
/// session and script, whoever owns them, by orchestrating the other
/// domains' services — `admin` has no storage of its own.
///
/// Only admins may reach it: `tools::auth::AuthLayer` refuses every call to
/// its gRPC service (`admin.v1.AdminService`, kept apart from the public
/// ones) from a session whose user isn't [`crate::domains::users::Role::Admin`],
/// before it reaches a handler. Nothing here re-checks the caller's role.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait AdminService: Send + Sync {
    /// Gathers server-wide counters, for an administration dashboard.
    async fn stats(&self) -> Result<Stats>;

    /// Lists users, oldest first, a page at a time, each with its
    /// account's plan.
    async fn list_users(&self, input: ListUsers) -> Result<UsersPage>;

    /// Fetches `input.user_id` with its account, plan and open sessions.
    /// Fails with [`AdminError::NotFound`] if the user doesn't exist.
    async fn get_user(&self, input: GetUser) -> Result<UserDetails>;

    /// Changes `input.user_id`'s role. Fails with
    /// [`AdminError::FailedPrecondition`] if it's `input.actor_id` itself,
    /// so an admin can never lock itself (and possibly everyone) out, and
    /// [`AdminError::NotFound`] if the user doesn't exist.
    async fn set_user_role(&self, input: SetUserRole) -> Result<()>;

    /// Deletes `input.user_id` and everything it owns on the server, in one
    /// unit of work: its sessions, its scripts (disabled for every user that
    /// had them enabled), its changelog entries, and its account once no
    /// other user belongs to it. Fails with
    /// [`AdminError::FailedPrecondition`] if it's `input.actor_id` itself,
    /// and [`AdminError::NotFound`] if the user doesn't exist.
    async fn delete_user(&self, input: DeleteUser) -> Result<()>;

    /// Lists every plan an account can be on.
    async fn list_plans(&self) -> Result<Vec<Plan>>;

    /// Moves `input.account_id` to the plan `input.plan_id`. Fails with
    /// [`AdminError::NotFound`] if either doesn't exist.
    async fn set_account_plan(&self, input: SetAccountPlan) -> Result<()>;

    /// Closes `input.session_id`. Fails with [`AdminError::NotFound`] if it
    /// doesn't exist.
    async fn revoke_session(&self, input: RevokeSession) -> Result<()>;

    /// Closes every session of `input.user_id`, returning how many were
    /// closed. Fails with [`AdminError::NotFound`] if the user doesn't
    /// exist.
    async fn revoke_user_sessions(&self, input: RevokeUserSessions) -> Result<u64>;

    /// Lists every script, public or not, most recently updated first, a
    /// page at a time.
    async fn list_scripts(&self, input: ListScripts) -> Result<ScriptsPage>;

    /// Fetches `input.script_id`, public or not, whoever owns it, with its
    /// source and settings. Fails with [`AdminError::NotFound`] if it
    /// doesn't exist.
    async fn get_script(&self, input: GetScript) -> Result<Script>;

    /// Publishes or unpublishes `input.script_id`, whoever owns it. Fails
    /// with [`AdminError::NotFound`] if it doesn't exist.
    async fn set_script_visibility(&self, input: SetScriptVisibility) -> Result<()>;

    /// Deletes `input.script_id`, whoever owns it. Fails with
    /// [`AdminError::NotFound`] if it doesn't exist.
    async fn delete_script(&self, input: DeleteScript) -> Result<()>;

    /// Creates a script owned by `input.actor_id`, at version 1. Fails with
    /// [`AdminError::InvalidInput`] if a field is out of bounds, its type
    /// unknown, or its icon doesn't exist.
    async fn create_script(&self, input: CreateScript) -> Result<Script>;

    /// Replaces `input.script_id`'s content and metadata, whoever owns it,
    /// incrementing its version. Fails with [`AdminError::NotFound`] if it
    /// doesn't exist, and [`AdminError::InvalidInput`] like
    /// [`Self::create_script`].
    async fn update_script(&self, input: UpdateScript) -> Result<Script>;

    /// Stores `input.content` as an icon created by `input.actor_id`, or
    /// returns the existing icon with the very same content. Fails with
    /// [`AdminError::InvalidInput`] if the content is empty or too large.
    async fn create_icon(&self, input: CreateIcon) -> Result<Icon>;

    /// Lists a page of the reports clients uploaded, most recently uploaded
    /// first, without their content, matching every filter given. Fails
    /// with [`AdminError::InvalidInput`] if the page or a filter is out of
    /// bounds.
    async fn list_reports(&self, input: ListReports) -> Result<ReportsPage>;

    /// Fetches `input.report_id` with its content. Fails with
    /// [`AdminError::NotFound`] if it doesn't exist.
    async fn get_report(&self, input: GetReport) -> Result<StoredReport>;
}
