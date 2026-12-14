mod grpc_handler;
mod models;
mod service;

pub use crate::domains::accounts::AccountsPage;
pub use crate::domains::stats::Stats;
pub use grpc_handler::{PATH_PREFIX, server};
pub use models::{
    AccountDetails, CreateIcon, CreateScript, DeleteAccount, DeleteScript, DeleteUser, GetAccount,
    GetReport, GetScript, GetStatsHistory, GetUser, ListAccounts, ListAuditEvents, ListReports,
    ListScripts, ListSessions, ListUsers, MoveUserToAccount, RevokeSession, RevokeUserSessions,
    ScriptContent, ScriptDetails, SetAccountPlan, SetPlan, SetScriptVisibility, SetUserRole,
    UpdateScript, UserDetails, UserSummary, UsersPage,
};
pub use service::DefaultAdminService;

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;

use crate::domains::audit::AuditEventsPage;
use crate::domains::icons::Icon;
use crate::domains::plans::Plan;
use crate::domains::reports::{ReportsPage, StoredReport};
use crate::domains::scripts::{Script, ScriptsPage};
use crate::domains::sessions::SessionsPage;
use crate::domains::stats::StatsSample;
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

    /// Lists users a page at a time, each with its account's plan,
    /// filtered and ordered as [`ListUsers`] says.
    async fn list_users(&self, input: ListUsers) -> Result<UsersPage>;

    /// Fetches `input.user_id` with its account, plan and open sessions.
    /// Fails with [`AdminError::NotFound`] if the user doesn't exist.
    async fn get_user(&self, input: GetUser) -> Result<UserDetails>;

    /// Promotes the account holder `input.user_id` to an admin, or demotes
    /// the admin `input.user_id` to an account holder (it holds its account
    /// either way, see [`crate::domains::users::Role`]), closing its admin
    /// sessions; setting the role it already has is a no-op. Fails with
    /// [`AdminError::InvalidInput`] for an account user role (only
    /// [`AdminService::move_user_to_account`] makes one),
    /// [`AdminError::FailedPrecondition`] if the user is an account user
    /// (it holds no account), is marked deleted, or is `input.actor_id`
    /// itself (so an admin can never lock itself, and possibly everyone,
    /// out), and [`AdminError::NotFound`] if the user doesn't exist.
    async fn set_user_role(&self, input: SetUserRole) -> Result<()>;

    /// Moves `input.user_id` into `input.account_id`, as one of its account
    /// users, or, with no `account_id`, into a new account on the free
    /// plan, which it then holds, in one unit of work, returning the id of
    /// the account it now belongs to. What it stores moves with it, even
    /// past the new plan's limits. Moving the holder of an account that has
    /// no other user deletes that account, left empty. The plan's
    /// `max_users` isn't enforced. Fails with [`AdminError::NotFound`] if
    /// the user or the account doesn't exist, and
    /// [`AdminError::FailedPrecondition`] if the user is an admin, already
    /// belongs to that account, or holds an account that still has other
    /// users.
    async fn move_user_to_account(&self, input: MoveUserToAccount) -> Result<uuid::Uuid>;

    /// Deletes `input.user_id` and everything it owns on the server, in one
    /// unit of work: its sessions, its scripts (disabled for every user that
    /// had them enabled), its changelog entries. Deleting its account's
    /// holder (an account holder or an admin) deletes the account too, each
    /// of its account users moved to a new free account of its own first;
    /// deleting an account user keeps its account (see
    /// `user_deletion::UserDeletionService::delete_user`). Fails with
    /// [`AdminError::FailedPrecondition`] if it's `input.actor_id` itself,
    /// and [`AdminError::NotFound`] if the user doesn't exist.
    async fn delete_user(&self, input: DeleteUser) -> Result<()>;

    /// Deletes `input.account_id` by deleting its holder as
    /// [`AdminService::delete_user`] does, which deletes the account and
    /// moves each of its account users to a new account of its own, all in
    /// one unit of work (a failure partway through deletes nothing). Fails
    /// with [`AdminError::NotFound`] if the account doesn't exist, and
    /// [`AdminError::FailedPrecondition`] if `input.actor_id` belongs to it.
    async fn delete_account(&self, input: DeleteAccount) -> Result<()>;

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

    /// Lists scripts, public or not, most recently updated first, a page
    /// at a time, filtered as [`ListScripts`] says.
    async fn list_scripts(&self, input: ListScripts) -> Result<ScriptsPage>;

    /// Fetches `input.script_id`, public or not, whoever owns it, with its
    /// source and settings, and how many users have it enabled. Fails with
    /// [`AdminError::NotFound`] if it doesn't exist.
    async fn get_script(&self, input: GetScript) -> Result<ScriptDetails>;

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

    /// Lists accounts, oldest first, a page at a time, optionally only
    /// those on one plan.
    async fn list_accounts(&self, input: ListAccounts) -> Result<AccountsPage>;

    /// Fetches `input.account_id` with its plan, its users, its sessions
    /// and its usage of each quota. Fails with [`AdminError::NotFound`] if
    /// it doesn't exist.
    async fn get_account(&self, input: GetAccount) -> Result<AccountDetails>;

    /// Lists every open session on the server, newest first, a page at a
    /// time, optionally only those whose device name contains a string.
    async fn list_sessions(&self, input: ListSessions) -> Result<SessionsPage>;

    /// Creates the plan `input.id`, or replaces every quota of the existing
    /// one, returning it. Fails with [`AdminError::InvalidInput`] if a
    /// field is out of bounds.
    async fn set_plan(&self, input: SetPlan) -> Result<Plan>;

    /// Lists the recorded admin actions, newest first, a page at a time,
    /// matching every filter given. Fails with [`AdminError::InvalidInput`]
    /// if the page or a filter is out of bounds.
    async fn list_audit_events(&self, input: ListAuditEvents) -> Result<AuditEventsPage>;

    /// Lists the daily samples of [`Self::stats`] taken within `input`'s
    /// bounds, oldest first. Fails with [`AdminError::InvalidInput`] if
    /// `until` is before `since`.
    async fn stats_history(&self, input: GetStatsHistory) -> Result<Vec<StatsSample>>;

    /// Takes today's sample of [`Self::stats`] unless one was already
    /// taken, returning whether it did. Not an RPC: run by a background job
    /// (`lib.rs`) every hour.
    async fn record_stats_sample(&self) -> Result<bool>;
}
