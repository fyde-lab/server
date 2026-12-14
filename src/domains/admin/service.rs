use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use validator::{Validate, ValidationErrors};

use crate::domains::accounts::{self, AccountsError, AccountsPage, AccountsService};
use crate::domains::audit::{self, AuditEventsPage, AuditService};
use crate::domains::changelog;
use crate::domains::icons::{self, Icon, IconsError, IconsService};
use crate::domains::plans::{self, Plan, PlansService};
use crate::domains::reports::{self, ReportsError, ReportsPage, ReportsService, StoredReport};
use crate::domains::scripts::{
    self, Script, ScriptSettings, ScriptsError, ScriptsPage, ScriptsService,
};
use crate::domains::sessions::{self, SessionsError, SessionsPage, SessionsService};
use crate::domains::stats::{self, StatsSample, StatsService};
use crate::domains::user_deletion::{self, UserDeletionError, UserDeletionService};
use crate::domains::users::{self, Role, User, UsersError, UsersService};
use crate::tools::transactor::Transactor;

use super::{
    AccountDetails, AdminError, AdminService, CreateIcon, CreateScript, DeleteAccount,
    DeleteScript, DeleteUser, GetAccount, GetReport, GetScript, GetStatsHistory, GetUser,
    ListAccounts, ListAuditEvents, ListReports, ListScripts, ListSessions, ListUsers,
    MoveUserToAccount, Result, RevokeSession, RevokeUserSessions, ScriptContent, ScriptDetails,
    SetAccountPlan, SetPlan, SetScriptVisibility, SetUserRole, Stats, UpdateScript, UserDetails,
    UserSummary, UsersPage,
};

/// The most users an account's details list.
const MAX_ACCOUNT_USERS: u32 = 100;

fn invalid_input(errors: ValidationErrors) -> AdminError {
    AdminError::InvalidInput(errors.to_string())
}

/// Wraps another domain's failure as an [`AdminError::Storage`], prefixed
/// with what was being attempted.
fn storage_err<E: std::fmt::Display>(
    context: impl std::fmt::Display,
) -> impl FnOnce(E) -> AdminError {
    move |err| AdminError::Storage(format!("{context}: {err}"))
}

fn user_not_found() -> AdminError {
    AdminError::NotFound("user not found".to_string())
}

fn account_not_found() -> AdminError {
    AdminError::NotFound("account not found".to_string())
}

fn script_not_found() -> AdminError {
    AdminError::NotFound("script not found".to_string())
}

/// Splits a validated [`ScriptContent`] into what `scripts` stores.
fn into_settings(content: &mut ScriptContent) -> ScriptSettings {
    ScriptSettings {
        parameters: std::mem::take(&mut content.parameters),
        allowed_domains: std::mem::take(&mut content.allowed_domains),
    }
}

/// The default [`AdminService`] implementation: validates each request and
/// enforces the rules specific to administration (an admin can't demote or
/// delete itself), delegating everything else to the other domains'
/// services, through an injected [`Transactor`] where several of their
/// calls must be atomic.
pub struct DefaultAdminService {
    users: Arc<dyn UsersService>,
    accounts: Arc<dyn AccountsService>,
    plans: Arc<dyn PlansService>,
    sessions: Arc<dyn SessionsService>,
    scripts: Arc<dyn ScriptsService>,
    icons: Arc<dyn IconsService>,
    changelog: Arc<dyn changelog::Service>,
    reports: Arc<dyn ReportsService>,
    user_deletion: Arc<dyn UserDeletionService>,
    audit: Arc<dyn AuditService>,
    stats: Arc<dyn StatsService>,
    transactor: Arc<dyn Transactor>,
}

impl DefaultAdminService {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        users: Arc<dyn UsersService>,
        accounts: Arc<dyn AccountsService>,
        plans: Arc<dyn PlansService>,
        sessions: Arc<dyn SessionsService>,
        scripts: Arc<dyn ScriptsService>,
        icons: Arc<dyn IconsService>,
        changelog: Arc<dyn changelog::Service>,
        reports: Arc<dyn ReportsService>,
        user_deletion: Arc<dyn UserDeletionService>,
        audit: Arc<dyn AuditService>,
        stats: Arc<dyn StatsService>,
        transactor: Arc<dyn Transactor>,
    ) -> Self {
        Self {
            users,
            accounts,
            plans,
            sessions,
            scripts,
            icons,
            changelog,
            reports,
            user_deletion,
            audit,
            stats,
            transactor,
        }
    }

    /// Fetches `user_id`, failing with [`AdminError::NotFound`] if it
    /// doesn't exist.
    async fn fetch_user(&self, user_id: uuid::Uuid) -> Result<User> {
        self.users
            .fetch_by_id(users::FetchUserById { user_id })
            .await
            .map_err(storage_err(format!("failed to fetch user {user_id}")))?
            .ok_or_else(user_not_found)
    }
}

#[async_trait]
impl AdminService for DefaultAdminService {
    async fn stats(&self) -> Result<Stats> {
        let users = self
            .users
            .stats()
            .await
            .map_err(storage_err("failed to count users"))?;
        let accounts = self
            .accounts
            .stats()
            .await
            .map_err(storage_err("failed to count accounts"))?;
        let open_session_count = self
            .sessions
            .count()
            .await
            .map_err(storage_err("failed to count sessions"))?;
        let scripts = self
            .scripts
            .stats()
            .await
            .map_err(storage_err("failed to count scripts"))?;
        let changelog_entry_count = self
            .changelog
            .count()
            .await
            .map_err(storage_err("failed to count changelog entries"))?;

        Ok(Stats {
            user_count: users.user_count,
            admin_count: users.admin_count,
            account_count: accounts.account_count,
            open_session_count,
            script_count: scripts.script_count,
            public_script_count: scripts.public_script_count,
            changelog_entry_count,
            total_size: accounts.total_size,
        })
    }

    async fn list_users(&self, input: ListUsers) -> Result<UsersPage> {
        input.validate().map_err(invalid_input)?;
        let ListUsers {
            offset,
            limit,
            username_contains,
            role,
            plan_id,
            sort,
        } = input;

        let page = self
            .users
            .list(users::ListUsers {
                offset,
                limit,
                username_contains,
                role,
                plan_id,
                account_id: None,
                sort,
            })
            .await
            .map_err(storage_err("failed to list users"))?;

        let account_ids: HashSet<_> = page.users.iter().map(User::account_id).collect();
        let plan_ids: HashMap<_, _> = self
            .accounts
            .list_by_ids(accounts::ListAccountsByIds {
                account_ids: account_ids.into_iter().collect(),
            })
            .await
            .map_err(storage_err("failed to list the users' accounts"))?
            .into_iter()
            .map(|account| (account.id(), account.plan_id().to_string()))
            .collect();

        let users = page
            .users
            .into_iter()
            .map(|user| {
                // `users.account_id` is a foreign key, so a missing account
                // means the data is inconsistent, not that the caller asked
                // for something that doesn't exist.
                let plan_id = plan_ids.get(&user.account_id()).cloned().ok_or_else(|| {
                    AdminError::Storage(format!(
                        "user {} references unknown account {}",
                        user.id(),
                        user.account_id()
                    ))
                })?;
                Ok(UserSummary { user, plan_id })
            })
            .collect::<Result<_>>()?;

        Ok(UsersPage {
            users,
            total: page.total,
        })
    }

    async fn get_user(&self, input: GetUser) -> Result<UserDetails> {
        input.validate().map_err(invalid_input)?;
        let GetUser { user_id } = input;

        let user = self.fetch_user(user_id).await?;
        let account_id = user.account_id();

        let account = self
            .accounts
            .fetch_by_id(accounts::FetchAccountById { account_id })
            .await
            .map_err(storage_err(format!("failed to fetch account {account_id}")))?
            .ok_or_else(|| {
                AdminError::Storage(format!(
                    "user {user_id} references unknown account {account_id}"
                ))
            })?;
        let plan = self
            .accounts
            .fetch_plan(accounts::FetchAccountPlan { account_id })
            .await
            .map_err(storage_err(format!(
                "failed to fetch the plan of account {account_id}"
            )))?;
        let sessions = self
            .sessions
            .list_by_user(sessions::ListUserSessions { user_id })
            .await
            .map_err(storage_err(format!(
                "failed to list the sessions of user {user_id}"
            )))?;

        Ok(UserDetails {
            user,
            account,
            plan,
            sessions,
        })
    }

    async fn set_user_role(&self, input: SetUserRole) -> Result<()> {
        input.validate().map_err(invalid_input)?;
        let SetUserRole {
            actor_id,
            user_id,
            role,
        } = input;

        // A role change never moves a user between accounts: it only
        // promotes an account's holder, or demotes an admin, which stays its
        // account's holder.
        if role == Role::AccountUser {
            return Err(AdminError::InvalidInput(
                "role: an account user is made by moving it to an account, not by a role change"
                    .to_string(),
            ));
        }
        if actor_id == user_id {
            return Err(AdminError::FailedPrecondition(
                "an admin can't change its own role".to_string(),
            ));
        }

        // One unit of work: a demoted admin never keeps an admin session,
        // which would let it use the API past its plan's session limit, and
        // a user marked deleted is never promoted (the purge would then
        // erase an admin), since marking checks the role in its own unit.
        self.transactor
            .transaction(async {
                let user = self.fetch_user(user_id).await?;
                if user.is_deleted() {
                    return Err(AdminError::FailedPrecondition(format!(
                        "user {user_id} is being deleted"
                    )));
                }
                if user.role() == Role::AccountUser {
                    return Err(AdminError::FailedPrecondition(format!(
                        "user {user_id} is an account user: move it to an account of its own first"
                    )));
                }
                if user.role() == role {
                    return Ok(());
                }

                self.users
                    .set_role(users::SetRole { user_id, role })
                    .await
                    .map_err(|err| match err {
                        UsersError::NotFound => user_not_found(),
                        err => AdminError::Storage(format!(
                            "failed to set the role of user {user_id}: {err}"
                        )),
                    })?;

                if role != Role::Admin {
                    self.sessions
                        .revoke_admin_sessions_for_user(sessions::RevokeAdminSessions { user_id })
                        .await
                        .map_err(storage_err(format!(
                            "failed to close the admin sessions of user {user_id}"
                        )))?;
                }
                Ok(())
            })
            .await
    }

    async fn move_user_to_account(&self, input: MoveUserToAccount) -> Result<uuid::Uuid> {
        input.validate().map_err(invalid_input)?;
        let MoveUserToAccount {
            user_id,
            account_id,
        } = input;

        // One unit of work: the checks below still hold as the user moves,
        // and the account it leaves is deleted along if it's left empty.
        self.transactor
            .transaction(async {
                let user = self.fetch_user(user_id).await?;
                if let Some(account_id) = account_id {
                    self.accounts
                        .fetch_by_id(accounts::FetchAccountById { account_id })
                        .await
                        .map_err(storage_err(format!("failed to fetch account {account_id}")))?
                        .ok_or_else(account_not_found)?;
                }

                // An admin holds its own account, on the admin plan: it
                // never becomes another account's user.
                if user.role() == Role::Admin {
                    return Err(AdminError::FailedPrecondition(format!(
                        "user {user_id} is an admin: an admin can't be moved to another account"
                    )));
                }
                let previous_account_id = user.account_id();
                if account_id == Some(previous_account_id) {
                    return Err(AdminError::FailedPrecondition(format!(
                        "user {user_id} already belongs to account {previous_account_id}"
                    )));
                }
                // A holder leaving its account leaves it without one: only
                // once it's the account's sole user, the account then going
                // with it.
                let leaves_empty_account = user.role().holds_account();
                if leaves_empty_account {
                    let users_of_account = self
                        .users
                        .list(users::ListUsers {
                            offset: 0,
                            limit: 1,
                            username_contains: None,
                            role: None,
                            plan_id: None,
                            account_id: Some(previous_account_id),
                            sort: users::UserSort::CreatedAsc,
                        })
                        .await
                        .map_err(storage_err(format!(
                            "failed to count the users of account {previous_account_id}"
                        )))?
                        .total;
                    if users_of_account > 1 {
                        return Err(AdminError::FailedPrecondition(format!(
                            "user {user_id} holds account {previous_account_id}, which still has other users: delete them or move them out first"
                        )));
                    }
                }

                // Its size moves along, past the new plan's limits if need
                // be. `max_users` isn't enforced.
                let new_account_id = self
                    .users
                    .move_to_account(users::MoveToAccount {
                        user_id,
                        account_id,
                    })
                    .await
                    .map_err(|err| match err {
                        UsersError::NotFound => user_not_found(),
                        err => AdminError::Storage(format!(
                            "failed to move user {user_id} out of account {previous_account_id}: {err}"
                        )),
                    })?;

                if leaves_empty_account {
                    self.accounts
                        .delete(accounts::DeleteAccount {
                            account_id: previous_account_id,
                        })
                        .await
                        .map_err(storage_err(format!(
                            "failed to delete account {previous_account_id}, left empty by user {user_id}"
                        )))?;
                }
                Ok(new_account_id)
            })
            .await
    }

    async fn delete_user(&self, input: DeleteUser) -> Result<()> {
        input.validate().map_err(invalid_input)?;
        let DeleteUser { actor_id, user_id } = input;

        if actor_id == user_id {
            return Err(AdminError::FailedPrecondition(
                "an admin can't delete itself".to_string(),
            ));
        }

        // The deletion itself (everything the user holds, in one unit of
        // work, with its account if it holds it) is `user_deletion`'s,
        // shared with users deleting themselves.
        self.user_deletion
            .delete_user(user_deletion::DeleteUserData { user_id })
            .await
            .map_err(|err| match err {
                UserDeletionError::NotFound => user_not_found(),
                err => AdminError::Storage(format!("failed to delete user {user_id}: {err}")),
            })
    }

    async fn delete_account(&self, input: DeleteAccount) -> Result<()> {
        input.validate().map_err(invalid_input)?;
        let DeleteAccount {
            actor_id,
            account_id,
        } = input;

        self.transactor
            .transaction(async {
                let account = self
                    .accounts
                    .fetch_by_id(accounts::FetchAccountById { account_id })
                    .await
                    .map_err(storage_err(format!("failed to fetch account {account_id}")))?
                    .ok_or_else(account_not_found)?;

                let actor = self
                    .users
                    .fetch_by_id(users::FetchUserById { user_id: actor_id })
                    .await
                    .map_err(storage_err(format!("failed to fetch user {actor_id}")))?;
                if actor.is_some_and(|actor| actor.account_id() == account_id) {
                    return Err(AdminError::FailedPrecondition(
                        "an admin can't delete its own account".to_string(),
                    ));
                }

                // The account goes with its holder, as `delete_user` deletes
                // one: nested in this unit of work.
                let holder_id = account.principal_user_id();
                let holder = self
                    .users
                    .fetch_by_id(users::FetchUserById { user_id: holder_id })
                    .await
                    .map_err(storage_err(format!("failed to fetch user {holder_id}")))?
                    .filter(|holder| holder.account_id() == account_id);
                match holder {
                    Some(holder) => self
                        .user_deletion
                        .delete_user(user_deletion::DeleteUserData {
                            user_id: holder.id(),
                        })
                        .await
                        .map_err(storage_err(format!(
                            "failed to delete user {holder_id}, holding account {account_id}"
                        ))),
                    // No holder to delete it with: only an account left
                    // without users can be (refused otherwise).
                    None => self
                        .accounts
                        .delete(accounts::DeleteAccount { account_id })
                        .await
                        .map_err(|err| match err {
                            AccountsError::NotFound => account_not_found(),
                            err => AdminError::Storage(format!(
                                "failed to delete account {account_id}, without its holder {holder_id}: {err}"
                            )),
                        }),
                }
            })
            .await
    }

    async fn list_plans(&self) -> Result<Vec<Plan>> {
        self.plans
            .list()
            .await
            .map_err(storage_err("failed to list plans"))
    }

    async fn set_account_plan(&self, input: SetAccountPlan) -> Result<()> {
        input.validate().map_err(invalid_input)?;
        let SetAccountPlan {
            account_id,
            plan_id,
        } = input;

        self.accounts
            .set_plan(accounts::SetAccountPlan {
                account_id,
                plan_id: plan_id.clone(),
            })
            .await
            .map_err(|err| match err {
                AccountsError::NotFound => account_not_found(),
                AccountsError::PlanNotFound => AdminError::NotFound("plan not found".to_string()),
                err => AdminError::Storage(format!(
                    "failed to move account {account_id} to plan {plan_id}: {err}"
                )),
            })
    }

    async fn revoke_session(&self, input: RevokeSession) -> Result<()> {
        input.validate().map_err(invalid_input)?;
        let RevokeSession { session_id } = input;

        self.sessions
            .revoke_by_id(sessions::RevokeSessionById { session_id })
            .await
            .map_err(|err| match err {
                SessionsError::NotFound => AdminError::NotFound("session not found".to_string()),
                err => AdminError::Storage(format!("failed to revoke session {session_id}: {err}")),
            })
    }

    async fn revoke_user_sessions(&self, input: RevokeUserSessions) -> Result<u64> {
        input.validate().map_err(invalid_input)?;
        let RevokeUserSessions { user_id } = input;

        self.fetch_user(user_id).await?;

        self.sessions
            .revoke_all_for_user(sessions::RevokeUserSessions { user_id })
            .await
            .map_err(storage_err(format!(
                "failed to revoke the sessions of user {user_id}"
            )))
    }

    async fn list_scripts(&self, input: ListScripts) -> Result<ScriptsPage> {
        input.validate().map_err(invalid_input)?;
        let ListScripts {
            offset,
            limit,
            owner_user_id,
            script_type,
            is_public,
            name_contains,
        } = input;

        self.scripts
            .list_all(scripts::ListScripts {
                offset,
                limit,
                owner_user_id,
                script_type,
                is_public,
                name_contains,
            })
            .await
            .map_err(storage_err("failed to list scripts"))
    }

    async fn get_script(&self, input: GetScript) -> Result<ScriptDetails> {
        input.validate().map_err(invalid_input)?;
        let GetScript { script_id } = input;

        let script = self
            .scripts
            .fetch_by_id(script_id)
            .await
            .map_err(storage_err(format!("failed to fetch script {script_id}")))?
            .ok_or_else(script_not_found)?;
        let enabled_by_count = self
            .scripts
            .count_enabled_by(scripts::CountScriptEnabledBy { script_id })
            .await
            .map_err(storage_err(format!(
                "failed to count the users who enabled script {script_id}"
            )))?;

        Ok(ScriptDetails {
            script,
            enabled_by_count,
        })
    }

    async fn set_script_visibility(&self, input: SetScriptVisibility) -> Result<()> {
        input.validate().map_err(invalid_input)?;
        let SetScriptVisibility {
            script_id,
            is_public,
        } = input;

        self.scripts
            .set_public(scripts::SetScriptVisibility {
                script_id,
                is_public,
            })
            .await
            .map_err(|err| match err {
                ScriptsError::NotFound => script_not_found(),
                err => AdminError::Storage(format!(
                    "failed to set the visibility of script {script_id}: {err}"
                )),
            })
    }

    async fn delete_script(&self, input: DeleteScript) -> Result<()> {
        input.validate().map_err(invalid_input)?;
        let DeleteScript { script_id } = input;

        self.scripts
            .delete(scripts::DeleteScript { script_id })
            .await
            .map_err(|err| match err {
                ScriptsError::NotFound => script_not_found(),
                err => AdminError::Storage(format!("failed to delete script {script_id}: {err}")),
            })
    }

    async fn create_script(&self, input: CreateScript) -> Result<Script> {
        input.validate().map_err(invalid_input)?;
        let CreateScript {
            actor_id,
            mut content,
        } = input;
        let settings = into_settings(&mut content);

        self.scripts
            .create(scripts::NewScript {
                user_id: actor_id,
                name: content.name,
                description: content.description,
                short_description: content.short_description,
                is_public: content.is_public,
                icon_id: content.icon_id,
                script: content.script,
                settings,
                r#type: content.script_type,
                uses_browser: content.uses_browser,
            })
            .await
            .map_err(|err| match err {
                ScriptsError::InvalidInput(message) => AdminError::InvalidInput(message),
                err => AdminError::Storage(format!("failed to create script: {err}")),
            })
    }

    async fn update_script(&self, input: UpdateScript) -> Result<Script> {
        input.validate().map_err(invalid_input)?;
        let UpdateScript {
            script_id,
            mut content,
        } = input;
        let settings = into_settings(&mut content);

        self.scripts
            .update(scripts::UpdateScript {
                id: script_id,
                name: content.name,
                description: content.description,
                short_description: content.short_description,
                is_public: content.is_public,
                icon_id: content.icon_id,
                script: content.script,
                settings,
                r#type: content.script_type,
                uses_browser: content.uses_browser,
            })
            .await
            .map_err(|err| match err {
                ScriptsError::NotFound => script_not_found(),
                ScriptsError::InvalidInput(message) => AdminError::InvalidInput(message),
                err => AdminError::Storage(format!("failed to update script {script_id}: {err}")),
            })
    }

    async fn create_icon(&self, input: CreateIcon) -> Result<Icon> {
        input.validate().map_err(invalid_input)?;
        let CreateIcon { content } = input;

        self.icons
            .create(icons::CreateIcon { content })
            .await
            .map_err(|err| match err {
                IconsError::InvalidInput(message) => AdminError::InvalidInput(message),
                err => AdminError::Storage(format!("failed to create icon: {err}")),
            })
    }

    async fn list_reports(&self, input: ListReports) -> Result<ReportsPage> {
        input.validate().map_err(invalid_input)?;
        let ListReports {
            offset,
            limit,
            script_id,
            device_type,
            outcome,
        } = input;

        self.reports
            .list(reports::ListReports {
                offset,
                limit,
                script_id,
                device_type,
                outcome,
            })
            .await
            .map_err(|err| match err {
                ReportsError::InvalidInput(message) => AdminError::InvalidInput(message),
                err => AdminError::Storage(format!("failed to list reports: {err}")),
            })
    }

    async fn get_report(&self, input: GetReport) -> Result<StoredReport> {
        input.validate().map_err(invalid_input)?;
        let GetReport { report_id } = input;

        self.reports
            .fetch(reports::FetchReport { report_id })
            .await
            .map_err(storage_err(format!("failed to fetch report {report_id}")))?
            .ok_or_else(|| AdminError::NotFound("report not found".to_string()))
    }

    async fn list_accounts(&self, input: ListAccounts) -> Result<AccountsPage> {
        input.validate().map_err(invalid_input)?;
        let ListAccounts {
            offset,
            limit,
            plan_id,
        } = input;

        self.accounts
            .list(accounts::ListAccounts {
                offset,
                limit,
                plan_id,
            })
            .await
            .map_err(storage_err("failed to list accounts"))
    }

    async fn get_account(&self, input: GetAccount) -> Result<AccountDetails> {
        input.validate().map_err(invalid_input)?;
        let GetAccount { account_id } = input;

        let account = self
            .accounts
            .fetch_by_id(accounts::FetchAccountById { account_id })
            .await
            .map_err(storage_err(format!("failed to fetch account {account_id}")))?
            .ok_or_else(account_not_found)?;
        let plan = self
            .accounts
            .fetch_plan(accounts::FetchAccountPlan { account_id })
            .await
            .map_err(storage_err(format!(
                "failed to fetch the plan of account {account_id}"
            )))?;
        // One page holds them all: an account seldom has more than a few.
        let users = self
            .users
            .list(users::ListUsers {
                offset: 0,
                limit: MAX_ACCOUNT_USERS,
                username_contains: None,
                role: None,
                plan_id: None,
                account_id: Some(account_id),
                sort: users::UserSort::CreatedAsc,
            })
            .await
            .map_err(storage_err(format!(
                "failed to list the users of account {account_id}"
            )))?
            .users;
        let sessions = self
            .sessions
            .list_by_account(sessions::ListAccountSessions { account_id })
            .await
            .map_err(storage_err(format!(
                "failed to list the sessions of account {account_id}"
            )))?;
        let enabled_scripts = self
            .scripts
            .count_enabled_for_account(scripts::CountAccountEnabledScripts { account_id })
            .await
            .map_err(storage_err(format!(
                "failed to count the enabled scripts of account {account_id}"
            )))?;

        Ok(AccountDetails {
            account,
            plan,
            users,
            enabled_scripts,
            // Admin sessions don't count toward the plan's session limit,
            // as `usage` reports it.
            open_sessions: sessions
                .iter()
                .filter(|session| !session.is_admin())
                .count() as u64,
            sessions,
        })
    }

    async fn list_sessions(&self, input: ListSessions) -> Result<SessionsPage> {
        input.validate().map_err(invalid_input)?;
        let ListSessions {
            offset,
            limit,
            device_name_contains,
        } = input;

        self.sessions
            .list(sessions::ListAllSessions {
                offset,
                limit,
                device_name_contains,
            })
            .await
            .map_err(storage_err("failed to list sessions"))
    }

    async fn set_plan(&self, input: SetPlan) -> Result<Plan> {
        input.validate().map_err(invalid_input)?;
        let SetPlan {
            id,
            max_users,
            max_scripts,
            max_sessions,
            max_size,
        } = input;

        self.plans
            .set(plans::SetPlan {
                id: id.clone(),
                max_users,
                max_scripts,
                max_sessions,
                max_size,
            })
            .await
            .map_err(storage_err(format!("failed to set plan {id}")))
    }

    async fn list_audit_events(&self, input: ListAuditEvents) -> Result<AuditEventsPage> {
        input.validate().map_err(invalid_input)?;
        let ListAuditEvents {
            offset,
            limit,
            actor_user_id,
            target_id,
            since,
            until,
        } = input;

        self.audit
            .list(audit::ListAuditEvents {
                offset,
                limit,
                actor_user_id,
                target_id,
                since,
                until,
            })
            .await
            .map_err(storage_err("failed to list audit events"))
    }

    async fn stats_history(&self, input: GetStatsHistory) -> Result<Vec<StatsSample>> {
        input.validate().map_err(invalid_input)?;
        let GetStatsHistory { since, until } = input;

        self.stats
            .list(stats::ListStatsSamples { since, until })
            .await
            .map_err(storage_err("failed to list stats samples"))
    }

    async fn record_stats_sample(&self) -> Result<bool> {
        let stats = self.stats().await?;

        self.stats
            .record(stats::RecordStatsSample { stats })
            .await
            .map_err(storage_err("failed to record a stats sample"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::accounts::{AccountsStats, FakeAccount, MockAccountsService};
    use crate::domains::audit::{FakeAuditEvent, MockAuditService};
    use crate::domains::changelog::MockService as MockChangelogService;
    use crate::domains::icons::{FakeIcon, MockIconsService};
    use crate::domains::plans::{FakePlan, MockPlansService};
    use crate::domains::reports::{DeviceType, FakeReportSummary, MockReportsService};
    use crate::domains::scripts::{FakeScript, MockScriptsService, ScriptsStats};
    use crate::domains::sessions::{FakeSession, MockSessionsService};
    use crate::domains::stats::MockStatsService;
    use crate::domains::user_deletion::MockUserDeletionService;
    use crate::domains::users::{FakeUser, MockUsersService, Role, UsersStats};
    use crate::tools::transactor::FakeTransactor;
    use mockall::predicate::*;
    use uuid::Uuid;

    /// Every dependency of [`DefaultAdminService`], as bare mocks each test
    /// sets its own expectations on.
    struct Mocks {
        users: MockUsersService,
        accounts: MockAccountsService,
        plans: MockPlansService,
        sessions: MockSessionsService,
        scripts: MockScriptsService,
        icons: MockIconsService,
        changelog: MockChangelogService,
        reports: MockReportsService,
        user_deletion: MockUserDeletionService,
        audit: MockAuditService,
        stats: MockStatsService,
    }

    impl Mocks {
        fn new() -> Self {
            Self {
                users: MockUsersService::new(),
                accounts: MockAccountsService::new(),
                plans: MockPlansService::new(),
                sessions: MockSessionsService::new(),
                scripts: MockScriptsService::new(),
                icons: MockIconsService::new(),
                changelog: MockChangelogService::new(),
                reports: MockReportsService::new(),
                user_deletion: MockUserDeletionService::new(),
                audit: MockAuditService::new(),
                stats: MockStatsService::new(),
            }
        }

        fn service(self, transactor: Arc<FakeTransactor>) -> DefaultAdminService {
            DefaultAdminService::new(
                Arc::new(self.users),
                Arc::new(self.accounts),
                Arc::new(self.plans),
                Arc::new(self.sessions),
                Arc::new(self.scripts),
                Arc::new(self.icons),
                Arc::new(self.changelog),
                Arc::new(self.reports),
                Arc::new(self.user_deletion),
                Arc::new(self.audit),
                Arc::new(self.stats),
                transactor,
            )
        }
    }

    fn expect_user(users: &mut MockUsersService, user: &User) {
        let returned = user.clone();
        users
            .expect_fetch_by_id()
            .with(eq(users::FetchUserById { user_id: user.id() }))
            .times(1)
            .return_once(move |_| Ok(Some(returned)));
    }

    #[tokio::test]
    async fn stats_gathers_every_domains_counters() {
        // Init
        let mut mocks = Mocks::new();

        // Mocks
        mocks.users.expect_stats().times(1).return_once(|| {
            Ok(UsersStats {
                user_count: 10,
                admin_count: 2,
            })
        });
        mocks.accounts.expect_stats().times(1).return_once(|| {
            Ok(AccountsStats {
                account_count: 9,
                total_size: 4096,
            })
        });
        mocks.sessions.expect_count().times(1).return_once(|| Ok(7));
        mocks.scripts.expect_stats().times(1).return_once(|| {
            Ok(ScriptsStats {
                script_count: 5,
                public_script_count: 3,
            })
        });
        mocks
            .changelog
            .expect_count()
            .times(1)
            .return_once(|| Ok(42));

        // Run
        let stats = mocks
            .service(Arc::new(FakeTransactor::new()))
            .stats()
            .await
            .unwrap();

        // Asserts
        assert_eq!(
            stats,
            Stats {
                user_count: 10,
                admin_count: 2,
                account_count: 9,
                open_session_count: 7,
                script_count: 5,
                public_script_count: 3,
                changelog_entry_count: 42,
                total_size: 4096,
            }
        );
    }

    #[tokio::test]
    async fn list_users_attaches_each_users_plan() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let free = FakeAccount::new().with_plan_id("free").build();
        let basic = FakeAccount::new().with_plan_id("basic").build();
        let alice = FakeUser::new().with_account_id(free.id()).build();
        let bob = FakeUser::new().with_account_id(basic.id()).build();

        // Mocks
        let returned = vec![alice.clone(), bob.clone()];
        mocks
            .users
            .expect_list()
            .with(eq(users::ListUsers {
                offset: 0,
                limit: 2,
                username_contains: Some("a".to_string()),
                role: None,
                plan_id: None,
                account_id: None,
                sort: users::UserSort::CreatedAsc,
            }))
            .times(1)
            .return_once(move |_| {
                Ok(users::UsersPage {
                    users: returned,
                    total: 5,
                })
            });
        let returned = vec![basic.clone(), free.clone()];
        mocks
            .accounts
            .expect_list_by_ids()
            .withf({
                let (free, basic) = (free.id(), basic.id());
                move |input| {
                    input.account_ids.len() == 2
                        && input.account_ids.contains(&free)
                        && input.account_ids.contains(&basic)
                }
            })
            .times(1)
            .return_once(move |_| Ok(returned));

        // Run
        let page = mocks
            .service(Arc::new(FakeTransactor::new()))
            .list_users(ListUsers {
                username_contains: Some("a".to_string()),
                ..ListUsers::all(0, 2)
            })
            .await
            .unwrap();

        // Asserts
        assert_eq!(
            page,
            UsersPage {
                users: vec![
                    UserSummary {
                        user: alice,
                        plan_id: "free".to_string(),
                    },
                    UserSummary {
                        user: bob,
                        plan_id: "basic".to_string(),
                    },
                ],
                total: 5,
            }
        );
    }

    #[tokio::test]
    async fn list_users_rejects_a_page_bigger_than_the_limit() {
        // No expectations: nothing must be listed.
        let err = Mocks::new()
            .service(Arc::new(FakeTransactor::new()))
            .list_users(ListUsers {
                username_contains: None,
                ..ListUsers::all(0, 101)
            })
            .await
            .unwrap_err();

        assert!(matches!(err, AdminError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn list_users_rejects_an_empty_page() {
        let err = Mocks::new()
            .service(Arc::new(FakeTransactor::new()))
            .list_users(ListUsers {
                username_contains: None,
                ..ListUsers::all(0, 0)
            })
            .await
            .unwrap_err();

        assert!(matches!(err, AdminError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn list_users_rejects_an_overlong_username_filter() {
        let err = Mocks::new()
            .service(Arc::new(FakeTransactor::new()))
            .list_users(ListUsers {
                username_contains: Some("a".repeat(33)),
                ..ListUsers::all(0, 10)
            })
            .await
            .unwrap_err();

        assert!(matches!(err, AdminError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn get_user_returns_its_account_plan_and_sessions() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let account = FakeAccount::new().build();
        let user = FakeUser::new().with_account_id(account.id()).build();
        let plan = FakePlan::new().build();
        let sessions = vec![FakeSession::new().with_user_id(user.id()).build()];

        // Mocks
        expect_user(&mut mocks.users, &user);
        let returned = account.clone();
        mocks
            .accounts
            .expect_fetch_by_id()
            .with(eq(accounts::FetchAccountById {
                account_id: account.id(),
            }))
            .times(1)
            .return_once(move |_| Ok(Some(returned)));
        let returned = plan.clone();
        mocks
            .accounts
            .expect_fetch_plan()
            .with(eq(accounts::FetchAccountPlan {
                account_id: account.id(),
            }))
            .times(1)
            .return_once(move |_| Ok(returned));
        let returned = sessions.clone();
        mocks
            .sessions
            .expect_list_by_user()
            .with(eq(sessions::ListUserSessions { user_id: user.id() }))
            .times(1)
            .return_once(move |_| Ok(returned));

        // Run
        let details = mocks
            .service(Arc::new(FakeTransactor::new()))
            .get_user(GetUser { user_id: user.id() })
            .await
            .unwrap();

        // Asserts
        assert_eq!(
            details,
            UserDetails {
                user,
                account,
                plan,
                sessions,
            }
        );
    }

    #[tokio::test]
    async fn get_user_fails_with_not_found_for_an_unknown_user() {
        // Init
        let mut mocks = Mocks::new();

        // Mocks
        mocks
            .users
            .expect_fetch_by_id()
            .times(1)
            .return_once(|_| Ok(None));

        // Run
        let err = mocks
            .service(Arc::new(FakeTransactor::new()))
            .get_user(GetUser {
                user_id: Uuid::now_v7(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AdminError::NotFound(_)));
    }

    fn set_role(user: &User, role: Role) -> SetUserRole {
        SetUserRole {
            actor_id: Uuid::now_v7(),
            user_id: user.id(),
            role,
        }
    }

    #[tokio::test]
    async fn promotes_an_account_holder_to_admin() {
        // Init
        let mut mocks = Mocks::new();
        let user = FakeUser::new().with_role(Role::AccountHolder).build();
        let transactor = Arc::new(FakeTransactor::new());

        // Mocks: no admin session to close.
        expect_user(&mut mocks.users, &user);
        mocks
            .users
            .expect_set_role()
            .with(eq(users::SetRole {
                user_id: user.id(),
                role: Role::Admin,
            }))
            .times(1)
            .return_once(|_| Ok(()));

        // Run
        mocks
            .service(transactor.clone())
            .set_user_role(set_role(&user, Role::Admin))
            .await
            .unwrap();

        // Asserts
        assert_eq!(transactor.commits(), 1);
    }

    #[tokio::test]
    async fn demoting_an_admin_makes_it_an_account_holder_and_closes_its_admin_sessions() {
        // Init
        let mut mocks = Mocks::new();
        let user = FakeUser::new().with_role(Role::Admin).build();
        let user_id = user.id();
        let transactor = Arc::new(FakeTransactor::new());

        // Mocks
        expect_user(&mut mocks.users, &user);
        mocks
            .users
            .expect_set_role()
            .with(eq(users::SetRole {
                user_id,
                role: Role::AccountHolder,
            }))
            .times(1)
            .return_once(|_| Ok(()));
        mocks
            .sessions
            .expect_revoke_admin_sessions_for_user()
            .with(eq(sessions::RevokeAdminSessions { user_id }))
            .times(1)
            .return_once(|_| Ok(1));

        // Run
        mocks
            .service(transactor.clone())
            .set_user_role(set_role(&user, Role::AccountHolder))
            .await
            .unwrap();

        // Asserts: both happened in one unit of work.
        assert_eq!(transactor.commits(), 1);
    }

    #[tokio::test]
    async fn setting_the_role_a_user_already_has_changes_nothing() {
        for role in [Role::Admin, Role::AccountHolder] {
            // Init
            let mut mocks = Mocks::new();
            let user = FakeUser::new().with_role(role).build();

            // Mocks: no `expect_set_role()`, no session closed.
            expect_user(&mut mocks.users, &user);

            // Run
            mocks
                .service(Arc::new(FakeTransactor::new()))
                .set_user_role(set_role(&user, role))
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn no_one_is_made_an_account_user_by_a_role_change() {
        // No expectations: nothing is even fetched.
        let user = FakeUser::new().build();

        let err = Mocks::new()
            .service(Arc::new(FakeTransactor::new()))
            .set_user_role(set_role(&user, Role::AccountUser))
            .await
            .unwrap_err();

        assert!(matches!(err, AdminError::InvalidInput(_)), "{err:?}");
    }

    #[tokio::test]
    async fn an_account_users_role_cant_change() {
        for role in [Role::Admin, Role::AccountHolder] {
            // Init
            let mut mocks = Mocks::new();
            let user = FakeUser::new().with_role(Role::AccountUser).build();
            let transactor = Arc::new(FakeTransactor::new());

            // Mocks: no `expect_set_role()`, nothing must change.
            expect_user(&mut mocks.users, &user);

            // Run
            let err = mocks
                .service(transactor.clone())
                .set_user_role(set_role(&user, role))
                .await
                .unwrap_err();

            // Asserts
            assert!(matches!(err, AdminError::FailedPrecondition(_)), "{err:?}");
            assert_eq!(transactor.rollbacks(), 1);
        }
    }

    #[tokio::test]
    async fn a_demotion_is_rolled_back_if_its_admin_sessions_cant_be_closed() {
        // Init
        let mut mocks = Mocks::new();
        let user = FakeUser::new().with_role(Role::Admin).build();
        let transactor = Arc::new(FakeTransactor::new());

        // Mocks
        expect_user(&mut mocks.users, &user);
        mocks
            .users
            .expect_set_role()
            .times(1)
            .return_once(|_| Ok(()));
        mocks
            .sessions
            .expect_revoke_admin_sessions_for_user()
            .times(1)
            .return_once(|_| Err(SessionsError::Storage("boom".to_string())));

        // Run
        let err = mocks
            .service(transactor.clone())
            .set_user_role(set_role(&user, Role::AccountHolder))
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AdminError::Storage(_)));
        assert_eq!(transactor.commits(), 0);
        assert_eq!(transactor.rollbacks(), 1);
    }

    #[tokio::test]
    async fn an_admin_cant_change_its_own_role() {
        // No `expect_set_role()`: nothing must change.
        let actor_id = Uuid::now_v7();

        let err = Mocks::new()
            .service(Arc::new(FakeTransactor::new()))
            .set_user_role(SetUserRole {
                actor_id,
                user_id: actor_id,
                role: Role::AccountHolder,
            })
            .await
            .unwrap_err();

        assert!(matches!(err, AdminError::FailedPrecondition(_)));
    }

    #[tokio::test]
    async fn the_role_of_a_user_marked_deleted_cant_change() {
        // Init
        let mut mocks = Mocks::new();
        let user = FakeUser::new()
            .with_deleted_at(std::time::UNIX_EPOCH)
            .build();
        let transactor = Arc::new(FakeTransactor::new());

        // Mocks: no `expect_set_role()`, nothing must change.
        expect_user(&mut mocks.users, &user);

        // Run
        let err = mocks
            .service(transactor.clone())
            .set_user_role(set_role(&user, Role::Admin))
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AdminError::FailedPrecondition(_)));
        assert_eq!(transactor.rollbacks(), 1);
    }

    #[tokio::test]
    async fn setting_the_role_of_an_unknown_user_fails_with_not_found() {
        // Init
        let mut mocks = Mocks::new();

        // Mocks: no `expect_set_role()`, the user isn't there.
        mocks
            .users
            .expect_fetch_by_id()
            .times(1)
            .return_once(|_| Ok(None));

        // Run
        let err = mocks
            .service(Arc::new(FakeTransactor::new()))
            .set_user_role(SetUserRole {
                actor_id: Uuid::now_v7(),
                user_id: Uuid::now_v7(),
                role: Role::Admin,
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AdminError::NotFound(_)));
    }

    /// Expects `account_id`'s users to be counted (a one-user page with
    /// the total), answering `total`.
    fn expect_account_user_count(users: &mut MockUsersService, account_id: Uuid, total: u64) {
        users
            .expect_list()
            .with(eq(users::ListUsers {
                offset: 0,
                limit: 1,
                username_contains: None,
                role: None,
                plan_id: None,
                account_id: Some(account_id),
                sort: users::UserSort::CreatedAsc,
            }))
            .times(1)
            .return_once(move |_| {
                Ok(users::UsersPage {
                    users: Vec::new(),
                    total,
                })
            });
    }

    fn expect_moved(users: &mut MockUsersService, user: &User, account_id: Option<Uuid>, to: Uuid) {
        users
            .expect_move_to_account()
            .with(eq(users::MoveToAccount {
                user_id: user.id(),
                account_id,
            }))
            .times(1)
            .return_once(move |_| Ok(to));
    }

    fn move_input(user: &User, account_id: Option<Uuid>) -> MoveUserToAccount {
        MoveUserToAccount {
            user_id: user.id(),
            account_id,
        }
    }

    #[tokio::test]
    async fn moves_an_account_user_into_another_account_keeping_its_previous_one() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let user = FakeUser::new().with_role(Role::AccountUser).build();
        let account = FakeAccount::new().build();

        // Mocks: its previous account, still held, is neither counted nor
        // deleted.
        expect_user(&mut mocks.users, &user);
        expect_account(&mut mocks.accounts, &account);
        expect_moved(&mut mocks.users, &user, Some(account.id()), account.id());

        // Run
        let moved_to = mocks
            .service(transactor.clone())
            .move_user_to_account(move_input(&user, Some(account.id())))
            .await
            .unwrap();

        // Asserts
        assert_eq!(moved_to, account.id());
        assert_eq!((transactor.commits(), transactor.rollbacks()), (1, 0));
    }

    #[tokio::test]
    async fn moving_an_account_user_out_gives_it_a_new_account_of_its_own() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let user = FakeUser::new().with_role(Role::AccountUser).build();
        let new_account_id = Uuid::now_v7();

        // Mocks: no account to fetch, `users` creates it.
        expect_user(&mut mocks.users, &user);
        expect_moved(&mut mocks.users, &user, None, new_account_id);

        // Run
        let moved_to = mocks
            .service(transactor.clone())
            .move_user_to_account(move_input(&user, None))
            .await
            .unwrap();

        // Asserts
        assert_eq!(moved_to, new_account_id);
        assert_eq!(transactor.commits(), 1);
    }

    #[tokio::test]
    async fn moving_the_sole_user_of_an_account_deletes_the_account_it_leaves_empty() {
        for to in [Some(Uuid::now_v7()), None] {
            // Init
            let mut mocks = Mocks::new();
            let transactor = Arc::new(FakeTransactor::new());

            // Variables
            let holder = FakeUser::new().with_role(Role::AccountHolder).build();
            let account = FakeAccount::new().with_id(to.unwrap_or_default()).build();
            let moved_to = to.unwrap_or_else(Uuid::now_v7);

            // Mocks
            expect_user(&mut mocks.users, &holder);
            if to.is_some() {
                expect_account(&mut mocks.accounts, &account);
            }
            expect_account_user_count(&mut mocks.users, holder.account_id(), 1);
            expect_moved(&mut mocks.users, &holder, to, moved_to);
            mocks
                .accounts
                .expect_delete()
                .with(eq(accounts::DeleteAccount {
                    account_id: holder.account_id(),
                }))
                .times(1)
                .return_once(|_| Ok(()));

            // Run
            let moved = mocks
                .service(transactor.clone())
                .move_user_to_account(move_input(&holder, to))
                .await
                .unwrap();

            // Asserts: all in one unit of work.
            assert_eq!(moved, moved_to);
            assert_eq!((transactor.commits(), transactor.rollbacks()), (1, 0));
        }
    }

    #[tokio::test]
    async fn a_holder_whose_account_still_has_other_users_isnt_moved() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let holder = FakeUser::new().with_role(Role::AccountHolder).build();

        // Mocks: nothing is moved.
        expect_user(&mut mocks.users, &holder);
        expect_account_user_count(&mut mocks.users, holder.account_id(), 2);

        // Run
        let err = mocks
            .service(transactor.clone())
            .move_user_to_account(move_input(&holder, None))
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AdminError::FailedPrecondition(_)), "{err:?}");
        assert_eq!(transactor.rollbacks(), 1);
    }

    #[tokio::test]
    async fn an_admin_isnt_moved() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let admin = FakeUser::new().with_role(Role::Admin).build();

        // Mocks: nothing is moved.
        expect_user(&mut mocks.users, &admin);

        // Run
        let err = mocks
            .service(Arc::new(FakeTransactor::new()))
            .move_user_to_account(move_input(&admin, None))
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AdminError::FailedPrecondition(_)), "{err:?}");
    }

    #[tokio::test]
    async fn a_user_isnt_moved_into_the_account_it_belongs_to_already() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let account = FakeAccount::new().build();
        let user = FakeUser::new()
            .with_role(Role::AccountUser)
            .with_account_id(account.id())
            .build();

        // Mocks: nothing is moved.
        expect_user(&mut mocks.users, &user);
        expect_account(&mut mocks.accounts, &account);

        // Run
        let err = mocks
            .service(Arc::new(FakeTransactor::new()))
            .move_user_to_account(move_input(&user, Some(account.id())))
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AdminError::FailedPrecondition(_)), "{err:?}");
    }

    #[tokio::test]
    async fn moving_an_unknown_user_or_into_an_unknown_account_fails_with_not_found() {
        // An unknown user: nothing else is looked up.
        let mut mocks = Mocks::new();
        mocks
            .users
            .expect_fetch_by_id()
            .times(1)
            .return_once(|_| Ok(None));
        let err = mocks
            .service(Arc::new(FakeTransactor::new()))
            .move_user_to_account(MoveUserToAccount {
                user_id: Uuid::now_v7(),
                account_id: Some(Uuid::now_v7()),
            })
            .await
            .unwrap_err();
        assert!(matches!(&err, AdminError::NotFound(message) if message == "user not found"));

        // An unknown account: nothing is moved.
        let mut mocks = Mocks::new();
        let user = FakeUser::new().with_role(Role::AccountUser).build();
        expect_user(&mut mocks.users, &user);
        mocks
            .accounts
            .expect_fetch_by_id()
            .times(1)
            .return_once(|_| Ok(None));
        let err = mocks
            .service(Arc::new(FakeTransactor::new()))
            .move_user_to_account(move_input(&user, Some(Uuid::now_v7())))
            .await
            .unwrap_err();
        assert!(matches!(&err, AdminError::NotFound(message) if message == "account not found"));
    }

    #[tokio::test]
    async fn a_move_is_rolled_back_if_the_account_left_empty_cant_be_deleted() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let holder = FakeUser::new().with_role(Role::AccountHolder).build();

        // Mocks
        expect_user(&mut mocks.users, &holder);
        expect_account_user_count(&mut mocks.users, holder.account_id(), 1);
        expect_moved(&mut mocks.users, &holder, None, Uuid::now_v7());
        mocks
            .accounts
            .expect_delete()
            .times(1)
            .return_once(|_| Err(AccountsError::Storage("boom".to_string())));

        // Run
        let err = mocks
            .service(transactor.clone())
            .move_user_to_account(move_input(&holder, None))
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AdminError::Storage(_)), "{err:?}");
        assert_eq!((transactor.commits(), transactor.rollbacks()), (0, 1));
    }

    #[tokio::test]
    async fn deleting_a_user_deletes_it_through_user_deletion() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let user_id = Uuid::now_v7();

        // Mocks: nothing about its account, which `user_deletion` keeps.
        mocks
            .user_deletion
            .expect_delete_user()
            .with(eq(user_deletion::DeleteUserData { user_id }))
            .times(1)
            .return_once(|_| Ok(()));

        // Run
        mocks
            .service(Arc::new(FakeTransactor::new()))
            .delete_user(DeleteUser {
                actor_id: Uuid::now_v7(),
                user_id,
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn deleting_an_unknown_user_fails_with_not_found() {
        // Init
        let mut mocks = Mocks::new();

        // Mocks
        mocks
            .user_deletion
            .expect_delete_user()
            .times(1)
            .return_once(|_| Err(UserDeletionError::NotFound));

        // Run
        let err = mocks
            .service(Arc::new(FakeTransactor::new()))
            .delete_user(DeleteUser {
                actor_id: Uuid::now_v7(),
                user_id: Uuid::now_v7(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AdminError::NotFound(_)));
    }

    #[tokio::test]
    async fn an_admin_cant_delete_itself() {
        // No expectations: nothing must be deleted.
        let transactor = Arc::new(FakeTransactor::new());
        let actor_id = Uuid::now_v7();

        let err = Mocks::new()
            .service(transactor.clone())
            .delete_user(DeleteUser {
                actor_id,
                user_id: actor_id,
            })
            .await
            .unwrap_err();

        assert!(matches!(err, AdminError::FailedPrecondition(_)));
        assert_eq!(transactor.commits() + transactor.rollbacks(), 0);
    }

    fn expect_account(accounts: &mut MockAccountsService, account: &accounts::Account) {
        let returned = account.clone();
        accounts
            .expect_fetch_by_id()
            .with(eq(accounts::FetchAccountById {
                account_id: account.id(),
            }))
            .times(1)
            .return_once(move |_| Ok(Some(returned)));
    }

    fn expect_user_deleted(
        user_deletion: &mut MockUserDeletionService,
        user: &User,
        outcome: user_deletion::Result<()>,
    ) {
        user_deletion
            .expect_delete_user()
            .with(eq(user_deletion::DeleteUserData { user_id: user.id() }))
            .times(1)
            .return_once(move |_| outcome);
    }

    /// Expects each user id in `fetched` to be fetched once, in order (the
    /// calling admin, then the account's holder), answered with the user
    /// paired with it (`None` if unknown).
    fn expect_users(users: &mut MockUsersService, fetched: Vec<(Uuid, Option<User>)>) {
        let mut sequence = mockall::Sequence::new();
        for (user_id, user) in fetched {
            users
                .expect_fetch_by_id()
                .with(eq(users::FetchUserById { user_id }))
                .times(1)
                .in_sequence(&mut sequence)
                .return_once(move |_| Ok(user));
        }
    }

    #[tokio::test]
    async fn deleting_an_account_deletes_its_holder_in_one_unit_of_work() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let actor = FakeUser::new().with_role(Role::Admin).build();
        let holder = FakeUser::new().build();
        let account = FakeAccount::new()
            .with_id(holder.account_id())
            .with_principal_user_id(holder.id())
            .build();

        // Mocks: `user_deletion` deletes the account with its holder (and
        // moves its account users out), nothing else does.
        expect_account(&mut mocks.accounts, &account);
        expect_users(
            &mut mocks.users,
            vec![
                (actor.id(), Some(actor.clone())),
                (holder.id(), Some(holder.clone())),
            ],
        );
        expect_user_deleted(&mut mocks.user_deletion, &holder, Ok(()));

        // Run
        mocks
            .service(transactor.clone())
            .delete_account(DeleteAccount {
                actor_id: actor.id(),
                account_id: account.id(),
            })
            .await
            .unwrap();

        // Asserts
        assert_eq!(transactor.commits(), 1);
        assert_eq!(transactor.rollbacks(), 0);
    }

    #[tokio::test]
    async fn deleting_an_account_without_its_holder_deletes_the_account_alone() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables: its principal is gone, or in another account.
        let actor = FakeUser::new().with_role(Role::Admin).build();
        let elsewhere = FakeUser::new().build();
        let account = FakeAccount::new()
            .with_principal_user_id(elsewhere.id())
            .build();

        // Mocks: no user is deleted.
        expect_account(&mut mocks.accounts, &account);
        expect_users(
            &mut mocks.users,
            vec![
                (actor.id(), Some(actor.clone())),
                (elsewhere.id(), Some(elsewhere)),
            ],
        );
        mocks
            .accounts
            .expect_delete()
            .with(eq(accounts::DeleteAccount {
                account_id: account.id(),
            }))
            .times(1)
            .return_once(|_| Ok(()));

        // Run
        mocks
            .service(transactor.clone())
            .delete_account(DeleteAccount {
                actor_id: actor.id(),
                account_id: account.id(),
            })
            .await
            .unwrap();

        // Asserts
        assert_eq!(transactor.commits(), 1);
    }

    #[tokio::test]
    async fn deleting_an_unknown_account_fails_with_not_found() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Mocks: nothing is fetched nor deleted.
        mocks
            .accounts
            .expect_fetch_by_id()
            .times(1)
            .return_once(|_| Ok(None));

        // Run
        let err = mocks
            .service(transactor.clone())
            .delete_account(DeleteAccount {
                actor_id: Uuid::now_v7(),
                account_id: Uuid::now_v7(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AdminError::NotFound(_)), "{err:?}");
        assert_eq!(transactor.rollbacks(), 1);
    }

    #[tokio::test]
    async fn an_admin_cant_delete_its_own_account() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let admin = FakeUser::new().with_role(Role::Admin).build();
        let account = FakeAccount::new()
            .with_id(admin.account_id())
            .with_principal_user_id(admin.id())
            .build();

        // Mocks: no user nor the account is deleted.
        expect_account(&mut mocks.accounts, &account);
        expect_users(&mut mocks.users, vec![(admin.id(), Some(admin.clone()))]);

        // Run
        let err = mocks
            .service(transactor.clone())
            .delete_account(DeleteAccount {
                actor_id: admin.id(),
                account_id: account.id(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AdminError::FailedPrecondition(_)), "{err:?}");
        assert_eq!(transactor.commits(), 0);
        assert_eq!(transactor.rollbacks(), 1);
    }

    #[tokio::test]
    async fn deleting_an_account_rolls_everything_back_if_its_holder_fails_to_delete() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let actor = FakeUser::new().with_role(Role::Admin).build();
        let holder = FakeUser::new().build();
        let account = FakeAccount::new()
            .with_id(holder.account_id())
            .with_principal_user_id(holder.id())
            .build();

        // Mocks
        expect_account(&mut mocks.accounts, &account);
        expect_users(
            &mut mocks.users,
            vec![
                (actor.id(), Some(actor.clone())),
                (holder.id(), Some(holder.clone())),
            ],
        );
        expect_user_deleted(
            &mut mocks.user_deletion,
            &holder,
            Err(UserDeletionError::Storage("boom".to_string())),
        );

        // Run
        let err = mocks
            .service(transactor.clone())
            .delete_account(DeleteAccount {
                actor_id: actor.id(),
                account_id: account.id(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AdminError::Storage(_)), "{err:?}");
        assert_eq!(transactor.commits(), 0);
        assert_eq!(transactor.rollbacks(), 1);
    }

    #[tokio::test]
    async fn lists_every_plan() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let plans = vec![FakePlan::new().build(), FakePlan::new().build()];

        // Mocks
        let returned = plans.clone();
        mocks
            .plans
            .expect_list()
            .times(1)
            .return_once(move || Ok(returned));

        // Run
        let listed = mocks
            .service(Arc::new(FakeTransactor::new()))
            .list_plans()
            .await
            .unwrap();

        // Asserts
        assert_eq!(listed, plans);
    }

    #[tokio::test]
    async fn sets_an_accounts_plan() {
        // Init
        let mut mocks = Mocks::new();
        let account_id = Uuid::now_v7();

        // Mocks
        mocks
            .accounts
            .expect_set_plan()
            .with(eq(accounts::SetAccountPlan {
                account_id,
                plan_id: "basic".to_string(),
            }))
            .times(1)
            .return_once(|_| Ok(()));

        // Run
        mocks
            .service(Arc::new(FakeTransactor::new()))
            .set_account_plan(SetAccountPlan {
                account_id,
                plan_id: "basic".to_string(),
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn setting_an_unknown_plan_fails_with_not_found() {
        // Init
        let mut mocks = Mocks::new();

        // Mocks
        mocks
            .accounts
            .expect_set_plan()
            .times(1)
            .return_once(|_| Err(AccountsError::PlanNotFound));

        // Run
        let err = mocks
            .service(Arc::new(FakeTransactor::new()))
            .set_account_plan(SetAccountPlan {
                account_id: Uuid::now_v7(),
                plan_id: "gold".to_string(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AdminError::NotFound(_)));
    }

    #[tokio::test]
    async fn setting_an_empty_plan_id_fails_validation() {
        let err = Mocks::new()
            .service(Arc::new(FakeTransactor::new()))
            .set_account_plan(SetAccountPlan {
                account_id: Uuid::now_v7(),
                plan_id: String::new(),
            })
            .await
            .unwrap_err();

        assert!(matches!(err, AdminError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn revoking_an_unknown_session_fails_with_not_found() {
        // Init
        let mut mocks = Mocks::new();
        let session_id = Uuid::now_v7();

        // Mocks
        mocks
            .sessions
            .expect_revoke_by_id()
            .with(eq(sessions::RevokeSessionById { session_id }))
            .times(1)
            .return_once(|_| Err(SessionsError::NotFound));

        // Run
        let err = mocks
            .service(Arc::new(FakeTransactor::new()))
            .revoke_session(RevokeSession { session_id })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AdminError::NotFound(_)));
    }

    #[tokio::test]
    async fn revokes_every_session_of_a_user() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let user = FakeUser::new().build();

        // Mocks
        expect_user(&mut mocks.users, &user);
        mocks
            .sessions
            .expect_revoke_all_for_user()
            .with(eq(sessions::RevokeUserSessions { user_id: user.id() }))
            .times(1)
            .return_once(|_| Ok(3));

        // Run
        let revoked = mocks
            .service(Arc::new(FakeTransactor::new()))
            .revoke_user_sessions(RevokeUserSessions { user_id: user.id() })
            .await
            .unwrap();

        // Asserts
        assert_eq!(revoked, 3);
    }

    #[tokio::test]
    async fn revoking_the_sessions_of_an_unknown_user_fails_with_not_found() {
        // Init
        let mut mocks = Mocks::new();

        // Mocks
        mocks
            .users
            .expect_fetch_by_id()
            .times(1)
            .return_once(|_| Ok(None));
        // No `expect_revoke_all_for_user()`: nothing must be revoked.

        // Run
        let err = mocks
            .service(Arc::new(FakeTransactor::new()))
            .revoke_user_sessions(RevokeUserSessions {
                user_id: Uuid::now_v7(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AdminError::NotFound(_)));
    }

    #[tokio::test]
    async fn lists_a_page_of_scripts() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let scripts = vec![FakeScript::new().build()];

        // Mocks
        let returned = scripts.clone();
        mocks
            .scripts
            .expect_list_all()
            .with(eq(scripts::ListScripts {
                is_public: Some(false),
                name_contains: Some("ameli".to_string()),
                ..scripts::ListScripts::all(50, 25)
            }))
            .times(1)
            .return_once(move |_| {
                Ok(ScriptsPage {
                    scripts: returned,
                    total: 51,
                })
            });

        // Run
        let page = mocks
            .service(Arc::new(FakeTransactor::new()))
            .list_scripts(ListScripts {
                is_public: Some(false),
                name_contains: Some("ameli".to_string()),
                ..ListScripts::all(50, 25)
            })
            .await
            .unwrap();

        // Asserts
        assert_eq!(page, ScriptsPage { scripts, total: 51 });
    }

    #[tokio::test]
    async fn gets_any_script_with_its_source() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let script = FakeScript::new().with_is_public(false).build();
        let script_id = script.id();

        // Mocks
        let returned = script.clone();
        mocks
            .scripts
            .expect_fetch_by_id()
            .with(eq(script_id))
            .times(1)
            .return_once(move |_| Ok(Some(returned)));
        mocks
            .scripts
            .expect_count_enabled_by()
            .with(eq(scripts::CountScriptEnabledBy { script_id }))
            .times(1)
            .return_once(|_| Ok(7));

        // Run
        let fetched = mocks
            .service(Arc::new(FakeTransactor::new()))
            .get_script(GetScript { script_id })
            .await
            .unwrap();

        // Asserts
        assert_eq!(
            fetched,
            ScriptDetails {
                script,
                enabled_by_count: 7,
            }
        );
    }

    #[tokio::test]
    async fn get_script_fails_with_not_found_for_an_unknown_script() {
        // Init
        let mut mocks = Mocks::new();

        // Mocks
        mocks
            .scripts
            .expect_fetch_by_id()
            .times(1)
            .return_once(|_| Ok(None));

        // Run
        let err = mocks
            .service(Arc::new(FakeTransactor::new()))
            .get_script(GetScript {
                script_id: Uuid::now_v7(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AdminError::NotFound(_)), "{err:?}");
    }

    #[tokio::test]
    async fn list_scripts_rejects_an_offset_storage_cant_bind() {
        let err = Mocks::new()
            .service(Arc::new(FakeTransactor::new()))
            .list_scripts(ListScripts::all(u64::MAX, 10))
            .await
            .unwrap_err();

        assert!(matches!(err, AdminError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn sets_a_scripts_visibility() {
        // Init
        let mut mocks = Mocks::new();
        let script_id = Uuid::now_v7();

        // Mocks
        mocks
            .scripts
            .expect_set_public()
            .with(eq(scripts::SetScriptVisibility {
                script_id,
                is_public: false,
            }))
            .times(1)
            .return_once(|_| Ok(()));

        // Run
        mocks
            .service(Arc::new(FakeTransactor::new()))
            .set_script_visibility(SetScriptVisibility {
                script_id,
                is_public: false,
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn deleting_an_unknown_script_fails_with_not_found() {
        // Init
        let mut mocks = Mocks::new();
        let script_id = Uuid::now_v7();

        // Mocks
        mocks
            .scripts
            .expect_delete()
            .with(eq(scripts::DeleteScript { script_id }))
            .times(1)
            .return_once(|_| Err(ScriptsError::NotFound));

        // Run
        let err = mocks
            .service(Arc::new(FakeTransactor::new()))
            .delete_script(DeleteScript { script_id })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AdminError::NotFound(_)));
    }

    fn content() -> ScriptContent {
        ScriptContent {
            name: "Ameli".to_string(),
            description: "Fetches your statements".to_string(),
            short_description: "Statements".to_string(),
            is_public: true,
            icon_id: Some(Uuid::now_v7()),
            script: "return { run = function(parameters) end }".to_string(),
            allowed_domains: vec!["ameli.fr".to_string()],
            parameters: HashMap::from([(
                "username".to_string(),
                scripts::ScriptParameter {
                    label: "Identifiant".to_string(),
                    placeholder: String::new(),
                    parameter_type: scripts::ScriptParameterType::String,
                    required: true,
                    secret: false,
                    choices: Vec::new(),
                },
            )]),
            script_type: "scraper".to_string(),
            uses_browser: true,
        }
    }

    #[tokio::test]
    async fn creates_a_script_owned_by_the_calling_admin() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let actor_id = Uuid::now_v7();
        let content = content();
        let created = FakeScript::new().with_user_id(actor_id).build();

        // Mocks
        let expected = scripts::NewScript {
            user_id: actor_id,
            name: content.name.clone(),
            description: content.description.clone(),
            short_description: content.short_description.clone(),
            is_public: true,
            icon_id: content.icon_id,
            script: content.script.clone(),
            settings: ScriptSettings {
                parameters: content.parameters.clone(),
                allowed_domains: content.allowed_domains.clone(),
            },
            r#type: "scraper".to_string(),
            uses_browser: true,
        };
        let returned = created.clone();
        mocks
            .scripts
            .expect_create()
            .with(eq(expected))
            .times(1)
            .return_once(move |_| Ok(returned));

        // Run
        let script = mocks
            .service(Arc::new(FakeTransactor::new()))
            .create_script(CreateScript { actor_id, content })
            .await
            .unwrap();

        // Asserts
        assert_eq!(script, created);
    }

    #[tokio::test]
    async fn create_script_rejects_out_of_bounds_content_before_storing_anything() {
        let cases: [fn(&mut ScriptContent); 15] = [
            |c| c.name = String::new(),
            |c| c.name = "a".repeat(129),
            |c| c.short_description = "a".repeat(257),
            |c| c.script = String::new(),
            |c| c.script = "a".repeat(1024 * 1024 + 1),
            |c| c.allowed_domains = vec![String::new()],
            |c| c.allowed_domains = vec!["a.fr".to_string(); 65],
            |c| {
                c.parameters
                    .get_mut("username")
                    .expect("content() has a username parameter")
                    .label = String::new()
            },
            |c| choices(c, &["email", "sms"]).parameter_type = scripts::ScriptParameterType::Number,
            |c| {
                choices(c, &[]).choices = (0..33)
                    .map(|i| choice(&format!("value-{i}"), "Label"))
                    .collect()
            },
            |c| choices(c, &["email"]).choices.push(choice("", "Vide")),
            |c| {
                choices(c, &["email"])
                    .choices
                    .push(choice(&"a".repeat(129), "Long"))
            },
            |c| choices(c, &["email"]).choices.push(choice("sms", "")),
            |c| {
                choices(c, &["email"])
                    .choices
                    .push(choice("sms", &"a".repeat(129)))
            },
            |c| {
                choices(c, &["email", "sms", "email"]);
            },
        ];

        for change in cases {
            let mut content = content();
            change(&mut content);

            // No `expect_create()`: nothing must be stored.
            let err = Mocks::new()
                .service(Arc::new(FakeTransactor::new()))
                .create_script(CreateScript {
                    actor_id: Uuid::now_v7(),
                    content,
                })
                .await
                .unwrap_err();

            assert!(matches!(err, AdminError::InvalidInput(_)), "{err:?}");
        }
    }

    fn choice(value: &str, label: &str) -> scripts::ScriptParameterChoice {
        scripts::ScriptParameterChoice {
            value: value.to_string(),
            label: label.to_string(),
        }
    }

    /// Gives [`content`]'s username parameter one choice per value (its
    /// label the value uppercased), returning the parameter for further
    /// changes.
    fn choices<'a>(
        content: &'a mut ScriptContent,
        values: &[&str],
    ) -> &'a mut scripts::ScriptParameter {
        let parameter = content
            .parameters
            .get_mut("username")
            .expect("content() has a username parameter");
        parameter.choices = values
            .iter()
            .map(|value| choice(value, &value.to_uppercase()))
            .collect();
        parameter
    }

    #[tokio::test]
    async fn creates_a_script_whose_string_parameter_has_choices() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let mut content = content();
        choices(&mut content, &["email", "sms"]).choices[1].label = "a".repeat(128);
        let parameters = content.parameters.clone();

        // Mocks
        mocks
            .scripts
            .expect_create()
            .withf(move |new| new.settings.parameters == parameters)
            .times(1)
            .return_once(|_| Ok(FakeScript::new().build()));

        // Run
        mocks
            .service(Arc::new(FakeTransactor::new()))
            .create_script(CreateScript {
                actor_id: Uuid::now_v7(),
                content,
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn create_script_reports_an_unknown_icon_as_invalid_input() {
        // Init
        let mut mocks = Mocks::new();

        // Mocks
        mocks
            .scripts
            .expect_create()
            .times(1)
            .return_once(|_| Err(ScriptsError::InvalidInput("unknown icon".to_string())));

        // Run
        let err = mocks
            .service(Arc::new(FakeTransactor::new()))
            .create_script(CreateScript {
                actor_id: Uuid::now_v7(),
                content: content(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AdminError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn updates_any_script() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let script_id = Uuid::now_v7();
        let content = content();
        let updated = FakeScript::new().with_id(script_id).build();

        // Mocks
        let expected = scripts::UpdateScript {
            id: script_id,
            name: content.name.clone(),
            description: content.description.clone(),
            short_description: content.short_description.clone(),
            is_public: true,
            icon_id: content.icon_id,
            script: content.script.clone(),
            settings: ScriptSettings {
                parameters: content.parameters.clone(),
                allowed_domains: content.allowed_domains.clone(),
            },
            r#type: "scraper".to_string(),
            uses_browser: true,
        };
        let returned = updated.clone();
        mocks
            .scripts
            .expect_update()
            .with(eq(expected))
            .times(1)
            .return_once(move |_| Ok(returned));

        // Run
        let script = mocks
            .service(Arc::new(FakeTransactor::new()))
            .update_script(UpdateScript { script_id, content })
            .await
            .unwrap();

        // Asserts
        assert_eq!(script, updated);
    }

    #[tokio::test]
    async fn updating_an_unknown_script_fails_with_not_found() {
        // Init
        let mut mocks = Mocks::new();

        // Mocks
        mocks
            .scripts
            .expect_update()
            .times(1)
            .return_once(|_| Err(ScriptsError::NotFound));

        // Run
        let err = mocks
            .service(Arc::new(FakeTransactor::new()))
            .update_script(UpdateScript {
                script_id: Uuid::now_v7(),
                content: content(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AdminError::NotFound(_)));
    }

    #[tokio::test]
    async fn creates_an_icon() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let icon = FakeIcon::new().with_content(vec![1, 2, 3]).build();

        // Mocks
        let returned = icon.clone();
        mocks
            .icons
            .expect_create()
            .with(eq(icons::CreateIcon {
                content: vec![1, 2, 3],
            }))
            .times(1)
            .return_once(move |_| Ok(returned));

        // Run
        let created = mocks
            .service(Arc::new(FakeTransactor::new()))
            .create_icon(CreateIcon {
                content: vec![1, 2, 3],
            })
            .await
            .unwrap();

        // Asserts
        assert_eq!(created, icon);
    }

    #[tokio::test]
    async fn create_icon_reports_rejected_content_as_invalid_input() {
        // Init
        let mut mocks = Mocks::new();

        // Mocks
        mocks
            .icons
            .expect_create()
            .times(1)
            .return_once(|_| Err(IconsError::InvalidInput("content: length".to_string())));

        // Run
        let err = mocks
            .service(Arc::new(FakeTransactor::new()))
            .create_icon(CreateIcon {
                content: Vec::new(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AdminError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn lists_reports_through_the_reports_domain() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let script_id = Uuid::now_v7();
        let page = ReportsPage {
            reports: vec![FakeReportSummary::new().build()],
            total: 31,
        };

        // Mocks
        let returned = page.clone();
        mocks
            .reports
            .expect_list()
            .with(eq(reports::ListReports {
                offset: 30,
                limit: 10,
                script_id: Some(script_id),
                device_type: Some(DeviceType::Web),
                outcome: Some("failed".to_string()),
            }))
            .times(1)
            .return_once(move |_| Ok(returned));

        // Run
        let listed = mocks
            .service(Arc::new(FakeTransactor::new()))
            .list_reports(ListReports {
                offset: 30,
                limit: 10,
                script_id: Some(script_id),
                device_type: Some(DeviceType::Web),
                outcome: Some("failed".to_string()),
            })
            .await
            .unwrap();

        // Asserts
        assert_eq!(listed, page);
    }

    #[tokio::test]
    async fn list_reports_rejects_a_page_out_of_bounds() {
        for (offset, limit) in [(0, 0), (0, 101), (u64::MAX, 10)] {
            let err = Mocks::new()
                .service(Arc::new(FakeTransactor::new()))
                .list_reports(ListReports {
                    offset,
                    limit,
                    script_id: None,
                    device_type: None,
                    outcome: None,
                })
                .await
                .unwrap_err();

            assert!(matches!(err, AdminError::InvalidInput(_)), "{err:?}");
        }
    }

    #[tokio::test]
    async fn gets_a_report_with_its_content() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let stored = StoredReport {
            summary: FakeReportSummary::new().build(),
            report: r#"{"outcome":"failed"}"#.to_string(),
        };
        let report_id = stored.summary.id;

        // Mocks
        let returned = stored.clone();
        mocks
            .reports
            .expect_fetch()
            .with(eq(reports::FetchReport { report_id }))
            .times(1)
            .return_once(move |_| Ok(Some(returned)));

        // Run
        let fetched = mocks
            .service(Arc::new(FakeTransactor::new()))
            .get_report(GetReport { report_id })
            .await
            .unwrap();

        // Asserts
        assert_eq!(fetched, stored);
    }

    #[tokio::test]
    async fn get_report_fails_with_not_found_for_an_unknown_report() {
        // Init
        let mut mocks = Mocks::new();

        // Mocks
        mocks
            .reports
            .expect_fetch()
            .times(1)
            .return_once(|_| Ok(None));

        // Run
        let err = mocks
            .service(Arc::new(FakeTransactor::new()))
            .get_report(GetReport {
                report_id: Uuid::now_v7(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AdminError::NotFound(_)), "{err:?}");
    }

    #[tokio::test]
    async fn get_account_counts_only_the_sessions_its_plan_limits() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let account = FakeAccount::new().with_plan_id("basic").build();
        let account_id = account.id();
        let plan = FakePlan::new().with_id("basic").build();
        let user = FakeUser::new().with_account_id(account_id).build();
        let sessions = vec![
            FakeSession::new().with_user_id(user.id()).build(),
            FakeSession::new()
                .with_user_id(user.id())
                .with_admin(true)
                .build(),
        ];

        // Mocks
        let returned = account.clone();
        mocks
            .accounts
            .expect_fetch_by_id()
            .with(eq(accounts::FetchAccountById { account_id }))
            .times(1)
            .return_once(move |_| Ok(Some(returned)));
        let returned = plan.clone();
        mocks
            .accounts
            .expect_fetch_plan()
            .with(eq(accounts::FetchAccountPlan { account_id }))
            .times(1)
            .return_once(move |_| Ok(returned));
        let returned = vec![user.clone()];
        mocks
            .users
            .expect_list()
            .withf(move |input| input.account_id == Some(account_id))
            .times(1)
            .return_once(move |_| {
                Ok(users::UsersPage {
                    users: returned,
                    total: 1,
                })
            });
        let returned = sessions.clone();
        mocks
            .sessions
            .expect_list_by_account()
            .with(eq(sessions::ListAccountSessions { account_id }))
            .times(1)
            .return_once(move |_| Ok(returned));
        mocks
            .scripts
            .expect_count_enabled_for_account()
            .with(eq(scripts::CountAccountEnabledScripts { account_id }))
            .times(1)
            .return_once(|_| Ok(3));

        // Run
        let details = mocks
            .service(Arc::new(FakeTransactor::new()))
            .get_account(GetAccount { account_id })
            .await
            .unwrap();

        // Asserts
        assert_eq!(
            details,
            AccountDetails {
                account,
                plan,
                users: vec![user],
                enabled_scripts: 3,
                open_sessions: 1,
                sessions,
            }
        );
    }

    #[tokio::test]
    async fn get_account_fails_with_not_found_for_an_unknown_account() {
        // Init
        let mut mocks = Mocks::new();

        // Mocks
        mocks
            .accounts
            .expect_fetch_by_id()
            .times(1)
            .return_once(|_| Ok(None));

        // Run
        let err = mocks
            .service(Arc::new(FakeTransactor::new()))
            .get_account(GetAccount {
                account_id: Uuid::now_v7(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AdminError::NotFound(_)), "{err:?}");
    }

    #[tokio::test]
    async fn lists_accounts_on_a_plan() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let accounts = vec![FakeAccount::new().with_plan_id("free").build()];

        // Mocks
        let returned = accounts.clone();
        mocks
            .accounts
            .expect_list()
            .with(eq(accounts::ListAccounts {
                offset: 0,
                limit: 10,
                plan_id: Some("free".to_string()),
            }))
            .times(1)
            .return_once(move |_| {
                Ok(AccountsPage {
                    accounts: returned,
                    total: 1,
                })
            });

        // Run
        let page = mocks
            .service(Arc::new(FakeTransactor::new()))
            .list_accounts(ListAccounts {
                offset: 0,
                limit: 10,
                plan_id: Some("free".to_string()),
            })
            .await
            .unwrap();

        // Asserts
        assert_eq!(page, AccountsPage { accounts, total: 1 });
    }

    #[tokio::test]
    async fn lists_every_session_by_device_name() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let sessions = vec![FakeSession::new().with_name("Pixel 9").build()];

        // Mocks
        let returned = sessions.clone();
        mocks
            .sessions
            .expect_list()
            .with(eq(sessions::ListAllSessions {
                offset: 0,
                limit: 10,
                device_name_contains: Some("pixel".to_string()),
            }))
            .times(1)
            .return_once(move |_| {
                Ok(SessionsPage {
                    sessions: returned,
                    total: 1,
                })
            });

        // Run
        let page = mocks
            .service(Arc::new(FakeTransactor::new()))
            .list_sessions(ListSessions {
                offset: 0,
                limit: 10,
                device_name_contains: Some("pixel".to_string()),
            })
            .await
            .unwrap();

        // Asserts
        assert_eq!(page, SessionsPage { sessions, total: 1 });
    }

    fn set_plan_input() -> SetPlan {
        SetPlan {
            id: "pro".to_string(),
            max_users: 1,
            max_scripts: 50,
            max_sessions: 10,
            max_size: 1 << 30,
        }
    }

    #[tokio::test]
    async fn sets_a_plan() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let plan = FakePlan::new().with_id("pro").build();

        // Mocks
        let returned = plan.clone();
        mocks
            .plans
            .expect_set()
            .with(eq(plans::SetPlan {
                id: "pro".to_string(),
                max_users: 1,
                max_scripts: 50,
                max_sessions: 10,
                max_size: 1 << 30,
            }))
            .times(1)
            .return_once(move |_| Ok(returned));

        // Run
        let set = mocks
            .service(Arc::new(FakeTransactor::new()))
            .set_plan(set_plan_input())
            .await
            .unwrap();

        // Asserts
        assert_eq!(set, plan);
    }

    #[tokio::test]
    async fn set_plan_refuses_more_than_one_user_per_account() {
        // No expectations: nothing must be written.
        let err = Mocks::new()
            .service(Arc::new(FakeTransactor::new()))
            .set_plan(SetPlan {
                max_users: 5,
                ..set_plan_input()
            })
            .await
            .unwrap_err();

        assert!(matches!(err, AdminError::InvalidInput(_)), "{err:?}");
    }

    #[tokio::test]
    async fn set_plan_refuses_a_malformed_id() {
        let err = Mocks::new()
            .service(Arc::new(FakeTransactor::new()))
            .set_plan(SetPlan {
                id: "Pro Plan".to_string(),
                ..set_plan_input()
            })
            .await
            .unwrap_err();

        assert!(matches!(err, AdminError::InvalidInput(_)), "{err:?}");
    }

    #[tokio::test]
    async fn lists_audit_events_matching_every_filter() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let actor_user_id = Uuid::now_v7();
        let since = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let events = vec![
            FakeAuditEvent::new()
                .with_actor_user_id(actor_user_id)
                .build(),
        ];

        // Mocks
        let returned = events.clone();
        mocks
            .audit
            .expect_list()
            .with(eq(audit::ListAuditEvents {
                offset: 0,
                limit: 20,
                actor_user_id: Some(actor_user_id),
                target_id: Some("target".to_string()),
                since: Some(since),
                until: None,
            }))
            .times(1)
            .return_once(move |_| {
                Ok(AuditEventsPage {
                    events: returned,
                    total: 1,
                })
            });

        // Run
        let page = mocks
            .service(Arc::new(FakeTransactor::new()))
            .list_audit_events(ListAuditEvents {
                offset: 0,
                limit: 20,
                actor_user_id: Some(actor_user_id),
                target_id: Some("target".to_string()),
                since: Some(since),
                until: None,
            })
            .await
            .unwrap();

        // Asserts
        assert_eq!(page, AuditEventsPage { events, total: 1 });
    }

    #[tokio::test]
    async fn list_audit_events_refuses_bounds_out_of_order() {
        let until = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);

        let err = Mocks::new()
            .service(Arc::new(FakeTransactor::new()))
            .list_audit_events(ListAuditEvents {
                offset: 0,
                limit: 20,
                actor_user_id: None,
                target_id: None,
                since: Some(until + std::time::Duration::from_secs(1)),
                until: Some(until),
            })
            .await
            .unwrap_err();

        assert!(matches!(err, AdminError::InvalidInput(_)), "{err:?}");
    }

    #[tokio::test]
    async fn stats_history_refuses_bounds_out_of_order() {
        let until = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);

        let err = Mocks::new()
            .service(Arc::new(FakeTransactor::new()))
            .stats_history(GetStatsHistory {
                since: Some(until + std::time::Duration::from_secs(1)),
                until: Some(until),
            })
            .await
            .unwrap_err();

        assert!(matches!(err, AdminError::InvalidInput(_)), "{err:?}");
    }

    #[tokio::test]
    async fn records_todays_stats_sample() {
        // Init
        let mut mocks = Mocks::new();

        // Mocks
        mocks.users.expect_stats().times(1).return_once(|| {
            Ok(UsersStats {
                user_count: 1,
                admin_count: 1,
            })
        });
        mocks.accounts.expect_stats().times(1).return_once(|| {
            Ok(AccountsStats {
                account_count: 1,
                total_size: 0,
            })
        });
        mocks.sessions.expect_count().times(1).return_once(|| Ok(2));
        mocks.scripts.expect_stats().times(1).return_once(|| {
            Ok(ScriptsStats {
                script_count: 0,
                public_script_count: 0,
            })
        });
        mocks
            .changelog
            .expect_count()
            .times(1)
            .return_once(|| Ok(0));
        mocks
            .stats
            .expect_record()
            .withf(|input| input.stats.open_session_count == 2 && input.stats.user_count == 1)
            .times(1)
            .return_once(|_| Ok(true));

        // Run
        let recorded = mocks
            .service(Arc::new(FakeTransactor::new()))
            .record_stats_sample()
            .await
            .unwrap();

        // Asserts
        assert!(recorded);
    }
}
