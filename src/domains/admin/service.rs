use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use validator::{Validate, ValidationErrors};

use crate::domains::accounts::{self, AccountsError, AccountsPage, AccountsService};
use crate::domains::attributes::{self, Attribute, AttributesError, AttributesService};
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
use crate::domains::users::{self, User, UsersError, UsersService};
use crate::tools::transactor::Transactor;

use super::{
    AccountDetails, AdminError, AdminService, CreateIcon, CreateScript, DeleteScript, DeleteUser,
    GetAccount, GetReport, GetScript, GetStatsHistory, GetUser, ListAccounts, ListAuditEvents,
    ListReports, ListScripts, ListSessions, ListUserAttributes, ListUsers, Result, RevokeSession,
    RevokeUserSessions, ScriptContent, ScriptDetails, SetAccountPlan, SetDefaultAttribute, SetPlan,
    SetScriptVisibility, SetUserRole, Stats, UpdateScript, UserDetails, UserSummary, UsersPage,
};

/// The most users an account's details list: every account has a single
/// user today.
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
    attributes: Arc<dyn AttributesService>,
    reports: Arc<dyn ReportsService>,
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
        attributes: Arc<dyn AttributesService>,
        reports: Arc<dyn ReportsService>,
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
            attributes,
            reports,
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

        if actor_id == user_id {
            return Err(AdminError::FailedPrecondition(
                "an admin can't change its own role".to_string(),
            ));
        }

        // One unit of work: a demoted admin never keeps an admin session,
        // which would let it use the API past its plan's session limit.
        self.transactor
            .transaction(async {
                self.users
                    .set_role(users::SetRole { user_id, role })
                    .await
                    .map_err(|err| match err {
                        UsersError::NotFound => user_not_found(),
                        err => AdminError::Storage(format!(
                            "failed to set the role of user {user_id}: {err}"
                        )),
                    })?;

                if role != users::Role::Admin {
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

    async fn delete_user(&self, input: DeleteUser) -> Result<()> {
        input.validate().map_err(invalid_input)?;
        let DeleteUser { actor_id, user_id } = input;

        if actor_id == user_id {
            return Err(AdminError::FailedPrecondition(
                "an admin can't delete itself".to_string(),
            ));
        }

        // Everything goes in one unit of work, so a failure partway through
        // never leaves a user that can't log in anymore but still holds
        // half its data. Children first: every table below references
        // `users`.
        self.transactor
            .transaction(async {
                let user = self.fetch_user(user_id).await?;
                let account_id = user.account_id();

                self.scripts
                    .delete_all_for_user(scripts::DeleteUserScripts { user_id })
                    .await
                    .map_err(storage_err(format!(
                        "failed to delete the scripts of user {user_id}"
                    )))?;
                self.changelog
                    .delete_all_for_user(changelog::DeleteUserEntries { user_id })
                    .await
                    .map_err(storage_err(format!(
                        "failed to delete the changelog entries of user {user_id}"
                    )))?;
                self.attributes
                    .delete_all_for_user(attributes::DeleteUserAttributes { user_id })
                    .await
                    .map_err(storage_err(format!(
                        "failed to delete the attributes of user {user_id}"
                    )))?;
                // Last of the children: sessions are soft-deleted, so rows
                // elsewhere may still name one (revoked or not), and their
                // rows go only with their user.
                self.sessions
                    .delete_all_for_user(sessions::DeleteUserSessions { user_id })
                    .await
                    .map_err(storage_err(format!(
                        "failed to delete the sessions of user {user_id}"
                    )))?;
                self.users
                    .delete(users::DeleteUser { user_id })
                    .await
                    .map_err(|err| match err {
                        UsersError::NotFound => user_not_found(),
                        err => {
                            AdminError::Storage(format!("failed to delete user {user_id}: {err}"))
                        }
                    })?;

                // What the user stored no longer counts against its
                // account, in case the account outlives it.
                self.accounts
                    .release_size(accounts::ReleaseSize {
                        account_id,
                        delta_bytes: user.total_size(),
                    })
                    .await
                    .map_err(storage_err(format!(
                        "failed to release user {user_id}'s size from account {account_id}"
                    )))?;

                // Nested, so the failed `DELETE` an account that still has
                // users makes only rolls back to its own savepoint, rather
                // than aborting the whole unit of work. Every account has a
                // single user today, so this always deletes it. If another
                // user ever kept it alive, it would keep pointing at the
                // deleted user as its principal.
                let deleted = self
                    .transactor
                    .transaction(async {
                        self.accounts
                            .delete(accounts::DeleteAccount { account_id })
                            .await
                    })
                    .await;
                match deleted {
                    Ok(()) | Err(AccountsError::HasUsers) => Ok(()),
                    Err(err) => Err(AdminError::Storage(format!(
                        "failed to delete account {account_id}: {err}"
                    ))),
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
                AccountsError::NotFound => AdminError::NotFound("account not found".to_string()),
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
            .ok_or_else(|| AdminError::NotFound("account not found".to_string()))?;
        let plan = self
            .accounts
            .fetch_plan(accounts::FetchAccountPlan { account_id })
            .await
            .map_err(storage_err(format!(
                "failed to fetch the plan of account {account_id}"
            )))?;
        // Every account has a single user today: one page holds them all.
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

    async fn set_default_attribute(&self, input: SetDefaultAttribute) -> Result<Attribute> {
        input.validate().map_err(invalid_input)?;
        let SetDefaultAttribute {
            name,
            r#type,
            description,
        } = input;

        self.attributes
            .set_default(attributes::SetDefaultAttribute {
                name,
                r#type,
                description,
            })
            .await
            .map_err(|err| match err {
                AttributesError::InvalidInput(message) => AdminError::InvalidInput(message),
                AttributesError::FailedPrecondition(message)
                | AttributesError::AlreadyExists(message) => {
                    AdminError::FailedPrecondition(message)
                }
                err => AdminError::Storage(format!("failed to set default attribute: {err}")),
            })
    }

    async fn list_user_attributes(&self, input: ListUserAttributes) -> Result<Vec<Attribute>> {
        input.validate().map_err(invalid_input)?;
        let ListUserAttributes { user_id } = input;

        self.fetch_user(user_id).await?;

        self.attributes
            .list_own(attributes::ListOwnAttributes { user_id })
            .await
            .map_err(storage_err(format!(
                "failed to list the attributes of user {user_id}"
            )))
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
        // Gathering the counters scans whole tables: don't, for a sample
        // `record` would discard. `record` still keeps only the first of a
        // day, should two jobs race past this check.
        if self
            .stats
            .has_todays_sample()
            .await
            .map_err(storage_err("failed to check for today's stats sample"))?
        {
            return Ok(false);
        }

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
    use crate::domains::attributes::MockAttributesService;
    use crate::domains::audit::{FakeAuditEvent, MockAuditService};
    use crate::domains::changelog::MockService as MockChangelogService;
    use crate::domains::icons::{FakeIcon, MockIconsService};
    use crate::domains::plans::{FakePlan, MockPlansService};
    use crate::domains::reports::{DeviceType, FakeReportSummary, MockReportsService};
    use crate::domains::scripts::{FakeScript, MockScriptsService, ScriptsStats};
    use crate::domains::sessions::{FakeSession, MockSessionsService};
    use crate::domains::stats::MockStatsService;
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
        attributes: MockAttributesService,
        reports: MockReportsService,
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
                attributes: MockAttributesService::new(),
                reports: MockReportsService::new(),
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
                Arc::new(self.attributes),
                Arc::new(self.reports),
                Arc::new(self.audit),
                Arc::new(self.stats),
                transactor,
            )
        }
    }

    fn listing_users(offset: u64, limit: u32) -> ListUsers {
        ListUsers {
            offset,
            limit,
            username_contains: None,
            role: None,
            plan_id: None,
            sort: users::UserSort::CreatedAsc,
        }
    }

    fn listing_scripts(offset: u64, limit: u32) -> ListScripts {
        ListScripts {
            offset,
            limit,
            owner_user_id: None,
            script_type: None,
            is_public: None,
            name_contains: None,
        }
    }

    fn listing_all_scripts(offset: u64, limit: u32) -> scripts::ListScripts {
        scripts::ListScripts {
            offset,
            limit,
            owner_user_id: None,
            script_type: None,
            is_public: None,
            name_contains: None,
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
                ..listing_users(0, 2)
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
                ..listing_users(0, 101)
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
                ..listing_users(0, 0)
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
                ..listing_users(0, 10)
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

    #[tokio::test]
    async fn sets_another_users_role() {
        // Init
        let mut mocks = Mocks::new();
        let user_id = Uuid::now_v7();

        // Mocks
        mocks
            .users
            .expect_set_role()
            .with(eq(users::SetRole {
                user_id,
                role: Role::Admin,
            }))
            .times(1)
            .return_once(|_| Ok(()));

        // Run
        mocks
            .service(Arc::new(FakeTransactor::new()))
            .set_user_role(SetUserRole {
                actor_id: Uuid::now_v7(),
                user_id,
                role: Role::Admin,
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn demoting_an_admin_closes_its_admin_sessions() {
        // Init
        let mut mocks = Mocks::new();
        let user_id = Uuid::now_v7();
        let transactor = Arc::new(FakeTransactor::new());

        // Mocks
        mocks
            .users
            .expect_set_role()
            .with(eq(users::SetRole {
                user_id,
                role: Role::User,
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
            .set_user_role(SetUserRole {
                actor_id: Uuid::now_v7(),
                user_id,
                role: Role::User,
            })
            .await
            .unwrap();

        // Asserts: both happened in one unit of work.
        assert_eq!(transactor.commits(), 1);
    }

    #[tokio::test]
    async fn a_demotion_is_rolled_back_if_its_admin_sessions_cant_be_closed() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Mocks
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
            .set_user_role(SetUserRole {
                actor_id: Uuid::now_v7(),
                user_id: Uuid::now_v7(),
                role: Role::User,
            })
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
                role: Role::User,
            })
            .await
            .unwrap_err();

        assert!(matches!(err, AdminError::FailedPrecondition(_)));
    }

    #[tokio::test]
    async fn setting_the_role_of_an_unknown_user_fails_with_not_found() {
        // Init
        let mut mocks = Mocks::new();

        // Mocks
        mocks
            .users
            .expect_set_role()
            .times(1)
            .return_once(|_| Err(UsersError::NotFound));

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

    /// Sets up every step of deleting `user` up to (and including) deleting
    /// the user row itself and releasing its size from its account.
    fn expect_user_deletion(mocks: &mut Mocks, user: &User) {
        let user_id = user.id();
        expect_user(&mut mocks.users, user);
        mocks
            .scripts
            .expect_delete_all_for_user()
            .with(eq(scripts::DeleteUserScripts { user_id }))
            .times(1)
            .return_once(|_| Ok(1));
        mocks
            .changelog
            .expect_delete_all_for_user()
            .with(eq(changelog::DeleteUserEntries { user_id }))
            .times(1)
            .return_once(|_| Ok(12));
        mocks
            .attributes
            .expect_delete_all_for_user()
            .with(eq(attributes::DeleteUserAttributes { user_id }))
            .times(1)
            .return_once(|_| Ok(3));
        mocks
            .sessions
            .expect_delete_all_for_user()
            .with(eq(sessions::DeleteUserSessions { user_id }))
            .times(1)
            .return_once(|_| Ok(2));
        mocks
            .users
            .expect_delete()
            .with(eq(users::DeleteUser { user_id }))
            .times(1)
            .return_once(|_| Ok(()));
        mocks
            .accounts
            .expect_release_size()
            .with(eq(accounts::ReleaseSize {
                account_id: user.account_id(),
                delta_bytes: user.total_size(),
            }))
            .times(1)
            .return_once(|_| Ok(()));
    }

    #[tokio::test]
    async fn deletes_a_user_everything_it_owns_and_its_account_in_one_unit_of_work() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let user = FakeUser::new().with_total_size(1024).build();

        // Mocks
        expect_user_deletion(&mut mocks, &user);
        mocks
            .accounts
            .expect_delete()
            .with(eq(accounts::DeleteAccount {
                account_id: user.account_id(),
            }))
            .times(1)
            .return_once(|_| Ok(()));

        // Run
        mocks
            .service(transactor.clone())
            .delete_user(DeleteUser {
                actor_id: Uuid::now_v7(),
                user_id: user.id(),
            })
            .await
            .unwrap();

        // Asserts: the account deletion's savepoint, then the whole unit.
        assert_eq!(transactor.commits(), 2);
        assert_eq!(transactor.rollbacks(), 0);
    }

    #[tokio::test]
    async fn deleting_a_user_keeps_an_account_another_user_still_belongs_to() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let user = FakeUser::new().build();

        // Mocks
        expect_user_deletion(&mut mocks, &user);
        mocks
            .accounts
            .expect_delete()
            .times(1)
            .return_once(|_| Err(AccountsError::HasUsers));

        // Run
        mocks
            .service(transactor.clone())
            .delete_user(DeleteUser {
                actor_id: Uuid::now_v7(),
                user_id: user.id(),
            })
            .await
            .unwrap();

        // Asserts: only the account deletion's savepoint is rolled back.
        assert_eq!(transactor.rollbacks(), 1);
        assert_eq!(transactor.commits(), 1);
    }

    #[tokio::test]
    async fn deleting_a_user_rolls_everything_back_if_a_step_fails() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let user = FakeUser::new().build();

        // Mocks
        expect_user(&mut mocks.users, &user);
        mocks
            .scripts
            .expect_delete_all_for_user()
            .times(1)
            .return_once(|_| Err(ScriptsError::Storage("boom".to_string())));
        // No further expectations: nothing after the failure must run.

        // Run
        let err = mocks
            .service(transactor.clone())
            .delete_user(DeleteUser {
                actor_id: Uuid::now_v7(),
                user_id: user.id(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AdminError::Storage(_)));
        assert_eq!(transactor.rollbacks(), 1);
        assert_eq!(transactor.commits(), 0);
    }

    #[tokio::test]
    async fn deleting_an_unknown_user_fails_with_not_found() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Mocks
        mocks
            .users
            .expect_fetch_by_id()
            .times(1)
            .return_once(|_| Ok(None));

        // Run
        let err = mocks
            .service(transactor.clone())
            .delete_user(DeleteUser {
                actor_id: Uuid::now_v7(),
                user_id: Uuid::now_v7(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AdminError::NotFound(_)));
        assert_eq!(transactor.rollbacks(), 1);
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
                ..listing_all_scripts(50, 25)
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
                ..listing_scripts(50, 25)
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
            .list_scripts(listing_scripts(u64::MAX, 10))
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
    async fn set_default_attribute_reports_a_refused_change_as_a_precondition() {
        // Init
        let mut mocks = Mocks::new();

        // Mocks
        mocks
            .attributes
            .expect_set_default()
            .times(1)
            .return_once(|_| {
                Err(AttributesError::FailedPrecondition(
                    "a default's type can't change".to_string(),
                ))
            });

        // Run
        let err = mocks
            .service(Arc::new(FakeTransactor::new()))
            .set_default_attribute(SetDefaultAttribute {
                name: "net_pay".to_string(),
                r#type: Some(attributes::AttributeType::String),
                description: String::new(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AdminError::FailedPrecondition(_)), "{err:?}");
    }

    #[tokio::test]
    async fn lists_the_attributes_a_user_defined() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let user = FakeUser::new().build();
        let user_id = user.id();
        let own = vec![
            attributes::FakeAttribute::new()
                .with_user_id(Some(user_id))
                .build(),
        ];

        // Mocks
        expect_user(&mut mocks.users, &user);
        let returned = own.clone();
        mocks
            .attributes
            .expect_list_own()
            .with(eq(attributes::ListOwnAttributes { user_id }))
            .times(1)
            .return_once(move |_| Ok(returned));

        // Run
        let listed = mocks
            .service(Arc::new(FakeTransactor::new()))
            .list_user_attributes(ListUserAttributes { user_id })
            .await
            .unwrap();

        // Asserts
        assert_eq!(listed, own);
    }

    #[tokio::test]
    async fn list_user_attributes_fails_with_not_found_for_an_unknown_user() {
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
            .list_user_attributes(ListUserAttributes {
                user_id: Uuid::now_v7(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AdminError::NotFound(_)), "{err:?}");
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
        mocks
            .stats
            .expect_has_todays_sample()
            .times(1)
            .return_once(|| Ok(false));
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

    #[tokio::test]
    async fn skips_gathering_stats_once_today_has_a_sample() {
        // Init
        let mut mocks = Mocks::new();

        // Mocks: no other expectation, so gathering any counter fails.
        mocks
            .stats
            .expect_has_todays_sample()
            .times(1)
            .return_once(|| Ok(true));

        // Run
        let recorded = mocks
            .service(Arc::new(FakeTransactor::new()))
            .record_stats_sample()
            .await
            .unwrap();

        // Asserts
        assert!(!recorded);
    }
}
