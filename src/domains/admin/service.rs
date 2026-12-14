use std::sync::Arc;

use async_trait::async_trait;
use validator::{Validate, ValidationErrors};

use crate::domains::audit::{self, AuditEventsPage, AuditService};
use crate::domains::changelog;
use crate::domains::icons::Icon;
use crate::domains::reports::{self, ReportsError, ReportsPage, ReportsService, StoredReport};
use crate::domains::scripts::{self, Script, ScriptsPage, ScriptsService};
use crate::domains::sessions::{self, SessionsError, SessionsPage, SessionsService};
use crate::domains::stats::{self, StatsSample, StatsService};
use crate::domains::user_deletion::{self, UserDeletionError, UserDeletionService};
use crate::domains::users::{self, User, UsersError, UsersService};
use crate::tools::transactor::Transactor;

use super::{
    AdminError, AdminService, CreateIcon, CreateScript, DeleteScript, DeleteUser, GetReport,
    GetScript, GetStatsHistory, GetUser, ListAuditEvents, ListReports, ListScripts, ListSessions,
    ListUsers, Result, RevokeSession, RevokeUserSessions, ScriptDetails, SetScriptVisibility,
    SetUserLimits, SetUserRole, Stats, UpdateScript, UserDetails, UsersPage,
};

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

/// What every script and icon write answers, once its input is valid:
/// scripts and icons are written and reviewed in the store
/// (`tools::store`), which this server only reads.
fn managed_by_the_store() -> AdminError {
    AdminError::FailedPrecondition(
        "scripts and icons are managed by the script store: publish them there".to_string(),
    )
}

/// The default [`AdminService`] implementation: validates each request and
/// enforces the rules specific to administration (an admin can't demote or
/// delete itself), delegating everything else to the other domains'
/// services, through an injected [`Transactor`] where several of their
/// calls must be atomic.
pub struct DefaultAdminService {
    users: Arc<dyn UsersService>,
    sessions: Arc<dyn SessionsService>,
    scripts: Arc<dyn ScriptsService>,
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
        sessions: Arc<dyn SessionsService>,
        scripts: Arc<dyn ScriptsService>,
        changelog: Arc<dyn changelog::Service>,
        reports: Arc<dyn ReportsService>,
        user_deletion: Arc<dyn UserDeletionService>,
        audit: Arc<dyn AuditService>,
        stats: Arc<dyn StatsService>,
        transactor: Arc<dyn Transactor>,
    ) -> Self {
        Self {
            users,
            sessions,
            scripts,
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
            open_session_count,
            script_count: scripts.script_count,
            public_script_count: scripts.public_script_count,
            changelog_entry_count,
            total_size: users.total_size,
        })
    }

    async fn list_users(&self, input: ListUsers) -> Result<UsersPage> {
        input.validate().map_err(invalid_input)?;
        let ListUsers {
            offset,
            limit,
            username_contains,
            role,
            sort,
        } = input;

        self.users
            .list(users::ListUsers {
                offset,
                limit,
                username_contains,
                role,
                sort,
            })
            .await
            .map_err(storage_err("failed to list users"))
    }

    async fn get_user(&self, input: GetUser) -> Result<UserDetails> {
        input.validate().map_err(invalid_input)?;
        let GetUser { user_id } = input;

        let user = self.fetch_user(user_id).await?;
        let sessions = self
            .sessions
            .list_by_user(sessions::ListUserSessions { user_id })
            .await
            .map_err(storage_err(format!(
                "failed to list the sessions of user {user_id}"
            )))?;
        let enabled_scripts = self
            .scripts
            .count_enabled_for_user(scripts::CountUserEnabledScripts { user_id })
            .await
            .map_err(storage_err(format!(
                "failed to count the enabled scripts of user {user_id}"
            )))?;

        Ok(UserDetails {
            user,
            // Admin sessions don't count toward the session limit, as
            // `usage` reports it.
            open_sessions: sessions
                .iter()
                .filter(|session| !session.is_admin())
                .count() as u64,
            sessions,
            enabled_scripts,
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
        // which would let it use the API past its session limit, and
        // a user marked deleted is never promoted (the purge would then
        // erase an admin), since marking checks the role in its own unit.
        self.transactor
            .transaction(async {
                if self.fetch_user(user_id).await?.is_deleted() {
                    return Err(AdminError::FailedPrecondition(format!(
                        "user {user_id} is being deleted"
                    )));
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

        // The deletion itself (everything the user holds, in one unit of
        // work) is `user_deletion`'s, shared with users deleting themselves.
        self.user_deletion
            .delete_user(user_deletion::DeleteUserData { user_id })
            .await
            .map_err(|err| match err {
                UserDeletionError::NotFound => user_not_found(),
                err => AdminError::Storage(format!("failed to delete user {user_id}: {err}")),
            })
    }

    async fn set_user_limits(&self, input: SetUserLimits) -> Result<()> {
        input.validate().map_err(invalid_input)?;
        let SetUserLimits {
            user_id,
            max_scripts,
            max_sessions,
            max_size,
        } = input;

        self.users
            .set_limits(users::SetLimits {
                user_id,
                limits: users::UserLimits {
                    max_scripts,
                    max_sessions,
                    max_size,
                },
            })
            .await
            .map_err(|err| match err {
                UsersError::NotFound => user_not_found(),
                err => AdminError::Storage(format!(
                    "failed to set the limits of user {user_id}: {err}"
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
        Err(managed_by_the_store())
    }

    async fn delete_script(&self, input: DeleteScript) -> Result<()> {
        input.validate().map_err(invalid_input)?;
        Err(managed_by_the_store())
    }

    async fn create_script(&self, input: CreateScript) -> Result<Script> {
        input.validate().map_err(invalid_input)?;
        Err(managed_by_the_store())
    }

    async fn update_script(&self, input: UpdateScript) -> Result<Script> {
        input.validate().map_err(invalid_input)?;
        Err(managed_by_the_store())
    }

    async fn create_icon(&self, input: CreateIcon) -> Result<Icon> {
        input.validate().map_err(invalid_input)?;
        Err(managed_by_the_store())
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
    use crate::domains::admin::ScriptContent;
    use crate::domains::audit::{FakeAuditEvent, MockAuditService};
    use crate::domains::changelog::MockService as MockChangelogService;
    use crate::domains::reports::{DeviceType, FakeReportSummary, MockReportsService};
    use crate::domains::scripts::{
        FakeScript, FakeScriptMetadata, MockScriptsService, ScriptsStats,
    };
    use crate::domains::sessions::{FakeSession, MockSessionsService};
    use crate::domains::stats::MockStatsService;
    use crate::domains::user_deletion::MockUserDeletionService;
    use crate::domains::users::{FakeUser, MockUsersService, Role, UserLimits, UsersStats};
    use crate::tools::transactor::FakeTransactor;
    use mockall::predicate::*;
    use std::collections::HashMap;
    use uuid::Uuid;

    /// Every dependency of [`DefaultAdminService`], as bare mocks each test
    /// sets its own expectations on.
    struct Mocks {
        users: MockUsersService,
        sessions: MockSessionsService,
        scripts: MockScriptsService,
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
                sessions: MockSessionsService::new(),
                scripts: MockScriptsService::new(),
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
                Arc::new(self.sessions),
                Arc::new(self.scripts),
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
                open_session_count: 7,
                script_count: 5,
                public_script_count: 3,
                changelog_entry_count: 42,
                total_size: 4096,
            }
        );
    }

    #[tokio::test]
    async fn lists_users_through_the_users_domain() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let page = users::UsersPage {
            users: vec![FakeUser::new().build(), FakeUser::new().build()],
            total: 5,
        };

        // Mocks
        let returned = page.clone();
        mocks
            .users
            .expect_list()
            .with(eq(users::ListUsers {
                offset: 0,
                limit: 2,
                username_contains: Some("a".to_string()),
                role: Some(Role::User),
                sort: users::UserSort::UsernameAsc,
            }))
            .times(1)
            .return_once(move |_| Ok(returned));

        // Run
        let listed = mocks
            .service(Arc::new(FakeTransactor::new()))
            .list_users(ListUsers {
                username_contains: Some("a".to_string()),
                role: Some(Role::User),
                sort: users::UserSort::UsernameAsc,
                ..ListUsers::all(0, 2)
            })
            .await
            .unwrap();

        // Asserts
        assert_eq!(listed, page);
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
    async fn get_user_returns_its_sessions_and_usage() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let user = FakeUser::new().build();
        // The admin session is listed, but doesn't count toward the
        // session limit.
        let sessions = vec![
            FakeSession::new().with_user_id(user.id()).build(),
            FakeSession::new()
                .with_user_id(user.id())
                .with_admin(true)
                .build(),
        ];

        // Mocks
        expect_user(&mut mocks.users, &user);
        let returned = sessions.clone();
        mocks
            .sessions
            .expect_list_by_user()
            .with(eq(sessions::ListUserSessions { user_id: user.id() }))
            .times(1)
            .return_once(move |_| Ok(returned));
        mocks
            .scripts
            .expect_count_enabled_for_user()
            .with(eq(scripts::CountUserEnabledScripts { user_id: user.id() }))
            .times(1)
            .return_once(|_| Ok(4));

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
                sessions,
                enabled_scripts: 4,
                open_sessions: 1,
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
        let user = FakeUser::new().build();

        // Mocks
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
            .service(Arc::new(FakeTransactor::new()))
            .set_user_role(SetUserRole {
                actor_id: Uuid::now_v7(),
                user_id: user.id(),
                role: Role::Admin,
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn demoting_an_admin_closes_its_admin_sessions() {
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
            .set_user_role(SetUserRole {
                actor_id: Uuid::now_v7(),
                user_id: user.id(),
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
            .set_user_role(SetUserRole {
                actor_id: Uuid::now_v7(),
                user_id: user.id(),
                role: Role::Admin,
            })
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

    #[tokio::test]
    async fn deleting_a_user_deletes_it_through_user_deletion() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let user_id = Uuid::now_v7();

        // Mocks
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

    fn limits_input(user_id: Uuid) -> SetUserLimits {
        SetUserLimits {
            user_id,
            max_scripts: 20,
            max_sessions: 3,
            max_size: 100 * 1024 * 1024,
        }
    }

    #[tokio::test]
    async fn sets_a_users_limits() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let user_id = Uuid::now_v7();

        // Mocks
        mocks
            .users
            .expect_set_limits()
            .with(eq(users::SetLimits {
                user_id,
                limits: UserLimits {
                    max_scripts: 20,
                    max_sessions: 3,
                    max_size: 100 * 1024 * 1024,
                },
            }))
            .times(1)
            .return_once(|_| Ok(()));

        // Run
        let result = mocks
            .service(Arc::new(FakeTransactor::new()))
            .set_user_limits(limits_input(user_id))
            .await;

        // Asserts
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn limits_of_zero_are_accepted() {
        // Init
        let mut mocks = Mocks::new();

        // Mocks
        mocks
            .users
            .expect_set_limits()
            .withf(|input| {
                input.limits
                    == UserLimits {
                        max_scripts: 0,
                        max_sessions: 0,
                        max_size: 0,
                    }
            })
            .times(1)
            .return_once(|_| Ok(()));

        // Run
        let result = mocks
            .service(Arc::new(FakeTransactor::new()))
            .set_user_limits(SetUserLimits {
                max_scripts: 0,
                max_sessions: 0,
                max_size: 0,
                ..limits_input(Uuid::now_v7())
            })
            .await;

        // Asserts
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn set_user_limits_refuses_a_size_storage_cant_hold() {
        // No expectations: nothing must be stored.
        let err = Mocks::new()
            .service(Arc::new(FakeTransactor::new()))
            .set_user_limits(SetUserLimits {
                max_size: i64::MAX as u64 + 1,
                ..limits_input(Uuid::now_v7())
            })
            .await
            .unwrap_err();

        let AdminError::InvalidInput(message) = err else {
            panic!("expected an invalid input, got {err:?}");
        };
        assert!(message.contains("max_size"), "{message}");
    }

    #[tokio::test]
    async fn setting_the_limits_of_an_unknown_user_fails_with_not_found() {
        // Init
        let mut mocks = Mocks::new();

        // Mocks
        mocks
            .users
            .expect_set_limits()
            .times(1)
            .return_once(|_| Err(UsersError::NotFound));

        // Run
        let err = mocks
            .service(Arc::new(FakeTransactor::new()))
            .set_user_limits(limits_input(Uuid::now_v7()))
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AdminError::NotFound(_)));
    }

    #[tokio::test]
    async fn a_failure_to_set_limits_carries_its_context() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let user_id = Uuid::now_v7();

        // Mocks
        mocks
            .users
            .expect_set_limits()
            .times(1)
            .return_once(|_| Err(UsersError::Storage("boom".to_string())));

        // Run
        let err = mocks
            .service(Arc::new(FakeTransactor::new()))
            .set_user_limits(limits_input(user_id))
            .await
            .unwrap_err();

        // Asserts
        let AdminError::Storage(message) = err else {
            panic!("expected a storage error, got {err:?}");
        };
        assert!(message.starts_with(&format!("failed to set the limits of user {user_id}")));
        assert!(message.ends_with("boom"));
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
        let scripts = vec![FakeScriptMetadata::new().build()];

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
    async fn gets_a_script_with_its_source() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let script = FakeScript::new().build();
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

    fn assert_managed_by_the_store(result: Result<impl std::fmt::Debug>) {
        let err = result.unwrap_err();
        assert!(matches!(err, AdminError::FailedPrecondition(_)), "{err:?}");
    }

    #[tokio::test]
    async fn script_and_icon_writes_are_refused_for_the_store() {
        // No expectation on any mock: nothing is written anywhere.
        let service = Mocks::new().service(Arc::new(FakeTransactor::new()));
        let script_id = Uuid::now_v7();

        assert_managed_by_the_store(
            service
                .set_script_visibility(SetScriptVisibility {
                    script_id,
                    is_public: false,
                })
                .await,
        );
        assert_managed_by_the_store(service.delete_script(DeleteScript { script_id }).await);
        assert_managed_by_the_store(
            service
                .create_script(CreateScript {
                    actor_id: Uuid::now_v7(),
                    content: content(),
                })
                .await,
        );
        assert_managed_by_the_store(
            service
                .update_script(UpdateScript {
                    script_id,
                    content: content(),
                })
                .await,
        );
        assert_managed_by_the_store(
            service
                .create_icon(CreateIcon {
                    content: vec![1, 2, 3],
                })
                .await,
        );
    }

    #[tokio::test]
    async fn script_writes_still_reject_invalid_input_first() {
        let service = Mocks::new().service(Arc::new(FakeTransactor::new()));
        let mut empty_name = content();
        empty_name.name = String::new();

        let script = service
            .create_script(CreateScript {
                actor_id: Uuid::now_v7(),
                content: empty_name,
            })
            .await
            .unwrap_err();

        assert!(matches!(script, AdminError::InvalidInput(_)), "{script:?}");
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
