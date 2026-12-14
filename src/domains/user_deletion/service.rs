use std::sync::Arc;

use async_trait::async_trait;
use uuid::Uuid;
use validator::{Validate, ValidationErrors};

use crate::domains::accounts::{self, AccountsError, AccountsService};
use crate::domains::changelog;
use crate::domains::scripts::{self, ScriptsService};
use crate::domains::sessions::{self, SessionsService};
use crate::domains::users::{self, Role, User, UsersError, UsersService};
use crate::tools::transactor::Transactor;

use super::{
    DeleteUserData, FinishDeleteUser, PurgeDeletedUsers, Result, StartDeleteUser,
    UserDeletionError, UserDeletionService,
};

/// How many of a deleted holder's account users are listed at once, to be
/// moved out of its account before it's deleted.
const REHOME_BATCH: u32 = 100;

fn invalid_input(errors: ValidationErrors) -> UserDeletionError {
    UserDeletionError::InvalidInput(errors.to_string())
}

/// Wraps another domain's failure as a [`UserDeletionError::Storage`],
/// prefixed with what was being attempted.
fn storage_err<E: std::fmt::Display>(
    context: impl std::fmt::Display,
) -> impl FnOnce(E) -> UserDeletionError {
    move |err| UserDeletionError::Storage(format!("{context}: {err}"))
}

/// The default [`UserDeletionService`]: checks the password through
/// `users`, then deletes through each domain owning a part of the user,
/// through an injected [`Transactor`] so it's all or nothing.
pub struct DefaultUserDeletionService {
    users: Arc<dyn UsersService>,
    accounts: Arc<dyn AccountsService>,
    sessions: Arc<dyn SessionsService>,
    scripts: Arc<dyn ScriptsService>,
    changelog: Arc<dyn changelog::Service>,
    transactor: Arc<dyn Transactor>,
}

impl DefaultUserDeletionService {
    pub fn new(
        users: Arc<dyn UsersService>,
        accounts: Arc<dyn AccountsService>,
        sessions: Arc<dyn SessionsService>,
        scripts: Arc<dyn ScriptsService>,
        changelog: Arc<dyn changelog::Service>,
        transactor: Arc<dyn Transactor>,
    ) -> Self {
        Self {
            users,
            accounts,
            sessions,
            scripts,
            changelog,
            transactor,
        }
    }

    async fn fetch_user(&self, user_id: Uuid) -> Result<User> {
        self.users
            .fetch_by_id(users::FetchUserById { user_id })
            .await
            .map_err(storage_err(format!("failed to fetch user {user_id}")))?
            .ok_or(UserDeletionError::NotFound)
    }

    /// Fetches `user_id`, refusing an admin: deleting the last one would
    /// leave the deployment without anyone to administer it, and an admin
    /// never deletes itself (see `admin::AdminService::delete_user`).
    async fn fetch_deletable_by_itself(&self, user_id: Uuid) -> Result<User> {
        let user = self.fetch_user(user_id).await?;
        if user.role() == Role::Admin {
            return Err(UserDeletionError::AdminUser);
        }
        Ok(user)
    }

    /// Moves each account user of `holder`'s account to a new account of
    /// its own (on the free plan, which it holds), taking what it stores
    /// along, so the account is left with `holder` alone. Runs inside the
    /// caller's unit of work. A page at a time: a moved user leaves the
    /// listing, so it always starts at 0.
    async fn rehome_account_users(&self, holder: &User) -> Result<()> {
        let account_id = holder.account_id();
        loop {
            let account_users = self
                .users
                .list(users::ListUsers {
                    offset: 0,
                    limit: REHOME_BATCH,
                    username_contains: None,
                    role: Some(Role::AccountUser),
                    plan_id: None,
                    account_id: Some(account_id),
                    sort: users::UserSort::CreatedAsc,
                })
                .await
                .map_err(storage_err(format!(
                    "failed to list the users of account {account_id}"
                )))?
                .users;
            if account_users.is_empty() {
                return Ok(());
            }
            for account_user in account_users {
                let user_id = account_user.id();
                self.users
                    .move_to_account(users::MoveToAccount {
                        user_id,
                        account_id: None,
                    })
                    .await
                    .map_err(storage_err(format!(
                        "failed to move user {user_id} out of account {account_id}"
                    )))?;
            }
        }
    }

    /// Deletes `user` and everything it holds. Runs inside the caller's
    /// unit of work. If it holds its account (see [`Role::holds_account`]),
    /// the account goes too, its account users each moved to an account of
    /// their own first; an account user's account is kept. Children first:
    /// every table below references `users`.
    async fn erase(&self, user: &User) -> Result<()> {
        let user_id = user.id();
        let account_id = user.account_id();
        let holds_account = user.role().holds_account();

        if holds_account {
            self.rehome_account_users(user).await?;
        }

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
        // Last of the children: sessions are soft-deleted, so rows elsewhere
        // may still name one (revoked or not), and their rows go only with
        // their user.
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
                UsersError::NotFound => UserDeletionError::NotFound,
                err => {
                    UserDeletionError::Storage(format!("failed to delete user {user_id}: {err}"))
                }
            })?;

        // What the user stored no longer counts against its account.
        self.accounts
            .release_size(accounts::ReleaseSize {
                account_id,
                delta_bytes: user.total_size(),
            })
            .await
            .map_err(storage_err(format!(
                "failed to release user {user_id}'s size from account {account_id}"
            )))?;

        if holds_account {
            // Empty now: its other users were moved out above.
            self.accounts
                .delete(accounts::DeleteAccount { account_id })
                .await
                .map_err(|err| match err {
                    AccountsError::HasUsers => UserDeletionError::Storage(format!(
                        "account {account_id} still has users other than its holder {user_id}, which aren't its account users"
                    )),
                    err => UserDeletionError::Storage(format!(
                        "failed to delete account {account_id} of its holder {user_id}: {err}"
                    )),
                })?;
        }
        Ok(())
    }
}

#[async_trait]
impl UserDeletionService for DefaultUserDeletionService {
    async fn start_delete_user(&self, input: StartDeleteUser) -> Result<(String, Vec<u8>)> {
        input.validate().map_err(invalid_input)?;
        let StartDeleteUser {
            user_id,
            opaque_request,
        } = input;

        // Refused before any password is asked: nothing an admin types
        // here could succeed.
        self.fetch_deletable_by_itself(user_id).await?;

        self.users
            .start_password_check(users::StartPasswordCheck {
                user_id,
                opaque_request,
            })
            .await
            .map_err(|err| match err {
                UsersError::NotFound => UserDeletionError::NotFound,
                UsersError::Validation(_) => {
                    UserDeletionError::InvalidInput("invalid opaque_request".to_string())
                }
                err => UserDeletionError::Storage(format!(
                    "failed to start the password check of user {user_id}: {err}"
                )),
            })
    }

    async fn finish_delete_user(&self, input: FinishDeleteUser) -> Result<()> {
        input.validate().map_err(invalid_input)?;
        let FinishDeleteUser {
            user_id,
            deletion_id,
            opaque_upload,
        } = input;

        self.users
            .finish_password_check(users::FinishPasswordCheck {
                user_id,
                login_id: deletion_id,
                opaque_upload,
            })
            .await
            .map_err(|err| match err {
                UsersError::InvalidCredentials => UserDeletionError::InvalidPassword,
                UsersError::Validation(_) => {
                    UserDeletionError::InvalidInput("invalid opaque_upload".to_string())
                }
                err => UserDeletionError::Storage(format!(
                    "failed to check the password of user {user_id}: {err}"
                )),
            })?;

        // Only marked here: the purge job erases it (see
        // `purge_deleted_users`). From now on, the user can no longer sign
        // in, and every session it had is closed, open streams included (at
        // their next session check).
        self.transactor
            .transaction(async {
                // Re-checked inside the unit of work: the user may have been
                // promoted since `start_delete_user`.
                self.fetch_deletable_by_itself(user_id).await?;
                self.users
                    .mark_deleted(users::MarkUserDeleted { user_id })
                    .await
                    .map_err(|err| match err {
                        UsersError::NotFound => UserDeletionError::NotFound,
                        err => UserDeletionError::Storage(format!(
                            "failed to mark user {user_id} deleted: {err}"
                        )),
                    })?;
                // Soft-deleted: the rows stay, for the purge to delete.
                self.sessions
                    .revoke_all_for_user(sessions::RevokeUserSessions { user_id })
                    .await
                    .map_err(storage_err(format!(
                        "failed to close the sessions of user {user_id}"
                    )))?;
                Ok(())
            })
            .await
    }

    async fn delete_user(&self, input: DeleteUserData) -> Result<()> {
        input.validate().map_err(invalid_input)?;
        let DeleteUserData { user_id } = input;

        self.transactor
            .transaction(async {
                let user = self.fetch_user(user_id).await?;
                self.erase(&user).await
            })
            .await
    }

    async fn purge_deleted_users(&self, input: PurgeDeletedUsers) -> Result<usize> {
        input.validate().map_err(invalid_input)?;
        let PurgeDeletedUsers { limit } = input;

        // Every marked user this pass tried without erasing, left out of
        // the next listings so they never hold back the users behind them.
        let mut skipped = Vec::new();
        let mut purged = 0;
        loop {
            let user_ids = self
                .users
                .list_deleted(users::ListDeletedUsers {
                    limit,
                    excluding: skipped.clone(),
                })
                .await
                .map_err(storage_err("failed to list the users marked deleted"))?;
            if user_ids.is_empty() {
                return Ok(purged);
            }

            for user_id in user_ids {
                // One unit of work per user, so one failing doesn't hold back
                // the others: it stays marked, and is tried again next pass.
                let erased = self
                    .transactor
                    .transaction(async {
                        match self.fetch_user(user_id).await {
                            Ok(user) if user.is_deleted() => self.erase(&user).await.map(|()| true),
                            // Unmarked can't happen; gone already is another
                            // pass (or an admin) having deleted it meanwhile.
                            Ok(_) | Err(UserDeletionError::NotFound) => Ok(false),
                            Err(err) => Err(err),
                        }
                    })
                    .await;
                match erased {
                    Ok(true) => purged += 1,
                    // Skipped too: were it still listed, the pass would never end.
                    Ok(false) => skipped.push(user_id),
                    Err(err) => {
                        tracing::error!(error = %err, %user_id, "failed to purge a deleted user");
                        skipped.push(user_id);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::accounts::MockAccountsService;
    use crate::domains::changelog::MockService as MockChangelogService;
    use crate::domains::scripts::{MockScriptsService, ScriptsError};
    use crate::domains::sessions::{MockSessionsService, SessionsError};
    use crate::domains::users::{FakeUser, MockUsersService};
    use crate::tools::transactor::FakeTransactor;
    use mockall::predicate::*;
    use std::time::UNIX_EPOCH;

    /// Every dependency of [`DefaultUserDeletionService`], as bare mocks
    /// each test sets its own expectations on.
    struct Mocks {
        users: MockUsersService,
        accounts: MockAccountsService,
        sessions: MockSessionsService,
        scripts: MockScriptsService,
        changelog: MockChangelogService,
    }

    impl Mocks {
        fn new() -> Self {
            Self {
                users: MockUsersService::new(),
                accounts: MockAccountsService::new(),
                sessions: MockSessionsService::new(),
                scripts: MockScriptsService::new(),
                changelog: MockChangelogService::new(),
            }
        }

        fn service(self, transactor: Arc<FakeTransactor>) -> DefaultUserDeletionService {
            DefaultUserDeletionService::new(
                Arc::new(self.users),
                Arc::new(self.accounts),
                Arc::new(self.sessions),
                Arc::new(self.scripts),
                Arc::new(self.changelog),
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

    /// Sets up every step of erasing `user` itself, children first, its
    /// size released from its account.
    fn expect_user_erased(mocks: &mut Mocks, user: &User) {
        let user_id = user.id();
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

    /// Expects the account users of `holder`'s account to be listed once
    /// per page in `pages`, in order, always from the first (each page is
    /// moved out before the next listing), and each of them moved to a new
    /// account of its own.
    fn expect_account_users_moved_out(
        users: &mut MockUsersService,
        holder: &User,
        pages: Vec<Vec<User>>,
    ) {
        let account_id = holder.account_id();
        for user in pages.iter().flatten() {
            users
                .expect_move_to_account()
                .with(eq(users::MoveToAccount {
                    user_id: user.id(),
                    account_id: None,
                }))
                .times(1)
                .return_once(|_| Ok(Uuid::now_v7()));
        }
        let calls = pages.len();
        let pages = std::sync::Mutex::new(std::collections::VecDeque::from(pages));
        users
            .expect_list()
            .withf(move |input| input.account_id == Some(account_id))
            .times(calls)
            .returning(move |input| {
                assert_eq!(
                    input,
                    users::ListUsers {
                        offset: 0,
                        limit: REHOME_BATCH,
                        username_contains: None,
                        role: Some(Role::AccountUser),
                        plan_id: None,
                        account_id: Some(account_id),
                        sort: users::UserSort::CreatedAsc,
                    }
                );
                let users = pages.lock().unwrap().pop_front().unwrap();
                Ok(users::UsersPage {
                    total: users.len() as u64,
                    users,
                })
            });
    }

    fn expect_account_deleted(accounts: &mut MockAccountsService, account_id: Uuid) {
        accounts
            .expect_delete()
            .with(eq(accounts::DeleteAccount { account_id }))
            .times(1)
            .return_once(|_| Ok(()));
    }

    /// Sets up every step of erasing `user`, whatever its role: a holder's
    /// account (without account users) is deleted with it, an account
    /// user's is kept (`MockAccountsService` fails the test if `delete` is
    /// called).
    fn expect_erasure(mocks: &mut Mocks, user: &User) {
        if user.role().holds_account() {
            expect_account_users_moved_out(&mut mocks.users, user, vec![Vec::new()]);
        }
        expect_user_erased(mocks, user);
        if user.role().holds_account() {
            expect_account_deleted(&mut mocks.accounts, user.account_id());
        }
    }

    fn finish_input(user: &User) -> FinishDeleteUser {
        FinishDeleteUser {
            user_id: user.id(),
            deletion_id: "the-deletion".to_string(),
            opaque_upload: b"the-upload".to_vec(),
        }
    }

    fn expect_password_check(
        users: &mut MockUsersService,
        user: &User,
        outcome: users::Result<()>,
    ) {
        users
            .expect_finish_password_check()
            .with(eq(users::FinishPasswordCheck {
                user_id: user.id(),
                login_id: "the-deletion".to_string(),
                opaque_upload: b"the-upload".to_vec(),
            }))
            .times(1)
            .return_once(move |_| outcome);
    }

    #[tokio::test]
    async fn deleting_a_holder_deletes_everything_it_owns_and_its_account_in_one_unit_of_work() {
        for role in [Role::AccountHolder, Role::Admin] {
            // Init
            let mut mocks = Mocks::new();
            let transactor = Arc::new(FakeTransactor::new());

            // Variables
            let user = FakeUser::new()
                .with_role(role)
                .with_total_size(1024)
                .build();

            // Mocks: no account user to move out.
            expect_user(&mut mocks.users, &user);
            expect_erasure(&mut mocks, &user);

            // Run
            mocks
                .service(transactor.clone())
                .delete_user(DeleteUserData { user_id: user.id() })
                .await
                .unwrap();

            // Asserts: one unit of work, its account deleted with it (see
            // `expect_erasure`).
            assert_eq!(transactor.commits(), 1, "{role}");
            assert_eq!(transactor.rollbacks(), 0, "{role}");
        }
    }

    #[tokio::test]
    async fn deleting_an_account_user_keeps_its_account() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let user = FakeUser::new()
            .with_role(Role::AccountUser)
            .with_total_size(1024)
            .build();

        // Mocks: its size released from its account, which nothing deletes
        // (nor lists the users of).
        expect_user(&mut mocks.users, &user);
        expect_user_erased(&mut mocks, &user);

        // Run
        mocks
            .service(transactor.clone())
            .delete_user(DeleteUserData { user_id: user.id() })
            .await
            .unwrap();

        // Asserts
        assert_eq!(transactor.commits(), 1);
        assert_eq!(transactor.rollbacks(), 0);
    }

    #[tokio::test]
    async fn deleting_a_holder_moves_each_of_its_account_users_to_an_account_of_its_own() {
        for count in [1, 2] {
            // Init
            let mut mocks = Mocks::new();
            let transactor = Arc::new(FakeTransactor::new());

            // Variables
            let holder = FakeUser::new().with_total_size(10).build();
            let account_users: Vec<_> = (0..count)
                .map(|_| {
                    FakeUser::new()
                        .with_role(Role::AccountUser)
                        .with_account_id(holder.account_id())
                        .build()
                })
                .collect();

            // Mocks: each moved out before the account is deleted, its
            // holder with it.
            expect_user(&mut mocks.users, &holder);
            expect_account_users_moved_out(
                &mut mocks.users,
                &holder,
                vec![account_users, Vec::new()],
            );
            expect_user_erased(&mut mocks, &holder);
            expect_account_deleted(&mut mocks.accounts, holder.account_id());

            // Run
            mocks
                .service(transactor.clone())
                .delete_user(DeleteUserData {
                    user_id: holder.id(),
                })
                .await
                .unwrap();

            // Asserts: all in one unit of work.
            assert_eq!(transactor.commits(), 1, "{count} account users");
            assert_eq!(transactor.rollbacks(), 0, "{count} account users");
        }
    }

    #[tokio::test]
    async fn deleting_a_holder_moves_its_account_users_out_a_page_at_a_time() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let holder = FakeUser::new().build();
        let page = |_| {
            FakeUser::new()
                .with_role(Role::AccountUser)
                .with_account_id(holder.account_id())
                .build()
        };

        // Mocks
        expect_user(&mut mocks.users, &holder);
        expect_account_users_moved_out(
            &mut mocks.users,
            &holder,
            vec![vec![page(0)], vec![page(1)], Vec::new()],
        );
        expect_user_erased(&mut mocks, &holder);
        expect_account_deleted(&mut mocks.accounts, holder.account_id());

        // Run
        mocks
            .service(transactor.clone())
            .delete_user(DeleteUserData {
                user_id: holder.id(),
            })
            .await
            .unwrap();

        // Asserts
        assert_eq!(transactor.commits(), 1);
    }

    #[tokio::test]
    async fn deleting_a_holder_deletes_nothing_if_an_account_user_cant_be_moved_out() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let holder = FakeUser::new().build();
        let moved = FakeUser::new()
            .with_role(Role::AccountUser)
            .with_account_id(holder.account_id())
            .build();
        let failing = FakeUser::new()
            .with_role(Role::AccountUser)
            .with_account_id(holder.account_id())
            .build();

        // Mocks: nothing of the holder is deleted, nor its account.
        expect_user(&mut mocks.users, &holder);
        let returned = vec![moved.clone(), failing.clone()];
        mocks.users.expect_list().times(1).return_once(move |_| {
            Ok(users::UsersPage {
                total: 2,
                users: returned,
            })
        });
        mocks
            .users
            .expect_move_to_account()
            .with(eq(users::MoveToAccount {
                user_id: moved.id(),
                account_id: None,
            }))
            .times(1)
            .return_once(|_| Ok(Uuid::now_v7()));
        mocks
            .users
            .expect_move_to_account()
            .with(eq(users::MoveToAccount {
                user_id: failing.id(),
                account_id: None,
            }))
            .times(1)
            .return_once(|_| Err(UsersError::Storage("boom".to_string())));

        // Run
        let err = mocks
            .service(transactor.clone())
            .delete_user(DeleteUserData {
                user_id: holder.id(),
            })
            .await
            .unwrap_err();

        // Asserts: the first move is rolled back with the rest.
        assert!(matches!(err, UserDeletionError::Storage(_)), "{err:?}");
        assert_eq!(transactor.commits(), 0);
        assert_eq!(transactor.rollbacks(), 1);
    }

    #[tokio::test]
    async fn deleting_a_holder_rolls_everything_back_if_its_account_cant_be_deleted() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let holder = FakeUser::new().build();

        // Mocks: e.g. a second holder in the account, which isn't moved out.
        expect_user(&mut mocks.users, &holder);
        expect_account_users_moved_out(&mut mocks.users, &holder, vec![Vec::new()]);
        expect_user_erased(&mut mocks, &holder);
        mocks
            .accounts
            .expect_delete()
            .times(1)
            .return_once(|_| Err(AccountsError::HasUsers));

        // Run
        let err = mocks
            .service(transactor.clone())
            .delete_user(DeleteUserData {
                user_id: holder.id(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, UserDeletionError::Storage(_)), "{err:?}");
        assert_eq!(transactor.commits(), 0);
        assert_eq!(transactor.rollbacks(), 1);
    }

    #[tokio::test]
    async fn deleting_a_user_rolls_everything_back_if_a_step_fails() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables: an account user, whose erasure starts at its scripts.
        let user = FakeUser::new().with_role(Role::AccountUser).build();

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
            .delete_user(DeleteUserData { user_id: user.id() })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, UserDeletionError::Storage(_)));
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
            .delete_user(DeleteUserData {
                user_id: Uuid::now_v7(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, UserDeletionError::NotFound));
        assert_eq!(transactor.rollbacks(), 1);
    }

    #[tokio::test]
    async fn starting_a_deletion_starts_the_users_password_check() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let user = FakeUser::new().build();

        // Mocks
        expect_user(&mut mocks.users, &user);
        mocks
            .users
            .expect_start_password_check()
            .with(eq(users::StartPasswordCheck {
                user_id: user.id(),
                opaque_request: b"the-request".to_vec(),
            }))
            .times(1)
            .return_once(|_| Ok(("the-deletion".to_string(), b"the-response".to_vec())));

        // Run
        let started = mocks
            .service(Arc::new(FakeTransactor::new()))
            .start_delete_user(StartDeleteUser {
                user_id: user.id(),
                opaque_request: b"the-request".to_vec(),
            })
            .await
            .unwrap();

        // Asserts
        assert_eq!(
            started,
            ("the-deletion".to_string(), b"the-response".to_vec())
        );
    }

    #[tokio::test]
    async fn an_admin_cant_start_deleting_itself() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let admin = FakeUser::new().with_role(Role::Admin).build();

        // Mocks: no password check is started.
        expect_user(&mut mocks.users, &admin);

        // Run
        let err = mocks
            .service(Arc::new(FakeTransactor::new()))
            .start_delete_user(StartDeleteUser {
                user_id: admin.id(),
                opaque_request: b"the-request".to_vec(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, UserDeletionError::AdminUser));
    }

    #[tokio::test]
    async fn finishing_a_deletion_with_the_right_password_marks_the_user_and_closes_its_sessions() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let user = FakeUser::new().build();

        // Mocks: no `expect_erasure`, the purge job erases it.
        expect_password_check(&mut mocks.users, &user, Ok(()));
        expect_user(&mut mocks.users, &user);
        mocks
            .users
            .expect_mark_deleted()
            .with(eq(users::MarkUserDeleted { user_id: user.id() }))
            .times(1)
            .return_once(|_| Ok(()));
        mocks
            .sessions
            .expect_revoke_all_for_user()
            .with(eq(sessions::RevokeUserSessions { user_id: user.id() }))
            .times(1)
            .return_once(|_| Ok(2));

        // Run
        mocks
            .service(transactor.clone())
            .finish_delete_user(finish_input(&user))
            .await
            .unwrap();

        // Asserts: both in one unit of work.
        assert_eq!(transactor.commits(), 1);
        assert_eq!(transactor.rollbacks(), 0);
    }

    #[tokio::test]
    async fn a_deletion_whose_sessions_cant_be_closed_marks_nothing() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let user = FakeUser::new().build();

        // Mocks
        expect_password_check(&mut mocks.users, &user, Ok(()));
        expect_user(&mut mocks.users, &user);
        mocks
            .users
            .expect_mark_deleted()
            .times(1)
            .return_once(|_| Ok(()));
        mocks
            .sessions
            .expect_revoke_all_for_user()
            .times(1)
            .return_once(|_| Err(SessionsError::Storage("boom".to_string())));

        // Run
        let err = mocks
            .service(transactor.clone())
            .finish_delete_user(finish_input(&user))
            .await
            .unwrap_err();

        // Asserts: the mark is rolled back with it.
        assert!(matches!(err, UserDeletionError::Storage(_)));
        assert_eq!(transactor.commits(), 0);
        assert_eq!(transactor.rollbacks(), 1);
    }

    #[tokio::test]
    async fn finishing_a_deletion_with_the_wrong_password_deletes_nothing() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let user = FakeUser::new().build();

        // Mocks: nothing past the password check.
        expect_password_check(&mut mocks.users, &user, Err(UsersError::InvalidCredentials));

        // Run
        let err = mocks
            .service(transactor.clone())
            .finish_delete_user(finish_input(&user))
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, UserDeletionError::InvalidPassword));
        assert_eq!(transactor.commits() + transactor.rollbacks(), 0);
    }

    #[tokio::test]
    async fn a_user_promoted_to_admin_meanwhile_deletes_nothing() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let admin = FakeUser::new().with_role(Role::Admin).build();

        // Mocks: nothing is marked.
        expect_password_check(&mut mocks.users, &admin, Ok(()));
        expect_user(&mut mocks.users, &admin);

        // Run
        let err = mocks
            .service(transactor.clone())
            .finish_delete_user(finish_input(&admin))
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, UserDeletionError::AdminUser));
        assert_eq!(transactor.rollbacks(), 1);
    }

    #[tokio::test]
    async fn an_oversized_opaque_message_is_invalid_input() {
        // No expectations: nothing is checked or deleted.
        let user = FakeUser::new().build();

        let err = Mocks::new()
            .service(Arc::new(FakeTransactor::new()))
            .finish_delete_user(FinishDeleteUser {
                opaque_upload: vec![0; 4097],
                ..finish_input(&user)
            })
            .await
            .unwrap_err();

        assert!(matches!(err, UserDeletionError::InvalidInput(_)));
    }

    /// Expects the pass's listings, in order: each one excluding the users
    /// in its first element, and answering those in its second.
    fn expect_listings(
        users: &mut MockUsersService,
        limit: u32,
        listings: Vec<(Vec<Uuid>, Vec<Uuid>)>,
    ) {
        let calls = listings.len();
        let listings = std::sync::Mutex::new(std::collections::VecDeque::from(listings));
        users
            .expect_list_deleted()
            .times(calls)
            .returning(move |input| {
                let (excluding, marked) = listings.lock().unwrap().pop_front().unwrap();
                assert_eq!(input, users::ListDeletedUsers { limit, excluding });
                Ok(marked)
            });
    }

    /// Expects a pass listing `marked` once, then nothing more, excluding
    /// `skipped` (the users it didn't erase).
    fn expect_marked(
        users: &mut MockUsersService,
        limit: u32,
        marked: Vec<Uuid>,
        skipped: Vec<Uuid>,
    ) {
        expect_listings(
            users,
            limit,
            vec![(Vec::new(), marked), (skipped, Vec::new())],
        );
    }

    #[tokio::test]
    async fn purging_erases_every_user_marked_deleted_each_in_its_own_unit_of_work() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let first = FakeUser::new().with_deleted_at(UNIX_EPOCH).build();
        let second = FakeUser::new().with_deleted_at(UNIX_EPOCH).build();

        // Mocks
        expect_marked(
            &mut mocks.users,
            10,
            vec![first.id(), second.id()],
            Vec::new(),
        );
        expect_user(&mut mocks.users, &first);
        expect_user(&mut mocks.users, &second);
        expect_erasure(&mut mocks, &first);
        expect_erasure(&mut mocks, &second);

        // Run
        let purged = mocks
            .service(transactor.clone())
            .purge_deleted_users(PurgeDeletedUsers { limit: 10 })
            .await
            .unwrap();

        // Asserts: each user's own unit of work (their accounts go with
        // them, see `expect_erasure`).
        assert_eq!(purged, 2);
        assert_eq!(transactor.commits(), 2);
        assert_eq!(transactor.rollbacks(), 0);
    }

    #[tokio::test]
    async fn purging_goes_on_past_a_user_it_fails_to_erase() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let failing = FakeUser::new()
            .with_role(Role::AccountUser)
            .with_deleted_at(UNIX_EPOCH)
            .build();
        let erased = FakeUser::new().with_deleted_at(UNIX_EPOCH).build();

        // Mocks: `failing`'s erasure stops at its scripts.
        expect_marked(
            &mut mocks.users,
            10,
            vec![failing.id(), erased.id()],
            vec![failing.id()],
        );
        expect_user(&mut mocks.users, &failing);
        mocks
            .scripts
            .expect_delete_all_for_user()
            .with(eq(scripts::DeleteUserScripts {
                user_id: failing.id(),
            }))
            .times(1)
            .return_once(|_| Err(ScriptsError::Storage("boom".to_string())));
        expect_user(&mut mocks.users, &erased);
        expect_erasure(&mut mocks, &erased);

        // Run
        let purged = mocks
            .service(transactor.clone())
            .purge_deleted_users(PurgeDeletedUsers { limit: 10 })
            .await
            .unwrap();

        // Asserts: `failing`'s unit rolled back, `erased`'s committed.
        assert_eq!(purged, 1);
        assert_eq!(transactor.rollbacks(), 1);
        assert_eq!(transactor.commits(), 1);
    }

    #[tokio::test]
    async fn purging_lists_past_a_whole_page_of_users_it_fails_to_erase() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let failing = FakeUser::new()
            .with_role(Role::AccountUser)
            .with_deleted_at(UNIX_EPOCH)
            .build();
        let erased = FakeUser::new().with_deleted_at(UNIX_EPOCH).build();

        // Mocks: pages of one, `failing` filling the first; the next ones
        // leave it out, so `erased` behind it is reached in the same pass.
        expect_listings(
            &mut mocks.users,
            1,
            vec![
                (Vec::new(), vec![failing.id()]),
                (vec![failing.id()], vec![erased.id()]),
                (vec![failing.id()], Vec::new()),
            ],
        );
        expect_user(&mut mocks.users, &failing);
        mocks
            .scripts
            .expect_delete_all_for_user()
            .with(eq(scripts::DeleteUserScripts {
                user_id: failing.id(),
            }))
            .times(1)
            .return_once(|_| Err(ScriptsError::Storage("boom".to_string())));
        expect_user(&mut mocks.users, &erased);
        expect_erasure(&mut mocks, &erased);

        // Run
        let purged = mocks
            .service(transactor.clone())
            .purge_deleted_users(PurgeDeletedUsers { limit: 1 })
            .await
            .unwrap();

        // Asserts
        assert_eq!(purged, 1);
        assert_eq!(transactor.rollbacks(), 1);
    }

    #[tokio::test]
    async fn purging_skips_a_user_deleted_meanwhile() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let user_id = Uuid::now_v7();

        // Mocks: nothing is erased.
        expect_marked(&mut mocks.users, 10, vec![user_id], vec![user_id]);
        mocks
            .users
            .expect_fetch_by_id()
            .times(1)
            .return_once(|_| Ok(None));

        // Run
        let purged = mocks
            .service(transactor.clone())
            .purge_deleted_users(PurgeDeletedUsers { limit: 10 })
            .await
            .unwrap();

        // Asserts
        assert_eq!(purged, 0);
        assert_eq!(transactor.rollbacks(), 0);
    }

    #[tokio::test]
    async fn purging_never_erases_a_user_not_marked_deleted() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let user = FakeUser::new().build();

        // Mocks: nothing is erased.
        expect_marked(&mut mocks.users, 10, vec![user.id()], vec![user.id()]);
        expect_user(&mut mocks.users, &user);

        // Run
        let purged = mocks
            .service(transactor.clone())
            .purge_deleted_users(PurgeDeletedUsers { limit: 10 })
            .await
            .unwrap();

        // Asserts
        assert_eq!(purged, 0);
    }

    #[tokio::test]
    async fn purging_rejects_a_limit_out_of_range() {
        for limit in [0, users::MAX_LIST_DELETED_LIMIT + 1] {
            // Init: no expectations, invalid input lists nothing.
            let mocks = Mocks::new();
            let transactor = Arc::new(FakeTransactor::new());

            // Run
            let err = mocks
                .service(transactor)
                .purge_deleted_users(PurgeDeletedUsers { limit })
                .await
                .unwrap_err();

            // Asserts
            assert!(
                matches!(err, UserDeletionError::InvalidInput(_)),
                "limit {limit}"
            );
        }
    }
}
