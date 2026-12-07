use std::sync::Arc;

use async_trait::async_trait;
use uuid::Uuid;
use validator::{Validate, ValidationErrors};

use crate::domains::accounts::{self, AccountsError, AccountsService};
use crate::domains::attributes::{self, AttributesService};
use crate::domains::changelog;
use crate::domains::scripts::{self, ScriptsService};
use crate::domains::sessions::{self, SessionsService};
use crate::domains::users::{self, Role, User, UsersError, UsersService};
use crate::tools::transactor::Transactor;

use super::{
    AccountDeletionError, AccountDeletionService, DeleteUserData, FinishDeleteAccount,
    PurgeDeletedAccounts, Result, StartDeleteAccount,
};

fn invalid_input(errors: ValidationErrors) -> AccountDeletionError {
    AccountDeletionError::InvalidInput(errors.to_string())
}

/// Wraps another domain's failure as an [`AccountDeletionError::Storage`],
/// prefixed with what was being attempted.
fn storage_err<E: std::fmt::Display>(
    context: impl std::fmt::Display,
) -> impl FnOnce(E) -> AccountDeletionError {
    move |err| AccountDeletionError::Storage(format!("{context}: {err}"))
}

/// The default [`AccountDeletionService`]: checks the password through
/// `users`, then deletes through each domain owning a part of the user,
/// through an injected [`Transactor`] so it's all or nothing.
pub struct DefaultAccountDeletionService {
    users: Arc<dyn UsersService>,
    accounts: Arc<dyn AccountsService>,
    sessions: Arc<dyn SessionsService>,
    scripts: Arc<dyn ScriptsService>,
    changelog: Arc<dyn changelog::Service>,
    attributes: Arc<dyn AttributesService>,
    transactor: Arc<dyn Transactor>,
}

impl DefaultAccountDeletionService {
    pub fn new(
        users: Arc<dyn UsersService>,
        accounts: Arc<dyn AccountsService>,
        sessions: Arc<dyn SessionsService>,
        scripts: Arc<dyn ScriptsService>,
        changelog: Arc<dyn changelog::Service>,
        attributes: Arc<dyn AttributesService>,
        transactor: Arc<dyn Transactor>,
    ) -> Self {
        Self {
            users,
            accounts,
            sessions,
            scripts,
            changelog,
            attributes,
            transactor,
        }
    }

    async fn fetch_user(&self, user_id: Uuid) -> Result<User> {
        self.users
            .fetch_by_id(users::FetchUserById { user_id })
            .await
            .map_err(storage_err(format!("failed to fetch user {user_id}")))?
            .ok_or(AccountDeletionError::NotFound)
    }

    /// Fetches `user_id`, refusing an admin: deleting the last one would
    /// leave the deployment without anyone to administer it, and an admin
    /// is never deleted by itself (see `admin::AdminService::delete_user`).
    async fn fetch_deletable_by_itself(&self, user_id: Uuid) -> Result<User> {
        let user = self.fetch_user(user_id).await?;
        if user.role() == Role::Admin {
            return Err(AccountDeletionError::AdminAccount);
        }
        Ok(user)
    }

    /// Deletes `user` and everything it holds. Runs inside the caller's
    /// unit of work. Children first: every table below references `users`.
    async fn erase(&self, user: &User) -> Result<()> {
        let user_id = user.id();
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
                UsersError::NotFound => AccountDeletionError::NotFound,
                err => {
                    AccountDeletionError::Storage(format!("failed to delete user {user_id}: {err}"))
                }
            })?;

        // What the user stored no longer counts against its account, in
        // case the account outlives it.
        self.accounts
            .release_size(accounts::ReleaseSize {
                account_id,
                delta_bytes: user.total_size(),
            })
            .await
            .map_err(storage_err(format!(
                "failed to release user {user_id}'s size from account {account_id}"
            )))?;

        // Nested, so the failed `DELETE` an account that still has users
        // makes only rolls back to its own savepoint, rather than aborting
        // the whole unit of work. Every account has a single user today, so
        // this always deletes it. If another user ever kept it alive, it
        // would keep pointing at the deleted user as its principal.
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
            Err(err) => Err(AccountDeletionError::Storage(format!(
                "failed to delete account {account_id}: {err}"
            ))),
        }
    }
}

#[async_trait]
impl AccountDeletionService for DefaultAccountDeletionService {
    async fn start_delete_account(&self, input: StartDeleteAccount) -> Result<(String, Vec<u8>)> {
        input.validate().map_err(invalid_input)?;
        let StartDeleteAccount {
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
                UsersError::NotFound => AccountDeletionError::NotFound,
                UsersError::Validation(_) => {
                    AccountDeletionError::InvalidInput("invalid opaque_request".to_string())
                }
                err => AccountDeletionError::Storage(format!(
                    "failed to start the password check of user {user_id}: {err}"
                )),
            })
    }

    async fn finish_delete_account(&self, input: FinishDeleteAccount) -> Result<()> {
        input.validate().map_err(invalid_input)?;
        let FinishDeleteAccount {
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
                UsersError::InvalidCredentials => AccountDeletionError::InvalidPassword,
                UsersError::Validation(_) => {
                    AccountDeletionError::InvalidInput("invalid opaque_upload".to_string())
                }
                err => AccountDeletionError::Storage(format!(
                    "failed to check the password of user {user_id}: {err}"
                )),
            })?;

        // Only marked here: the purge job erases it (see
        // `purge_deleted_accounts`). From now on, the user can no longer sign
        // in, and every session it had is closed, open streams included (at
        // their next session check).
        self.transactor
            .transaction(async {
                // Re-checked inside the unit of work: the user may have been
                // promoted since `start_delete_account`.
                self.fetch_deletable_by_itself(user_id).await?;
                self.users
                    .mark_deleted(users::MarkUserDeleted { user_id })
                    .await
                    .map_err(|err| match err {
                        UsersError::NotFound => AccountDeletionError::NotFound,
                        err => AccountDeletionError::Storage(format!(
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

    async fn purge_deleted_accounts(&self, input: PurgeDeletedAccounts) -> Result<usize> {
        input.validate().map_err(invalid_input)?;
        let PurgeDeletedAccounts { limit } = input;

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
                            Ok(_) | Err(AccountDeletionError::NotFound) => Ok(false),
                            Err(err) => Err(err),
                        }
                    })
                    .await;
                match erased {
                    Ok(true) => purged += 1,
                    // Skipped too: were it still listed, the pass would never end.
                    Ok(false) => skipped.push(user_id),
                    Err(err) => {
                        tracing::error!(error = %err, %user_id, "failed to purge a deleted account");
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
    use crate::domains::attributes::MockAttributesService;
    use crate::domains::changelog::MockService as MockChangelogService;
    use crate::domains::scripts::{MockScriptsService, ScriptsError};
    use crate::domains::sessions::{MockSessionsService, SessionsError};
    use crate::domains::users::{FakeUser, MockUsersService};
    use crate::tools::transactor::FakeTransactor;
    use mockall::predicate::*;
    use std::time::UNIX_EPOCH;

    /// Every dependency of [`DefaultAccountDeletionService`], as bare mocks
    /// each test sets its own expectations on.
    struct Mocks {
        users: MockUsersService,
        accounts: MockAccountsService,
        sessions: MockSessionsService,
        scripts: MockScriptsService,
        changelog: MockChangelogService,
        attributes: MockAttributesService,
    }

    impl Mocks {
        fn new() -> Self {
            Self {
                users: MockUsersService::new(),
                accounts: MockAccountsService::new(),
                sessions: MockSessionsService::new(),
                scripts: MockScriptsService::new(),
                changelog: MockChangelogService::new(),
                attributes: MockAttributesService::new(),
            }
        }

        fn service(self, transactor: Arc<FakeTransactor>) -> DefaultAccountDeletionService {
            DefaultAccountDeletionService::new(
                Arc::new(self.users),
                Arc::new(self.accounts),
                Arc::new(self.sessions),
                Arc::new(self.scripts),
                Arc::new(self.changelog),
                Arc::new(self.attributes),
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

    /// Sets up every step of erasing `user`, the account's deletion
    /// answering `account_deleted`.
    fn expect_erasure(
        mocks: &mut Mocks,
        user: &User,
        account_deleted: std::result::Result<(), AccountsError>,
    ) {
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
        mocks
            .accounts
            .expect_delete()
            .with(eq(accounts::DeleteAccount {
                account_id: user.account_id(),
            }))
            .times(1)
            .return_once(move |_| account_deleted);
    }

    fn finish_input(user: &User) -> FinishDeleteAccount {
        FinishDeleteAccount {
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
    async fn deletes_a_user_everything_it_owns_and_its_account_in_one_unit_of_work() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let user = FakeUser::new().with_total_size(1024).build();

        // Mocks
        expect_user(&mut mocks.users, &user);
        expect_erasure(&mut mocks, &user, Ok(()));

        // Run
        mocks
            .service(transactor.clone())
            .delete_user(DeleteUserData { user_id: user.id() })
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
        expect_user(&mut mocks.users, &user);
        expect_erasure(&mut mocks, &user, Err(AccountsError::HasUsers));

        // Run
        mocks
            .service(transactor.clone())
            .delete_user(DeleteUserData { user_id: user.id() })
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
            .delete_user(DeleteUserData { user_id: user.id() })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AccountDeletionError::Storage(_)));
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
        assert!(matches!(err, AccountDeletionError::NotFound));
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
            .start_delete_account(StartDeleteAccount {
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
    async fn an_admin_cant_start_deleting_its_own_account() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let admin = FakeUser::new().with_role(Role::Admin).build();

        // Mocks: no password check is started.
        expect_user(&mut mocks.users, &admin);

        // Run
        let err = mocks
            .service(Arc::new(FakeTransactor::new()))
            .start_delete_account(StartDeleteAccount {
                user_id: admin.id(),
                opaque_request: b"the-request".to_vec(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AccountDeletionError::AdminAccount));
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
            .finish_delete_account(finish_input(&user))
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
            .finish_delete_account(finish_input(&user))
            .await
            .unwrap_err();

        // Asserts: the mark is rolled back with it.
        assert!(matches!(err, AccountDeletionError::Storage(_)));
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
            .finish_delete_account(finish_input(&user))
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AccountDeletionError::InvalidPassword));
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
            .finish_delete_account(finish_input(&admin))
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, AccountDeletionError::AdminAccount));
        assert_eq!(transactor.rollbacks(), 1);
    }

    #[tokio::test]
    async fn an_oversized_opaque_message_is_invalid_input() {
        // No expectations: nothing is checked or deleted.
        let user = FakeUser::new().build();

        let err = Mocks::new()
            .service(Arc::new(FakeTransactor::new()))
            .finish_delete_account(FinishDeleteAccount {
                opaque_upload: vec![0; 4097],
                ..finish_input(&user)
            })
            .await
            .unwrap_err();

        assert!(matches!(err, AccountDeletionError::InvalidInput(_)));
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
        expect_erasure(&mut mocks, &first, Ok(()));
        expect_erasure(&mut mocks, &second, Ok(()));

        // Run
        let purged = mocks
            .service(transactor.clone())
            .purge_deleted_accounts(PurgeDeletedAccounts { limit: 10 })
            .await
            .unwrap();

        // Asserts: each user's unit of work and its account's savepoint.
        assert_eq!(purged, 2);
        assert_eq!(transactor.commits(), 4);
        assert_eq!(transactor.rollbacks(), 0);
    }

    #[tokio::test]
    async fn purging_goes_on_past_a_user_it_fails_to_erase() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let failing = FakeUser::new().with_deleted_at(UNIX_EPOCH).build();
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
        expect_erasure(&mut mocks, &erased, Ok(()));

        // Run
        let purged = mocks
            .service(transactor.clone())
            .purge_deleted_accounts(PurgeDeletedAccounts { limit: 10 })
            .await
            .unwrap();

        // Asserts: `failing`'s unit rolled back, `erased`'s committed.
        assert_eq!(purged, 1);
        assert_eq!(transactor.rollbacks(), 1);
        assert_eq!(transactor.commits(), 2);
    }

    #[tokio::test]
    async fn purging_lists_past_a_whole_page_of_users_it_fails_to_erase() {
        // Init
        let mut mocks = Mocks::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let failing = FakeUser::new().with_deleted_at(UNIX_EPOCH).build();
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
        expect_erasure(&mut mocks, &erased, Ok(()));

        // Run
        let purged = mocks
            .service(transactor.clone())
            .purge_deleted_accounts(PurgeDeletedAccounts { limit: 1 })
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
            .purge_deleted_accounts(PurgeDeletedAccounts { limit: 10 })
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
            .purge_deleted_accounts(PurgeDeletedAccounts { limit: 10 })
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
                .purge_deleted_accounts(PurgeDeletedAccounts { limit })
                .await
                .unwrap_err();

            // Asserts
            assert!(
                matches!(err, AccountDeletionError::InvalidInput(_)),
                "limit {limit}"
            );
        }
    }
}
