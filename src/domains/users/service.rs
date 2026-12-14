use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use validator::Validate;

use crate::domains::accounts::{
    AccountsError, AccountsService, AddSize, FetchAccountPlan, NewAccount, ReleaseSize, ReserveSize,
};
use crate::domains::errors::{self, ErrorsService};
use crate::domains::plans::{ADMIN_PLAN_ID, FREE_PLAN_ID};
use crate::domains::sessions::{
    ListMyAccountSessions, ListUserSessions, NewSession, RevokeSessionById, RevokeUserSessions,
    Session, SessionsError, SessionsService,
};
use crate::tools::clock::ClockProvider;
use crate::tools::opaque::{OpaqueError, OpaqueServer};
use crate::tools::transactor::Transactor;
use crate::tools::uuid::UuidProvider;

use super::{
    AddToTotalSize, AdminBootstrap, DeleteRecoveryKey, DeleteUser, FetchByUsername,
    FetchRecoveryKeyStatus, FetchUserById, FinishChangePassword, FinishLogin, FinishPasswordCheck,
    FinishRecovery, ListDeletedUsers, ListSessions, ListUsers, LoggedInUser, LoginOutcome,
    MarkUserDeleted, MoveToAccount, NewUser, RecoveryKey, RecoveryStarted, RemoveFromTotalSize,
    Result, RevokeSession, Role, SessionLimitReached, SetRecoveryKey, SetRole, StartChangePassword,
    StartLogin, StartPasswordCheck, StartRecovery, StartRegistration, User, UsersError, UsersPage,
    UsersService, UsersStats, storage_postgres::UsersStorage,
};

/// Runs `input` through `errors_service`, turning any non-empty
/// [`errors::ErrorDetails::ValidationError`] into a
/// [`UsersError::Validation`]. `ErrorsService::validate` always returns an
/// `errors::Error` with `ErrorType::Validation`, even for valid input (with
/// an empty field-error list) — so the field-error list, not the presence of
/// the `Error` itself, is what decides success here.
fn validate(errors_service: &dyn ErrorsService, input: &dyn Validate) -> Result<()> {
    let error = errors_service.validate(input);

    match &error.details {
        Some(errors::ErrorDetails::ValidationError(field_errors)) if field_errors.is_empty() => {
            Ok(())
        }
        _ => Err(UsersError::Validation(error)),
    }
}

/// Turns `err`, from handing the client's `field` to the OPAQUE server,
/// into a [`UsersError`]: a message that doesn't deserialize is the
/// caller's fault, a [`UsersError::Validation`] naming `field`, so it's
/// neither logged as a server fault nor answered as one; anything else is.
fn opaque_err(context: &str, field: &str, err: OpaqueError) -> UsersError {
    match err {
        OpaqueError::InvalidMessage(_) => UsersError::Validation(errors::Error {
            code: errors::ErrorType::Validation,
            details: Some(errors::ErrorDetails::ValidationError(vec![
                errors::FieldError {
                    field: field.to_string(),
                    code: errors::ErrorCode::InvalidFormat,
                },
            ])),
        }),
        err => UsersError::Storage(format!("{context}: {err}")),
    }
}

/// The digest persisted in place of a recovery key's auth key (see
/// [`SetRecoveryKey::recovery_auth_key`]). A plain, fast hash is enough: the
/// auth key is 256 bits derived from a random BIP39 mnemonic, not a
/// password, so there's nothing to brute-force out of a leaked digest.
fn recovery_verifier(recovery_auth_key: &[u8]) -> Vec<u8> {
    Sha256::digest(recovery_auth_key).to_vec()
}

/// Protocol state accumulated by `start_login`, round-tripped back through
/// `finish_login` via the `login_id` handle returned to the caller. Kept
/// in-memory only, never persisted: it's meaningless across a restart, and
/// each entry is consumed at most once, by whichever `finish_login` call
/// names its `login_id` first.
struct PendingLogin {
    username: String,
    /// The user a `start_password_check` was for, `None` for a
    /// `start_login`: each `finish_*` only takes its own kind, so a password
    /// check never opens a session.
    password_check_of: Option<uuid::Uuid>,
    opaque_state: Vec<u8>,
    /// When `start_login` created it: a monotonic instant rather than the
    /// injected clock, since the entry only ever lives in this process's
    /// memory and must not outlive [`PENDING_LOGIN_TTL`] when the wall
    /// clock jumps.
    started_at: Instant,
}

/// How long a `start_login` waits for its `finish_login`. The client only
/// runs its key stretching (Argon2id, 64 MiB) in between, so a few seconds
/// on a slow phone; anything older is abandoned.
const PENDING_LOGIN_TTL: Duration = Duration::from_secs(5 * 60);

/// The most logins waiting for their `finish_login` at once. `start_login`
/// is unauthenticated, so without a bound a client looping on it grows the
/// map until the process runs out of memory. At the bound the oldest is
/// evicted rather than the new one refused, so a flood can't lock every
/// user out for a whole [`PENDING_LOGIN_TTL`]: it would have to outpace a
/// real user's few seconds between their two calls.
const MAX_PENDING_LOGINS: usize = 10_000;

/// The default [`UsersService`] implementation: drives the server side of
/// the OPAQUE registration/login exchange through an injected
/// [`OpaqueServer`] and generates user ids, delegating persistence to an
/// injected [`UsersStorage`] and account creation to an injected
/// [`AccountsService`], grouping multi-step writes through an injected
/// [`Transactor`].
pub struct DefaultUsersService {
    storage: Arc<dyn UsersStorage>,
    uuid_provider: Arc<dyn UuidProvider>,
    sessions: Arc<dyn SessionsService>,
    accounts: Arc<dyn AccountsService>,
    clock_provider: Arc<dyn ClockProvider>,
    opaque: Arc<dyn OpaqueServer>,
    errors_service: Arc<dyn ErrorsService>,
    transactor: Arc<dyn Transactor>,
    pending_logins: Mutex<HashMap<String, PendingLogin>>,
    /// [`PENDING_LOGIN_TTL`] and [`MAX_PENDING_LOGINS`], overridable by
    /// tests.
    pending_login_ttl: Duration,
    max_pending_logins: usize,
    admin_bootstrap: AdminBootstrap,
}

impl DefaultUsersService {
    // One argument per injected dependency, like every other service.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        storage: Arc<dyn UsersStorage>,
        uuid_provider: Arc<dyn UuidProvider>,
        sessions: Arc<dyn SessionsService>,
        accounts: Arc<dyn AccountsService>,
        clock_provider: Arc<dyn ClockProvider>,
        opaque: Arc<dyn OpaqueServer>,
        errors_service: Arc<dyn ErrorsService>,
        transactor: Arc<dyn Transactor>,
        admin_bootstrap: AdminBootstrap,
    ) -> Self {
        Self {
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
            errors_service,
            transactor,
            pending_logins: Mutex::new(HashMap::new()),
            pending_login_ttl: PENDING_LOGIN_TTL,
            max_pending_logins: MAX_PENDING_LOGINS,
            admin_bootstrap,
        }
    }

    /// Overrides [`PENDING_LOGIN_TTL`] and [`MAX_PENDING_LOGINS`].
    #[cfg(test)]
    fn with_pending_login_limits(mut self, ttl: Duration, max: usize) -> Self {
        self.pending_login_ttl = ttl;
        self.max_pending_logins = max;
        self
    }

    /// Locks the pending logins. A panic while the lock was held leaves the
    /// map whole (every change to it is a single insert, remove or retain),
    /// so a poisoned lock is recovered instead of failing every later login.
    fn pending_logins(&self) -> std::sync::MutexGuard<'_, HashMap<String, PendingLogin>> {
        self.pending_logins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Stores `login` under `login_id`, first dropping every expired
    /// pending login, then the oldest ones while the map is still full.
    fn add_pending_login(&self, login_id: String, login: PendingLogin) {
        let mut pending = self.pending_logins();
        let ttl = self.pending_login_ttl;
        pending.retain(|_, login| login.started_at.elapsed() < ttl);
        while pending.len() >= self.max_pending_logins {
            let oldest = pending
                .iter()
                .min_by_key(|(_, login)| login.started_at)
                .map(|(id, _)| id.clone());
            let Some(oldest) = oldest else { break };
            pending.remove(&oldest);
        }
        pending.insert(login_id, login);
    }

    /// Takes the pending login stored under `login_id` (single-use: it's
    /// gone whatever happens next), or `None` if there's none or it has
    /// expired.
    fn take_pending_login(&self, login_id: &str) -> Option<PendingLogin> {
        let login = self.pending_logins().remove(login_id)?;
        (login.started_at.elapsed() < self.pending_login_ttl).then_some(login)
    }

    /// Checks `recovery_auth_key` against `username`'s recovery key,
    /// returning the user and its recovery key if it matches. Every way of
    /// failing — unknown username, no recovery key, wrong key — is the same
    /// [`UsersError::InvalidCredentials`], so a caller can't tell them apart.
    async fn check_recovery_key(
        &self,
        username: &str,
        recovery_auth_key: &[u8],
    ) -> Result<(User, RecoveryKey)> {
        let user = self
            .storage
            .fetch_by_username(username)
            .await?
            .ok_or(UsersError::InvalidCredentials)?;

        let recovery_key = self
            .storage
            .fetch_recovery_key(user.id())
            .await?
            .ok_or(UsersError::InvalidCredentials)?;

        let matches: bool = recovery_key
            .verifier
            .ct_eq(&recovery_verifier(recovery_auth_key))
            .into();
        if !matches {
            return Err(UsersError::InvalidCredentials);
        }

        Ok((user, recovery_key))
    }
}

#[async_trait]
impl UsersService for DefaultUsersService {
    async fn start_registration(&self, input: StartRegistration) -> Result<Vec<u8>> {
        validate(self.errors_service.as_ref(), &input)?;
        let StartRegistration {
            username,
            opaque_request,
        } = input;

        self.opaque
            .registration_start(username.as_bytes(), &opaque_request)
            .map_err(|err| opaque_err("failed to start registration", "opaque_request", err))
    }

    async fn finish_registration(&self, new_user: NewUser) -> Result<LoggedInUser> {
        validate(self.errors_service.as_ref(), &new_user)?;
        let NewUser {
            username,
            opaque_upload,
            device_name,
            encrypted_master_key,
            language,
        } = new_user;

        // Already checked by the `validate` call above (`valid_language`),
        // so this can't fail in practice.
        let language = language.parse().map_err(|_| {
            UsersError::Validation(errors::Error {
                code: errors::ErrorType::Validation,
                details: Some(errors::ErrorDetails::ValidationError(vec![
                    errors::FieldError {
                        field: "language".to_string(),
                        code: errors::ErrorCode::InvalidFormat,
                    },
                ])),
            })
        })?;

        let opaque_record = self
            .opaque
            .registration_finish(&opaque_upload)
            .map_err(|err| opaque_err("failed to finish registration", "opaque_upload", err))?;

        // Everything below runs in one transaction, so a failure at any
        // step (e.g. the username turning out to be taken) leaves no
        // account, user, or session behind. It also makes the first-user
        // promotion's count-then-insert atomic: no other registration can
        // interleave between the two.
        self.transactor
            .transaction(async {
                // "Alice" next to "alice" would pass for the same person
                // wherever usernames are shown. Checked here rather than by
                // a unique index, which accounts registered before this
                // check could violate; units of work are serialized, so no
                // other registration can slip in between.
                if self
                    .storage
                    .username_exists_ignoring_case(&username)
                    .await?
                {
                    return Err(UsersError::UsernameTaken);
                }

                // Only the account `admin_bootstrap` names is made an admin,
                // its account put on the admin plan.
                let is_admin = match &self.admin_bootstrap {
                    AdminBootstrap::Nobody => false,
                    AdminBootstrap::Username(admin) => *admin == username,
                    AdminBootstrap::FirstUser => self.storage.count().await? == 0,
                };
                let (role, plan_id) = if is_admin {
                    (Role::Admin, ADMIN_PLAN_ID)
                } else {
                    (Role::AccountHolder, FREE_PLAN_ID)
                };

                // Every user belongs to an account, and a newly registered
                // user always gets a fresh one it holds, as principal. The
                // account is created first since `users.account_id`
                // references it, which is why the user's id is generated up
                // front.
                let user_id = self.uuid_provider.generate();
                let account = self
                    .accounts
                    .create(NewAccount {
                        principal_user_id: user_id,
                        plan_id: plan_id.to_string(),
                    })
                    .await
                    .map_err(|err| {
                        UsersError::Storage(format!("failed to create account: {err}"))
                    })?;

                let user = User {
                    id: user_id,
                    username,
                    opaque_record,
                    encrypted_master_key,
                    total_size: 0,
                    language,
                    created_at: self.clock_provider.now(),
                    role,
                    account_id: account.id(),
                    deleted_at: None,
                };

                self.storage.insert(&user).await?;

                let session = self
                    .sessions
                    .create(NewSession {
                        user_id: user.id(),
                        name: device_name,
                        admin: false,
                    })
                    .await
                    .map_err(|err| UsersError::Storage(format!("failed to open session: {err}")))?;

                Ok(LoggedInUser { user, session })
            })
            .await
    }

    async fn fetch_by_username(&self, input: FetchByUsername) -> Result<Option<User>> {
        validate(self.errors_service.as_ref(), &input)?;

        self.storage.fetch_by_username(&input.username).await
    }

    async fn fetch_by_id(&self, input: FetchUserById) -> Result<Option<User>> {
        self.storage.fetch_by_id(input.user_id).await
    }

    async fn start_login(&self, input: StartLogin) -> Result<(String, Vec<u8>)> {
        validate(self.errors_service.as_ref(), &input)?;
        let StartLogin {
            username,
            opaque_request,
        } = input;

        let user = self
            .fetch_by_username(FetchByUsername {
                username: username.clone(),
            })
            .await?;

        let (response, opaque_state) = self
            .opaque
            .login_start(
                username.as_bytes(),
                user.as_ref().map(|user| user.opaque_record()),
                &opaque_request,
            )
            .map_err(|err| opaque_err("failed to start login", "opaque_request", err))?;

        let login_id = self.uuid_provider.generate().to_string();
        self.add_pending_login(
            login_id.clone(),
            PendingLogin {
                username,
                password_check_of: None,
                opaque_state,
                started_at: Instant::now(),
            },
        );

        Ok((login_id, response))
    }

    async fn finish_login(&self, input: FinishLogin) -> Result<LoginOutcome> {
        validate(self.errors_service.as_ref(), &input)?;
        let FinishLogin {
            login_id,
            opaque_upload,
            device_name,
            replace_session_id,
            admin_session,
        } = input;

        let pending = self
            .take_pending_login(&login_id)
            .filter(|pending| pending.password_check_of.is_none())
            .ok_or(UsersError::InvalidCredentials)?;

        self.opaque
            .login_finish(&pending.opaque_state, &opaque_upload)
            .map_err(|_| UsersError::InvalidCredentials)?;

        // One unit of work, so the session count the limit is checked
        // against can't change under it (units of work are serialized), and
        // a replaced session is only closed if the new one is opened.
        self.transactor
            .transaction(async {
                // Re-fetched rather than reusing anything cached from
                // `start_login`, and inside the unit of work: the account
                // may have been removed or marked deleted (which closes its
                // sessions) in between, and must then get no new one.
                let user = self
                    .fetch_by_username(FetchByUsername {
                        username: pending.username,
                    })
                    .await?
                    .ok_or(UsersError::InvalidCredentials)?;

                // Checked once the credentials are: an unauthenticated
                // caller learns nothing about the account's role.
                if admin_session && user.role() != Role::Admin {
                    return Err(UsersError::NotAdmin);
                }

                let account_id = user.account_id();

                let plan = self
                    .accounts
                    .fetch_plan(FetchAccountPlan { account_id })
                    .await
                    .map_err(|err| {
                        UsersError::Storage(format!(
                            "failed to fetch the plan of account {account_id}: {err}"
                        ))
                    })?;

                let sessions = self
                    .sessions
                    .list_my_account(ListMyAccountSessions { user_id: user.id() })
                    .await
                    .map_err(|err| {
                        UsersError::Storage(format!(
                            "failed to list the sessions of account {account_id}: {err}"
                        ))
                    })?;

                // Only ever one of the account's own sessions: checked
                // against the list rather than trusting the id, so a caller
                // can't close another account's session.
                if let Some(session_id) = replace_session_id
                    && !sessions.iter().any(|session| session.id() == session_id)
                {
                    return Err(UsersError::NotFound);
                }

                // Admin sessions don't count toward the limit, and an admin
                // session is never refused by it.
                let counted: Vec<Session> = sessions
                    .into_iter()
                    .filter(|session| !session.is_admin())
                    .collect();
                let frees_a_slot = replace_session_id
                    .is_some_and(|id| counted.iter().any(|session| session.id() == id));
                let remaining = counted.len() - usize::from(frees_a_slot);
                if !admin_session && remaining >= plan.max_sessions() as usize {
                    return Ok(LoginOutcome::SessionLimitReached(SessionLimitReached {
                        max_sessions: plan.max_sessions(),
                        sessions: counted,
                    }));
                }

                if let Some(session_id) = replace_session_id {
                    self.sessions
                        .revoke_by_id(RevokeSessionById { session_id })
                        .await
                        .map_err(|err| {
                            UsersError::Storage(format!(
                                "failed to close session {session_id}: {err}"
                            ))
                        })?;
                }

                let session = self
                    .sessions
                    .create(NewSession {
                        user_id: user.id(),
                        name: device_name,
                        admin: admin_session,
                    })
                    .await
                    .map_err(|err| UsersError::Storage(format!("failed to open session: {err}")))?;

                Ok(LoginOutcome::LoggedIn(LoggedInUser { user, session }))
            })
            .await
    }

    async fn add_to_total_size(&self, input: AddToTotalSize) -> Result<()> {
        let AddToTotalSize {
            user_id,
            delta_bytes,
        } = input;

        // The account's reservation and the user's own total are updated
        // together, so neither drifts from the other.
        self.transactor
            .transaction(async {
                let user = self
                    .storage
                    .fetch_by_id(user_id)
                    .await?
                    .ok_or(UsersError::NotFound)?;

                self.accounts
                    .reserve_size(ReserveSize {
                        account_id: user.account_id(),
                        delta_bytes,
                    })
                    .await
                    .map_err(|err| match err {
                        AccountsError::SizeQuotaExceeded(message) => {
                            UsersError::QuotaExceeded(message)
                        }
                        err => UsersError::Storage(format!(
                            "failed to reserve {delta_bytes} bytes on account {}: {err}",
                            user.account_id()
                        )),
                    })?;

                self.storage.add_to_total_size(user_id, delta_bytes).await
            })
            .await
    }

    async fn start_password_check(&self, input: StartPasswordCheck) -> Result<(String, Vec<u8>)> {
        validate(self.errors_service.as_ref(), &input)?;
        let StartPasswordCheck {
            user_id,
            opaque_request,
        } = input;

        let user = self
            .storage
            .fetch_by_id(user_id)
            .await?
            .ok_or(UsersError::NotFound)?;

        let (response, opaque_state) = self
            .opaque
            .login_start(
                user.username().as_bytes(),
                Some(user.opaque_record()),
                &opaque_request,
            )
            .map_err(|err| opaque_err("failed to start password check", "opaque_request", err))?;

        let login_id = self.uuid_provider.generate().to_string();
        self.add_pending_login(
            login_id.clone(),
            PendingLogin {
                username: user.username().to_string(),
                password_check_of: Some(user_id),
                opaque_state,
                started_at: Instant::now(),
            },
        );

        Ok((login_id, response))
    }

    async fn finish_password_check(&self, input: FinishPasswordCheck) -> Result<()> {
        validate(self.errors_service.as_ref(), &input)?;
        let FinishPasswordCheck {
            user_id,
            login_id,
            opaque_upload,
        } = input;

        // Only this user's own check: another user's (or a login's) can't
        // vouch for this one.
        let pending = self
            .take_pending_login(&login_id)
            .filter(|pending| pending.password_check_of == Some(user_id))
            .ok_or(UsersError::InvalidCredentials)?;

        self.opaque
            .login_finish(&pending.opaque_state, &opaque_upload)
            .map_err(|_| UsersError::InvalidCredentials)
    }

    async fn remove_from_total_size(&self, input: RemoveFromTotalSize) -> Result<()> {
        let RemoveFromTotalSize {
            user_id,
            delta_bytes,
        } = input;

        // Released from the account and the user together, as
        // `add_to_total_size` reserves on both.
        self.transactor
            .transaction(async {
                let user = self
                    .storage
                    .fetch_by_id(user_id)
                    .await?
                    .ok_or(UsersError::NotFound)?;

                self.accounts
                    .release_size(ReleaseSize {
                        account_id: user.account_id(),
                        delta_bytes,
                    })
                    .await
                    .map_err(|err| {
                        UsersError::Storage(format!(
                            "failed to release {delta_bytes} bytes on account {}: {err}",
                            user.account_id()
                        ))
                    })?;

                self.storage
                    .remove_from_total_size(user_id, delta_bytes)
                    .await
            })
            .await
    }

    async fn start_change_password(&self, input: StartChangePassword) -> Result<Vec<u8>> {
        validate(self.errors_service.as_ref(), &input)?;
        let StartChangePassword {
            user_id,
            opaque_request,
        } = input;

        let user = self
            .storage
            .fetch_by_id(user_id)
            .await?
            .ok_or(UsersError::NotFound)?;

        self.opaque
            .registration_start(user.username().as_bytes(), &opaque_request)
            .map_err(|err| opaque_err("failed to start registration", "opaque_request", err))
    }

    async fn finish_change_password(&self, input: FinishChangePassword) -> Result<()> {
        validate(self.errors_service.as_ref(), &input)?;
        let FinishChangePassword {
            user_id,
            session_id,
            opaque_upload,
            encrypted_master_key,
        } = input;

        let opaque_record = self
            .opaque
            .registration_finish(&opaque_upload)
            .map_err(|err| opaque_err("failed to finish registration", "opaque_upload", err))?;

        // One unit of work: the password only changes if every other
        // session is closed with it, like `finish_recovery`. Whoever knew
        // the old password (or holds a device's stolen token) is logged
        // out; the device making the change stays signed in.
        self.transactor
            .transaction(async {
                self.storage
                    .update_password(user_id, opaque_record, encrypted_master_key)
                    .await?;

                let sessions = self
                    .sessions
                    .list_by_user(ListUserSessions { user_id })
                    .await
                    .map_err(|err| {
                        UsersError::Storage(format!(
                            "failed to list the sessions of user {user_id}: {err}"
                        ))
                    })?;
                for other in sessions.iter().filter(|session| session.id() != session_id) {
                    let other_id = other.id();
                    match self
                        .sessions
                        .revoke_by_id(RevokeSessionById {
                            session_id: other_id,
                        })
                        .await
                    {
                        // Closed in between by a logout, which doesn't run
                        // in a unit of work: already what we want.
                        Ok(()) | Err(SessionsError::NotFound) => {}
                        Err(err) => {
                            return Err(UsersError::Storage(format!(
                                "failed to close session {other_id}: {err}"
                            )));
                        }
                    }
                }

                Ok(())
            })
            .await
    }

    async fn set_recovery_key(&self, input: SetRecoveryKey) -> Result<()> {
        validate(self.errors_service.as_ref(), &input)?;
        let SetRecoveryKey {
            user_id,
            recovery_auth_key,
            recovery_encrypted_master_key,
        } = input;

        self.storage
            .set_recovery_key(
                user_id,
                &RecoveryKey {
                    verifier: recovery_verifier(&recovery_auth_key),
                    encrypted_master_key: recovery_encrypted_master_key,
                    created_at: self.clock_provider.now(),
                },
            )
            .await
    }

    async fn delete_recovery_key(&self, input: DeleteRecoveryKey) -> Result<()> {
        self.storage.delete_recovery_key(input.user_id).await
    }

    async fn fetch_recovery_key_status(
        &self,
        input: FetchRecoveryKeyStatus,
    ) -> Result<Option<std::time::SystemTime>> {
        Ok(self
            .storage
            .fetch_recovery_key(input.user_id)
            .await?
            .map(|recovery_key| recovery_key.created_at()))
    }

    async fn start_recovery(&self, input: StartRecovery) -> Result<RecoveryStarted> {
        validate(self.errors_service.as_ref(), &input)?;
        let StartRecovery {
            username,
            recovery_auth_key,
            opaque_request,
        } = input;

        let (user, recovery_key) = self
            .check_recovery_key(&username, &recovery_auth_key)
            .await?;

        let opaque_response = self
            .opaque
            .registration_start(user.username().as_bytes(), &opaque_request)
            .map_err(|err| opaque_err("failed to start registration", "opaque_request", err))?;

        Ok(RecoveryStarted {
            opaque_response,
            recovery_encrypted_master_key: recovery_key.encrypted_master_key,
        })
    }

    async fn finish_recovery(&self, input: FinishRecovery) -> Result<LoggedInUser> {
        validate(self.errors_service.as_ref(), &input)?;
        let FinishRecovery {
            username,
            recovery_auth_key,
            opaque_upload,
            encrypted_master_key,
            device_name,
        } = input;

        let opaque_record = self
            .opaque
            .registration_finish(&opaque_upload)
            .map_err(|err| opaque_err("failed to finish registration", "opaque_upload", err))?;

        // One unit of work: the recovery key is checked again inside it, so
        // it can't be deleted or replaced between the check and the password
        // change, and the password only changes if the new session opens.
        self.transactor
            .transaction(async {
                let (mut user, _) = self
                    .check_recovery_key(&username, &recovery_auth_key)
                    .await?;
                let user_id = user.id();

                self.storage
                    .update_password(user_id, opaque_record.clone(), encrypted_master_key.clone())
                    .await?;
                user.opaque_record = opaque_record;
                user.encrypted_master_key = encrypted_master_key;

                // Whoever may have known the old password is logged out.
                // That also frees every slot the user held towards its
                // plan's session limit, so opening the new session below
                // only exceeds it if the account's other users (see
                // `move_to_account`) fill it, which isn't checked here:
                // recovering an account is never refused for its limit.
                self.sessions
                    .revoke_all_for_user(RevokeUserSessions { user_id })
                    .await
                    .map_err(|err| {
                        UsersError::Storage(format!(
                            "failed to close the sessions of user {user_id}: {err}"
                        ))
                    })?;

                let session = self
                    .sessions
                    .create(NewSession {
                        user_id,
                        name: device_name,
                        admin: false,
                    })
                    .await
                    .map_err(|err| UsersError::Storage(format!("failed to open session: {err}")))?;

                Ok(LoggedInUser { user, session })
            })
            .await
    }

    async fn list_sessions(&self, input: ListSessions) -> Result<Vec<Session>> {
        let ListSessions { user_id } = input;

        self.sessions
            .list_my_account(ListMyAccountSessions { user_id })
            .await
            .map_err(|err| {
                UsersError::Storage(format!(
                    "failed to list the sessions of user {user_id}'s account: {err}"
                ))
            })
    }

    async fn revoke_session(&self, input: RevokeSession) -> Result<()> {
        let RevokeSession {
            user_id,
            session_id,
        } = input;

        // Checked against the account's own sessions rather than trusting
        // the id, so a caller can't close another account's session.
        let sessions = self.list_sessions(ListSessions { user_id }).await?;
        if !sessions.iter().any(|session| session.id() == session_id) {
            return Err(UsersError::NotFound);
        }

        self.sessions
            .revoke_by_id(RevokeSessionById { session_id })
            .await
            .map_err(|err| match err {
                // Closed in between the two calls, e.g. by another device.
                SessionsError::NotFound => UsersError::NotFound,
                err => UsersError::Storage(format!("failed to close session {session_id}: {err}")),
            })
    }

    async fn list(&self, input: ListUsers) -> Result<UsersPage> {
        let (users, total) = self.storage.list(&input).await?;

        Ok(UsersPage { users, total })
    }

    async fn stats(&self) -> Result<UsersStats> {
        Ok(UsersStats {
            user_count: self.storage.count().await?,
            admin_count: self.storage.count_by_role(Role::Admin).await?,
        })
    }

    async fn set_role(&self, input: SetRole) -> Result<()> {
        self.storage.set_role(input.user_id, input.role).await
    }

    async fn move_to_account(&self, input: MoveToAccount) -> Result<Uuid> {
        let MoveToAccount {
            user_id,
            account_id,
        } = input;

        // The user's size leaves one account for the other along with the
        // user itself, so neither account's total drifts from its users'.
        self.transactor
            .transaction(async {
                let user = self
                    .storage
                    .fetch_by_id(user_id)
                    .await?
                    .ok_or(UsersError::NotFound)?;

                // Into an existing account, as one of its users; out of any,
                // into a new one it holds, like registration's (never on the
                // admin plan: an admin is never moved).
                let (account_id, role) = match account_id {
                    Some(account_id) => (account_id, Role::AccountUser),
                    None => {
                        let account = self
                            .accounts
                            .create(NewAccount {
                                principal_user_id: user_id,
                                plan_id: FREE_PLAN_ID.to_string(),
                            })
                            .await
                            .map_err(|err| {
                                UsersError::Storage(format!(
                                    "failed to create an account for user {user_id}: {err}"
                                ))
                            })?;
                        (account.id(), Role::AccountHolder)
                    }
                };

                let delta_bytes = user.total_size();
                let previous_account_id = user.account_id();
                self.accounts
                    .release_size(ReleaseSize {
                        account_id: previous_account_id,
                        delta_bytes,
                    })
                    .await
                    .map_err(|err| {
                        UsersError::Storage(format!(
                            "failed to release user {user_id}'s {delta_bytes} bytes from account {previous_account_id}: {err}"
                        ))
                    })?;
                // Already stored: kept even past the new plan's limit.
                self.accounts
                    .add_size(AddSize {
                        account_id,
                        delta_bytes,
                    })
                    .await
                    .map_err(|err| {
                        UsersError::Storage(format!(
                            "failed to add user {user_id}'s {delta_bytes} bytes to account {account_id}: {err}"
                        ))
                    })?;

                self.storage.set_account(user_id, account_id, role).await?;
                Ok(account_id)
            })
            .await
    }

    async fn delete(&self, input: DeleteUser) -> Result<()> {
        if self.storage.delete(input.user_id).await? {
            Ok(())
        } else {
            Err(UsersError::NotFound)
        }
    }

    async fn mark_deleted(&self, input: MarkUserDeleted) -> Result<()> {
        validate(self.errors_service.as_ref(), &input)?;
        self.storage
            .mark_deleted(input.user_id, self.clock_provider.now())
            .await
    }

    async fn list_deleted(&self, input: ListDeletedUsers) -> Result<Vec<Uuid>> {
        validate(self.errors_service.as_ref(), &input)?;
        let ListDeletedUsers { limit, excluding } = input;
        self.storage.list_deleted(limit, excluding).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::accounts::{AccountsError, FakeAccount, MockAccountsService};
    use crate::domains::errors::DefaultErrorsService;
    use crate::domains::plans::FakePlan;
    use crate::domains::sessions::{FakeSession, MockSessionsService, Session};
    use crate::domains::users::models::FakeRecoveryKey;
    use crate::domains::users::storage_postgres::MockUsersStorage;
    use crate::domains::users::{FakeUser, UserSort};
    use crate::tools::clock::MockClockProvider;
    use crate::tools::opaque::MockOpaqueServer;
    use crate::tools::transactor::FakeTransactor;
    use crate::tools::uuid::MockUuidProvider;
    use mockall::predicate::*;

    fn service(
        storage: MockUsersStorage,
        uuid_provider: MockUuidProvider,
        sessions: MockSessionsService,
        accounts: MockAccountsService,
        clock_provider: MockClockProvider,
        opaque: MockOpaqueServer,
    ) -> DefaultUsersService {
        service_with_transactor(
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
            Arc::new(FakeTransactor::new()),
        )
    }

    /// Like [`service`], for tests asserting on whether the unit of work
    /// was committed or rolled back through `transactor`.
    fn service_with_transactor(
        storage: MockUsersStorage,
        uuid_provider: MockUuidProvider,
        sessions: MockSessionsService,
        accounts: MockAccountsService,
        clock_provider: MockClockProvider,
        opaque: MockOpaqueServer,
        transactor: Arc<FakeTransactor>,
    ) -> DefaultUsersService {
        DefaultUsersService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(sessions),
            Arc::new(accounts),
            Arc::new(clock_provider),
            Arc::new(opaque),
            Arc::new(DefaultErrorsService::new()),
            transactor,
            // What every test before `AdminBootstrap` was written against;
            // the other modes have their own tests.
            AdminBootstrap::FirstUser,
        )
    }

    /// Sets up `accounts` and `sessions` for a `finish_login` by `user`
    /// whose account is on a plan allowing `max_sessions`, and already has
    /// `open` sessions.
    fn expect_session_limit_check(
        accounts: &mut MockAccountsService,
        sessions: &mut MockSessionsService,
        user: &User,
        max_sessions: u32,
        open: Vec<Session>,
    ) {
        let plan = FakePlan::new().with_max_sessions(max_sessions).build();
        accounts
            .expect_fetch_plan()
            .with(eq(FetchAccountPlan {
                account_id: user.account_id(),
            }))
            .times(1)
            .return_once(move |_| Ok(plan));
        sessions
            .expect_list_my_account()
            .with(eq(ListMyAccountSessions { user_id: user.id() }))
            .times(1)
            .return_once(move |_| Ok(open));
    }

    /// Sets up `storage`, `uuid_provider` and `opaque` for a login by `user`
    /// whose credentials check out.
    fn expect_successful_login(
        storage: &mut MockUsersStorage,
        uuid_provider: &mut MockUuidProvider,
        opaque: &mut MockOpaqueServer,
        user: &User,
    ) {
        let returned = user.clone();
        storage
            .expect_fetch_by_username()
            .with(eq(user.username().to_string()))
            .times(2)
            .returning(move |_| Ok(Some(returned.clone())));
        opaque
            .expect_login_start()
            .times(1)
            .returning(|_, _, _| Ok((b"the-response".to_vec(), b"the-state".to_vec())));
        opaque
            .expect_login_finish()
            .times(1)
            .returning(|_, _| Ok(()));
        uuid_provider
            .expect_generate()
            .times(1)
            .return_const(uuid::Uuid::now_v7());
    }

    /// Runs a `start_login`/`finish_login` round trip for `user` against
    /// `service`, from a device named "new device".
    async fn login(
        service: &DefaultUsersService,
        user: &User,
        replace_session_id: Option<uuid::Uuid>,
    ) -> Result<LoginOutcome> {
        login_with(service, user, replace_session_id, false).await
    }

    /// Like [`login`], asking for an admin session when `admin_session`.
    async fn login_with(
        service: &DefaultUsersService,
        user: &User,
        replace_session_id: Option<uuid::Uuid>,
        admin_session: bool,
    ) -> Result<LoginOutcome> {
        let (login_id, _response) = service
            .start_login(StartLogin {
                username: user.username().to_string(),
                opaque_request: b"the-request".to_vec(),
            })
            .await
            .unwrap();

        service
            .finish_login(FinishLogin {
                login_id,
                opaque_upload: b"the-upload".to_vec(),
                device_name: "new device".to_string(),
                replace_session_id,
                admin_session,
            })
            .await
    }

    #[tokio::test]
    async fn start_registration_delegates_to_the_opaque_server() {
        let storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let accounts = MockAccountsService::new();
        let clock_provider = MockClockProvider::new();
        let mut opaque = MockOpaqueServer::new();
        opaque
            .expect_registration_start()
            .withf(|credential_identifier, request| {
                credential_identifier == b"alice" && request == b"the-request"
            })
            .times(1)
            .returning(|_, _| Ok(b"the-response".to_vec()));

        let response = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
        )
        .start_registration(StartRegistration {
            username: "alice".to_string(),
            opaque_request: b"the-request".to_vec(),
        })
        .await
        .unwrap();

        assert_eq!(response, b"the-response");
    }

    /// A users service whose OPAQUE server fails every
    /// `registration_start`/`login_start` with `err`.
    fn service_failing_opaque_start_with(err: OpaqueError) -> DefaultUsersService {
        let mut storage = MockUsersStorage::new();
        storage.expect_fetch_by_username().returning(|_| Ok(None));
        let mut opaque = MockOpaqueServer::new();
        let registration_err = err.clone();
        opaque
            .expect_registration_start()
            .returning(move |_, _| Err(registration_err.clone()));
        opaque
            .expect_login_start()
            .returning(move |_, _, _| Err(err.clone()));

        service(
            storage,
            MockUuidProvider::new(),
            MockSessionsService::new(),
            MockAccountsService::new(),
            MockClockProvider::new(),
            opaque,
        )
    }

    /// Whether `err` is a validation failure of `field` alone.
    fn is_invalid_field(err: &UsersError, field: &str) -> bool {
        matches!(
            err,
            UsersError::Validation(errors::Error {
                details: Some(errors::ErrorDetails::ValidationError(field_errors)),
                ..
            }) if field_errors.len() == 1 && field_errors[0].field == field
        )
    }

    #[tokio::test]
    async fn a_malformed_opaque_request_is_invalid_input_not_a_server_fault() {
        let service =
            service_failing_opaque_start_with(OpaqueError::InvalidMessage("bad point".to_string()));

        let registration = service
            .start_registration(StartRegistration {
                username: "alice".to_string(),
                opaque_request: b"garbage".to_vec(),
            })
            .await
            .unwrap_err();
        let login = service
            .start_login(StartLogin {
                username: "alice".to_string(),
                opaque_request: b"garbage".to_vec(),
            })
            .await
            .unwrap_err();

        assert!(
            is_invalid_field(&registration, "opaque_request"),
            "{registration:?}"
        );
        assert!(is_invalid_field(&login, "opaque_request"), "{login:?}");
    }

    #[tokio::test]
    async fn any_other_opaque_failure_is_still_a_server_fault() {
        let service =
            service_failing_opaque_start_with(OpaqueError::Protocol("broken setup".to_string()));

        let err = service
            .start_registration(StartRegistration {
                username: "alice".to_string(),
                opaque_request: b"the-request".to_vec(),
            })
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::Storage(_)), "{err:?}");
    }

    #[tokio::test]
    async fn finish_registration_creates_a_user_successfully() {
        let mut storage = MockUsersStorage::new();
        storage
            .expect_username_exists_ignoring_case()
            .times(1)
            .return_once(|_| Ok(false));
        let mut uuid_provider = MockUuidProvider::new();
        let mut sessions = MockSessionsService::new();
        let mut accounts = MockAccountsService::new();
        let mut clock_provider = MockClockProvider::new();
        let mut opaque = MockOpaqueServer::new();

        let account = FakeAccount::new().build();
        let user = FakeUser::new().with_account_id(account.id()).build();
        let session = FakeSession::new().with_user_id(user.id()).build();

        let finished_record = user.opaque_record().to_vec();
        opaque
            .expect_registration_finish()
            .withf(|upload| upload == b"the-upload")
            .times(1)
            .return_once(move |_| Ok(finished_record));
        uuid_provider
            .expect_generate()
            .times(1)
            .return_const(user.id());
        clock_provider
            .expect_now()
            .times(1)
            .return_const(user.created_at());
        let created_account = account.clone();
        accounts
            .expect_create()
            .with(eq(NewAccount {
                principal_user_id: user.id(),
                plan_id: FREE_PLAN_ID.to_string(),
            }))
            .times(1)
            .return_once(move |_| Ok(created_account));
        storage.expect_count().times(1).return_once(|| Ok(1));
        storage
            .expect_insert()
            .with(eq(user.clone()))
            .times(1)
            .return_once(|_| Ok(()));

        let created_session = session.clone();
        sessions
            .expect_create()
            .with(eq(NewSession {
                user_id: user.id(),
                name: session.name().to_string(),
                admin: false,
            }))
            .times(1)
            .return_once(move |_| Ok(created_session));

        let transactor = Arc::new(FakeTransactor::new());
        let created = service_with_transactor(
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
            transactor.clone(),
        )
        .finish_registration(NewUser {
            username: user.username().to_string(),
            opaque_upload: b"the-upload".to_vec(),
            device_name: session.name().to_string(),
            encrypted_master_key: user.encrypted_master_key().to_vec(),
            language: user.language().to_string(),
        })
        .await
        .unwrap();

        assert_eq!(created.user, user);
        assert_eq!(created.user.account_id(), account.id());
        assert_eq!((transactor.commits(), transactor.rollbacks()), (1, 0));
    }

    #[tokio::test]
    async fn finish_registration_promotes_the_first_user_to_admin() {
        let mut storage = MockUsersStorage::new();
        storage
            .expect_username_exists_ignoring_case()
            .times(1)
            .return_once(|_| Ok(false));
        let mut uuid_provider = MockUuidProvider::new();
        let mut sessions = MockSessionsService::new();
        let mut accounts = MockAccountsService::new();
        let mut clock_provider = MockClockProvider::new();
        let mut opaque = MockOpaqueServer::new();

        let account = FakeAccount::new().build();
        let user = FakeUser::new()
            .with_role(Role::Admin)
            .with_account_id(account.id())
            .build();
        let session = FakeSession::new().with_user_id(user.id()).build();

        let finished_record = user.opaque_record().to_vec();
        opaque
            .expect_registration_finish()
            .withf(|upload| upload == b"the-upload")
            .times(1)
            .return_once(move |_| Ok(finished_record));
        uuid_provider
            .expect_generate()
            .times(1)
            .return_const(user.id());
        clock_provider
            .expect_now()
            .times(1)
            .return_const(user.created_at());
        let created_account = account.clone();
        accounts
            .expect_create()
            .with(eq(NewAccount {
                principal_user_id: user.id(),
                plan_id: ADMIN_PLAN_ID.to_string(),
            }))
            .times(1)
            .return_once(move |_| Ok(created_account));
        storage.expect_count().times(1).return_once(|| Ok(0));
        storage
            .expect_insert()
            .with(eq(user.clone()))
            .times(1)
            .return_once(|_| Ok(()));

        let created_session = session.clone();
        sessions
            .expect_create()
            .with(eq(NewSession {
                user_id: user.id(),
                name: session.name().to_string(),
                admin: false,
            }))
            .times(1)
            .return_once(move |_| Ok(created_session));

        let created = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
        )
        .finish_registration(NewUser {
            username: user.username().to_string(),
            opaque_upload: b"the-upload".to_vec(),
            device_name: session.name().to_string(),
            encrypted_master_key: user.encrypted_master_key().to_vec(),
            language: user.language().to_string(),
        })
        .await
        .unwrap();

        assert_eq!(created.user.role(), Role::Admin);
    }

    /// Registers `username` on a service promoting `admin_bootstrap`'s
    /// account, returning the role and plan it was given. The user count is
    /// only expected to be read in `FirstUser` mode.
    async fn register_under(admin_bootstrap: AdminBootstrap, username: &str) -> (Role, String) {
        let mut storage = MockUsersStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut sessions = MockSessionsService::new();
        let mut accounts = MockAccountsService::new();
        let mut clock_provider = MockClockProvider::new();
        let mut opaque = MockOpaqueServer::new();
        opaque
            .expect_registration_finish()
            .return_once(|_| Ok(b"the-record".to_vec()));
        uuid_provider.expect_generate().return_const(Uuid::now_v7());
        clock_provider
            .expect_now()
            .return_const(crate::testing::random_past_time());
        let plan = Arc::new(std::sync::Mutex::new(String::new()));
        accounts.expect_create().returning({
            let plan = plan.clone();
            move |input| {
                *plan.lock().unwrap() = input.plan_id.clone();
                Ok(FakeAccount::new().build())
            }
        });
        storage
            .expect_username_exists_ignoring_case()
            .times(1)
            .return_once(|_| Ok(false));
        if admin_bootstrap == AdminBootstrap::FirstUser {
            storage.expect_count().times(1).return_once(|| Ok(0));
        }
        storage.expect_insert().return_once(|_| Ok(()));
        sessions
            .expect_create()
            .return_once(|_| Ok(FakeSession::new().build()));

        let created = DefaultUsersService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(sessions),
            Arc::new(accounts),
            Arc::new(clock_provider),
            Arc::new(opaque),
            Arc::new(DefaultErrorsService::new()),
            Arc::new(FakeTransactor::new()),
            admin_bootstrap,
        )
        .finish_registration(NewUser {
            username: username.to_string(),
            opaque_upload: b"the-upload".to_vec(),
            device_name: "device".to_string(),
            encrypted_master_key: b"the-key".to_vec(),
            language: "en".to_string(),
        })
        .await
        .unwrap();

        let plan = plan.lock().unwrap().clone();
        (created.user.role(), plan)
    }

    #[tokio::test]
    async fn finish_registration_makes_the_configured_username_an_admin() {
        let bootstrap = AdminBootstrap::Username("root".to_string());

        // Whether or not anyone registered before: the user count isn't read.
        let (role, plan) = register_under(bootstrap, "root").await;

        assert_eq!((role, plan.as_str()), (Role::Admin, ADMIN_PLAN_ID));
    }

    #[tokio::test]
    async fn finish_registration_makes_any_other_username_a_regular_user() {
        let bootstrap = AdminBootstrap::Username("root".to_string());

        let (role, plan) = register_under(bootstrap, "Root").await;

        assert_eq!((role, plan.as_str()), (Role::AccountHolder, FREE_PLAN_ID));
    }

    #[tokio::test]
    async fn finish_registration_makes_nobody_an_admin_unless_configured() {
        // Not even the very first account: the user count isn't read.
        let (role, plan) = register_under(AdminBootstrap::Nobody, "first").await;

        assert_eq!((role, plan.as_str()), (Role::AccountHolder, FREE_PLAN_ID));
    }

    #[tokio::test]
    async fn finish_registration_rejects_a_username_differing_only_by_case() {
        let mut storage = MockUsersStorage::new();
        let mut opaque = MockOpaqueServer::new();
        opaque
            .expect_registration_finish()
            .times(1)
            .return_once(|_| Ok(b"the-record".to_vec()));
        storage
            .expect_username_exists_ignoring_case()
            .with(eq("Alice"))
            .times(1)
            .return_once(|_| Ok(true));
        // No account, user or session expectations: nothing may be created.
        let transactor = Arc::new(FakeTransactor::new());

        let err = service_with_transactor(
            storage,
            MockUuidProvider::new(),
            MockSessionsService::new(),
            MockAccountsService::new(),
            MockClockProvider::new(),
            opaque,
            transactor.clone(),
        )
        .finish_registration(NewUser {
            username: "Alice".to_string(),
            opaque_upload: b"the-upload".to_vec(),
            device_name: "device".to_string(),
            encrypted_master_key: b"the-key".to_vec(),
            language: "en".to_string(),
        })
        .await
        .unwrap_err();

        assert!(matches!(err, UsersError::UsernameTaken));
        assert_eq!((transactor.commits(), transactor.rollbacks()), (0, 1));
    }

    #[tokio::test]
    async fn finish_registration_rejects_a_duplicate_username() {
        let mut storage = MockUsersStorage::new();
        storage
            .expect_username_exists_ignoring_case()
            .times(1)
            .return_once(|_| Ok(false));
        let mut uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let mut accounts = MockAccountsService::new();
        let mut clock_provider = MockClockProvider::new();
        let mut opaque = MockOpaqueServer::new();

        let account = FakeAccount::new().build();
        let user = FakeUser::new().with_account_id(account.id()).build();

        let finished_record = user.opaque_record().to_vec();
        opaque
            .expect_registration_finish()
            .times(1)
            .return_once(move |_| Ok(finished_record));
        uuid_provider
            .expect_generate()
            .times(1)
            .return_const(user.id());
        clock_provider
            .expect_now()
            .times(1)
            .return_const(user.created_at());
        let created_account = account.clone();
        accounts
            .expect_create()
            .with(eq(NewAccount {
                principal_user_id: user.id(),
                plan_id: FREE_PLAN_ID.to_string(),
            }))
            .times(1)
            .return_once(move |_| Ok(created_account));
        // No `expect_delete()`: the account created for the would-be user
        // is discarded by rolling back the transaction, not deleted.
        storage.expect_count().times(1).return_once(|| Ok(1));
        storage
            .expect_insert()
            .with(eq(user.clone()))
            .times(1)
            .return_const(Err(UsersError::UsernameTaken));

        let transactor = Arc::new(FakeTransactor::new());
        let err = service_with_transactor(
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
            transactor.clone(),
        )
        .finish_registration(NewUser {
            username: user.username().to_string(),
            opaque_upload: b"the-upload".to_vec(),
            device_name: "some session name".to_string(),
            encrypted_master_key: user.encrypted_master_key().to_vec(),
            language: user.language().to_string(),
        })
        .await
        .unwrap_err();

        assert!(matches!(err, UsersError::UsernameTaken));
        assert_eq!((transactor.commits(), transactor.rollbacks()), (0, 1));
    }

    #[tokio::test]
    async fn finish_registration_fails_without_creating_a_user_if_the_account_cant_be_created() {
        let mut storage = MockUsersStorage::new();
        storage
            .expect_username_exists_ignoring_case()
            .times(1)
            .return_once(|_| Ok(false));
        let mut uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let mut accounts = MockAccountsService::new();
        let clock_provider = MockClockProvider::new();
        let mut opaque = MockOpaqueServer::new();

        opaque
            .expect_registration_finish()
            .times(1)
            .return_once(|_| Ok(b"the-record".to_vec()));
        uuid_provider
            .expect_generate()
            .times(1)
            .return_const(Uuid::now_v7());
        storage.expect_count().times(1).return_once(|| Ok(1));
        accounts
            .expect_create()
            .times(1)
            .return_once(|_| Err(AccountsError::Storage("boom".to_string())));
        // No `expect_insert()`: the mock panics if the user is inserted
        // without an account to belong to.

        let transactor = Arc::new(FakeTransactor::new());
        let err = service_with_transactor(
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
            transactor.clone(),
        )
        .finish_registration(NewUser {
            username: "alice".to_string(),
            opaque_upload: b"the-upload".to_vec(),
            device_name: "device".to_string(),
            encrypted_master_key: Vec::new(),
            language: "en".to_string(),
        })
        .await
        .unwrap_err();

        assert!(matches!(err, UsersError::Storage(_)));
        assert_eq!((transactor.commits(), transactor.rollbacks()), (0, 1));
    }

    #[tokio::test]
    async fn finish_registration_rolls_back_the_account_and_user_if_the_session_cant_be_opened() {
        let mut storage = MockUsersStorage::new();
        storage
            .expect_username_exists_ignoring_case()
            .times(1)
            .return_once(|_| Ok(false));
        let mut uuid_provider = MockUuidProvider::new();
        let mut sessions = MockSessionsService::new();
        let mut accounts = MockAccountsService::new();
        let mut clock_provider = MockClockProvider::new();
        let mut opaque = MockOpaqueServer::new();

        let account = FakeAccount::new().build();
        let user = FakeUser::new().with_account_id(account.id()).build();

        let finished_record = user.opaque_record().to_vec();
        opaque
            .expect_registration_finish()
            .times(1)
            .return_once(move |_| Ok(finished_record));
        uuid_provider
            .expect_generate()
            .times(1)
            .return_const(user.id());
        clock_provider
            .expect_now()
            .times(1)
            .return_const(user.created_at());
        accounts
            .expect_create()
            .times(1)
            .return_once(move |_| Ok(account));
        storage.expect_count().times(1).return_once(|| Ok(1));
        storage.expect_insert().times(1).return_once(|_| Ok(()));
        sessions.expect_create().times(1).return_once(|_| {
            Err(crate::domains::sessions::SessionsError::Storage(
                "boom".to_string(),
            ))
        });

        let transactor = Arc::new(FakeTransactor::new());
        let err = service_with_transactor(
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
            transactor.clone(),
        )
        .finish_registration(NewUser {
            username: user.username().to_string(),
            opaque_upload: b"the-upload".to_vec(),
            device_name: "device".to_string(),
            encrypted_master_key: user.encrypted_master_key().to_vec(),
            language: user.language().to_string(),
        })
        .await
        .unwrap_err();

        assert!(matches!(err, UsersError::Storage(_)));
        assert_eq!((transactor.commits(), transactor.rollbacks()), (0, 1));
    }

    #[tokio::test]
    async fn fetching_an_unknown_username_returns_none() {
        let mut storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let accounts = MockAccountsService::new();
        let clock_provider = MockClockProvider::new();
        let opaque = MockOpaqueServer::new();

        storage
            .expect_fetch_by_username()
            .with(eq("nobody"))
            .times(1)
            .return_once(|_| Ok(None));

        let fetched = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
        )
        .fetch_by_username(FetchByUsername {
            username: "nobody".to_string(),
        })
        .await
        .unwrap();

        assert_eq!(fetched, None);
    }

    #[tokio::test]
    async fn start_login_passes_the_users_record_to_the_opaque_server() {
        let mut storage = MockUsersStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let accounts = MockAccountsService::new();
        let clock_provider = MockClockProvider::new();
        let mut opaque = MockOpaqueServer::new();

        let user = FakeUser::new().with_username("alice").build();
        let returned_user = user.clone();
        storage
            .expect_fetch_by_username()
            .with(eq("alice"))
            .times(1)
            .return_once(move |_| Ok(Some(returned_user)));

        let expected_record = user.opaque_record().to_vec();
        opaque
            .expect_login_start()
            .withf(move |credential_identifier, record, request| {
                credential_identifier == b"alice"
                    && *record == Some(expected_record.as_slice())
                    && request == b"the-request"
            })
            .times(1)
            .returning(|_, _, _| Ok((b"the-response".to_vec(), b"the-state".to_vec())));

        uuid_provider
            .expect_generate()
            .times(1)
            .return_const(uuid::Uuid::now_v7());

        let (login_id, response) = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
        )
        .start_login(StartLogin {
            username: "alice".to_string(),
            opaque_request: b"the-request".to_vec(),
        })
        .await
        .unwrap();

        assert!(!login_id.is_empty());
        assert_eq!(response, b"the-response");
    }

    #[tokio::test]
    async fn start_login_passes_no_record_for_an_unknown_username() {
        let mut storage = MockUsersStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let accounts = MockAccountsService::new();
        let clock_provider = MockClockProvider::new();
        let mut opaque = MockOpaqueServer::new();

        storage
            .expect_fetch_by_username()
            .with(eq("nobody"))
            .times(1)
            .return_once(|_| Ok(None));

        opaque
            .expect_login_start()
            .withf(|_, record, _| record.is_none())
            .times(1)
            .returning(|_, _, _| Ok((b"fake-response".to_vec(), b"fake-state".to_vec())));

        uuid_provider
            .expect_generate()
            .times(1)
            .return_const(uuid::Uuid::now_v7());

        let (login_id, response) = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
        )
        .start_login(StartLogin {
            username: "nobody".to_string(),
            opaque_request: b"the-request".to_vec(),
        })
        .await
        .unwrap();

        assert!(!login_id.is_empty());
        assert_eq!(response, b"fake-response");
    }

    #[tokio::test]
    async fn finish_login_completes_a_login_started_by_start_login() {
        let mut storage = MockUsersStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut sessions = MockSessionsService::new();
        let mut accounts = MockAccountsService::new();
        let clock_provider = MockClockProvider::new();
        let mut opaque = MockOpaqueServer::new();

        let user = FakeUser::new().with_username("alice").build();
        let session = FakeSession::new().with_user_id(user.id()).build();

        storage
            .expect_fetch_by_username()
            .with(eq("alice"))
            .times(2)
            .returning({
                let user = user.clone();
                move |_| Ok(Some(user.clone()))
            });
        opaque
            .expect_login_start()
            .times(1)
            .returning(|_, _, _| Ok((b"the-response".to_vec(), b"the-state".to_vec())));
        opaque
            .expect_login_finish()
            .withf(|state, finalization| state == b"the-state" && finalization == b"the-upload")
            .times(1)
            .returning(|_, _| Ok(()));
        uuid_provider
            .expect_generate()
            .times(1)
            .return_const(uuid::Uuid::now_v7());

        expect_session_limit_check(&mut accounts, &mut sessions, &user, 1, Vec::new());
        let created_session = session.clone();
        sessions
            .expect_create()
            .with(eq(NewSession {
                user_id: user.id(),
                name: session.name().to_string(),
                admin: false,
            }))
            .times(1)
            .return_once(move |_| Ok(created_session));

        let service = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
        );
        let (login_id, _response) = service
            .start_login(StartLogin {
                username: "alice".to_string(),
                opaque_request: b"the-request".to_vec(),
            })
            .await
            .unwrap();

        let logged_in = service
            .finish_login(FinishLogin {
                login_id,
                opaque_upload: b"the-upload".to_vec(),
                device_name: session.name().to_string(),
                replace_session_id: None,
                admin_session: false,
            })
            .await
            .unwrap();

        let LoginOutcome::LoggedIn(logged_in) = logged_in else {
            panic!("expected the login to open a session");
        };
        assert_eq!(logged_in.user, user);
        assert_eq!(logged_in.session, session);
    }

    #[tokio::test]
    async fn finish_login_rejects_an_unknown_login_id() {
        let storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let accounts = MockAccountsService::new();
        let clock_provider = MockClockProvider::new();
        // No `expect_login_finish()` set up: the mock panics if it's
        // called, proving an unknown `login_id` never reaches the OPAQUE
        // server at all.
        let opaque = MockOpaqueServer::new();

        let err = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
        )
        .finish_login(FinishLogin {
            login_id: "unknown-login-id".to_string(),
            opaque_upload: b"the-upload".to_vec(),
            device_name: "device".to_string(),
            replace_session_id: None,
            admin_session: false,
        })
        .await
        .unwrap_err();

        assert!(matches!(err, UsersError::InvalidCredentials));
    }

    /// A service whose `start_login` answers for an unknown username, with
    /// a fresh `login_id` each time.
    fn starting_service(ttl: Duration, max: usize) -> DefaultUsersService {
        let mut storage = MockUsersStorage::new();
        storage.expect_fetch_by_username().returning(|_| Ok(None));
        let mut uuid_provider = MockUuidProvider::new();
        uuid_provider
            .expect_generate()
            .returning(uuid::Uuid::now_v7);
        let mut opaque = MockOpaqueServer::new();
        opaque
            .expect_login_start()
            .returning(|_, _, _| Ok((b"the-response".to_vec(), b"the-state".to_vec())));
        // No `expect_login_finish()`: an expired or evicted login must never
        // reach the OPAQUE server.

        service(
            storage,
            uuid_provider,
            MockSessionsService::new(),
            MockAccountsService::new(),
            MockClockProvider::new(),
            opaque,
        )
        .with_pending_login_limits(ttl, max)
    }

    async fn start(service: &DefaultUsersService) -> String {
        service
            .start_login(StartLogin {
                username: "alice".to_string(),
                opaque_request: b"the-request".to_vec(),
            })
            .await
            .unwrap()
            .0
    }

    async fn finish(service: &DefaultUsersService, login_id: String) -> Result<LoginOutcome> {
        service
            .finish_login(FinishLogin {
                login_id,
                opaque_upload: b"the-upload".to_vec(),
                device_name: "device".to_string(),
                replace_session_id: None,
                admin_session: false,
            })
            .await
    }

    #[tokio::test]
    async fn finish_login_rejects_an_expired_login_id() {
        let service = starting_service(Duration::ZERO, MAX_PENDING_LOGINS);
        let login_id = start(&service).await;

        let err = finish(&service, login_id).await.unwrap_err();

        assert!(matches!(err, UsersError::InvalidCredentials));
        assert!(service.pending_logins.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn start_login_drops_expired_pending_logins() {
        let service = starting_service(Duration::ZERO, MAX_PENDING_LOGINS);
        for _ in 0..3 {
            start(&service).await;
        }

        // Only the one just started is left.
        assert_eq!(service.pending_logins.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn start_login_evicts_the_oldest_pending_login_once_full() {
        let service = starting_service(PENDING_LOGIN_TTL, 2);
        let first = start(&service).await;
        let second = start(&service).await;
        let third = start(&service).await;

        {
            let pending = service.pending_logins.lock().unwrap();
            assert_eq!(pending.len(), 2);
            assert!(pending.contains_key(&second) && pending.contains_key(&third));
        }
        let err = finish(&service, first).await.unwrap_err();
        assert!(matches!(err, UsersError::InvalidCredentials));
    }

    #[tokio::test]
    async fn finish_login_rejects_when_opaque_verification_fails() {
        let mut storage = MockUsersStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let accounts = MockAccountsService::new();
        let clock_provider = MockClockProvider::new();
        let mut opaque = MockOpaqueServer::new();

        storage
            .expect_fetch_by_username()
            .with(eq("alice"))
            .times(1)
            .return_once(|_| Ok(Some(FakeUser::new().with_username("alice").build())));
        opaque
            .expect_login_start()
            .times(1)
            .returning(|_, _, _| Ok((b"the-response".to_vec(), b"the-state".to_vec())));
        opaque
            .expect_login_finish()
            .times(1)
            .returning(|_, _| Err(crate::tools::opaque::OpaqueError::InvalidLogin));
        uuid_provider
            .expect_generate()
            .times(1)
            .return_const(uuid::Uuid::now_v7());

        // A failed OPAQUE verification never reaches sessions creation: no
        // expectation set up on it, so it panics if called.
        let service = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
        );
        let (login_id, _response) = service
            .start_login(StartLogin {
                username: "alice".to_string(),
                opaque_request: b"the-request".to_vec(),
            })
            .await
            .unwrap();

        let err = service
            .finish_login(FinishLogin {
                login_id,
                opaque_upload: b"wrong-upload".to_vec(),
                device_name: "device".to_string(),
                replace_session_id: None,
                admin_session: false,
            })
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::InvalidCredentials));
    }

    #[tokio::test]
    async fn finish_login_consumes_the_login_id_so_it_cannot_be_reused() {
        let mut storage = MockUsersStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut sessions = MockSessionsService::new();
        let mut accounts = MockAccountsService::new();
        let clock_provider = MockClockProvider::new();
        let mut opaque = MockOpaqueServer::new();

        let user = FakeUser::new().with_username("alice").build();
        storage
            .expect_fetch_by_username()
            .with(eq("alice"))
            .times(2)
            .returning({
                let user = user.clone();
                move |_| Ok(Some(user.clone()))
            });
        opaque
            .expect_login_start()
            .times(1)
            .returning(|_, _, _| Ok((b"the-response".to_vec(), b"the-state".to_vec())));
        // Exactly one successful verification: the second `finish_login`
        // call must be rejected before ever reaching the OPAQUE server
        // again.
        opaque
            .expect_login_finish()
            .times(1)
            .returning(|_, _| Ok(()));
        uuid_provider
            .expect_generate()
            .times(1)
            .return_const(uuid::Uuid::now_v7());
        expect_session_limit_check(&mut accounts, &mut sessions, &user, 1, Vec::new());
        sessions
            .expect_create()
            .times(1)
            .returning(move |_| Ok(FakeSession::new().with_user_id(user.id()).build()));

        let service = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
        );
        let (login_id, _response) = service
            .start_login(StartLogin {
                username: "alice".to_string(),
                opaque_request: b"the-request".to_vec(),
            })
            .await
            .unwrap();

        service
            .finish_login(FinishLogin {
                login_id: login_id.clone(),
                opaque_upload: b"the-upload".to_vec(),
                device_name: "device".to_string(),
                replace_session_id: None,
                admin_session: false,
            })
            .await
            .unwrap();
        let err = service
            .finish_login(FinishLogin {
                login_id,
                opaque_upload: b"the-upload".to_vec(),
                device_name: "device".to_string(),
                replace_session_id: None,
                admin_session: false,
            })
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::InvalidCredentials));
    }

    #[tokio::test]
    async fn finish_login_opens_no_session_once_the_plans_limit_is_reached() {
        let mut storage = MockUsersStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut sessions = MockSessionsService::new();
        let mut accounts = MockAccountsService::new();
        let mut opaque = MockOpaqueServer::new();

        let user = FakeUser::new().build();
        let open = vec![
            FakeSession::new().with_user_id(user.id()).build(),
            FakeSession::new().with_user_id(user.id()).build(),
        ];
        expect_successful_login(&mut storage, &mut uuid_provider, &mut opaque, &user);
        // No `expect_create()`/`expect_revoke_by_id()`: the mock panics if
        // a session is opened or closed.
        expect_session_limit_check(&mut accounts, &mut sessions, &user, 2, open.clone());

        let service = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            MockClockProvider::new(),
            opaque,
        );
        let outcome = login(&service, &user, None).await.unwrap();

        assert_eq!(
            outcome,
            LoginOutcome::SessionLimitReached(SessionLimitReached {
                max_sessions: 2,
                sessions: open,
            })
        );
    }

    #[tokio::test]
    async fn finish_login_replaces_a_session_at_the_plans_limit() {
        let mut storage = MockUsersStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut sessions = MockSessionsService::new();
        let mut accounts = MockAccountsService::new();
        let mut opaque = MockOpaqueServer::new();

        let user = FakeUser::new().build();
        let replaced = FakeSession::new().with_user_id(user.id()).build();
        let new_session = FakeSession::new().with_user_id(user.id()).build();
        expect_successful_login(&mut storage, &mut uuid_provider, &mut opaque, &user);
        expect_session_limit_check(
            &mut accounts,
            &mut sessions,
            &user,
            1,
            vec![replaced.clone()],
        );
        sessions
            .expect_revoke_by_id()
            .with(eq(RevokeSessionById {
                session_id: replaced.id(),
            }))
            .times(1)
            .return_once(|_| Ok(()));
        let returned = new_session.clone();
        sessions
            .expect_create()
            .with(eq(NewSession {
                user_id: user.id(),
                name: "new device".to_string(),
                admin: false,
            }))
            .times(1)
            .return_once(move |_| Ok(returned));

        let service = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            MockClockProvider::new(),
            opaque,
        );
        let outcome = login(&service, &user, Some(replaced.id())).await.unwrap();

        assert_eq!(
            outcome,
            LoginOutcome::LoggedIn(LoggedInUser {
                user,
                session: new_session,
            })
        );
    }

    #[tokio::test]
    async fn finish_login_closes_nothing_if_replacing_still_leaves_the_account_at_its_limit() {
        let mut storage = MockUsersStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut sessions = MockSessionsService::new();
        let mut accounts = MockAccountsService::new();
        let mut opaque = MockOpaqueServer::new();

        // E.g. the account moved to a plan allowing fewer sessions: it's
        // over its limit by more than one.
        let user = FakeUser::new().build();
        let open = vec![
            FakeSession::new().with_user_id(user.id()).build(),
            FakeSession::new().with_user_id(user.id()).build(),
        ];
        expect_successful_login(&mut storage, &mut uuid_provider, &mut opaque, &user);
        // No `expect_revoke_by_id()`/`expect_create()`: nothing is closed
        // or opened.
        expect_session_limit_check(&mut accounts, &mut sessions, &user, 1, open.clone());

        let service = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            MockClockProvider::new(),
            opaque,
        );
        let outcome = login(&service, &user, Some(open[0].id())).await.unwrap();

        assert_eq!(
            outcome,
            LoginOutcome::SessionLimitReached(SessionLimitReached {
                max_sessions: 1,
                sessions: open,
            })
        );
    }

    #[tokio::test]
    async fn finish_login_rejects_replacing_a_session_outside_the_account() {
        let mut storage = MockUsersStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut sessions = MockSessionsService::new();
        let mut accounts = MockAccountsService::new();
        let mut opaque = MockOpaqueServer::new();

        let user = FakeUser::new().build();
        let open = vec![FakeSession::new().with_user_id(user.id()).build()];
        expect_successful_login(&mut storage, &mut uuid_provider, &mut opaque, &user);
        expect_session_limit_check(&mut accounts, &mut sessions, &user, 1, open);

        let service = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            MockClockProvider::new(),
            opaque,
        );
        let err = login(&service, &user, Some(uuid::Uuid::now_v7()))
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::NotFound));
    }

    #[tokio::test]
    async fn finish_login_opens_an_admin_session_for_an_admin_at_the_plans_limit() {
        let mut storage = MockUsersStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut sessions = MockSessionsService::new();
        let mut accounts = MockAccountsService::new();
        let mut opaque = MockOpaqueServer::new();

        let user = FakeUser::new().with_role(Role::Admin).build();
        let open = vec![
            FakeSession::new().with_user_id(user.id()).build(),
            FakeSession::new().with_user_id(user.id()).build(),
        ];
        let new_session = FakeSession::new()
            .with_user_id(user.id())
            .with_admin(true)
            .build();
        expect_successful_login(&mut storage, &mut uuid_provider, &mut opaque, &user);
        expect_session_limit_check(&mut accounts, &mut sessions, &user, 2, open);
        // No `expect_revoke_by_id()`: nothing is closed to make room.
        let returned = new_session.clone();
        sessions
            .expect_create()
            .with(eq(NewSession {
                user_id: user.id(),
                name: "new device".to_string(),
                admin: true,
            }))
            .times(1)
            .return_once(move |_| Ok(returned));

        let service = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            MockClockProvider::new(),
            opaque,
        );
        let outcome = login_with(&service, &user, None, true).await.unwrap();

        assert_eq!(
            outcome,
            LoginOutcome::LoggedIn(LoggedInUser {
                user,
                session: new_session,
            })
        );
    }

    #[tokio::test]
    async fn finish_login_opens_no_session_for_an_account_marked_deleted_since_start_login() {
        let mut storage = MockUsersStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut opaque = MockOpaqueServer::new();

        // Found by `start_login`, then no more: storage leaves marked users
        // out of a username lookup.
        let user = FakeUser::new().build();
        let returned = user.clone();
        let mut lookups = 0;
        storage
            .expect_fetch_by_username()
            .with(eq(user.username().to_string()))
            .times(2)
            .returning(move |_| {
                lookups += 1;
                Ok((lookups == 1).then(|| returned.clone()))
            });
        opaque
            .expect_login_start()
            .times(1)
            .returning(|_, _, _| Ok((b"the-response".to_vec(), b"the-state".to_vec())));
        opaque
            .expect_login_finish()
            .times(1)
            .returning(|_, _| Ok(()));
        uuid_provider
            .expect_generate()
            .times(1)
            .return_const(uuid::Uuid::now_v7());
        // No expectations on `accounts`/`sessions`: no session is opened.

        let service = service(
            storage,
            uuid_provider,
            MockSessionsService::new(),
            MockAccountsService::new(),
            MockClockProvider::new(),
            opaque,
        );
        let err = login(&service, &user, None).await.unwrap_err();

        assert!(matches!(err, UsersError::InvalidCredentials));
    }

    #[tokio::test]
    async fn finish_login_refuses_an_admin_session_to_a_user_that_isnt_an_admin() {
        let mut storage = MockUsersStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut opaque = MockOpaqueServer::new();

        let user = FakeUser::new().with_role(Role::AccountHolder).build();
        expect_successful_login(&mut storage, &mut uuid_provider, &mut opaque, &user);
        // No expectations on `accounts`/`sessions`: nothing is read, opened
        // or closed.

        let service = service(
            storage,
            uuid_provider,
            MockSessionsService::new(),
            MockAccountsService::new(),
            MockClockProvider::new(),
            opaque,
        );
        let err = login_with(&service, &user, None, true).await.unwrap_err();

        assert!(matches!(err, UsersError::NotAdmin));
    }

    #[tokio::test]
    async fn finish_login_doesnt_count_admin_sessions_toward_the_plans_limit() {
        let mut storage = MockUsersStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut sessions = MockSessionsService::new();
        let mut accounts = MockAccountsService::new();
        let mut opaque = MockOpaqueServer::new();

        // The plan allows one session, and the only open one is an admin
        // session: a regular login still fits.
        let user = FakeUser::new().with_role(Role::Admin).build();
        let open = vec![
            FakeSession::new()
                .with_user_id(user.id())
                .with_admin(true)
                .build(),
        ];
        let new_session = FakeSession::new().with_user_id(user.id()).build();
        expect_successful_login(&mut storage, &mut uuid_provider, &mut opaque, &user);
        expect_session_limit_check(&mut accounts, &mut sessions, &user, 1, open);
        let returned = new_session.clone();
        sessions
            .expect_create()
            .with(eq(NewSession {
                user_id: user.id(),
                name: "new device".to_string(),
                admin: false,
            }))
            .times(1)
            .return_once(move |_| Ok(returned));

        let service = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            MockClockProvider::new(),
            opaque,
        );
        let outcome = login(&service, &user, None).await.unwrap();

        assert!(matches!(outcome, LoginOutcome::LoggedIn(_)));
    }

    #[tokio::test]
    async fn finish_login_offers_only_counted_sessions_to_replace() {
        let mut storage = MockUsersStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut sessions = MockSessionsService::new();
        let mut accounts = MockAccountsService::new();
        let mut opaque = MockOpaqueServer::new();

        let user = FakeUser::new().with_role(Role::Admin).build();
        let admin = FakeSession::new()
            .with_user_id(user.id())
            .with_admin(true)
            .build();
        let regular = FakeSession::new().with_user_id(user.id()).build();
        expect_successful_login(&mut storage, &mut uuid_provider, &mut opaque, &user);
        expect_session_limit_check(
            &mut accounts,
            &mut sessions,
            &user,
            1,
            vec![admin.clone(), regular.clone()],
        );
        // No `expect_revoke_by_id()`/`expect_create()`: replacing the admin
        // session frees no slot, so nothing is closed or opened.

        let service = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            MockClockProvider::new(),
            opaque,
        );
        let outcome = login(&service, &user, Some(admin.id())).await.unwrap();

        assert_eq!(
            outcome,
            LoginOutcome::SessionLimitReached(SessionLimitReached {
                max_sessions: 1,
                sessions: vec![regular],
            })
        );
    }

    #[tokio::test]
    async fn finish_login_rolls_back_if_the_replacing_session_cant_be_opened() {
        let mut storage = MockUsersStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut sessions = MockSessionsService::new();
        let mut accounts = MockAccountsService::new();
        let mut opaque = MockOpaqueServer::new();
        let transactor = Arc::new(FakeTransactor::new());

        let user = FakeUser::new().build();
        let replaced = FakeSession::new().with_user_id(user.id()).build();
        expect_successful_login(&mut storage, &mut uuid_provider, &mut opaque, &user);
        expect_session_limit_check(
            &mut accounts,
            &mut sessions,
            &user,
            1,
            vec![replaced.clone()],
        );
        sessions
            .expect_revoke_by_id()
            .times(1)
            .return_once(|_| Ok(()));
        sessions.expect_create().times(1).return_once(|_| {
            Err(crate::domains::sessions::SessionsError::Storage(
                "boom".to_string(),
            ))
        });

        let service = service_with_transactor(
            storage,
            uuid_provider,
            sessions,
            accounts,
            MockClockProvider::new(),
            opaque,
            transactor.clone(),
        );
        let err = login(&service, &user, Some(replaced.id()))
            .await
            .unwrap_err();

        // The replaced session's deletion is rolled back with it.
        assert!(matches!(err, UsersError::Storage(_)));
        assert_eq!(transactor.commits(), 0);
        assert_eq!(transactor.rollbacks(), 1);
    }

    #[tokio::test]
    async fn list_sessions_lists_the_users_account_sessions() {
        let user_id = uuid::Uuid::now_v7();
        let open = vec![
            FakeSession::new().with_user_id(user_id).build(),
            FakeSession::new().build(),
        ];
        let mut sessions = MockSessionsService::new();
        let returned = open.clone();
        sessions
            .expect_list_my_account()
            .with(eq(ListMyAccountSessions { user_id }))
            .times(1)
            .return_once(move |_| Ok(returned));

        let service = service(
            MockUsersStorage::new(),
            MockUuidProvider::new(),
            sessions,
            MockAccountsService::new(),
            MockClockProvider::new(),
            MockOpaqueServer::new(),
        );
        let listed = service
            .list_sessions(ListSessions { user_id })
            .await
            .unwrap();

        assert_eq!(listed, open);
    }

    #[tokio::test]
    async fn revoke_session_closes_one_of_the_accounts_sessions() {
        let user_id = uuid::Uuid::now_v7();
        let target = FakeSession::new().build();
        let mut sessions = MockSessionsService::new();
        let open = vec![
            FakeSession::new().with_user_id(user_id).build(),
            target.clone(),
        ];
        sessions
            .expect_list_my_account()
            .with(eq(ListMyAccountSessions { user_id }))
            .times(1)
            .return_once(move |_| Ok(open));
        sessions
            .expect_revoke_by_id()
            .with(eq(RevokeSessionById {
                session_id: target.id(),
            }))
            .times(1)
            .return_once(|_| Ok(()));

        let service = service(
            MockUsersStorage::new(),
            MockUuidProvider::new(),
            sessions,
            MockAccountsService::new(),
            MockClockProvider::new(),
            MockOpaqueServer::new(),
        );

        service
            .revoke_session(RevokeSession {
                user_id,
                session_id: target.id(),
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn revoke_session_rejects_a_session_outside_the_account() {
        let user_id = uuid::Uuid::now_v7();
        let mut sessions = MockSessionsService::new();
        let open = vec![FakeSession::new().with_user_id(user_id).build()];
        sessions
            .expect_list_my_account()
            .times(1)
            .return_once(move |_| Ok(open));
        // No `expect_revoke_by_id()`: the mock panics if anything is closed.

        let service = service(
            MockUsersStorage::new(),
            MockUuidProvider::new(),
            sessions,
            MockAccountsService::new(),
            MockClockProvider::new(),
            MockOpaqueServer::new(),
        );
        let err = service
            .revoke_session(RevokeSession {
                user_id,
                session_id: uuid::Uuid::now_v7(),
            })
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::NotFound));
    }

    #[tokio::test]
    async fn revoke_session_reports_a_session_closed_in_the_meantime_as_not_found() {
        let user_id = uuid::Uuid::now_v7();
        let target = FakeSession::new().with_user_id(user_id).build();
        let mut sessions = MockSessionsService::new();
        let open = vec![target.clone()];
        sessions
            .expect_list_my_account()
            .times(1)
            .return_once(move |_| Ok(open));
        sessions
            .expect_revoke_by_id()
            .times(1)
            .return_once(|_| Err(SessionsError::NotFound));

        let service = service(
            MockUsersStorage::new(),
            MockUuidProvider::new(),
            sessions,
            MockAccountsService::new(),
            MockClockProvider::new(),
            MockOpaqueServer::new(),
        );
        let err = service
            .revoke_session(RevokeSession {
                user_id,
                session_id: target.id(),
            })
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::NotFound));
    }

    /// A service set up for one `start_password_check` by `user`, whose
    /// OPAQUE finish answers `finish_ok` (`None`: never reached).
    fn password_check_service(user: &User, finish_ok: Option<bool>) -> DefaultUsersService {
        let mut storage = MockUsersStorage::new();
        let fetched = user.clone();
        storage
            .expect_fetch_by_id()
            .with(eq(user.id()))
            .times(1)
            .return_once(move |_| Ok(Some(fetched)));
        let mut uuid_provider = MockUuidProvider::new();
        uuid_provider
            .expect_generate()
            .times(1)
            .return_const(uuid::Uuid::now_v7());
        let mut opaque = MockOpaqueServer::new();
        let (username, record) = (user.username().to_string(), user.opaque_record().to_vec());
        opaque
            .expect_login_start()
            .withf(move |name, stored, request| {
                name == username.as_bytes()
                    && *stored == Some(record.as_slice())
                    && request == b"the-request"
            })
            .times(1)
            .returning(|_, _, _| Ok((b"the-response".to_vec(), b"the-state".to_vec())));
        if let Some(ok) = finish_ok {
            opaque
                .expect_login_finish()
                .withf(|state, finalization| state == b"the-state" && finalization == b"the-upload")
                .times(1)
                .returning(move |_, _| {
                    if ok {
                        Ok(())
                    } else {
                        Err(OpaqueError::InvalidLogin)
                    }
                });
        }
        // No session is ever opened or listed, and nothing written.
        service(
            storage,
            uuid_provider,
            MockSessionsService::new(),
            MockAccountsService::new(),
            MockClockProvider::new(),
            opaque,
        )
    }

    async fn start_check(service: &DefaultUsersService, user: &User) -> String {
        let (login_id, response) = service
            .start_password_check(StartPasswordCheck {
                user_id: user.id(),
                opaque_request: b"the-request".to_vec(),
            })
            .await
            .unwrap();
        assert_eq!(response, b"the-response");
        login_id
    }

    async fn finish_check(
        service: &DefaultUsersService,
        user_id: Uuid,
        login_id: String,
    ) -> Result<()> {
        service
            .finish_password_check(FinishPasswordCheck {
                user_id,
                login_id,
                opaque_upload: b"the-upload".to_vec(),
            })
            .await
    }

    #[tokio::test]
    async fn a_password_check_passes_with_the_right_password() {
        let user = FakeUser::new().build();
        let service = password_check_service(&user, Some(true));

        let login_id = start_check(&service, &user).await;

        finish_check(&service, user.id(), login_id).await.unwrap();
    }

    #[tokio::test]
    async fn a_password_check_fails_with_the_wrong_password() {
        let user = FakeUser::new().build();
        let service = password_check_service(&user, Some(false));

        let login_id = start_check(&service, &user).await;
        let err = finish_check(&service, user.id(), login_id)
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::InvalidCredentials));
    }

    #[tokio::test]
    async fn a_password_check_cant_vouch_for_another_user() {
        let user = FakeUser::new().build();
        let service = password_check_service(&user, None);

        let login_id = start_check(&service, &user).await;
        let err = finish_check(&service, Uuid::now_v7(), login_id.clone())
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::InvalidCredentials));
        // Consumed by the failed attempt: single-use, like a login's.
        let err = finish_check(&service, user.id(), login_id)
            .await
            .unwrap_err();
        assert!(matches!(err, UsersError::InvalidCredentials));
    }

    #[tokio::test]
    async fn a_password_check_never_finishes_a_login() {
        let user = FakeUser::new().build();
        let service = password_check_service(&user, None);

        let login_id = start_check(&service, &user).await;
        let err = finish(&service, login_id).await.unwrap_err();

        assert!(matches!(err, UsersError::InvalidCredentials));
    }

    #[tokio::test]
    async fn a_login_never_finishes_a_password_check() {
        let service = starting_service(PENDING_LOGIN_TTL, MAX_PENDING_LOGINS);

        let login_id = start(&service).await;
        let err = finish_check(&service, Uuid::now_v7(), login_id)
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::InvalidCredentials));
    }

    #[tokio::test]
    async fn a_password_check_of_an_unknown_user_fails_with_not_found() {
        let mut storage = MockUsersStorage::new();
        storage
            .expect_fetch_by_id()
            .times(1)
            .return_once(|_| Ok(None));
        let service = service(
            storage,
            MockUuidProvider::new(),
            MockSessionsService::new(),
            MockAccountsService::new(),
            MockClockProvider::new(),
            MockOpaqueServer::new(),
        );

        let err = service
            .start_password_check(StartPasswordCheck {
                user_id: Uuid::now_v7(),
                opaque_request: b"the-request".to_vec(),
            })
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::NotFound));
    }

    #[tokio::test]
    async fn start_change_password_looks_up_the_username_from_the_user_id() {
        let mut storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let accounts = MockAccountsService::new();
        let clock_provider = MockClockProvider::new();
        let mut opaque = MockOpaqueServer::new();

        let user = FakeUser::new().with_username("alice").build();
        let returned_user = user.clone();
        storage
            .expect_fetch_by_id()
            .with(eq(user.id()))
            .times(1)
            .return_once(move |_| Ok(Some(returned_user)));

        opaque
            .expect_registration_start()
            .withf(|credential_identifier, request| {
                credential_identifier == b"alice" && request == b"the-request"
            })
            .times(1)
            .returning(|_, _| Ok(b"the-response".to_vec()));

        let response = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
        )
        .start_change_password(StartChangePassword {
            user_id: user.id(),
            opaque_request: b"the-request".to_vec(),
        })
        .await
        .unwrap();

        assert_eq!(response, b"the-response");
    }

    #[tokio::test]
    async fn start_change_password_rejects_an_unknown_user_id() {
        let mut storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let accounts = MockAccountsService::new();
        let clock_provider = MockClockProvider::new();
        // No `expect_registration_start()` set up: the mock panics if it's
        // called, proving an unknown user id never reaches the OPAQUE
        // server at all.
        let opaque = MockOpaqueServer::new();

        let user_id = Uuid::now_v7();
        storage
            .expect_fetch_by_id()
            .with(eq(user_id))
            .times(1)
            .return_once(|_| Ok(None));

        let err = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
        )
        .start_change_password(StartChangePassword {
            user_id,
            opaque_request: b"the-request".to_vec(),
        })
        .await
        .unwrap_err();

        assert!(matches!(err, UsersError::NotFound));
    }

    #[tokio::test]
    async fn finish_change_password_replaces_the_opaque_record_and_master_key() {
        let mut storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let mut sessions = MockSessionsService::new();
        let accounts = MockAccountsService::new();
        let clock_provider = MockClockProvider::new();
        let mut opaque = MockOpaqueServer::new();

        let user_id = Uuid::now_v7();
        opaque
            .expect_registration_finish()
            .withf(|upload| upload == b"the-upload")
            .times(1)
            .returning(|_| Ok(b"the-new-record".to_vec()));
        storage
            .expect_update_password()
            .withf(move |id, record, key| {
                *id == user_id && record == b"the-new-record" && key == b"the-new-key"
            })
            .times(1)
            .return_once(|_, _, _| Ok(()));
        let current = FakeSession::new().with_user_id(user_id).build();
        let others = [
            FakeSession::new().with_user_id(user_id).build(),
            FakeSession::new().with_user_id(user_id).build(),
        ];
        let listed = vec![others[0].clone(), current.clone(), others[1].clone()];
        sessions
            .expect_list_by_user()
            .with(eq(ListUserSessions { user_id }))
            .times(1)
            .return_once(move |_| Ok(listed));
        for other in &others {
            sessions
                .expect_revoke_by_id()
                .with(eq(RevokeSessionById {
                    session_id: other.id(),
                }))
                .times(1)
                .return_once(|_| Ok(()));
        }
        // The current session is never revoked: no expectation matches it.
        let transactor = Arc::new(FakeTransactor::new());

        service_with_transactor(
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
            transactor.clone(),
        )
        .finish_change_password(FinishChangePassword {
            user_id,
            session_id: current.id(),
            opaque_upload: b"the-upload".to_vec(),
            encrypted_master_key: b"the-new-key".to_vec(),
        })
        .await
        .unwrap();

        assert_eq!((transactor.commits(), transactor.rollbacks()), (1, 0));
    }

    #[tokio::test]
    async fn finish_change_password_rolls_back_if_another_session_cant_be_closed() {
        let mut storage = MockUsersStorage::new();
        let mut sessions = MockSessionsService::new();
        let mut opaque = MockOpaqueServer::new();
        let user_id = Uuid::now_v7();
        opaque
            .expect_registration_finish()
            .times(1)
            .returning(|_| Ok(b"the-new-record".to_vec()));
        storage
            .expect_update_password()
            .times(1)
            .return_once(|_, _, _| Ok(()));
        let other = FakeSession::new().with_user_id(user_id).build();
        sessions
            .expect_list_by_user()
            .times(1)
            .return_once(move |_| Ok(vec![other]));
        sessions
            .expect_revoke_by_id()
            .times(1)
            .return_once(|_| Err(SessionsError::Storage("boom".to_string())));
        let transactor = Arc::new(FakeTransactor::new());

        let err = service_with_transactor(
            storage,
            MockUuidProvider::new(),
            sessions,
            MockAccountsService::new(),
            MockClockProvider::new(),
            opaque,
            transactor.clone(),
        )
        .finish_change_password(FinishChangePassword {
            user_id,
            session_id: Uuid::now_v7(),
            opaque_upload: b"the-upload".to_vec(),
            encrypted_master_key: b"the-new-key".to_vec(),
        })
        .await
        .unwrap_err();

        assert!(matches!(err, UsersError::Storage(_)));
        assert_eq!((transactor.commits(), transactor.rollbacks()), (0, 1));
    }

    #[tokio::test]
    async fn finish_change_password_rejects_an_empty_encrypted_master_key() {
        // No expectations at all: invalid input is rejected before the
        // OPAQUE server or storage is reached.
        let err = service(
            MockUsersStorage::new(),
            MockUuidProvider::new(),
            MockSessionsService::new(),
            MockAccountsService::new(),
            MockClockProvider::new(),
            MockOpaqueServer::new(),
        )
        .finish_change_password(FinishChangePassword {
            user_id: Uuid::now_v7(),
            session_id: Uuid::now_v7(),
            opaque_upload: b"the-upload".to_vec(),
            encrypted_master_key: Vec::new(),
        })
        .await
        .unwrap_err();

        assert!(matches!(err, UsersError::Validation(_)));
    }

    const RECOVERY_AUTH_KEY: [u8; 32] = [7; 32];

    /// Sets up `storage` so `user` has a recovery key whose auth key is
    /// [`RECOVERY_AUTH_KEY`], encrypting `b"the-recovery-wrapped-key"`,
    /// looked up `times` times.
    fn expect_recovery_key(storage: &mut MockUsersStorage, user: &User, times: usize) {
        let returned = user.clone();
        storage
            .expect_fetch_by_username()
            .with(eq(user.username().to_string()))
            .times(times)
            .returning(move |_| Ok(Some(returned.clone())));
        let recovery_key = FakeRecoveryKey::new()
            .with_verifier(recovery_verifier(&RECOVERY_AUTH_KEY))
            .with_encrypted_master_key(b"the-recovery-wrapped-key".to_vec())
            .build();
        storage
            .expect_fetch_recovery_key()
            .with(eq(user.id()))
            .times(times)
            .returning(move |_| Ok(Some(recovery_key.clone())));
    }

    fn start_recovery_input(user: &User, recovery_auth_key: [u8; 32]) -> StartRecovery {
        StartRecovery {
            username: user.username().to_string(),
            recovery_auth_key: recovery_auth_key.to_vec(),
            opaque_request: b"the-request".to_vec(),
        }
    }

    fn finish_recovery_input(user: &User, recovery_auth_key: [u8; 32]) -> FinishRecovery {
        FinishRecovery {
            username: user.username().to_string(),
            recovery_auth_key: recovery_auth_key.to_vec(),
            opaque_upload: b"the-upload".to_vec(),
            encrypted_master_key: b"the-new-key".to_vec(),
            device_name: "new device".to_string(),
        }
    }

    #[tokio::test]
    async fn set_recovery_key_persists_only_a_digest_of_the_auth_key() {
        let mut storage = MockUsersStorage::new();
        let mut clock_provider = MockClockProvider::new();

        let user_id = Uuid::now_v7();
        let now = crate::testing::random_past_time();
        clock_provider.expect_now().times(1).return_const(now);
        let expected = FakeRecoveryKey::new()
            .with_verifier(Sha256::digest(RECOVERY_AUTH_KEY).to_vec())
            .with_encrypted_master_key(b"the-recovery-wrapped-key".to_vec())
            .with_created_at(now)
            .build();
        storage
            .expect_set_recovery_key()
            .withf(move |id, recovery_key| *id == user_id && *recovery_key == expected)
            .times(1)
            .return_once(|_, _| Ok(()));

        service(
            storage,
            MockUuidProvider::new(),
            MockSessionsService::new(),
            MockAccountsService::new(),
            clock_provider,
            MockOpaqueServer::new(),
        )
        .set_recovery_key(SetRecoveryKey {
            user_id,
            recovery_auth_key: RECOVERY_AUTH_KEY.to_vec(),
            recovery_encrypted_master_key: b"the-recovery-wrapped-key".to_vec(),
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn set_recovery_key_rejects_an_auth_key_of_the_wrong_length() {
        let err = service(
            MockUsersStorage::new(),
            MockUuidProvider::new(),
            MockSessionsService::new(),
            MockAccountsService::new(),
            MockClockProvider::new(),
            MockOpaqueServer::new(),
        )
        .set_recovery_key(SetRecoveryKey {
            user_id: Uuid::now_v7(),
            recovery_auth_key: vec![7; 16],
            recovery_encrypted_master_key: b"the-recovery-wrapped-key".to_vec(),
        })
        .await
        .unwrap_err();

        assert!(matches!(err, UsersError::Validation(_)));
    }

    #[tokio::test]
    async fn delete_recovery_key_removes_the_users_recovery_key() {
        let mut storage = MockUsersStorage::new();
        let user_id = Uuid::now_v7();
        storage
            .expect_delete_recovery_key()
            .with(eq(user_id))
            .times(1)
            .return_once(|_| Ok(()));

        service(
            storage,
            MockUuidProvider::new(),
            MockSessionsService::new(),
            MockAccountsService::new(),
            MockClockProvider::new(),
            MockOpaqueServer::new(),
        )
        .delete_recovery_key(DeleteRecoveryKey { user_id })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn mark_deleted_marks_the_user_as_of_now() {
        let mut storage = MockUsersStorage::new();
        let mut clock = MockClockProvider::new();
        let user_id = Uuid::now_v7();
        let now = std::time::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        clock.expect_now().times(1).return_const(now);
        storage
            .expect_mark_deleted()
            .with(eq(user_id), eq(now))
            .times(1)
            .return_once(|_, _| Ok(()));

        service(
            storage,
            MockUuidProvider::new(),
            MockSessionsService::new(),
            MockAccountsService::new(),
            clock,
            MockOpaqueServer::new(),
        )
        .mark_deleted(MarkUserDeleted { user_id })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn list_deleted_lists_the_users_marked_deleted() {
        let mut storage = MockUsersStorage::new();
        let user_id = Uuid::now_v7();
        let excluded = Uuid::now_v7();
        storage
            .expect_list_deleted()
            .with(eq(25), eq(vec![excluded]))
            .times(1)
            .return_once(move |_, _| Ok(vec![user_id]));

        let listed = service(
            storage,
            MockUuidProvider::new(),
            MockSessionsService::new(),
            MockAccountsService::new(),
            MockClockProvider::new(),
            MockOpaqueServer::new(),
        )
        .list_deleted(ListDeletedUsers {
            limit: 25,
            excluding: vec![excluded],
        })
        .await
        .unwrap();

        assert_eq!(listed, vec![user_id]);
    }

    #[tokio::test]
    async fn list_deleted_rejects_a_limit_out_of_range() {
        for limit in [0, super::super::MAX_LIST_DELETED_LIMIT + 1] {
            // No expectations: invalid input never reaches storage.
            let err = service(
                MockUsersStorage::new(),
                MockUuidProvider::new(),
                MockSessionsService::new(),
                MockAccountsService::new(),
                MockClockProvider::new(),
                MockOpaqueServer::new(),
            )
            .list_deleted(ListDeletedUsers {
                limit,
                excluding: Vec::new(),
            })
            .await
            .unwrap_err();

            assert!(matches!(err, UsersError::Validation(_)), "limit {limit}");
        }
    }

    #[tokio::test]
    async fn fetch_recovery_key_status_reports_when_the_key_was_set_up() {
        let mut storage = MockUsersStorage::new();
        let user_id = Uuid::now_v7();
        let recovery_key = FakeRecoveryKey::new().build();
        let created_at = recovery_key.created_at();
        storage
            .expect_fetch_recovery_key()
            .with(eq(user_id))
            .times(1)
            .return_once(move |_| Ok(Some(recovery_key)));

        let status = service(
            storage,
            MockUuidProvider::new(),
            MockSessionsService::new(),
            MockAccountsService::new(),
            MockClockProvider::new(),
            MockOpaqueServer::new(),
        )
        .fetch_recovery_key_status(FetchRecoveryKeyStatus { user_id })
        .await
        .unwrap();

        assert_eq!(status, Some(created_at));
    }

    #[tokio::test]
    async fn fetch_recovery_key_status_reports_none_without_a_recovery_key() {
        let mut storage = MockUsersStorage::new();
        storage
            .expect_fetch_recovery_key()
            .times(1)
            .return_once(|_| Ok(None));

        let status = service(
            storage,
            MockUuidProvider::new(),
            MockSessionsService::new(),
            MockAccountsService::new(),
            MockClockProvider::new(),
            MockOpaqueServer::new(),
        )
        .fetch_recovery_key_status(FetchRecoveryKeyStatus {
            user_id: Uuid::now_v7(),
        })
        .await
        .unwrap();

        assert_eq!(status, None);
    }

    #[tokio::test]
    async fn start_recovery_returns_the_registration_response_and_the_recovery_wrapped_key() {
        let mut storage = MockUsersStorage::new();
        let mut opaque = MockOpaqueServer::new();
        let user = FakeUser::new().build();
        expect_recovery_key(&mut storage, &user, 1);
        let username = user.username().to_string();
        opaque
            .expect_registration_start()
            .withf(move |credential_identifier, request| {
                credential_identifier == username.as_bytes() && request == b"the-request"
            })
            .times(1)
            .returning(|_, _| Ok(b"the-response".to_vec()));

        let started = service(
            storage,
            MockUuidProvider::new(),
            MockSessionsService::new(),
            MockAccountsService::new(),
            MockClockProvider::new(),
            opaque,
        )
        .start_recovery(start_recovery_input(&user, RECOVERY_AUTH_KEY))
        .await
        .unwrap();

        assert_eq!(
            started,
            RecoveryStarted {
                opaque_response: b"the-response".to_vec(),
                recovery_encrypted_master_key: b"the-recovery-wrapped-key".to_vec(),
            }
        );
    }

    #[tokio::test]
    async fn start_recovery_rejects_the_wrong_recovery_key() {
        let mut storage = MockUsersStorage::new();
        let user = FakeUser::new().build();
        expect_recovery_key(&mut storage, &user, 1);

        let err = service(
            storage,
            MockUuidProvider::new(),
            MockSessionsService::new(),
            MockAccountsService::new(),
            MockClockProvider::new(),
            MockOpaqueServer::new(),
        )
        .start_recovery(start_recovery_input(&user, [8; 32]))
        .await
        .unwrap_err();

        assert!(matches!(err, UsersError::InvalidCredentials));
    }

    #[tokio::test]
    async fn start_recovery_rejects_a_user_without_a_recovery_key() {
        let mut storage = MockUsersStorage::new();
        let user = FakeUser::new().build();
        let returned = user.clone();
        storage
            .expect_fetch_by_username()
            .times(1)
            .return_once(move |_| Ok(Some(returned)));
        storage
            .expect_fetch_recovery_key()
            .times(1)
            .return_once(|_| Ok(None));

        let err = service(
            storage,
            MockUuidProvider::new(),
            MockSessionsService::new(),
            MockAccountsService::new(),
            MockClockProvider::new(),
            MockOpaqueServer::new(),
        )
        .start_recovery(start_recovery_input(&user, RECOVERY_AUTH_KEY))
        .await
        .unwrap_err();

        assert!(matches!(err, UsersError::InvalidCredentials));
    }

    #[tokio::test]
    async fn start_recovery_rejects_an_unknown_username() {
        let mut storage = MockUsersStorage::new();
        storage
            .expect_fetch_by_username()
            .times(1)
            .return_once(|_| Ok(None));

        let err = service(
            storage,
            MockUuidProvider::new(),
            MockSessionsService::new(),
            MockAccountsService::new(),
            MockClockProvider::new(),
            MockOpaqueServer::new(),
        )
        .start_recovery(start_recovery_input(
            &FakeUser::new().build(),
            RECOVERY_AUTH_KEY,
        ))
        .await
        .unwrap_err();

        assert!(matches!(err, UsersError::InvalidCredentials));
    }

    #[tokio::test]
    async fn finish_recovery_replaces_the_password_and_every_session_with_a_new_one() {
        let mut storage = MockUsersStorage::new();
        let mut sessions = MockSessionsService::new();
        let mut opaque = MockOpaqueServer::new();
        let user = FakeUser::new().build();
        let user_id = user.id();
        expect_recovery_key(&mut storage, &user, 1);
        opaque
            .expect_registration_finish()
            .withf(|upload| upload == b"the-upload")
            .times(1)
            .returning(|_| Ok(b"the-new-record".to_vec()));
        storage
            .expect_update_password()
            .withf(move |id, record, key| {
                *id == user_id && record == b"the-new-record" && key == b"the-new-key"
            })
            .times(1)
            .return_once(|_, _, _| Ok(()));
        sessions
            .expect_revoke_all_for_user()
            .with(eq(RevokeUserSessions { user_id }))
            .times(1)
            .return_once(|_| Ok(2));
        let session = FakeSession::new().with_user_id(user_id).build();
        let returned_session = session.clone();
        sessions
            .expect_create()
            .with(eq(NewSession {
                user_id,
                name: "new device".to_string(),
                admin: false,
            }))
            .times(1)
            .return_once(move |_| Ok(returned_session));

        let transactor = Arc::new(FakeTransactor::new());
        let logged_in = service_with_transactor(
            storage,
            MockUuidProvider::new(),
            sessions,
            MockAccountsService::new(),
            MockClockProvider::new(),
            opaque,
            transactor.clone(),
        )
        .finish_recovery(finish_recovery_input(&user, RECOVERY_AUTH_KEY))
        .await
        .unwrap();

        assert_eq!(logged_in.session, session);
        assert_eq!(logged_in.user.id(), user_id);
        assert_eq!(logged_in.user.opaque_record(), b"the-new-record");
        assert_eq!(logged_in.user.encrypted_master_key(), b"the-new-key");
        assert_eq!((transactor.commits(), transactor.rollbacks()), (1, 0));
    }

    #[tokio::test]
    async fn finish_recovery_changes_nothing_with_the_wrong_recovery_key() {
        let mut storage = MockUsersStorage::new();
        let mut opaque = MockOpaqueServer::new();
        let user = FakeUser::new().build();
        expect_recovery_key(&mut storage, &user, 1);
        opaque
            .expect_registration_finish()
            .times(1)
            .returning(|_| Ok(b"the-new-record".to_vec()));

        let transactor = Arc::new(FakeTransactor::new());
        let err = service_with_transactor(
            storage,
            MockUuidProvider::new(),
            MockSessionsService::new(),
            MockAccountsService::new(),
            MockClockProvider::new(),
            opaque,
            transactor.clone(),
        )
        .finish_recovery(finish_recovery_input(&user, [8; 32]))
        .await
        .unwrap_err();

        assert!(matches!(err, UsersError::InvalidCredentials));
        assert_eq!((transactor.commits(), transactor.rollbacks()), (0, 1));
    }

    #[tokio::test]
    async fn finish_recovery_rolls_back_the_password_change_if_the_session_cant_be_opened() {
        let mut storage = MockUsersStorage::new();
        let mut sessions = MockSessionsService::new();
        let mut opaque = MockOpaqueServer::new();
        let user = FakeUser::new().build();
        expect_recovery_key(&mut storage, &user, 1);
        opaque
            .expect_registration_finish()
            .times(1)
            .returning(|_| Ok(b"the-new-record".to_vec()));
        storage
            .expect_update_password()
            .times(1)
            .return_once(|_, _, _| Ok(()));
        sessions
            .expect_revoke_all_for_user()
            .times(1)
            .return_once(|_| Ok(1));
        sessions.expect_create().times(1).return_once(|_| {
            Err(crate::domains::sessions::SessionsError::Storage(
                "boom".to_string(),
            ))
        });

        let transactor = Arc::new(FakeTransactor::new());
        let err = service_with_transactor(
            storage,
            MockUuidProvider::new(),
            sessions,
            MockAccountsService::new(),
            MockClockProvider::new(),
            opaque,
            transactor.clone(),
        )
        .finish_recovery(finish_recovery_input(&user, RECOVERY_AUTH_KEY))
        .await
        .unwrap_err();

        assert!(matches!(err, UsersError::Storage(_)));
        assert_eq!((transactor.commits(), transactor.rollbacks()), (0, 1));
    }

    /// Expects `user`'s size to leave its account for `account_id`, without
    /// checking `account_id`'s plan (no `reserve_size`).
    fn expect_size_moved(accounts: &mut MockAccountsService, user: &User, account_id: Uuid) {
        accounts
            .expect_release_size()
            .with(eq(ReleaseSize {
                account_id: user.account_id(),
                delta_bytes: user.total_size(),
            }))
            .times(1)
            .return_once(|_| Ok(()));
        accounts
            .expect_add_size()
            .with(eq(AddSize {
                account_id,
                delta_bytes: user.total_size(),
            }))
            .times(1)
            .return_once(|_| Ok(()));
    }

    #[tokio::test]
    async fn move_to_account_makes_the_user_one_of_the_accounts_users_with_its_size() {
        // Init
        let mut storage = MockUsersStorage::new();
        let mut accounts = MockAccountsService::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let user = FakeUser::new().with_total_size(4096).build();
        let account_id = Uuid::now_v7();

        // Mocks
        let returned = user.clone();
        storage
            .expect_fetch_by_id()
            .with(eq(user.id()))
            .times(1)
            .return_once(move |_| Ok(Some(returned)));
        expect_size_moved(&mut accounts, &user, account_id);
        storage
            .expect_set_account()
            .with(eq(user.id()), eq(account_id), eq(Role::AccountUser))
            .times(1)
            .return_once(|_, _, _| Ok(()));

        // Run
        let moved_to = service_with_transactor(
            storage,
            MockUuidProvider::new(),
            MockSessionsService::new(),
            accounts,
            MockClockProvider::new(),
            MockOpaqueServer::new(),
            transactor.clone(),
        )
        .move_to_account(MoveToAccount {
            user_id: user.id(),
            account_id: Some(account_id),
        })
        .await
        .unwrap();

        // Asserts
        assert_eq!(moved_to, account_id);
        assert_eq!((transactor.commits(), transactor.rollbacks()), (1, 0));
    }

    #[tokio::test]
    async fn move_to_account_without_an_account_gives_the_user_a_free_account_it_holds() {
        // Init
        let mut storage = MockUsersStorage::new();
        let mut accounts = MockAccountsService::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let user = FakeUser::new()
            .with_role(Role::AccountUser)
            .with_total_size(10)
            .build();
        let account = FakeAccount::new()
            .with_principal_user_id(user.id())
            .with_plan_id(FREE_PLAN_ID)
            .build();

        // Mocks
        let returned = user.clone();
        storage
            .expect_fetch_by_id()
            .times(1)
            .return_once(move |_| Ok(Some(returned)));
        let created = account.clone();
        accounts
            .expect_create()
            .with(eq(NewAccount {
                principal_user_id: user.id(),
                plan_id: FREE_PLAN_ID.to_string(),
            }))
            .times(1)
            .return_once(move |_| Ok(created));
        expect_size_moved(&mut accounts, &user, account.id());
        storage
            .expect_set_account()
            .with(eq(user.id()), eq(account.id()), eq(Role::AccountHolder))
            .times(1)
            .return_once(|_, _, _| Ok(()));

        // Run
        let moved_to = service_with_transactor(
            storage,
            MockUuidProvider::new(),
            MockSessionsService::new(),
            accounts,
            MockClockProvider::new(),
            MockOpaqueServer::new(),
            transactor.clone(),
        )
        .move_to_account(MoveToAccount {
            user_id: user.id(),
            account_id: None,
        })
        .await
        .unwrap();

        // Asserts
        assert_eq!(moved_to, account.id());
        assert_eq!((transactor.commits(), transactor.rollbacks()), (1, 0));
    }

    #[tokio::test]
    async fn move_to_account_rejects_an_unknown_user() {
        // Init: nothing is created nor moved.
        let mut storage = MockUsersStorage::new();
        storage
            .expect_fetch_by_id()
            .times(1)
            .return_once(|_| Ok(None));

        // Run
        let err = service(
            storage,
            MockUuidProvider::new(),
            MockSessionsService::new(),
            MockAccountsService::new(),
            MockClockProvider::new(),
            MockOpaqueServer::new(),
        )
        .move_to_account(MoveToAccount {
            user_id: Uuid::now_v7(),
            account_id: None,
        })
        .await
        .unwrap_err();

        // Asserts
        assert!(matches!(err, UsersError::NotFound));
    }

    #[tokio::test]
    async fn move_to_account_rolls_the_size_back_if_the_user_cant_be_moved() {
        // Init
        let mut storage = MockUsersStorage::new();
        let mut accounts = MockAccountsService::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let user = FakeUser::new().with_total_size(1).build();
        let account_id = Uuid::now_v7();

        // Mocks
        let returned = user.clone();
        storage
            .expect_fetch_by_id()
            .times(1)
            .return_once(move |_| Ok(Some(returned)));
        expect_size_moved(&mut accounts, &user, account_id);
        storage
            .expect_set_account()
            .times(1)
            .return_once(|_, _, _| Err(UsersError::Storage("boom".to_string())));

        // Run
        let err = service_with_transactor(
            storage,
            MockUuidProvider::new(),
            MockSessionsService::new(),
            accounts,
            MockClockProvider::new(),
            MockOpaqueServer::new(),
            transactor.clone(),
        )
        .move_to_account(MoveToAccount {
            user_id: user.id(),
            account_id: Some(account_id),
        })
        .await
        .unwrap_err();

        // Asserts
        assert!(matches!(err, UsersError::Storage(_)));
        assert_eq!((transactor.commits(), transactor.rollbacks()), (0, 1));
    }

    #[tokio::test]
    async fn add_to_total_size_reserves_the_size_on_the_users_account_first() {
        let mut storage = MockUsersStorage::new();
        let mut accounts = MockAccountsService::new();
        let transactor = Arc::new(FakeTransactor::new());

        let user = FakeUser::new().build();
        let user_id = user.id();
        let account_id = user.account_id();
        storage
            .expect_fetch_by_id()
            .with(eq(user_id))
            .times(1)
            .return_once(move |_| Ok(Some(user)));
        accounts
            .expect_reserve_size()
            .with(eq(ReserveSize {
                account_id,
                delta_bytes: 42,
            }))
            .times(1)
            .return_once(|_| Ok(()));
        storage
            .expect_add_to_total_size()
            .with(eq(user_id), eq(42u64))
            .times(1)
            .return_once(|_, _| Ok(()));

        service_with_transactor(
            storage,
            MockUuidProvider::new(),
            MockSessionsService::new(),
            accounts,
            MockClockProvider::new(),
            MockOpaqueServer::new(),
            transactor.clone(),
        )
        .add_to_total_size(AddToTotalSize {
            user_id,
            delta_bytes: 42,
        })
        .await
        .unwrap();

        assert_eq!(transactor.commits(), 1);
    }

    #[tokio::test]
    async fn add_to_total_size_fails_with_quota_exceeded_without_adding_anything() {
        let mut storage = MockUsersStorage::new();
        let mut accounts = MockAccountsService::new();
        let transactor = Arc::new(FakeTransactor::new());

        let user = FakeUser::new().build();
        let user_id = user.id();
        storage
            .expect_fetch_by_id()
            .times(1)
            .return_once(move |_| Ok(Some(user)));
        accounts
            .expect_reserve_size()
            .times(1)
            .return_once(|_| Err(AccountsError::SizeQuotaExceeded("full".to_string())));
        // No `expect_add_to_total_size()`: the user's total must not move.

        let err = service_with_transactor(
            storage,
            MockUuidProvider::new(),
            MockSessionsService::new(),
            accounts,
            MockClockProvider::new(),
            MockOpaqueServer::new(),
            transactor.clone(),
        )
        .add_to_total_size(AddToTotalSize {
            user_id,
            delta_bytes: 42,
        })
        .await
        .unwrap_err();

        assert!(matches!(err, UsersError::QuotaExceeded(_)));
        assert_eq!(transactor.rollbacks(), 1);
    }

    #[tokio::test]
    async fn remove_from_total_size_releases_the_size_on_the_users_account_too() {
        let mut storage = MockUsersStorage::new();
        let mut accounts = MockAccountsService::new();
        let transactor = Arc::new(FakeTransactor::new());

        let user = FakeUser::new().build();
        let user_id = user.id();
        let account_id = user.account_id();
        storage
            .expect_fetch_by_id()
            .with(eq(user_id))
            .times(1)
            .return_once(move |_| Ok(Some(user)));
        accounts
            .expect_release_size()
            .with(eq(ReleaseSize {
                account_id,
                delta_bytes: 42,
            }))
            .times(1)
            .return_once(|_| Ok(()));
        storage
            .expect_remove_from_total_size()
            .with(eq(user_id), eq(42u64))
            .times(1)
            .return_once(|_, _| Ok(()));

        service_with_transactor(
            storage,
            MockUuidProvider::new(),
            MockSessionsService::new(),
            accounts,
            MockClockProvider::new(),
            MockOpaqueServer::new(),
            transactor.clone(),
        )
        .remove_from_total_size(RemoveFromTotalSize {
            user_id,
            delta_bytes: 42,
        })
        .await
        .unwrap();

        assert_eq!(transactor.commits(), 1);
    }

    #[tokio::test]
    async fn remove_from_total_size_rejects_an_unknown_user_id() {
        let mut storage = MockUsersStorage::new();
        storage
            .expect_fetch_by_id()
            .times(1)
            .return_once(|_| Ok(None));

        let err = service(
            storage,
            MockUuidProvider::new(),
            MockSessionsService::new(),
            MockAccountsService::new(),
            MockClockProvider::new(),
            MockOpaqueServer::new(),
        )
        .remove_from_total_size(RemoveFromTotalSize {
            user_id: uuid::Uuid::now_v7(),
            delta_bytes: 42,
        })
        .await
        .unwrap_err();

        assert!(matches!(err, UsersError::NotFound));
    }

    #[tokio::test]
    async fn add_to_total_size_rejects_an_unknown_user_id() {
        let mut storage = MockUsersStorage::new();

        storage
            .expect_fetch_by_id()
            .times(1)
            .return_once(|_| Ok(None));

        let err = service(
            storage,
            MockUuidProvider::new(),
            MockSessionsService::new(),
            MockAccountsService::new(),
            MockClockProvider::new(),
            MockOpaqueServer::new(),
        )
        .add_to_total_size(AddToTotalSize {
            user_id: uuid::Uuid::now_v7(),
            delta_bytes: 42,
        })
        .await
        .unwrap_err();

        assert!(matches!(err, UsersError::NotFound));
    }

    #[tokio::test]
    async fn fetches_a_user_by_id() {
        let mut storage = MockUsersStorage::new();

        let user = FakeUser::new().build();
        let returned = user.clone();
        storage
            .expect_fetch_by_id()
            .with(eq(user.id()))
            .times(1)
            .return_once(move |_| Ok(Some(returned)));

        let fetched = service(
            storage,
            MockUuidProvider::new(),
            MockSessionsService::new(),
            MockAccountsService::new(),
            MockClockProvider::new(),
            MockOpaqueServer::new(),
        )
        .fetch_by_id(FetchUserById { user_id: user.id() })
        .await
        .unwrap();

        assert_eq!(fetched, Some(user));
    }

    #[tokio::test]
    async fn start_registration_rejects_a_username_that_is_too_short() {
        let storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let accounts = MockAccountsService::new();
        let clock_provider = MockClockProvider::new();
        // No `expect_registration_start()` set up: the mock panics if it's
        // called, proving an invalid username never reaches the OPAQUE
        // server at all.
        let opaque = MockOpaqueServer::new();

        let err = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
        )
        .start_registration(StartRegistration {
            username: "ab".to_string(),
            opaque_request: b"the-request".to_vec(),
        })
        .await
        .unwrap_err();

        assert!(matches!(err, UsersError::Validation(_)));
    }

    #[tokio::test]
    async fn start_registration_rejects_a_username_with_invalid_characters() {
        let storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let accounts = MockAccountsService::new();
        let clock_provider = MockClockProvider::new();
        let opaque = MockOpaqueServer::new();

        let err = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
        )
        .start_registration(StartRegistration {
            username: "bad username!".to_string(),
            opaque_request: b"the-request".to_vec(),
        })
        .await
        .unwrap_err();

        assert!(matches!(err, UsersError::Validation(_)));
    }

    #[tokio::test]
    async fn start_registration_rejects_an_empty_opaque_request() {
        let storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let accounts = MockAccountsService::new();
        let clock_provider = MockClockProvider::new();
        let opaque = MockOpaqueServer::new();

        let err = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
        )
        .start_registration(StartRegistration {
            username: "alice".to_string(),
            opaque_request: Vec::new(),
        })
        .await
        .unwrap_err();

        assert!(matches!(err, UsersError::Validation(_)));
    }

    #[tokio::test]
    async fn finish_login_rejects_a_disguised_device_name_before_its_login_id_is_used() {
        // No expectations at all: the pending login isn't even looked up.
        let err = service(
            MockUsersStorage::new(),
            MockUuidProvider::new(),
            MockSessionsService::new(),
            MockAccountsService::new(),
            MockClockProvider::new(),
            MockOpaqueServer::new(),
        )
        .finish_login(FinishLogin {
            login_id: "a-login-id".to_string(),
            opaque_upload: b"the-upload".to_vec(),
            device_name: "Pierre's \u{202E}enohPi".to_string(),
            replace_session_id: None,
            admin_session: false,
        })
        .await
        .unwrap_err();

        let UsersError::Validation(error) = err else {
            panic!("expected a validation error, got {err:?}");
        };
        let Some(errors::ErrorDetails::ValidationError(fields)) = error.details else {
            panic!("expected field errors");
        };
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].field, "device_name");
        assert_eq!(fields[0].code, errors::ErrorCode::InvalidCharacter);
    }

    #[tokio::test]
    async fn finish_registration_rejects_an_invalid_device_name() {
        let storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let accounts = MockAccountsService::new();
        let clock_provider = MockClockProvider::new();
        // No `expect_registration_finish()` set up: the mock panics if it's
        // called, proving invalid input never reaches the OPAQUE server or
        // storage at all.
        let opaque = MockOpaqueServer::new();

        let err = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
        )
        .finish_registration(NewUser {
            username: "alice".to_string(),
            opaque_upload: b"the-upload".to_vec(),
            device_name: String::new(),
            encrypted_master_key: Vec::new(),
            language: "en".to_string(),
        })
        .await
        .unwrap_err();

        assert!(matches!(err, UsersError::Validation(_)));
    }

    #[tokio::test]
    async fn finish_registration_rejects_an_invalid_language_code() {
        let storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let accounts = MockAccountsService::new();
        let clock_provider = MockClockProvider::new();
        let opaque = MockOpaqueServer::new();

        let err = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
        )
        .finish_registration(NewUser {
            username: "alice".to_string(),
            opaque_upload: b"the-upload".to_vec(),
            device_name: "device".to_string(),
            encrypted_master_key: Vec::new(),
            language: "123".to_string(),
        })
        .await
        .unwrap_err();

        assert!(matches!(err, UsersError::Validation(_)));
    }

    #[tokio::test]
    async fn finish_registration_rejects_an_oversized_encrypted_master_key() {
        let storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let accounts = MockAccountsService::new();
        let clock_provider = MockClockProvider::new();
        let opaque = MockOpaqueServer::new();

        let err = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
        )
        .finish_registration(NewUser {
            username: "alice".to_string(),
            opaque_upload: b"the-upload".to_vec(),
            device_name: "device".to_string(),
            encrypted_master_key: vec![0u8; 4097],
            language: "en".to_string(),
        })
        .await
        .unwrap_err();

        assert!(matches!(err, UsersError::Validation(_)));
    }

    #[tokio::test]
    async fn fetch_by_username_rejects_an_invalid_username() {
        let storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let accounts = MockAccountsService::new();
        let clock_provider = MockClockProvider::new();
        let opaque = MockOpaqueServer::new();

        let err = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
        )
        .fetch_by_username(FetchByUsername {
            username: "x".to_string(),
        })
        .await
        .unwrap_err();

        assert!(matches!(err, UsersError::Validation(_)));
    }

    #[tokio::test]
    async fn start_login_rejects_an_invalid_username() {
        let storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let accounts = MockAccountsService::new();
        let clock_provider = MockClockProvider::new();
        // No `expect_login_start()` / `expect_fetch_by_username()` set up:
        // the mocks panic if called, proving an invalid username is
        // rejected before either is reached.
        let opaque = MockOpaqueServer::new();

        let err = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
        )
        .start_login(StartLogin {
            username: "no".to_string(),
            opaque_request: b"the-request".to_vec(),
        })
        .await
        .unwrap_err();

        assert!(matches!(err, UsersError::Validation(_)));
    }

    #[tokio::test]
    async fn finish_login_rejects_an_oversized_login_id() {
        let storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let accounts = MockAccountsService::new();
        let clock_provider = MockClockProvider::new();
        let opaque = MockOpaqueServer::new();

        let oversized_login_id = "x".repeat(65);

        let err = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
        )
        .finish_login(FinishLogin {
            login_id: oversized_login_id,
            opaque_upload: b"the-upload".to_vec(),
            device_name: "device".to_string(),
            replace_session_id: None,
            admin_session: false,
        })
        .await
        .unwrap_err();

        assert!(matches!(err, UsersError::Validation(_)));
    }

    #[tokio::test]
    async fn finish_login_rejects_an_invalid_device_name() {
        let storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let accounts = MockAccountsService::new();
        let clock_provider = MockClockProvider::new();
        let opaque = MockOpaqueServer::new();

        let err = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
        )
        .finish_login(FinishLogin {
            login_id: "some-login-id".to_string(),
            opaque_upload: b"the-upload".to_vec(),
            device_name: String::new(),
            replace_session_id: None,
            admin_session: false,
        })
        .await
        .unwrap_err();

        assert!(matches!(err, UsersError::Validation(_)));
    }

    #[tokio::test]
    async fn start_change_password_rejects_an_empty_opaque_request() {
        let storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let accounts = MockAccountsService::new();
        let clock_provider = MockClockProvider::new();
        // No `expect_fetch_by_id()` set up: the mock panics if it's called,
        // proving invalid input is rejected before storage is touched.
        let opaque = MockOpaqueServer::new();

        let err = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
        )
        .start_change_password(StartChangePassword {
            user_id: Uuid::now_v7(),
            opaque_request: Vec::new(),
        })
        .await
        .unwrap_err();

        assert!(matches!(err, UsersError::Validation(_)));
    }

    #[tokio::test]
    async fn finish_change_password_rejects_an_oversized_encrypted_master_key() {
        let storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let accounts = MockAccountsService::new();
        let clock_provider = MockClockProvider::new();
        // No `expect_registration_finish()` set up: the mock panics if it's
        // called, proving invalid input is rejected before the OPAQUE
        // server is reached.
        let opaque = MockOpaqueServer::new();

        let err = service(
            storage,
            uuid_provider,
            sessions,
            accounts,
            clock_provider,
            opaque,
        )
        .finish_change_password(FinishChangePassword {
            user_id: Uuid::now_v7(),
            session_id: Uuid::now_v7(),
            opaque_upload: b"the-upload".to_vec(),
            encrypted_master_key: vec![0u8; 4097],
        })
        .await
        .unwrap_err();

        assert!(matches!(err, UsersError::Validation(_)));
    }

    #[tokio::test]
    async fn lists_a_page_of_users() {
        // Init
        let mut storage = MockUsersStorage::new();

        // Variables
        let users = vec![FakeUser::new().build(), FakeUser::new().build()];

        let input = ListUsers {
            offset: 10,
            limit: 2,
            username_contains: Some("ali".to_string()),
            role: Some(Role::Admin),
            plan_id: Some("basic".to_string()),
            account_id: None,
            sort: UserSort::TotalSizeDesc,
        };

        // Mocks
        let returned = users.clone();
        storage
            .expect_list()
            .with(eq(input.clone()))
            .times(1)
            .return_once(move |_| Ok((returned, 12)));

        // Run
        let page = service(
            storage,
            MockUuidProvider::new(),
            MockSessionsService::new(),
            MockAccountsService::new(),
            MockClockProvider::new(),
            MockOpaqueServer::new(),
        )
        .list(input)
        .await
        .unwrap();

        // Asserts
        assert_eq!(page, UsersPage { users, total: 12 });
    }

    #[tokio::test]
    async fn stats_count_every_user_and_the_admins() {
        // Init
        let mut storage = MockUsersStorage::new();

        // Mocks
        storage.expect_count().times(1).return_once(|| Ok(7));
        storage
            .expect_count_by_role()
            .with(eq(Role::Admin))
            .times(1)
            .return_once(|_| Ok(2));

        // Run
        let stats = service(
            storage,
            MockUuidProvider::new(),
            MockSessionsService::new(),
            MockAccountsService::new(),
            MockClockProvider::new(),
            MockOpaqueServer::new(),
        )
        .stats()
        .await
        .unwrap();

        // Asserts
        assert_eq!(
            stats,
            UsersStats {
                user_count: 7,
                admin_count: 2
            }
        );
    }

    #[tokio::test]
    async fn sets_a_users_role() {
        // Init
        let mut storage = MockUsersStorage::new();
        let user_id = Uuid::now_v7();

        // Mocks
        storage
            .expect_set_role()
            .with(eq(user_id), eq(Role::Admin))
            .times(1)
            .return_once(|_, _| Ok(()));

        // Run
        service(
            storage,
            MockUuidProvider::new(),
            MockSessionsService::new(),
            MockAccountsService::new(),
            MockClockProvider::new(),
            MockOpaqueServer::new(),
        )
        .set_role(SetRole {
            user_id,
            role: Role::Admin,
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn deletes_a_user() {
        // Init
        let mut storage = MockUsersStorage::new();
        let user_id = Uuid::now_v7();

        // Mocks
        storage
            .expect_delete()
            .with(eq(user_id))
            .times(1)
            .return_once(|_| Ok(true));

        // Run
        service(
            storage,
            MockUuidProvider::new(),
            MockSessionsService::new(),
            MockAccountsService::new(),
            MockClockProvider::new(),
            MockOpaqueServer::new(),
        )
        .delete(DeleteUser { user_id })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn deleting_an_unknown_user_fails_with_not_found() {
        // Init
        let mut storage = MockUsersStorage::new();

        // Mocks
        storage.expect_delete().times(1).return_once(|_| Ok(false));

        // Run
        let err = service(
            storage,
            MockUuidProvider::new(),
            MockSessionsService::new(),
            MockAccountsService::new(),
            MockClockProvider::new(),
            MockOpaqueServer::new(),
        )
        .delete(DeleteUser {
            user_id: Uuid::now_v7(),
        })
        .await
        .unwrap_err();

        // Asserts
        assert!(matches!(err, UsersError::NotFound));
    }
}
