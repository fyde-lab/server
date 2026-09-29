use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use uuid::Uuid;

use crate::domains::sessions::{NewSession, SessionsService};
use crate::tools::clock::ClockProvider;
use crate::tools::opaque::OpaqueServer;
use crate::tools::uuid::UuidProvider;

use super::{
    LoggedInUser, NewUser, Result, User, UsersError, UsersService, storage_sqlite::UsersStorage,
};

/// Bounds every field on the trait's inputs. See `validate_*` below for
/// individual constraints; the values here are generous upper bounds on
/// what a legitimate client ever sends, not a completeness check on the
/// OPAQUE protocol itself (malformed protocol messages are rejected by
/// `tools::opaque`'s own `deserialize` calls regardless).
const MIN_USERNAME_LEN: usize = 3;
const MAX_USERNAME_LEN: usize = 32;
const MAX_DEVICE_NAME_LEN: usize = 128;
const MAX_LOGIN_ID_LEN: usize = 64;
const MAX_OPAQUE_MESSAGE_LEN: usize = 4096;
const MAX_ENCRYPTED_MASTER_KEY_LEN: usize = 4096;
const LANGUAGE_LEN: usize = 2;

fn validate_username(username: &str) -> Result<()> {
    if !(MIN_USERNAME_LEN..=MAX_USERNAME_LEN).contains(&username.len()) {
        return Err(UsersError::InvalidInput(format!(
            "username must be between {MIN_USERNAME_LEN} and {MAX_USERNAME_LEN} characters"
        )));
    }
    if !username
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        return Err(UsersError::InvalidInput(
            "username must only contain ASCII letters, digits, '_', '-' or '.'".to_string(),
        ));
    }
    Ok(())
}

fn validate_device_name(device_name: &str) -> Result<()> {
    if device_name.is_empty() || device_name.len() > MAX_DEVICE_NAME_LEN {
        return Err(UsersError::InvalidInput(format!(
            "device_name must be between 1 and {MAX_DEVICE_NAME_LEN} bytes"
        )));
    }
    Ok(())
}

fn validate_language(language: &str) -> Result<()> {
    if language.len() != LANGUAGE_LEN || !language.bytes().all(|b| b.is_ascii_lowercase()) {
        return Err(UsersError::InvalidInput(format!(
            "language must be a {LANGUAGE_LEN}-letter lowercase ASCII code"
        )));
    }
    Ok(())
}

fn validate_login_id(login_id: &str) -> Result<()> {
    if login_id.is_empty() || login_id.len() > MAX_LOGIN_ID_LEN {
        return Err(UsersError::InvalidInput(format!(
            "login_id must be between 1 and {MAX_LOGIN_ID_LEN} bytes"
        )));
    }
    Ok(())
}

fn validate_opaque_message(field: &str, message: &[u8]) -> Result<()> {
    if message.is_empty() || message.len() > MAX_OPAQUE_MESSAGE_LEN {
        return Err(UsersError::InvalidInput(format!(
            "{field} must be between 1 and {MAX_OPAQUE_MESSAGE_LEN} bytes"
        )));
    }
    Ok(())
}

fn validate_encrypted_master_key(encrypted_master_key: &[u8]) -> Result<()> {
    if encrypted_master_key.len() > MAX_ENCRYPTED_MASTER_KEY_LEN {
        return Err(UsersError::InvalidInput(format!(
            "encrypted_master_key must be at most {MAX_ENCRYPTED_MASTER_KEY_LEN} bytes"
        )));
    }
    Ok(())
}

/// Protocol state accumulated by `start_login`, round-tripped back through
/// `finish_login` via the `login_id` handle returned to the caller. Kept
/// in-memory only, never persisted: it's meaningless across a restart, and
/// each entry is consumed at most once, by whichever `finish_login` call
/// names its `login_id` first.
struct PendingLogin {
    username: String,
    opaque_state: Vec<u8>,
}

/// The default [`UsersService`] implementation: drives the server side of
/// the OPAQUE registration/login exchange through an injected
/// [`OpaqueServer`] and generates user ids, delegating persistence to an
/// injected [`UsersStorage`].
pub struct DefaultUsersService {
    storage: Arc<dyn UsersStorage>,
    uuid_provider: Arc<dyn UuidProvider>,
    sessions: Arc<dyn SessionsService>,
    clock_provider: Arc<dyn ClockProvider>,
    opaque: Arc<dyn OpaqueServer>,
    pending_logins: Mutex<HashMap<String, PendingLogin>>,
}

impl DefaultUsersService {
    pub fn new(
        storage: Arc<dyn UsersStorage>,
        uuid_provider: Arc<dyn UuidProvider>,
        sessions: Arc<dyn SessionsService>,
        clock_provider: Arc<dyn ClockProvider>,
        opaque: Arc<dyn OpaqueServer>,
    ) -> Self {
        Self {
            storage,
            uuid_provider,
            sessions,
            clock_provider,
            opaque,
            pending_logins: Mutex::new(HashMap::new()),
        }
    }
}

#[async_trait]
impl UsersService for DefaultUsersService {
    async fn start_registration(&self, username: &str, opaque_request: &[u8]) -> Result<Vec<u8>> {
        validate_username(username)?;
        validate_opaque_message("opaque_request", opaque_request)?;

        self.opaque
            .registration_start(username.as_bytes(), opaque_request)
            .map_err(|err| UsersError::Storage(format!("failed to start registration: {err}")))
    }

    async fn finish_registration(&self, new_user: NewUser) -> Result<LoggedInUser> {
        let NewUser {
            username,
            opaque_upload,
            device_name,
            encrypted_master_key,
            language,
        } = new_user;

        validate_username(&username)?;
        validate_device_name(&device_name)?;
        validate_language(&language)?;
        validate_opaque_message("opaque_upload", &opaque_upload)?;
        validate_encrypted_master_key(&encrypted_master_key)?;

        let opaque_record = self
            .opaque
            .registration_finish(&opaque_upload)
            .map_err(|err| UsersError::Storage(format!("failed to finish registration: {err}")))?;

        let user = User {
            id: self.uuid_provider.generate(),
            username,
            opaque_record,
            encrypted_master_key,
            total_size: 0,
            language,
            created_at: self.clock_provider.now(),
        };

        self.storage.insert(&user).await?;

        let session = self
            .sessions
            .create(NewSession {
                user_id: user.id(),
                name: device_name,
            })
            .await
            .map_err(|err| UsersError::Storage(format!("failed to open session: {err}")))?;

        Ok(LoggedInUser { user, session })
    }

    async fn fetch_by_username(&self, username: &str) -> Result<Option<User>> {
        validate_username(username)?;

        self.storage.fetch_by_username(username).await
    }

    async fn start_login(
        &self,
        username: &str,
        opaque_request: &[u8],
    ) -> Result<(String, Vec<u8>)> {
        validate_username(username)?;
        validate_opaque_message("opaque_request", opaque_request)?;

        let user = self.fetch_by_username(username).await?;

        let (response, opaque_state) = self
            .opaque
            .login_start(
                username.as_bytes(),
                user.as_ref().map(|user| user.opaque_record()),
                opaque_request,
            )
            .map_err(|err| UsersError::Storage(format!("failed to start login: {err}")))?;

        let login_id = self.uuid_provider.generate().to_string();
        self.pending_logins.lock().unwrap().insert(
            login_id.clone(),
            PendingLogin {
                username: username.to_string(),
                opaque_state,
            },
        );

        Ok((login_id, response))
    }

    async fn finish_login(
        &self,
        login_id: &str,
        opaque_upload: &[u8],
        device_name: &str,
    ) -> Result<LoggedInUser> {
        validate_login_id(login_id)?;
        validate_opaque_message("opaque_upload", opaque_upload)?;
        validate_device_name(device_name)?;

        let pending = self
            .pending_logins
            .lock()
            .unwrap()
            .remove(login_id)
            .ok_or(UsersError::InvalidCredentials)?;

        self.opaque
            .login_finish(&pending.opaque_state, opaque_upload)
            .map_err(|_| UsersError::InvalidCredentials)?;

        // Re-fetches rather than reusing anything cached from `start_login`:
        // guards against the (unlikely, but not impossible) case of the
        // account having been removed in between the two calls.
        let user = self
            .fetch_by_username(&pending.username)
            .await?
            .ok_or(UsersError::InvalidCredentials)?;

        let session = self
            .sessions
            .create(NewSession {
                user_id: user.id(),
                name: device_name.to_string(),
            })
            .await
            .map_err(|err| UsersError::Storage(format!("failed to open session: {err}")))?;

        Ok(LoggedInUser { user, session })
    }

    // No input validation here: `delta_bytes` is never client-supplied — it's
    // `changelog::DefaultService::record`'s own count of bytes it just wrote,
    // computed server-side from `encrypted_content.len()`, not a field lifted
    // from a request.
    async fn add_to_total_size(&self, user_id: Uuid, delta_bytes: u64) -> Result<()> {
        self.storage.add_to_total_size(user_id, delta_bytes).await
    }

    async fn start_change_password(&self, user_id: Uuid, opaque_request: &[u8]) -> Result<Vec<u8>> {
        validate_opaque_message("opaque_request", opaque_request)?;

        let user = self
            .storage
            .fetch_by_id(user_id)
            .await?
            .ok_or(UsersError::NotFound)?;

        self.opaque
            .registration_start(user.username().as_bytes(), opaque_request)
            .map_err(|err| UsersError::Storage(format!("failed to start registration: {err}")))
    }

    async fn finish_change_password(
        &self,
        user_id: Uuid,
        opaque_upload: &[u8],
        encrypted_master_key: Vec<u8>,
    ) -> Result<()> {
        validate_opaque_message("opaque_upload", opaque_upload)?;
        validate_encrypted_master_key(&encrypted_master_key)?;

        let opaque_record = self
            .opaque
            .registration_finish(opaque_upload)
            .map_err(|err| UsersError::Storage(format!("failed to finish registration: {err}")))?;

        self.storage
            .update_password(user_id, opaque_record, encrypted_master_key)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::sessions::{FakeSession, MockSessionsService};
    use crate::domains::users::FakeUser;
    use crate::domains::users::storage_sqlite::MockUsersStorage;
    use crate::tools::clock::MockClockProvider;
    use crate::tools::opaque::MockOpaqueServer;
    use crate::tools::uuid::MockUuidProvider;
    use mockall::predicate::*;

    fn service(
        storage: MockUsersStorage,
        uuid_provider: MockUuidProvider,
        sessions: MockSessionsService,
        clock_provider: MockClockProvider,
        opaque: MockOpaqueServer,
    ) -> DefaultUsersService {
        DefaultUsersService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(sessions),
            Arc::new(clock_provider),
            Arc::new(opaque),
        )
    }

    #[tokio::test]
    async fn start_registration_delegates_to_the_opaque_server() {
        let storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let clock_provider = MockClockProvider::new();
        let mut opaque = MockOpaqueServer::new();
        opaque
            .expect_registration_start()
            .withf(|credential_identifier, request| {
                credential_identifier == b"alice" && request == b"the-request"
            })
            .times(1)
            .returning(|_, _| Ok(b"the-response".to_vec()));

        let response = service(storage, uuid_provider, sessions, clock_provider, opaque)
            .start_registration("alice", b"the-request")
            .await
            .unwrap();

        assert_eq!(response, b"the-response");
    }

    #[tokio::test]
    async fn finish_registration_creates_a_user_successfully() {
        let mut storage = MockUsersStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut sessions = MockSessionsService::new();
        let mut clock_provider = MockClockProvider::new();
        let mut opaque = MockOpaqueServer::new();

        let user = FakeUser::new().build();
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
            }))
            .times(1)
            .return_once(move |_| Ok(created_session));

        let created = service(storage, uuid_provider, sessions, clock_provider, opaque)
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
    }

    #[tokio::test]
    async fn finish_registration_rejects_a_duplicate_username() {
        let mut storage = MockUsersStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let mut clock_provider = MockClockProvider::new();
        let mut opaque = MockOpaqueServer::new();

        let user = FakeUser::new().build();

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
        storage
            .expect_insert()
            .with(eq(user.clone()))
            .times(1)
            .return_const(Err(UsersError::UsernameTaken));

        let err = service(storage, uuid_provider, sessions, clock_provider, opaque)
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
    }

    #[tokio::test]
    async fn fetching_an_unknown_username_returns_none() {
        let mut storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let clock_provider = MockClockProvider::new();
        let opaque = MockOpaqueServer::new();

        storage
            .expect_fetch_by_username()
            .with(eq("nobody"))
            .times(1)
            .return_once(|_| Ok(None));

        let fetched = service(storage, uuid_provider, sessions, clock_provider, opaque)
            .fetch_by_username("nobody")
            .await
            .unwrap();

        assert_eq!(fetched, None);
    }

    #[tokio::test]
    async fn start_login_passes_the_users_record_to_the_opaque_server() {
        let mut storage = MockUsersStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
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

        let (login_id, response) =
            service(storage, uuid_provider, sessions, clock_provider, opaque)
                .start_login("alice", b"the-request")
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

        let (login_id, response) =
            service(storage, uuid_provider, sessions, clock_provider, opaque)
                .start_login("nobody", b"the-request")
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

        let created_session = session.clone();
        sessions
            .expect_create()
            .with(eq(NewSession {
                user_id: user.id(),
                name: session.name().to_string(),
            }))
            .times(1)
            .return_once(move |_| Ok(created_session));

        let service = service(storage, uuid_provider, sessions, clock_provider, opaque);
        let (login_id, _response) = service.start_login("alice", b"the-request").await.unwrap();

        let logged_in = service
            .finish_login(&login_id, b"the-upload", session.name())
            .await
            .unwrap();

        assert_eq!(logged_in.user, user);
        assert_eq!(logged_in.session, session);
    }

    #[tokio::test]
    async fn finish_login_rejects_an_unknown_login_id() {
        let storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let clock_provider = MockClockProvider::new();
        // No `expect_login_finish()` set up: the mock panics if it's
        // called, proving an unknown `login_id` never reaches the OPAQUE
        // server at all.
        let opaque = MockOpaqueServer::new();

        let err = service(storage, uuid_provider, sessions, clock_provider, opaque)
            .finish_login("unknown-login-id", b"the-upload", "device")
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::InvalidCredentials));
    }

    #[tokio::test]
    async fn finish_login_rejects_when_opaque_verification_fails() {
        let mut storage = MockUsersStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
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
        let service = service(storage, uuid_provider, sessions, clock_provider, opaque);
        let (login_id, _response) = service.start_login("alice", b"the-request").await.unwrap();

        let err = service
            .finish_login(&login_id, b"wrong-upload", "device")
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::InvalidCredentials));
    }

    #[tokio::test]
    async fn finish_login_consumes_the_login_id_so_it_cannot_be_reused() {
        let mut storage = MockUsersStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut sessions = MockSessionsService::new();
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
        sessions
            .expect_create()
            .times(1)
            .returning(move |_| Ok(FakeSession::new().with_user_id(user.id()).build()));

        let service = service(storage, uuid_provider, sessions, clock_provider, opaque);
        let (login_id, _response) = service.start_login("alice", b"the-request").await.unwrap();

        service
            .finish_login(&login_id, b"the-upload", "device")
            .await
            .unwrap();
        let err = service
            .finish_login(&login_id, b"the-upload", "device")
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::InvalidCredentials));
    }

    #[tokio::test]
    async fn start_change_password_looks_up_the_username_from_the_user_id() {
        let mut storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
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

        let response = service(storage, uuid_provider, sessions, clock_provider, opaque)
            .start_change_password(user.id(), b"the-request")
            .await
            .unwrap();

        assert_eq!(response, b"the-response");
    }

    #[tokio::test]
    async fn start_change_password_rejects_an_unknown_user_id() {
        let mut storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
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

        let err = service(storage, uuid_provider, sessions, clock_provider, opaque)
            .start_change_password(user_id, b"the-request")
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::NotFound));
    }

    #[tokio::test]
    async fn finish_change_password_replaces_the_opaque_record_and_master_key() {
        let mut storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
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

        service(storage, uuid_provider, sessions, clock_provider, opaque)
            .finish_change_password(user_id, b"the-upload", b"the-new-key".to_vec())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn add_to_total_size_delegates_to_storage() {
        let mut storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let clock_provider = MockClockProvider::new();
        let opaque = MockOpaqueServer::new();

        let user_id = uuid::Uuid::now_v7();
        storage
            .expect_add_to_total_size()
            .with(eq(user_id), eq(42u64))
            .times(1)
            .return_once(|_, _| Ok(()));

        service(storage, uuid_provider, sessions, clock_provider, opaque)
            .add_to_total_size(user_id, 42)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn start_registration_rejects_a_username_that_is_too_short() {
        let storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let clock_provider = MockClockProvider::new();
        // No `expect_registration_start()` set up: the mock panics if it's
        // called, proving an invalid username never reaches the OPAQUE
        // server at all.
        let opaque = MockOpaqueServer::new();

        let err = service(storage, uuid_provider, sessions, clock_provider, opaque)
            .start_registration("ab", b"the-request")
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn start_registration_rejects_a_username_with_invalid_characters() {
        let storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let clock_provider = MockClockProvider::new();
        let opaque = MockOpaqueServer::new();

        let err = service(storage, uuid_provider, sessions, clock_provider, opaque)
            .start_registration("bad username!", b"the-request")
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn start_registration_rejects_an_empty_opaque_request() {
        let storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let clock_provider = MockClockProvider::new();
        let opaque = MockOpaqueServer::new();

        let err = service(storage, uuid_provider, sessions, clock_provider, opaque)
            .start_registration("alice", b"")
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn finish_registration_rejects_an_invalid_device_name() {
        let storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let clock_provider = MockClockProvider::new();
        // No `expect_registration_finish()` set up: the mock panics if it's
        // called, proving invalid input never reaches the OPAQUE server or
        // storage at all.
        let opaque = MockOpaqueServer::new();

        let err = service(storage, uuid_provider, sessions, clock_provider, opaque)
            .finish_registration(NewUser {
                username: "alice".to_string(),
                opaque_upload: b"the-upload".to_vec(),
                device_name: String::new(),
                encrypted_master_key: Vec::new(),
                language: "en".to_string(),
            })
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn finish_registration_rejects_an_invalid_language_code() {
        let storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let clock_provider = MockClockProvider::new();
        let opaque = MockOpaqueServer::new();

        let err = service(storage, uuid_provider, sessions, clock_provider, opaque)
            .finish_registration(NewUser {
                username: "alice".to_string(),
                opaque_upload: b"the-upload".to_vec(),
                device_name: "device".to_string(),
                encrypted_master_key: Vec::new(),
                language: "english".to_string(),
            })
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn finish_registration_rejects_an_oversized_encrypted_master_key() {
        let storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let clock_provider = MockClockProvider::new();
        let opaque = MockOpaqueServer::new();

        let err = service(storage, uuid_provider, sessions, clock_provider, opaque)
            .finish_registration(NewUser {
                username: "alice".to_string(),
                opaque_upload: b"the-upload".to_vec(),
                device_name: "device".to_string(),
                encrypted_master_key: vec![0u8; MAX_ENCRYPTED_MASTER_KEY_LEN + 1],
                language: "en".to_string(),
            })
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn fetch_by_username_rejects_an_invalid_username() {
        let storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let clock_provider = MockClockProvider::new();
        let opaque = MockOpaqueServer::new();

        let err = service(storage, uuid_provider, sessions, clock_provider, opaque)
            .fetch_by_username("x")
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn start_login_rejects_an_invalid_username() {
        let storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let clock_provider = MockClockProvider::new();
        // No `expect_login_start()` / `expect_fetch_by_username()` set up:
        // the mocks panic if called, proving an invalid username is
        // rejected before either is reached.
        let opaque = MockOpaqueServer::new();

        let err = service(storage, uuid_provider, sessions, clock_provider, opaque)
            .start_login("no", b"the-request")
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn finish_login_rejects_an_oversized_login_id() {
        let storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let clock_provider = MockClockProvider::new();
        let opaque = MockOpaqueServer::new();

        let oversized_login_id = "x".repeat(MAX_LOGIN_ID_LEN + 1);

        let err = service(storage, uuid_provider, sessions, clock_provider, opaque)
            .finish_login(&oversized_login_id, b"the-upload", "device")
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn finish_login_rejects_an_invalid_device_name() {
        let storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let clock_provider = MockClockProvider::new();
        let opaque = MockOpaqueServer::new();

        let err = service(storage, uuid_provider, sessions, clock_provider, opaque)
            .finish_login("some-login-id", b"the-upload", "")
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn start_change_password_rejects_an_empty_opaque_request() {
        let storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let clock_provider = MockClockProvider::new();
        // No `expect_fetch_by_id()` set up: the mock panics if it's called,
        // proving invalid input is rejected before storage is touched.
        let opaque = MockOpaqueServer::new();

        let err = service(storage, uuid_provider, sessions, clock_provider, opaque)
            .start_change_password(Uuid::now_v7(), b"")
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn finish_change_password_rejects_an_oversized_encrypted_master_key() {
        let storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let clock_provider = MockClockProvider::new();
        // No `expect_registration_finish()` set up: the mock panics if it's
        // called, proving invalid input is rejected before the OPAQUE
        // server is reached.
        let opaque = MockOpaqueServer::new();

        let err = service(storage, uuid_provider, sessions, clock_provider, opaque)
            .finish_change_password(
                Uuid::now_v7(),
                b"the-upload",
                vec![0u8; MAX_ENCRYPTED_MASTER_KEY_LEN + 1],
            )
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::InvalidInput(_)));
    }
}
