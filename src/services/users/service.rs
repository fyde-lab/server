use std::{
    sync::{Arc, OnceLock},
    time::UNIX_EPOCH,
};

use async_trait::async_trait;

use crate::services::sessions::{NewSession, SessionsService};
use crate::tools::clock::ClockProvider;
use crate::tools::password::PasswordHasher;
use crate::tools::uuid::UuidProvider;

use super::{
    LoggedInUser, NewUser, Result, User, UsersError, UsersService, storage_sqlite::UsersStorage,
};

fn storage_err(err: impl std::fmt::Display) -> UsersError {
    UsersError::Storage(err.to_string())
}

// A fixed, unguessable-by-configuration password whose hash is computed
// once per service instance and reused as the verification target for
// unknown usernames. This keeps the hashing work (and thus the response
// time) for a login attempt the same whether or not the username exists,
// closing a timing side channel that would otherwise let an attacker
// enumerate registered usernames.
const DUMMY_LOGIN_PASSWORD: &str = "fyde-login-timing-mitigation-dummy-password";

/// The default [`UsersService`] implementation: hashes and verifies
/// passwords and generates user ids, delegating persistence to an injected
/// [`UsersStorage`].
pub struct DefaultUsersService {
    storage: Arc<dyn UsersStorage>,
    uuid_provider: Arc<dyn UuidProvider>,
    sessions: Arc<dyn SessionsService>,
    clock_provider: Arc<dyn ClockProvider>,
    password_hasher: Arc<dyn PasswordHasher>,
    dummy_password_hash: OnceLock<String>,
}

impl DefaultUsersService {
    pub fn new(
        storage: Arc<dyn UsersStorage>,
        uuid_provider: Arc<dyn UuidProvider>,
        sessions: Arc<dyn SessionsService>,
        clock_provider: Arc<dyn ClockProvider>,
        password_hasher: Arc<dyn PasswordHasher>,
    ) -> Self {
        Self {
            storage,
            uuid_provider,
            sessions,
            clock_provider,
            password_hasher,
            dummy_password_hash: OnceLock::new(),
        }
    }

    fn dummy_password_hash(&self) -> String {
        self.dummy_password_hash
            .get_or_init(|| {
                self.password_hasher
                    .hash(DUMMY_LOGIN_PASSWORD)
                    .expect("hashing the static dummy password cannot fail")
            })
            .clone()
    }
}

#[async_trait]
impl UsersService for DefaultUsersService {
    async fn create(&self, user: NewUser) -> Result<LoggedInUser> {
        let NewUser {
            username,
            password,
            device_name,
        } = user;

        // Password hashing is CPU-intensive by design; run it on a blocking
        // thread so it doesn't stall the async runtime.
        let password_hasher = self.password_hasher.clone();
        let password_hash = tokio::task::spawn_blocking(move || password_hasher.hash(&password))
            .await
            .map_err(storage_err)?
            .map_err(|err| UsersError::Storage(format!("failed to hash password: {err}")))?;

        let user = User {
            id: self.uuid_provider.generate(),
            username,
            password_hash,
            created_at: self
                .clock_provider
                .now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock is before the unix epoch")
                .as_secs() as i64,
        };

        self.storage.insert(&user).await?;

        let session = self
            .sessions
            .create(NewSession {
                user_id: user.id,
                name: device_name,
            })
            .await
            .map_err(|err| UsersError::Storage(format!("failed to open session: {err}")))?;

        Ok(LoggedInUser { user, session })
    }

    async fn fetch_by_username(&self, username: &str) -> Result<Option<User>> {
        self.storage.fetch_by_username(username).await
    }

    async fn login(
        &self,
        username: &str,
        password: &str,
        device_name: &str,
    ) -> Result<LoggedInUser> {
        let user = self.fetch_by_username(username).await?;

        let password = password.to_string();
        let hash = user
            .as_ref()
            .map(|user| user.password_hash.clone())
            .unwrap_or_else(|| self.dummy_password_hash());
        let password_hasher = self.password_hasher.clone();
        let valid = tokio::task::spawn_blocking(move || password_hasher.verify(&password, &hash))
            .await
            .map_err(storage_err)?
            .map_err(|err| UsersError::Storage(format!("failed to verify password: {err}")))?;

        let user = match user {
            Some(user) if valid => user,
            _ => return Err(UsersError::InvalidCredentials),
        };

        let session = self
            .sessions
            .create(NewSession {
                user_id: user.id,
                name: device_name.to_string(),
            })
            .await
            .map_err(|err| UsersError::Storage(format!("failed to open session: {err}")))?;

        Ok(LoggedInUser { user, session })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use uuid::Uuid;

    use super::*;
    use crate::services::sessions::{FakeSession, MockSessionsService};
    use crate::services::users::FakeUser;
    use crate::services::users::storage_sqlite::MockUsersStorage;
    use crate::tools::clock::MockClockProvider;
    use crate::tools::password::MockPasswordHasher;
    use crate::tools::uuid::MockUuidProvider;
    use mockall::predicate::*;

    /// Fixed `id`/`token`/`created_at` used by tests that assert the whole
    /// session a mocked `SessionsService::create` hands back.
    const MOCK_SESSION_TOKEN: &str = "mock-session-token";
    const MOCK_SESSION_CREATED_AT: i64 = 1_700_000_000;

    /// Fixed hash returned by mocked `PasswordHasher::hash` calls, checked
    /// back against the `hash` argument mocked `PasswordHasher::verify`
    /// calls are expected to receive.
    const FAKE_HASH: &str = "hashed-password";

    #[tokio::test]
    async fn creates_a_user_successfully() {
        // Init
        let mut storage = MockUsersStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut sessions = MockSessionsService::new();
        let mut clock_provider = MockClockProvider::new();
        let mut password_hasher = MockPasswordHasher::new();

        // Variables
        let user_clear_password = "correct horse battery staple".to_string();
        let user = FakeUser::new().build();
        let session = FakeSession::new().with_user_id(user.id()).build();

        // Mocks
        storage
            .expect_insert()
            .with(eq(user.clone()))
            .return_once(|_| Ok(()));

        let username = user.username.clone();
        let fetched_user = user.clone();
        storage
            .expect_fetch_by_username()
            .with(eq(username))
            .return_once(move |_| Ok(Some(fetched_user)));

        let created_session = session.clone();
        sessions
            .expect_create()
            .with(eq(NewSession {
                user_id: user.id(),
                name: session.name().to_string(),
            }))
            .return_once(move |_| Ok(created_session));

        let password_hash = user.password_hash.clone();
        password_hasher
            .expect_hash()
            .with(eq(user_clear_password.clone()))
            .return_once(move |_| Ok(password_hash.clone()));

        uuid_provider.expect_generate().return_const(user.id());
        clock_provider
            .expect_now()
            .return_const(UNIX_EPOCH + std::time::Duration::from_secs(user.created_at() as u64));


        // Run
        let created = DefaultUsersService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(sessions),
            Arc::new(clock_provider),
            Arc::new(password_hasher),
        ) .create(NewUser {
                username: user.username().to_string(),
                password: user_clear_password,
                device_name: session.name().to_string(),
            })
            .await
            .unwrap();

        // Asserts
        assert_eq!(created.user, user);
    }

    #[tokio::test]
    async fn creating_a_user_opens_a_session_for_the_given_device() {
        let mut storage = MockUsersStorage::new();
        storage
            .expect_insert()
            .withf(|user| user.username == "alice")
            .returning(|_| Ok(()));

        let mut sessions = MockSessionsService::new();
        sessions
            .expect_create()
            .withf(|new_session| new_session.name == "Pierre's iPhone")
            .returning(|new_session| {
                Ok(FakeSession::new()
                    .with_id(Uuid::nil())
                    .with_user_id(new_session.user_id)
                    .with_name(new_session.name)
                    .with_token(MOCK_SESSION_TOKEN)
                    .with_created_at(MOCK_SESSION_CREATED_AT)
                    .build())
            });

        let mut password_hasher = MockPasswordHasher::new();
        password_hasher
            .expect_hash()
            .withf(|password| password == "correct horse battery staple")
            .returning(|_| Ok(FAKE_HASH.to_string()));

        let mut uuid_provider = MockUuidProvider::new();
        uuid_provider.expect_generate().return_const(Uuid::new_v4());
        let mut clock_provider = MockClockProvider::new();
        clock_provider
            .expect_now()
            .return_const(std::time::SystemTime::now());

        let service = DefaultUsersService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(sessions),
            Arc::new(clock_provider),
            Arc::new(password_hasher),
        );

        let created = service
            .create(NewUser {
                username: "alice".to_string(),
                password: "correct horse battery staple".to_string(),
                device_name: "Pierre's iPhone".to_string(),
            })
            .await
            .unwrap();

        assert_eq!(
            created.session,
            FakeSession::new()
                .with_id(Uuid::nil())
                .with_user_id(created.user.id)
                .with_name("Pierre's iPhone")
                .with_token(MOCK_SESSION_TOKEN)
                .with_created_at(MOCK_SESSION_CREATED_AT)
                .build()
        );
    }

    #[tokio::test]
    async fn fetching_an_unknown_username_returns_none() {
        let mut storage = MockUsersStorage::new();
        storage
            .expect_fetch_by_username()
            .withf(|username| username == "nobody")
            .returning(|_| Ok(None));

        // `fetch_by_username` never touches sessions or the password
        // hasher: no expectations set up on either mock, so they panic if
        // called, which is how this test proves they aren't.
        let mut uuid_provider = MockUuidProvider::new();
        uuid_provider.expect_generate().return_const(Uuid::new_v4());
        let mut clock_provider = MockClockProvider::new();
        clock_provider
            .expect_now()
            .return_const(std::time::SystemTime::now());

        let service = DefaultUsersService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(MockSessionsService::new()),
            Arc::new(clock_provider),
            Arc::new(MockPasswordHasher::new()),
        );

        let fetched = service.fetch_by_username("nobody").await.unwrap();

        assert_eq!(fetched, None);
    }

    #[tokio::test]
    async fn rejects_a_duplicate_username() {
        // Tracks the one username inserted so far, faking real storage's
        // unique-username constraint without a generic backing store.
        let existing_username: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

        let mut storage = MockUsersStorage::new();
        storage
            .expect_insert()
            .withf(|user| user.username == "alice")
            .returning(move |user| {
                let mut existing = existing_username.lock().unwrap();
                if existing.as_deref() == Some(user.username.as_str()) {
                    return Err(UsersError::UsernameTaken);
                }
                *existing = Some(user.username.clone());
                Ok(())
            });

        let mut sessions = MockSessionsService::new();
        sessions
            .expect_create()
            .withf(|new_session| new_session.name == "device")
            .returning(|new_session| {
                Ok(FakeSession::new()
                    .with_user_id(new_session.user_id)
                    .with_name(new_session.name)
                    .build())
            });

        let mut password_hasher = MockPasswordHasher::new();
        password_hasher
            .expect_hash()
            .withf(|password| password == "first-password" || password == "second-password")
            .returning(|_| Ok(FAKE_HASH.to_string()));

        let mut uuid_provider = MockUuidProvider::new();
        uuid_provider.expect_generate().return_const(Uuid::new_v4());
        let mut clock_provider = MockClockProvider::new();
        clock_provider
            .expect_now()
            .return_const(std::time::SystemTime::now());

        let service = DefaultUsersService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(sessions),
            Arc::new(clock_provider),
            Arc::new(password_hasher),
        );

        service
            .create(NewUser {
                username: "alice".to_string(),
                password: "first-password".to_string(),
                device_name: "device".to_string(),
            })
            .await
            .unwrap();

        let err = service
            .create(NewUser {
                username: "alice".to_string(),
                password: "second-password".to_string(),
                device_name: "device".to_string(),
            })
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::UsernameTaken));
    }

    #[tokio::test]
    async fn logs_in_with_a_correct_password_and_opens_a_session() {
        let inserted: Arc<Mutex<Option<User>>> = Arc::new(Mutex::new(None));

        let mut storage = MockUsersStorage::new();
        let insert_capture = inserted.clone();
        storage
            .expect_insert()
            .withf(|user| user.username == "alice")
            .returning(move |user| {
                *insert_capture.lock().unwrap() = Some(user.clone());
                Ok(())
            });
        storage
            .expect_fetch_by_username()
            .withf(|username| username == "alice")
            .returning(move |_| Ok(inserted.lock().unwrap().clone()));

        let mut sessions = MockSessionsService::new();
        sessions
            .expect_create()
            .withf(|new_session| {
                new_session.name == "device" || new_session.name == "Pierre's iPhone"
            })
            .returning(|new_session| {
                Ok(FakeSession::new()
                    .with_id(Uuid::nil())
                    .with_user_id(new_session.user_id)
                    .with_name(new_session.name)
                    .with_token(MOCK_SESSION_TOKEN)
                    .with_created_at(MOCK_SESSION_CREATED_AT)
                    .build())
            });

        let mut password_hasher = MockPasswordHasher::new();
        password_hasher
            .expect_hash()
            .withf(|password| password == "correct horse battery staple")
            .returning(|_| Ok(FAKE_HASH.to_string()));
        password_hasher
            .expect_verify()
            .withf(|password, hash| password == "correct horse battery staple" && hash == FAKE_HASH)
            .returning(|_, _| Ok(true));

        let mut uuid_provider = MockUuidProvider::new();
        uuid_provider.expect_generate().return_const(Uuid::new_v4());
        let mut clock_provider = MockClockProvider::new();
        clock_provider
            .expect_now()
            .return_const(std::time::SystemTime::now());

        let service = DefaultUsersService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(sessions),
            Arc::new(clock_provider),
            Arc::new(password_hasher),
        );

        let created = service
            .create(NewUser {
                username: "alice".to_string(),
                password: "correct horse battery staple".to_string(),
                device_name: "device".to_string(),
            })
            .await
            .unwrap();

        let logged_in = service
            .login("alice", "correct horse battery staple", "Pierre's iPhone")
            .await
            .unwrap();

        assert_eq!(logged_in.user, created.user);
        assert_eq!(
            logged_in.session,
            FakeSession::new()
                .with_id(Uuid::nil())
                .with_user_id(created.user.id)
                .with_name("Pierre's iPhone")
                .with_token(MOCK_SESSION_TOKEN)
                .with_created_at(MOCK_SESSION_CREATED_AT)
                .build()
        );
    }

    #[tokio::test]
    async fn rejects_an_incorrect_password() {
        let inserted: Arc<Mutex<Option<User>>> = Arc::new(Mutex::new(None));

        let mut storage = MockUsersStorage::new();
        let insert_capture = inserted.clone();
        storage
            .expect_insert()
            .withf(|user| user.username == "alice")
            .returning(move |user| {
                *insert_capture.lock().unwrap() = Some(user.clone());
                Ok(())
            });
        storage
            .expect_fetch_by_username()
            .withf(|username| username == "alice")
            .returning(move |_| Ok(inserted.lock().unwrap().clone()));

        let mut sessions = MockSessionsService::new();
        sessions
            .expect_create()
            .withf(|new_session| new_session.name == "device")
            .returning(|new_session| {
                Ok(FakeSession::new()
                    .with_user_id(new_session.user_id)
                    .with_name(new_session.name)
                    .build())
            });

        let mut password_hasher = MockPasswordHasher::new();
        password_hasher
            .expect_hash()
            .withf(|password| password == "correct horse battery staple")
            .returning(|_| Ok(FAKE_HASH.to_string()));
        password_hasher
            .expect_verify()
            .withf(|password, hash| password == "wrong password" && hash == FAKE_HASH)
            .returning(|_, _| Ok(false));

        let mut uuid_provider = MockUuidProvider::new();
        uuid_provider.expect_generate().return_const(Uuid::new_v4());
        let mut clock_provider = MockClockProvider::new();
        clock_provider
            .expect_now()
            .return_const(std::time::SystemTime::now());

        let service = DefaultUsersService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(sessions),
            Arc::new(clock_provider),
            Arc::new(password_hasher),
        );

        service
            .create(NewUser {
                username: "alice".to_string(),
                password: "correct horse battery staple".to_string(),
                device_name: "device".to_string(),
            })
            .await
            .unwrap();

        let err = service
            .login("alice", "wrong password", "device")
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::InvalidCredentials));
    }

    #[tokio::test]
    async fn rejects_a_password_for_an_unknown_username() {
        let mut storage = MockUsersStorage::new();
        storage
            .expect_fetch_by_username()
            .withf(|username| username == "nobody")
            .returning(|_| Ok(None));

        let mut password_hasher = MockPasswordHasher::new();
        password_hasher
            .expect_hash()
            .withf(|password| password == DUMMY_LOGIN_PASSWORD)
            .returning(|_| Ok(FAKE_HASH.to_string()));
        // Its return value doesn't matter: `login` rejects an unknown
        // username unconditionally, without even looking at it (see
        // `_ => return Err(...)` above). Returning `true` here proves that.
        password_hasher
            .expect_verify()
            .withf(|password, hash| password == "whatever" && hash == FAKE_HASH)
            .returning(|_, _| Ok(true));

        // No user found, so login never reaches sessions: no
        // `expect_create()` set up, so the mock panics if it's called,
        // which is how this test proves it isn't.
        let mut uuid_provider = MockUuidProvider::new();
        uuid_provider.expect_generate().return_const(Uuid::new_v4());
        let mut clock_provider = MockClockProvider::new();
        clock_provider
            .expect_now()
            .return_const(std::time::SystemTime::now());

        let service = DefaultUsersService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(MockSessionsService::new()),
            Arc::new(clock_provider),
            Arc::new(password_hasher),
        );

        let err = service
            .login("nobody", "whatever", "device")
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::InvalidCredentials));
    }
}
