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
            .map_err(|err| UsersError::Storage(format!("password hashing task panicked: {err}")))?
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
        let valid_password =
            tokio::task::spawn_blocking(move || password_hasher.verify(&password, &hash))
                .await
                .map_err(|err| {
                    UsersError::Storage(format!("password verification task panicked: {err}"))
                })?
                .map_err(|err| UsersError::Storage(format!("failed to verify password: {err}")))?;

        let user = match user {
            Some(user) if valid_password => user,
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
    use super::*;
    use crate::services::sessions::{FakeSession, MockSessionsService};
    use crate::services::users::FakeUser;
    use crate::services::users::storage_sqlite::MockUsersStorage;
    use crate::tools::clock::MockClockProvider;
    use crate::tools::password::MockPasswordHasher;
    use crate::tools::uuid::MockUuidProvider;
    use mockall::predicate::*;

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
        let password_hash = user.password_hash.clone();
        password_hasher
            .expect_hash()
            .with(eq(user_clear_password.clone()))
            .times(1)
            .return_once(move |_| Ok(password_hash.clone()));

        uuid_provider
            .expect_generate()
            .times(1)
            .return_const(user.id());
        clock_provider
            .expect_now()
            .times(1)
            .return_const(UNIX_EPOCH + std::time::Duration::from_secs(user.created_at() as u64));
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

        // Run
        let created = DefaultUsersService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(sessions),
            Arc::new(clock_provider),
            Arc::new(password_hasher),
        )
        .create(NewUser {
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
    async fn fetching_an_unknown_username_returns_none() {
        // Init
        let mut storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let clock_provider = MockClockProvider::new();
        let password_hasher = MockPasswordHasher::new();

        // Mocks
        storage
            .expect_fetch_by_username()
            .with(eq("nobody"))
            .times(1)
            .return_once(|_| Ok(None));

        // Run
        let fetched = DefaultUsersService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(sessions),
            Arc::new(clock_provider),
            Arc::new(password_hasher),
        )
        .fetch_by_username("nobody")
        .await
        .unwrap();

        // Asserts
        assert_eq!(fetched, None);
    }

    #[tokio::test]
    async fn rejects_a_duplicate_username() {
        // Init
        let mut storage = MockUsersStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let mut clock_provider = MockClockProvider::new();
        let mut password_hasher = MockPasswordHasher::new();

        // Variables
        let user_clear_password = "correct horse battery staple".to_string();
        let user = FakeUser::new().build();

        // Mocks
        let password_hash = user.password_hash.clone();
        password_hasher
            .expect_hash()
            .with(eq(user_clear_password.clone()))
            .times(1)
            .return_once(move |_| Ok(password_hash.clone()));

        uuid_provider
            .expect_generate()
            .times(1)
            .return_const(user.id());
        clock_provider
            .expect_now()
            .times(1)
            .return_const(UNIX_EPOCH + std::time::Duration::from_secs(user.created_at() as u64));

        storage
            .expect_insert()
            .with(eq(user.clone()))
            .times(1)
            .return_const(Err(UsersError::UsernameTaken));

        // Run
        let err = DefaultUsersService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(sessions),
            Arc::new(clock_provider),
            Arc::new(password_hasher),
        )
        .create(NewUser {
            username: user.username().to_string(),
            password: user_clear_password,
            device_name: "some session name".to_string(),
        })
        .await
        .unwrap_err();

        // Asserts
        assert!(matches!(err, UsersError::UsernameTaken));
    }

    #[tokio::test]
    async fn logs_in_success() {
        // Init
        let mut storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let mut sessions = MockSessionsService::new();
        let clock_provider = MockClockProvider::new();
        let mut password_hasher = MockPasswordHasher::new();

        // Variables
        let user_clear_password = "correct horse battery staple".to_string();
        let user = FakeUser::new().build();
        let session = FakeSession::new().with_user_id(user.id).build();

        // Mocks
        let returned_user = user.clone();
        storage
            .expect_fetch_by_username()
            .with(eq(user.username.clone()))
            .times(1)
            .return_once(move |_| Ok(Some(returned_user)));

        password_hasher
            .expect_verify()
            .with(
                eq(user_clear_password.clone()),
                eq(user.password_hash.clone()),
            )
            .times(1)
            .returning(|_, _| Ok(true));

        let created_session = session.clone();
        sessions
            .expect_create()
            .with(eq(NewSession {
                user_id: user.id(),
                name: session.name().to_string(),
            }))
            .times(1)
            .return_once(move |_| Ok(created_session));

        // Run
        let logged_in = DefaultUsersService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(sessions),
            Arc::new(clock_provider),
            Arc::new(password_hasher),
        )
        .login(&user.username, &user_clear_password, session.name())
        .await
        .unwrap();

        // Asserts
        assert_eq!(logged_in.user, user);
        assert_eq!(logged_in.session, session);
    }

    #[tokio::test]
    async fn rejects_an_incorrect_password() {
        // Init
        let mut storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let clock_provider = MockClockProvider::new();
        let mut password_hasher = MockPasswordHasher::new();

        // Variables
        let user = FakeUser::new().build();

        // Mocks
        let returned_user = user.clone();
        storage
            .expect_fetch_by_username()
            .with(eq(user.username.clone()))
            .times(1)
            .return_once(move |_| Ok(Some(returned_user)));

        password_hasher
            .expect_verify()
            .with(eq("wrong password"), eq(user.password_hash.clone()))
            .times(1)
            .return_once(|_, _| Ok(false));

        // An incorrect password never reaches sessions creation.
        // Run
        let err = DefaultUsersService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(sessions),
            Arc::new(clock_provider),
            Arc::new(password_hasher),
        )
        .login(&user.username, "wrong password", "device")
        .await
        .unwrap_err();

        // Asserts
        assert!(matches!(err, UsersError::InvalidCredentials));
    }

    #[tokio::test]
    async fn rejects_a_password_for_an_unknown_username() {
        // Init
        let mut storage = MockUsersStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let sessions = MockSessionsService::new();
        let clock_provider = MockClockProvider::new();
        let mut password_hasher = MockPasswordHasher::new();

        // Mocks
        storage
            .expect_fetch_by_username()
            .with(eq("nobody"))
            .times(1)
            .return_once(|_| Ok(None));

        password_hasher
            .expect_hash()
            .with(eq(DUMMY_LOGIN_PASSWORD))
            .times(1)
            .return_once(|_| Ok("random-password-hashed".to_string()));

        // Its return value doesn't matter: `login` rejects an unknown
        // username unconditionally, without even looking at it result.
        // It's almose impossible that the user password input match the random password
        // feed to the hasher but even if it match we don't look at the result. Returning `true` here proves that.
        password_hasher
            .expect_verify()
            .with(eq("whatever"), eq("random-password-hashed"))
            .times(1)
            .return_once(|_, _| Ok(true));

        // No user found, so login never reaches sessions, the uuid
        // provider, or the clock provider: no expectations set up on any
        // of them, so they panic if called, which is how this test proves
        // they aren't.

        // Run
        let err = DefaultUsersService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(sessions),
            Arc::new(clock_provider),
            Arc::new(password_hasher),
        )
        .login("nobody", "whatever", "device")
        .await
        .unwrap_err();

        // Asserts
        assert!(matches!(err, UsersError::InvalidCredentials));
    }
}
