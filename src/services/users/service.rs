use std::{
    sync::{Arc, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};

use argon2::{
    Argon2, PasswordHash, PasswordHasher, PasswordVerifier,
    password_hash::{SaltString, rand_core::OsRng},
};
use async_trait::async_trait;

use crate::services::sessions::{NewSession, SessionsService};
use crate::tools::uuid::UuidProvider;

use super::{
    LoggedInUser, NewUser, Result, User, UsersError, UsersService, storage_sqlite::UsersStorage,
};

fn storage_err(err: impl std::fmt::Display) -> UsersError {
    UsersError::Storage(err.to_string())
}

// OWASP-recommended Argon2id parameters (`Argon2::default()`: 19 MiB
// memory, 2 iterations, 1 degree of parallelism) with a fresh random salt
// per password.
fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(storage_err)
}

fn verify_password_hash(password: &str, hash: &str) -> Result<bool> {
    let parsed_hash = PasswordHash::new(hash).map_err(storage_err)?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed_hash)
        .is_ok())
}

// A hash of a fixed, unguessable-by-configuration password, computed once
// and reused as the verification target for unknown usernames. This keeps
// the Argon2 work (and thus the response time) for a login attempt the same
// whether or not the username exists, closing a timing side channel that
// would otherwise let an attacker enumerate registered usernames.
fn dummy_password_hash() -> &'static str {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| {
        hash_password("fyde-login-timing-mitigation-dummy-password")
            .expect("hashing the static dummy password cannot fail")
    })
}

/// The default [`UsersService`] implementation: hashes and verifies
/// passwords and generates user ids, delegating persistence to an injected
/// [`UsersStorage`].
pub struct DefaultUsersService {
    storage: Arc<dyn UsersStorage>,
    uuid_provider: Arc<dyn UuidProvider>,
    sessions: Arc<dyn SessionsService>,
}

impl DefaultUsersService {
    pub fn new(
        storage: Arc<dyn UsersStorage>,
        uuid_provider: Arc<dyn UuidProvider>,
        sessions: Arc<dyn SessionsService>,
    ) -> Self {
        Self {
            storage,
            uuid_provider,
            sessions,
        }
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

        // Argon2id hashing is CPU-intensive by design; run it on a blocking
        // thread so it doesn't stall the async runtime.
        let password_hash = tokio::task::spawn_blocking(move || hash_password(&password))
            .await
            .map_err(storage_err)??;

        let user = User {
            id: self.uuid_provider.generate(),
            username,
            password_hash,
            created_at: SystemTime::now()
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
            .unwrap_or_else(|| dummy_password_hash().to_string());
        let valid = tokio::task::spawn_blocking(move || verify_password_hash(&password, &hash))
            .await
            .map_err(storage_err)??;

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
    use std::collections::HashMap;
    use std::sync::Mutex;

    use uuid::Uuid;

    use super::*;
    use crate::services::sessions::{MockSessionsService, Session};
    use crate::services::users::storage_sqlite::MockUsersStorage;
    use crate::tools::uuid::DefaultUuidProvider;

    /// Builds a [`MockUsersStorage`] backed by an in-memory map keyed by
    /// username, faking the real SQLite storage's insert/fetch semantics
    /// (including the unique-username constraint) so
    /// [`DefaultUsersService`]'s business logic (password hashing, id
    /// generation, ...) can be exercised without touching real storage.
    fn mock_storage() -> MockUsersStorage {
        let users: Arc<Mutex<HashMap<String, User>>> = Arc::new(Mutex::new(HashMap::new()));
        let mut storage = MockUsersStorage::new();

        let insert_users = users.clone();
        storage.expect_insert().returning(move |user| {
            let mut users = insert_users.lock().unwrap();
            if users.contains_key(&user.username) {
                return Err(UsersError::UsernameTaken);
            }
            users.insert(user.username.clone(), user.clone());
            Ok(())
        });

        let fetch_users = users.clone();
        storage
            .expect_fetch_by_username()
            .returning(move |username| Ok(fetch_users.lock().unwrap().get(username).cloned()));

        storage
    }

    /// Builds a [`MockSessionsService`] that opens a fresh, distinct
    /// session for every call, faking a real `SessionsService` so
    /// [`DefaultUsersService`]'s tests don't depend on the real sessions
    /// domain (and, transitively, real storage).
    fn mock_sessions() -> MockSessionsService {
        let mut sessions = MockSessionsService::new();
        sessions.expect_create().returning(|new_session| {
            Ok(Session {
                id: Uuid::new_v4(),
                user_id: new_session.user_id,
                name: new_session.name,
                token: Uuid::new_v4().to_string(),
                created_at: 1_700_000_000,
            })
        });
        sessions
    }

    fn service() -> DefaultUsersService {
        let uuid_provider: Arc<dyn UuidProvider> = Arc::new(DefaultUuidProvider);
        DefaultUsersService::new(
            Arc::new(mock_storage()),
            uuid_provider,
            Arc::new(mock_sessions()),
        )
    }

    #[tokio::test]
    async fn creates_and_fetches_a_user() {
        let service = service();

        let created = service
            .create(NewUser {
                username: "alice".to_string(),
                password: "correct horse battery staple".to_string(),
                device_name: "Pierre's iPhone".to_string(),
            })
            .await
            .unwrap();

        assert_ne!(created.user.password_hash, "correct horse battery staple");

        let fetched = service.fetch_by_username("alice").await.unwrap();

        assert_eq!(fetched, Some(created.user));
    }

    #[tokio::test]
    async fn creating_a_user_opens_a_session_for_the_given_device() {
        let service = service();

        let created = service
            .create(NewUser {
                username: "alice".to_string(),
                password: "correct horse battery staple".to_string(),
                device_name: "Pierre's iPhone".to_string(),
            })
            .await
            .unwrap();

        assert_eq!(created.session.user_id, created.user.id);
        assert_eq!(created.session.name, "Pierre's iPhone");
        assert!(!created.session.token.is_empty());
    }

    #[tokio::test]
    async fn fetching_an_unknown_username_returns_none() {
        let service = service();

        let fetched = service.fetch_by_username("nobody").await.unwrap();

        assert_eq!(fetched, None);
    }

    #[tokio::test]
    async fn rejects_a_duplicate_username() {
        let service = service();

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
        let service = service();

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
        assert_eq!(logged_in.session.user_id, created.user.id);
        assert_eq!(logged_in.session.name, "Pierre's iPhone");
        assert!(!logged_in.session.token.is_empty());
    }

    #[tokio::test]
    async fn rejects_an_incorrect_password() {
        let service = service();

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
        let service = service();

        let err = service
            .login("nobody", "whatever", "device")
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::InvalidCredentials));
    }
}
