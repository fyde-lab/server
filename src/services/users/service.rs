use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use argon2::{
    Argon2, PasswordHash, PasswordHasher, PasswordVerifier,
    password_hash::{SaltString, rand_core::OsRng},
};
use async_trait::async_trait;

use crate::tools::uuid::UuidProvider;

use super::{NewUser, Result, User, UsersError, UsersService, storage_sqlite::UsersStorage};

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

/// The default [`UsersService`] implementation: hashes and verifies
/// passwords and generates user ids, delegating persistence to an injected
/// [`UsersStorage`].
pub struct DefaultUsersService {
    storage: Arc<dyn UsersStorage>,
    uuid_provider: Arc<dyn UuidProvider>,
}

impl DefaultUsersService {
    pub fn new(storage: Arc<dyn UsersStorage>, uuid_provider: Arc<dyn UuidProvider>) -> Self {
        Self {
            storage,
            uuid_provider,
        }
    }
}

#[async_trait]
impl UsersService for DefaultUsersService {
    async fn create(&self, user: NewUser) -> Result<User> {
        let NewUser { username, password } = user;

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

        Ok(user)
    }

    async fn fetch_by_username(&self, username: &str) -> Result<Option<User>> {
        self.storage.fetch_by_username(username).await
    }

    async fn verify_password(&self, username: &str, password: &str) -> Result<User> {
        let user = self
            .fetch_by_username(username)
            .await?
            .ok_or(UsersError::InvalidCredentials)?;

        let password = password.to_string();
        let hash = user.password_hash.clone();
        let valid = tokio::task::spawn_blocking(move || verify_password_hash(&password, &hash))
            .await
            .map_err(storage_err)??;

        if valid {
            Ok(user)
        } else {
            Err(UsersError::InvalidCredentials)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::users::storage_sqlite::SqliteUsersStorage;
    use crate::tools::uuid::DefaultUuidProvider;

    async fn service() -> DefaultUsersService {
        let pool = crate::db::connect("sqlite::memory:").await.unwrap();
        let uuid_provider: Arc<dyn UuidProvider> = Arc::new(DefaultUuidProvider);
        let storage = SqliteUsersStorage::new(pool, uuid_provider.clone());
        DefaultUsersService::new(Arc::new(storage), uuid_provider)
    }

    #[tokio::test]
    async fn creates_and_fetches_a_user() {
        let service = service().await;

        let created = service
            .create(NewUser {
                username: "alice".to_string(),
                password: "correct horse battery staple".to_string(),
            })
            .await
            .unwrap();

        assert_ne!(created.password_hash, "correct horse battery staple");

        let fetched = service.fetch_by_username("alice").await.unwrap();

        assert_eq!(fetched, Some(created));
    }

    #[tokio::test]
    async fn fetching_an_unknown_username_returns_none() {
        let service = service().await;

        let fetched = service.fetch_by_username("nobody").await.unwrap();

        assert_eq!(fetched, None);
    }

    #[tokio::test]
    async fn rejects_a_duplicate_username() {
        let service = service().await;

        service
            .create(NewUser {
                username: "alice".to_string(),
                password: "first-password".to_string(),
            })
            .await
            .unwrap();

        let err = service
            .create(NewUser {
                username: "alice".to_string(),
                password: "second-password".to_string(),
            })
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::UsernameTaken));
    }

    #[tokio::test]
    async fn verifies_a_correct_password() {
        let service = service().await;

        let created = service
            .create(NewUser {
                username: "alice".to_string(),
                password: "correct horse battery staple".to_string(),
            })
            .await
            .unwrap();

        let verified = service
            .verify_password("alice", "correct horse battery staple")
            .await
            .unwrap();

        assert_eq!(verified, created);
    }

    #[tokio::test]
    async fn rejects_an_incorrect_password() {
        let service = service().await;

        service
            .create(NewUser {
                username: "alice".to_string(),
                password: "correct horse battery staple".to_string(),
            })
            .await
            .unwrap();

        let err = service
            .verify_password("alice", "wrong password")
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::InvalidCredentials));
    }

    #[tokio::test]
    async fn rejects_a_password_for_an_unknown_username() {
        let service = service().await;

        let err = service
            .verify_password("nobody", "whatever")
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::InvalidCredentials));
    }
}
