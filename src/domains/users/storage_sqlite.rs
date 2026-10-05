use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::tools::uuid::UuidProvider;

#[cfg(test)]
use super::Role;
use super::{Result, User, UsersError};

fn storage_err(err: impl std::fmt::Display) -> UsersError {
    UsersError::Storage(err.to_string())
}

/// Converts a [`SystemTime`] to the Unix-seconds representation stored in
/// the `created_at` column.
fn to_unix_secs(time: SystemTime) -> Result<i64> {
    Ok(time
        .duration_since(UNIX_EPOCH)
        .map_err(storage_err)?
        .as_secs() as i64)
}

/// Converts a `created_at` column value back into a [`SystemTime`].
fn from_unix_secs(secs: i64) -> SystemTime {
    UNIX_EPOCH + std::time::Duration::from_secs(secs as u64)
}

fn is_unique_violation(err: &sqlx::Error) -> bool {
    matches!(
        err.as_database_error().map(|db_err| db_err.kind()),
        Some(sqlx::error::ErrorKind::UniqueViolation)
    )
}

/// Low-level persistence operations for users, independent of any business
/// logic (OPAQUE protocol handling, id/timestamp generation, ...).
#[cfg_attr(test, automock)]
#[async_trait]
pub trait UsersStorage: Send + Sync {
    /// Persists a fully-formed user. Fails with
    /// [`UsersError::UsernameTaken`] if the username is already in use.
    async fn insert(&self, user: &User) -> Result<()>;

    /// Fetches a user by username, or `None` if it doesn't exist.
    async fn fetch_by_username(&self, username: &str) -> Result<Option<User>>;

    /// Fetches a user by id, or `None` if it doesn't exist.
    async fn fetch_by_id(&self, user_id: Uuid) -> Result<Option<User>>;

    /// Counts every registered user. Used by
    /// `UsersService::finish_registration` to decide whether the account
    /// being created is the very first one, and so should be promoted to
    /// [`super::Role::Admin`].
    async fn count(&self) -> Result<u64>;

    /// Atomically adds `delta_bytes` to `user_id`'s `total_size`.
    async fn add_to_total_size(&self, user_id: Uuid, delta_bytes: u64) -> Result<()>;

    /// Replaces `user_id`'s `opaque_record` and `encrypted_master_key` in
    /// place, leaving every other column untouched. Fails with
    /// [`UsersError::NotFound`] if `user_id` doesn't match a known account.
    async fn update_password(
        &self,
        user_id: Uuid,
        opaque_record: Vec<u8>,
        encrypted_master_key: Vec<u8>,
    ) -> Result<()>;
}

/// A [`UsersStorage`] backed by a SQLite database.
pub struct SqliteUsersStorage {
    pool: SqlitePool,
    uuid_provider: Arc<dyn UuidProvider>,
}

impl SqliteUsersStorage {
    /// `pool` is expected to already have the `users` table migrated onto it
    /// (see [`crate::tools::sqlite::connect`]), and to be shared with the other
    /// storages persisting to the same SQLite database.
    pub fn new(pool: SqlitePool, uuid_provider: Arc<dyn UuidProvider>) -> Self {
        Self {
            pool,
            uuid_provider,
        }
    }
}

#[async_trait]
impl UsersStorage for SqliteUsersStorage {
    async fn insert(&self, user: &User) -> Result<()> {
        sqlx::query(
            "INSERT INTO users (id, username, opaque_record, encrypted_master_key, total_size, language, created_at, role) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(user.id.to_string())
        .bind(&user.username)
        .bind(&user.opaque_record)
        .bind(&user.encrypted_master_key)
        .bind(user.total_size as i64)
        .bind(user.language.to_string())
        .bind(to_unix_secs(user.created_at)?)
        .bind(user.role.to_string())
        .execute(&self.pool)
        .await
        .map_err(|err| {
            if is_unique_violation(&err) {
                UsersError::UsernameTaken
            } else {
                storage_err(err)
            }
        })?;

        Ok(())
    }

    async fn fetch_by_username(&self, username: &str) -> Result<Option<User>> {
        let row = sqlx::query(
            "SELECT id, username, opaque_record, encrypted_master_key, total_size, language, created_at, role FROM users WHERE username = ?",
        )
        .bind(username)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_err)?;

        let Some(row) = row else {
            return Ok(None);
        };

        let id: String = row.try_get("id").map_err(storage_err)?;
        let total_size: i64 = row.try_get("total_size").map_err(storage_err)?;
        let language: String = row.try_get("language").map_err(storage_err)?;
        let role: String = row.try_get("role").map_err(storage_err)?;
        Ok(Some(User {
            id: self.uuid_provider.parse(&id).map_err(storage_err)?,
            username: row.try_get("username").map_err(storage_err)?,
            opaque_record: row.try_get("opaque_record").map_err(storage_err)?,
            encrypted_master_key: row.try_get("encrypted_master_key").map_err(storage_err)?,
            total_size: total_size as u64,
            language: language.parse().map_err(storage_err)?,
            created_at: from_unix_secs(row.try_get("created_at").map_err(storage_err)?),
            role: role.parse().map_err(storage_err)?,
        }))
    }

    async fn fetch_by_id(&self, user_id: Uuid) -> Result<Option<User>> {
        let row = sqlx::query(
            "SELECT id, username, opaque_record, encrypted_master_key, total_size, language, created_at, role FROM users WHERE id = ?",
        )
        .bind(user_id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_err)?;

        let Some(row) = row else {
            return Ok(None);
        };

        let id: String = row.try_get("id").map_err(storage_err)?;
        let total_size: i64 = row.try_get("total_size").map_err(storage_err)?;
        let language: String = row.try_get("language").map_err(storage_err)?;
        let role: String = row.try_get("role").map_err(storage_err)?;
        Ok(Some(User {
            id: self.uuid_provider.parse(&id).map_err(storage_err)?,
            username: row.try_get("username").map_err(storage_err)?,
            opaque_record: row.try_get("opaque_record").map_err(storage_err)?,
            encrypted_master_key: row.try_get("encrypted_master_key").map_err(storage_err)?,
            total_size: total_size as u64,
            language: language.parse().map_err(storage_err)?,
            created_at: from_unix_secs(row.try_get("created_at").map_err(storage_err)?),
            role: role.parse().map_err(storage_err)?,
        }))
    }

    async fn count(&self) -> Result<u64> {
        let row = sqlx::query("SELECT COUNT(*) AS count FROM users")
            .fetch_one(&self.pool)
            .await
            .map_err(storage_err)?;

        let count: i64 = row.try_get("count").map_err(storage_err)?;
        Ok(count as u64)
    }

    async fn add_to_total_size(&self, user_id: Uuid, delta_bytes: u64) -> Result<()> {
        sqlx::query("UPDATE users SET total_size = total_size + ? WHERE id = ?")
            .bind(delta_bytes as i64)
            .bind(user_id.to_string())
            .execute(&self.pool)
            .await
            .map_err(storage_err)?;

        Ok(())
    }

    async fn update_password(
        &self,
        user_id: Uuid,
        opaque_record: Vec<u8>,
        encrypted_master_key: Vec<u8>,
    ) -> Result<()> {
        let result = sqlx::query(
            "UPDATE users SET opaque_record = ?, encrypted_master_key = ? WHERE id = ?",
        )
        .bind(opaque_record)
        .bind(encrypted_master_key)
        .bind(user_id.to_string())
        .execute(&self.pool)
        .await
        .map_err(storage_err)?;

        if result.rows_affected() == 0 {
            return Err(UsersError::NotFound);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::uuid::DefaultUuidProvider;

    async fn storage() -> SqliteUsersStorage {
        let pool = crate::tools::sqlite::connect("sqlite::memory:")
            .await
            .unwrap();
        SqliteUsersStorage::new(pool, Arc::new(DefaultUuidProvider))
    }

    fn user(username: &str) -> User {
        User {
            id: Uuid::now_v7(),
            username: username.to_string(),
            opaque_record: vec![9, 8, 7, 6],
            encrypted_master_key: vec![1, 2, 3, 4],
            total_size: 0,
            language: "en".parse().unwrap(),
            created_at: from_unix_secs(1_700_000_000),
            role: Role::User,
        }
    }

    #[tokio::test]
    async fn inserts_and_fetches_a_user_by_username() {
        let storage = storage().await;
        let user = user("alice");

        storage.insert(&user).await.unwrap();

        let fetched = storage.fetch_by_username("alice").await.unwrap();

        assert_eq!(fetched, Some(user));
    }

    #[tokio::test]
    async fn fetching_an_unknown_username_returns_none() {
        let storage = storage().await;

        let fetched = storage.fetch_by_username("nobody").await.unwrap();

        assert_eq!(fetched, None);
    }

    #[tokio::test]
    async fn rejects_a_duplicate_username() {
        let storage = storage().await;

        storage.insert(&user("alice")).await.unwrap();

        let err = storage.insert(&user("alice")).await.unwrap_err();

        assert!(matches!(err, UsersError::UsernameTaken));
    }

    #[tokio::test]
    async fn fetches_a_user_by_id() {
        let storage = storage().await;
        let user = user("alice");
        storage.insert(&user).await.unwrap();

        let fetched = storage.fetch_by_id(user.id).await.unwrap();

        assert_eq!(fetched, Some(user));
    }

    #[tokio::test]
    async fn fetching_an_unknown_id_returns_none() {
        let storage = storage().await;

        let fetched = storage.fetch_by_id(Uuid::now_v7()).await.unwrap();

        assert_eq!(fetched, None);
    }

    #[tokio::test]
    async fn update_password_replaces_the_opaque_record_and_master_key() {
        let storage = storage().await;
        let user = user("alice");
        storage.insert(&user).await.unwrap();

        storage
            .update_password(user.id, vec![1, 1, 1], vec![2, 2, 2])
            .await
            .unwrap();

        let fetched = storage.fetch_by_id(user.id).await.unwrap().unwrap();
        assert_eq!(fetched.opaque_record, vec![1, 1, 1]);
        assert_eq!(fetched.encrypted_master_key, vec![2, 2, 2]);
        assert_eq!(fetched.username, user.username);
    }

    #[tokio::test]
    async fn update_password_rejects_an_unknown_user_id() {
        let storage = storage().await;

        let err = storage
            .update_password(Uuid::now_v7(), vec![1], vec![2])
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::NotFound));
    }

    #[tokio::test]
    async fn add_to_total_size_accumulates_across_calls() {
        let storage = storage().await;
        let user = user("alice");
        storage.insert(&user).await.unwrap();

        storage.add_to_total_size(user.id, 10).await.unwrap();
        storage.add_to_total_size(user.id, 5).await.unwrap();

        let fetched = storage.fetch_by_username("alice").await.unwrap().unwrap();
        assert_eq!(fetched.total_size, 15);
    }

    #[tokio::test]
    async fn count_reflects_the_number_of_inserted_users() {
        let storage = storage().await;

        assert_eq!(storage.count().await.unwrap(), 0);

        storage.insert(&user("alice")).await.unwrap();
        storage.insert(&user("bob")).await.unwrap();

        assert_eq!(storage.count().await.unwrap(), 2);
    }

    #[tokio::test]
    async fn inserts_and_fetches_a_user_with_an_admin_role() {
        let storage = storage().await;
        let mut user = user("alice");
        user.role = Role::Admin;

        storage.insert(&user).await.unwrap();

        let fetched = storage.fetch_by_username("alice").await.unwrap().unwrap();
        assert_eq!(fetched.role, Role::Admin);
    }
}
