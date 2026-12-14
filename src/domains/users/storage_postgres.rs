use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use sqlx::{PgPool, Postgres, QueryBuilder, Row};
use uuid::Uuid;

use crate::tools::transactor::{self, Connection};

use super::{ListUsers, RecoveryKey, Result, Role, User, UserSort, UsersError};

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

    /// Fetches a user by username, or `None` if it doesn't exist or is
    /// marked deleted (see [`UsersStorage::mark_deleted`]): a marked user
    /// can't sign in nor recover its account.
    async fn fetch_by_username(&self, username: &str) -> Result<Option<User>>;

    /// Whether a user's username equals `username` ignoring ASCII case.
    async fn username_exists_ignoring_case(&self, username: &str) -> Result<bool>;

    /// Fetches a user by id, or `None` if it doesn't exist.
    async fn fetch_by_id(&self, user_id: Uuid) -> Result<Option<User>>;

    /// Counts every registered user. Used by
    /// `UsersService::finish_registration` to decide whether the account
    /// being created is the very first one, and so should be promoted to
    /// [`super::Role::Admin`].
    async fn count(&self) -> Result<u64>;

    /// Atomically adds `delta_bytes` to `user_id`'s `total_size`.
    async fn add_to_total_size(&self, user_id: Uuid, delta_bytes: u64) -> Result<()>;

    /// Atomically subtracts `delta_bytes` from `user_id`'s `total_size`,
    /// never going below `0`.
    async fn remove_from_total_size(&self, user_id: Uuid, delta_bytes: u64) -> Result<()>;

    /// Replaces `user_id`'s `opaque_record` and `encrypted_master_key` in
    /// place, leaving every other column untouched. Fails with
    /// [`UsersError::NotFound`] if `user_id` doesn't match a known account.
    async fn update_password(
        &self,
        user_id: Uuid,
        opaque_record: Vec<u8>,
        encrypted_master_key: Vec<u8>,
    ) -> Result<()>;

    /// Replaces `user_id`'s recovery key with `recovery_key`. Fails with
    /// [`UsersError::NotFound`] if `user_id` doesn't match a known account.
    async fn set_recovery_key(&self, user_id: Uuid, recovery_key: &RecoveryKey) -> Result<()>;

    /// Removes `user_id`'s recovery key, if it has one (a no-op otherwise,
    /// including for an unknown `user_id`).
    async fn delete_recovery_key(&self, user_id: Uuid) -> Result<()>;

    /// Fetches `user_id`'s recovery key, or `None` if it has none (or
    /// `user_id` doesn't match a known account).
    async fn fetch_recovery_key(&self, user_id: Uuid) -> Result<Option<RecoveryKey>>;

    /// Lists up to `limit` users after skipping `offset`, oldest first,
    /// keeping only those whose username contains `username_contains`
    /// (ignoring case) when it's set. Returns them alongside how many users
    /// match in total, across every page.
    async fn list(&self, input: &ListUsers) -> Result<(Vec<User>, u64)>;

    /// Counts the users with `role`.
    async fn count_by_role(&self, role: Role) -> Result<u64>;

    /// Replaces `user_id`'s role. Fails with [`UsersError::NotFound`] if
    /// `user_id` doesn't match a known account.
    async fn set_role(&self, user_id: Uuid, role: Role) -> Result<()>;

    /// Replaces `user_id`'s account with `account_id` and its role with
    /// `role`, leaving its `total_size` untouched. Fails with
    /// [`UsersError::NotFound`] if `user_id` doesn't match a known user.
    async fn set_account(&self, user_id: Uuid, account_id: Uuid, role: Role) -> Result<()>;

    /// Deletes the user matching `user_id`, returning whether a user was
    /// actually deleted. Every row referencing it (sessions, scripts,
    /// changelog entries, ...) must already be gone.
    async fn delete(&self, user_id: Uuid) -> Result<bool>;

    /// Marks `user_id` deleted as of `at`, keeping the first mark if it's
    /// already marked. Fails with [`UsersError::NotFound`] if `user_id`
    /// doesn't match a known account.
    async fn mark_deleted(&self, user_id: Uuid, at: SystemTime) -> Result<()>;

    /// Lists the ids of up to `limit` users marked deleted, earliest mark
    /// first, leaving out those in `excluding`.
    async fn list_deleted(&self, limit: u32, excluding: Vec<Uuid>) -> Result<Vec<Uuid>>;
}

/// A [`UsersStorage`] backed by a Postgres database.
pub struct PostgresUsersStorage {
    pool: PgPool,
}

impl PostgresUsersStorage {
    /// `pool` is expected to already have the `users` table migrated onto it
    /// (see [`crate::tools::postgres::connect`]), and to be shared with the other
    /// storages persisting to the same Postgres database.
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The connection every query in this storage runs on — see
    /// [`transactor::acquire`] for why it isn't `self.pool` directly.
    async fn connection(&self) -> Result<Connection> {
        transactor::acquire(&self.pool).await.map_err(|err| {
            UsersError::Storage(format!("failed to acquire a database connection: {err}"))
        })
    }
}

#[async_trait]
impl UsersStorage for PostgresUsersStorage {
    async fn insert(&self, user: &User) -> Result<()> {
        let mut conn = self.connection().await?;
        sqlx::query(
            "INSERT INTO users (id, username, opaque_record, encrypted_master_key, total_size, language, created_at, role, account_id) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(user.id)
        .bind(&user.username)
        .bind(&user.opaque_record)
        .bind(&user.encrypted_master_key)
        .bind(user.total_size as i64)
        .bind(user.language.to_string())
        .bind(to_unix_secs(user.created_at)?)
        .bind(user.role.to_string())
        .bind(user.account_id)
        .execute(&mut *conn)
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
        let mut conn = self.connection().await?;
        let row = sqlx::query(
            "SELECT id, username, opaque_record, encrypted_master_key, total_size, language, created_at, role, account_id, deleted_at FROM users WHERE username = $1 AND deleted_at IS NULL",
        )
        .bind(username)
        .fetch_optional(&mut *conn)
        .await
        .map_err(storage_err)?;

        let Some(row) = row else {
            return Ok(None);
        };

        Ok(Some(row_to_user(row)?))
    }

    async fn fetch_by_id(&self, user_id: Uuid) -> Result<Option<User>> {
        let mut conn = self.connection().await?;
        let row = sqlx::query(
            "SELECT id, username, opaque_record, encrypted_master_key, total_size, language, created_at, role, account_id, deleted_at FROM users WHERE id = $1",
        )
        .bind(user_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(storage_err)?;

        let Some(row) = row else {
            return Ok(None);
        };

        Ok(Some(row_to_user(row)?))
    }

    async fn username_exists_ignoring_case(&self, username: &str) -> Result<bool> {
        let mut conn = self.connection().await?;
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE lower(username) = lower($1))")
            .bind(username)
            .fetch_one(&mut *conn)
            .await
            .map_err(|err| {
                UsersError::Storage(format!("failed to look up username {username:?}: {err}"))
            })
    }

    async fn count(&self) -> Result<u64> {
        let mut conn = self.connection().await?;
        let row = sqlx::query("SELECT COUNT(*) AS count FROM users")
            .fetch_one(&mut *conn)
            .await
            .map_err(storage_err)?;

        let count: i64 = row.try_get("count").map_err(storage_err)?;
        Ok(count as u64)
    }

    async fn add_to_total_size(&self, user_id: Uuid, delta_bytes: u64) -> Result<()> {
        let mut conn = self.connection().await?;
        sqlx::query("UPDATE users SET total_size = total_size + $1 WHERE id = $2")
            .bind(delta_bytes as i64)
            .bind(user_id)
            .execute(&mut *conn)
            .await
            .map_err(storage_err)?;

        Ok(())
    }

    async fn remove_from_total_size(&self, user_id: Uuid, delta_bytes: u64) -> Result<()> {
        let mut conn = self.connection().await?;
        sqlx::query("UPDATE users SET total_size = GREATEST(total_size - $1, 0) WHERE id = $2")
            .bind(delta_bytes as i64)
            .bind(user_id)
            .execute(&mut *conn)
            .await
            .map_err(|err| {
                UsersError::Storage(format!(
                    "failed to remove {delta_bytes} bytes from user {user_id}'s total size: {err}"
                ))
            })?;

        Ok(())
    }

    async fn update_password(
        &self,
        user_id: Uuid,
        opaque_record: Vec<u8>,
        encrypted_master_key: Vec<u8>,
    ) -> Result<()> {
        let mut conn = self.connection().await?;
        let result = sqlx::query(
            "UPDATE users SET opaque_record = $1, encrypted_master_key = $2 WHERE id = $3",
        )
        .bind(opaque_record)
        .bind(encrypted_master_key)
        .bind(user_id)
        .execute(&mut *conn)
        .await
        .map_err(storage_err)?;

        if result.rows_affected() == 0 {
            return Err(UsersError::NotFound);
        }

        Ok(())
    }

    async fn set_recovery_key(&self, user_id: Uuid, recovery_key: &RecoveryKey) -> Result<()> {
        let mut conn = self.connection().await?;
        let result = sqlx::query(
            "UPDATE users SET recovery_verifier = $1, recovery_encrypted_master_key = $2, recovery_created_at = $3 WHERE id = $4",
        )
        .bind(&recovery_key.verifier)
        .bind(&recovery_key.encrypted_master_key)
        .bind(to_unix_secs(recovery_key.created_at)?)
        .bind(user_id)
        .execute(&mut *conn)
        .await
        .map_err(|err| {
            UsersError::Storage(format!(
                "failed to set the recovery key of user {user_id}: {err}"
            ))
        })?;

        if result.rows_affected() == 0 {
            return Err(UsersError::NotFound);
        }

        Ok(())
    }

    async fn delete_recovery_key(&self, user_id: Uuid) -> Result<()> {
        let mut conn = self.connection().await?;
        sqlx::query(
            "UPDATE users SET recovery_verifier = NULL, recovery_encrypted_master_key = NULL, recovery_created_at = NULL WHERE id = $1",
        )
        .bind(user_id)
        .execute(&mut *conn)
        .await
        .map_err(|err| {
            UsersError::Storage(format!(
                "failed to delete the recovery key of user {user_id}: {err}"
            ))
        })?;

        Ok(())
    }

    async fn fetch_recovery_key(&self, user_id: Uuid) -> Result<Option<RecoveryKey>> {
        let mut conn = self.connection().await?;
        let row = sqlx::query(
            "SELECT recovery_verifier, recovery_encrypted_master_key, recovery_created_at FROM users WHERE id = $1 AND recovery_verifier IS NOT NULL",
        )
        .bind(user_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|err| {
            UsersError::Storage(format!(
                "failed to fetch the recovery key of user {user_id}: {err}"
            ))
        })?;

        let Some(row) = row else {
            return Ok(None);
        };

        let map_err = |err: sqlx::Error| {
            UsersError::Storage(format!(
                "failed to read the recovery key of user {user_id}: {err}"
            ))
        };
        Ok(Some(RecoveryKey {
            verifier: row.try_get("recovery_verifier").map_err(map_err)?,
            encrypted_master_key: row
                .try_get("recovery_encrypted_master_key")
                .map_err(map_err)?,
            created_at: from_unix_secs(row.try_get("recovery_created_at").map_err(map_err)?),
        }))
    }

    async fn list(&self, input: &ListUsers) -> Result<(Vec<User>, u64)> {
        let offset = i64::try_from(input.offset).map_err(storage_err)?;
        let mut conn = self.connection().await?;

        let mut count = QueryBuilder::new(
            "SELECT COUNT(*) FROM users u JOIN accounts a ON a.id = u.account_id",
        );
        push_user_filters(&mut count, input);
        let total: i64 = count
            .build_query_scalar()
            .fetch_one(&mut *conn)
            .await
            .map_err(|err| UsersError::Storage(format!("failed to count users: {err}")))?;

        // `id` breaks ties: ids are UUIDv7, so they sort by creation time
        // too, and pages never overlap.
        let order = match input.sort {
            UserSort::CreatedAsc => "u.created_at, u.id",
            UserSort::CreatedDesc => "u.created_at DESC, u.id DESC",
            UserSort::TotalSizeDesc => "u.total_size DESC, u.id",
            UserSort::UsernameAsc => "lower(u.username), u.id",
        };
        let mut list = QueryBuilder::new(
            "SELECT u.id, u.username, u.opaque_record, u.encrypted_master_key, u.total_size, \
             u.language, u.created_at, u.role, u.account_id, u.deleted_at \
             FROM users u JOIN accounts a ON a.id = u.account_id",
        );
        push_user_filters(&mut list, input);
        list.push(format!(" ORDER BY {order} OFFSET "))
            .push_bind(offset)
            .push(" LIMIT ")
            .push_bind(i64::from(input.limit));
        let rows = list
            .build()
            .fetch_all(&mut *conn)
            .await
            .map_err(|err| UsersError::Storage(format!("failed to list users: {err}")))?;

        let users = rows.into_iter().map(row_to_user).collect::<Result<_>>()?;
        Ok((users, total as u64))
    }

    async fn count_by_role(&self, role: Role) -> Result<u64> {
        let mut conn = self.connection().await?;
        let row = sqlx::query("SELECT COUNT(*) AS count FROM users WHERE role = $1")
            .bind(role.to_string())
            .fetch_one(&mut *conn)
            .await
            .map_err(|err| UsersError::Storage(format!("failed to count {role} users: {err}")))?;

        let count: i64 = row.try_get("count").map_err(storage_err)?;
        Ok(count as u64)
    }

    async fn set_role(&self, user_id: Uuid, role: Role) -> Result<()> {
        let mut conn = self.connection().await?;
        let result = sqlx::query("UPDATE users SET role = $1 WHERE id = $2")
            .bind(role.to_string())
            .bind(user_id)
            .execute(&mut *conn)
            .await
            .map_err(|err| {
                UsersError::Storage(format!("failed to set the role of user {user_id}: {err}"))
            })?;

        if result.rows_affected() == 0 {
            return Err(UsersError::NotFound);
        }

        Ok(())
    }

    async fn set_account(&self, user_id: Uuid, account_id: Uuid, role: Role) -> Result<()> {
        let mut conn = self.connection().await?;
        let result = sqlx::query("UPDATE users SET account_id = $1, role = $2 WHERE id = $3")
            .bind(account_id)
            .bind(role.to_string())
            .bind(user_id)
            .execute(&mut *conn)
            .await
            .map_err(|err| {
                UsersError::Storage(format!(
                    "failed to move user {user_id} to account {account_id} as {role}: {err}"
                ))
            })?;

        if result.rows_affected() == 0 {
            return Err(UsersError::NotFound);
        }

        Ok(())
    }

    async fn delete(&self, user_id: Uuid) -> Result<bool> {
        let mut conn = self.connection().await?;
        let result = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&mut *conn)
            .await
            .map_err(|err| {
                UsersError::Storage(format!("failed to delete user {user_id}: {err}"))
            })?;

        Ok(result.rows_affected() > 0)
    }

    async fn mark_deleted(&self, user_id: Uuid, at: SystemTime) -> Result<()> {
        let at = to_unix_secs(at)?;
        let mut conn = self.connection().await?;
        let result =
            sqlx::query("UPDATE users SET deleted_at = COALESCE(deleted_at, $1) WHERE id = $2")
                .bind(at)
                .bind(user_id)
                .execute(&mut *conn)
                .await
                .map_err(|err| {
                    UsersError::Storage(format!("failed to mark user {user_id} deleted: {err}"))
                })?;

        if result.rows_affected() == 0 {
            return Err(UsersError::NotFound);
        }
        Ok(())
    }

    async fn list_deleted(&self, limit: u32, excluding: Vec<Uuid>) -> Result<Vec<Uuid>> {
        let mut conn = self.connection().await?;
        sqlx::query_scalar(
            "SELECT id FROM users \
             WHERE deleted_at IS NOT NULL AND NOT (id = ANY($2)) \
             ORDER BY deleted_at, id LIMIT $1",
        )
        .bind(i64::from(limit))
        .bind(excluding)
        .fetch_all(&mut *conn)
        .await
        .map_err(|err| UsersError::Storage(format!("failed to list deleted users: {err}")))
    }
}

/// Appends `input`'s filters to `query` (over `users u` joined with
/// `accounts a`), as a `WHERE` clause.
fn push_user_filters(query: &mut QueryBuilder<Postgres>, input: &ListUsers) {
    query.push(" WHERE TRUE");
    if let Some(username_contains) = &input.username_contains {
        // `strpos` rather than `LIKE`, so `_` (allowed in usernames) isn't
        // read as a wildcard.
        query
            .push(" AND strpos(lower(u.username), lower(")
            .push_bind(username_contains.clone())
            .push(")) > 0");
    }
    if let Some(role) = input.role {
        query.push(" AND u.role = ").push_bind(role.to_string());
    }
    if let Some(plan_id) = &input.plan_id {
        query.push(" AND a.plan_id = ").push_bind(plan_id.clone());
    }
    if let Some(account_id) = input.account_id {
        query.push(" AND u.account_id = ").push_bind(account_id);
    }
}

fn row_to_user(row: sqlx::postgres::PgRow) -> Result<User> {
    let total_size: i64 = row.try_get("total_size").map_err(storage_err)?;
    let language: String = row.try_get("language").map_err(storage_err)?;
    let role: String = row.try_get("role").map_err(storage_err)?;
    Ok(User {
        id: row.try_get("id").map_err(storage_err)?,
        username: row.try_get("username").map_err(storage_err)?,
        opaque_record: row.try_get("opaque_record").map_err(storage_err)?,
        encrypted_master_key: row.try_get("encrypted_master_key").map_err(storage_err)?,
        total_size: total_size as u64,
        language: language.parse().map_err(storage_err)?,
        created_at: from_unix_secs(row.try_get("created_at").map_err(storage_err)?),
        role: role.parse().map_err(storage_err)?,
        account_id: row.try_get("account_id").map_err(storage_err)?,
        deleted_at: row
            .try_get::<Option<i64>, _>("deleted_at")
            .map_err(storage_err)?
            .map(from_unix_secs),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::users::models::FakeRecoveryKey;
    use crate::tools::postgres::TestDatabase;

    fn listing(offset: u64, limit: u32) -> ListUsers {
        ListUsers {
            offset,
            limit,
            username_contains: None,
            role: None,
            plan_id: None,
            account_id: None,
            sort: UserSort::CreatedAsc,
        }
    }

    async fn storage() -> (PostgresUsersStorage, TestDatabase) {
        let pool = TestDatabase::create().await.unwrap();
        let storage = PostgresUsersStorage::new(pool.clone());
        (storage, pool)
    }

    /// Builds a user belonging to a freshly inserted fixture account, so
    /// inserting it satisfies the `users.account_id` foreign key.
    async fn user(pool: &PgPool, username: &str) -> User {
        let account_id = Uuid::now_v7();
        crate::testing::insert_fixture_account(pool, account_id).await;
        User {
            id: Uuid::now_v7(),
            username: username.to_string(),
            opaque_record: vec![9, 8, 7, 6],
            encrypted_master_key: vec![1, 2, 3, 4],
            total_size: 0,
            language: "en".parse().unwrap(),
            created_at: from_unix_secs(1_700_000_000),
            role: Role::AccountHolder,
            account_id,
            deleted_at: None,
        }
    }

    #[tokio::test]
    async fn inserts_and_fetches_a_user_by_username() {
        let (storage, pool) = storage().await;
        let user = user(&pool, "alice").await;

        storage.insert(&user).await.unwrap();

        let fetched = storage.fetch_by_username("alice").await.unwrap();

        assert_eq!(fetched, Some(user));
    }

    #[tokio::test]
    async fn fetching_an_unknown_username_returns_none() {
        let (storage, _pool) = storage().await;

        let fetched = storage.fetch_by_username("nobody").await.unwrap();

        assert_eq!(fetched, None);
    }

    #[tokio::test]
    async fn rejects_a_duplicate_username() {
        let (storage, pool) = storage().await;

        storage.insert(&user(&pool, "alice").await).await.unwrap();

        let err = storage
            .insert(&user(&pool, "alice").await)
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::UsernameTaken));
    }

    #[tokio::test]
    async fn tells_whether_a_username_exists_ignoring_case() {
        let (storage, pool) = storage().await;
        storage.insert(&user(&pool, "Alice").await).await.unwrap();

        for username in ["Alice", "alice", "ALICE"] {
            assert!(
                storage
                    .username_exists_ignoring_case(username)
                    .await
                    .unwrap()
            );
        }
        assert!(
            !storage
                .username_exists_ignoring_case("alicia")
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn fetches_a_user_by_id() {
        let (storage, pool) = storage().await;
        let user = user(&pool, "alice").await;
        storage.insert(&user).await.unwrap();

        let fetched = storage.fetch_by_id(user.id).await.unwrap();

        assert_eq!(fetched, Some(user));
    }

    #[tokio::test]
    async fn fetching_an_unknown_id_returns_none() {
        let (storage, _pool) = storage().await;

        let fetched = storage.fetch_by_id(Uuid::now_v7()).await.unwrap();

        assert_eq!(fetched, None);
    }

    #[tokio::test]
    async fn update_password_replaces_the_opaque_record_and_master_key() {
        let (storage, pool) = storage().await;
        let user = user(&pool, "alice").await;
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
        let (storage, _pool) = storage().await;

        let err = storage
            .update_password(Uuid::now_v7(), vec![1], vec![2])
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::NotFound));
    }

    #[tokio::test]
    async fn a_new_user_has_no_recovery_key() {
        let (storage, pool) = storage().await;
        let user = user(&pool, "alice").await;
        storage.insert(&user).await.unwrap();

        assert_eq!(storage.fetch_recovery_key(user.id).await.unwrap(), None);
    }

    #[tokio::test]
    async fn sets_and_fetches_a_recovery_key() {
        let (storage, pool) = storage().await;
        let user = user(&pool, "alice").await;
        storage.insert(&user).await.unwrap();
        let recovery_key = FakeRecoveryKey::new()
            .with_created_at(from_unix_secs(1_700_000_000))
            .build();

        storage
            .set_recovery_key(user.id, &recovery_key)
            .await
            .unwrap();

        assert_eq!(
            storage.fetch_recovery_key(user.id).await.unwrap(),
            Some(recovery_key)
        );
    }

    #[tokio::test]
    async fn setting_a_recovery_key_replaces_the_previous_one_and_nothing_else() {
        let (storage, pool) = storage().await;
        let user = user(&pool, "alice").await;
        storage.insert(&user).await.unwrap();
        storage
            .set_recovery_key(user.id, &FakeRecoveryKey::new().build())
            .await
            .unwrap();
        let replacement = FakeRecoveryKey::new()
            .with_created_at(from_unix_secs(1_800_000_000))
            .build();

        storage
            .set_recovery_key(user.id, &replacement)
            .await
            .unwrap();

        assert_eq!(
            storage.fetch_recovery_key(user.id).await.unwrap(),
            Some(replacement)
        );
        assert_eq!(storage.fetch_by_id(user.id).await.unwrap(), Some(user));
    }

    #[tokio::test]
    async fn setting_the_recovery_key_of_an_unknown_user_fails_with_not_found() {
        let (storage, _pool) = storage().await;

        let err = storage
            .set_recovery_key(Uuid::now_v7(), &FakeRecoveryKey::new().build())
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::NotFound));
    }

    #[tokio::test]
    async fn deletes_a_recovery_key() {
        let (storage, pool) = storage().await;
        let user = user(&pool, "alice").await;
        storage.insert(&user).await.unwrap();
        storage
            .set_recovery_key(user.id, &FakeRecoveryKey::new().build())
            .await
            .unwrap();

        storage.delete_recovery_key(user.id).await.unwrap();

        assert_eq!(storage.fetch_recovery_key(user.id).await.unwrap(), None);
        // Deleting it again is a no-op.
        storage.delete_recovery_key(user.id).await.unwrap();
    }

    #[tokio::test]
    async fn update_password_keeps_the_recovery_key() {
        let (storage, pool) = storage().await;
        let user = user(&pool, "alice").await;
        storage.insert(&user).await.unwrap();
        let recovery_key = FakeRecoveryKey::new()
            .with_created_at(from_unix_secs(1_700_000_000))
            .build();
        storage
            .set_recovery_key(user.id, &recovery_key)
            .await
            .unwrap();

        storage
            .update_password(user.id, vec![1, 1, 1], vec![2, 2, 2])
            .await
            .unwrap();

        assert_eq!(
            storage.fetch_recovery_key(user.id).await.unwrap(),
            Some(recovery_key)
        );
    }

    #[tokio::test]
    async fn remove_from_total_size_subtracts_without_going_below_zero() {
        let (storage, pool) = storage().await;
        let user = user(&pool, "alice").await;
        storage.insert(&user).await.unwrap();
        storage.add_to_total_size(user.id, 10).await.unwrap();

        storage.remove_from_total_size(user.id, 4).await.unwrap();
        assert_eq!(
            storage
                .fetch_by_username("alice")
                .await
                .unwrap()
                .unwrap()
                .total_size,
            6
        );

        storage.remove_from_total_size(user.id, 100).await.unwrap();
        assert_eq!(
            storage
                .fetch_by_username("alice")
                .await
                .unwrap()
                .unwrap()
                .total_size,
            0
        );
    }

    #[tokio::test]
    async fn add_to_total_size_accumulates_across_calls() {
        let (storage, pool) = storage().await;
        let user = user(&pool, "alice").await;
        storage.insert(&user).await.unwrap();

        storage.add_to_total_size(user.id, 10).await.unwrap();
        storage.add_to_total_size(user.id, 5).await.unwrap();

        let fetched = storage.fetch_by_username("alice").await.unwrap().unwrap();
        assert_eq!(fetched.total_size, 15);
    }

    #[tokio::test]
    async fn count_reflects_the_number_of_inserted_users() {
        let (storage, pool) = storage().await;

        assert_eq!(storage.count().await.unwrap(), 0);

        storage.insert(&user(&pool, "alice").await).await.unwrap();
        storage.insert(&user(&pool, "bob").await).await.unwrap();

        assert_eq!(storage.count().await.unwrap(), 2);
    }

    #[tokio::test]
    async fn inserts_and_fetches_a_user_with_an_admin_role() {
        let (storage, pool) = storage().await;
        let mut user = user(&pool, "alice").await;
        user.role = Role::Admin;

        storage.insert(&user).await.unwrap();

        let fetched = storage.fetch_by_username("alice").await.unwrap().unwrap();
        assert_eq!(fetched.role, Role::Admin);
    }

    #[tokio::test]
    async fn lists_users_oldest_first_with_the_total() {
        let (storage, pool) = storage().await;
        let alice = user(&pool, "alice").await;
        let bob = user(&pool, "bob").await;
        let carol = user(&pool, "carol").await;
        for user in [&alice, &bob, &carol] {
            storage.insert(user).await.unwrap();
        }

        let (users, total) = storage.list(&listing(1, 1)).await.unwrap();

        assert_eq!(users, vec![bob]);
        assert_eq!(total, 3);
    }

    #[tokio::test]
    async fn lists_only_users_whose_username_contains_the_filter_ignoring_case() {
        let (storage, pool) = storage().await;
        let alice = user(&pool, "Alice_1").await;
        let malice = user(&pool, "malice").await;
        let bob = user(&pool, "bob").await;
        for user in [&alice, &malice, &bob] {
            storage.insert(user).await.unwrap();
        }

        let (users, total) = storage
            .list(&ListUsers {
                username_contains: Some("ALICE".to_string()),
                ..listing(0, 10)
            })
            .await
            .unwrap();

        assert_eq!(users, vec![alice, malice]);
        assert_eq!(total, 2);
    }

    #[tokio::test]
    async fn listing_users_treats_an_underscore_literally() {
        let (storage, pool) = storage().await;
        let underscored = user(&pool, "a_b").await;
        storage.insert(&underscored).await.unwrap();
        storage.insert(&user(&pool, "axb").await).await.unwrap();

        let (users, total) = storage
            .list(&ListUsers {
                username_contains: Some("a_b".to_string()),
                ..listing(0, 10)
            })
            .await
            .unwrap();

        assert_eq!(users, vec![underscored]);
        assert_eq!(total, 1);
    }

    #[tokio::test]
    async fn lists_users_by_role_plan_and_account() {
        let (storage, pool) = storage().await;
        let mut admin = user(&pool, "alice").await;
        admin.role = Role::Admin;
        let bob = user(&pool, "bob").await;
        let carol = user(&pool, "carol").await;
        for user in [&admin, &bob, &carol] {
            storage.insert(user).await.unwrap();
        }
        sqlx::query("UPDATE accounts SET plan_id = 'basic' WHERE id = $1")
            .bind(bob.account_id)
            .execute(&*pool)
            .await
            .unwrap();

        let (admins, admin_total) = storage
            .list(&ListUsers {
                role: Some(Role::Admin),
                ..listing(0, 10)
            })
            .await
            .unwrap();
        let (basic, basic_total) = storage
            .list(&ListUsers {
                plan_id: Some("basic".to_string()),
                ..listing(0, 10)
            })
            .await
            .unwrap();
        let (of_account, _) = storage
            .list(&ListUsers {
                account_id: Some(carol.account_id),
                ..listing(0, 10)
            })
            .await
            .unwrap();

        assert_eq!((admins, admin_total), (vec![admin], 1));
        assert_eq!((basic, basic_total), (vec![bob], 1));
        assert_eq!(of_account, vec![carol]);
    }

    #[tokio::test]
    async fn sorts_users_as_asked() {
        let (storage, pool) = storage().await;
        // Created out of username order: ids are UUIDv7, so they break the
        // tie between equal `created_at`s in this order.
        let mut carol = user(&pool, "carol").await;
        carol.total_size = 20;
        let mut alice = user(&pool, "alice").await;
        alice.total_size = 10;
        let mut bob = user(&pool, "Bob").await;
        bob.total_size = 30;
        for user in [&carol, &alice, &bob] {
            storage.insert(user).await.unwrap();
        }
        let ids = |users: Vec<User>| users.into_iter().map(|user| user.id).collect::<Vec<_>>();
        let sorted = |sort| {
            let storage = &storage;
            async move {
                let (users, _) = storage
                    .list(&ListUsers {
                        sort,
                        ..listing(0, 10)
                    })
                    .await
                    .unwrap();
                ids(users)
            }
        };

        assert_eq!(
            sorted(UserSort::CreatedAsc).await,
            vec![carol.id, alice.id, bob.id]
        );
        assert_eq!(
            sorted(UserSort::CreatedDesc).await,
            vec![bob.id, alice.id, carol.id]
        );
        assert_eq!(
            sorted(UserSort::TotalSizeDesc).await,
            vec![bob.id, carol.id, alice.id]
        );
        assert_eq!(
            sorted(UserSort::UsernameAsc).await,
            vec![alice.id, bob.id, carol.id]
        );
    }

    #[tokio::test]
    async fn counts_users_by_role() {
        let (storage, pool) = storage().await;
        let mut admin = user(&pool, "alice").await;
        admin.role = Role::Admin;
        storage.insert(&admin).await.unwrap();
        storage.insert(&user(&pool, "bob").await).await.unwrap();
        storage.insert(&user(&pool, "carol").await).await.unwrap();

        assert_eq!(storage.count_by_role(Role::Admin).await.unwrap(), 1);
        assert_eq!(storage.count_by_role(Role::AccountHolder).await.unwrap(), 2);
        assert_eq!(storage.count_by_role(Role::AccountUser).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn inserts_and_lists_users_of_each_role() {
        let (storage, pool) = storage().await;
        let mut admin = user(&pool, "alice").await;
        admin.role = Role::Admin;
        let holder = user(&pool, "bob").await;
        let mut account_user = user(&pool, "carol").await;
        account_user.role = Role::AccountUser;
        account_user.account_id = holder.account_id;
        for user in [&admin, &holder, &account_user] {
            storage.insert(user).await.unwrap();
        }

        for (role, expected) in [
            (Role::Admin, &admin),
            (Role::AccountHolder, &holder),
            (Role::AccountUser, &account_user),
        ] {
            let (users, total) = storage
                .list(&ListUsers {
                    role: Some(role),
                    ..listing(0, 10)
                })
                .await
                .unwrap();
            assert_eq!((users, total), (vec![expected.clone()], 1), "{role}");
        }
    }

    #[tokio::test]
    async fn the_database_refuses_an_unknown_role() {
        let (_storage, pool) = storage().await;
        let account_id = Uuid::now_v7();
        crate::testing::insert_fixture_account(&pool, account_id).await;

        let err = sqlx::query(
            "INSERT INTO users (id, username, opaque_record, created_at, account_id, role) \
             VALUES ($1, 'alice', $2, 1700000000, $1, 'user')",
        )
        .bind(account_id)
        .bind(vec![1u8])
        .execute(&*pool)
        .await
        .unwrap_err();

        assert!(err.to_string().contains("users_role_known"), "{err}");
    }

    #[tokio::test]
    async fn the_account_roles_migration_makes_every_user_its_accounts_holder() {
        let (_storage, pool) = storage().await;
        // Back to the schema before migration 0031, with rows of the time:
        // a user, an admin, an account its user was deleted from, and one
        // naming a principal that isn't its user.
        sqlx::raw_sql(
            "ALTER TABLE users DROP CONSTRAINT users_role_known; \
             ALTER TABLE users ALTER COLUMN role SET DEFAULT 'user'",
        )
        .execute(&*pool)
        .await
        .unwrap();
        let pg = pool.pool().clone();
        let insert = |id: Uuid, username: &'static str, role: &'static str| {
            let pool = pg.clone();
            async move {
                crate::testing::insert_fixture_account(&pool, id).await;
                sqlx::query(
                    "INSERT INTO users (id, username, opaque_record, created_at, account_id, role) \
                     VALUES ($1, $2, $3, 1700000000, $1, $4)",
                )
                .bind(id)
                .bind(username)
                .bind(vec![1u8])
                .bind(role)
                .execute(&pool)
                .await
                .unwrap();
            }
        };
        let (alice, root, bob) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        insert(alice, "alice", "user").await;
        insert(root, "root", "admin").await;
        insert(bob, "bob", "user").await;
        sqlx::query("UPDATE accounts SET principal_user_id = $1 WHERE id = $2")
            .bind(Uuid::now_v7())
            .bind(bob)
            .execute(&*pool)
            .await
            .unwrap();
        let emptied = Uuid::now_v7();
        crate::testing::insert_fixture_account(&pool, emptied).await;

        sqlx::raw_sql(include_str!(
            "../../../migrations/0031_users_account_roles.sql"
        ))
        .execute(&*pool)
        .await
        .unwrap();

        let roles: Vec<(Uuid, String)> = sqlx::query_as("SELECT id, role FROM users ORDER BY id")
            .fetch_all(&*pool)
            .await
            .unwrap();
        assert_eq!(
            roles,
            vec![
                (alice, "account_holder".to_string()),
                (root, "admin".to_string()),
                (bob, "account_holder".to_string()),
            ]
        );
        let principals: Vec<(Uuid, Uuid)> =
            sqlx::query_as("SELECT id, principal_user_id FROM accounts ORDER BY id")
                .fetch_all(&*pool)
                .await
                .unwrap();
        assert_eq!(principals, vec![(alice, alice), (root, root), (bob, bob)]);
        // A row inserted without a role holds its account.
        insert_without_role(&pool).await;
    }

    /// Inserts a user without a role, asserting it reads back as an account
    /// holder.
    async fn insert_without_role(pool: &PgPool) {
        let id = Uuid::now_v7();
        crate::testing::insert_fixture_user(pool, id).await;
        let role: String = sqlx::query_scalar("SELECT role FROM users WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(role, "account_holder");
    }

    #[tokio::test]
    async fn moves_a_user_to_another_account_with_its_new_role() {
        let (storage, pool) = storage().await;
        let user = user(&pool, "alice").await;
        storage.insert(&user).await.unwrap();
        storage.add_to_total_size(user.id, 7).await.unwrap();
        let account_id = Uuid::now_v7();
        crate::testing::insert_fixture_account(&pool, account_id).await;

        storage
            .set_account(user.id, account_id, Role::AccountUser)
            .await
            .unwrap();

        let fetched = storage.fetch_by_id(user.id).await.unwrap().unwrap();
        assert_eq!(fetched.account_id, account_id);
        assert_eq!(fetched.role, Role::AccountUser);
        assert_eq!(fetched.total_size, 7);
    }

    #[tokio::test]
    async fn moving_an_unknown_user_fails_with_not_found() {
        let (storage, pool) = storage().await;
        let account_id = Uuid::now_v7();
        crate::testing::insert_fixture_account(&pool, account_id).await;

        let err = storage
            .set_account(Uuid::now_v7(), account_id, Role::AccountUser)
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::NotFound));
    }

    #[tokio::test]
    async fn sets_a_users_role() {
        let (storage, pool) = storage().await;
        let user = user(&pool, "alice").await;
        storage.insert(&user).await.unwrap();

        storage.set_role(user.id, Role::Admin).await.unwrap();

        let fetched = storage.fetch_by_id(user.id).await.unwrap().unwrap();
        assert_eq!(fetched.role, Role::Admin);
    }

    #[tokio::test]
    async fn setting_the_role_of_an_unknown_user_fails_with_not_found() {
        let (storage, _pool) = storage().await;

        let err = storage
            .set_role(Uuid::now_v7(), Role::Admin)
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::NotFound));
    }

    #[tokio::test]
    async fn deletes_a_user() {
        let (storage, pool) = storage().await;
        let user = user(&pool, "alice").await;
        storage.insert(&user).await.unwrap();

        assert!(storage.delete(user.id).await.unwrap());

        assert_eq!(storage.fetch_by_id(user.id).await.unwrap(), None);
        assert!(!storage.delete(user.id).await.unwrap());
    }

    #[tokio::test]
    async fn a_user_marked_deleted_is_hidden_by_username_but_not_by_id() {
        let (storage, pool) = storage().await;
        let user = user(&pool, "alice").await;
        storage.insert(&user).await.unwrap();

        storage
            .mark_deleted(user.id, from_unix_secs(1_800_000_000))
            .await
            .unwrap();

        assert_eq!(storage.fetch_by_username("alice").await.unwrap(), None);
        let fetched = storage.fetch_by_id(user.id).await.unwrap().unwrap();
        assert_eq!(fetched.deleted_at, Some(from_unix_secs(1_800_000_000)));
        // The username stays taken until the user is erased.
        assert!(
            storage
                .username_exists_ignoring_case("alice")
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn marking_a_user_deleted_twice_keeps_the_first_mark() {
        let (storage, pool) = storage().await;
        let user = user(&pool, "alice").await;
        storage.insert(&user).await.unwrap();

        storage
            .mark_deleted(user.id, from_unix_secs(1_800_000_000))
            .await
            .unwrap();
        storage
            .mark_deleted(user.id, from_unix_secs(1_900_000_000))
            .await
            .unwrap();

        let fetched = storage.fetch_by_id(user.id).await.unwrap().unwrap();
        assert_eq!(fetched.deleted_at, Some(from_unix_secs(1_800_000_000)));
    }

    #[tokio::test]
    async fn marking_an_unknown_user_deleted_fails_with_not_found() {
        let (storage, _pool) = storage().await;

        let err = storage
            .mark_deleted(Uuid::now_v7(), from_unix_secs(1_800_000_000))
            .await
            .unwrap_err();

        assert!(matches!(err, UsersError::NotFound));
    }

    #[tokio::test]
    async fn lists_only_the_users_marked_deleted_earliest_first() {
        let (storage, pool) = storage().await;
        let kept = user(&pool, "alice").await;
        let later = user(&pool, "bobby").await;
        let earlier = user(&pool, "carol").await;
        let third = user(&pool, "david").await;
        for user in [&kept, &later, &earlier, &third] {
            storage.insert(user).await.unwrap();
        }
        storage
            .mark_deleted(later.id, from_unix_secs(1_800_000_100))
            .await
            .unwrap();
        storage
            .mark_deleted(earlier.id, from_unix_secs(1_800_000_000))
            .await
            .unwrap();
        storage
            .mark_deleted(third.id, from_unix_secs(1_800_000_200))
            .await
            .unwrap();

        assert_eq!(
            storage.list_deleted(10, Vec::new()).await.unwrap(),
            vec![earlier.id, later.id, third.id]
        );
        assert_eq!(
            storage.list_deleted(2, Vec::new()).await.unwrap(),
            vec![earlier.id, later.id]
        );
        assert_eq!(
            storage
                .list_deleted(10, vec![earlier.id, kept.id])
                .await
                .unwrap(),
            vec![later.id, third.id]
        );
    }
}
