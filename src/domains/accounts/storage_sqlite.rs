use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::tools::transactor::{self, Connection};
use crate::tools::uuid::UuidProvider;

use super::{Account, AccountsError, Result};

fn storage_err(context: &str, err: impl std::fmt::Display) -> AccountsError {
    AccountsError::Storage(format!("{context}: {err}"))
}

/// Converts a [`SystemTime`] to the Unix-seconds representation stored in
/// the `created_at` column.
fn to_unix_secs(time: SystemTime) -> Result<i64> {
    Ok(time
        .duration_since(UNIX_EPOCH)
        .map_err(|err| storage_err("failed to encode created_at", err))?
        .as_secs() as i64)
}

/// Converts a `created_at` column value back into a [`SystemTime`].
fn from_unix_secs(secs: i64) -> SystemTime {
    UNIX_EPOCH + std::time::Duration::from_secs(secs as u64)
}

fn is_foreign_key_violation(err: &sqlx::Error) -> bool {
    matches!(
        err.as_database_error().map(|db_err| db_err.kind()),
        Some(sqlx::error::ErrorKind::ForeignKeyViolation)
    )
}

/// Low-level persistence operations for accounts, independent of any
/// business logic (id/timestamp generation, plan defaults, quota checks,
/// ...).
#[cfg_attr(test, automock)]
#[async_trait]
pub trait AccountsStorage: Send + Sync {
    /// Persists a fully-formed account.
    async fn insert(&self, account: &Account) -> Result<()>;

    /// Fetches an account by id, or `None` if it doesn't exist.
    async fn fetch_by_id(&self, account_id: Uuid) -> Result<Option<Account>>;

    /// Adds `delta_bytes` to `account_id`'s `total_size`, unconditionally:
    /// checking it against the account's plan is the service's job.
    async fn add_to_total_size(&self, account_id: Uuid, delta_bytes: u64) -> Result<()>;

    /// Deletes the account matching `account_id`, returning whether an
    /// account was actually deleted. Fails with [`AccountsError::HasUsers`]
    /// if a user still references it.
    // Only reached through `AccountsService::delete` — see there.
    #[allow(dead_code)]
    async fn delete(&self, account_id: Uuid) -> Result<bool>;
}

/// An [`AccountsStorage`] backed by a SQLite database.
pub struct SqliteAccountsStorage {
    pool: SqlitePool,
    uuid_provider: Arc<dyn UuidProvider>,
}

impl SqliteAccountsStorage {
    /// `pool` is expected to already have the `accounts` table migrated onto
    /// it (see [`crate::tools::sqlite::connect`]), and to be shared with the
    /// other storages persisting to the same SQLite database.
    pub fn new(pool: SqlitePool, uuid_provider: Arc<dyn UuidProvider>) -> Self {
        Self {
            pool,
            uuid_provider,
        }
    }

    /// The connection every query in this storage runs on — see
    /// [`transactor::acquire`] for why it isn't `self.pool` directly.
    async fn connection(&self) -> Result<Connection> {
        transactor::acquire(&self.pool).await.map_err(|err| {
            AccountsError::Storage(format!("failed to acquire a database connection: {err}"))
        })
    }
}

#[async_trait]
impl AccountsStorage for SqliteAccountsStorage {
    async fn insert(&self, account: &Account) -> Result<()> {
        let mut conn = self.connection().await?;
        sqlx::query(
            "INSERT INTO accounts (id, total_size, plan_id, created_at, principal_user_id) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(account.id.to_string())
        .bind(account.total_size as i64)
        .bind(&account.plan_id)
        .bind(to_unix_secs(account.created_at)?)
        .bind(account.principal_user_id.to_string())
        .execute(&mut *conn)
        .await
        .map_err(|err| storage_err("failed to insert account", err))?;

        Ok(())
    }

    async fn fetch_by_id(&self, account_id: Uuid) -> Result<Option<Account>> {
        let mut conn = self.connection().await?;
        let row = sqlx::query(
            "SELECT id, total_size, plan_id, created_at, principal_user_id FROM accounts WHERE id = ?",
        )
        .bind(account_id.to_string())
        .fetch_optional(&mut *conn)
        .await
        .map_err(|err| storage_err("failed to fetch account", err))?;

        let Some(row) = row else {
            return Ok(None);
        };

        Ok(Some(self.row_to_account(row)?))
    }

    async fn add_to_total_size(&self, account_id: Uuid, delta_bytes: u64) -> Result<()> {
        let mut conn = self.connection().await?;
        sqlx::query("UPDATE accounts SET total_size = total_size + ? WHERE id = ?")
            .bind(delta_bytes as i64)
            .bind(account_id.to_string())
            .execute(&mut *conn)
            .await
            .map_err(|err| storage_err("failed to update account total size", err))?;

        Ok(())
    }

    async fn delete(&self, account_id: Uuid) -> Result<bool> {
        let mut conn = self.connection().await?;
        let result = sqlx::query("DELETE FROM accounts WHERE id = ?")
            .bind(account_id.to_string())
            .execute(&mut *conn)
            .await
            .map_err(|err| {
                if is_foreign_key_violation(&err) {
                    AccountsError::HasUsers
                } else {
                    storage_err("failed to delete account", err)
                }
            })?;

        Ok(result.rows_affected() > 0)
    }
}

impl SqliteAccountsStorage {
    fn row_to_account(&self, row: sqlx::sqlite::SqliteRow) -> Result<Account> {
        let decode_err = |err| storage_err("failed to decode account row", err);

        let id: String = row.try_get("id").map_err(decode_err)?;
        let total_size: i64 = row.try_get("total_size").map_err(decode_err)?;
        let principal_user_id: String = row.try_get("principal_user_id").map_err(decode_err)?;
        Ok(Account {
            id: self
                .uuid_provider
                .parse(&id)
                .map_err(|err| storage_err("failed to parse account id", err))?,
            total_size: total_size as u64,
            plan_id: row.try_get("plan_id").map_err(decode_err)?,
            created_at: from_unix_secs(row.try_get("created_at").map_err(decode_err)?),
            principal_user_id: self
                .uuid_provider
                .parse(&principal_user_id)
                .map_err(|err| storage_err("failed to parse account principal user id", err))?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::accounts::FakeAccount;
    use crate::tools::uuid::DefaultUuidProvider;

    async fn storage() -> (SqliteAccountsStorage, SqlitePool) {
        let pool = crate::tools::sqlite::connect("sqlite::memory:")
            .await
            .unwrap();
        let storage = SqliteAccountsStorage::new(pool.clone(), Arc::new(DefaultUuidProvider));
        (storage, pool)
    }

    /// Strips sub-second precision, which the `created_at` column doesn't
    /// keep, so a round-tripped account compares equal to the original, and
    /// uses a plan the migrations seed, which `plan_id`'s foreign key
    /// requires.
    fn account() -> Account {
        FakeAccount::new()
            .with_created_at(from_unix_secs(1_700_000_000))
            .with_plan_id("free")
            .build()
    }

    #[tokio::test]
    async fn inserts_and_fetches_an_account_by_id() {
        let (storage, _pool) = storage().await;
        let account = account();

        storage.insert(&account).await.unwrap();

        let fetched = storage.fetch_by_id(account.id).await.unwrap();

        assert_eq!(fetched, Some(account));
    }

    #[tokio::test]
    async fn round_trips_an_accounts_plan() {
        let (storage, _pool) = storage().await;
        let account = FakeAccount::new()
            .with_created_at(from_unix_secs(1_700_000_000))
            .with_plan_id("basic")
            .build();

        storage.insert(&account).await.unwrap();

        let fetched = storage.fetch_by_id(account.id).await.unwrap().unwrap();
        assert_eq!(fetched.plan_id, "basic");
    }

    #[tokio::test]
    async fn rejects_an_account_on_an_unknown_plan() {
        let (storage, _pool) = storage().await;
        let account = FakeAccount::new()
            .with_created_at(from_unix_secs(1_700_000_000))
            .with_plan_id("gold")
            .build();

        let err = storage.insert(&account).await.unwrap_err();

        assert!(matches!(err, AccountsError::Storage(_)));
        assert_eq!(storage.fetch_by_id(account.id).await.unwrap(), None);
    }

    #[tokio::test]
    async fn add_to_total_size_accumulates_across_calls() {
        let (storage, _pool) = storage().await;
        let account = FakeAccount::new()
            .with_created_at(from_unix_secs(1_700_000_000))
            .with_plan_id("free")
            .with_total_size(0)
            .build();
        storage.insert(&account).await.unwrap();

        storage.add_to_total_size(account.id, 10).await.unwrap();
        storage.add_to_total_size(account.id, 32).await.unwrap();

        let fetched = storage.fetch_by_id(account.id).await.unwrap().unwrap();
        assert_eq!(fetched.total_size, 42);
    }

    #[tokio::test]
    async fn fetching_an_unknown_id_returns_none() {
        let (storage, _pool) = storage().await;

        let fetched = storage.fetch_by_id(Uuid::now_v7()).await.unwrap();

        assert_eq!(fetched, None);
    }

    #[tokio::test]
    async fn deletes_an_account() {
        let (storage, _pool) = storage().await;
        let account = account();
        storage.insert(&account).await.unwrap();

        let deleted = storage.delete(account.id).await.unwrap();

        assert!(deleted);
        assert_eq!(storage.fetch_by_id(account.id).await.unwrap(), None);
    }

    #[tokio::test]
    async fn deleting_an_unknown_account_returns_false() {
        let (storage, _pool) = storage().await;

        let deleted = storage.delete(Uuid::now_v7()).await.unwrap();

        assert!(!deleted);
    }

    #[tokio::test]
    async fn deleting_an_account_with_users_fails_with_has_users() {
        let (storage, pool) = storage().await;
        let account = account();
        storage.insert(&account).await.unwrap();
        sqlx::query(
            "INSERT INTO users (id, username, created_at, account_id) VALUES (?, 'alice', 1700000000, ?)",
        )
        .bind(account.principal_user_id.to_string())
        .bind(account.id.to_string())
        .execute(&pool)
        .await
        .unwrap();

        let err = storage.delete(account.id).await.unwrap_err();

        assert!(matches!(err, AccountsError::HasUsers));
        assert!(storage.fetch_by_id(account.id).await.unwrap().is_some());
    }
}
