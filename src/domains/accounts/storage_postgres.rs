use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::tools::transactor::{self, Connection};

use super::{Account, AccountsError, ListAccounts, Result};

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
    async fn delete(&self, account_id: Uuid) -> Result<bool>;

    /// Fetches every account whose id is in `account_ids`, in no particular
    /// order. Unknown ids are skipped.
    async fn list_by_ids(&self, account_ids: &[Uuid]) -> Result<Vec<Account>>;

    /// Moves `account_id` to the plan `plan_id`, returning whether an
    /// account was actually updated. `plan_id` must name an existing plan:
    /// checking it does is the service's job.
    async fn set_plan(&self, account_id: Uuid, plan_id: &str) -> Result<bool>;

    /// Subtracts `delta_bytes` from `account_id`'s `total_size`, never
    /// going below `0`.
    async fn release_size(&self, account_id: Uuid, delta_bytes: u64) -> Result<()>;

    /// Counts every account, and sums their `total_size`.
    async fn stats(&self) -> Result<(u64, u64)>;

    /// Lists up to `input.limit` of the accounts on `input.plan_id` (every
    /// account if `None`) after skipping `input.offset`, oldest first.
    /// Returns them alongside how many match in total.
    async fn list(&self, input: &ListAccounts) -> Result<(Vec<Account>, u64)>;
}

/// An [`AccountsStorage`] backed by a Postgres database.
pub struct PostgresAccountsStorage {
    pool: PgPool,
}

impl PostgresAccountsStorage {
    /// `pool` is expected to already have the `accounts` table migrated onto
    /// it (see [`crate::tools::postgres::connect`]), and to be shared with the
    /// other storages persisting to the same Postgres database.
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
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
impl AccountsStorage for PostgresAccountsStorage {
    async fn insert(&self, account: &Account) -> Result<()> {
        let mut conn = self.connection().await?;
        sqlx::query(
            "INSERT INTO accounts (id, total_size, plan_id, created_at, principal_user_id) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(account.id)
        .bind(account.total_size as i64)
        .bind(&account.plan_id)
        .bind(to_unix_secs(account.created_at)?)
        .bind(account.principal_user_id)
        .execute(&mut *conn)
        .await
        .map_err(|err| storage_err("failed to insert account", err))?;

        Ok(())
    }

    async fn fetch_by_id(&self, account_id: Uuid) -> Result<Option<Account>> {
        let mut conn = self.connection().await?;
        let row = sqlx::query(
            "SELECT id, total_size, plan_id, created_at, principal_user_id FROM accounts WHERE id = $1",
        )
        .bind(account_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|err| storage_err("failed to fetch account", err))?;

        let Some(row) = row else {
            return Ok(None);
        };

        Ok(Some(row_to_account(row)?))
    }

    async fn add_to_total_size(&self, account_id: Uuid, delta_bytes: u64) -> Result<()> {
        let mut conn = self.connection().await?;
        sqlx::query("UPDATE accounts SET total_size = total_size + $1 WHERE id = $2")
            .bind(delta_bytes as i64)
            .bind(account_id)
            .execute(&mut *conn)
            .await
            .map_err(|err| storage_err("failed to update account total size", err))?;

        Ok(())
    }

    async fn delete(&self, account_id: Uuid) -> Result<bool> {
        let mut conn = self.connection().await?;
        let result = sqlx::query("DELETE FROM accounts WHERE id = $1")
            .bind(account_id)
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

    async fn list_by_ids(&self, account_ids: &[Uuid]) -> Result<Vec<Account>> {
        let mut conn = self.connection().await?;
        let rows = sqlx::query(
            "SELECT id, total_size, plan_id, created_at, principal_user_id FROM accounts WHERE id = ANY($1)",
        )
        .bind(account_ids)
        .fetch_all(&mut *conn)
        .await
        .map_err(|err| storage_err("failed to list accounts", err))?;

        rows.into_iter().map(row_to_account).collect()
    }

    async fn set_plan(&self, account_id: Uuid, plan_id: &str) -> Result<bool> {
        let mut conn = self.connection().await?;
        let result = sqlx::query("UPDATE accounts SET plan_id = $1 WHERE id = $2")
            .bind(plan_id)
            .bind(account_id)
            .execute(&mut *conn)
            .await
            .map_err(|err| storage_err("failed to update account plan", err))?;

        Ok(result.rows_affected() > 0)
    }

    async fn release_size(&self, account_id: Uuid, delta_bytes: u64) -> Result<()> {
        let mut conn = self.connection().await?;
        sqlx::query("UPDATE accounts SET total_size = GREATEST(total_size - $1, 0) WHERE id = $2")
            .bind(delta_bytes as i64)
            .bind(account_id)
            .execute(&mut *conn)
            .await
            .map_err(|err| storage_err("failed to release account size", err))?;

        Ok(())
    }

    async fn stats(&self) -> Result<(u64, u64)> {
        let mut conn = self.connection().await?;
        // `SUM` of a `BIGINT` is a `NUMERIC`, cast back so it decodes as an
        // `i64`.
        let row = sqlx::query(
            "SELECT COUNT(*) AS count, COALESCE(SUM(total_size), 0)::BIGINT AS total_size FROM accounts",
        )
        .fetch_one(&mut *conn)
        .await
        .map_err(|err| storage_err("failed to compute account stats", err))?;

        let decode_err = |err| storage_err("failed to decode account stats", err);
        let count: i64 = row.try_get("count").map_err(decode_err)?;
        let total_size: i64 = row.try_get("total_size").map_err(decode_err)?;
        Ok((count as u64, total_size as u64))
    }

    async fn list(&self, input: &ListAccounts) -> Result<(Vec<Account>, u64)> {
        let offset =
            i64::try_from(input.offset).map_err(|err| storage_err("invalid offset", err))?;
        let mut conn = self.connection().await?;
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM accounts WHERE ($1::TEXT IS NULL OR plan_id = $1)",
        )
        .bind(&input.plan_id)
        .fetch_one(&mut *conn)
        .await
        .map_err(|err| storage_err("failed to count accounts", err))?;

        // `id` breaks ties between accounts created within the same second:
        // ids are UUIDv7, so they sort by creation time too.
        let rows = sqlx::query(
            "SELECT id, total_size, plan_id, created_at, principal_user_id FROM accounts \
             WHERE ($1::TEXT IS NULL OR plan_id = $1) \
             ORDER BY created_at, id OFFSET $2 LIMIT $3",
        )
        .bind(&input.plan_id)
        .bind(offset)
        .bind(i64::from(input.limit))
        .fetch_all(&mut *conn)
        .await
        .map_err(|err| storage_err("failed to list accounts", err))?;

        let accounts = rows
            .into_iter()
            .map(row_to_account)
            .collect::<Result<_>>()?;
        Ok((accounts, total as u64))
    }
}

fn row_to_account(row: sqlx::postgres::PgRow) -> Result<Account> {
    let decode_err = |err| storage_err("failed to decode account row", err);

    let total_size: i64 = row.try_get("total_size").map_err(decode_err)?;
    Ok(Account {
        id: row.try_get("id").map_err(decode_err)?,
        total_size: total_size as u64,
        plan_id: row.try_get("plan_id").map_err(decode_err)?,
        created_at: from_unix_secs(row.try_get("created_at").map_err(decode_err)?),
        principal_user_id: row.try_get("principal_user_id").map_err(decode_err)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::accounts::FakeAccount;
    use crate::tools::postgres::TestDatabase;

    async fn storage() -> (PostgresAccountsStorage, TestDatabase) {
        let pool = TestDatabase::create().await.unwrap();
        let storage = PostgresAccountsStorage::new(pool.clone());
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
            "INSERT INTO users (id, username, created_at, account_id) VALUES ($1, 'alice', 1700000000, $2)",
        )
        .bind(account.principal_user_id)
        .bind(account.id)
        .execute(&*pool)
        .await
        .unwrap();

        let err = storage.delete(account.id).await.unwrap_err();

        assert!(matches!(err, AccountsError::HasUsers));
        assert!(storage.fetch_by_id(account.id).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn lists_accounts_by_ids_skipping_unknown_ones() {
        let (storage, _pool) = storage().await;
        let first = account();
        let second = account();
        let unlisted = account();
        for account in [&first, &second, &unlisted] {
            storage.insert(account).await.unwrap();
        }

        let mut listed = storage
            .list_by_ids(&[first.id, second.id, Uuid::now_v7()])
            .await
            .unwrap();
        listed.sort_by_key(|account| account.id);

        assert_eq!(listed, vec![first, second]);
    }

    #[tokio::test]
    async fn sets_an_accounts_plan() {
        let (storage, _pool) = storage().await;
        let account = account();
        storage.insert(&account).await.unwrap();

        assert!(storage.set_plan(account.id, "basic").await.unwrap());

        let fetched = storage.fetch_by_id(account.id).await.unwrap().unwrap();
        assert_eq!(fetched.plan_id, "basic");
    }

    #[tokio::test]
    async fn setting_the_plan_of_an_unknown_account_returns_false() {
        let (storage, _pool) = storage().await;

        assert!(!storage.set_plan(Uuid::now_v7(), "basic").await.unwrap());
    }

    #[tokio::test]
    async fn releases_size_without_going_below_zero() {
        let (storage, _pool) = storage().await;
        let mut account = account();
        account.total_size = 10;
        storage.insert(&account).await.unwrap();

        storage.release_size(account.id, 4).await.unwrap();
        assert_eq!(
            storage
                .fetch_by_id(account.id)
                .await
                .unwrap()
                .unwrap()
                .total_size,
            6
        );

        storage.release_size(account.id, 100).await.unwrap();
        assert_eq!(
            storage
                .fetch_by_id(account.id)
                .await
                .unwrap()
                .unwrap()
                .total_size,
            0
        );
    }

    #[tokio::test]
    async fn stats_count_accounts_and_sum_their_sizes() {
        let (storage, _pool) = storage().await;
        assert_eq!(storage.stats().await.unwrap(), (0, 0));

        let mut first = account();
        first.total_size = 10;
        let mut second = account();
        second.total_size = 32;
        storage.insert(&first).await.unwrap();
        storage.insert(&second).await.unwrap();

        assert_eq!(storage.stats().await.unwrap(), (2, 42));
    }

    #[tokio::test]
    async fn lists_accounts_oldest_first_filtered_by_plan() {
        let (storage, _pool) = storage().await;
        let first = account();
        let basic = FakeAccount::new()
            .with_created_at(from_unix_secs(1_700_000_100))
            .with_plan_id("basic")
            .build();
        let last = FakeAccount::new()
            .with_created_at(from_unix_secs(1_700_000_200))
            .with_plan_id("free")
            .build();
        for account in [&last, &basic, &first] {
            storage.insert(account).await.unwrap();
        }
        let all = |offset, limit| ListAccounts {
            offset,
            limit,
            plan_id: None,
        };

        let (page, total) = storage.list(&all(1, 5)).await.unwrap();
        let (on_basic, basic_total) = storage
            .list(&ListAccounts {
                plan_id: Some("basic".to_string()),
                ..all(0, 5)
            })
            .await
            .unwrap();

        assert_eq!((page, total), (vec![basic.clone(), last], 3));
        assert_eq!((on_basic, basic_total), (vec![basic], 1));
    }
}
