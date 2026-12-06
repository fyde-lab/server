use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use sqlx::{PgPool, Row};

use crate::tools::transactor::{self, Connection};

use super::{Plan, PlansError, Result};

fn storage_err(context: &str, err: impl std::fmt::Display) -> PlansError {
    PlansError::Storage(format!("{context}: {err}"))
}

/// Low-level persistence operations for plans, independent of any business
/// logic.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait PlansStorage: Send + Sync {
    /// Fetches a plan by id, or `None` if it doesn't exist.
    async fn fetch_by_id(&self, plan_id: &str) -> Result<Option<Plan>>;

    /// Lists every plan, smallest `max_size` first.
    async fn list(&self) -> Result<Vec<Plan>>;

    /// Inserts `plan`, or overwrites every quota of the existing row with
    /// the same id.
    async fn upsert(&self, plan: &Plan) -> Result<()>;
}

/// A [`PlansStorage`] backed by a Postgres database.
pub struct PostgresPlansStorage {
    pool: PgPool,
}

impl PostgresPlansStorage {
    /// `pool` is expected to already have the `plans` table migrated (and
    /// seeded) onto it (see [`crate::tools::postgres::connect`]), and to be
    /// shared with the other storages persisting to the same Postgres
    /// database.
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The connection every query in this storage runs on — see
    /// [`transactor::acquire`] for why it isn't `self.pool` directly.
    async fn connection(&self) -> Result<Connection> {
        transactor::acquire(&self.pool)
            .await
            .map_err(|err| storage_err("failed to acquire a database connection", err))
    }
}

#[async_trait]
impl PlansStorage for PostgresPlansStorage {
    async fn fetch_by_id(&self, plan_id: &str) -> Result<Option<Plan>> {
        let mut conn = self.connection().await?;
        let row = sqlx::query(
            "SELECT id, max_users, max_scripts, max_sessions, max_size FROM plans WHERE id = $1",
        )
        .bind(plan_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|err| storage_err("failed to fetch plan", err))?;

        let Some(row) = row else {
            return Ok(None);
        };

        Ok(Some(row_to_plan(row)?))
    }

    async fn list(&self) -> Result<Vec<Plan>> {
        let mut conn = self.connection().await?;
        let rows = sqlx::query(
            "SELECT id, max_users, max_scripts, max_sessions, max_size FROM plans ORDER BY max_size, id",
        )
        .fetch_all(&mut *conn)
        .await
        .map_err(|err| storage_err("failed to list plans", err))?;

        rows.into_iter().map(row_to_plan).collect()
    }

    async fn upsert(&self, plan: &Plan) -> Result<()> {
        let mut conn = self.connection().await?;
        let max_size = i64::try_from(plan.max_size)
            .map_err(|err| storage_err("max_size doesn't fit a BIGINT", err))?;
        sqlx::query(
            "INSERT INTO plans (id, max_users, max_scripts, max_sessions, max_size) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (id) DO UPDATE SET \
                 max_users = EXCLUDED.max_users, \
                 max_scripts = EXCLUDED.max_scripts, \
                 max_sessions = EXCLUDED.max_sessions, \
                 max_size = EXCLUDED.max_size",
        )
        .bind(&plan.id)
        .bind(i64::from(plan.max_users))
        .bind(i64::from(plan.max_scripts))
        .bind(i64::from(plan.max_sessions))
        .bind(max_size)
        .execute(&mut *conn)
        .await
        .map_err(|err| storage_err("failed to upsert plan", err))?;

        Ok(())
    }
}

fn row_to_plan(row: sqlx::postgres::PgRow) -> Result<Plan> {
    let decode_err = |err| storage_err("failed to decode plan row", err);
    let max_users: i64 = row.try_get("max_users").map_err(decode_err)?;
    let max_scripts: i64 = row.try_get("max_scripts").map_err(decode_err)?;
    let max_sessions: i64 = row.try_get("max_sessions").map_err(decode_err)?;
    let max_size: i64 = row.try_get("max_size").map_err(decode_err)?;
    Ok(Plan {
        id: row.try_get("id").map_err(decode_err)?,
        max_users: max_users as u32,
        max_scripts: max_scripts as u32,
        max_sessions: max_sessions as u32,
        max_size: max_size as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::plans::FakePlan;
    use crate::tools::postgres::TestDatabase;

    async fn storage() -> (PostgresPlansStorage, TestDatabase) {
        let pool = TestDatabase::create().await.unwrap();
        (PostgresPlansStorage::new(pool.clone()), pool)
    }

    #[tokio::test]
    async fn the_free_plan_is_seeded() {
        let (storage, _pool) = storage().await;

        let plan = storage.fetch_by_id("free").await.unwrap();

        assert_eq!(
            plan,
            Some(
                FakePlan::new()
                    .with_id("free")
                    .with_max_users(1)
                    .with_max_scripts(5)
                    .with_max_sessions(1)
                    .with_max_size(5 * 1024 * 1024)
                    .build()
            )
        );
    }

    #[tokio::test]
    async fn the_basic_plan_is_seeded() {
        let (storage, _pool) = storage().await;

        let plan = storage.fetch_by_id("basic").await.unwrap();

        assert_eq!(
            plan,
            Some(
                FakePlan::new()
                    .with_id("basic")
                    .with_max_users(1)
                    .with_max_scripts(20)
                    .with_max_sessions(3)
                    .with_max_size(100 * 1024 * 1024)
                    .build()
            )
        );
    }

    #[tokio::test]
    async fn the_admin_plan_is_seeded() {
        let (storage, _pool) = storage().await;

        let plan = storage.fetch_by_id("admin").await.unwrap();

        assert_eq!(
            plan,
            Some(
                FakePlan::new()
                    .with_id("admin")
                    .with_max_users(1)
                    .with_max_scripts(200)
                    .with_max_sessions(3)
                    .with_max_size(10 * 1024 * 1024 * 1024)
                    .build()
            )
        );
    }

    #[tokio::test]
    async fn fetching_an_unknown_plan_returns_none() {
        let (storage, _pool) = storage().await;

        let plan = storage.fetch_by_id("gold").await.unwrap();

        assert_eq!(plan, None);
    }

    #[tokio::test]
    async fn lists_every_seeded_plan_smallest_first() {
        let (storage, _pool) = storage().await;

        let plans = storage.list().await.unwrap();

        let ids: Vec<&str> = plans.iter().map(Plan::id).collect();
        assert_eq!(ids, vec!["free", "basic", "admin"]);
    }

    #[tokio::test]
    async fn upsert_inserts_a_new_plan_and_overwrites_an_existing_one() {
        let (storage, _pool) = storage().await;
        let gold = FakePlan::new().with_id("gold").build();
        let basic = FakePlan::new()
            .with_id("basic")
            .with_max_size(i64::MAX as u64)
            .build();

        storage.upsert(&gold).await.unwrap();
        storage.upsert(&basic).await.unwrap();

        assert_eq!(storage.fetch_by_id("gold").await.unwrap(), Some(gold));
        assert_eq!(storage.fetch_by_id("basic").await.unwrap(), Some(basic));
        assert_eq!(storage.list().await.unwrap().len(), 4);
    }
}
