use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use sqlx::{Row, SqlitePool};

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
}

/// A [`PlansStorage`] backed by a SQLite database.
pub struct SqlitePlansStorage {
    pool: SqlitePool,
}

impl SqlitePlansStorage {
    /// `pool` is expected to already have the `plans` table migrated (and
    /// seeded) onto it (see [`crate::tools::sqlite::connect`]), and to be
    /// shared with the other storages persisting to the same SQLite
    /// database.
    pub fn new(pool: SqlitePool) -> Self {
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
impl PlansStorage for SqlitePlansStorage {
    async fn fetch_by_id(&self, plan_id: &str) -> Result<Option<Plan>> {
        let mut conn = self.connection().await?;
        let row =
            sqlx::query("SELECT id, max_users, max_scripts, max_size FROM plans WHERE id = ?")
                .bind(plan_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|err| storage_err("failed to fetch plan", err))?;

        let Some(row) = row else {
            return Ok(None);
        };

        let decode_err = |err| storage_err("failed to decode plan row", err);
        let max_users: i64 = row.try_get("max_users").map_err(decode_err)?;
        let max_scripts: i64 = row.try_get("max_scripts").map_err(decode_err)?;
        let max_size: i64 = row.try_get("max_size").map_err(decode_err)?;
        Ok(Some(Plan {
            id: row.try_get("id").map_err(decode_err)?,
            max_users: max_users as u32,
            max_scripts: max_scripts as u32,
            max_size: max_size as u64,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::plans::FakePlan;

    async fn storage() -> SqlitePlansStorage {
        let pool = crate::tools::sqlite::connect("sqlite::memory:")
            .await
            .unwrap();
        SqlitePlansStorage::new(pool)
    }

    #[tokio::test]
    async fn the_free_plan_is_seeded() {
        let storage = storage().await;

        let plan = storage.fetch_by_id("free").await.unwrap();

        assert_eq!(
            plan,
            Some(
                FakePlan::new()
                    .with_id("free")
                    .with_max_users(1)
                    .with_max_scripts(5)
                    .with_max_size(5 * 1024 * 1024)
                    .build()
            )
        );
    }

    #[tokio::test]
    async fn the_basic_plan_is_seeded() {
        let storage = storage().await;

        let plan = storage.fetch_by_id("basic").await.unwrap();

        assert_eq!(
            plan,
            Some(
                FakePlan::new()
                    .with_id("basic")
                    .with_max_users(1)
                    .with_max_scripts(20)
                    .with_max_size(100 * 1024 * 1024)
                    .build()
            )
        );
    }

    #[tokio::test]
    async fn the_admin_plan_is_seeded() {
        let storage = storage().await;

        let plan = storage.fetch_by_id("admin").await.unwrap();

        assert_eq!(
            plan,
            Some(
                FakePlan::new()
                    .with_id("admin")
                    .with_max_users(1)
                    .with_max_scripts(200)
                    .with_max_size(10 * 1024 * 1024 * 1024)
                    .build()
            )
        );
    }

    #[tokio::test]
    async fn fetching_an_unknown_plan_returns_none() {
        let storage = storage().await;

        let plan = storage.fetch_by_id("gold").await.unwrap();

        assert_eq!(plan, None);
    }
}
