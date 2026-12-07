use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row};

use crate::tools::transactor::{self, Connection};

use super::{Result, Stats, StatsError, StatsSample};

fn storage_err(context: &str, err: impl std::fmt::Display) -> StatsError {
    StatsError::Storage(format!("{context}: {err}"))
}

fn to_unix_secs(time: SystemTime) -> i64 {
    time.duration_since(UNIX_EPOCH)
        .map(|elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// A counter as stored: a `BIGINT`, so at most `i64::MAX`.
fn to_bigint(count: u64) -> i64 {
    i64::try_from(count).unwrap_or(i64::MAX)
}

/// Low-level persistence operations for stats samples, independent of any
/// business logic.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait StatsStorage: Send + Sync {
    /// Persists `sample` as `day`'s (days since the Unix epoch), unless
    /// that day already has one. Returns whether it was persisted.
    async fn insert_if_absent(&self, day: u64, sample: &StatsSample) -> Result<bool>;

    /// Whether `day` (days since the Unix epoch) has a sample.
    async fn exists(&self, day: u64) -> Result<bool>;

    /// Lists the most recent `limit` samples taken at or after `since` and
    /// before `until` (each unbounded if `None`), oldest first.
    async fn list(
        &self,
        since: Option<SystemTime>,
        until: Option<SystemTime>,
        limit: u32,
    ) -> Result<Vec<StatsSample>>;
}

/// A [`StatsStorage`] backed by a Postgres database.
pub struct PostgresStatsStorage {
    pool: PgPool,
}

impl PostgresStatsStorage {
    /// `pool` is expected to already have the `stats_samples` table
    /// migrated onto it (see [`crate::tools::postgres::connect`]).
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

fn row_to_sample(row: PgRow) -> Result<StatsSample> {
    let column = |err: sqlx::Error| storage_err("failed to read a stats sample row", err);
    let count = |name: &str| -> Result<u64> {
        let value: i64 = row.try_get(name).map_err(column)?;
        u64::try_from(value).map_err(|err| storage_err("invalid stored counter", err))
    };
    Ok(StatsSample {
        at: UNIX_EPOCH + Duration::from_secs(count("taken_at")?),
        stats: Stats {
            user_count: count("user_count")?,
            admin_count: count("admin_count")?,
            account_count: count("account_count")?,
            open_session_count: count("open_session_count")?,
            script_count: count("script_count")?,
            public_script_count: count("public_script_count")?,
            changelog_entry_count: count("changelog_entry_count")?,
            total_size: count("total_size")?,
        },
    })
}

#[async_trait]
impl StatsStorage for PostgresStatsStorage {
    async fn insert_if_absent(&self, day: u64, sample: &StatsSample) -> Result<bool> {
        let mut conn = self.connection().await?;
        let stats = &sample.stats;
        let result = sqlx::query(
            "INSERT INTO stats_samples (day, taken_at, user_count, admin_count, account_count, \
             open_session_count, script_count, public_script_count, changelog_entry_count, total_size) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) ON CONFLICT (day) DO NOTHING",
        )
        .bind(to_bigint(day))
        .bind(to_unix_secs(sample.at))
        .bind(to_bigint(stats.user_count))
        .bind(to_bigint(stats.admin_count))
        .bind(to_bigint(stats.account_count))
        .bind(to_bigint(stats.open_session_count))
        .bind(to_bigint(stats.script_count))
        .bind(to_bigint(stats.public_script_count))
        .bind(to_bigint(stats.changelog_entry_count))
        .bind(to_bigint(stats.total_size))
        .execute(&mut *conn)
        .await
        .map_err(|err| storage_err("failed to insert stats sample", err))?;

        Ok(result.rows_affected() > 0)
    }

    async fn exists(&self, day: u64) -> Result<bool> {
        let mut conn = self.connection().await?;
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM stats_samples WHERE day = $1)")
            .bind(to_bigint(day))
            .fetch_one(&mut *conn)
            .await
            .map_err(|err| storage_err("failed to check for a stats sample", err))
    }

    async fn list(
        &self,
        since: Option<SystemTime>,
        until: Option<SystemTime>,
        limit: u32,
    ) -> Result<Vec<StatsSample>> {
        let mut conn = self.connection().await?;
        // The most recent `limit`, then put back in time order.
        let rows = sqlx::query(
            "SELECT * FROM ( \
                 SELECT taken_at, user_count, admin_count, account_count, open_session_count, \
                 script_count, public_script_count, changelog_entry_count, total_size \
                 FROM stats_samples \
                 WHERE ($1::BIGINT IS NULL OR taken_at >= $1) AND ($2::BIGINT IS NULL OR taken_at < $2) \
                 ORDER BY taken_at DESC LIMIT $3 \
             ) recent ORDER BY taken_at",
        )
        .bind(since.map(to_unix_secs))
        .bind(until.map(to_unix_secs))
        .bind(i64::from(limit))
        .fetch_all(&mut *conn)
        .await
        .map_err(|err| storage_err("failed to list stats samples", err))?;

        rows.into_iter().map(row_to_sample).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::postgres::TestDatabase;

    async fn storage() -> (PostgresStatsStorage, TestDatabase) {
        let pool = TestDatabase::create().await.unwrap();
        (PostgresStatsStorage::new(pool.clone()), pool)
    }

    fn sample(secs: u64, user_count: u64) -> StatsSample {
        StatsSample {
            at: UNIX_EPOCH + Duration::from_secs(secs),
            stats: Stats {
                user_count,
                admin_count: 1,
                account_count: 2,
                open_session_count: 3,
                script_count: 4,
                public_script_count: 5,
                changelog_entry_count: 6,
                total_size: 7,
            },
        }
    }

    #[tokio::test]
    async fn keeps_the_first_sample_of_a_day() {
        let (storage, _pool) = storage().await;
        let first = sample(1_000, 1);

        assert!(storage.insert_if_absent(1, &first).await.unwrap());
        assert!(
            !storage
                .insert_if_absent(1, &sample(2_000, 2))
                .await
                .unwrap()
        );

        assert_eq!(storage.list(None, None, 10).await.unwrap(), vec![first]);
    }

    #[tokio::test]
    async fn tells_whether_a_day_has_a_sample() {
        let (storage, _pool) = storage().await;
        storage
            .insert_if_absent(1, &sample(1_000, 1))
            .await
            .unwrap();

        assert!(storage.exists(1).await.unwrap());
        assert!(!storage.exists(2).await.unwrap());
    }

    #[tokio::test]
    async fn lists_the_most_recent_samples_within_bounds_oldest_first() {
        let (storage, _pool) = storage().await;
        for day in 1..=5 {
            storage
                .insert_if_absent(day, &sample(day * 100, day))
                .await
                .unwrap();
        }

        let bounded = storage
            .list(
                Some(UNIX_EPOCH + Duration::from_secs(200)),
                Some(UNIX_EPOCH + Duration::from_secs(500)),
                10,
            )
            .await
            .unwrap();
        let limited = storage.list(None, None, 2).await.unwrap();

        assert_eq!(
            bounded,
            vec![sample(200, 2), sample(300, 3), sample(400, 4)]
        );
        assert_eq!(limited, vec![sample(400, 4), sample(500, 5)]);
    }
}
