use std::time::UNIX_EPOCH;

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use sqlx::PgPool;
use uuid::Uuid;

use crate::tools::transactor::{self, Connection};

use super::{Report, ReportsError, Result};

fn storage_err(context: &str, err: impl std::fmt::Display) -> ReportsError {
    ReportsError::Storage(format!("{context}: {err}"))
}

/// Low-level persistence operations for reports, independent of any
/// business logic (validation, id generation, ...).
#[cfg_attr(test, automock)]
#[async_trait]
pub trait ReportsStorage: Send + Sync {
    /// Persists a fully-formed report, unless one of the same run
    /// (`run_id`) is stored already. Returns the id of the report stored
    /// for its run: `report`'s own, or the one stored first.
    async fn insert(&self, report: &Report) -> Result<Uuid>;
}

/// A [`ReportsStorage`] backed by a Postgres database.
pub struct PostgresReportsStorage {
    pool: PgPool,
}

impl PostgresReportsStorage {
    /// `pool` is expected to already have the `reports` table migrated onto
    /// it (see [`crate::tools::postgres::connect`]), and to be shared with
    /// the other storages persisting to the same Postgres database.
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
impl ReportsStorage for PostgresReportsStorage {
    async fn insert(&self, report: &Report) -> Result<Uuid> {
        let created_at = report
            .created_at
            .duration_since(UNIX_EPOCH)
            .map_err(|err| storage_err("invalid report creation time", err))?
            .as_secs() as i64;
        let script_version = i64::try_from(report.script_version)
            .map_err(|err| storage_err("invalid report script version", err))?;
        let duration_ms = i64::try_from(report.duration.as_millis())
            .map_err(|err| storage_err("invalid report duration", err))?;

        let mut conn = self.connection().await?;
        sqlx::query_scalar(
            "WITH inserted AS ( \
                 INSERT INTO reports (id, report, user_note, device_type, client_id, script_id, \
                 script_version, duration_ms, created_at, run_id) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
                 ON CONFLICT (run_id) DO NOTHING \
                 RETURNING id \
             ) \
             SELECT id FROM inserted \
             UNION ALL SELECT id FROM reports WHERE run_id = $10 \
             LIMIT 1",
        )
        .bind(report.id)
        .bind(&report.report)
        .bind(&report.user_note)
        .bind(report.device_type.as_str())
        .bind(&report.client_id)
        .bind(report.script_id)
        .bind(script_version)
        .bind(duration_ms)
        .bind(created_at)
        .bind(report.run_id)
        .fetch_one(&mut *conn)
        .await
        .map_err(|err| storage_err(&format!("failed to insert report {}", report.id), err))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use sqlx::Row;
    use uuid::Uuid;

    use super::*;
    use crate::domains::reports::{DeviceType, FakeReport};
    use crate::tools::postgres::TestDatabase;

    async fn storage() -> (PostgresReportsStorage, TestDatabase) {
        let pool = TestDatabase::create().await.unwrap();
        (PostgresReportsStorage::new(pool.clone()), pool)
    }

    #[tokio::test]
    async fn inserts_every_field_of_a_report() {
        let (storage, pool) = storage().await;
        let report = FakeReport::new()
            .with_report(r#"{"b": 1,  "a": [true]}"#)
            .with_user_note(Some("Stuck on step 2"))
            .with_device_type(DeviceType::Ios)
            .with_client_id("fyde-ios")
            .with_script_version(4)
            .with_duration(Duration::from_millis(9_876))
            .with_created_at(UNIX_EPOCH + Duration::from_secs(1_700_000_000))
            .build();

        storage.insert(&report).await.unwrap();

        let row = sqlx::query(
            "SELECT report, user_note, device_type, client_id, script_id, script_version, \
             duration_ms, created_at FROM reports WHERE id = $1",
        )
        .bind(report.id())
        .fetch_one(pool.pool())
        .await
        .unwrap();
        assert_eq!(
            row.get::<String, _>("report"),
            r#"{"b": 1,  "a": [true]}"#,
            "stored as sent"
        );
        assert_eq!(
            row.get::<Option<String>, _>("user_note").as_deref(),
            Some("Stuck on step 2")
        );
        assert_eq!(row.get::<String, _>("device_type"), "ios");
        assert_eq!(row.get::<String, _>("client_id"), "fyde-ios");
        assert_eq!(row.get::<Uuid, _>("script_id"), report.script_id);
        assert_eq!(row.get::<i64, _>("script_version"), 4);
        assert_eq!(row.get::<i64, _>("duration_ms"), 9_876);
        assert_eq!(row.get::<i64, _>("created_at"), 1_700_000_000);
    }

    #[tokio::test]
    async fn inserting_a_report_returns_its_own_id() {
        let (storage, _pool) = storage().await;
        let report = FakeReport::new().build();

        assert_eq!(storage.insert(&report).await.unwrap(), report.id());
    }

    #[tokio::test]
    async fn a_second_report_of_the_same_run_is_not_stored() {
        let (storage, pool) = storage().await;
        let run_id = Uuid::new_v4();
        let first = FakeReport::new().with_run_id(run_id).build();
        let again = FakeReport::new().with_run_id(run_id).build();
        let other = FakeReport::new().build();

        storage.insert(&first).await.unwrap();
        let stored = storage.insert(&again).await.unwrap();
        storage.insert(&other).await.unwrap();

        assert_eq!(stored, first.id());
        let ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM reports WHERE run_id = $1")
            .bind(run_id)
            .fetch_all(pool.pool())
            .await
            .unwrap();
        assert_eq!(ids, [first.id()]);
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM reports")
            .fetch_one(pool.pool())
            .await
            .unwrap();
        assert_eq!(count, 2);
    }

    #[tokio::test]
    async fn inserts_a_report_without_a_user_note() {
        let (storage, pool) = storage().await;
        let report = FakeReport::new().with_user_note(None).build();

        storage.insert(&report).await.unwrap();

        let user_note: Option<String> =
            sqlx::query_scalar("SELECT user_note FROM reports WHERE id = $1")
                .bind(report.id())
                .fetch_one(pool.pool())
                .await
                .unwrap();
        assert_eq!(user_note, None);
    }

    #[tokio::test]
    async fn stores_every_device_type() {
        let (storage, _pool) = storage().await;

        for device_type in [
            DeviceType::Android,
            DeviceType::Ios,
            DeviceType::Desktop,
            DeviceType::Web,
        ] {
            let report = FakeReport::new().with_device_type(device_type).build();
            storage.insert(&report).await.unwrap();
        }
    }
}
