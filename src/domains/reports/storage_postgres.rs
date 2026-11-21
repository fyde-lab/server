use std::time::{Duration, UNIX_EPOCH};

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Postgres, QueryBuilder, Row};
use uuid::Uuid;

use crate::tools::transactor::{self, Connection};

use super::{
    DeviceType, ListReports, Report, ReportSummary, ReportsError, ReportsPage, Result, StoredReport,
};

/// The columns of a [`ReportSummary`], read by [`summary_from_row`]. The
/// content's `outcome` and `error_code` are read as text only when they're
/// a JSON string and number, respectively.
const SUMMARY_COLUMNS: &str = "id, user_note, device_type, client_id, script_id, script_version, \
     duration_ms, created_at, octet_length(report) AS size, \
     CASE WHEN jsonb_typeof(report::jsonb -> 'outcome') = 'string' \
         THEN report::jsonb ->> 'outcome' END AS outcome, \
     CASE WHEN jsonb_typeof(report::jsonb -> 'error_code') = 'number' \
         THEN report::jsonb ->> 'error_code' END AS error_code";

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

    /// Lists a page of the reports matching `input`'s filters, most
    /// recently uploaded first (ties broken by id, newest first), with how
    /// many match in total.
    async fn list(&self, input: &ListReports) -> Result<ReportsPage>;

    /// Fetches `id` with its content, `None` if no report has it.
    async fn fetch(&self, id: Uuid) -> Result<Option<StoredReport>>;
}

/// Appends `input`'s filters to `query`, as a `WHERE` clause.
fn push_filters(query: &mut QueryBuilder<Postgres>, input: &ListReports) {
    query.push(" WHERE TRUE");
    if let Some(script_id) = input.script_id {
        query.push(" AND script_id = ").push_bind(script_id);
    }
    if let Some(device_type) = input.device_type {
        query
            .push(" AND device_type = ")
            .push_bind(device_type.as_str());
    }
    if let Some(outcome) = &input.outcome {
        query
            .push(" AND report::jsonb ->> 'outcome' = ")
            .push_bind(outcome.clone())
            .push(" AND jsonb_typeof(report::jsonb -> 'outcome') = 'string'");
    }
}

fn summary_from_row(row: &PgRow) -> Result<ReportSummary> {
    let column = |err: sqlx::Error| storage_err("failed to read a report row", err);
    let device_type: String = row.try_get("device_type").map_err(column)?;
    let script_version: i64 = row.try_get("script_version").map_err(column)?;
    let duration_ms: i64 = row.try_get("duration_ms").map_err(column)?;
    let created_at: i64 = row.try_get("created_at").map_err(column)?;
    let size: i32 = row.try_get("size").map_err(column)?;
    let error_code: Option<String> = row.try_get("error_code").map_err(column)?;

    Ok(ReportSummary {
        id: row.try_get("id").map_err(column)?,
        user_note: row.try_get("user_note").map_err(column)?,
        device_type: DeviceType::from_name(&device_type).ok_or_else(|| {
            ReportsError::Storage(format!("unknown stored device type {device_type:?}"))
        })?,
        client_id: row.try_get("client_id").map_err(column)?,
        script_id: row.try_get("script_id").map_err(column)?,
        script_version: u64::try_from(script_version)
            .map_err(|err| storage_err("invalid stored script version", err))?,
        duration: Duration::from_millis(
            u64::try_from(duration_ms)
                .map_err(|err| storage_err("invalid stored duration", err))?,
        ),
        created_at: UNIX_EPOCH
            + Duration::from_secs(
                u64::try_from(created_at)
                    .map_err(|err| storage_err("invalid stored creation time", err))?,
            ),
        size: u64::try_from(size).map_err(|err| storage_err("invalid report size", err))?,
        outcome: row.try_get("outcome").map_err(column)?,
        // A number that isn't a `u32` (negative, fractional, too large)
        // isn't an error code fyde-sdk writes.
        error_code: error_code.and_then(|code| code.parse().ok()),
    })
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

    async fn list(&self, input: &ListReports) -> Result<ReportsPage> {
        let offset =
            i64::try_from(input.offset).map_err(|err| storage_err("invalid offset", err))?;
        let mut conn = self.connection().await?;

        let mut count = QueryBuilder::new("SELECT COUNT(*) FROM reports");
        push_filters(&mut count, input);
        let total: i64 = count
            .build_query_scalar()
            .fetch_one(&mut *conn)
            .await
            .map_err(|err| storage_err("failed to count reports", err))?;

        let mut list = QueryBuilder::new(format!("SELECT {SUMMARY_COLUMNS} FROM reports"));
        push_filters(&mut list, input);
        list.push(" ORDER BY created_at DESC, id DESC LIMIT ")
            .push_bind(i64::from(input.limit))
            .push(" OFFSET ")
            .push_bind(offset);
        let rows = list
            .build()
            .fetch_all(&mut *conn)
            .await
            .map_err(|err| storage_err("failed to list reports", err))?;

        Ok(ReportsPage {
            reports: rows.iter().map(summary_from_row).collect::<Result<_>>()?,
            total: u64::try_from(total).map_err(|err| storage_err("invalid count", err))?,
        })
    }

    async fn fetch(&self, id: Uuid) -> Result<Option<StoredReport>> {
        let mut conn = self.connection().await?;
        let row = QueryBuilder::<Postgres>::new(format!(
            "SELECT {SUMMARY_COLUMNS}, report FROM reports WHERE id = "
        ))
        .push_bind(id)
        .build()
        .fetch_optional(&mut *conn)
        .await
        .map_err(|err| storage_err(&format!("failed to fetch report {id}"), err))?;

        row.map(|row| {
            Ok(StoredReport {
                summary: summary_from_row(&row)?,
                report: row
                    .try_get("report")
                    .map_err(|err| storage_err("failed to read a report row", err))?,
            })
        })
        .transpose()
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
        .bind(report.id)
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

        assert_eq!(storage.insert(&report).await.unwrap(), report.id);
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

        assert_eq!(stored, first.id);
        let ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM reports WHERE run_id = $1")
            .bind(run_id)
            .fetch_all(pool.pool())
            .await
            .unwrap();
        assert_eq!(ids, [first.id]);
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
                .bind(report.id)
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

    fn at(secs: u64) -> std::time::SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn list_all(limit: u32) -> ListReports {
        ListReports {
            offset: 0,
            limit,
            script_id: None,
            device_type: None,
            outcome: None,
        }
    }

    #[tokio::test]
    async fn lists_reports_newest_first_without_their_content() {
        let (storage, _pool) = storage().await;
        let content = r#"{"outcome":"failed","error_code":5002,"entries":[]}"#;
        let older = FakeReport::new().with_created_at(at(1_700_000_000)).build();
        let newer = FakeReport::new()
            .with_report(content)
            .with_user_note(Some("It hung"))
            .with_device_type(DeviceType::Android)
            .with_client_id("fyde-android")
            .with_script_version(3)
            .with_duration(Duration::from_millis(1_234))
            .with_created_at(at(1_700_000_100))
            .build();
        storage.insert(&older).await.unwrap();
        storage.insert(&newer).await.unwrap();

        let page = storage.list(&list_all(10)).await.unwrap();

        assert_eq!(page.total, 2);
        let ids: Vec<Uuid> = page.reports.iter().map(|report| report.id).collect();
        assert_eq!(ids, [newer.id, older.id]);
        assert_eq!(
            page.reports[0],
            ReportSummary {
                id: newer.id,
                user_note: Some("It hung".to_string()),
                device_type: DeviceType::Android,
                client_id: "fyde-android".to_string(),
                script_id: newer.script_id,
                script_version: 3,
                duration: Duration::from_millis(1_234),
                created_at: at(1_700_000_100),
                size: content.len() as u64,
                outcome: Some("failed".to_string()),
                error_code: Some(5002),
            }
        );
    }

    #[tokio::test]
    async fn reads_no_outcome_or_error_code_of_another_type() {
        let (storage, _pool) = storage().await;
        for content in [
            r#"{}"#,
            r#"{"outcome":1,"error_code":"5002"}"#,
            r#"{"outcome":null,"error_code":-1}"#,
            r#"{"error_code":1.5}"#,
            r#"{"error_code":99999999999}"#,
        ] {
            storage
                .insert(&FakeReport::new().with_report(content).build())
                .await
                .unwrap();
        }

        let page = storage.list(&list_all(10)).await.unwrap();

        assert_eq!(page.reports.len(), 5);
        for report in page.reports {
            assert_eq!((report.outcome, report.error_code), (None, None));
        }
    }

    #[tokio::test]
    async fn pages_through_reports() {
        let (storage, _pool) = storage().await;
        let reports: Vec<_> = (0..5)
            .map(|i| {
                FakeReport::new()
                    .with_created_at(at(1_700_000_000 + i))
                    .build()
            })
            .collect();
        for report in &reports {
            storage.insert(report).await.unwrap();
        }

        let page = storage
            .list(&ListReports {
                offset: 1,
                limit: 2,
                ..list_all(2)
            })
            .await
            .unwrap();

        assert_eq!(page.total, 5);
        let ids: Vec<Uuid> = page.reports.iter().map(|report| report.id).collect();
        assert_eq!(ids, [reports[3].id, reports[2].id]);
    }

    #[tokio::test]
    async fn filters_reports_by_script_device_type_and_outcome() {
        let (storage, _pool) = storage().await;
        let script_id = Uuid::now_v7();
        let matching = FakeReport::new()
            .with_script_id(script_id)
            .with_device_type(DeviceType::Ios)
            .with_report(r#"{"outcome":"failed"}"#)
            .build();
        let other_outcome = FakeReport::new()
            .with_script_id(script_id)
            .with_device_type(DeviceType::Ios)
            .with_report(r#"{"outcome":"succeeded"}"#)
            .build();
        let other_device = FakeReport::new()
            .with_script_id(script_id)
            .with_device_type(DeviceType::Desktop)
            .with_report(r#"{"outcome":"failed"}"#)
            .build();
        let other_script = FakeReport::new()
            .with_device_type(DeviceType::Ios)
            .with_report(r#"{"outcome":"failed"}"#)
            .build();
        for report in [&matching, &other_outcome, &other_device, &other_script] {
            storage.insert(report).await.unwrap();
        }

        let page = storage
            .list(&ListReports {
                script_id: Some(script_id),
                device_type: Some(DeviceType::Ios),
                outcome: Some("failed".to_string()),
                ..list_all(10)
            })
            .await
            .unwrap();

        assert_eq!(page.total, 1);
        let ids: Vec<Uuid> = page.reports.iter().map(|report| report.id).collect();
        assert_eq!(ids, [matching.id]);
    }

    #[tokio::test]
    async fn fetches_a_report_with_its_content() {
        let (storage, _pool) = storage().await;
        let content = r#"{"outcome":"stopped",  "entries":[]}"#;
        let report = FakeReport::new()
            .with_report(content)
            .with_created_at(at(1_700_000_000))
            .build();
        storage.insert(&report).await.unwrap();

        let stored = storage.fetch(report.id).await.unwrap().unwrap();

        assert_eq!(stored.report, content, "as sent");
        assert_eq!(stored.summary.id, report.id);
        assert_eq!(stored.summary.outcome.as_deref(), Some("stopped"));
        assert_eq!(stored.summary.created_at, at(1_700_000_000));
        assert_eq!(storage.fetch(Uuid::now_v7()).await.unwrap(), None);
    }
}
