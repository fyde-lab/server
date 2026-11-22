use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use validator::{Validate, ValidationErrors};

use crate::tools::{clock::ClockProvider, uuid::UuidProvider};

use super::storage_postgres::ReportsStorage;
use uuid::Uuid;

use super::{
    FetchReport, ListReports, Report, ReportsError, ReportsPage, ReportsService, Result,
    StoredReport, UploadReport,
};

fn invalid_input(errors: ValidationErrors) -> ReportsError {
    ReportsError::InvalidInput(errors.to_string())
}

/// How many reports one session may upload per [`UPLOAD_WINDOW`]. Reports
/// are up to 1 MiB each and count against no quota (they're linked to no
/// user or account), so without a bound a single session could fill the
/// database. A client uploads one per script run: far below this.
const MAX_UPLOADS_PER_WINDOW: u32 = 60;

/// The window [`MAX_UPLOADS_PER_WINDOW`] applies to, starting at a
/// session's first upload in it.
const UPLOAD_WINDOW: Duration = Duration::from_secs(60 * 60);

/// The most sessions whose uploads are counted at once (in memory, keyed by
/// session id, never persisted). At the bound, expired windows are dropped
/// first, then the oldest.
const MAX_TRACKED_UPLOADERS: usize = 10_000;

/// A session's uploads in its current window.
struct Uploads {
    window_started_at: Instant,
    count: u32,
}

/// The default [`ReportsService`] implementation: validates a report and
/// assigns its id and upload time, delegating persistence to an injected
/// [`ReportsStorage`], and bounds how often a session uploads.
pub struct DefaultReportsService {
    storage: Arc<dyn ReportsStorage>,
    uuid_provider: Arc<dyn UuidProvider>,
    clock_provider: Arc<dyn ClockProvider>,
    uploads: Mutex<HashMap<Uuid, Uploads>>,
    /// [`MAX_UPLOADS_PER_WINDOW`] and [`UPLOAD_WINDOW`], overridable by
    /// tests.
    max_uploads_per_window: u32,
    upload_window: Duration,
}

impl DefaultReportsService {
    pub fn new(
        storage: Arc<dyn ReportsStorage>,
        uuid_provider: Arc<dyn UuidProvider>,
        clock_provider: Arc<dyn ClockProvider>,
    ) -> Self {
        Self {
            storage,
            uuid_provider,
            clock_provider,
            uploads: Mutex::new(HashMap::new()),
            max_uploads_per_window: MAX_UPLOADS_PER_WINDOW,
            upload_window: UPLOAD_WINDOW,
        }
    }

    /// Overrides [`MAX_UPLOADS_PER_WINDOW`] and [`UPLOAD_WINDOW`].
    #[cfg(test)]
    fn with_upload_limits(mut self, max: u32, window: Duration) -> Self {
        self.max_uploads_per_window = max;
        self.upload_window = window;
        self
    }

    /// Counts one upload for `session_id`, failing with
    /// [`ReportsError::TooManyUploads`] (counting nothing) if its current
    /// window is already full.
    fn take_upload_slot(&self, session_id: Uuid) -> Result<()> {
        let window = self.upload_window;
        let mut uploads = self
            .uploads
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !uploads.contains_key(&session_id) && uploads.len() >= MAX_TRACKED_UPLOADERS {
            uploads.retain(|_, uploads| uploads.window_started_at.elapsed() < window);
            while uploads.len() >= MAX_TRACKED_UPLOADERS {
                let oldest = uploads
                    .iter()
                    .min_by_key(|(_, uploads)| uploads.window_started_at)
                    .map(|(id, _)| *id);
                let Some(oldest) = oldest else { break };
                uploads.remove(&oldest);
            }
        }

        let now = Instant::now();
        let current = uploads.entry(session_id).or_insert(Uploads {
            window_started_at: now,
            count: 0,
        });
        if current.window_started_at.elapsed() >= window {
            *current = Uploads {
                window_started_at: now,
                count: 0,
            };
        }
        if current.count >= self.max_uploads_per_window {
            return Err(ReportsError::TooManyUploads);
        }
        current.count += 1;
        Ok(())
    }
}

#[async_trait]
impl ReportsService for DefaultReportsService {
    async fn upload(&self, input: UploadReport) -> Result<Uuid> {
        input.validate().map_err(invalid_input)?;
        let UploadReport {
            uploader_session_id,
            report,
            user_note,
            device_type,
            client_id,
            script_id,
            script_version,
            duration_ms,
            run_id,
        } = input;
        let device_type = device_type.ok_or_else(|| {
            ReportsError::InvalidInput("device_type: must be specified".to_string())
        })?;
        // Only once the input is valid: a rejected upload costs nothing.
        self.take_upload_slot(uploader_session_id)?;

        let report = Report {
            id: self.uuid_provider.generate(),
            run_id,
            report,
            user_note,
            device_type,
            client_id,
            script_id,
            script_version,
            duration: Duration::from_millis(duration_ms),
            created_at: self.clock_provider.now(),
        };
        self.storage.insert(&report).await
    }

    async fn list(&self, input: ListReports) -> Result<ReportsPage> {
        input.validate().map_err(invalid_input)?;
        self.storage.list(&input).await
    }

    async fn fetch(&self, input: FetchReport) -> Result<Option<StoredReport>> {
        input.validate().map_err(invalid_input)?;
        self.storage.fetch(input.report_id).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::reports::storage_postgres::MockReportsStorage;
    use crate::domains::reports::{DeviceType, FakeReport, FakeReportSummary};
    use crate::tools::clock::MockClockProvider;
    use crate::tools::uuid::MockUuidProvider;
    use uuid::Uuid;

    fn service(
        storage: MockReportsStorage,
        uuid_provider: MockUuidProvider,
        clock_provider: MockClockProvider,
    ) -> DefaultReportsService {
        DefaultReportsService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(clock_provider),
        )
    }

    fn valid_upload() -> UploadReport {
        UploadReport {
            uploader_session_id: Uuid::now_v7(),
            report: r#"{"ok":false}"#.to_string(),
            user_note: Some("It failed".to_string()),
            device_type: Some(DeviceType::Desktop),
            client_id: "fyde-desktop".to_string(),
            script_id: Uuid::now_v7(),
            script_version: 2,
            duration_ms: 1_500,
            run_id: Uuid::new_v4(),
        }
    }

    #[tokio::test]
    async fn uploads_a_report_with_a_new_id_and_the_current_time() {
        // Init
        let mut storage = MockReportsStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut clock_provider = MockClockProvider::new();

        // Variables
        let id = Uuid::now_v7();
        let now = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let input = valid_upload();
        let expected = FakeReport::new()
            .with_id(id)
            .with_run_id(input.run_id)
            .with_report(input.report.clone())
            .with_user_note(input.user_note.as_deref())
            .with_device_type(DeviceType::Desktop)
            .with_client_id(input.client_id.clone())
            .with_script_id(input.script_id)
            .with_script_version(input.script_version)
            .with_duration(Duration::from_millis(input.duration_ms))
            .with_created_at(now)
            .build();

        // Mocks
        uuid_provider.expect_generate().times(1).return_const(id);
        clock_provider.expect_now().times(1).return_const(now);
        let inserted = expected.clone();
        storage
            .expect_insert()
            .withf(move |report| *report == inserted)
            .times(1)
            .return_once(move |_| Ok(id));

        // Run
        let stored = service(storage, uuid_provider, clock_provider)
            .upload(input)
            .await
            .unwrap();

        // Asserts
        assert_eq!(stored, id);
    }

    /// A service storing every report, `max` uploads per session allowed
    /// per `window`.
    fn rate_limited_service(max: u32, window: Duration) -> DefaultReportsService {
        let mut storage = MockReportsStorage::new();
        storage.expect_insert().returning(|report| Ok(report.id));
        let mut uuid_provider = MockUuidProvider::new();
        uuid_provider.expect_generate().returning(Uuid::now_v7);
        let mut clock_provider = MockClockProvider::new();
        clock_provider
            .expect_now()
            .returning(std::time::SystemTime::now);

        service(storage, uuid_provider, clock_provider).with_upload_limits(max, window)
    }

    /// A valid upload from `session_id`.
    fn upload_from(session_id: Uuid) -> UploadReport {
        UploadReport {
            uploader_session_id: session_id,
            ..valid_upload()
        }
    }

    #[tokio::test]
    async fn refuses_a_sessions_uploads_past_the_limit_but_not_another_sessions() {
        let service = rate_limited_service(2, Duration::from_secs(60));
        let session_id = Uuid::now_v7();

        service.upload(upload_from(session_id)).await.unwrap();
        service.upload(upload_from(session_id)).await.unwrap();
        let err = service.upload(upload_from(session_id)).await.unwrap_err();

        assert!(matches!(err, ReportsError::TooManyUploads), "{err:?}");
        service.upload(upload_from(Uuid::now_v7())).await.unwrap();
    }

    #[tokio::test]
    async fn a_session_may_upload_again_once_its_window_is_over() {
        let window = Duration::from_millis(50);
        let service = rate_limited_service(1, window);
        let session_id = Uuid::now_v7();
        service.upload(upload_from(session_id)).await.unwrap();
        service.upload(upload_from(session_id)).await.unwrap_err();

        tokio::time::sleep(window * 2).await;

        service.upload(upload_from(session_id)).await.unwrap();
    }

    #[tokio::test]
    async fn an_invalid_upload_doesnt_count_toward_the_limit() {
        let service = rate_limited_service(1, Duration::from_secs(60));
        let session_id = Uuid::now_v7();

        service
            .upload(UploadReport {
                report: "not json".to_string(),
                ..upload_from(session_id)
            })
            .await
            .unwrap_err();

        service.upload(upload_from(session_id)).await.unwrap();
    }

    #[tokio::test]
    async fn answers_with_the_report_stored_first_for_the_same_run() {
        // Init
        let mut storage = MockReportsStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut clock_provider = MockClockProvider::new();

        // Variables
        let stored_first = Uuid::now_v7();
        let input = valid_upload();
        let run_id = input.run_id;

        // Mocks
        uuid_provider
            .expect_generate()
            .times(1)
            .return_const(Uuid::now_v7());
        clock_provider
            .expect_now()
            .times(1)
            .return_const(std::time::UNIX_EPOCH);
        storage
            .expect_insert()
            .withf(move |report| report.run_id == run_id)
            .times(1)
            .return_once(move |_| Ok(stored_first));

        // Run
        let stored = service(storage, uuid_provider, clock_provider)
            .upload(input)
            .await
            .unwrap();

        // Asserts
        assert_eq!(stored, stored_first);
    }

    #[tokio::test]
    async fn rejects_an_invalid_report_before_touching_storage() {
        // Run
        let err = service(
            MockReportsStorage::new(),
            MockUuidProvider::new(),
            MockClockProvider::new(),
        )
        .upload(UploadReport {
            report: "not json".to_string(),
            ..valid_upload()
        })
        .await
        .unwrap_err();

        // Asserts
        assert!(matches!(err, ReportsError::InvalidInput(_)), "{err:?}");
    }

    #[tokio::test]
    async fn rejects_a_missing_device_type() {
        // Run
        let err = service(
            MockReportsStorage::new(),
            MockUuidProvider::new(),
            MockClockProvider::new(),
        )
        .upload(UploadReport {
            device_type: None,
            ..valid_upload()
        })
        .await
        .unwrap_err();

        // Asserts
        assert!(
            matches!(&err, ReportsError::InvalidInput(message) if message.contains("device_type")),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn propagates_a_storage_failure() {
        // Init
        let mut storage = MockReportsStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut clock_provider = MockClockProvider::new();

        // Mocks
        uuid_provider.expect_generate().return_const(Uuid::now_v7());
        clock_provider
            .expect_now()
            .return_const(std::time::UNIX_EPOCH);
        storage
            .expect_insert()
            .times(1)
            .return_once(|_| Err(ReportsError::Storage("boom".to_string())));

        // Run
        let err = service(storage, uuid_provider, clock_provider)
            .upload(valid_upload())
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, ReportsError::Storage(_)), "{err:?}");
    }

    fn list_input() -> ListReports {
        ListReports {
            offset: 20,
            limit: 10,
            script_id: Some(Uuid::now_v7()),
            device_type: Some(DeviceType::Ios),
            outcome: Some("failed".to_string()),
        }
    }

    #[tokio::test]
    async fn lists_a_page_of_reports_from_storage() {
        // Init
        let mut storage = MockReportsStorage::new();

        // Variables
        let input = list_input();
        let page = ReportsPage {
            reports: vec![FakeReportSummary::new().build()],
            total: 21,
        };

        // Mocks
        let expected_input = input.clone();
        let returned = page.clone();
        storage
            .expect_list()
            .withf(move |listed| *listed == expected_input)
            .times(1)
            .return_once(move |_| Ok(returned));

        // Run
        let listed = service(storage, MockUuidProvider::new(), MockClockProvider::new())
            .list(input)
            .await
            .unwrap();

        // Asserts
        assert_eq!(listed, page);
    }

    #[tokio::test]
    async fn rejects_a_listing_out_of_bounds_before_touching_storage() {
        let inputs = [
            ListReports {
                limit: 0,
                ..list_input()
            },
            ListReports {
                limit: 101,
                ..list_input()
            },
            ListReports {
                offset: u64::MAX,
                ..list_input()
            },
            ListReports {
                outcome: Some(String::new()),
                ..list_input()
            },
            ListReports {
                outcome: Some("x".repeat(33)),
                ..list_input()
            },
        ];

        for input in inputs {
            // Run
            let err = service(
                MockReportsStorage::new(),
                MockUuidProvider::new(),
                MockClockProvider::new(),
            )
            .list(input.clone())
            .await
            .unwrap_err();

            // Asserts
            assert!(
                matches!(err, ReportsError::InvalidInput(_)),
                "{input:?}: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn fetches_a_report_from_storage() {
        // Init
        let mut storage = MockReportsStorage::new();

        // Variables
        let summary = FakeReportSummary::new().build();
        let report_id = summary.id;
        let stored = StoredReport {
            summary,
            report: r#"{"outcome":"succeeded"}"#.to_string(),
        };

        // Mocks
        let returned = stored.clone();
        storage
            .expect_fetch()
            .with(mockall::predicate::eq(report_id))
            .times(1)
            .return_once(move |_| Ok(Some(returned)));

        // Run
        let fetched = service(storage, MockUuidProvider::new(), MockClockProvider::new())
            .fetch(FetchReport { report_id })
            .await
            .unwrap();

        // Asserts
        assert_eq!(fetched, Some(stored));
    }
}
