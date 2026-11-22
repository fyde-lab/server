use std::sync::Arc;

use tonic::{Request, Response, Status};
use uuid::Uuid;

use super::{DeviceType, ReportsError, ReportsService, UploadReport};
use crate::tools::auth;

pub mod proto {
    tonic::include_proto!("reports.v1");
}

use proto::{
    DeviceType as ProtoDeviceType, UploadReportRequest, UploadReportResponse,
    reports_service_server::{ReportsService as ReportsServiceTrait, ReportsServiceServer},
};

/// Builds the gRPC server for the reports API. `service` is the sole
/// dependency: authentication is handled once for every RPC, in every
/// domain, by the `tools::auth::AuthLayer` middleware wired into the
/// transport server in `lib.rs` — not here.
pub fn server(service: Arc<dyn ReportsService>) -> ReportsServiceServer<impl ReportsServiceTrait> {
    ReportsServiceServer::new(GrpcService { service })
}

struct GrpcService {
    service: Arc<dyn ReportsService>,
}

#[tonic::async_trait]
impl ReportsServiceTrait for GrpcService {
    /// Stores a report. The caller must be signed in, but nothing from its
    /// session is passed on: a report isn't linked to a user.
    async fn upload_report(
        &self,
        request: Request<UploadReportRequest>,
    ) -> Result<Response<UploadReportResponse>, Status> {
        let uploader_session_id = auth::session(&request)?.id();
        let request = request.into_inner();
        let script_id = parse_uuid("script_id", &request.script_id)?;
        let run_id = parse_uuid("run_id", &request.run_id)?;

        let id = self
            .service
            .upload(UploadReport {
                uploader_session_id,
                report: request.report,
                user_note: request.user_note,
                device_type: device_type_into_domain(request.device_type),
                client_id: request.client_id,
                script_id,
                script_version: request.script_version,
                duration_ms: request.duration_ms,
                run_id,
            })
            .await
            .map_err(|err| match err {
                ReportsError::InvalidInput(message) => Status::invalid_argument(message),
                ReportsError::TooManyUploads => Status::resource_exhausted(
                    "too many reports uploaded from this session, retry later",
                ),
                err => {
                    tracing::error!(error = %err, "failed to upload report");
                    Status::internal("failed to upload report")
                }
            })?;

        Ok(Response::new(UploadReportResponse { id: id.to_string() }))
    }
}

fn parse_uuid(field: &str, value: &str) -> Result<Uuid, Status> {
    Uuid::parse_str(value)
        .map_err(|err| Status::invalid_argument(format!("invalid {field}: {err}")))
}

/// Maps a proto device type to the domain's, `None` for
/// `DEVICE_TYPE_UNSPECIFIED` or a value this server doesn't know — left to
/// the service to reject.
fn device_type_into_domain(device_type: i32) -> Option<DeviceType> {
    match ProtoDeviceType::try_from(device_type).ok()? {
        ProtoDeviceType::Unspecified => None,
        ProtoDeviceType::Android => Some(DeviceType::Android),
        ProtoDeviceType::Ios => Some(DeviceType::Ios),
        ProtoDeviceType::Desktop => Some(DeviceType::Desktop),
        ProtoDeviceType::Web => Some(DeviceType::Web),
    }
}

#[cfg(test)]
mod tests {
    use sqlx::Row;

    use super::*;
    use crate::domains::reports::{DefaultReportsService, PostgresReportsStorage};
    use crate::domains::sessions::{FakeSession, Session};
    use crate::tools::clock::DefaultClockProvider;
    use crate::tools::postgres::TestDatabase;
    use crate::tools::uuid::DefaultUuidProvider;

    async fn grpc_service() -> (GrpcService, TestDatabase) {
        let pool = TestDatabase::create().await.unwrap();
        let service: Arc<dyn ReportsService> = Arc::new(DefaultReportsService::new(
            Arc::new(PostgresReportsStorage::new(pool.clone())),
            Arc::new(DefaultUuidProvider),
            Arc::new(DefaultClockProvider),
        ));

        (GrpcService { service }, pool)
    }

    fn upload_request() -> UploadReportRequest {
        UploadReportRequest {
            report: r#"{"steps":["login","download"]}"#.to_string(),
            user_note: Some("Download never finished".to_string()),
            device_type: ProtoDeviceType::Android as i32,
            client_id: "fyde-android".to_string(),
            script_id: Uuid::now_v7().to_string(),
            script_version: 5,
            duration_ms: 42_000,
            run_id: Uuid::new_v4().to_string(),
        }
    }

    fn with_session(
        session: &Session,
        request: UploadReportRequest,
    ) -> Request<UploadReportRequest> {
        let mut request = Request::new(request);
        request.extensions_mut().insert(session.clone());
        request
    }

    #[tokio::test]
    async fn stores_an_uploaded_report() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        let request = upload_request();

        let id = grpc
            .upload_report(with_session(&session, request.clone()))
            .await
            .unwrap()
            .into_inner()
            .id;

        let row = sqlx::query(
            "SELECT report, user_note, device_type, client_id, script_id, script_version, \
             duration_ms FROM reports WHERE id = $1",
        )
        .bind(Uuid::parse_str(&id).unwrap())
        .fetch_one(pool.pool())
        .await
        .unwrap();
        assert_eq!(row.get::<String, _>("report"), request.report);
        assert_eq!(row.get::<Option<String>, _>("user_note"), request.user_note);
        assert_eq!(row.get::<String, _>("device_type"), "android");
        assert_eq!(row.get::<String, _>("client_id"), request.client_id);
        assert_eq!(
            row.get::<Uuid, _>("script_id").to_string(),
            request.script_id
        );
        assert_eq!(row.get::<i64, _>("script_version"), 5);
        assert_eq!(row.get::<i64, _>("duration_ms"), 42_000);
    }

    #[tokio::test]
    async fn uploading_a_runs_report_again_stores_it_once() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();
        let request = upload_request();

        let first = grpc
            .upload_report(with_session(&session, request.clone()))
            .await
            .unwrap()
            .into_inner()
            .id;
        let again = grpc
            .upload_report(with_session(&session, request))
            .await
            .unwrap()
            .into_inner()
            .id;

        assert_eq!(again, first);
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM reports")
            .fetch_one(pool.pool())
            .await
            .unwrap();
        assert_eq!(count, 1);
    }

    #[tokio::test]
    async fn a_stored_report_is_not_linked_to_its_uploader() {
        let (grpc, pool) = grpc_service().await;
        let session = FakeSession::new().build();

        grpc.upload_report(with_session(&session, upload_request()))
            .await
            .unwrap();

        let columns: Vec<String> = sqlx::query_scalar(
            "SELECT column_name::TEXT FROM information_schema.columns WHERE table_name = 'reports'",
        )
        .fetch_all(pool.pool())
        .await
        .unwrap();
        let row: String = sqlx::query_scalar("SELECT row_to_json(reports)::TEXT FROM reports")
            .fetch_one(pool.pool())
            .await
            .unwrap();
        for column in &columns {
            assert!(
                !column.contains("user") || column == "user_note",
                "unexpected column {column}"
            );
        }
        for identifier in [session.user_id().to_string(), session.id().to_string()] {
            assert!(!row.contains(&identifier), "{row} contains {identifier}");
        }
    }

    #[tokio::test]
    async fn an_invalid_report_fails_with_invalid_argument() {
        let (grpc, _pool) = grpc_service().await;
        let session = FakeSession::new().build();

        for request in [
            UploadReportRequest {
                report: "[]".to_string(),
                ..upload_request()
            },
            UploadReportRequest {
                device_type: ProtoDeviceType::Unspecified as i32,
                ..upload_request()
            },
            UploadReportRequest {
                device_type: 999,
                ..upload_request()
            },
            UploadReportRequest {
                script_id: "not-a-uuid".to_string(),
                ..upload_request()
            },
            UploadReportRequest {
                run_id: String::new(),
                ..upload_request()
            },
        ] {
            let status = grpc
                .upload_report(with_session(&session, request.clone()))
                .await
                .unwrap_err();

            assert_eq!(status.code(), tonic::Code::InvalidArgument, "{request:?}");
        }
    }

    #[tokio::test]
    async fn uploading_a_report_without_a_session_fails_with_unauthenticated() {
        let (grpc, _pool) = grpc_service().await;

        let status = grpc
            .upload_report(Request::new(upload_request()))
            .await
            .unwrap_err();

        assert_eq!(status.code(), tonic::Code::Unauthenticated);
    }
}
