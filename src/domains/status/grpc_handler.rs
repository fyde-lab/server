use tonic_health::pb::health_server::{Health, HealthServer};
use tonic_health::server::{HealthReporter, HealthService};

/// Builds the gRPC server for the standard gRPC health checking protocol
/// (`grpc.health.v1.Health`, see
/// https://github.com/grpc/grpc/blob/master/doc/health-checking.md), which
/// `../sdk`'s `server_state::Service::is_server_reachable` calls to test
/// reachability, without needing an open session first — see
/// `tools::auth::UNAUTHENTICATED_PATHS`, which exempts it from
/// `AuthLayer`.
///
/// Reports the overall server status (the well-known empty service name)
/// as `Serving` unconditionally: this server has no per-domain health
/// state to aggregate yet, so nothing here ever calls
/// `HealthReporter::set_not_serving`. The one thing worth noting is that
/// `HealthReporter::new`, called here, defaults the overall status to
/// `Serving` already — nothing else needs to run for this to hold from
/// the moment the server starts accepting connections.
pub fn server() -> HealthServer<impl Health> {
    let reporter = HealthReporter::new();
    HealthServer::new(HealthService::from_health_reporter(reporter))
}

#[cfg(test)]
mod tests {
    use tonic::Request;
    use tonic_health::pb::HealthCheckRequest;
    use tonic_health::pb::health_check_response::ServingStatus;

    use super::*;

    #[tokio::test]
    async fn reports_the_overall_server_status_as_serving() {
        let service = HealthService::from_health_reporter(HealthReporter::new());

        let response = service
            .check(Request::new(HealthCheckRequest {
                service: String::new(),
            }))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(response.status, ServingStatus::Serving as i32);
    }
}
