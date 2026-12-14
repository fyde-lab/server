use std::sync::Arc;

use tonic::{Request, Response, Status};

use super::{GetUsage, UsageError, UsageService};
use crate::tools::auth;

pub mod proto {
    tonic::include_proto!("usage.v1");
}

use proto::{
    GetUsageRequest, GetUsageResponse, Limits, Usage,
    usage_service_server::{UsageService as UsageServiceTrait, UsageServiceServer},
};

/// Builds the gRPC server for the usage API. `service` is the sole
/// dependency: authentication is handled once for every RPC by the
/// `tools::auth::AuthLayer` middleware wired into the transport server in
/// `lib.rs`, not here.
pub fn server(service: Arc<dyn UsageService>) -> UsageServiceServer<impl UsageServiceTrait> {
    UsageServiceServer::new(GrpcService { service })
}

struct GrpcService {
    service: Arc<dyn UsageService>,
}

/// Converts `err` into the `tonic::Status` sent back to the caller, logging
/// its detail first, since it never reaches the caller.
fn to_status(err: UsageError, action: &str) -> Status {
    match err {
        UsageError::Storage(message) => {
            tracing::error!(error = %message, "failed to {action}");
            Status::internal(format!("failed to {action}"))
        }
    }
}

/// Saturates instead of wrapping: a count above `u32::MAX` can't happen
/// under any `u32` limit, and the proto's `uint32` only has to hold one.
fn saturating_u32(value: u64) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

#[tonic::async_trait]
impl UsageServiceTrait for GrpcService {
    async fn get_usage(
        &self,
        request: Request<GetUsageRequest>,
    ) -> Result<Response<GetUsageResponse>, Status> {
        let user_id = auth::session(&request)?.user_id();

        let usage = self
            .service
            .get(GetUsage { user_id })
            .await
            .map_err(|err| to_status(err, "get usage"))?;

        Ok(Response::new(GetUsageResponse {
            limits: Some(Limits {
                max_scripts: usage.limits.max_scripts,
                max_sessions: usage.limits.max_sessions,
                max_size: usage.limits.max_size,
            }),
            usage: Some(Usage {
                enabled_scripts: saturating_u32(usage.enabled_scripts),
                open_sessions: saturating_u32(usage.open_sessions),
                total_size: usage.total_size,
            }),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::proto::usage_service_client::UsageServiceClient;
    use super::*;
    use crate::tools::postgres::TestDatabase;
    use tonic::transport::Channel;
    use uuid::Uuid;

    async fn start_server() -> (String, TestDatabase) {
        let database = TestDatabase::create().await.unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let pool = database.pool().clone();
        // Admins are inserted directly: none is made by registering.
        tokio::spawn(async move {
            crate::serve(
                listener,
                pool,
                crate::unreachable_store(),
                crate::domains::users::AdminBootstrap::Nobody,
            )
            .await
            .unwrap()
        });
        (url, database)
    }

    async fn client(url: &str) -> UsageServiceClient<Channel> {
        UsageServiceClient::connect(url.to_string()).await.unwrap()
    }

    fn authorized<T>(message: T, token: &str) -> Request<T> {
        let mut request = Request::new(message);
        request
            .metadata_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
        request
    }

    #[tokio::test]
    async fn reports_the_callers_own_limits_and_usage() {
        let (url, database) = start_server().await;
        let user_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO users (id, username, opaque_record, created_at, role, total_size, language, \
             max_scripts, max_sessions, max_size) \
             VALUES ($1, 'alice', $2, 1700000000, 'user', 42, 'en', 20, 3, 1000)",
        )
        .bind(user_id)
        .bind(vec![1u8, 2, 3])
        .execute(database.pool())
        .await
        .unwrap();
        // Another user's figures are none of alice's.
        let bob_id = Uuid::now_v7();
        crate::testing::insert_fixture_user(database.pool(), bob_id).await;
        crate::testing::insert_fixture_session(database.pool(), Uuid::now_v7(), bob_id).await;
        sqlx::query("UPDATE users SET total_size = 7 WHERE id = $1")
            .bind(bob_id)
            .execute(database.pool())
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO sessions (id, user_id, name, token_digest, created_at) VALUES ($1, $2, 'laptop', $3, 1700000000)",
        )
        .bind(Uuid::now_v7())
        .bind(user_id)
        .bind(crate::domains::sessions::token_digest("token"))
        .execute(database.pool())
        .await
        .unwrap();

        let response = client(&url)
            .await
            .get_usage(authorized(GetUsageRequest {}, "token"))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(
            response,
            GetUsageResponse {
                limits: Some(Limits {
                    max_scripts: 20,
                    max_sessions: 3,
                    max_size: 1000,
                }),
                usage: Some(Usage {
                    enabled_scripts: 0,
                    open_sessions: 1,
                    total_size: 42,
                }),
            }
        );
    }

    #[tokio::test]
    async fn a_call_without_a_session_is_unauthenticated() {
        let (url, _database) = start_server().await;

        let err = client(&url)
            .await
            .get_usage(Request::new(GetUsageRequest {}))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }
}
