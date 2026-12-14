use std::sync::Arc;

use tonic::{Request, Response, Status};
use uuid::Uuid;

use super::{FetchIcon, Icon, IconsError, IconsService};
use crate::tools::auth;

pub mod proto {
    tonic::include_proto!("icons.v1");
}

use proto::{
    FetchIconRequest, FetchIconResponse,
    icons_service_server::{IconsService as IconsServiceTrait, IconsServiceServer},
};

/// Builds the gRPC server for the icons API, which only reads icons: they're
/// created in the store (`tools::store`). `service` is the sole
/// dependency: authentication is handled once for every RPC, in every
/// domain, by the `tools::auth::AuthLayer` middleware wired into the
/// transport server in `lib.rs` — not here.
pub fn server(service: Arc<dyn IconsService>) -> IconsServiceServer<impl IconsServiceTrait> {
    IconsServiceServer::new(GrpcService { service })
}

struct GrpcService {
    service: Arc<dyn IconsService>,
}

#[tonic::async_trait]
impl IconsServiceTrait for GrpcService {
    /// Fetches the icon matching `id`. Fails with NOT_FOUND if it doesn't
    /// exist.
    async fn fetch_icon(
        &self,
        request: Request<FetchIconRequest>,
    ) -> Result<Response<FetchIconResponse>, Status> {
        auth::session(&request)?;
        let icon_id = parse_uuid("id", &request.into_inner().id)?;

        let icon = self
            .service
            .fetch(FetchIcon { icon_id })
            .await
            .map_err(|err| match err {
                IconsError::NotFound => Status::not_found("icon not found"),
                err => {
                    tracing::error!(error = %err, %icon_id, "failed to fetch icon");
                    Status::internal("failed to fetch icon")
                }
            })?;

        Ok(Response::new(FetchIconResponse {
            icon: Some(icon.into()),
        }))
    }
}

fn parse_uuid(field: &str, value: &str) -> Result<Uuid, Status> {
    Uuid::parse_str(value)
        .map_err(|err| Status::invalid_argument(format!("invalid {field}: {err}")))
}

impl From<Icon> for proto::Icon {
    fn from(icon: Icon) -> Self {
        Self {
            id: icon.id().to_string(),
            content: icon.content().to_vec(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::icons::DefaultIconsService;
    use crate::domains::sessions::{FakeSession, Session};
    use crate::tools::store::MockStoreClient;

    fn grpc_service(icon_id: Uuid, content: Vec<u8>) -> GrpcService {
        let mut store = MockStoreClient::new();
        store
            .expect_fetch_icon()
            .returning(move |id| Ok((id == icon_id).then(|| content.clone())));
        GrpcService {
            service: Arc::new(DefaultIconsService::new(Arc::new(store))),
        }
    }

    fn fetch_request(session: &Session, id: &str) -> Request<FetchIconRequest> {
        let mut request = Request::new(FetchIconRequest { id: id.to_string() });
        request.extensions_mut().insert(session.clone());
        request
    }

    #[tokio::test]
    async fn fetches_an_icon_the_store_has() {
        let icon_id = Uuid::now_v7();
        let grpc = grpc_service(icon_id, vec![1, 2, 3]);
        let session = FakeSession::new().build();

        let fetched = grpc
            .fetch_icon(fetch_request(&session, &icon_id.to_string()))
            .await
            .unwrap()
            .into_inner()
            .icon
            .unwrap();

        assert_eq!(
            fetched,
            proto::Icon {
                id: icon_id.to_string(),
                content: vec![1, 2, 3],
            }
        );
    }

    #[tokio::test]
    async fn fetching_an_unknown_icon_returns_not_found() {
        let grpc = grpc_service(Uuid::now_v7(), vec![1]);
        let session = FakeSession::new().build();

        let status = grpc
            .fetch_icon(fetch_request(&session, &Uuid::now_v7().to_string()))
            .await
            .unwrap_err();

        assert_eq!(status.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn fetching_an_icon_with_a_malformed_id_is_rejected() {
        let grpc = grpc_service(Uuid::now_v7(), vec![1]);
        let session = FakeSession::new().build();

        let status = grpc
            .fetch_icon(fetch_request(&session, "not-a-uuid"))
            .await
            .unwrap_err();

        assert_eq!(status.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn fetching_an_icon_without_a_session_fails_with_unauthenticated() {
        let grpc = grpc_service(Uuid::now_v7(), vec![1]);

        let status = grpc
            .fetch_icon(Request::new(FetchIconRequest {
                id: Uuid::now_v7().to_string(),
            }))
            .await
            .unwrap_err();

        assert_eq!(status.code(), tonic::Code::Unauthenticated);
    }
}
