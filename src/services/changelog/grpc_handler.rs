use std::{pin::Pin, sync::Arc};

use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status};

use super::{ChangelogEntry, ChangelogError, Service};

pub mod proto {
    tonic::include_proto!("changelog");
}

use proto::{
    ChangelogEvent, ConsumeSinceRequest, RecordEventRequest, RecordEventResponse,
    changelog_server::{Changelog, ChangelogServer},
};

/// Builds the gRPC server for the changelog API. `service` is the sole
/// dependency: authentication is handled once for every RPC, in every
/// domain, by the `tools::auth::AuthLayer` middleware wired into the
/// transport server in `main.rs` — not here.
pub fn server(service: Arc<dyn Service>) -> ChangelogServer<impl Changelog> {
    ChangelogServer::new(GrpcService { service })
}

struct GrpcService {
    service: Arc<dyn Service>,
}

#[tonic::async_trait]
impl Changelog for GrpcService {
    type ConsumeSinceStream = Pin<Box<dyn Stream<Item = Result<ChangelogEvent, Status>> + Send>>;

    /// Submits a new, already-encrypted event, returning its assigned
    /// offset. The server never reads `encrypted_content`.
    async fn record_event(
        &self,
        request: Request<RecordEventRequest>,
    ) -> Result<Response<RecordEventResponse>, Status> {
        let encrypted_content = request.into_inner().encrypted_content;

        match self.service.record(encrypted_content).await {
            Ok(entry) => Ok(Response::new(RecordEventResponse {
                offset: entry.offset,
            })),
            Err(err) => {
                tracing::error!("failed to record changelog event: {err}");
                Err(Status::internal("failed to record changelog event"))
            }
        }
    }

    /// Streams every entry from the requested offset onward. See
    /// [`Service::consume_since`] for the replay/live-tail semantics.
    async fn consume_since(
        &self,
        request: Request<ConsumeSinceRequest>,
    ) -> Result<Response<Self::ConsumeSinceStream>, Status> {
        let offset = request.into_inner().offset;

        let stream = self.service.consume_since(offset).await.map_err(|err| {
            if let ChangelogError::NegativeOffset = err {
                Status::invalid_argument(err.to_string())
            } else {
                tracing::error!("failed to consume changelog since {offset}: {err}");
                Status::internal("failed to consume changelog")
            }
        })?;

        let events = stream.map(|entry| match entry {
            Ok(entry) => Ok(ChangelogEvent::from(entry)),
            Err(ChangelogError::Lagged(message)) => Err(Status::data_loss(message)),
            Err(err) => {
                tracing::error!("failed to consume changelog: {err}");
                Err(Status::internal("failed to consume changelog"))
            }
        });

        Ok(Response::new(Box::pin(events)))
    }
}

impl From<ChangelogEntry> for ChangelogEvent {
    fn from(entry: ChangelogEntry) -> Self {
        Self {
            offset: entry.offset(),
            encrypted_content: entry.encrypted_content().to_vec(),
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio_stream::StreamExt as _;

    use super::*;
    use crate::services::changelog::{DefaultService, SqliteChangelogStorage};

    async fn grpc_service() -> GrpcService {
        let pool = crate::db::connect("sqlite::memory:").await.unwrap();

        let storage = SqliteChangelogStorage::new(pool.clone());
        let service: Arc<dyn Service> = Arc::new(DefaultService::new(Arc::new(storage)));

        GrpcService { service }
    }

    #[tokio::test]
    async fn record_event_returns_the_assigned_offset() {
        let grpc = grpc_service().await;

        let first = grpc
            .record_event(Request::new(RecordEventRequest {
                encrypted_content: b"one".to_vec(),
            }))
            .await
            .unwrap()
            .into_inner();
        let second = grpc
            .record_event(Request::new(RecordEventRequest {
                encrypted_content: b"two".to_vec(),
            }))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(second.offset, first.offset + 1);
    }

    #[tokio::test]
    async fn consume_since_rejects_a_negative_offset() {
        let grpc = grpc_service().await;

        let result = grpc
            .consume_since(Request::new(ConsumeSinceRequest { offset: -1 }))
            .await;

        let err = match result {
            Ok(_) => panic!("a negative offset must be rejected"),
            Err(err) => err,
        };
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn consume_since_replays_history_oldest_first() {
        let grpc = grpc_service().await;
        grpc.service.record(b"one".to_vec()).await.unwrap();
        grpc.service.record(b"two".to_vec()).await.unwrap();

        let mut stream = grpc
            .consume_since(Request::new(ConsumeSinceRequest { offset: 0 }))
            .await
            .unwrap()
            .into_inner();

        let first = stream.next().await.unwrap().unwrap();
        let second = stream.next().await.unwrap().unwrap();

        assert_eq!(first.encrypted_content, b"one");
        assert_eq!(second.encrypted_content, b"two");
    }

    #[tokio::test]
    async fn consume_since_excludes_entries_before_the_requested_offset() {
        let grpc = grpc_service().await;
        let first = grpc.service.record(b"one".to_vec()).await.unwrap();
        grpc.service.record(b"two".to_vec()).await.unwrap();

        let mut stream = grpc
            .consume_since(Request::new(ConsumeSinceRequest {
                offset: first.offset + 1,
            }))
            .await
            .unwrap()
            .into_inner();

        let only = stream.next().await.unwrap().unwrap();
        assert_eq!(only.encrypted_content, b"two");
    }

    #[tokio::test]
    async fn consume_since_continues_with_live_entries_after_the_replay() {
        let grpc = grpc_service().await;
        grpc.service.record(b"one".to_vec()).await.unwrap();

        let mut stream = grpc
            .consume_since(Request::new(ConsumeSinceRequest { offset: 0 }))
            .await
            .unwrap()
            .into_inner();

        let replayed = stream.next().await.unwrap().unwrap();
        assert_eq!(replayed.encrypted_content, b"one");

        grpc.service.record(b"two".to_vec()).await.unwrap();

        let live = stream.next().await.unwrap().unwrap();
        assert_eq!(live.encrypted_content, b"two");
    }
}
