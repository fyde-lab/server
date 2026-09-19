use std::{pin::Pin, sync::Arc};

use tokio_stream::{Stream, StreamExt, wrappers::BroadcastStream};
use tonic::{Request, Response, Status};

use super::{ChangelogEntry, Service};

pub mod proto {
    tonic::include_proto!("changelog");
}

use proto::{
    ChangelogEvent, ConsumeSinceRequest, RecordEventRequest, RecordEventResponse,
    changelog_server::{Changelog, ChangelogServer},
};

/// Builds the gRPC server for the changelog API, with `service` injected as
/// the sole dependency.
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

    /// Streams every entry from `offset` onward, oldest first: replays
    /// persisted history first, then continues with entries recorded live.
    /// Subscribes before reading history so nothing recorded during the
    /// replay is missed, and skips anything already covered by the replay
    /// once the live tail starts.
    async fn consume_since(
        &self,
        request: Request<ConsumeSinceRequest>,
    ) -> Result<Response<Self::ConsumeSinceStream>, Status> {
        let offset = request.into_inner().offset;
        if offset < 0 {
            return Err(Status::invalid_argument("offset must not be negative"));
        }

        let live = self.service.subscribe();

        let mut history = Vec::new();
        let mut next = offset;
        loop {
            let page = self.service.list_since(next, 0).await.map_err(|err| {
                tracing::error!("failed to list changelog history: {err}");
                Status::internal("failed to list changelog history")
            })?;
            let Some(last) = page.last() else {
                break;
            };
            next = last.offset + 1;
            history.extend(page);
        }
        let last_history_offset = history.last().map_or(offset - 1, |entry| entry.offset);

        let replay = tokio_stream::iter(history).map(|entry| Ok(ChangelogEvent::from(entry)));
        let live = BroadcastStream::new(live).filter_map(move |entry| match entry {
            Ok(entry) if entry.offset > last_history_offset => {
                Some(Ok(ChangelogEvent::from(entry)))
            }
            Ok(_) => None,
            Err(err) => Some(Err(Status::data_loss(format!(
                "subscriber fell behind and missed changelog entries: {err}"
            )))),
        });

        Ok(Response::new(Box::pin(replay.chain(live))))
    }
}

impl From<ChangelogEntry> for ChangelogEvent {
    fn from(entry: ChangelogEntry) -> Self {
        Self {
            offset: entry.offset,
            encrypted_content: entry.encrypted_content,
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
        let storage = SqliteChangelogStorage::new(pool);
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
