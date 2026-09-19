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
