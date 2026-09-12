use std::{pin::Pin, sync::Arc};

use tokio_stream::{Stream, StreamExt, wrappers::BroadcastStream};
use tonic::{Request, Response, Status};

use super::{ChangelogEntry, ChangelogService, EventType};

pub mod proto {
    tonic::include_proto!("changelog");
}

use proto::{
    ChangelogEvent, EventType as ProtoEventType, ListEventsSinceRequest, ListEventsSinceResponse,
    WatchEventsRequest,
    changelog_server::{Changelog, ChangelogServer},
};

/// Builds the gRPC server for the changelog API, with `service` injected as
/// the sole dependency.
pub fn server(service: Arc<dyn ChangelogService>) -> ChangelogServer<impl Changelog> {
    ChangelogServer::new(ChangelogGrpcService { service })
}

struct ChangelogGrpcService {
    service: Arc<dyn ChangelogService>,
}

#[tonic::async_trait]
impl Changelog for ChangelogGrpcService {
    type WatchEventsStream = Pin<Box<dyn Stream<Item = Result<ChangelogEvent, Status>> + Send>>;

    /// Streams a [`ChangelogEvent`] every time a new entry is recorded,
    /// starting from the moment the call is made.
    async fn watch_events(
        &self,
        _request: Request<WatchEventsRequest>,
    ) -> Result<Response<Self::WatchEventsStream>, Status> {
        let events = BroadcastStream::new(self.service.subscribe()).map(|entry| match entry {
            Ok(entry) => Ok(ChangelogEvent::from(entry)),
            Err(err) => Err(Status::data_loss(format!(
                "subscriber fell behind and missed changelog entries: {err}"
            ))),
        });

        Ok(Response::new(Box::pin(events)))
    }

    /// Lists entries recorded after `offset`, oldest first, failing with
    /// `NOT_FOUND` if a nonzero `offset` doesn't correspond to an existing
    /// entry.
    async fn list_events_since(
        &self,
        request: Request<ListEventsSinceRequest>,
    ) -> Result<Response<ListEventsSinceResponse>, Status> {
        let request = request.into_inner();

        if request.offset < 0 {
            return Err(Status::invalid_argument("offset must not be negative"));
        }
        if request.limit < 0 {
            return Err(Status::invalid_argument("limit must not be negative"));
        }

        match self
            .service
            .list_since(request.offset, request.limit as u32)
            .await
        {
            Ok(Some(entries)) => {
                let next_offset = entries.last().map_or(request.offset, |last| last.offset);
                Ok(Response::new(ListEventsSinceResponse {
                    events: entries.into_iter().map(Into::into).collect(),
                    next_offset,
                }))
            }
            Ok(None) => Err(Status::not_found("offset not found in changelog")),
            Err(err) => {
                tracing::error!("failed to list changelog events: {err}");
                Err(Status::internal("failed to list changelog events"))
            }
        }
    }
}

impl From<ChangelogEntry> for ChangelogEvent {
    fn from(entry: ChangelogEntry) -> Self {
        Self {
            offset: entry.offset,
            document_id: entry.document_id.to_string(),
            event_type: ProtoEventType::from(entry.event_type) as i32,
            created_at: entry.created_at,
        }
    }
}

impl From<EventType> for ProtoEventType {
    fn from(event_type: EventType) -> Self {
        match event_type {
            EventType::Created => ProtoEventType::Created,
            EventType::Updated => ProtoEventType::Updated,
            EventType::Deleted => ProtoEventType::Deleted,
        }
    }
}
