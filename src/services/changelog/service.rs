use std::{pin::Pin, sync::Arc};

use async_trait::async_trait;
use tokio::sync::broadcast;
use tokio_stream::{Stream, StreamExt, wrappers::BroadcastStream};

use super::{ChangelogEntry, ChangelogError, Result, Service, storage_sqlite::ChangelogStorage};

/// The maximum number of not-yet-delivered entries buffered per subscriber
/// before the slowest one starts missing entries.
const EVENTS_CHANNEL_CAPACITY: usize = 1024;

/// The page size used internally by [`Service::list_since`] when the caller
/// doesn't specify one.
const DEFAULT_PAGE_SIZE: u32 = 100;

/// The largest page size [`Service::list_since`] will honor.
const MAX_PAGE_SIZE: u32 = 1000;

/// The default [`Service`] implementation: delegates persistence of opaque
/// entries to an injected [`ChangelogStorage`], broadcasting each recorded
/// entry to live subscribers.
pub struct DefaultService {
    storage: Arc<dyn ChangelogStorage>,
    events: broadcast::Sender<ChangelogEntry>,
}

impl DefaultService {
    pub fn new(storage: Arc<dyn ChangelogStorage>) -> Self {
        let (events, _) = broadcast::channel(EVENTS_CHANNEL_CAPACITY);
        Self { storage, events }
    }

    /// Lists up to `limit` entries with an offset greater than or equal to
    /// `offset`, oldest first. Used internally by [`Self::consume_since`] to
    /// build its replay portion; unlike the old client-facing
    /// `ListEventsSince` RPC, an `offset` that doesn't (yet) exist is not an
    /// error, it just yields nothing. `limit` of `0` falls back to
    /// [`DEFAULT_PAGE_SIZE`].
    async fn list_since(&self, offset: i64, limit: u32) -> Result<Vec<ChangelogEntry>> {
        let limit = match limit {
            0 => DEFAULT_PAGE_SIZE,
            limit => limit.min(MAX_PAGE_SIZE),
        } as i64;

        self.storage.list_since(offset, limit).await
    }
}

#[async_trait]
impl Service for DefaultService {
    async fn record(&self, encrypted_content: Vec<u8>) -> Result<ChangelogEntry> {
        let offset = self.storage.insert(encrypted_content.clone()).await?;

        let entry = ChangelogEntry {
            offset,
            encrypted_content,
        };

        // No subscriber is not an error: it just means nobody is watching.
        let _ = self.events.send(entry.clone());

        Ok(entry)
    }

    async fn consume_since(
        &self,
        offset: i64,
    ) -> Result<Pin<Box<dyn Stream<Item = Result<ChangelogEntry>> + Send>>> {
        if offset < 0 {
            return Err(ChangelogError::NegativeOffset);
        }

        let live = self.events.subscribe();

        let mut history = Vec::new();
        let mut next = offset;
        loop {
            let page = self.list_since(next, 0).await?;
            let Some(last) = page.last() else {
                break;
            };
            next = last.offset + 1;
            history.extend(page);
        }
        let last_history_offset = history.last().map_or(offset - 1, |entry| entry.offset);

        let replay = tokio_stream::iter(history).map(Ok);
        let live = BroadcastStream::new(live).filter_map(move |entry| match entry {
            Ok(entry) if entry.offset > last_history_offset => Some(Ok(entry)),
            Ok(_) => None,
            Err(err) => Some(Err(ChangelogError::Lagged(err.to_string()))),
        });

        Ok(Box::pin(replay.chain(live)))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::services::changelog::storage_sqlite::MockChangelogStorage;

    /// Builds a [`MockChangelogStorage`] that fakes the real SQLite
    /// storage's auto-incrementing offset and offset-filtered listing
    /// semantics against an in-memory `Vec`, so [`DefaultService`]'s
    /// business logic (broadcasting, replay-then-live ordering, ...) can be
    /// exercised without touching real storage.
    fn mock_storage() -> MockChangelogStorage {
        let entries: Arc<Mutex<Vec<ChangelogEntry>>> = Arc::new(Mutex::new(Vec::new()));
        let mut storage = MockChangelogStorage::new();

        let insert_entries = entries.clone();
        storage.expect_insert().returning(move |encrypted_content| {
            let mut entries = insert_entries.lock().unwrap();
            let offset = entries.len() as i64 + 1;
            entries.push(ChangelogEntry {
                offset,
                encrypted_content,
            });
            Ok(offset)
        });

        storage.expect_list_since().returning(move |offset, limit| {
            Ok(entries
                .lock()
                .unwrap()
                .iter()
                .filter(|entry| entry.offset >= offset)
                .take(limit as usize)
                .cloned()
                .collect())
        });

        storage
    }

    async fn service() -> DefaultService {
        DefaultService::new(Arc::new(mock_storage()))
    }

    #[tokio::test]
    async fn subscribers_receive_newly_recorded_entries() {
        let service = service().await;
        let mut subscriber = service.events.subscribe();

        let recorded = service.record(b"event one".to_vec()).await.unwrap();

        let received = subscriber.recv().await.unwrap();

        assert_eq!(received, recorded);
    }

    #[tokio::test]
    async fn lists_from_the_beginning_when_offset_is_zero() {
        let service = service().await;

        let first = service.record(b"one".to_vec()).await.unwrap();
        let second = service.record(b"two".to_vec()).await.unwrap();

        let page = service.list_since(0, 10).await.unwrap();

        assert_eq!(page, vec![first, second]);
    }

    #[tokio::test]
    async fn list_since_excludes_entries_before_the_requested_offset() {
        let service = service().await;

        let first = service.record(b"one".to_vec()).await.unwrap();
        let second = service.record(b"two".to_vec()).await.unwrap();

        let page = service.list_since(first.offset, 10).await.unwrap();

        assert_eq!(page, vec![first.clone(), second]);
        assert_eq!(page[0].offset, first.offset);
    }

    #[tokio::test]
    async fn list_since_honors_the_page_limit() {
        let service = service().await;

        let first = service.record(b"one".to_vec()).await.unwrap();
        service.record(b"two".to_vec()).await.unwrap();
        service.record(b"three".to_vec()).await.unwrap();

        let page = service.list_since(first.offset, 1).await.unwrap();

        assert_eq!(page, vec![first]);
    }

    #[tokio::test]
    async fn list_since_returns_empty_for_an_offset_past_the_end() {
        let service = service().await;

        service.record(b"one".to_vec()).await.unwrap();

        let page = service.list_since(9999, 10).await.unwrap();

        assert_eq!(page, Vec::new());
    }

    #[tokio::test]
    async fn consume_since_rejects_a_negative_offset() {
        let service = service().await;

        let result = service.consume_since(-1).await;

        assert!(matches!(result, Err(ChangelogError::NegativeOffset)));
    }

    #[tokio::test]
    async fn consume_since_replays_history_oldest_first() {
        let service = service().await;
        service.record(b"one".to_vec()).await.unwrap();
        service.record(b"two".to_vec()).await.unwrap();

        let mut stream = service.consume_since(0).await.unwrap();

        let first = stream.next().await.unwrap().unwrap();
        let second = stream.next().await.unwrap().unwrap();

        assert_eq!(first.encrypted_content, b"one");
        assert_eq!(second.encrypted_content, b"two");
    }

    #[tokio::test]
    async fn consume_since_excludes_entries_before_the_requested_offset() {
        let service = service().await;
        let first = service.record(b"one".to_vec()).await.unwrap();
        service.record(b"two".to_vec()).await.unwrap();

        let mut stream = service.consume_since(first.offset + 1).await.unwrap();

        let only = stream.next().await.unwrap().unwrap();
        assert_eq!(only.encrypted_content, b"two");
    }

    #[tokio::test]
    async fn consume_since_continues_with_live_entries_after_the_replay() {
        let service = service().await;
        service.record(b"one".to_vec()).await.unwrap();

        let mut stream = service.consume_since(0).await.unwrap();

        let replayed = stream.next().await.unwrap().unwrap();
        assert_eq!(replayed.encrypted_content, b"one");

        service.record(b"two".to_vec()).await.unwrap();

        let live = stream.next().await.unwrap().unwrap();
        assert_eq!(live.encrypted_content, b"two");
    }

    #[tokio::test]
    async fn consume_since_reports_an_error_when_the_subscriber_falls_behind() {
        let service = service().await;
        let mut stream = service.consume_since(0).await.unwrap();

        for i in 0..EVENTS_CHANNEL_CAPACITY + 1 {
            service.record(i.to_string().into_bytes()).await.unwrap();
        }

        let result = loop {
            match stream.next().await.unwrap() {
                Ok(_) => continue,
                Err(err) => break err,
            }
        };

        assert!(matches!(result, ChangelogError::Lagged(_)));
    }
}
