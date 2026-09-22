use std::{pin::Pin, sync::Arc};

use async_trait::async_trait;
use tokio::sync::broadcast;
use tokio_stream::{Stream, StreamExt, wrappers::BroadcastStream};
use uuid::Uuid;

use crate::tools::uuid::UuidProvider;

use super::{ChangelogEntry, ChangelogError, Result, Service, storage_sqlite::ChangelogStorage};

/// The maximum number of not-yet-delivered entries buffered per subscriber
/// before the slowest one starts missing entries.
const EVENTS_CHANNEL_CAPACITY: usize = 1024;

/// The page size used internally by [`Service::list_since`] when the caller
/// doesn't specify one.
const DEFAULT_PAGE_SIZE: u32 = 100;

/// The largest page size [`Service::list_since`] will honor.
const MAX_PAGE_SIZE: u32 = 1000;

/// The default [`Service`] implementation: generates each entry's id and
/// delegates persistence of the (still opaque) entry to an injected
/// [`ChangelogStorage`], broadcasting each recorded entry to live
/// subscribers.
pub struct DefaultService {
    storage: Arc<dyn ChangelogStorage>,
    uuid_provider: Arc<dyn UuidProvider>,
    events: broadcast::Sender<ChangelogEntry>,
}

impl DefaultService {
    pub fn new(storage: Arc<dyn ChangelogStorage>, uuid_provider: Arc<dyn UuidProvider>) -> Self {
        let (events, _) = broadcast::channel(EVENTS_CHANNEL_CAPACITY);
        Self {
            storage,
            uuid_provider,
            events,
        }
    }

    /// Lists up to `limit` entries with an id greater than or equal to
    /// `id`, oldest first. Used internally by [`Self::consume_since`] to
    /// build its replay portion; unlike the old client-facing
    /// `ListEventsSince` RPC, an `id` that doesn't (yet) exist is not an
    /// error, it just yields nothing. `limit` of `0` falls back to
    /// [`DEFAULT_PAGE_SIZE`].
    async fn list_since(&self, id: Uuid, limit: u32) -> Result<Vec<ChangelogEntry>> {
        let limit = match limit {
            0 => DEFAULT_PAGE_SIZE,
            limit => limit.min(MAX_PAGE_SIZE),
        } as i64;

        self.storage.list_since(id, limit).await
    }
}

#[async_trait]
impl Service for DefaultService {
    async fn record(&self, encrypted_content: Vec<u8>) -> Result<ChangelogEntry> {
        // `consume_since`'s replay/pagination relies on id order matching
        // insertion order, so `uuid_provider` MUST generate a UUIDv7 (or
        // another strictly time-ordered id) — see `ChangelogEntry::id`.
        // `DefaultUuidProvider` satisfies this via `Uuid::now_v7()`.
        let entry = ChangelogEntry {
            id: self.uuid_provider.generate(),
            encrypted_content,
        };

        self.storage.insert(&entry).await?;

        // No subscriber is not an error: it just means nobody is watching.
        let _ = self.events.send(entry.clone());

        Ok(entry)
    }

    async fn consume_since(
        &self,
        id: Uuid,
    ) -> Result<Pin<Box<dyn Stream<Item = Result<ChangelogEntry>> + Send>>> {
        let live = self.events.subscribe();

        let mut history = Vec::new();
        let mut next = id;
        loop {
            let page = self.list_since(next, 0).await?;
            let Some(last) = page.last() else {
                break;
            };
            // Advance past `last` for the next page. Ids are unique and
            // compared byte-for-byte, so the 128-bit successor of `last`'s
            // id is guaranteed to be strictly greater than it and to skip
            // no real id in between — it doesn't need to be a valid UUIDv7
            // itself, it's only ever used as a query bound.
            next = Uuid::from_u128(last.id.as_u128().wrapping_add(1));
            history.extend(page);
        }
        let last_history_id = history.last().map(|entry| entry.id);

        let replay = tokio_stream::iter(history).map(Ok);
        let live = BroadcastStream::new(live).filter_map(move |entry| match entry {
            Ok(entry) => {
                let passes = match last_history_id {
                    Some(last) => entry.id > last,
                    None => entry.id >= id,
                };
                passes.then_some(Ok(entry))
            }
            Err(err) => Some(Err(ChangelogError::Lagged(err.to_string()))),
        });

        Ok(Box::pin(replay.chain(live)))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    };

    use super::*;
    use crate::domains::changelog::storage_sqlite::MockChangelogStorage;
    use crate::tools::uuid::MockUuidProvider;

    /// Builds a [`MockUuidProvider`] that hands out strictly increasing,
    /// deterministic ids instead of real (random-looking, wall-clock-based)
    /// UUIDv7s, so ordering-sensitive assertions don't depend on timing.
    fn mock_uuid_provider() -> MockUuidProvider {
        let next = AtomicU64::new(1);
        let mut provider = MockUuidProvider::new();
        provider
            .expect_generate()
            .returning(move || Uuid::from_u128(next.fetch_add(1, Ordering::SeqCst) as u128));
        provider
    }

    /// Builds a [`MockChangelogStorage`] that fakes the real SQLite
    /// storage's id-filtered listing semantics against an in-memory `Vec`,
    /// so [`DefaultService`]'s business logic (broadcasting,
    /// replay-then-live ordering, ...) can be exercised without touching
    /// real storage.
    fn mock_storage() -> MockChangelogStorage {
        let entries: Arc<Mutex<Vec<ChangelogEntry>>> = Arc::new(Mutex::new(Vec::new()));
        let mut storage = MockChangelogStorage::new();

        let insert_entries = entries.clone();
        storage.expect_insert().returning(move |entry| {
            insert_entries.lock().unwrap().push(entry.clone());
            Ok(())
        });

        storage.expect_list_since().returning(move |id, limit| {
            Ok(entries
                .lock()
                .unwrap()
                .iter()
                .filter(|entry| entry.id >= id)
                .take(limit as usize)
                .cloned()
                .collect())
        });

        storage
    }

    async fn service() -> DefaultService {
        DefaultService::new(Arc::new(mock_storage()), Arc::new(mock_uuid_provider()))
    }

    #[tokio::test]
    async fn record_assigns_ids_from_the_uuid_provider() {
        let service = service().await;

        let first = service.record(b"one".to_vec()).await.unwrap();
        let second = service.record(b"two".to_vec()).await.unwrap();

        assert_eq!(first.id, Uuid::from_u128(1));
        assert_eq!(second.id, Uuid::from_u128(2));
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
    async fn lists_from_the_beginning_when_id_is_nil() {
        let service = service().await;

        let first = service.record(b"one".to_vec()).await.unwrap();
        let second = service.record(b"two".to_vec()).await.unwrap();

        let page = service.list_since(Uuid::nil(), 10).await.unwrap();

        assert_eq!(page, vec![first, second]);
    }

    #[tokio::test]
    async fn list_since_excludes_entries_before_the_requested_id() {
        let service = service().await;

        let first = service.record(b"one".to_vec()).await.unwrap();
        let second = service.record(b"two".to_vec()).await.unwrap();

        let page = service.list_since(first.id, 10).await.unwrap();

        assert_eq!(page, vec![first.clone(), second]);
        assert_eq!(page[0].id, first.id);
    }

    #[tokio::test]
    async fn list_since_honors_the_page_limit() {
        let service = service().await;

        let first = service.record(b"one".to_vec()).await.unwrap();
        service.record(b"two".to_vec()).await.unwrap();
        service.record(b"three".to_vec()).await.unwrap();

        let page = service.list_since(first.id, 1).await.unwrap();

        assert_eq!(page, vec![first]);
    }

    #[tokio::test]
    async fn list_since_returns_empty_for_an_id_past_the_end() {
        let service = service().await;

        service.record(b"one".to_vec()).await.unwrap();

        let page = service
            .list_since(Uuid::from_u128(u128::MAX), 10)
            .await
            .unwrap();

        assert_eq!(page, Vec::new());
    }

    #[tokio::test]
    async fn consume_since_replays_history_oldest_first() {
        let service = service().await;
        service.record(b"one".to_vec()).await.unwrap();
        service.record(b"two".to_vec()).await.unwrap();

        let mut stream = service.consume_since(Uuid::nil()).await.unwrap();

        let first = stream.next().await.unwrap().unwrap();
        let second = stream.next().await.unwrap().unwrap();

        assert_eq!(first.encrypted_content, b"one");
        assert_eq!(second.encrypted_content, b"two");
    }

    #[tokio::test]
    async fn consume_since_excludes_entries_before_the_requested_id() {
        let service = service().await;
        let first = service.record(b"one".to_vec()).await.unwrap();
        service.record(b"two".to_vec()).await.unwrap();

        let next = Uuid::from_u128(first.id.as_u128().wrapping_add(1));
        let mut stream = service.consume_since(next).await.unwrap();

        let only = stream.next().await.unwrap().unwrap();
        assert_eq!(only.encrypted_content, b"two");
    }

    #[tokio::test]
    async fn consume_since_continues_with_live_entries_after_the_replay() {
        let service = service().await;
        service.record(b"one".to_vec()).await.unwrap();

        let mut stream = service.consume_since(Uuid::nil()).await.unwrap();

        let replayed = stream.next().await.unwrap().unwrap();
        assert_eq!(replayed.encrypted_content, b"one");

        service.record(b"two".to_vec()).await.unwrap();

        let live = stream.next().await.unwrap().unwrap();
        assert_eq!(live.encrypted_content, b"two");
    }

    #[tokio::test]
    async fn consume_since_reports_an_error_when_the_subscriber_falls_behind() {
        let service = service().await;
        let mut stream = service.consume_since(Uuid::nil()).await.unwrap();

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
