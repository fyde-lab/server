use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::broadcast;

use super::{ChangelogEntry, Result, Service, storage_sqlite::ChangelogStorage};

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

    async fn list_since(&self, offset: i64, limit: u32) -> Result<Vec<ChangelogEntry>> {
        let limit = match limit {
            0 => DEFAULT_PAGE_SIZE,
            limit => limit.min(MAX_PAGE_SIZE),
        } as i64;

        self.storage.list_since(offset, limit).await
    }

    fn subscribe(&self) -> broadcast::Receiver<ChangelogEntry> {
        self.events.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::changelog::storage_sqlite::SqliteChangelogStorage;

    async fn service() -> DefaultService {
        let pool = crate::db::connect("sqlite::memory:").await.unwrap();
        let storage = SqliteChangelogStorage::new(pool);
        DefaultService::new(Arc::new(storage))
    }

    #[tokio::test]
    async fn subscribers_receive_newly_recorded_entries() {
        let service = service().await;
        let mut subscriber = service.subscribe();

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
}
