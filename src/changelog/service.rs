use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use tokio::sync::broadcast;
use uuid::Uuid;

use super::{
    ChangelogEntry, ChangelogService, EventType, Result, storage_sqlite::ChangelogStorage,
};

/// The maximum number of not-yet-delivered events buffered per subscriber
/// before the slowest one starts missing entries.
const EVENTS_CHANNEL_CAPACITY: usize = 1024;

/// The page size used by [`ChangelogService::list_since`] when the caller
/// doesn't specify one.
const DEFAULT_PAGE_SIZE: u32 = 100;

/// The largest page size [`ChangelogService::list_since`] will honor.
const MAX_PAGE_SIZE: u32 = 1000;

/// The default [`ChangelogService`] implementation: generates entry ids and
/// timestamps, delegating persistence to an injected [`ChangelogStorage`],
/// and broadcasting each recorded entry to live subscribers.
pub struct DefaultChangelogService {
    storage: Arc<dyn ChangelogStorage>,
    events: broadcast::Sender<ChangelogEntry>,
}

impl DefaultChangelogService {
    pub fn new(storage: Arc<dyn ChangelogStorage>) -> Self {
        let (events, _) = broadcast::channel(EVENTS_CHANNEL_CAPACITY);
        Self { storage, events }
    }
}

#[async_trait]
impl ChangelogService for DefaultChangelogService {
    async fn record(&self, document_id: Uuid, event_type: EventType) -> Result<ChangelogEntry> {
        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock is before the unix epoch")
            .as_secs() as i64;

        let offset = self
            .storage
            .insert(document_id, event_type, created_at)
            .await?;

        let entry = ChangelogEntry {
            offset,
            document_id,
            event_type,
            created_at,
        };

        // No subscriber is not an error: it just means nobody is watching.
        let _ = self.events.send(entry.clone());

        Ok(entry)
    }

    async fn list_for_document(&self, document_id: Uuid) -> Result<Vec<ChangelogEntry>> {
        self.storage.list_for_document(document_id).await
    }

    async fn list_since(&self, offset: i64, limit: u32) -> Result<Option<Vec<ChangelogEntry>>> {
        let limit = match limit {
            0 => DEFAULT_PAGE_SIZE,
            limit => limit.min(MAX_PAGE_SIZE),
        } as i64;

        if offset == 0 {
            return Ok(Some(self.storage.list_since(0, limit).await?));
        }

        // Fetch the page starting at (and including) `offset`, so we can
        // confirm it really exists before trusting the caller's cursor.
        let mut page = self.storage.list_since(offset, limit + 1).await?;

        match page.first() {
            Some(first) if first.offset == offset => {
                page.remove(0);
                Ok(Some(page))
            }
            _ => Ok(None),
        }
    }

    fn subscribe(&self) -> broadcast::Receiver<ChangelogEntry> {
        self.events.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::changelog::storage_sqlite::SqliteChangelogStorage;

    async fn service() -> DefaultChangelogService {
        let pool = crate::db::connect("sqlite::memory:").await.unwrap();
        let storage = SqliteChangelogStorage::new(pool).await.unwrap();
        DefaultChangelogService::new(Arc::new(storage))
    }

    #[tokio::test]
    async fn records_and_lists_entries_for_a_document() {
        let service = service().await;
        let document_id = Uuid::new_v4();

        let created = service
            .record(document_id, EventType::Created)
            .await
            .unwrap();
        let updated = service
            .record(document_id, EventType::Updated)
            .await
            .unwrap();

        let entries = service.list_for_document(document_id).await.unwrap();

        assert_eq!(entries, vec![created, updated]);
    }

    #[tokio::test]
    async fn only_lists_entries_for_the_requested_document() {
        let service = service().await;
        let document_id = Uuid::new_v4();
        let other_document_id = Uuid::new_v4();

        service
            .record(document_id, EventType::Deleted)
            .await
            .unwrap();
        service
            .record(other_document_id, EventType::Created)
            .await
            .unwrap();

        let entries = service.list_for_document(document_id).await.unwrap();

        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].document_id, document_id);
        assert_eq!(entries[0].event_type, EventType::Deleted);
    }

    #[tokio::test]
    async fn an_unknown_document_has_no_entries() {
        let service = service().await;

        let entries = service.list_for_document(Uuid::new_v4()).await.unwrap();

        assert!(entries.is_empty());
    }

    #[tokio::test]
    async fn subscribers_receive_newly_recorded_entries() {
        let service = service().await;
        let document_id = Uuid::new_v4();
        let mut subscriber = service.subscribe();

        let recorded = service
            .record(document_id, EventType::Created)
            .await
            .unwrap();

        let received = subscriber.recv().await.unwrap();

        assert_eq!(received, recorded);
    }

    #[tokio::test]
    async fn lists_from_the_beginning_when_offset_is_zero() {
        let service = service().await;
        let document_id = Uuid::new_v4();

        let first = service
            .record(document_id, EventType::Created)
            .await
            .unwrap();
        let second = service
            .record(document_id, EventType::Updated)
            .await
            .unwrap();

        let page = service.list_since(0, 10).await.unwrap().unwrap();

        assert_eq!(page, vec![first, second]);
    }

    #[tokio::test]
    async fn list_since_excludes_the_requested_offset_and_returns_only_later_entries() {
        let service = service().await;
        let document_id = Uuid::new_v4();

        let first = service
            .record(document_id, EventType::Created)
            .await
            .unwrap();
        let second = service
            .record(document_id, EventType::Updated)
            .await
            .unwrap();
        let third = service
            .record(document_id, EventType::Deleted)
            .await
            .unwrap();

        let page = service.list_since(first.offset, 10).await.unwrap().unwrap();

        assert_eq!(page, vec![second, third]);
    }

    #[tokio::test]
    async fn list_since_honors_the_page_limit() {
        let service = service().await;
        let document_id = Uuid::new_v4();

        let first = service
            .record(document_id, EventType::Created)
            .await
            .unwrap();
        let second = service
            .record(document_id, EventType::Updated)
            .await
            .unwrap();
        service
            .record(document_id, EventType::Deleted)
            .await
            .unwrap();

        let page = service.list_since(first.offset, 1).await.unwrap().unwrap();

        assert_eq!(page, vec![second]);
    }

    #[tokio::test]
    async fn list_since_returns_none_for_an_offset_that_never_existed() {
        let service = service().await;
        let document_id = Uuid::new_v4();

        service
            .record(document_id, EventType::Created)
            .await
            .unwrap();

        let page = service.list_since(9999, 10).await.unwrap();

        assert_eq!(page, None);
    }
}
