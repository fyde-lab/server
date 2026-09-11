use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use uuid::Uuid;

use super::{
    ChangelogEntry, ChangelogService, EventType, Result, storage_sqlite::ChangelogStorage,
};

/// The default [`ChangelogService`] implementation: generates entry ids and
/// timestamps, delegating persistence to an injected [`ChangelogStorage`].
pub struct DefaultChangelogService {
    storage: Arc<dyn ChangelogStorage>,
}

impl DefaultChangelogService {
    pub fn new(storage: Arc<dyn ChangelogStorage>) -> Self {
        Self { storage }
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

        Ok(ChangelogEntry {
            offset,
            document_id,
            event_type,
            created_at,
        })
    }

    async fn list_for_document(&self, document_id: Uuid) -> Result<Vec<ChangelogEntry>> {
        self.storage.list_for_document(document_id).await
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
}
