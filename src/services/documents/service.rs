use std::sync::Arc;

use async_trait::async_trait;
use uuid::Uuid;

use crate::services::changelog::{EventType, Service as ChangelogService};
use crate::tools::uuid::UuidProvider;

use super::{
    Document, DocumentsError, NewDocument, Result, Service, storage_sqlite::DocumentsStorage,
};

/// The default [`DocumentsService`] implementation: generates document ids
/// and delegates persistence to an injected [`DocumentsStorage`], logging
/// every write to the injected [`ChangelogService`].
pub struct DefaultService {
    storage: Arc<dyn DocumentsStorage>,
    changelog: Arc<dyn ChangelogService>,
    uuid_provider: Arc<dyn UuidProvider>,
}

impl DefaultService {
    pub fn new(
        storage: Arc<dyn DocumentsStorage>,
        changelog: Arc<dyn ChangelogService>,
        uuid_provider: Arc<dyn UuidProvider>,
    ) -> Self {
        Self {
            storage,
            changelog,
            uuid_provider,
        }
    }
}

#[async_trait]
impl Service for DefaultService {
    async fn save(&self, document: NewDocument) -> Result<Document> {
        let document = Document {
            id: self.uuid_provider.generate(),
            content: document.content,
            dek: document.dek,
            metadatas: document.metadatas,
        };

        self.storage.insert(&document).await?;

        self.changelog
            .record(document.id, EventType::Created)
            .await
            .map_err(|err| DocumentsError::Storage(err.to_string()))?;

        Ok(document)
    }

    async fn fetch(&self, id: Uuid) -> Result<Option<Document>> {
        self.storage.fetch(id).await
    }

    async fn fetch_many(&self, ids: Vec<Uuid>) -> Result<Vec<Document>> {
        self.storage.fetch_many(&ids).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::changelog::{
        DefaultService as DefaultChangelogService, SqliteChangelogStorage,
    };
    use crate::services::documents::storage_sqlite::SqliteDocumentsStorage;
    use crate::tools::uuid::DefaultUuidProvider;

    async fn service() -> DefaultService {
        let (service, _) = service_with_changelog().await;
        service
    }

    async fn service_with_changelog() -> (DefaultService, Arc<dyn ChangelogService>) {
        let pool = crate::db::connect("sqlite::memory:").await.unwrap();
        let uuid_provider: Arc<dyn UuidProvider> = Arc::new(DefaultUuidProvider);
        let storage = SqliteDocumentsStorage::new(pool.clone(), uuid_provider.clone());
        let changelog_storage = SqliteChangelogStorage::new(pool, uuid_provider.clone());
        let changelog: Arc<dyn ChangelogService> =
            Arc::new(DefaultChangelogService::new(Arc::new(changelog_storage)));
        (
            DefaultService::new(Arc::new(storage), changelog.clone(), uuid_provider),
            changelog,
        )
    }

    #[tokio::test]
    async fn saves_and_fetches_a_document() {
        let service = service().await;

        let saved = service
            .save(NewDocument {
                content: b"hello world".to_vec(),
                dek: b"dek".to_vec(),
                metadatas: b"metadatas".to_vec(),
            })
            .await
            .unwrap();

        let fetched = service.fetch(saved.id).await.unwrap();

        assert_eq!(fetched, Some(saved));
    }

    #[tokio::test]
    async fn saving_a_document_logs_a_created_changelog_entry() {
        let (service, changelog) = service_with_changelog().await;

        let saved = service
            .save(NewDocument {
                content: b"hello world".to_vec(),
                dek: b"dek".to_vec(),
                metadatas: b"metadatas".to_vec(),
            })
            .await
            .unwrap();

        let entries = changelog.list_for_document(saved.id).await.unwrap();

        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].document_id, saved.id);
        assert_eq!(entries[0].event_type, EventType::Created);
    }

    #[tokio::test]
    async fn fetching_an_unknown_id_returns_none() {
        let service = service().await;

        let fetched = service.fetch(Uuid::new_v4()).await.unwrap();

        assert_eq!(fetched, None);
    }

    #[tokio::test]
    async fn fetch_many_returns_only_the_documents_that_exist() {
        let service = service().await;

        let first = service
            .save(NewDocument {
                content: b"first".to_vec(),
                dek: b"dek".to_vec(),
                metadatas: b"metadatas".to_vec(),
            })
            .await
            .unwrap();
        let second = service
            .save(NewDocument {
                content: b"second".to_vec(),
                dek: b"dek".to_vec(),
                metadatas: b"metadatas".to_vec(),
            })
            .await
            .unwrap();

        let mut fetched = service
            .fetch_many(vec![first.id, second.id, Uuid::new_v4()])
            .await
            .unwrap();
        fetched.sort_by_key(|document| document.id);

        let mut expected = vec![first, second];
        expected.sort_by_key(|document| document.id);
        assert_eq!(fetched, expected);
    }
}
