use std::sync::Arc;

use async_trait::async_trait;
use uuid::Uuid;

use crate::changelog::{ChangelogService, EventType};

use super::{
    Document, DocumentMeta, DocumentsError, DocumentsService, NewDocument, Result,
    storage_sqlite::DocumentsStorage,
};

/// The default [`DocumentsService`] implementation: generates document ids
/// and delegates persistence to an injected [`DocumentsStorage`], logging
/// every write to the injected [`ChangelogService`].
pub struct DefaultDocumentsService {
    storage: Arc<dyn DocumentsStorage>,
    changelog: Arc<dyn ChangelogService>,
}

impl DefaultDocumentsService {
    pub fn new(storage: Arc<dyn DocumentsStorage>, changelog: Arc<dyn ChangelogService>) -> Self {
        Self { storage, changelog }
    }
}

#[async_trait]
impl DocumentsService for DefaultDocumentsService {
    async fn save(&self, document: NewDocument) -> Result<Document> {
        let document = Document {
            id: Uuid::new_v4(),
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

    async fn list(&self) -> Result<Vec<DocumentMeta>> {
        self.storage.list().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::changelog::{DefaultChangelogService, SqliteChangelogStorage};
    use crate::documents::storage_sqlite::SqliteDocumentsStorage;

    async fn service() -> DefaultDocumentsService {
        let (service, _) = service_with_changelog().await;
        service
    }

    async fn service_with_changelog() -> (DefaultDocumentsService, Arc<dyn ChangelogService>) {
        let pool = crate::db::connect("sqlite::memory:").await.unwrap();
        let storage = SqliteDocumentsStorage::new(pool.clone()).await.unwrap();
        let changelog_storage = SqliteChangelogStorage::new(pool).await.unwrap();
        let changelog: Arc<dyn ChangelogService> =
            Arc::new(DefaultChangelogService::new(Arc::new(changelog_storage)));
        (
            DefaultDocumentsService::new(Arc::new(storage), changelog.clone()),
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
    async fn lists_document_metadata_without_content() {
        let service = service().await;

        let a = service
            .save(NewDocument {
                content: b"a".to_vec(),
                dek: b"dek-a".to_vec(),
                metadatas: b"metadatas-a".to_vec(),
            })
            .await
            .unwrap();
        let b = service
            .save(NewDocument {
                content: b"b".to_vec(),
                dek: b"dek-b".to_vec(),
                metadatas: b"metadatas-b".to_vec(),
            })
            .await
            .unwrap();

        let mut listed = service.list().await.unwrap();
        listed.sort_by_key(|doc| doc.id);

        let mut expected = vec![
            DocumentMeta {
                id: a.id,
                dek: a.dek,
                metadatas: a.metadatas,
            },
            DocumentMeta {
                id: b.id,
                dek: b.dek,
                metadatas: b.metadatas,
            },
        ];
        expected.sort_by_key(|doc| doc.id);

        assert_eq!(listed, expected);
    }
}
