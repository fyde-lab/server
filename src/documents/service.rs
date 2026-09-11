use std::sync::Arc;

use async_trait::async_trait;
use uuid::Uuid;

use super::{
    Document, DocumentMeta, DocumentsService, NewDocument, Result, storage_sqlite::DocumentsStorage,
};

/// The default [`DocumentsService`] implementation: generates document ids
/// and delegates persistence to an injected [`DocumentsStorage`].
pub struct DefaultDocumentsService {
    storage: Arc<dyn DocumentsStorage>,
}

impl DefaultDocumentsService {
    pub fn new(storage: Arc<dyn DocumentsStorage>) -> Self {
        Self { storage }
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
    use crate::documents::storage_sqlite::SqliteDocumentsStorage;

    async fn service() -> DefaultDocumentsService {
        let pool = crate::db::connect("sqlite::memory:").await.unwrap();
        let storage = SqliteDocumentsStorage::new(pool).await.unwrap();
        DefaultDocumentsService::new(Arc::new(storage))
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
