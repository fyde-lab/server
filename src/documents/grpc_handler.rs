use std::sync::Arc;

use tonic::{Request, Response, Status};
use uuid::Uuid;

use super::{DocumentMeta, DocumentsService, NewDocument};

pub mod proto {
    tonic::include_proto!("documents");
}

use proto::{
    DocumentMeta as ProtoDocumentMeta, FetchDocumentRequest, FetchDocumentResponse,
    ListDocumentsRequest, ListDocumentsResponse, SaveDocumentRequest, SaveDocumentResponse,
    documents_server::{Documents, DocumentsServer},
};

/// Builds the gRPC server for the documents API, with `service` injected as
/// the sole dependency.
pub fn server(service: Arc<dyn DocumentsService>) -> DocumentsServer<impl Documents> {
    DocumentsServer::new(DocumentsGrpcService { service })
}

struct DocumentsGrpcService {
    service: Arc<dyn DocumentsService>,
}

#[tonic::async_trait]
impl Documents for DocumentsGrpcService {
    /// Saves the request as a new document.
    async fn save_document(
        &self,
        request: Request<SaveDocumentRequest>,
    ) -> Result<Response<SaveDocumentResponse>, Status> {
        let request = request.into_inner();

        let document = NewDocument {
            content: request.content,
            dek: request.dek,
            metadatas: request.metadatas,
        };

        match self.service.save(document).await {
            Ok(document) => Ok(Response::new(SaveDocumentResponse {
                id: document.id.to_string(),
            })),
            Err(err) => {
                tracing::error!("failed to save document: {err}");
                Err(Status::internal("failed to save document"))
            }
        }
    }

    /// Fetches a document's content by id, failing with `NOT_FOUND` if it
    /// doesn't exist.
    async fn fetch_document(
        &self,
        request: Request<FetchDocumentRequest>,
    ) -> Result<Response<FetchDocumentResponse>, Status> {
        let id = parse_id(&request.into_inner().id)?;

        match self.service.fetch(id).await {
            Ok(Some(document)) => Ok(Response::new(FetchDocumentResponse {
                content: document.content,
            })),
            Ok(None) => Err(Status::not_found("document not found")),
            Err(err) => {
                tracing::error!("failed to fetch document: {err}");
                Err(Status::internal("failed to fetch document"))
            }
        }
    }

    /// Lists the metadata of every stored document (not their file content).
    async fn list_documents(
        &self,
        _request: Request<ListDocumentsRequest>,
    ) -> Result<Response<ListDocumentsResponse>, Status> {
        match self.service.list().await {
            Ok(documents) => Ok(Response::new(ListDocumentsResponse {
                documents: documents.into_iter().map(Into::into).collect(),
            })),
            Err(err) => {
                tracing::error!("failed to list documents: {err}");
                Err(Status::internal("failed to list documents"))
            }
        }
    }
}

fn parse_id(id: &str) -> Result<Uuid, Status> {
    Uuid::parse_str(id).map_err(|_| Status::invalid_argument("invalid document id"))
}

impl From<DocumentMeta> for ProtoDocumentMeta {
    fn from(meta: DocumentMeta) -> Self {
        Self {
            id: meta.id.to_string(),
            dek: meta.dek,
            metadatas: meta.metadatas,
        }
    }
}
