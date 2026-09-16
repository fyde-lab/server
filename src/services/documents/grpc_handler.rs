use std::sync::Arc;

use tonic::{Request, Response, Status};
use uuid::Uuid;

use crate::tools::uuid::UuidProvider;

use super::{Document, NewDocument, Service};

pub mod proto {
    tonic::include_proto!("documents");
}

use proto::{
    EncryptedDocument, FetchDocumentRequest, FetchDocumentResponse, FetchDocumentsRequest,
    FetchDocumentsResponse, UploadDocumentRequest, UploadDocumentResponse,
    documents_server::{Documents, DocumentsServer},
};

/// Builds the gRPC server for the documents API, with `service` and
/// `uuid_provider` injected as dependencies.
pub fn server(
    service: Arc<dyn Service>,
    uuid_provider: Arc<dyn UuidProvider>,
) -> DocumentsServer<impl Documents> {
    DocumentsServer::new(DocumentsGrpcService {
        service,
        uuid_provider,
    })
}

struct DocumentsGrpcService {
    service: Arc<dyn Service>,
    uuid_provider: Arc<dyn UuidProvider>,
}

#[tonic::async_trait]
impl Documents for DocumentsGrpcService {
    /// Uploads the request as a new document.
    async fn upload_document(
        &self,
        request: Request<UploadDocumentRequest>,
    ) -> Result<Response<UploadDocumentResponse>, Status> {
        let request = request.into_inner();

        let document = NewDocument {
            content: request.content,
            dek: request.dek,
            metadatas: request.metadatas,
        };

        match self.service.save(document).await {
            Ok(document) => Ok(Response::new(UploadDocumentResponse {
                id: document.id.to_string(),
            })),
            Err(err) => {
                tracing::error!("failed to upload document: {err}");
                Err(Status::internal("failed to upload document"))
            }
        }
    }

    /// Fetches a document's content by id, failing with `NOT_FOUND` if it
    /// doesn't exist.
    async fn fetch_document(
        &self,
        request: Request<FetchDocumentRequest>,
    ) -> Result<Response<FetchDocumentResponse>, Status> {
        let id = parse_id(&request.into_inner().id, self.uuid_provider.as_ref())?;

        match self.service.fetch(id).await {
            Ok(Some(document)) => Ok(Response::new(FetchDocumentResponse {
                document: Some(document.into()),
            })),
            Ok(None) => Err(Status::not_found("document not found")),
            Err(err) => {
                tracing::error!("failed to fetch document: {err}");
                Err(Status::internal("failed to fetch document"))
            }
        }
    }

    /// Fetches multiple documents' content by id in a single call. Ids that
    /// don't exist are silently omitted from the response.
    async fn fetch_documents(
        &self,
        request: Request<FetchDocumentsRequest>,
    ) -> Result<Response<FetchDocumentsResponse>, Status> {
        let ids = request
            .into_inner()
            .ids
            .iter()
            .map(|id| parse_id(id, self.uuid_provider.as_ref()))
            .collect::<Result<Vec<_>, _>>()?;

        match self.service.fetch_many(ids).await {
            Ok(documents) => Ok(Response::new(FetchDocumentsResponse {
                documents: documents.into_iter().map(Into::into).collect(),
            })),
            Err(err) => {
                tracing::error!("failed to fetch documents: {err}");
                Err(Status::internal("failed to fetch documents"))
            }
        }
    }
}

fn parse_id(id: &str, uuid_provider: &dyn UuidProvider) -> Result<Uuid, Status> {
    uuid_provider
        .parse(id)
        .map_err(|_| Status::invalid_argument("invalid document id"))
}

impl From<Document> for EncryptedDocument {
    fn from(document: Document) -> Self {
        Self {
            id: document.id.to_string(),
            content: document.content,
            dek: document.dek,
            metadatas: document.metadatas,
        }
    }
}
