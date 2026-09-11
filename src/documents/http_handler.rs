use std::sync::Arc;

use axum::{
    Router,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{DocumentsService, NewDocument};

/// The MessagePack body expected by [`save_document`].
#[derive(Deserialize)]
struct SaveDocumentRequest {
    #[serde(with = "serde_bytes")]
    content: Vec<u8>,
    #[serde(with = "serde_bytes")]
    dek: Vec<u8>,
    #[serde(with = "serde_bytes")]
    metadatas: Vec<u8>,
}

/// The MessagePack body returned by [`save_document`].
#[derive(Serialize)]
struct SaveDocumentResponse {
    id: Uuid,
}

/// Wraps a value to be encoded as a MessagePack response body, with an
/// `application/msgpack` content type.
struct MsgPack<T>(T);

impl<T: Serialize> IntoResponse for MsgPack<T> {
    fn into_response(self) -> Response {
        match rmp_serde::to_vec_named(&self.0) {
            Ok(bytes) => ([(header::CONTENT_TYPE, "application/msgpack")], bytes).into_response(),
            Err(err) => {
                tracing::error!("failed to encode messagepack response: {err}");
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
        }
    }
}

#[derive(Clone)]
struct DocumentsState {
    service: Arc<dyn DocumentsService>,
}

/// Builds the router for the documents HTTP API, with `service` injected as
/// the sole dependency.
pub fn router(service: Arc<dyn DocumentsService>) -> Router {
    Router::new()
        .route("/documents", get(list_documents).post(save_document))
        .route("/documents/{id}", get(fetch_document))
        .with_state(DocumentsState { service })
}

/// Saves the request body as a new document. The body is a MessagePack
/// object with `content`, `dek` and `metadatas` byte-array fields. The file
/// name is taken from the `x-file-name` header, falling back to a sensible
/// default when absent.
async fn save_document(
    State(state): State<DocumentsState>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let name = headers
        .get("x-file-name")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("untitled")
        .to_string();

    let request: SaveDocumentRequest = match rmp_serde::from_slice(&body) {
        Ok(request) => request,
        Err(err) => {
            tracing::warn!("failed to decode document body: {err}");
            return StatusCode::BAD_REQUEST.into_response();
        }
    };

    let document = NewDocument {
        name,
        content: request.content,
        dek: request.dek,
        metadatas: request.metadatas,
    };

    match state.service.save(document).await {
        Ok(document) => (
            StatusCode::CREATED,
            MsgPack(SaveDocumentResponse { id: document.id }),
        )
            .into_response(),
        Err(err) => {
            tracing::error!("failed to save document: {err}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Lists the metadata of every stored document (not their file content), as
/// a MessagePack array.
async fn list_documents(State(state): State<DocumentsState>) -> impl IntoResponse {
    match state.service.list().await {
        Ok(documents) => MsgPack(documents).into_response(),
        Err(err) => {
            tracing::error!("failed to list documents: {err}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn fetch_document(
    State(state): State<DocumentsState>,
    Path(id): Path<Uuid>,
) -> impl IntoResponse {
    match state.service.fetch(id).await {
        Ok(Some(document)) => {
            let mut headers = HeaderMap::new();
            if let Ok(value) = format!("attachment; filename=\"{}\"", document.name).parse() {
                headers.insert(header::CONTENT_DISPOSITION, value);
            }
            (headers, document.content).into_response()
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(err) => {
            tracing::error!("failed to fetch document: {err}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}
