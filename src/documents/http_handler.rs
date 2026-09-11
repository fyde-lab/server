use std::sync::Arc;

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::IntoResponse,
    routing::get,
};
use uuid::Uuid;

use super::{DocumentsService, NewDocument};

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

/// Saves the request body as a new document. The file name is taken from the
/// `x-file-name` header, falling back to a sensible default when absent.
///
/// `dek` and `metadatas` are left as placeholders until encryption is wired
/// up; the documents service already stores them as opaque blobs.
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

    let document = NewDocument {
        name,
        content: body.to_vec(),
        dek: Vec::new(),
        metadatas: Vec::new(),
    };

    match state.service.save(document).await {
        Ok(document) => (
            StatusCode::CREATED,
            Json(serde_json::json!({ "id": document.id })),
        )
            .into_response(),
        Err(err) => {
            tracing::error!("failed to save document: {err}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Lists the metadata of every stored document (not their file content), as
/// a JSON array.
async fn list_documents(State(state): State<DocumentsState>) -> impl IntoResponse {
    match state.service.list().await {
        Ok(documents) => Json(documents).into_response(),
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
