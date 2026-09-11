mod documents;

use std::sync::Arc;

use axum::{
    body::Bytes,
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Path, State,
    },
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    routing::get,
    Json, Router,
};
use sha2::{Digest, Sha256};
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

use documents::{DocumentsService, NewDocument, SqliteDocumentsService};

#[derive(Clone)]
struct AppState {
    documents: Arc<dyn DocumentsService>,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let database_url =
        std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite://fyde.db".to_string());
    let documents = SqliteDocumentsService::connect(&database_url)
        .await
        .expect("failed to connect to the documents database");

    let state = AppState {
        documents: Arc::new(documents),
    };

    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/ws", get(ws_handler))
        .route("/documents", get(list_documents).post(save_document))
        .route("/documents/{id}", get(fetch_document))
        .with_state(state);

    let addr = "0.0.0.0:8080";
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    tracing::info!("listening on {addr}");
    axum::serve(listener, app).await.unwrap();
}

async fn healthz() -> &'static str {
    "ok"
}

async fn ws_handler(ws: WebSocketUpgrade) -> impl IntoResponse {
    ws.on_upgrade(handle_socket)
}

async fn handle_socket(mut socket: WebSocket) {
    while let Some(Ok(msg)) = socket.recv().await {
        match msg {
            Message::Text(text) => {
                if socket.send(Message::Text(text)).await.is_err() {
                    break;
                }
            }
            Message::Binary(data) => {
                if socket.send(Message::Binary(data)).await.is_err() {
                    break;
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }
}

/// Saves the request body as a new document. The file name and content type
/// are taken from the `x-file-name` and `content-type` headers, falling back
/// to sensible defaults when absent.
async fn save_document(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let name = headers
        .get("x-file-name")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("untitled")
        .to_string();
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();

    let checksum = format!("{:x}", Sha256::digest(&body));

    let document = NewDocument {
        name,
        content_type,
        content: body.to_vec(),
        checksum,
    };

    match state.documents.save(document).await {
        Ok(document) => {
            (StatusCode::CREATED, Json(serde_json::json!({ "id": document.id }))).into_response()
        }
        Err(err) => {
            tracing::error!("failed to save document: {err}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Lists the metadata of every stored document (not their file content), as
/// a JSON array.
async fn list_documents(State(state): State<AppState>) -> impl IntoResponse {
    match state.documents.list().await {
        Ok(documents) => Json(documents).into_response(),
        Err(err) => {
            tracing::error!("failed to list documents: {err}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn fetch_document(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> impl IntoResponse {
    match state.documents.fetch(id).await {
        Ok(Some(document)) => {
            let mut headers = HeaderMap::new();
            if let Ok(value) = document.content_type.parse() {
                headers.insert(header::CONTENT_TYPE, value);
            }
            if let Ok(value) =
                format!("attachment; filename=\"{}\"", document.name).parse()
            {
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
