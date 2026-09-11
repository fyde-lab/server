mod documents;
mod users;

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
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

use documents::{DocumentsService, NewDocument, SqliteDocumentsService};
use users::{NewUser, SqliteUsersService, UsersError, UsersService};

#[derive(Clone)]
struct AppState {
    documents: Arc<dyn DocumentsService>,
    users: Arc<dyn UsersService>,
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
    let users = SqliteUsersService::connect(&database_url)
        .await
        .expect("failed to connect to the users database");

    let state = AppState {
        documents: Arc::new(documents),
        users: Arc::new(users),
    };

    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/ws", get(ws_handler))
        .route("/documents", get(list_documents).post(save_document))
        .route("/documents/{id}", get(fetch_document))
        .route("/users", axum::routing::post(create_user))
        .route("/users/login", axum::routing::post(login))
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

#[derive(Deserialize)]
struct UserCredentials {
    username: String,
    password: String,
}

/// Creates a new user account. Responds with `409 Conflict` if the
/// username is already taken.
async fn create_user(
    State(state): State<AppState>,
    Json(credentials): Json<UserCredentials>,
) -> impl IntoResponse {
    let new_user = NewUser {
        username: credentials.username,
        password: credentials.password,
    };

    match state.users.create(new_user).await {
        Ok(user) => (StatusCode::CREATED, Json(user)).into_response(),
        Err(UsersError::UsernameTaken) => StatusCode::CONFLICT.into_response(),
        Err(err) => {
            tracing::error!("failed to create user: {err}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Verifies a username/password pair. Responds with `401 Unauthorized` if
/// the credentials are invalid.
async fn login(
    State(state): State<AppState>,
    Json(credentials): Json<UserCredentials>,
) -> impl IntoResponse {
    match state
        .users
        .verify_password(&credentials.username, &credentials.password)
        .await
    {
        Ok(user) => Json(user).into_response(),
        Err(UsersError::InvalidCredentials) => StatusCode::UNAUTHORIZED.into_response(),
        Err(err) => {
            tracing::error!("failed to verify credentials: {err}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}
