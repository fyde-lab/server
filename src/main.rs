mod db;
mod documents;
mod users;

use std::sync::Arc;

use axum::{
    Router,
    extract::ws::{Message, WebSocket, WebSocketUpgrade},
    response::IntoResponse,
    routing::get,
};
use tracing_subscriber::EnvFilter;

use documents::{DefaultDocumentsService, SqliteDocumentsStorage};
use users::{DefaultUsersService, SqliteUsersStorage};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let database_url =
        std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite://fyde.db".to_string());

    let pool = db::connect(&database_url)
        .await
        .expect("failed to connect to the database");

    let documents_storage = SqliteDocumentsStorage::new(pool.clone())
        .await
        .expect("failed to initialize the documents storage");
    let documents_service = Arc::new(DefaultDocumentsService::new(Arc::new(documents_storage)));

    let users_storage = SqliteUsersStorage::new(pool)
        .await
        .expect("failed to initialize the users storage");
    let users_service = Arc::new(DefaultUsersService::new(Arc::new(users_storage)));

    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/ws", get(ws_handler))
        .merge(documents::router(documents_service))
        .merge(users::router(users_service));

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
