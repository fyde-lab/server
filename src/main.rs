mod changelog;
mod db;
mod documents;
mod users;

use std::sync::Arc;

use tracing_subscriber::EnvFilter;

use changelog::{DefaultChangelogService, SqliteChangelogStorage};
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

    let changelog_storage = SqliteChangelogStorage::new(pool.clone())
        .await
        .expect("failed to initialize the changelog storage");
    let changelog_service: Arc<dyn changelog::ChangelogService> =
        Arc::new(DefaultChangelogService::new(Arc::new(changelog_storage)));

    let documents_storage = SqliteDocumentsStorage::new(pool.clone())
        .await
        .expect("failed to initialize the documents storage");
    let documents_service = Arc::new(DefaultDocumentsService::new(
        Arc::new(documents_storage),
        changelog_service.clone(),
    ));

    let users_storage = SqliteUsersStorage::new(pool)
        .await
        .expect("failed to initialize the users storage");
    let users_service = Arc::new(DefaultUsersService::new(Arc::new(users_storage)));

    let grpc_addr = "0.0.0.0:40051".parse().unwrap();
    let grpc_server = tonic::transport::Server::builder()
        .add_service(documents::server(documents_service))
        .add_service(users::server(users_service))
        .add_service(changelog::server(changelog_service))
        .serve(grpc_addr);

    tracing::info!("gRPC listening on {grpc_addr}");

    grpc_server.await.unwrap();
}
