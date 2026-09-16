mod db;
mod services;
mod tools;

use std::sync::Arc;

use tracing_subscriber::EnvFilter;

use services::changelog::{
    self, DefaultService as DefaultChangelogService, SqliteChangelogStorage,
};
use services::documents::{
    self, DefaultService as DefaultDocumentsService, SqliteDocumentsStorage,
};
use services::users::{self, DefaultUsersService, SqliteUsersStorage};
use tools::uuid::{DefaultUuidProvider, UuidProvider};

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

    let uuid_provider: Arc<dyn UuidProvider> = Arc::new(DefaultUuidProvider);

    let changelog_storage = SqliteChangelogStorage::new(pool.clone(), uuid_provider.clone());
    let changelog_service: Arc<dyn changelog::Service> =
        Arc::new(DefaultChangelogService::new(Arc::new(changelog_storage)));

    let documents_storage = SqliteDocumentsStorage::new(pool.clone(), uuid_provider.clone());
    let documents_service = Arc::new(DefaultDocumentsService::new(
        Arc::new(documents_storage),
        changelog_service.clone(),
        uuid_provider.clone(),
    ));

    let users_storage = SqliteUsersStorage::new(pool, uuid_provider.clone());
    let users_service = Arc::new(DefaultUsersService::new(
        Arc::new(users_storage),
        uuid_provider.clone(),
    ));

    let grpc_addr = "0.0.0.0:40051".parse().unwrap();
    let grpc_server = tonic::transport::Server::builder()
        .add_service(documents::server(documents_service, uuid_provider))
        .add_service(users::server(users_service))
        .add_service(changelog::server(changelog_service))
        .serve(grpc_addr);

    tracing::info!("gRPC listening on {grpc_addr}");

    grpc_server.await.unwrap();
}
