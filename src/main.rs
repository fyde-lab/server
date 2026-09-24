mod domains;
#[cfg(test)]
mod testing;
mod tools;

use std::sync::Arc;

use tracing_subscriber::EnvFilter;

use domains::changelog::{self, DefaultService as DefaultChangelogService, SqliteChangelogStorage};
use domains::sessions::{self, DefaultSessionsService, SqliteSessionsStorage};
use domains::status;
use domains::users::{self, DefaultUsersService, SqliteUsersStorage};
use tools::auth::AuthLayer;
use tools::clock::{ClockProvider, DefaultClockProvider};
use tools::opaque::{DefaultOpaqueServer, OpaqueServer};
use tools::sqlite;
use tools::token::{DefaultTokenProvider, TokenProvider};
use tools::uuid::{DefaultUuidProvider, UuidProvider};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let database_url =
        std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite://fyde.db".to_string());

    let pool = sqlite::connect(&database_url)
        .await
        .expect("failed to connect to the database");

    let uuid_provider: Arc<dyn UuidProvider> = Arc::new(DefaultUuidProvider);
    let token_provider: Arc<dyn TokenProvider> = Arc::new(DefaultTokenProvider);
    let clock_provider: Arc<dyn ClockProvider> = Arc::new(DefaultClockProvider);

    let server_setup = tools::opaque::load_or_create_server_setup(&pool)
        .await
        .expect("failed to load or create the OPAQUE server setup");
    let opaque: Arc<dyn OpaqueServer> = Arc::new(DefaultOpaqueServer::new(server_setup));

    let changelog_storage = SqliteChangelogStorage::new(pool.clone());
    let changelog_service: Arc<dyn changelog::Service> = Arc::new(DefaultChangelogService::new(
        Arc::new(changelog_storage),
        uuid_provider.clone(),
    ));

    let sessions_storage = SqliteSessionsStorage::new(pool.clone(), uuid_provider.clone());
    let sessions_service: Arc<dyn sessions::SessionsService> =
        Arc::new(DefaultSessionsService::new(
            Arc::new(sessions_storage),
            uuid_provider.clone(),
            token_provider,
            clock_provider.clone(),
        ));

    let users_storage = SqliteUsersStorage::new(pool, uuid_provider.clone());
    let users_service = Arc::new(DefaultUsersService::new(
        Arc::new(users_storage),
        uuid_provider,
        sessions_service.clone(),
        clock_provider,
        opaque,
    ));

    let grpc_addr = "0.0.0.0:40051".parse().unwrap();
    let grpc_server = tonic::transport::Server::builder()
        .layer(AuthLayer::new(sessions_service.clone()))
        .add_service(users::server(users_service, sessions_service))
        .add_service(changelog::server(changelog_service))
        .add_service(status::server())
        .serve(grpc_addr);

    tracing::info!("gRPC listening on {grpc_addr}");

    grpc_server.await.unwrap();
}
