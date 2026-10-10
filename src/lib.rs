mod domains;
#[cfg(test)]
mod testing;
mod tools;

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tower_http::trace::TraceLayer;

use domains::accounts::{self, DefaultAccountsService, SqliteAccountsStorage};
use domains::changelog::{self, DefaultService as DefaultChangelogService, SqliteChangelogStorage};
use domains::errors::{DefaultErrorsService, ErrorsService};
use domains::plans::{self, DefaultPlansService, SqlitePlansStorage};
use domains::scripts::{self, DefaultScriptsService, SqliteScriptsStorage};
use domains::sessions::{self, DefaultSessionsService, SqliteSessionsStorage};
use domains::status;
use domains::users::{self, DefaultUsersService, SqliteUsersStorage};
use tools::auth::AuthLayer;
use tools::clock::{ClockProvider, DefaultClockProvider};
use tools::logging;
use tools::opaque::{DefaultOpaqueServer, OpaqueServer};
use tools::sqlite;
use tools::token::{DefaultTokenProvider, TokenProvider};
use tools::transactor::{SqliteTransactor, Transactor};
use tools::uuid::{DefaultUuidProvider, UuidProvider};

pub use tools::logging::init as init_logging;

/// Connects to `database_url`, wires up every domain service exactly like
/// the real server does, and serves the gRPC API on `listener`. Shared by
/// [`run`] (a real TCP listener on the configured port, backed by a
/// persistent database) and [`spawn_test_server`] (an OS-assigned
/// localhost port, backed by a private in-memory database), so both go
/// through identical wiring.
async fn serve(
    listener: TcpListener,
    database_url: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let pool = sqlite::connect(database_url).await?;

    let uuid_provider: Arc<dyn UuidProvider> = Arc::new(DefaultUuidProvider);
    let token_provider: Arc<dyn TokenProvider> = Arc::new(DefaultTokenProvider);
    let clock_provider: Arc<dyn ClockProvider> = Arc::new(DefaultClockProvider);
    let transactor: Arc<dyn Transactor> = Arc::new(SqliteTransactor::new(pool.clone()));

    let server_setup = tools::opaque::load_or_create_server_setup(&pool).await?;
    let opaque: Arc<dyn OpaqueServer> = Arc::new(DefaultOpaqueServer::new(server_setup));

    let sessions_storage = SqliteSessionsStorage::new(pool.clone(), uuid_provider.clone());
    let sessions_service: Arc<dyn sessions::SessionsService> =
        Arc::new(DefaultSessionsService::new(
            Arc::new(sessions_storage),
            uuid_provider.clone(),
            token_provider,
            clock_provider.clone(),
        ));

    let plans_storage = SqlitePlansStorage::new(pool.clone());
    let plans_service: Arc<dyn plans::PlansService> =
        Arc::new(DefaultPlansService::new(Arc::new(plans_storage)));

    let accounts_storage = SqliteAccountsStorage::new(pool.clone(), uuid_provider.clone());
    let accounts_service: Arc<dyn accounts::AccountsService> =
        Arc::new(DefaultAccountsService::new(
            Arc::new(accounts_storage),
            plans_service,
            uuid_provider.clone(),
            clock_provider.clone(),
            transactor.clone(),
        ));

    let errors_service: Arc<dyn ErrorsService> = Arc::new(DefaultErrorsService::new());

    let users_storage = SqliteUsersStorage::new(pool.clone(), uuid_provider.clone());
    let users_service: Arc<dyn users::UsersService> = Arc::new(DefaultUsersService::new(
        Arc::new(users_storage),
        uuid_provider.clone(),
        sessions_service.clone(),
        accounts_service.clone(),
        clock_provider.clone(),
        opaque,
        errors_service.clone(),
        transactor.clone(),
    ));

    let changelog_storage = SqliteChangelogStorage::new(pool.clone());
    let changelog_service: Arc<dyn changelog::Service> = Arc::new(DefaultChangelogService::new(
        Arc::new(changelog_storage),
        uuid_provider.clone(),
        users_service.clone(),
        transactor.clone(),
    ));

    let scripts_storage = SqliteScriptsStorage::new(pool, uuid_provider.clone());
    let scripts_service: Arc<dyn scripts::ScriptsService> = Arc::new(DefaultScriptsService::new(
        Arc::new(scripts_storage),
        users_service.clone(),
        accounts_service,
        uuid_provider,
        clock_provider,
        transactor,
    ));

    tonic::transport::Server::builder()
        // Outermost, so a call `AuthLayer` rejects is still logged.
        .layer(
            TraceLayer::new_for_grpc()
                .make_span_with(logging::make_span)
                .on_response(logging::on_response)
                .on_eos(logging::on_eos)
                .on_failure(logging::on_failure),
        )
        .layer(AuthLayer::new(sessions_service.clone()))
        .add_service(users::server(
            users_service,
            sessions_service,
            errors_service,
        ))
        .add_service(changelog::server(changelog_service))
        .add_service(scripts::server(scripts_service))
        .add_service(status::server())
        .serve_with_incoming(TcpListenerStream::new(listener))
        .await?;

    Ok(())
}

/// Binds `addr` and serves the gRPC API on it, connecting to `database_url`
/// for persistence. Resolves only on an unrecoverable transport error —
/// `main.rs` is expected to run this for the lifetime of the process.
pub async fn run(
    addr: SocketAddr,
    database_url: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|err| format!("failed to bind {addr}: {err}"))?;
    tracing::info!(%addr, "gRPC listening");
    serve(listener, database_url).await
}

/// Starts a real server, backed by a private in-memory SQLite database, on
/// an OS-assigned localhost port. For `../sdk`'s end-to-end tests
/// (`../sdk/tests/`), which drive a full server — auth middleware, real
/// SQLite storage, real OPAQUE crypto — over the network through
/// `fyde-sdk`, rather than in-process against a bare `Service` impl.
///
/// Runs on its own dedicated OS thread with its own `tokio` runtime rather
/// than being spawned onto the caller's: `#[tokio::test]` tears down its
/// runtime when the test returns, which would abort a server task spawned
/// onto it. Blocks the calling thread only until the server is bound, then
/// returns its base URL (`http://127.0.0.1:<port>`); the thread and server
/// keep running for the rest of the process's life. Each call gets its own
/// isolated in-memory database and thread; the thread panics (taking down
/// the process) if the server ever stops.
pub fn spawn_test_server() -> String {
    let (addr_tx, addr_rx) = std::sync::mpsc::channel();

    std::thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new()
            .expect("failed to build the test server's dedicated runtime");
        runtime.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("failed to bind a test server port");
            let addr = listener
                .local_addr()
                .expect("failed to read the bound test server port");
            addr_tx
                .send(addr)
                .expect("test caller dropped the address channel before receiving it");

            if let Err(err) = serve(listener, "sqlite::memory:").await {
                panic!("test server failed: {err}");
            }
        });
    });

    let addr = addr_rx
        .recv()
        .expect("test server thread exited before binding its port");
    format!("http://{addr}")
}
