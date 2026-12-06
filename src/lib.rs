mod domains;
#[cfg(test)]
mod testing;
mod tools;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_stream::wrappers::TcpListenerStream;
use tower_http::trace::TraceLayer;

use domains::account_deletion::{self, DefaultAccountDeletionService};
use domains::accounts::{self, DefaultAccountsService, PostgresAccountsStorage};
use domains::admin::{self, DefaultAdminService};
use domains::attributes::{self, DefaultAttributesService, PostgresAttributesStorage};
use domains::audit::{self, DefaultAuditService, PostgresAuditStorage};
use domains::changelog::{
    self, DefaultService as DefaultChangelogService, PostgresChangelogStorage,
};
use domains::clients::{self, DefaultClientsService, PostgresClientsStorage};
use domains::errors::{DefaultErrorsService, ErrorsService};
use domains::icons::{self, DefaultIconsService, PostgresIconsStorage};
use domains::mcp;
use domains::plans::{self, DefaultPlansService, PostgresPlansStorage};
use domains::reports::{self, DefaultReportsService, PostgresReportsStorage};
use domains::scripts::{self, DefaultScriptsService, PostgresScriptsStorage};
use domains::sessions::{self, DefaultSessionsService, PostgresSessionsStorage};
use domains::stats::{self, DefaultStatsService, PostgresStatsStorage};
use domains::status;
use domains::usage::{self, DefaultUsageService};
use domains::users::{self, DefaultUsersService, PostgresUsersStorage};
use tools::auth::AuthLayer;
use tools::clock::{ClockProvider, DefaultClockProvider};
use tools::logging;
use tools::opaque::{DefaultOpaqueServer, OpaqueServer};
use tools::postgres;
use tools::token::{DefaultTokenProvider, TokenProvider};
use tools::transactor::{PostgresTransactor, Transactor};
use tools::uuid::{DefaultUuidProvider, UuidProvider};

pub use tools::logging::init as init_logging;

/// Wires up every domain service on `pool` exactly like the real server
/// does, and serves the gRPC API on `listener`. Shared by [`run`] (a real
/// TCP listener on the configured port, backed by the configured database)
/// and [`spawn_test_server`] (an OS-assigned localhost port, backed by a
/// private throwaway database), so both go through identical wiring.
/// Transport limits every connection is served with, so no client can tie
/// up the server with unbounded work: none were set before, leaving a
/// stalled unary call, an idle connection, or thousands of streams on one
/// connection all unbounded.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ServerLimits {
    /// How long a call's handler may take to produce its response. It
    /// doesn't cut a stream once it's flowing: `ConsumeSince`'s live tail
    /// lasts as long as its client stays connected.
    pub(crate) request_timeout: Duration,
    /// How many calls one connection may have in flight at once.
    pub(crate) concurrency_per_connection: usize,
    /// How many HTTP/2 streams one connection may open at once.
    pub(crate) max_concurrent_streams: u32,
    /// How often an idle connection is pinged, and how long the server
    /// waits for the answer before closing it, so dead peers (a phone
    /// gone out of coverage) don't hold a live tail open forever.
    pub(crate) keepalive_interval: Duration,
    pub(crate) keepalive_timeout: Duration,
    /// How often `account_deletion`'s purge job erases the users marked
    /// deleted.
    pub(crate) purge_interval: Duration,
}

impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            request_timeout: Duration::from_secs(30),
            concurrency_per_connection: 64,
            max_concurrent_streams: 128,
            keepalive_interval: Duration::from_secs(30),
            keepalive_timeout: Duration::from_secs(10),
            purge_interval: account_deletion::PURGE_INTERVAL,
        }
    }
}

async fn serve(
    listener: TcpListener,
    pool: PgPool,
    admin_bootstrap: users::AdminBootstrap,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    serve_with_limits(
        listener,
        None,
        pool,
        admin_bootstrap,
        ServerLimits::default(),
    )
    .await
}

/// [`serve`], with `limits` in place of the default [`ServerLimits`], and
/// the admin MCP server (see [`domains::mcp`]) on `mcp_listener` alongside
/// the gRPC API when given one. Resolves as soon as either fails.
pub(crate) async fn serve_with_limits(
    listener: TcpListener,
    mcp_listener: Option<TcpListener>,
    pool: PgPool,
    admin_bootstrap: users::AdminBootstrap,
    limits: ServerLimits,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let uuid_provider: Arc<dyn UuidProvider> = Arc::new(DefaultUuidProvider);
    let token_provider: Arc<dyn TokenProvider> = Arc::new(DefaultTokenProvider);
    let clock_provider: Arc<dyn ClockProvider> = Arc::new(DefaultClockProvider);
    let transactor: Arc<dyn Transactor> = Arc::new(PostgresTransactor::new(pool.clone()));

    let server_setup = tools::opaque::load_or_create_server_setup(&pool).await?;
    let opaque: Arc<dyn OpaqueServer> = Arc::new(DefaultOpaqueServer::new(server_setup));

    let sessions_storage = PostgresSessionsStorage::new(pool.clone());
    let sessions_service: Arc<dyn sessions::SessionsService> =
        Arc::new(DefaultSessionsService::new(
            Arc::new(sessions_storage),
            uuid_provider.clone(),
            token_provider,
            clock_provider.clone(),
        ));

    let plans_storage = PostgresPlansStorage::new(pool.clone());
    let plans_service: Arc<dyn plans::PlansService> =
        Arc::new(DefaultPlansService::new(Arc::new(plans_storage)));

    let accounts_storage = PostgresAccountsStorage::new(pool.clone());
    let accounts_service: Arc<dyn accounts::AccountsService> =
        Arc::new(DefaultAccountsService::new(
            Arc::new(accounts_storage),
            plans_service.clone(),
            uuid_provider.clone(),
            clock_provider.clone(),
            transactor.clone(),
        ));

    let errors_service: Arc<dyn ErrorsService> = Arc::new(DefaultErrorsService::new());

    let users_storage = PostgresUsersStorage::new(pool.clone());
    let users_service: Arc<dyn users::UsersService> = Arc::new(DefaultUsersService::new(
        Arc::new(users_storage),
        uuid_provider.clone(),
        sessions_service.clone(),
        accounts_service.clone(),
        clock_provider.clone(),
        opaque,
        errors_service.clone(),
        transactor.clone(),
        admin_bootstrap,
    ));

    let changelog_storage = PostgresChangelogStorage::new(pool.clone());
    let changelog_service: Arc<dyn changelog::Service> = Arc::new(DefaultChangelogService::new(
        Arc::new(changelog_storage),
        uuid_provider.clone(),
        users_service.clone(),
        sessions_service.clone(),
        transactor.clone(),
    ));

    let clients_storage = PostgresClientsStorage::new(pool.clone());
    let clients_service: Arc<dyn clients::ClientsService> =
        Arc::new(DefaultClientsService::new(Arc::new(clients_storage)));

    let attributes_storage = PostgresAttributesStorage::new(pool.clone());
    let attributes_service: Arc<dyn attributes::AttributesService> =
        Arc::new(DefaultAttributesService::new(
            Arc::new(attributes_storage),
            uuid_provider.clone(),
            transactor.clone(),
        ));

    let icons_storage = PostgresIconsStorage::new(pool.clone());
    let icons_service: Arc<dyn icons::IconsService> = Arc::new(DefaultIconsService::new(
        Arc::new(icons_storage),
        uuid_provider.clone(),
        clock_provider.clone(),
        transactor.clone(),
    ));

    let reports_storage = PostgresReportsStorage::new(pool.clone());
    let reports_service: Arc<dyn reports::ReportsService> = Arc::new(DefaultReportsService::new(
        Arc::new(reports_storage),
        uuid_provider.clone(),
        clock_provider.clone(),
    ));

    let audit_storage = PostgresAuditStorage::new(pool.clone());
    let audit_service: Arc<dyn audit::AuditService> = Arc::new(DefaultAuditService::new(
        Arc::new(audit_storage),
        uuid_provider.clone(),
        clock_provider.clone(),
    ));

    let stats_storage = PostgresStatsStorage::new(pool.clone());
    let stats_service: Arc<dyn stats::StatsService> = Arc::new(DefaultStatsService::new(
        Arc::new(stats_storage),
        clock_provider.clone(),
    ));

    let scripts_storage = PostgresScriptsStorage::new(pool);
    let scripts_service: Arc<dyn scripts::ScriptsService> = Arc::new(DefaultScriptsService::new(
        Arc::new(scripts_storage),
        users_service.clone(),
        accounts_service.clone(),
        icons_service.clone(),
        uuid_provider,
        clock_provider,
        transactor.clone(),
    ));

    let usage_service: Arc<dyn usage::UsageService> = Arc::new(DefaultUsageService::new(
        users_service.clone(),
        accounts_service.clone(),
        sessions_service.clone(),
        scripts_service.clone(),
    ));

    let account_deletion_service: Arc<dyn account_deletion::AccountDeletionService> =
        Arc::new(DefaultAccountDeletionService::new(
            users_service.clone(),
            accounts_service.clone(),
            sessions_service.clone(),
            scripts_service.clone(),
            changelog_service.clone(),
            attributes_service.clone(),
            transactor.clone(),
        ));

    // Stopped when `serve` returns.
    let _purge_job =
        account_deletion::start_purge_job(account_deletion_service.clone(), limits.purge_interval);

    let admin_service: Arc<dyn admin::AdminService> = Arc::new(DefaultAdminService::new(
        users_service.clone(),
        accounts_service,
        plans_service,
        sessions_service.clone(),
        scripts_service.clone(),
        icons_service.clone(),
        changelog_service.clone(),
        attributes_service.clone(),
        reports_service.clone(),
        account_deletion_service.clone(),
        audit_service.clone(),
        stats_service,
        transactor,
    ));

    // Aborted with the server: `serve` only returns once it stops.
    let stats_sampler = AbortOnDrop(tokio::spawn(sample_stats(admin_service.clone())));

    let mcp_server = mcp_listener.map(|mcp_listener| {
        mcp::serve(
            mcp_listener,
            mcp::AdminTools::new(
                admin_service.clone(),
                clients_service.clone(),
                attributes_service.clone(),
                icons_service.clone(),
                audit_service.clone(),
            ),
            sessions_service.clone(),
            users_service.clone(),
        )
    });

    let grpc_server = tonic::transport::Server::builder()
        .timeout(limits.request_timeout)
        .concurrency_limit_per_connection(limits.concurrency_per_connection)
        .max_concurrent_streams(limits.max_concurrent_streams)
        .http2_keepalive_interval(Some(limits.keepalive_interval))
        .http2_keepalive_timeout(Some(limits.keepalive_timeout))
        .tcp_keepalive(Some(limits.keepalive_interval))
        // Outermost, so a call `AuthLayer` rejects is still logged.
        .layer(
            TraceLayer::new_for_grpc()
                .make_span_with(logging::make_span)
                .on_response(logging::on_response)
                .on_eos(logging::on_eos)
                .on_failure(logging::on_failure),
        )
        .layer(AuthLayer::new(
            sessions_service.clone(),
            users_service.clone(),
            audit_service,
        ))
        .add_service(users::server(
            users_service,
            sessions_service,
            errors_service,
        ))
        .add_service(account_deletion::server(account_deletion_service))
        .add_service(changelog::server(changelog_service))
        .add_service(scripts::server(scripts_service))
        .add_service(icons::server(icons_service))
        .add_service(usage::server(usage_service))
        .add_service(attributes::server(attributes_service))
        .add_service(reports::server(reports_service))
        .add_service(status::server())
        // Admin-only: see `tools::auth::ADMIN_PATH_PREFIXES`.
        .add_service(admin::server(admin_service))
        .add_service(clients::server(clients_service))
        .serve_with_incoming(TcpListenerStream::new(listener));

    match mcp_server {
        Some(mcp_server) => {
            tokio::try_join!(async { grpc_server.await.map_err(Into::into) }, mcp_server)?;
        }
        None => grpc_server.await?,
    }
    drop(stats_sampler);

    Ok(())
}

/// How often [`sample_stats`] checks whether today's sample is taken: a
/// sample is taken once a day, but the server may start at any hour and
/// be restarted any number of times.
const STATS_SAMPLE_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// Takes today's sample of the server-wide counters (`stats`) unless it's
/// already taken, now and then every [`STATS_SAMPLE_INTERVAL`], forever.
/// A failure is logged and retried at the next tick.
async fn sample_stats(admin_service: Arc<dyn admin::AdminService>) {
    let mut interval = tokio::time::interval(STATS_SAMPLE_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        match admin_service.record_stats_sample().await {
            Ok(true) => tracing::info!("recorded today's stats sample"),
            Ok(false) => {}
            Err(err) => tracing::error!(error = %err, "failed to record the stats sample"),
        }
    }
}

/// Aborts its task when dropped, so a background job never outlives the
/// server it belongs to (nor runs on after `serve` fails).
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Binds `addr` and serves the gRPC API on it, and the admin MCP server on
/// `mcp_addr` unless it's `None`, connecting to `database_url` for
/// persistence. Resolves only on an unrecoverable transport error —
/// `main.rs` is expected to run this for the lifetime of the process.
pub async fn run(
    addr: SocketAddr,
    mcp_addr: Option<SocketAddr>,
    database_url: &str,
    admin_username: Option<String>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|err| format!("failed to bind {addr}: {err}"))?;
    let mcp_listener = match mcp_addr {
        Some(mcp_addr) => Some(
            TcpListener::bind(mcp_addr)
                .await
                .map_err(|err| format!("failed to bind {mcp_addr} for MCP: {err}"))?,
        ),
        None => None,
    };
    let pool = postgres::connect(database_url)
        .await
        .map_err(|err| format!("failed to connect to the database: {err}"))?;
    tracing::info!(%addr, "gRPC listening");
    match mcp_addr {
        Some(mcp_addr) => {
            tracing::info!(addr = %mcp_addr, path = mcp::MCP_PATH, "admin MCP listening")
        }
        None => tracing::info!("admin MCP server disabled (FYDE_MCP_ADDR=off)"),
    }
    let admin_bootstrap = match admin_username {
        Some(username) => {
            tracing::info!(%username, "the account registering this username will be an admin");
            users::AdminBootstrap::Username(username)
        }
        None => {
            tracing::warn!(
                "FYDE_ADMIN_USERNAME isn't set: no newly registered account will be an admin"
            );
            users::AdminBootstrap::Nobody
        }
    };

    serve_with_limits(
        listener,
        mcp_listener,
        pool,
        admin_bootstrap,
        ServerLimits::default(),
    )
    .await
}

/// A real server started by [`spawn_test_server`]. Dropping it stops the
/// server and drops its database.
pub struct TestServer {
    url: String,
    shutdown: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl TestServer {
    /// The server's base URL (`http://127.0.0.1:<port>`).
    pub fn url(&self) -> &str {
        &self.url
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            // The thread may already be gone (the server failed): nothing
            // left to stop then.
            let _ = shutdown.send(());
        }
        if let Some(thread) = self.thread.take() {
            // A panic there was already reported on stderr; re-raising it
            // here could abort a test that's already unwinding.
            let _ = thread.join();
        }
    }
}

/// Starts a real server, backed by a private throwaway Postgres database
/// (see [`tools::postgres::TestDatabase`], `fyde-test-<random>` on the
/// server `TEST_DATABASE_URL` points at), on an OS-assigned localhost port.
/// For the end-to-end tests under `tests/`, which drive a full server —
/// auth middleware, real Postgres storage, real OPAQUE crypto — over the
/// network through `fyde-sdk`, rather than in-process against a bare
/// `Service` impl.
///
/// Runs on its own dedicated OS thread with its own `tokio` runtime rather
/// than being spawned onto the caller's: `#[tokio::test]` tears down its
/// runtime when the test returns, which would abort a server task spawned
/// onto it. Blocks the calling thread only until the server is bound, then
/// returns a [`TestServer`] handle; the server keeps running until that
/// handle is dropped, which shuts it down (dropping every open connection
/// and stream, without waiting for them) and then drops its database.
/// Panics if the database can't be created or the port bound.
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "test-only helper: panicking is its documented failure mode"
)]
pub fn spawn_test_server() -> TestServer {
    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let thread = std::thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new()
            .expect("failed to build the test server's dedicated runtime");
        let database = runtime.block_on(async move {
            let started = async {
                let database = tools::postgres::TestDatabase::create()
                    .await
                    .map_err(|err| format!("failed to create the test database: {err}"))?;
                let listener = TcpListener::bind("127.0.0.1:0")
                    .await
                    .map_err(|err| format!("failed to bind a test server port: {err}"))?;
                let addr = listener
                    .local_addr()
                    .map_err(|err| format!("failed to read the bound test server port: {err}"))?;
                Ok::<_, String>((database, listener, addr))
            };
            let (database, listener, addr) = match started.await {
                Ok(started) => started,
                Err(err) => {
                    let _ = addr_tx.send(Err(err));
                    return None;
                }
            };
            // The caller only goes away once it has the address.
            let _ = addr_tx.send(Ok(addr));

            tokio::select! {
                // Each test server is a fresh, private database, so the
                // first account the test registers is its admin, as the
                // end-to-end suites expect.
                result = serve(
                    listener,
                    database.pool().clone(),
                    users::AdminBootstrap::FirstUser,
                ) => {
                    if let Err(err) = result {
                        panic!("test server failed: {err}");
                    }
                }
                _ = shutdown_rx => {}
            }
            Some(database)
        });

        // Stops every connection and stream task the server spawned (and
        // so every use of the database's pool) before dropping the
        // database.
        runtime.shutdown_background();
        drop(database);
    });

    let addr = match addr_rx.recv() {
        Ok(Ok(addr)) => addr,
        Ok(Err(err)) => panic!("failed to start the test server: {err}"),
        Err(_) => panic!("test server thread exited before binding its port"),
    };
    TestServer {
        url: format!("http://{addr}"),
        shutdown: Some(shutdown_tx),
        thread: Some(thread),
    }
}
