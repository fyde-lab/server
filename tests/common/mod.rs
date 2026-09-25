//! Shared helpers for the integration tests in this directory. Each test
//! binary (one per top-level file under `tests/`) gets its own real
//! `fyde-server` instance, started once lazily and shared by every test in
//! that binary — backed by a private in-memory SQLite database (see
//! `fyde_server::spawn_test_server`), with auth middleware, real SQLite
//! storage and real OPAQUE crypto all wired up exactly like production.
//!
//! Tests never rely on the server itself for isolation from one another
//! (it's one shared instance) — instead every account is registered under
//! a random username, and every document gets its own randomly generated
//! id, so concurrently running tests never collide.

use std::sync::OnceLock;

use fyde_sdk::{Client, ClientConfig, LogLevel, Storage};

static SERVER_URL: OnceLock<String> = OnceLock::new();

/// The password every test account is registered/logged in with. Its
/// value is irrelevant beyond being consistent between a `create` and the
/// matching `login` in the same test.
pub const TEST_PASSWORD: &str = "correct horse battery staple";

/// Starts (on first call) or reuses the shared test server, running on its
/// own dedicated thread for the lifetime of this test binary — see
/// `fyde_server::spawn_test_server` for why it can't just be `tokio::spawn`
/// onto a `#[tokio::test]`'s own short-lived runtime.
fn server_url() -> &'static str {
    SERVER_URL.get_or_init(fyde_server::spawn_test_server)
}

/// Connects a fresh SDK client, backed by its own private in-memory local
/// database, to the shared test server.
pub async fn connect() -> Client {
    Client::init(ClientConfig {
        url: server_url().to_string(),
        storage: Storage::Memory,
        log_level: LogLevel::Off,
        on_log: None,
    })
    .await
    .expect("failed to connect the SDK client to the test server")
}

/// A username unique enough to never collide with another test's account,
/// even though every test in this binary shares one server instance.
pub fn random_username() -> String {
    format!("integration-test-user-{}", uuid::Uuid::new_v4())
}

/// Registers a brand-new account on `client`, under a random username,
/// opening a session for it, for tests that just need to be authenticated
/// and don't care about the account's identity. Returns the username, for
/// tests that do (e.g. logging back in as it from another client).
pub async fn register(client: &Client) -> String {
    let username = random_username();
    client
        .users()
        .create(&username, TEST_PASSWORD, "integration-test-device")
        .await
        .expect("failed to register the test account");
    username
}
