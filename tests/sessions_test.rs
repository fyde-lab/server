//! End-to-end coverage of a user's session management: a signed-in
//! device lists every session open on its user, its own flagged, and
//! closes another one — the device that held it is logged out (by its next
//! call, or its changelog stream's session check if that comes first) —
//! driven through `fyde-sdk`'s public API against a real server (see
//! `tests/common/mod.rs`).

// Helpers outside #[test] fns panic on failure too.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use anyhow::{Context as _, ensure};
use fyde_sdk::{Client, ClientConfig, ErrorCode, LogLevel, LoginOutcome, Storage, UploadRequest};
use serial_test::serial;

use common::{TEST_PASSWORD, TestServer, random_username, write_temp_pdf};

async fn client(server: &TestServer) -> Client {
    Client::init(ClientConfig {
        url: server.url().to_string(),
        store_url: "http://127.0.0.1:9".to_string(),
        client_name: "test".to_string(),
        storage: Storage::Memory,
        // Nothing here runs an on-device model, so nothing is ever
        // downloaded there.
        models_dir: std::env::temp_dir().join("fyde-server-test-models"),
        background_jobs: fyde_sdk::BackgroundJobs::default(),
        log_level: LogLevel::Off,
        on_log: None,
        on_document_change: None,
        on_scraper_progress: None,
        on_scraper_question: None,
        browser_engine: None,
    })
    .await
    .expect("failed to connect an sdk client to the test server")
}

// `#[serial(e2e)]`: this suite must not run concurrently with any other
// `tests/` suite — see CLAUDE.md's "must run serially" note under
// Testing.
#[tokio::test]
#[serial(e2e)]
async fn a_device_lists_the_users_sessions_and_closes_another_one() {
    let server = TestServer::start();
    let laptop = client(&server).await;
    let phone = client(&server).await;
    let username = random_username();

    async {
        // The first user ever registered is the admin, whose limits allow
        // several sessions at once.
        laptop
            .users()
            .create(&username, TEST_PASSWORD, "laptop", false)
            .await
            .context("failed to create the user")?;
        let outcome = phone
            .users()
            .login(&username, TEST_PASSWORD, "phone", false, None)
            .await
            .context("failed to log the phone in")?;
        ensure!(
            matches!(outcome, LoginOutcome::LoggedIn { .. }),
            "expected the login to open a session, got {outcome:?}"
        );

        let sessions = phone
            .users()
            .list_sessions()
            .await
            .context("failed to list sessions")?;
        let listed: Vec<_> = sessions
            .iter()
            .map(|session| (session.device_name(), session.is_current()))
            .collect();
        ensure!(
            listed == [("laptop", false), ("phone", true)],
            "unexpected sessions: {sessions:?}"
        );

        phone
            .users()
            .revoke_session(sessions[0].id())
            .await
            .context("failed to close the laptop's session")?;

        let file = write_temp_pdf("uploaded from the laptop");
        let err = laptop
            .documents()
            .upload(UploadRequest::from_path(file.path()))
            .await
            .err()
            .context("upload from the closed session should fail")?;
        // The laptop's changelog stream re-checks its session every 15 s
        // and, once the server rejects it, ends the session on the laptop
        // (wiping its session id and keys). If that already happened, the
        // upload fails on the laptop itself, signed out (or unable to
        // encrypt without a master key), before reaching the server;
        // otherwise the server rejects it.
        let connected = laptop
            .is_connected()
            .await
            .context("failed to check the laptop's session")?;
        ensure!(
            err.code() == ErrorCode::SessionExpired
                || (matches!(err.code(), ErrorCode::NotSignedIn | ErrorCode::Encryption)
                    && !connected),
            "unexpected error from the closed session: {err}"
        );
        ensure!(!connected, "the closed session is still open on the laptop");

        let sessions = phone
            .users()
            .list_sessions()
            .await
            .context("failed to list sessions again")?;
        ensure!(
            sessions.len() == 1 && sessions[0].is_current(),
            "unexpected sessions after closing the laptop's: {sessions:?}"
        );

        let err = phone
            .users()
            .revoke_session(&uuid::Uuid::now_v7().to_string())
            .await
            .err()
            .context("closing an unknown session should fail")?;
        ensure!(
            err.code() == ErrorCode::NotFoundOnServer,
            "unexpected error closing an unknown session: {err}"
        );

        anyhow::Ok(())
    }
    .await
    .unwrap();
}
