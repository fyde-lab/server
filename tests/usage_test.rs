//! End-to-end coverage of the usage report: a freshly registered user
//! sees its own limits and usage, which grows as it
//! stores documents, driven through
//! `fyde-sdk`'s public API against a real server (see `tests/common/mod.rs`).

// Helpers outside #[test] fns panic on failure too.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use anyhow::{Context as _, ensure};
use fyde_sdk::{Client, ClientConfig, LogLevel, Storage, UploadRequest};
use serial_test::serial;

use common::{TEST_PASSWORD, TestServer, random_username, write_temp_pdf};

async fn client(server: &TestServer) -> Client {
    Client::init(ClientConfig {
        url: server.url().to_string(),
        client_name: "test".to_string(),
        storage: Storage::Memory,
        // Nothing here runs an on-device model, so nothing is ever
        // downloaded there.
        models_dir: std::env::temp_dir().join("fyde-server-test-models"),
        attribute_model_idle_timeout: None,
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
async fn a_user_reports_its_own_limits_and_usage() {
    let server = TestServer::start();
    let device = client(&server).await;

    async {
        // The first user ever registered is the admin, with the admin
        // limits: register a second one, with the default limits.
        device
            .users()
            .create(&random_username(), TEST_PASSWORD, "admin-device", false)
            .await
            .context("failed to create the admin")?;
        device
            .users()
            .logout()
            .await
            .context("failed to log out the admin")?;
        device
            .users()
            .create(&random_username(), TEST_PASSWORD, "laptop", false)
            .await
            .context("failed to create the user")?;

        let usage = device
            .usage()
            .get_usage()
            .await
            .context("failed to get the user's usage")?;

        ensure!(usage.max_sessions() == 1, "unexpected max_sessions");
        ensure!(usage.max_scripts() == 5, "unexpected max_scripts");
        ensure!(usage.max_size() == 5 * 1024 * 1024, "unexpected max_size");
        ensure!(usage.open_sessions() == 1, "unexpected open_sessions");
        ensure!(usage.enabled_scripts() == 0, "unexpected enabled_scripts");
        ensure!(usage.total_size() == 0, "unexpected total_size");

        let file = write_temp_pdf("counted against the user's quota");
        device
            .documents()
            .upload(UploadRequest::from_path(file.path()))
            .await
            .context("failed to upload a document")?;
        let usage = device
            .usage()
            .get_usage()
            .await
            .context("failed to get the user's usage after an upload")?;
        ensure!(usage.total_size() > 0, "the upload wasn't counted");

        anyhow::Ok(())
    }
    .await
    .unwrap();
}
