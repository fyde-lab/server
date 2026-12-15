//! End-to-end coverage that the attributes a user defines on top of the
//! defaults sync between their devices through the changelog — the server
//! holds no attribute definition, only the client-encrypted events — driven
//! through `fyde-sdk`'s public API against a real server (see
//! `tests/common/mod.rs`).

// Helpers outside #[test] fns panic on failure too.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::Duration;

use anyhow::Context as _;
use fyde_sdk::{AttributeDefinition, AttributeType, Client, ClientConfig, SetAttributeRequest};
use serial_test::serial;

use common::{TEST_PASSWORD, TestServer, random_username, wait_for};

/// How long a definition set on one device may take to be listed on
/// another: one changelog round trip.
const SYNC_TIMEOUT: Duration = Duration::from_secs(5);

/// An in-memory device of its own: each gets its own `client_name`, so the
/// two never share local state.
async fn device(url: &str, name: &str) -> Client {
    Client::init(ClientConfig {
        url: url.to_string(),
        store_url: "http://127.0.0.1:9".to_string(),
        client_name: name.to_string(),
        storage: fyde_sdk::Storage::Memory,
        // Nothing here runs an on-device model, so nothing is ever
        // downloaded there.
        models_dir: std::env::temp_dir().join("fyde-server-test-models"),
        background_jobs: fyde_sdk::BackgroundJobs::default(),
        log_level: fyde_sdk::LogLevel::Off,
        on_log: None,
        on_document_change: None,
        on_scraper_progress: None,
        on_scraper_question: None,
        browser_engine: None,
    })
    .await
    .expect("failed to connect a device to the test server")
}

/// The definition of the user's own named `name` that `client` lists, if
/// any (the defaults never are one).
async fn own_definition(client: &Client, name: &str) -> Option<AttributeDefinition> {
    client
        .attributes()
        .list()
        .await
        .expect("failed to list attributes")
        .into_iter()
        .find(|definition| definition.name() == name && !definition.is_default())
}

// `#[serial(e2e)]`: see CLAUDE.md's "must run serially" note under Testing.
#[tokio::test]
#[serial(e2e)]
async fn the_users_own_attributes_sync_between_their_devices() {
    fyde_sdk::use_in_process_keystore_for_tests().expect("failed to swap in a test keystore");
    let server = TestServer::start();
    let username = random_username();

    let laptop = device(server.url(), "laptop").await;
    laptop
        .users()
        .create(&username, TEST_PASSWORD, "laptop", false)
        .await
        .context("failed to create account")
        .unwrap();

    // Defaults need no sync: they're compiled into the SDK.
    let defaults = laptop.attributes().list().await.unwrap();
    assert_eq!(
        defaults.len(),
        fyde_sdk::default_attributes().len(),
        "a new account lists exactly the defaults"
    );

    laptop
        .attributes()
        .set(SetAttributeRequest {
            name: "warranty_end".to_string(),
            r#type: AttributeType::Date,
            description: "When the warranty ends".to_string(),
        })
        .await
        .context("failed to define an attribute")
        .unwrap();
    // Listed once its event is consumed back, on this device too.
    wait_for(SYNC_TIMEOUT, || async {
        own_definition(&laptop, "warranty_end").await
    })
    .await;

    // A second device replays it from the account's changelog.
    let phone = device(server.url(), "phone").await;
    phone
        .users()
        .login(&username, TEST_PASSWORD, "phone", false, None)
        .await
        .context("failed to log in on a second device")
        .unwrap();
    let synced = wait_for(SYNC_TIMEOUT, || async {
        own_definition(&phone, "warranty_end").await
    })
    .await;
    assert_eq!(synced.r#type(), AttributeType::Date);
    assert_eq!(synced.description(), "When the warranty ends");

    // Redefining it on the phone reaches the laptop, live.
    phone
        .attributes()
        .set(SetAttributeRequest {
            name: "warranty_end".to_string(),
            r#type: AttributeType::Date,
            description: "The last day the warranty covers".to_string(),
        })
        .await
        .context("failed to redefine the attribute")
        .unwrap();
    wait_for(SYNC_TIMEOUT, || async {
        own_definition(&laptop, "warranty_end")
            .await
            .filter(|definition| definition.description() == "The last day the warranty covers")
    })
    .await;

    // So does its removal from the laptop, on the phone.
    laptop
        .attributes()
        .remove("warranty_end")
        .await
        .context("failed to remove the attribute")
        .unwrap();
    wait_for(SYNC_TIMEOUT, || async {
        own_definition(&phone, "warranty_end")
            .await
            .is_none()
            .then_some(())
    })
    .await;

    // A default can be neither redefined nor removed.
    let err = phone.attributes().remove("net_pay").await.unwrap_err();
    assert_eq!(err.code(), fyde_sdk::ErrorCode::DefaultAttribute);
}
