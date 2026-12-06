//! End-to-end coverage of attribute definitions: the defaults every user
//! starts with, defining one's own, and metadata updates being checked against them —
//! all driven through `fyde-sdk`'s public API against a real server (see
//! `tests/common/mod.rs`).

// Helpers outside #[test] fns panic on failure too.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::Duration;

use anyhow::{Context as _, ensure};
use fyde_sdk::{Attribute, AttributeType, ErrorCode, SetAttributeRequest, UploadRequest};
use serial_test::serial;

use common::{Scenario, TEST_PASSWORD, random_username, wait_for};

// `#[serial(e2e)]`: this suite must not run concurrently with any other
// `tests/` suite — see CLAUDE.md's "must run serially" note under
// Testing.
#[tokio::test]
#[serial(e2e)]
async fn attributes_lifecycle() {
    let scenario = Scenario::start().await;
    let username = random_username();

    scenario
        .step("create account", || async {
            scenario
                .client
                .users()
                .create(&username, TEST_PASSWORD, "e2e-test-device", false)
                .await
                .context("failed to create account")?;
            Ok(())
        })
        .await;

    scenario
        .step("a new user lists only the default attributes", || async {
            let definitions = scenario
                .client
                .attributes()
                .list()
                .await
                .context("failed to list attributes")?;

            ensure!(
                definitions.iter().all(|definition| definition.is_default()),
                "a new user already has attributes of its own: {definitions:?}"
            );
            let net_pay = definitions
                .iter()
                .find(|definition| definition.name() == "net_pay")
                .context("net_pay isn't among the default attributes")?;
            ensure!(
                net_pay.r#type() == AttributeType::Amount,
                "net_pay isn't an amount"
            );
            Ok(())
        })
        .await;

    scenario
        .step("a user defines an attribute of its own", || async {
            let definition = scenario
                .client
                .attributes()
                .set(SetAttributeRequest {
                    name: "warranty_end".to_string(),
                    r#type: AttributeType::Date,
                    description: "When the warranty ends".to_string(),
                })
                .await
                .context("failed to set attribute")?;
            ensure!(
                !definition.is_default(),
                "the user's attribute is marked default"
            );

            let definitions = scenario
                .client
                .attributes()
                .list()
                .await
                .context("failed to list attributes")?;
            let last = definitions.last().context("no attributes listed")?;
            ensure!(
                last == &definition,
                "the user's attribute isn't listed after the defaults: {definitions:?}"
            );
            Ok(())
        })
        .await;

    scenario
        .step("a user can't redefine a default attribute", || async {
            let result = scenario
                .client
                .attributes()
                .set(SetAttributeRequest {
                    name: "net_pay".to_string(),
                    r#type: AttributeType::Float,
                    description: String::new(),
                })
                .await;

            ensure!(result.is_err(), "redefining net_pay succeeded");
            Ok(())
        })
        .await;

    scenario
        .step(
            "a metadata update is checked against the user's definitions",
            || async {
                let file = common::write_temp_pdf("payslip");
                let id = scenario
                    .client
                    .documents()
                    .upload(UploadRequest::from_path(file.path()))
                    .await
                    .context("failed to upload document")?;
                let document = wait_for(Duration::from_secs(5), || async {
                    scenario.client.documents().get(id).await.ok()?
                })
                .await;

                let mut metadata = document.metadata().clone();
                metadata
                    .attributes
                    .insert("warranty_end".to_string(), Attribute::Integer(2027));
                let err = scenario
                    .client
                    .documents()
                    .update_metadata(metadata)
                    .await
                    .err()
                    .context("a metadata update with a mistyped attribute succeeded")?;
                ensure!(
                    err.code() == ErrorCode::InvalidAttribute,
                    "unexpected error: {err}"
                );

                let mut metadata = document.metadata().clone();
                metadata.attributes.insert(
                    "warranty_end".to_string(),
                    Attribute::Date("2027-03-01".to_string()),
                );
                scenario
                    .client
                    .documents()
                    .update_metadata(metadata)
                    .await
                    .context("failed to update a document with a well-typed attribute")?;
                Ok(())
            },
        )
        .await;
}
