//! End-to-end coverage of recovery keys: generating one, recovering the
//! account with it after the password is forgotten (documents stay
//! readable, since the master key is recovered), regenerating it, and
//! deleting it — driven through `fyde-sdk`'s public API against a real
//! server (see `tests/common/mod.rs`).

// Helpers outside #[test] fns panic on failure too.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Mutex;
use std::time::Duration;

use anyhow::{Context as _, ensure};
use fyde_sdk::{ErrorCode, LoginOutcome, UploadRequest};
use serial_test::serial;

use common::{Scenario, TEST_PASSWORD, build_pdf, random_username, wait_for, write_temp_pdf};

const NEW_PASSWORD: &str = "a brand new passphrase, never written down";

// `#[serial(e2e)]`: this suite must not run concurrently with any other
// `tests/` suite — see CLAUDE.md's "must run serially" note under
// Testing.
#[tokio::test]
#[serial(e2e)]
async fn recovery_key_lifecycle() {
    let scenario = Scenario::start().await;
    let username = random_username();
    let document_id = Mutex::new(None);
    let recovery_key = Mutex::new(String::new());

    scenario
        .step("create account and upload a document", || async {
            scenario
                .client
                .users()
                .create(&username, TEST_PASSWORD, "e2e-recovery-device", false)
                .await
                .context("failed to create account")?;
            let file = write_temp_pdf("recover me");
            let id = scenario
                .client
                .documents()
                .upload(UploadRequest::from_path(file.path()))
                .await
                .context("failed to upload")?;
            *document_id.lock().unwrap() = Some(id);
            Ok(())
        })
        .await;

    scenario
        .step("a new account has no recovery key", || async {
            let status = scenario.client.users().recovery_key_status().await?;
            ensure!(
                status.is_none(),
                "unexpected recovery key status {status:?}"
            );
            Ok(())
        })
        .await;

    scenario
        .step("generate a recovery key", || async {
            let key = scenario
                .client
                .users()
                .generate_recovery_key()
                .await
                .context("failed to generate recovery key")?;
            ensure!(key.split(' ').count() == 24, "expected 24 words: {key}");
            *recovery_key.lock().unwrap() = key;
            let status = scenario.client.users().recovery_key_status().await?;
            ensure!(
                status.is_some(),
                "the recovery key should be reported set up"
            );
            Ok(())
        })
        .await;

    scenario
        .step("log out, forgetting the password", || async {
            scenario.client.users().logout().await?;
            Ok(())
        })
        .await;

    scenario
        .step("a wrong recovery key is rejected", || async {
            let other_key = {
                // A valid mnemonic, just not this account's.
                let words = ["abandon"; 23].join(" ");
                format!("{words} art")
            };
            let err = scenario
                .client
                .users()
                .recover_account(&username, &other_key, NEW_PASSWORD, "device", false)
                .await
                .err()
                .context("recovering with another key should fail")?;
            ensure!(
                err.code() == ErrorCode::InvalidRecoveryKey,
                "unexpected error: {err}"
            );
            Ok(())
        })
        .await;

    scenario
        .step(
            "recover the account, typed back in uppercase, with a new password",
            || async {
                let key = recovery_key.lock().unwrap().to_uppercase();
                scenario
                    .client
                    .users()
                    .recover_account(&username, &key, NEW_PASSWORD, "recovered-device", false)
                    .await
                    .context("failed to recover the account")?;
                Ok(())
            },
        )
        .await;

    scenario
        .step("documents are readable again after recovery", || async {
            let id = document_id
                .lock()
                .unwrap()
                .context("no uploaded document")?;
            let document = wait_for(Duration::from_secs(5), || async {
                scenario.client.documents().get(id).await.ok()?
            })
            .await;
            ensure!(
                document.content() == build_pdf("recover me").as_slice(),
                "recovered document content doesn't match what was uploaded"
            );
            Ok(())
        })
        .await;

    scenario
        .step("only the new password logs in afterwards", || async {
            scenario.client.users().logout().await?;
            let err = scenario
                .client
                .users()
                .login(&username, TEST_PASSWORD, "device", false, None)
                .await
                .err()
                .context("the old password should no longer work")?;
            ensure!(
                matches!(
                    err.code(),
                    ErrorCode::InvalidCredentials | ErrorCode::Unauthenticated
                ),
                "unexpected error with the old password: {err}"
            );
            let outcome = scenario
                .client
                .users()
                .login(&username, NEW_PASSWORD, "device", false, None)
                .await
                .context("failed to log in with the new password")?;
            ensure!(
                matches!(outcome, LoginOutcome::LoggedIn { .. }),
                "unexpected login outcome {outcome:?}"
            );
            Ok(())
        })
        .await;

    scenario
        .step(
            "regenerating the recovery key revokes the previous one",
            || async {
                let previous = recovery_key.lock().unwrap().clone();
                let regenerated = scenario.client.users().generate_recovery_key().await?;
                ensure!(regenerated != previous, "the key should change");
                scenario.client.users().logout().await?;
                let err = scenario
                    .client
                    .users()
                    .recover_account(&username, &previous, TEST_PASSWORD, "device", false)
                    .await
                    .err()
                    .context("the previous recovery key should no longer work")?;
                ensure!(
                    err.code() == ErrorCode::InvalidRecoveryKey,
                    "unexpected error: {err}"
                );
                scenario
                    .client
                    .users()
                    .recover_account(&username, &regenerated, TEST_PASSWORD, "device", false)
                    .await
                    .context("the regenerated recovery key should work")?;
                Ok(())
            },
        )
        .await;

    scenario
        .step(
            "a deleted recovery key no longer recovers anything",
            || async {
                let key = scenario.client.users().generate_recovery_key().await?;
                scenario.client.users().delete_recovery_key().await?;
                let status = scenario.client.users().recovery_key_status().await?;
                ensure!(
                    status.is_none(),
                    "unexpected recovery key status {status:?}"
                );
                scenario.client.users().logout().await?;
                let err = scenario
                    .client
                    .users()
                    .recover_account(&username, &key, NEW_PASSWORD, "device", false)
                    .await
                    .err()
                    .context("a deleted recovery key should no longer work")?;
                ensure!(
                    err.code() == ErrorCode::InvalidRecoveryKey,
                    "unexpected error: {err}"
                );
                Ok(())
            },
        )
        .await;
}
