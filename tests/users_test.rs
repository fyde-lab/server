//! End-to-end coverage of the users domain: a real server (auth
//! middleware, SQLite storage, OPAQUE crypto), driven entirely through
//! `fyde-sdk`'s public API, over the network. See `tests/common/mod.rs` for
//! how the server and clients are set up.

mod common;

use common::{TEST_PASSWORD, connect, random_username, register};

#[tokio::test]
async fn registering_a_new_account_opens_a_session() {
    let client = connect().await;

    let token = client
        .users()
        .create(&random_username(), TEST_PASSWORD, "integration-test-device")
        .await
        .unwrap();

    assert!(!token.is_empty());
}

#[tokio::test]
async fn registering_an_already_taken_username_fails() {
    let client = connect().await;
    let username = register(&client).await;

    let other_client = connect().await;
    let err = other_client
        .users()
        .create(&username, "a different password", "another-device")
        .await
        .unwrap_err();

    assert!(err.to_string().contains("username already taken"));
}

#[tokio::test]
async fn logging_in_with_correct_credentials_opens_a_new_session() {
    let client = connect().await;
    let username = register(&client).await;

    let other_client = connect().await;
    let token = other_client
        .users()
        .login(&username, TEST_PASSWORD, "another-device")
        .await
        .unwrap();

    assert!(!token.is_empty());
}

#[tokio::test]
async fn logging_in_with_the_wrong_password_fails() {
    let client = connect().await;
    let username = register(&client).await;

    let other_client = connect().await;
    let err = other_client
        .users()
        .login(&username, "the wrong password", "another-device")
        .await
        .unwrap_err();

    assert!(err.to_string().contains("invalid credentials"));
}

#[tokio::test]
async fn logging_in_with_an_unknown_username_fails() {
    let client = connect().await;

    let err = client
        .users()
        .login(&random_username(), TEST_PASSWORD, "device")
        .await
        .unwrap_err();

    assert!(err.to_string().contains("invalid credentials"));
}

#[tokio::test]
async fn logout_closes_the_session() {
    let client = connect().await;
    register(&client).await;

    // The session survived registration (`login`/further calls would
    // otherwise be unauthenticated); `logout` must close it without
    // erroring.
    client.users().logout().await.unwrap();
}

#[tokio::test]
async fn logout_without_an_open_session_is_a_no_op() {
    let client = connect().await;

    client.users().logout().await.unwrap();
}
