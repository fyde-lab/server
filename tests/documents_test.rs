//! End-to-end coverage of the documents domain: a real server relaying
//! opaque, client-encrypted changelog events, driven entirely through
//! `fyde-sdk`'s public API, over the network. See `tests/common/mod.rs` for
//! how the server and clients are set up.
//!
//! The server has no documents domain of its own — everything here goes
//! through the changelog: `upload`/`update_name` publish encrypted events,
//! and `sync` consumes them back, decrypting and caching the result
//! locally for `get`/`list` to read. `sync` never returns on its own (it
//! retries forever, mirroring a long-lived client), so every test spawns
//! it in the background and polls for the effect it's waiting for instead
//! of awaiting it directly.

mod common;

use std::future::Future;
use std::io::Write as _;
use std::sync::Arc;
use std::time::Duration;

use fyde_sdk::{Client, Document};
use lopdf::content::{Content, Operation};
use lopdf::{Object, Stream, dictionary};

use common::{connect, register};

/// Builds a minimal, single-page PDF containing `text`. Mirrors
/// `fyde-sdk`'s own `transcript::tests::build_pdf` fixture, which is
/// private to that crate, so these tests have real PDF bytes to upload and
/// extract a transcript from.
fn build_pdf(text: &str) -> Vec<u8> {
    let mut doc = lopdf::Document::with_version("1.5");

    let pages_id = doc.new_object_id();

    let font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Courier",
    });
    let resources_id = doc.add_object(dictionary! {
        "Font" => dictionary! {
            "F1" => font_id,
        },
    });

    let content = Content {
        operations: vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 48.into()]),
            Operation::new("Td", vec![100.into(), 600.into()]),
            Operation::new("Tj", vec![Object::string_literal(text)]),
            Operation::new("ET", vec![]),
        ],
    };
    let content_id = doc.add_object(Stream::new(dictionary! {}, content.encode().unwrap()));

    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "Contents" => content_id,
    });

    let pages = dictionary! {
        "Type" => "Pages",
        "Kids" => vec![page_id.into()],
        "Count" => 1,
        "Resources" => resources_id,
        "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
    };
    doc.objects.insert(pages_id, Object::Dictionary(pages));

    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    doc.trailer.set("Root", catalog_id);

    let mut bytes = Vec::new();
    doc.save_to(&mut bytes).unwrap();
    bytes
}

/// Writes a real PDF containing `text` to a temporary file, for tests that
/// need a path to pass to `Service::upload`.
fn write_temp_pdf(text: &str) -> tempfile::NamedTempFile {
    let mut file = tempfile::Builder::new().suffix(".pdf").tempfile().unwrap();
    file.write_all(&build_pdf(text)).unwrap();
    file
}

/// Spawns `client`'s changelog sync loop in the background so documents
/// published through it (by itself or, since the changelog is shared,
/// another client) materialize in its local cache. Never joined: it only
/// stops when the test's `tokio` runtime is torn down at the end of the
/// test.
fn start_sync(client: Arc<Client>) {
    tokio::spawn(async move {
        let _ = client.documents().sync(Box::new(|_event| {})).await;
    });
}

/// Polls `predicate` every 50ms until it returns `Some`, or panics once
/// `timeout` elapses. Used to wait for a document to materialize locally
/// via a background `sync`, which has no other completion signal.
async fn wait_for<T, F, Fut>(timeout: Duration, mut predicate: F) -> T
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Option<T>>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(value) = predicate().await {
            return value;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "condition not met within {timeout:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_for_document(client: &Client, id: uuid::Uuid) -> Document {
    wait_for(Duration::from_secs(5), || async {
        client.documents().get(id).await.unwrap()
    })
    .await
}

#[tokio::test]
async fn upload_then_sync_makes_the_document_readable_locally() {
    let client = Arc::new(connect().await);
    register(&client).await;
    start_sync(client.clone());

    let file = write_temp_pdf("hello integration test");
    let id = client.documents().upload(file.path()).await.unwrap();

    let document = wait_for_document(&client, id).await;

    assert_eq!(document.id(), id);
    assert_eq!(
        document.content(),
        build_pdf("hello integration test").as_slice()
    );
    assert_eq!(document.metadata().content_type(), "application/pdf");
    assert_eq!(document.metadata().size(), document.content().len() as u64);
    assert!(
        document
            .metadata()
            .transcript()
            .contains("hello integration test")
    );
}

#[tokio::test]
async fn update_name_renames_the_document_once_synced() {
    let client = Arc::new(connect().await);
    register(&client).await;
    start_sync(client.clone());

    let file = write_temp_pdf("rename me");
    let id = client.documents().upload(file.path()).await.unwrap();
    let document = wait_for_document(&client, id).await;
    assert_ne!(document.metadata().name(), "renamed.pdf");

    client
        .documents()
        .update_name(document.metadata().clone(), "renamed.pdf".to_string())
        .await
        .unwrap();

    let renamed = wait_for(Duration::from_secs(5), || async {
        let document = client.documents().get(id).await.unwrap()?;
        (document.metadata().name() == "renamed.pdf").then_some(document)
    })
    .await;

    assert_eq!(renamed.metadata().name(), "renamed.pdf");
    // The original upload's name is untouched: only `name` changes.
    assert_eq!(
        renamed.metadata().original_name(),
        document.metadata().original_name()
    );
}

#[tokio::test]
async fn list_pages_through_documents_cached_by_sync() {
    let client = Arc::new(connect().await);
    register(&client).await;
    start_sync(client.clone());

    let first = client
        .documents()
        .upload(write_temp_pdf("first document").path())
        .await
        .unwrap();
    let second = client
        .documents()
        .upload(write_temp_pdf("second document").path())
        .await
        .unwrap();

    wait_for_document(&client, first).await;
    wait_for_document(&client, second).await;

    // The changelog is shared by every test in this binary, so `list`
    // (unfiltered, unlike `get`) may also contain documents from other
    // tests by the time both of ours have synced — only assert that ours
    // are present, not that they're the only ones.
    let mut seen_ids = Vec::new();
    let mut offset = 0i64;
    loop {
        let page = client.documents().list(offset, 50).await.unwrap();
        if page.is_empty() {
            break;
        }
        offset += page.len() as i64;
        seen_ids.extend(page.into_iter().map(|document| document.id()));
        if seen_ids.contains(&first) && seen_ids.contains(&second) {
            break;
        }
    }

    assert!(seen_ids.contains(&first));
    assert!(seen_ids.contains(&second));
}

#[tokio::test]
async fn upload_rejects_a_non_pdf_file() {
    let client = connect().await;
    register(&client).await;

    let mut file = tempfile::Builder::new().suffix(".txt").tempfile().unwrap();
    file.write_all(b"not a pdf").unwrap();

    let err = client.documents().upload(file.path()).await.unwrap_err();

    assert!(
        matches!(err, fyde_sdk::Error::UnsupportedDocumentExtension(ref ext) if ext.as_str() == "txt")
    );
}

#[tokio::test]
async fn upload_without_logging_in_fails_authentication() {
    let client = connect().await;

    let file = write_temp_pdf("no session");
    let err = client.documents().upload(file.path()).await.unwrap_err();

    assert!(err.to_string().contains("missing authorization token"));
}
