//! The script store (fyde-lab/store) this server reads scripts and icons
//! from: its URL is `FYDE_STORE_URL`. Only approved scripts are ever seen
//! here, at their approved version; everything about writing and reviewing
//! them happens in the store itself.

mod http;

pub use http::HttpStoreClient;
#[cfg(test)]
use mockall::automock;

use std::collections::HashMap;
use std::time::SystemTime;

use async_trait::async_trait;
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
#[error("script store error: {0}")]
pub struct StoreError(pub String);

pub type Result<T> = std::result::Result<T, StoreError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreParameterType {
    String,
    Number,
    Boolean,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreParameterChoice {
    pub value: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreParameter {
    pub label: String,
    pub placeholder: String,
    pub parameter_type: StoreParameterType,
    pub required: bool,
    pub secret: bool,
    pub choices: Vec<StoreParameterChoice>,
}

/// A script as the store serves it: at its approved version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreScript {
    pub id: Uuid,
    pub name: String,
    pub version: u64,
    /// When that version was approved.
    pub last_updated: SystemTime,
    pub description: String,
    pub short_description: String,
    pub allowed_domains: Vec<String>,
    pub script_type: String,
    pub parameters: HashMap<String, StoreParameter>,
    pub icon_id: Option<Uuid>,
    pub uses_browser: bool,
    /// The Lua source, only from [`StoreClient::fetch_script`].
    pub source: Option<String>,
}

#[cfg_attr(test, automock)]
#[async_trait]
pub trait StoreClient: Send + Sync {
    /// Every script the store serves, without sources, most recently
    /// approved first.
    async fn list_scripts(&self) -> Result<Vec<StoreScript>>;

    /// One script with its source, or `None` if the store serves none with
    /// this id.
    async fn fetch_script(&self, id: Uuid) -> Result<Option<StoreScript>>;

    /// An icon's image, or `None` if the store has none with this id.
    async fn fetch_icon(&self, id: Uuid) -> Result<Option<Vec<u8>>>;
}

/// A script as a fake store serves it, for tests: a scraper with no
/// parameters, updated at `last_updated` (Unix seconds).
#[cfg(test)]
pub(crate) fn fake_store_script(name: &str, last_updated: u64) -> StoreScript {
    StoreScript {
        id: Uuid::now_v7(),
        name: name.to_string(),
        version: 1,
        last_updated: std::time::UNIX_EPOCH + std::time::Duration::from_secs(last_updated),
        description: format!("{name}, described"),
        short_description: format!("{name}, briefly"),
        allowed_domains: Vec::new(),
        script_type: "scraper".to_string(),
        parameters: HashMap::new(),
        icon_id: None,
        uses_browser: false,
        source: None,
    }
}

/// The source [`fake_store`] serves every script with.
#[cfg(test)]
pub(crate) const FAKE_SOURCE: &str = "return { run = function(parameters) end }";

/// A store serving `scripts` (each with [`FAKE_SOURCE`] when fetched
/// alone) and no icon, as often as it's asked.
#[cfg(test)]
pub(crate) fn fake_store(scripts: Vec<StoreScript>) -> MockStoreClient {
    let mut store = MockStoreClient::new();
    let listed = scripts.clone();
    store
        .expect_list_scripts()
        .returning(move || Ok(listed.clone()));
    store.expect_fetch_script().returning(move |id| {
        Ok(scripts
            .iter()
            .find(|script| script.id == id)
            .cloned()
            .map(|script| StoreScript {
                source: Some(FAKE_SOURCE.to_string()),
                ..script
            }))
    });
    store.expect_fetch_icon().returning(|_| Ok(None));
    store
}
