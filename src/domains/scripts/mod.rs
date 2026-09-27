mod models;
mod service;
mod storage_sqlite;

#[cfg(test)]
pub(crate) use models::FakeScript;
pub use models::{NewScript, Script};
pub use service::DefaultScriptsService;
pub use storage_sqlite::SqliteScriptsStorage;

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use uuid::Uuid;

use crate::domains::users::User;

#[derive(Debug, thiserror::Error)]
pub enum ScriptsError {
    #[error("storage error: {0}")]
    Storage(String),
}

pub type Result<T> = std::result::Result<T, ScriptsError>;

/// Manages user-authored scripts.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait ScriptsService: Send + Sync {
    /// Creates a new script at version 1.
    async fn create(&self, script: NewScript) -> Result<Script>;

    /// Fetches the script matching `id`, or `None` if it doesn't exist.
    async fn fetch_by_id(&self, id: Uuid) -> Result<Option<Script>>;

    /// Enables `script` for `user`. Enabling an already-enabled script is a
    /// no-op.
    async fn enable(&self, user: &User, script: &Script) -> Result<()>;

    /// Disables `script` for `user`. Disabling a script that isn't enabled
    /// is a no-op.
    async fn disable(&self, user: &User, script: &Script) -> Result<()>;
}
