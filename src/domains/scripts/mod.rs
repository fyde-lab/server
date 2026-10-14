mod grpc_handler;
mod models;
mod service;
mod storage_postgres;

pub use grpc_handler::server;
#[cfg(test)]
pub(crate) use models::FakeScript;
pub use models::{NewScript, Script, ScriptSettings, ScriptsStats, UpdateScript};
pub use service::DefaultScriptsService;
pub use storage_postgres::PostgresScriptsStorage;

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use uuid::Uuid;

use crate::tools::transactor::TransactorError;

#[derive(Debug, thiserror::Error)]
pub enum ScriptsError {
    #[error("storage error: {0}")]
    Storage(String),
    #[error("script not found")]
    NotFound,
    #[error("user is not the owner of this script")]
    Forbidden,
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("quota exceeded: {0}")]
    QuotaExceeded(String),
}

pub type Result<T> = std::result::Result<T, ScriptsError>;

impl From<TransactorError> for ScriptsError {
    fn from(err: TransactorError) -> Self {
        ScriptsError::Storage(err.to_string())
    }
}

/// Manages user-authored scripts.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait ScriptsService: Send + Sync {
    /// Creates a new script at version 1.
    async fn create(&self, script: NewScript) -> Result<Script>;

    /// Fetches the script matching `id`, or `None` if it doesn't exist.
    async fn fetch_by_id(&self, id: Uuid) -> Result<Option<Script>>;

    /// Enables `script_id` for `user_id`. Enabling an already-enabled
    /// script is a no-op. Otherwise, fails with
    /// [`ScriptsError::QuotaExceeded`] if `user_id`'s account already has
    /// as many scripts enabled as its plan allows.
    async fn enable(&self, user_id: Uuid, script_id: Uuid) -> Result<()>;

    /// Disables `script_id` for `user_id`. Disabling a script that isn't
    /// enabled is a no-op.
    async fn disable(&self, user_id: Uuid, script_id: Uuid) -> Result<()>;

    /// Updates the script identified by `update`'s id, incrementing its
    /// version. Fails with [`ScriptsError::NotFound`] if it doesn't exist,
    /// and [`ScriptsError::Forbidden`] if `update.user_id` isn't its owner.
    async fn update(&self, update: UpdateScript) -> Result<Script>;

    /// Lists the scripts currently enabled for `user_id`.
    async fn list_enabled(&self, user_id: Uuid) -> Result<Vec<Script>>;

    /// Lists every script marked public, regardless of who owns it or
    /// whether the caller has it enabled.
    async fn list_public(&self) -> Result<Vec<Script>>;

    /// Counts every script, and how many of them are public.
    async fn stats(&self) -> Result<ScriptsStats>;
}
