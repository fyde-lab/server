mod grpc_handler;
mod models;
mod service;
mod storage_postgres;

pub use grpc_handler::server;
pub use models::{
    CountScriptEnabledBy, CountUserEnabledScripts, DeleteUserScripts, ListPublicScripts,
    ListScripts, ListUserScripts, Script, ScriptMetadata, ScriptMetadataPage, ScriptParameter,
    ScriptParameterChoice, ScriptParameterType, ScriptSettings, ScriptsCursor, ScriptsPage,
    ScriptsStats,
};
#[cfg(test)]
pub(crate) use models::{FakeScript, FakeScriptMetadata};
pub use service::DefaultScriptsService;
pub use storage_postgres::PostgresScriptsStorage;

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use uuid::Uuid;

use crate::tools::store::StoreError;
use crate::tools::transactor::TransactorError;

#[derive(Debug, thiserror::Error)]
pub enum ScriptsError {
    #[error("storage error: {0}")]
    Storage(String),
    #[error("script not found")]
    NotFound,
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("quota exceeded: {0}")]
    QuotaExceeded(String),
}

pub type Result<T> = std::result::Result<T, ScriptsError>;

impl From<StoreError> for ScriptsError {
    fn from(err: StoreError) -> Self {
        ScriptsError::Storage(err.to_string())
    }
}

impl From<TransactorError> for ScriptsError {
    fn from(err: TransactorError) -> Self {
        ScriptsError::Storage(err.to_string())
    }
}

/// Serves the scripts the store (`tools::store`) approved, and keeps which
/// of them each user enabled. Scripts are written and reviewed in the store
/// only: nothing here changes one.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait ScriptsService: Send + Sync {
    /// Fetches the script matching `id`, with its source, or `None` if the
    /// store serves none with this id.
    async fn fetch_by_id(&self, id: Uuid) -> Result<Option<Script>>;

    /// Enables `script_id` for `user_id`. Enabling an already-enabled
    /// script is a no-op. Otherwise, fails with [`ScriptsError::NotFound`]
    /// if the store serves no such script, and with
    /// [`ScriptsError::QuotaExceeded`] if `user_id` already has as many
    /// scripts enabled as its quotas allow (`users::UserLimits::max_scripts`).
    async fn enable(&self, user_id: Uuid, script_id: Uuid) -> Result<()>;

    /// Disables `script_id` for `user_id`. Disabling a script that isn't
    /// enabled is a no-op.
    async fn disable(&self, user_id: Uuid, script_id: Uuid) -> Result<()>;

    /// Lists the metadata of the scripts currently enabled for
    /// `input.user_id`, most recently enabled first, a page at a time. An
    /// enabled script the store no longer serves is left out, so a page may
    /// hold fewer scripts than asked for and still have a next one. Fails
    /// with [`ScriptsError::InvalidInput`] if `input.page_token` isn't one
    /// a previous page returned.
    async fn list_enabled(&self, input: ListUserScripts) -> Result<ScriptMetadataPage>;

    /// Lists the metadata of every script the store serves, regardless of
    /// whether the caller has it enabled, most recently updated first, a
    /// page at a time. Fails with [`ScriptsError::InvalidInput`] if
    /// `input.page_token` isn't one a previous page returned.
    async fn list_public(&self, input: ListPublicScripts) -> Result<ScriptMetadataPage>;

    /// Lists the scripts the store serves, most recently updated first, a
    /// page at a time, filtered as [`ListScripts`] says.
    async fn list_all(&self, input: ListScripts) -> Result<ScriptsPage>;

    /// Disables every script `input.user_id` has enabled, returning how many
    /// were.
    async fn delete_all_for_user(&self, input: DeleteUserScripts) -> Result<u64>;

    /// Counts the scripts the store serves (all of them public).
    async fn stats(&self) -> Result<ScriptsStats>;

    /// Counts the scripts `input.user_id` has enabled, the figure its
    /// `users::UserLimits::max_scripts` bounds.
    async fn count_enabled_for_user(&self, input: CountUserEnabledScripts) -> Result<u64>;

    /// Counts the users who have `input.script_id` enabled.
    async fn count_enabled_by(&self, input: CountScriptEnabledBy) -> Result<u64>;
}
