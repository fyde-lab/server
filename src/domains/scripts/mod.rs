mod grpc_handler;
mod models;
mod service;
mod storage_postgres;

pub use grpc_handler::server;
pub use models::{
    CountAccountEnabledScripts, DeleteScript, DeleteUserScripts, EnableScript, FetchScript,
    ListPublicScripts, ListScripts, ListUserScripts, NewScript, Script, ScriptMetadata,
    ScriptMetadataPage, ScriptParameter, ScriptParameterChoice, ScriptParameterType,
    ScriptSettings, ScriptsCursor, ScriptsPage, ScriptsStats, SetScriptVisibility, UpdateScript,
};
#[cfg(test)]
pub(crate) use models::{FakeScript, FakeScriptMetadata};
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

/// Manages scripts. Only admins write them (through `admin::AdminService`);
/// every signed-in user reads and enables them.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait ScriptsService: Send + Sync {
    /// Creates a new script at version 1. Fails with
    /// [`ScriptsError::InvalidInput`] if `script.icon_id` names no existing
    /// icon.
    async fn create(&self, script: NewScript) -> Result<Script>;

    /// Fetches `input.script_id` for `input.user_id`, or `None` if it
    /// doesn't exist or `input.user_id` may not see it: only a public
    /// script, one it owns, or one it has enabled (which it keeps running
    /// even once unpublished) is visible to a user. A hidden script is
    /// indistinguishable from a missing one.
    async fn fetch_for_user(&self, input: FetchScript) -> Result<Option<Script>>;

    /// Enables `input.script_id` for `input.user_id`. Enabling an
    /// already-enabled script is a no-op. Otherwise, fails with
    /// [`ScriptsError::NotFound`] if the script doesn't exist or is neither
    /// public nor owned by `input.user_id`, and with
    /// [`ScriptsError::QuotaExceeded`] if `input.user_id`'s account already
    /// has as many scripts enabled as its plan allows.
    async fn enable(&self, input: EnableScript) -> Result<()>;

    /// Disables `script_id` for `user_id`. Disabling a script that isn't
    /// enabled is a no-op.
    async fn disable(&self, user_id: Uuid, script_id: Uuid) -> Result<()>;

    /// Updates the script identified by `update`'s id, whoever owns it,
    /// incrementing its version. Fails with [`ScriptsError::NotFound`] if it
    /// doesn't exist, and [`ScriptsError::InvalidInput`] if `update.icon_id`
    /// names no existing icon or `update.type` isn't a known type.
    async fn update(&self, update: UpdateScript) -> Result<Script>;

    /// Lists the metadata of the scripts currently enabled for
    /// `input.user_id`, most recently enabled first, a page at a time.
    /// Fails with [`ScriptsError::InvalidInput`] if `input.page_token`
    /// isn't one a previous page returned.
    async fn list_enabled(&self, input: ListUserScripts) -> Result<ScriptMetadataPage>;

    /// Lists the metadata of every script marked public, regardless of who
    /// owns it or whether the caller has it enabled, most recently updated
    /// first, a page at a time. Fails with [`ScriptsError::InvalidInput`]
    /// if `input.page_token` isn't one a previous page returned.
    async fn list_public(&self, input: ListPublicScripts) -> Result<ScriptMetadataPage>;

    /// Lists every script, public or not, most recently updated first, a
    /// page at a time — see [`ListScripts`].
    async fn list_all(&self, input: ListScripts) -> Result<ScriptsPage>;

    /// Publishes or unpublishes `input.script_id`, whoever owns it, without
    /// changing its version. Fails with [`ScriptsError::NotFound`] if it
    /// doesn't exist.
    async fn set_public(&self, input: SetScriptVisibility) -> Result<()>;

    /// Deletes `input.script_id`, whoever owns it, disabling it for every
    /// user that had it enabled. Fails with [`ScriptsError::NotFound`] if it
    /// doesn't exist.
    async fn delete(&self, input: DeleteScript) -> Result<()>;

    /// Disables every script `input.user_id` has enabled, and deletes every
    /// script it owns (disabling them for every user that had them enabled),
    /// returning how many scripts were deleted.
    async fn delete_all_for_user(&self, input: DeleteUserScripts) -> Result<u64>;

    /// Counts every script, and how many of them are public.
    async fn stats(&self) -> Result<ScriptsStats>;

    /// Counts the scripts enabled across every user of `input.account_id`,
    /// the figure its plan's `max_scripts` bounds.
    async fn count_enabled_for_account(&self, input: CountAccountEnabledScripts) -> Result<u64>;
}
