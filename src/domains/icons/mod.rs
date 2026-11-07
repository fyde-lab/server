mod grpc_handler;
mod models;
mod service;
mod storage_postgres;

pub use grpc_handler::server;
#[cfg(test)]
pub(crate) use models::FakeIcon;
pub use models::{CheckIconExists, CreateIcon, FetchIcon, Icon, ReleaseUserIcons};
pub use service::DefaultIconsService;
pub use storage_postgres::PostgresIconsStorage;

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;

use crate::tools::transactor::TransactorError;

#[derive(Debug, thiserror::Error)]
pub enum IconsError {
    #[error("storage error: {0}")]
    Storage(String),
    #[error("icon not found")]
    NotFound,
    #[error("invalid input: {0}")]
    InvalidInput(String),
}

pub type Result<T> = std::result::Result<T, IconsError>;

impl From<TransactorError> for IconsError {
    fn from(err: TransactorError) -> Self {
        IconsError::Storage(format!("transaction failed: {err}"))
    }
}

/// Stores the images shown for other entities (e.g. a script's icon), each
/// under its own id, so those entities only carry the id. An icon never
/// changes once created, which lets clients cache it by id for good.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait IconsService: Send + Sync {
    /// Stores `input.content` as an icon created by `input.created_by`. If an
    /// icon with the very same content already exists, returns it instead of
    /// storing a copy (keeping its original creator). Fails
    /// with [`IconsError::InvalidInput`] if the content is empty or larger
    /// than [`models::MAX_ICON_SIZE`].
    async fn create(&self, input: CreateIcon) -> Result<Icon>;

    /// Fetches the icon matching `input.icon_id`. Fails with
    /// [`IconsError::NotFound`] if it doesn't exist.
    async fn fetch(&self, input: FetchIcon) -> Result<Icon>;

    /// Whether an icon matching `input.icon_id` exists, without loading its
    /// content.
    async fn exists(&self, input: CheckIconExists) -> Result<bool>;

    /// Lets go of every icon `input.user_id` created, so the user can be
    /// deleted: deletes those no script shows anymore, and makes the owner
    /// of a script showing each other one its creator instead (icons are
    /// shared by content, so another user's script can show one this user
    /// uploaded first). Returns how many were deleted. Call it once the
    /// user's own scripts are gone, in the same unit of work as the rest of
    /// the deletion.
    async fn release_all_for_user(&self, input: ReleaseUserIcons) -> Result<u64>;
}
