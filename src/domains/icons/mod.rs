mod grpc_handler;
mod models;
mod service;

pub use grpc_handler::server;

pub use models::{FetchIcon, Icon};
pub use service::DefaultIconsService;

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;

use crate::tools::store::StoreError;

#[derive(Debug, thiserror::Error)]
pub enum IconsError {
    #[error("storage error: {0}")]
    Storage(String),
    #[error("icon not found")]
    NotFound,
}

pub type Result<T> = std::result::Result<T, IconsError>;

impl From<StoreError> for IconsError {
    fn from(err: StoreError) -> Self {
        IconsError::Storage(err.to_string())
    }
}

/// Serves the images shown for scripts, each under its own id, from the
/// store (`tools::store`), which is where they're created. An icon never
/// changes once created, which lets clients cache it by id for good.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait IconsService: Send + Sync {
    /// Fetches the icon matching `input.icon_id`. Fails with
    /// [`IconsError::NotFound`] if the store has none with this id.
    async fn fetch(&self, input: FetchIcon) -> Result<Icon>;
}
