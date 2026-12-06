mod grpc_handler;
mod models;
mod service;
mod storage_postgres;

pub use grpc_handler::server;
#[cfg(test)]
pub(crate) use models::FakeAttribute;
pub use models::{
    Attribute, AttributeType, DeleteUserAttributes, ListAttributes, ListOwnAttributes,
    MAX_USER_ATTRIBUTES, SetAttribute, SetDefaultAttribute,
};
pub use service::DefaultAttributesService;
pub use storage_postgres::PostgresAttributesStorage;

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;

use crate::tools::transactor::TransactorError;

#[derive(Debug, thiserror::Error)]
pub enum AttributesError {
    #[error("storage error: {0}")]
    Storage(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("already exists: {0}")]
    AlreadyExists(String),
    #[error("quota exceeded: {0}")]
    QuotaExceeded(String),
    /// The request is well-formed, but refused in the current state, e.g.
    /// changing a default attribute's type.
    #[error("{0}")]
    FailedPrecondition(String),
}

pub type Result<T> = std::result::Result<T, AttributesError>;

impl From<TransactorError> for AttributesError {
    fn from(err: TransactorError) -> Self {
        AttributesError::Storage(format!("transaction failed: {err}"))
    }
}

/// Manages the definitions of the attributes documents can carry — a
/// name, the type its values must have, and what it means — never their
/// values, which stay inside documents' client-encrypted metadata. Default
/// definitions are shared by every user; on top of them, each user can
/// define its own.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait AttributesService: Send + Sync {
    /// Lists every attribute `input.user_id` can use: the default ones, then
    /// its own, each group by name.
    async fn list(&self, input: ListAttributes) -> Result<Vec<Attribute>>;

    /// Defines an attribute for `input.user_id`, or redefines (type and
    /// description) the one it already has under the same name. Fails with
    /// [`AttributesError::InvalidInput`] for invalid input,
    /// [`AttributesError::AlreadyExists`] if a default attribute already has
    /// that name, and [`AttributesError::QuotaExceeded`] if the user already
    /// has [`MAX_USER_ATTRIBUTES`] attributes of its own.
    async fn set(&self, input: SetAttribute) -> Result<Attribute>;

    /// Deletes every attribute `input.user_id` defined, returning how many
    /// were deleted. Only called by `admin` deleting the user.
    async fn delete_all_for_user(&self, input: DeleteUserAttributes) -> Result<u64>;

    /// Lists only the attributes `input.user_id` defined, by name, without
    /// the defaults.
    async fn list_own(&self, input: ListOwnAttributes) -> Result<Vec<Attribute>>;

    /// Defines a default attribute, shared by every user, or changes the
    /// description of the existing default with the same name. Fails with
    /// [`AttributesError::InvalidInput`] for invalid input, and
    /// [`AttributesError::FailedPrecondition`] when changing an existing
    /// default's type (documents' encrypted metadata may hold values of
    /// the old one) or when a user already defined an attribute of its own
    /// under that name. Only called by `admin`.
    async fn set_default(&self, input: SetDefaultAttribute) -> Result<Attribute>;
}
