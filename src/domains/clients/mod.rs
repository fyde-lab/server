mod grpc_handler;
mod models;
mod service;
mod storage_postgres;

pub use grpc_handler::{PATH_PREFIX, server};
#[cfg(test)]
pub(crate) use models::FakeClient;
pub use models::{Client, DeleteClient, GetClient, SetClient};
pub use service::DefaultClientsService;
pub use storage_postgres::PostgresClientsStorage;

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;

#[derive(Debug, thiserror::Error)]
pub enum ClientsError {
    #[error("storage error: {0}")]
    Storage(String),
    /// What wasn't found, e.g. "client not found".
    #[error("{0}")]
    NotFound(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
}

pub type Result<T> = std::result::Result<T, ClientsError>;

/// The registry of client applications known to talk to this server (the
/// Android, iOS and desktop apps, the CLI, ...). The ones that exist today
/// are seeded by `migrations/0011_create_clients.sql`; admins manage the
/// rest at runtime.
///
/// Only admins may reach it: `tools::auth::AuthLayer` refuses every call to
/// its gRPC service (`clients.v1.ClientsService`) from a session whose user
/// isn't [`crate::domains::users::Role::Admin`], before it reaches a
/// handler. Nothing here re-checks the caller's role.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait ClientsService: Send + Sync {
    /// Lists every client, ordered by id.
    async fn list(&self) -> Result<Vec<Client>>;

    /// Fetches `input.id`. Fails with [`ClientsError::NotFound`] if it
    /// doesn't exist.
    async fn get(&self, input: GetClient) -> Result<Client>;

    /// Creates the client `input.id`, or replaces every field of the
    /// existing one, returning it as stored.
    async fn set(&self, input: SetClient) -> Result<Client>;

    /// Deletes `input.id`. Reports it uploaded keep its id (they don't
    /// reference the registry). Fails with [`ClientsError::NotFound`] if it
    /// doesn't exist.
    async fn delete(&self, input: DeleteClient) -> Result<()>;
}
