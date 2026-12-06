use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use sqlx::{PgPool, Row};

use crate::tools::transactor::{self, Connection};

use super::{Client, ClientsError, Result};

fn storage_err(context: &str, err: impl std::fmt::Display) -> ClientsError {
    ClientsError::Storage(format!("{context}: {err}"))
}

/// Low-level persistence operations for clients, independent of any
/// business logic.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait ClientsStorage: Send + Sync {
    /// Lists every client, ordered by id.
    async fn list(&self) -> Result<Vec<Client>>;

    /// Fetches a client by id, or `None` if it doesn't exist.
    async fn fetch_by_id(&self, id: &str) -> Result<Option<Client>>;

    /// Inserts `client`, or overwrites every field of the existing row with
    /// the same id.
    async fn upsert(&self, client: &Client) -> Result<()>;

    /// Deletes the client `id`, returning whether one was actually deleted.
    async fn delete(&self, id: &str) -> Result<bool>;
}

/// A [`ClientsStorage`] backed by a Postgres database.
pub struct PostgresClientsStorage {
    pool: PgPool,
}

impl PostgresClientsStorage {
    /// `pool` is expected to already have the `clients` table migrated (and
    /// seeded) onto it (see [`crate::tools::postgres::connect`]), and to be
    /// shared with the other storages persisting to the same Postgres
    /// database.
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The connection every query in this storage runs on — see
    /// [`transactor::acquire`] for why it isn't `self.pool` directly.
    async fn connection(&self) -> Result<Connection> {
        transactor::acquire(&self.pool)
            .await
            .map_err(|err| storage_err("failed to acquire a database connection", err))
    }
}

#[async_trait]
impl ClientsStorage for PostgresClientsStorage {
    async fn list(&self) -> Result<Vec<Client>> {
        let mut conn = self.connection().await?;
        let rows = sqlx::query(
            "SELECT id, display_name, source_url, contact_email FROM clients ORDER BY id",
        )
        .fetch_all(&mut *conn)
        .await
        .map_err(|err| storage_err("failed to list clients", err))?;

        rows.into_iter().map(row_to_client).collect()
    }

    async fn fetch_by_id(&self, id: &str) -> Result<Option<Client>> {
        let mut conn = self.connection().await?;
        let row = sqlx::query(
            "SELECT id, display_name, source_url, contact_email FROM clients WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|err| storage_err("failed to fetch client", err))?;

        row.map(row_to_client).transpose()
    }

    async fn upsert(&self, client: &Client) -> Result<()> {
        let mut conn = self.connection().await?;
        sqlx::query(
            "INSERT INTO clients (id, display_name, source_url, contact_email) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (id) DO UPDATE SET \
                 display_name = EXCLUDED.display_name, \
                 source_url = EXCLUDED.source_url, \
                 contact_email = EXCLUDED.contact_email",
        )
        .bind(&client.id)
        .bind(&client.display_name)
        .bind(&client.source_url)
        .bind(&client.contact_email)
        .execute(&mut *conn)
        .await
        .map_err(|err| storage_err("failed to upsert client", err))?;

        Ok(())
    }

    async fn delete(&self, id: &str) -> Result<bool> {
        let mut conn = self.connection().await?;
        let result = sqlx::query("DELETE FROM clients WHERE id = $1")
            .bind(id)
            .execute(&mut *conn)
            .await
            .map_err(|err| storage_err("failed to delete client", err))?;

        Ok(result.rows_affected() > 0)
    }
}

fn row_to_client(row: sqlx::postgres::PgRow) -> Result<Client> {
    let decode_err = |err| storage_err("failed to decode client row", err);
    Ok(Client {
        id: row.try_get("id").map_err(decode_err)?,
        display_name: row.try_get("display_name").map_err(decode_err)?,
        source_url: row.try_get("source_url").map_err(decode_err)?,
        contact_email: row.try_get("contact_email").map_err(decode_err)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::clients::FakeClient;
    use crate::tools::postgres::TestDatabase;

    async fn storage() -> (PostgresClientsStorage, TestDatabase) {
        let pool = TestDatabase::create().await.unwrap();
        (PostgresClientsStorage::new(pool.clone()), pool)
    }

    #[tokio::test]
    async fn the_existing_clients_are_seeded() {
        let (storage, _pool) = storage().await;

        let clients = storage.list().await.unwrap();

        let ids: Vec<&str> = clients.iter().map(Client::id).collect();
        assert_eq!(
            ids,
            vec!["fyde-android", "fyde-cli", "fyde-desktop", "fyde-ios"]
        );
    }

    #[tokio::test]
    async fn the_cli_client_is_seeded() {
        let (storage, _pool) = storage().await;

        let client = storage.fetch_by_id("fyde-cli").await.unwrap();

        assert_eq!(
            client,
            Some(
                FakeClient::new()
                    .with_id("fyde-cli")
                    .with_display_name("Fyde CLI")
                    .with_source_url("https://github.com/fyde-lab/cli")
                    .with_contact_email("contact@fyde-lab.dev")
                    .build()
            )
        );
    }

    #[tokio::test]
    async fn fetching_an_unknown_client_returns_none() {
        let (storage, _pool) = storage().await;

        let client = storage.fetch_by_id("fyde-tv").await.unwrap();

        assert_eq!(client, None);
    }

    #[tokio::test]
    async fn upsert_inserts_a_new_client() {
        let (storage, _pool) = storage().await;
        let client = FakeClient::new().build();

        storage.upsert(&client).await.unwrap();

        assert_eq!(
            storage.fetch_by_id(client.id()).await.unwrap(),
            Some(client)
        );
        assert_eq!(storage.list().await.unwrap().len(), 5);
    }

    #[tokio::test]
    async fn upsert_overwrites_an_existing_client() {
        let (storage, _pool) = storage().await;
        let client = FakeClient::new().with_id("fyde-cli").build();

        storage.upsert(&client).await.unwrap();

        assert_eq!(storage.fetch_by_id("fyde-cli").await.unwrap(), Some(client));
        assert_eq!(storage.list().await.unwrap().len(), 4);
    }

    #[tokio::test]
    async fn deletes_a_client() {
        let (storage, _pool) = storage().await;

        assert!(storage.delete("fyde-cli").await.unwrap());

        assert_eq!(storage.fetch_by_id("fyde-cli").await.unwrap(), None);
        assert!(!storage.delete("fyde-cli").await.unwrap());
    }
}
