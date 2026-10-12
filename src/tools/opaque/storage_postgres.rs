use opaque_ke::ServerSetup;
use opaque_ke::rand::rngs::OsRng;
use sqlx::{PgPool, Row};

use super::service::FydeCipherSuite;
use super::{OpaqueError, Result};

fn storage_err(err: impl std::fmt::Display) -> OpaqueError {
    OpaqueError::Storage(err.to_string())
}

/// Loads the server's persistent OPAQUE setup material (its long-term key
/// exchange keypair and OPRF seed) from the single-row `opaque_server_setup`
/// table, generating and persisting a fresh one on first boot. Must stay
/// stable across restarts: every account's registration record and login
/// exchange is computed relative to it, so replacing it would lock out
/// every existing account. Idempotent under concurrent first-boot races
/// (`ON CONFLICT DO NOTHING` followed by a read-back), rather than assuming only
/// one server process ever calls this against a fresh database.
pub async fn load_or_create_server_setup(pool: &PgPool) -> Result<ServerSetup<FydeCipherSuite>> {
    let mut rng = OsRng;
    let fresh = ServerSetup::<FydeCipherSuite>::new(&mut rng)
        .serialize()
        .to_vec();

    sqlx::query(
        "INSERT INTO opaque_server_setup (id, data) VALUES (1, $1) ON CONFLICT (id) DO NOTHING",
    )
    .bind(&fresh)
    .execute(pool)
    .await
    .map_err(storage_err)?;

    let row = sqlx::query("SELECT data FROM opaque_server_setup WHERE id = 1")
        .fetch_one(pool)
        .await
        .map_err(storage_err)?;
    let data: Vec<u8> = row.try_get("data").map_err(storage_err)?;

    ServerSetup::deserialize(&data)
        .map_err(|err| OpaqueError::Storage(format!("failed to deserialize server setup: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::postgres::TestDatabase;

    async fn pool() -> TestDatabase {
        TestDatabase::create().await.unwrap()
    }

    #[tokio::test]
    async fn creates_and_persists_a_server_setup_on_first_boot() {
        let pool = pool().await;

        let setup = load_or_create_server_setup(&pool).await.unwrap();

        let row = sqlx::query("SELECT data FROM opaque_server_setup WHERE id = 1")
            .fetch_one(&*pool)
            .await
            .unwrap();
        let data: Vec<u8> = row.try_get("data").unwrap();
        assert_eq!(data, setup.serialize().to_vec());
    }

    #[tokio::test]
    async fn returns_the_same_setup_across_repeated_calls() {
        let pool = pool().await;

        let first = load_or_create_server_setup(&pool).await.unwrap();
        let second = load_or_create_server_setup(&pool).await.unwrap();

        assert_eq!(first.serialize(), second.serialize());
    }
}
