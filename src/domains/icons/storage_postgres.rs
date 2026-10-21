use std::time::{Duration, UNIX_EPOCH};

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::tools::transactor::{self, Connection};

use super::{Icon, IconsError, Result};

fn storage_err(context: &str, err: impl std::fmt::Display) -> IconsError {
    IconsError::Storage(format!("{context}: {err}"))
}

/// Low-level persistence operations for icons, independent of any business
/// logic (id generation, deduplication, ...).
#[cfg_attr(test, automock)]
#[async_trait]
pub trait IconsStorage: Send + Sync {
    /// Persists a fully-formed icon.
    async fn insert(&self, icon: &Icon) -> Result<()>;

    /// Fetches the icon matching `id`, or `None` if it doesn't exist.
    async fn fetch_by_id(&self, id: Uuid) -> Result<Option<Icon>>;

    /// Fetches the icon whose content has `checksum`, or `None` if there's
    /// none.
    async fn fetch_by_checksum(&self, checksum: &str) -> Result<Option<Icon>>;

    /// Whether an icon matching `id` exists.
    async fn exists(&self, id: Uuid) -> Result<bool>;
}

/// An [`IconsStorage`] backed by a Postgres database.
pub struct PostgresIconsStorage {
    pool: PgPool,
}

impl PostgresIconsStorage {
    /// `pool` is expected to already have the `icons` table migrated onto it
    /// (see [`crate::tools::postgres::connect`]), and to be shared with the
    /// other storages persisting to the same Postgres database.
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
impl IconsStorage for PostgresIconsStorage {
    async fn insert(&self, icon: &Icon) -> Result<()> {
        let created_at = icon
            .created_at
            .duration_since(UNIX_EPOCH)
            .map_err(|err| storage_err("invalid icon creation time", err))?
            .as_secs() as i64;

        let mut conn = self.connection().await?;
        sqlx::query(
            "INSERT INTO icons (id, content, checksum, created_at, created_by) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(icon.id)
        .bind(&icon.content)
        .bind(&icon.checksum)
        .bind(created_at)
        .bind(icon.created_by)
        .execute(&mut *conn)
        .await
        .map_err(|err| storage_err(&format!("failed to insert icon {}", icon.id), err))?;

        Ok(())
    }

    async fn fetch_by_id(&self, id: Uuid) -> Result<Option<Icon>> {
        let mut conn = self.connection().await?;
        let row = sqlx::query(
            "SELECT id, content, checksum, created_at, created_by FROM icons WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|err| storage_err(&format!("failed to fetch icon {id}"), err))?;

        row.map(row_to_icon).transpose()
    }

    async fn fetch_by_checksum(&self, checksum: &str) -> Result<Option<Icon>> {
        let mut conn = self.connection().await?;
        let row = sqlx::query(
            "SELECT id, content, checksum, created_at, created_by FROM icons WHERE checksum = $1",
        )
        .bind(checksum)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|err| storage_err("failed to fetch icon by checksum", err))?;

        row.map(row_to_icon).transpose()
    }

    async fn exists(&self, id: Uuid) -> Result<bool> {
        let mut conn = self.connection().await?;
        let row = sqlx::query("SELECT 1 FROM icons WHERE id = $1")
            .bind(id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|err| storage_err(&format!("failed to look up icon {id}"), err))?;

        Ok(row.is_some())
    }
}

fn row_to_icon(row: sqlx::postgres::PgRow) -> Result<Icon> {
    let created_at: i64 = row
        .try_get("created_at")
        .map_err(|err| storage_err("failed to read icon created_at", err))?;

    Ok(Icon {
        id: row
            .try_get("id")
            .map_err(|err| storage_err("failed to read icon id", err))?,
        content: row
            .try_get("content")
            .map_err(|err| storage_err("failed to read icon content", err))?,
        checksum: row
            .try_get("checksum")
            .map_err(|err| storage_err("failed to read icon checksum", err))?,
        created_at: UNIX_EPOCH + Duration::from_secs(created_at as u64),
        created_by: row
            .try_get("created_by")
            .map_err(|err| storage_err("failed to read icon created_by", err))?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::icons::FakeIcon;
    use crate::tools::postgres::TestDatabase;

    async fn storage() -> (PostgresIconsStorage, TestDatabase) {
        let pool = TestDatabase::create().await.unwrap();
        (PostgresIconsStorage::new(pool.clone()), pool)
    }

    /// A [`FakeIcon`] created on a whole second, as `created_at` is stored
    /// in Unix seconds, by a user inserted into `pool` (`created_by`
    /// references `users`).
    async fn fake_icon(pool: &PgPool) -> FakeIcon {
        let created_by = Uuid::now_v7();
        crate::testing::insert_fixture_user(pool, created_by).await;

        FakeIcon::new()
            .with_created_at(UNIX_EPOCH + Duration::from_secs(1_700_000_000))
            .with_created_by(Some(created_by))
    }

    #[tokio::test]
    async fn fetches_an_inserted_icon_by_id_and_by_checksum() {
        let (storage, pool) = storage().await;
        let icon = fake_icon(&pool).await.build();

        storage.insert(&icon).await.unwrap();

        assert_eq!(
            storage.fetch_by_id(icon.id()).await.unwrap(),
            Some(icon.clone())
        );
        assert_eq!(
            storage.fetch_by_checksum(icon.checksum()).await.unwrap(),
            Some(icon)
        );
    }

    #[tokio::test]
    async fn fetching_an_unknown_icon_returns_none() {
        let (storage, _pool) = storage().await;

        assert_eq!(storage.fetch_by_id(Uuid::now_v7()).await.unwrap(), None);
        assert_eq!(storage.fetch_by_checksum("unknown").await.unwrap(), None);
    }

    #[tokio::test]
    async fn tells_whether_an_icon_exists() {
        let (storage, pool) = storage().await;
        let icon = fake_icon(&pool).await.build();
        storage.insert(&icon).await.unwrap();

        assert!(storage.exists(icon.id()).await.unwrap());
        assert!(!storage.exists(Uuid::now_v7()).await.unwrap());
    }

    #[tokio::test]
    async fn rejects_a_second_icon_with_the_same_checksum() {
        let (storage, pool) = storage().await;
        let icon = fake_icon(&pool).await.with_checksum("same").build();
        storage.insert(&icon).await.unwrap();

        let duplicate = fake_icon(&pool).await.with_checksum("same").build();

        assert!(matches!(
            storage.insert(&duplicate).await,
            Err(IconsError::Storage(_))
        ));
    }

    #[tokio::test]
    async fn stores_an_icon_without_a_creator() {
        let (storage, pool) = storage().await;
        let icon = fake_icon(&pool).await.with_created_by(None).build();

        storage.insert(&icon).await.unwrap();

        assert_eq!(storage.fetch_by_id(icon.id()).await.unwrap(), Some(icon));
    }

    #[tokio::test]
    async fn keeps_an_icon_whose_creator_is_deleted() {
        let (storage, pool) = storage().await;
        let icon = fake_icon(&pool).await.build();
        storage.insert(&icon).await.unwrap();

        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(icon.created_by())
            .execute(&*pool)
            .await
            .unwrap();

        let fetched = storage.fetch_by_id(icon.id()).await.unwrap().unwrap();
        assert_eq!(fetched.created_by(), None);
    }
}
