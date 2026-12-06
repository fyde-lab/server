use std::str::FromStr as _;

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::tools::transactor::{self, Connection};

use super::{Attribute, AttributeType, AttributesError, Result};

fn storage_err(context: &str, err: impl std::fmt::Display) -> AttributesError {
    AttributesError::Storage(format!("{context}: {err}"))
}

/// Low-level persistence operations for attribute definitions,
/// independent of any business logic.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait AttributesStorage: Send + Sync {
    /// Lists every default attribute, then every attribute `user_id`
    /// defined, each group by name.
    async fn list_for_user(&self, user_id: Uuid) -> Result<Vec<Attribute>>;

    /// Fetches the default attribute named `name`, or `None` if there's none.
    async fn fetch_default_by_name(&self, name: &str) -> Result<Option<Attribute>>;

    /// Fetches the attribute `user_id` defined under `name`, or `None` if
    /// there's none.
    async fn fetch_for_user_by_name(&self, user_id: Uuid, name: &str) -> Result<Option<Attribute>>;

    /// Counts the attributes `user_id` defined, defaults excluded.
    async fn count_for_user(&self, user_id: Uuid) -> Result<u64>;

    /// Inserts `attribute` as is.
    async fn insert(&self, attribute: &Attribute) -> Result<()>;

    /// Overwrites the type and description of the attribute with
    /// `attribute`'s id.
    async fn update(&self, attribute: &Attribute) -> Result<()>;

    /// Deletes every attribute `user_id` defined, returning how many were
    /// deleted.
    async fn delete_all_for_user(&self, user_id: Uuid) -> Result<u64>;

    /// Lists only the attributes `user_id` defined, by name.
    async fn list_own(&self, user_id: Uuid) -> Result<Vec<Attribute>>;

    /// Counts the users who defined an attribute of their own named `name`.
    async fn count_users_defining(&self, name: &str) -> Result<u64>;
}

/// An [`AttributesStorage`] backed by a Postgres database.
pub struct PostgresAttributesStorage {
    pool: PgPool,
}

impl PostgresAttributesStorage {
    /// `pool` is expected to already have the `attributes` table migrated
    /// (and seeded) onto it (see [`crate::tools::postgres::connect`]), and to
    /// be shared with the other storages persisting to the same Postgres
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
impl AttributesStorage for PostgresAttributesStorage {
    async fn list_for_user(&self, user_id: Uuid) -> Result<Vec<Attribute>> {
        let mut conn = self.connection().await?;
        let rows = sqlx::query(
            "SELECT id, user_id, name, type, description FROM attributes WHERE user_id IS NULL OR user_id = $1
             ORDER BY user_id IS NOT NULL, name",
        )
        .bind(user_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|err| storage_err("failed to list attributes", err))?;

        rows.into_iter().map(row_to_attribute).collect()
    }

    async fn fetch_default_by_name(&self, name: &str) -> Result<Option<Attribute>> {
        let mut conn = self.connection().await?;
        let row = sqlx::query(
            "SELECT id, user_id, name, type, description FROM attributes WHERE user_id IS NULL AND name = $1",
        )
        .bind(name)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|err| storage_err("failed to fetch default attribute", err))?;

        row.map(row_to_attribute).transpose()
    }

    async fn fetch_for_user_by_name(&self, user_id: Uuid, name: &str) -> Result<Option<Attribute>> {
        let mut conn = self.connection().await?;
        let row = sqlx::query(
            "SELECT id, user_id, name, type, description FROM attributes WHERE user_id = $1 AND name = $2",
        )
        .bind(user_id)
        .bind(name)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|err| storage_err("failed to fetch user attribute", err))?;

        row.map(row_to_attribute).transpose()
    }

    async fn count_for_user(&self, user_id: Uuid) -> Result<u64> {
        let mut conn = self.connection().await?;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM attributes WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&mut *conn)
            .await
            .map_err(|err| storage_err("failed to count user attributes", err))?;

        Ok(count as u64)
    }

    async fn insert(&self, attribute: &Attribute) -> Result<()> {
        let mut conn = self.connection().await?;
        sqlx::query(
            "INSERT INTO attributes (id, user_id, name, type, description) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(attribute.id)
        .bind(attribute.user_id)
        .bind(&attribute.name)
        .bind(attribute.r#type.as_str())
        .bind(&attribute.description)
        .execute(&mut *conn)
        .await
        .map_err(|err| storage_err("failed to insert attribute", err))?;

        Ok(())
    }

    async fn update(&self, attribute: &Attribute) -> Result<()> {
        let mut conn = self.connection().await?;
        sqlx::query("UPDATE attributes SET type = $2, description = $3 WHERE id = $1")
            .bind(attribute.id)
            .bind(attribute.r#type.as_str())
            .bind(&attribute.description)
            .execute(&mut *conn)
            .await
            .map_err(|err| storage_err("failed to update attribute", err))?;

        Ok(())
    }

    async fn delete_all_for_user(&self, user_id: Uuid) -> Result<u64> {
        let mut conn = self.connection().await?;
        let result = sqlx::query("DELETE FROM attributes WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *conn)
            .await
            .map_err(|err| storage_err("failed to delete user attributes", err))?;

        Ok(result.rows_affected())
    }

    async fn list_own(&self, user_id: Uuid) -> Result<Vec<Attribute>> {
        let mut conn = self.connection().await?;
        let rows = sqlx::query(
            "SELECT id, user_id, name, type, description FROM attributes WHERE user_id = $1 ORDER BY name",
        )
        .bind(user_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|err| storage_err("failed to list user attributes", err))?;

        rows.into_iter().map(row_to_attribute).collect()
    }

    async fn count_users_defining(&self, name: &str) -> Result<u64> {
        let mut conn = self.connection().await?;
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM attributes WHERE user_id IS NOT NULL AND name = $1",
        )
        .bind(name)
        .fetch_one(&mut *conn)
        .await
        .map_err(|err| storage_err("failed to count user attributes by name", err))?;

        Ok(count as u64)
    }
}

fn row_to_attribute(row: sqlx::postgres::PgRow) -> Result<Attribute> {
    let decode_err = |err| storage_err("failed to decode attribute row", err);
    let r#type: String = row.try_get("type").map_err(decode_err)?;
    Ok(Attribute {
        id: row.try_get("id").map_err(decode_err)?,
        user_id: row.try_get("user_id").map_err(decode_err)?,
        name: row.try_get("name").map_err(decode_err)?,
        r#type: AttributeType::from_str(&r#type)
            .map_err(|err| storage_err("failed to decode attribute row", err))?,
        description: row.try_get("description").map_err(decode_err)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::attributes::FakeAttribute;
    use crate::tools::postgres::TestDatabase;

    async fn storage() -> (PostgresAttributesStorage, TestDatabase) {
        let pool = TestDatabase::create().await.unwrap();
        (PostgresAttributesStorage::new(pool.clone()), pool)
    }

    async fn insert_user(pool: &sqlx::PgPool) -> Uuid {
        let id = Uuid::new_v4();
        crate::testing::insert_fixture_user(pool, id).await;
        id
    }

    #[tokio::test]
    async fn the_default_attributes_are_seeded() {
        let (storage, _pool) = storage().await;

        let net_pay = storage
            .fetch_default_by_name("net_pay")
            .await
            .unwrap()
            .unwrap();
        let attributes = storage.list_for_user(Uuid::new_v4()).await.unwrap();

        assert!(net_pay.is_default());
        assert_eq!(net_pay.r#type(), AttributeType::Amount);
        let names: Vec<&str> = attributes.iter().map(Attribute::name).collect();
        assert_eq!(
            names,
            vec![
                "account",
                "amount_excl_tax",
                "balance",
                "benefit_amount",
                "care_date",
                "consumption_kwh",
                "consumption_m3",
                "contract_reference",
                "departure_on",
                "destination",
                "donation_amount",
                "due_on",
                "employer",
                "employment_contract_type",
                "frequency",
                "gross_pay",
                "holder",
                "instalment_amount",
                "interest_rate",
                "issued_on",
                "issuer",
                "net_pay",
                "paid_on",
                "period_end",
                "period_start",
                "pet",
                "practitioner",
                "principal_amount",
                "property",
                "reference",
                "reference_tax_income",
                "reimbursed_amount",
                "rent_amount",
                "return_on",
                "taxable_net_pay",
                "tax_amount",
                "tax_shares",
                "tax_year",
                "total_amount",
                "valid_until",
                "vat_amount",
                "vehicle",
                "withholding_tax",
                "worked_days",
                "worked_hours",
            ]
        );
    }

    #[tokio::test]
    async fn lists_the_defaults_then_only_the_users_own_attributes_by_name() {
        let (storage, pool) = storage().await;
        let user_id = insert_user(&pool).await;
        let other_user_id = insert_user(&pool).await;
        let zebra = FakeAttribute::new()
            .with_user_id(Some(user_id))
            .with_name("zebra")
            .build();
        let apple = FakeAttribute::new()
            .with_user_id(Some(user_id))
            .with_name("apple")
            .build();
        let others = FakeAttribute::new()
            .with_user_id(Some(other_user_id))
            .build();
        for attribute in [&zebra, &apple, &others] {
            storage.insert(attribute).await.unwrap();
        }

        let attributes = storage.list_for_user(user_id).await.unwrap();

        // 45 defaults: 0012's, 0019's, then 0020's, by name.
        assert_eq!(attributes.len(), 45 + 2);
        assert!(attributes[..45].iter().all(Attribute::is_default));
        assert_eq!(attributes[45..], [apple, zebra]);
    }

    #[tokio::test]
    async fn fetches_a_users_attribute_by_name() {
        let (storage, pool) = storage().await;
        let user_id = insert_user(&pool).await;
        let attribute = FakeAttribute::new().with_user_id(Some(user_id)).build();
        storage.insert(&attribute).await.unwrap();

        let fetched = storage
            .fetch_for_user_by_name(user_id, attribute.name())
            .await
            .unwrap();
        let missing = storage
            .fetch_for_user_by_name(user_id, "missing")
            .await
            .unwrap();
        let default = storage
            .fetch_for_user_by_name(user_id, "net_pay")
            .await
            .unwrap();

        assert_eq!(fetched, Some(attribute));
        assert_eq!(missing, None);
        assert_eq!(default, None);
    }

    #[tokio::test]
    async fn updates_an_attributes_type_and_description() {
        let (storage, pool) = storage().await;
        let user_id = insert_user(&pool).await;
        let attribute = FakeAttribute::new()
            .with_user_id(Some(user_id))
            .with_type(AttributeType::String)
            .build();
        storage.insert(&attribute).await.unwrap();
        let updated = FakeAttribute::new()
            .with_id(attribute.id())
            .with_user_id(Some(user_id))
            .with_name(attribute.name())
            .with_type(AttributeType::Select)
            .with_description("Whether it was paid")
            .build();

        storage.update(&updated).await.unwrap();

        assert_eq!(
            storage
                .fetch_for_user_by_name(user_id, attribute.name())
                .await
                .unwrap(),
            Some(updated)
        );
    }

    #[tokio::test]
    async fn rejects_a_second_attribute_with_the_same_name_for_a_user() {
        let (storage, pool) = storage().await;
        let user_id = insert_user(&pool).await;
        let attribute = FakeAttribute::new().with_user_id(Some(user_id)).build();
        storage.insert(&attribute).await.unwrap();

        let duplicate = FakeAttribute::new()
            .with_user_id(Some(user_id))
            .with_name(attribute.name())
            .build();

        assert!(storage.insert(&duplicate).await.is_err());
    }

    #[tokio::test]
    async fn rejects_an_attribute_of_a_user_that_doesnt_exist() {
        let (storage, _pool) = storage().await;
        let attribute = FakeAttribute::new()
            .with_user_id(Some(Uuid::new_v4()))
            .build();

        assert!(storage.insert(&attribute).await.is_err());
    }

    #[tokio::test]
    async fn counts_and_deletes_only_a_users_own_attributes() {
        let (storage, pool) = storage().await;
        let user_id = insert_user(&pool).await;
        let other_user_id = insert_user(&pool).await;
        for owner in [user_id, user_id, other_user_id] {
            storage
                .insert(&FakeAttribute::new().with_user_id(Some(owner)).build())
                .await
                .unwrap();
        }

        let count = storage.count_for_user(user_id).await.unwrap();
        let deleted = storage.delete_all_for_user(user_id).await.unwrap();

        assert_eq!(count, 2);
        assert_eq!(deleted, 2);
        assert_eq!(storage.count_for_user(user_id).await.unwrap(), 0);
        assert_eq!(storage.count_for_user(other_user_id).await.unwrap(), 1);
        assert!(
            storage
                .fetch_default_by_name("net_pay")
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn lists_only_a_users_own_attributes_and_counts_who_defined_a_name() {
        let (storage, pool) = storage().await;
        let alice = insert_user(&pool).await;
        let bob = insert_user(&pool).await;
        let zeta = FakeAttribute::new()
            .with_user_id(Some(alice))
            .with_name("zeta")
            .build();
        let alpha = FakeAttribute::new()
            .with_user_id(Some(alice))
            .with_name("alpha")
            .build();
        let bobs = FakeAttribute::new()
            .with_user_id(Some(bob))
            .with_name("alpha")
            .build();
        for attribute in [&zeta, &alpha, &bobs] {
            storage.insert(attribute).await.unwrap();
        }

        assert_eq!(storage.list_own(alice).await.unwrap(), vec![alpha, zeta]);
        assert_eq!(storage.count_users_defining("alpha").await.unwrap(), 2);
        assert_eq!(storage.count_users_defining("zeta").await.unwrap(), 1);
        // Defaults don't count.
        assert_eq!(storage.count_users_defining("issuer").await.unwrap(), 0);
    }
}
