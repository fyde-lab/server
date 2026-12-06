use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Postgres, QueryBuilder, Row};

use crate::tools::transactor::{self, Connection};

use super::{AuditError, AuditEvent, AuditEventsPage, ListAuditEvents, Result};

fn storage_err(context: &str, err: impl std::fmt::Display) -> AuditError {
    AuditError::Storage(format!("{context}: {err}"))
}

fn to_unix_secs(time: SystemTime) -> i64 {
    time.duration_since(UNIX_EPOCH)
        .map(|elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Low-level persistence operations for audit events, independent of any
/// business logic.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait AuditStorage: Send + Sync {
    /// Persists a fully-formed event.
    async fn insert(&self, event: &AuditEvent) -> Result<()>;

    /// Lists a page of the events matching `input`'s filters, newest first,
    /// with how many match in total.
    async fn list(&self, input: &ListAuditEvents) -> Result<AuditEventsPage>;
}

/// An [`AuditStorage`] backed by a Postgres database.
pub struct PostgresAuditStorage {
    pool: PgPool,
}

impl PostgresAuditStorage {
    /// `pool` is expected to already have the `audit_events` table migrated
    /// onto it (see [`crate::tools::postgres::connect`]).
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

/// Appends `input`'s filters to `query`, as a `WHERE` clause.
fn push_filters(query: &mut QueryBuilder<Postgres>, input: &ListAuditEvents) {
    query.push(" WHERE TRUE");
    if let Some(actor_user_id) = input.actor_user_id {
        query.push(" AND actor_user_id = ").push_bind(actor_user_id);
    }
    if let Some(target_id) = &input.target_id {
        query.push(" AND target_id = ").push_bind(target_id.clone());
    }
    if let Some(since) = input.since {
        query.push(" AND at >= ").push_bind(to_unix_secs(since));
    }
    if let Some(until) = input.until {
        query.push(" AND at < ").push_bind(to_unix_secs(until));
    }
}

fn row_to_event(row: PgRow) -> Result<AuditEvent> {
    let column = |err: sqlx::Error| storage_err("failed to read an audit event row", err);
    let at: i64 = row.try_get("at").map_err(column)?;
    Ok(AuditEvent {
        id: row.try_get("id").map_err(column)?,
        at: UNIX_EPOCH
            + Duration::from_secs(
                u64::try_from(at).map_err(|err| storage_err("invalid stored time", err))?,
            ),
        actor_user_id: row.try_get("actor_user_id").map_err(column)?,
        method: row.try_get("method").map_err(column)?,
        target_id: row.try_get("target_id").map_err(column)?,
        status_code: row.try_get("status_code").map_err(column)?,
    })
}

#[async_trait]
impl AuditStorage for PostgresAuditStorage {
    async fn insert(&self, event: &AuditEvent) -> Result<()> {
        let mut conn = self.connection().await?;
        sqlx::query(
            "INSERT INTO audit_events (id, at, actor_user_id, method, target_id, status_code) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(event.id)
        .bind(to_unix_secs(event.at))
        .bind(event.actor_user_id)
        .bind(&event.method)
        .bind(&event.target_id)
        .bind(&event.status_code)
        .execute(&mut *conn)
        .await
        .map_err(|err| storage_err("failed to insert audit event", err))?;

        Ok(())
    }

    async fn list(&self, input: &ListAuditEvents) -> Result<AuditEventsPage> {
        let offset =
            i64::try_from(input.offset).map_err(|err| storage_err("invalid offset", err))?;
        let mut conn = self.connection().await?;

        let mut count = QueryBuilder::new("SELECT COUNT(*) FROM audit_events");
        push_filters(&mut count, input);
        let total: i64 = count
            .build_query_scalar()
            .fetch_one(&mut *conn)
            .await
            .map_err(|err| storage_err("failed to count audit events", err))?;

        let mut list = QueryBuilder::new(
            "SELECT id, at, actor_user_id, method, target_id, status_code FROM audit_events",
        );
        push_filters(&mut list, input);
        // Ids are UUIDv7, so they break ties within a second in time order.
        list.push(" ORDER BY at DESC, id DESC LIMIT ")
            .push_bind(i64::from(input.limit))
            .push(" OFFSET ")
            .push_bind(offset);
        let rows = list
            .build()
            .fetch_all(&mut *conn)
            .await
            .map_err(|err| storage_err("failed to list audit events", err))?;

        Ok(AuditEventsPage {
            events: rows.into_iter().map(row_to_event).collect::<Result<_>>()?,
            total: u64::try_from(total).unwrap_or_default(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::audit::FakeAuditEvent;
    use crate::tools::postgres::TestDatabase;
    use uuid::Uuid;

    async fn storage() -> (PostgresAuditStorage, TestDatabase) {
        let pool = TestDatabase::create().await.unwrap();
        (PostgresAuditStorage::new(pool.clone()), pool)
    }

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn all() -> ListAuditEvents {
        ListAuditEvents {
            offset: 0,
            limit: 100,
            actor_user_id: None,
            target_id: None,
            since: None,
            until: None,
        }
    }

    #[tokio::test]
    async fn lists_events_newest_first_with_the_total() {
        let (storage, _pool) = storage().await;
        let old = FakeAuditEvent::new().with_at(at(100)).build();
        let new = FakeAuditEvent::new()
            .with_at(at(200))
            .with_target_id(None)
            .build();
        storage.insert(&old).await.unwrap();
        storage.insert(&new).await.unwrap();

        let page = storage.list(&all()).await.unwrap();
        let second = storage
            .list(&ListAuditEvents {
                offset: 1,
                limit: 1,
                ..all()
            })
            .await
            .unwrap();

        assert_eq!(page.events, vec![new, old.clone()]);
        assert_eq!(page.total, 2);
        assert_eq!(second.events, vec![old]);
        assert_eq!(second.total, 2);
    }

    #[tokio::test]
    async fn filters_on_actor_target_and_time() {
        let (storage, _pool) = storage().await;
        let actor = Uuid::new_v4();
        let matching = FakeAuditEvent::new()
            .with_at(at(150))
            .with_actor_user_id(actor)
            .with_target_id(Some("target"))
            .build();
        let others = [
            FakeAuditEvent::new()
                .with_at(at(150))
                .with_target_id(Some("target"))
                .build(),
            FakeAuditEvent::new()
                .with_at(at(150))
                .with_actor_user_id(actor)
                .build(),
            FakeAuditEvent::new()
                .with_at(at(99))
                .with_actor_user_id(actor)
                .with_target_id(Some("target"))
                .build(),
            FakeAuditEvent::new()
                .with_at(at(200))
                .with_actor_user_id(actor)
                .with_target_id(Some("target"))
                .build(),
        ];
        storage.insert(&matching).await.unwrap();
        for event in &others {
            storage.insert(event).await.unwrap();
        }

        let page = storage
            .list(&ListAuditEvents {
                actor_user_id: Some(actor),
                target_id: Some("target".to_string()),
                since: Some(at(100)),
                until: Some(at(200)),
                ..all()
            })
            .await
            .unwrap();

        assert_eq!(page.events, vec![matching]);
        assert_eq!(page.total, 1);
    }
}
