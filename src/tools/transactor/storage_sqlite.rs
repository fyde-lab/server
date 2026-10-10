use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use async_trait::async_trait;
use sqlx::pool::PoolConnection;
use sqlx::{Sqlite, SqliteConnection, SqlitePool, Transaction};
use tokio::sync::{Mutex, OwnedMutexGuard};

use super::{Result, Transactor, TransactorError, Work};

tokio::task_local! {
    /// The transaction opened by the [`SqliteTransactor::run`] call
    /// currently executing on this task, if any. Task-local rather than
    /// passed explicitly so storage methods keep their signatures (and
    /// services stay free of `sqlx` types): [`acquire`] picks it up on its
    /// own. Deliberately not inherited by tasks spawned from inside the
    /// work, which run outside the transaction.
    static CURRENT: Arc<Mutex<Transaction<'static, Sqlite>>>;
}

/// A [`Transactor`] backed by a SQLite transaction on `pool`. Every storage
/// call made from inside a unit of work runs on that transaction, as long
/// as the storage gets its connection through [`acquire`] (with the
/// single-connection pool from [`crate::tools::sqlite::connect`], a storage
/// using the pool directly from inside a unit of work would wait on the
/// very connection the transaction holds).
///
/// Holding the pool's only connection for the whole unit of work also
/// serializes it against every other database access, so a
/// read-then-write inside one (e.g. "count users, then insert one") can't
/// interleave with another request's.
#[derive(Clone)]
pub struct SqliteTransactor {
    pool: SqlitePool,
}

impl SqliteTransactor {
    /// `pool` must be the same pool the storages taking part in its
    /// transactions were built with.
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl Transactor for SqliteTransactor {
    async fn run<'a>(&'a self, work: Work<'a>) -> Result<()> {
        if let Ok(current) = CURRENT.try_with(Arc::clone) {
            return run_nested(&current, work).await;
        }

        let tx = self
            .pool
            .begin()
            .await
            .map_err(|err| TransactorError(format!("failed to begin transaction: {err}")))?;
        let current = Arc::new(Mutex::new(tx));

        let commit = CURRENT.scope(current.clone(), work).await;

        // Every `acquire` guard is dropped by the time the work completes,
        // since none can outlive the storage call that took it.
        let tx = Arc::try_unwrap(current)
            .map_err(|_| {
                TransactorError("transaction still in use after its work completed".to_string())
            })?
            .into_inner();

        if commit {
            tx.commit()
                .await
                .map_err(|err| TransactorError(format!("failed to commit transaction: {err}")))
        } else {
            tx.rollback()
                .await
                .map_err(|err| TransactorError(format!("failed to roll back transaction: {err}")))
        }
    }
}

/// Runs `work` inside a savepoint of the already-open `current`
/// transaction, so a failing nested unit of work only discards its own
/// writes. Every level reuses the same savepoint name: SQLite resolves
/// `ROLLBACK TO`/`RELEASE` to the innermost savepoint carrying it, so
/// properly nested calls never need distinct ones.
async fn run_nested(current: &Mutex<Transaction<'static, Sqlite>>, work: Work<'_>) -> Result<()> {
    execute(current, "SAVEPOINT transactor", "failed to open savepoint").await?;

    if work.await {
        execute(current, "RELEASE transactor", "failed to release savepoint").await
    } else {
        execute(
            current,
            "ROLLBACK TO transactor",
            "failed to roll back to savepoint",
        )
        .await?;
        execute(current, "RELEASE transactor", "failed to release savepoint").await
    }
}

async fn execute(
    current: &Mutex<Transaction<'static, Sqlite>>,
    sql: &'static str,
    context: &str,
) -> Result<()> {
    let mut tx = current.lock().await;
    sqlx::query(sql)
        .execute(&mut **tx)
        .await
        .map_err(|err| TransactorError(format!("{context}: {err}")))?;
    Ok(())
}

/// A connection handed out by [`acquire`]: either the current unit of
/// work's transaction, or a plain connection from the pool. Derefs to a
/// [`SqliteConnection`], so a query runs on it with `.execute(&mut *conn)`.
pub enum Connection {
    Pooled(PoolConnection<Sqlite>),
    Transaction(OwnedMutexGuard<Transaction<'static, Sqlite>>),
}

impl Deref for Connection {
    type Target = SqliteConnection;

    fn deref(&self) -> &SqliteConnection {
        match self {
            Connection::Pooled(conn) => conn,
            Connection::Transaction(tx) => tx,
        }
    }
}

impl DerefMut for Connection {
    fn deref_mut(&mut self) -> &mut SqliteConnection {
        match self {
            Connection::Pooled(conn) => conn,
            Connection::Transaction(tx) => tx,
        }
    }
}

/// The connection every SQLite storage must run its queries on, instead of
/// using its pool directly: the transaction of the [`SqliteTransactor`]
/// unit of work currently running on this task, if any, or else a
/// connection from `pool`. Drop it as soon as the storage call is done
/// with it — with the single-connection pool, holding it blocks every
/// other database access.
pub async fn acquire(pool: &SqlitePool) -> std::result::Result<Connection, sqlx::Error> {
    match CURRENT.try_with(Arc::clone) {
        Ok(current) => Ok(Connection::Transaction(current.lock_owned().await)),
        Err(_) => Ok(Connection::Pooled(pool.acquire().await?)),
    }
}

#[cfg(test)]
mod tests {
    use sqlx::Row;

    use super::*;

    #[derive(Debug, PartialEq)]
    enum TestError {
        Work,
        Sql(String),
        Transactor(String),
    }

    impl From<TransactorError> for TestError {
        fn from(err: TransactorError) -> Self {
            TestError::Transactor(err.0)
        }
    }

    async fn setup() -> (Arc<dyn Transactor>, SqlitePool) {
        let pool = crate::tools::sqlite::connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::query("CREATE TABLE items (value INTEGER NOT NULL)")
            .execute(&pool)
            .await
            .unwrap();
        (Arc::new(SqliteTransactor::new(pool.clone())), pool)
    }

    /// Inserts `value` the way a storage would: through [`acquire`].
    async fn insert(pool: &SqlitePool, value: i64) -> std::result::Result<(), TestError> {
        let mut conn = acquire(pool)
            .await
            .map_err(|err| TestError::Sql(err.to_string()))?;
        sqlx::query("INSERT INTO items (value) VALUES (?)")
            .bind(value)
            .execute(&mut *conn)
            .await
            .map_err(|err| TestError::Sql(err.to_string()))?;
        Ok(())
    }

    async fn values(pool: &SqlitePool) -> Vec<i64> {
        sqlx::query("SELECT value FROM items ORDER BY value")
            .fetch_all(pool)
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.get("value"))
            .collect()
    }

    #[tokio::test]
    async fn acquire_outside_a_transaction_uses_the_pool() {
        let (_transactor, pool) = setup().await;

        insert(&pool, 1).await.unwrap();

        assert_eq!(values(&pool).await, vec![1]);
    }

    #[tokio::test]
    async fn commits_every_write_when_the_work_succeeds() {
        let (transactor, pool) = setup().await;

        transactor
            .transaction(async {
                insert(&pool, 1).await?;
                insert(&pool, 2).await
            })
            .await
            .unwrap();

        assert_eq!(values(&pool).await, vec![1, 2]);
    }

    #[tokio::test]
    async fn rolls_back_every_write_when_the_work_fails() {
        let (transactor, pool) = setup().await;

        let err = transactor
            .transaction(async {
                insert(&pool, 1).await?;
                insert(&pool, 2).await?;
                Err::<(), _>(TestError::Work)
            })
            .await
            .unwrap_err();

        assert_eq!(err, TestError::Work);
        assert_eq!(values(&pool).await, Vec::<i64>::new());
    }

    #[tokio::test]
    async fn a_failed_nested_transaction_only_rolls_back_its_own_writes() {
        let (transactor, pool) = setup().await;

        transactor
            .transaction(async {
                insert(&pool, 1).await?;
                let nested = transactor
                    .transaction(async {
                        insert(&pool, 2).await?;
                        Err::<(), _>(TestError::Work)
                    })
                    .await;
                assert_eq!(nested, Err(TestError::Work));
                insert(&pool, 3).await
            })
            .await
            .unwrap();

        assert_eq!(values(&pool).await, vec![1, 3]);
    }

    #[tokio::test]
    async fn a_successful_nested_transaction_is_still_rolled_back_with_its_parent() {
        let (transactor, pool) = setup().await;

        let err = transactor
            .transaction(async {
                transactor
                    .transaction(async { insert(&pool, 1).await })
                    .await?;
                Err::<(), _>(TestError::Work)
            })
            .await
            .unwrap_err();

        assert_eq!(err, TestError::Work);
        assert_eq!(values(&pool).await, Vec::<i64>::new());
    }

    #[tokio::test]
    async fn a_dropped_unit_of_work_is_rolled_back() {
        let (transactor, pool) = setup().await;

        {
            let work = transactor.transaction(async {
                insert(&pool, 1).await?;
                std::future::pending::<std::result::Result<(), TestError>>().await
            });
            // Polls the work far enough to insert, then drops it mid-flight.
            let _ = tokio::time::timeout(std::time::Duration::from_millis(50), work).await;
        }

        assert_eq!(values(&pool).await, Vec::<i64>::new());
    }
}
