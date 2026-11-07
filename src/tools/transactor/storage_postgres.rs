use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use async_trait::async_trait;
use sqlx::pool::PoolConnection;
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use tokio::sync::{Mutex, OwnedMutexGuard};

use super::{Result, Transactor, TransactorError, Work};

/// The advisory lock key every unit of work takes — see
/// [`PostgresTransactor`]. Arbitrary, just distinctive: `"fyde-uow"` in
/// ASCII.
const UNIT_OF_WORK_LOCK: i64 = 0x6679_6465_2d75_6f77;

tokio::task_local! {
    /// The transaction opened by the [`PostgresTransactor::run`] call
    /// currently executing on this task, if any. Task-local rather than
    /// passed explicitly so storage methods keep their signatures (and
    /// services stay free of `sqlx` types): [`acquire`] picks it up on its
    /// own. Deliberately not inherited by tasks spawned from inside the
    /// work, which run outside the transaction.
    static CURRENT: Arc<Mutex<Transaction<'static, Postgres>>>;
}

/// A [`Transactor`] backed by a Postgres transaction on `pool`. Every
/// storage call made from inside a unit of work runs on that transaction,
/// as long as the storage gets its connection through [`acquire`] (a
/// storage using the pool directly would run outside it, on another
/// connection, and could even deadlock against it on a row it locked).
///
/// Every transaction first takes the same transaction-scoped advisory lock
/// ([`UNIT_OF_WORK_LOCK`]), held until it commits or rolls back, so units
/// of work are serialized against each other: a read-then-write inside one
/// (e.g. "count users, then insert one", or "check the quota, then bump the
/// total") can't interleave with another request's. Under Postgres's
/// default `READ COMMITTED` isolation, each statement after the lock is
/// taken sees everything committed before it, so the read always reflects
/// the previous unit of work's writes. Storage calls made outside any unit
/// of work don't take the lock, and run concurrently on the pool's other
/// connections.
#[derive(Clone)]
pub struct PostgresTransactor {
    pool: PgPool,
    /// Taken before a unit of work borrows a connection: units waiting
    /// their turn queue here, in this process, rather than each holding one
    /// of the pool's connections while blocked on [`UNIT_OF_WORK_LOCK`].
    /// Otherwise as many queued units as the pool has connections starve
    /// every other query, `tools::auth`'s session lookup included, until
    /// the queue drains. The advisory lock is still taken, for other
    /// processes on the same database.
    queue: Arc<Mutex<()>>,
}

impl PostgresTransactor {
    /// `pool` must be the same pool the storages taking part in its
    /// transactions were built with.
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            queue: Arc::new(Mutex::new(())),
        }
    }
}

#[async_trait]
impl Transactor for PostgresTransactor {
    async fn run<'a>(&'a self, work: Work<'a>) -> Result<()> {
        if let Ok(current) = CURRENT.try_with(Arc::clone) {
            return run_nested(&current, work).await;
        }

        // Held until the transaction is committed or rolled back below.
        let _turn = self.queue.lock().await;

        let tx = self
            .pool
            .begin()
            .await
            .map_err(|err| TransactorError(format!("failed to begin transaction: {err}")))?;
        let current = Arc::new(Mutex::new(tx));

        // Dropping `current` on failure rolls the transaction back.
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(UNIT_OF_WORK_LOCK)
            .execute(&mut **current.lock().await)
            .await
            .map_err(|err| {
                TransactorError(format!("failed to take the unit of work lock: {err}"))
            })?;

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
/// writes. Every level reuses the same savepoint name: Postgres resolves
/// `ROLLBACK TO`/`RELEASE` to the innermost savepoint carrying it, so
/// properly nested calls never need distinct ones.
async fn run_nested(current: &Mutex<Transaction<'static, Postgres>>, work: Work<'_>) -> Result<()> {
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
    current: &Mutex<Transaction<'static, Postgres>>,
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
/// [`PgConnection`], so a query runs on it with `.execute(&mut *conn)`.
pub enum Connection {
    Pooled(PoolConnection<Postgres>),
    Transaction(OwnedMutexGuard<Transaction<'static, Postgres>>),
}

impl Deref for Connection {
    type Target = PgConnection;

    fn deref(&self) -> &PgConnection {
        match self {
            Connection::Pooled(conn) => conn,
            Connection::Transaction(tx) => tx,
        }
    }
}

impl DerefMut for Connection {
    fn deref_mut(&mut self) -> &mut PgConnection {
        match self {
            Connection::Pooled(conn) => conn,
            Connection::Transaction(tx) => tx,
        }
    }
}

/// The connection every Postgres storage must run its queries on, instead
/// of using its pool directly: the transaction of the [`PostgresTransactor`]
/// unit of work currently running on this task, if any, or else a
/// connection from `pool`. Drop it as soon as the storage call is done
/// with it — holding it keeps a pooled connection (or the unit of work's
/// transaction) from every other caller.
pub async fn acquire(pool: &PgPool) -> std::result::Result<Connection, sqlx::Error> {
    match CURRENT.try_with(Arc::clone) {
        Ok(current) => Ok(Connection::Transaction(current.lock_owned().await)),
        Err(_) => Ok(Connection::Pooled(pool.acquire().await?)),
    }
}

#[cfg(test)]
mod tests {
    use sqlx::Row;

    use super::*;
    use crate::tools::postgres::TestDatabase;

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

    async fn setup() -> (Arc<dyn Transactor>, TestDatabase) {
        let db = TestDatabase::create().await.unwrap();
        sqlx::query("CREATE TABLE items (value BIGINT NOT NULL)")
            .execute(db.pool())
            .await
            .unwrap();
        (Arc::new(PostgresTransactor::new(db.pool().clone())), db)
    }

    /// Inserts `value` the way a storage would: through [`acquire`].
    async fn insert(pool: &PgPool, value: i64) -> std::result::Result<(), TestError> {
        let mut conn = acquire(pool)
            .await
            .map_err(|err| TestError::Sql(err.to_string()))?;
        sqlx::query("INSERT INTO items (value) VALUES ($1)")
            .bind(value)
            .execute(&mut *conn)
            .await
            .map_err(|err| TestError::Sql(err.to_string()))?;
        Ok(())
    }

    async fn values(pool: &PgPool) -> Vec<i64> {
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
    async fn concurrent_units_of_work_are_serialized_against_each_other() {
        let (transactor, pool) = setup().await;

        // Reads the current maximum and inserts the next value after a
        // pause: two interleaved runs would both read the same maximum and
        // insert the same value.
        let insert_next = || {
            transactor.transaction(async {
                let max: i64 = {
                    let mut conn = acquire(&pool)
                        .await
                        .map_err(|err| TestError::Sql(err.to_string()))?;
                    sqlx::query_scalar("SELECT COALESCE(MAX(value), 0) FROM items")
                        .fetch_one(&mut *conn)
                        .await
                        .map_err(|err| TestError::Sql(err.to_string()))?
                };
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                insert(&pool, max + 1).await
            })
        };

        let (first, second) = tokio::join!(insert_next(), insert_next());

        first.unwrap();
        second.unwrap();
        assert_eq!(values(&pool).await, vec![1, 2]);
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

    /// Units of work are serialized; while they queue up, the pool's
    /// connections must stay free for everything else (every RPC's session
    /// lookup in `tools::auth` among them).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn queued_units_of_work_leave_the_pools_connections_free() {
        let (transactor, db) = setup().await;
        let max_connections = db.pool().options().get_max_connections() as usize;

        // More units than the pool has connections, each holding the lock
        // for a while.
        let units: Vec<_> = (0..max_connections * 2)
            .map(|_| {
                let transactor = transactor.clone();
                tokio::spawn(async move {
                    transactor
                        .transaction(async {
                            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                            Ok::<_, TestError>(())
                        })
                        .await
                })
            })
            .collect();
        // Let them all queue up.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let started = std::time::Instant::now();
        sqlx::query("SELECT 1").execute(db.pool()).await.unwrap();
        let waited = started.elapsed();

        assert!(
            waited < std::time::Duration::from_millis(200),
            "a plain query waited {waited:?} for a connection"
        );
        for unit in units {
            unit.await.unwrap().unwrap();
        }
    }
}
