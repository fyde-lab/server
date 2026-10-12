//! The transactor pattern: lets `service.rs` code group several storage
//! calls — possibly spanning several domains' storages — into a single
//! atomic unit of work, without depending on any particular database or
//! threading a transaction handle through every storage method.
//!
//! Services depend only on the storage-agnostic [`Transactor`] trait and
//! wrap their unit of work in [`Transactor::transaction`]; the concrete
//! [`PostgresTransactor`] makes every storage call issued from inside that
//! work (through [`acquire`]) run on the same Postgres transaction, committed
//! if the work succeeds and rolled back if it fails.

mod storage_postgres;

use std::future::Future;
use std::pin::Pin;

use async_trait::async_trait;

pub use storage_postgres::{Connection, PostgresTransactor, acquire};

#[derive(Debug, thiserror::Error)]
#[error("transaction error: {0}")]
pub struct TransactorError(pub String);

pub type Result<T> = std::result::Result<T, TransactorError>;

/// A unit of work run inside a transaction by [`Transactor::run`],
/// resolving to `true` to commit it or `false` to roll it back.
pub type Work<'a> = Pin<Box<dyn Future<Output = bool> + Send + 'a>>;

/// Runs units of work atomically. Kept dyn-compatible (and so injectable as
/// `Arc<dyn Transactor>`, like every other dependency) by taking a boxed,
/// type-erased [`Work`]; call sites use the generic
/// [`Transactor::transaction`] wrapper instead of [`Transactor::run`]
/// directly.
#[async_trait]
pub trait Transactor: Send + Sync {
    /// Runs `work` inside a transaction, committing it if `work` resolves
    /// to `true` and rolling it back otherwise. Called from inside another
    /// transaction's work, `work` runs nested in it instead (rolling back
    /// only its own writes on `false`), and the outermost transaction still
    /// decides whether anything is committed. Fails only if the transaction
    /// itself can't be opened, committed, or rolled back — never because of
    /// `work`'s own outcome.
    async fn run<'a>(&'a self, work: Work<'a>) -> Result<()>;
}

impl dyn Transactor {
    /// Runs `work` inside a transaction (see [`Transactor::run`]),
    /// committing it if `work` returns `Ok` and rolling it back if it
    /// returns `Err`. `work`'s own error takes precedence over a failure to
    /// roll back, which is only logged.
    pub async fn transaction<T, E, Fut>(&self, work: Fut) -> std::result::Result<T, E>
    where
        Fut: Future<Output = std::result::Result<T, E>> + Send,
        T: Send,
        E: Send + From<TransactorError>,
    {
        let mut outcome = None;
        let run = self
            .run(Box::pin(async {
                let result = work.await;
                let commit = result.is_ok();
                outcome = Some(result);
                commit
            }))
            .await;

        match (run, outcome) {
            (run, Some(Err(err))) => {
                if let Err(rollback_err) = run {
                    tracing::error!(error = %rollback_err, "failed to roll back a failed unit of work");
                }
                Err(err)
            }
            (Err(err), _) => Err(err.into()),
            (Ok(()), Some(Ok(value))) => Ok(value),
            (Ok(()), None) => Err(TransactorError(
                "transaction completed without running its work".to_string(),
            )
            .into()),
        }
    }
}

/// A [`Transactor`] for `service.rs` tests, which run against `mockall`
/// storages rather than a real database: runs each unit of work directly,
/// with no actual transaction, and records whether it would have been
/// committed or rolled back, so tests can assert on it. Hand-written
/// rather than a `mockall` mock because a mock's `returning` closure is
/// synchronous and so can't drive the [`Work`] future it's handed.
#[cfg(test)]
#[derive(Default)]
pub struct FakeTransactor {
    commits: std::sync::atomic::AtomicUsize,
    rollbacks: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
impl FakeTransactor {
    pub fn new() -> Self {
        Self::default()
    }

    /// How many units of work completed successfully (would have been
    /// committed).
    pub fn commits(&self) -> usize {
        self.commits.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// How many units of work failed (would have been rolled back).
    pub fn rollbacks(&self) -> usize {
        self.rollbacks.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[cfg(test)]
#[async_trait]
impl Transactor for FakeTransactor {
    async fn run<'a>(&'a self, work: Work<'a>) -> Result<()> {
        let counter = if work.await {
            &self.commits
        } else {
            &self.rollbacks
        };
        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[derive(Debug, PartialEq)]
    enum TestError {
        Work,
        Transactor(String),
    }

    impl From<TransactorError> for TestError {
        fn from(err: TransactorError) -> Self {
            TestError::Transactor(err.0)
        }
    }

    /// A transactor whose transaction itself always fails, before or after
    /// running the work depending on `run_work`.
    struct FailingTransactor {
        run_work: bool,
    }

    #[async_trait]
    impl Transactor for FailingTransactor {
        async fn run<'a>(&'a self, work: Work<'a>) -> Result<()> {
            if self.run_work {
                work.await;
            }
            Err(TransactorError("boom".to_string()))
        }
    }

    #[tokio::test]
    async fn transaction_returns_the_works_value_and_commits_on_ok() {
        let fake = Arc::new(FakeTransactor::new());
        let transactor: Arc<dyn Transactor> = fake.clone();

        let value = transactor
            .transaction(async { Ok::<_, TestError>(42) })
            .await
            .unwrap();

        assert_eq!(value, 42);
        assert_eq!((fake.commits(), fake.rollbacks()), (1, 0));
    }

    #[tokio::test]
    async fn transaction_returns_the_works_error_and_rolls_back_on_err() {
        let fake = Arc::new(FakeTransactor::new());
        let transactor: Arc<dyn Transactor> = fake.clone();

        let err = transactor
            .transaction(async { Err::<(), _>(TestError::Work) })
            .await
            .unwrap_err();

        assert_eq!(err, TestError::Work);
        assert_eq!((fake.commits(), fake.rollbacks()), (0, 1));
    }

    #[tokio::test]
    async fn transaction_surfaces_a_failure_to_open_the_transaction() {
        let transactor: Arc<dyn Transactor> = Arc::new(FailingTransactor { run_work: false });

        let err = transactor
            .transaction(async { Ok::<_, TestError>(()) })
            .await
            .unwrap_err();

        assert_eq!(err, TestError::Transactor("boom".to_string()));
    }

    #[tokio::test]
    async fn transaction_surfaces_a_failure_to_commit() {
        let transactor: Arc<dyn Transactor> = Arc::new(FailingTransactor { run_work: true });

        let err = transactor
            .transaction(async { Ok::<_, TestError>(()) })
            .await
            .unwrap_err();

        assert_eq!(err, TestError::Transactor("boom".to_string()));
    }

    #[tokio::test]
    async fn transaction_prefers_the_works_error_over_a_failure_to_roll_back() {
        let transactor: Arc<dyn Transactor> = Arc::new(FailingTransactor { run_work: true });

        let err = transactor
            .transaction(async { Err::<(), _>(TestError::Work) })
            .await
            .unwrap_err();

        assert_eq!(err, TestError::Work);
    }
}
