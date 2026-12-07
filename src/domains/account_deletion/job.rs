//! The purge job: erases the users who asked to delete their account (see
//! [`super::AccountDeletionService::purge_deleted_accounts`]), on a timer.

use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinHandle;

use super::{AccountDeletionService, PurgeDeletedAccounts};

/// How often the purge job looks for users marked deleted. A marked user is
/// signed out everywhere already, so this only bounds how long its data and
/// username outlive the request.
pub const PURGE_INTERVAL: Duration = Duration::from_secs(60);

/// How many marked users a pass lists at a time. A pass goes on until it
/// has tried every marked user; each one is erased in a unit of work of its
/// own, so a backlog never holds the units-of-work lock in one long run.
const PURGE_BATCH: u32 = 100;

/// The running purge job, stopped when dropped.
pub struct PurgeJob(JoinHandle<()>);

impl Drop for PurgeJob {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Starts the purge job: a pass right away (picking up what an earlier run
/// of the server left marked), then one every `interval`.
pub fn start_purge_job(service: Arc<dyn AccountDeletionService>, interval: Duration) -> PurgeJob {
    PurgeJob(tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            run_pass(service.as_ref()).await;
        }
    }))
}

async fn run_pass(service: &dyn AccountDeletionService) {
    match service
        .purge_deleted_accounts(PurgeDeletedAccounts { limit: PURGE_BATCH })
        .await
    {
        Ok(0) => {}
        Ok(purged) => tracing::info!(purged, "purged deleted accounts"),
        Err(err) => tracing::error!(error = %err, "failed to purge deleted accounts"),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::domains::account_deletion::{AccountDeletionError, MockAccountDeletionService};

    /// A service counting its passes, the first answering `first`, the
    /// others erasing nothing.
    fn counting_service(
        first: super::super::Result<usize>,
    ) -> (Arc<dyn AccountDeletionService>, Arc<AtomicUsize>) {
        let passes = Arc::new(AtomicUsize::new(0));
        let mut first = Some(first);
        let mut service = MockAccountDeletionService::new();
        service
            .expect_purge_deleted_accounts()
            .withf(|input| input.limit == PURGE_BATCH)
            .returning({
                let passes = passes.clone();
                move |_| {
                    passes.fetch_add(1, Ordering::SeqCst);
                    first.take().unwrap_or(Ok(0))
                }
            });
        (Arc::new(service), passes)
    }

    #[tokio::test(start_paused = true)]
    async fn runs_a_pass_at_once_then_every_interval() {
        let (service, passes) = counting_service(Ok(1));

        let _job = start_purge_job(service, Duration::from_secs(60));
        tokio::time::sleep(Duration::from_secs(120) + Duration::from_millis(1)).await;

        assert_eq!(passes.load(Ordering::SeqCst), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn keeps_running_after_a_failing_pass() {
        let (service, passes) =
            counting_service(Err(AccountDeletionError::Storage("boom".to_string())));

        let _job = start_purge_job(service, Duration::from_secs(60));
        tokio::time::sleep(Duration::from_secs(60) + Duration::from_millis(1)).await;

        assert_eq!(passes.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn stops_once_dropped() {
        let (service, passes) = counting_service(Ok(0));

        let job = start_purge_job(service, Duration::from_secs(60));
        tokio::time::sleep(Duration::from_millis(1)).await;
        drop(job);
        tokio::time::sleep(Duration::from_secs(600)).await;

        assert_eq!(passes.load(Ordering::SeqCst), 1);
    }
}
