use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;

use crate::tools::clock::ClockProvider;

use super::models::MAX_SAMPLES;
use super::storage_postgres::StatsStorage;
use super::{ListStatsSamples, RecordStatsSample, Result, StatsSample, StatsService};

const SECS_PER_DAY: u64 = 24 * 60 * 60;

/// The default [`StatsService`] implementation, persisting through an
/// injected [`StatsStorage`].
pub struct DefaultStatsService {
    storage: Arc<dyn StatsStorage>,
    clock_provider: Arc<dyn ClockProvider>,
}

impl DefaultStatsService {
    pub fn new(storage: Arc<dyn StatsStorage>, clock_provider: Arc<dyn ClockProvider>) -> Self {
        Self {
            storage,
            clock_provider,
        }
    }
}

/// Days since the epoch, UTC, of `at`: the storage keeps one sample per day.
fn day_of(at: SystemTime) -> u64 {
    at.duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() / SECS_PER_DAY)
        .unwrap_or_default()
}

#[async_trait]
impl StatsService for DefaultStatsService {
    async fn record(&self, input: RecordStatsSample) -> Result<bool> {
        let at = self.clock_provider.now();

        self.storage
            .insert_if_absent(
                day_of(at),
                &StatsSample {
                    at,
                    stats: input.stats,
                },
            )
            .await
    }

    async fn has_todays_sample(&self) -> Result<bool> {
        self.storage.exists(day_of(self.clock_provider.now())).await
    }

    async fn list(&self, input: ListStatsSamples) -> Result<Vec<StatsSample>> {
        self.storage
            .list(input.since, input.until, MAX_SAMPLES)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::stats::Stats;
    use crate::domains::stats::storage_postgres::MockStatsStorage;
    use crate::tools::clock::MockClockProvider;
    use mockall::predicate::*;
    use std::time::Duration;

    fn stats() -> Stats {
        Stats {
            user_count: 3,
            admin_count: 1,
            account_count: 3,
            open_session_count: 4,
            script_count: 2,
            public_script_count: 1,
            changelog_entry_count: 10,
            total_size: 1024,
        }
    }

    #[tokio::test]
    async fn records_todays_sample_under_its_utc_day() {
        // Init
        let mut storage = MockStatsStorage::new();
        let mut clock = MockClockProvider::new();

        // Variables: day 19675 (2023-11-14), at 22:13:20 UTC.
        let at = UNIX_EPOCH + Duration::from_secs(1_700_000_000);

        // Mocks
        clock.expect_now().times(1).return_const(at);
        storage
            .expect_insert_if_absent()
            .with(eq(19_675), eq(StatsSample { at, stats: stats() }))
            .times(1)
            .return_once(|_, _| Ok(true));

        // Run
        let recorded = DefaultStatsService::new(Arc::new(storage), Arc::new(clock))
            .record(RecordStatsSample { stats: stats() })
            .await
            .unwrap();

        // Asserts
        assert!(recorded);
    }

    #[tokio::test]
    async fn checks_for_a_sample_under_todays_utc_day() {
        // Init
        let mut storage = MockStatsStorage::new();
        let mut clock = MockClockProvider::new();

        // Variables: day 19675 (2023-11-14), at 22:13:20 UTC.
        let at = UNIX_EPOCH + Duration::from_secs(1_700_000_000);

        // Mocks
        clock.expect_now().times(1).return_const(at);
        storage
            .expect_exists()
            .with(eq(19_675))
            .times(1)
            .return_once(|_| Ok(true));

        // Run
        let exists = DefaultStatsService::new(Arc::new(storage), Arc::new(clock))
            .has_todays_sample()
            .await
            .unwrap();

        // Asserts
        assert!(exists);
    }

    #[tokio::test]
    async fn lists_at_most_ten_years_of_samples() {
        // Init
        let mut storage = MockStatsStorage::new();

        // Variables
        let since = Some(SystemTime::UNIX_EPOCH + Duration::from_secs(100));
        let sample = StatsSample {
            at: UNIX_EPOCH + Duration::from_secs(200),
            stats: stats(),
        };

        // Mocks
        storage
            .expect_list()
            .with(eq(since), eq(None), eq(MAX_SAMPLES))
            .times(1)
            .return_once(move |_, _, _| Ok(vec![sample]));

        // Run
        let samples =
            DefaultStatsService::new(Arc::new(storage), Arc::new(MockClockProvider::new()))
                .list(ListStatsSamples { since, until: None })
                .await
                .unwrap();

        // Asserts
        assert_eq!(samples, vec![sample]);
    }
}
