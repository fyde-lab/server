use std::sync::Arc;

use async_trait::async_trait;

use super::{FetchPlanById, Plan, PlansService, Result, storage_postgres::PlansStorage};

/// The default [`PlansService`] implementation, delegating persistence to
/// an injected [`PlansStorage`].
pub struct DefaultPlansService {
    storage: Arc<dyn PlansStorage>,
}

impl DefaultPlansService {
    pub fn new(storage: Arc<dyn PlansStorage>) -> Self {
        Self { storage }
    }
}

#[async_trait]
impl PlansService for DefaultPlansService {
    async fn fetch_by_id(&self, input: FetchPlanById) -> Result<Option<Plan>> {
        self.storage.fetch_by_id(&input.plan_id).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::plans::storage_postgres::MockPlansStorage;
    use crate::domains::plans::{FakePlan, PlansError};
    use mockall::predicate::*;

    #[tokio::test]
    async fn fetches_a_plan_by_id() {
        // Init
        let mut storage = MockPlansStorage::new();

        // Variables
        let plan = FakePlan::new().build();

        // Mocks
        let returned = plan.clone();
        storage
            .expect_fetch_by_id()
            .with(eq(plan.id().to_string()))
            .times(1)
            .return_once(move |_| Ok(Some(returned)));

        // Run
        let fetched = DefaultPlansService::new(Arc::new(storage))
            .fetch_by_id(FetchPlanById {
                plan_id: plan.id().to_string(),
            })
            .await
            .unwrap();

        // Asserts
        assert_eq!(fetched, Some(plan));
    }

    #[tokio::test]
    async fn fetching_an_unknown_plan_returns_none() {
        // Init
        let mut storage = MockPlansStorage::new();

        // Mocks
        storage
            .expect_fetch_by_id()
            .times(1)
            .return_once(|_| Ok(None));

        // Run
        let fetched = DefaultPlansService::new(Arc::new(storage))
            .fetch_by_id(FetchPlanById {
                plan_id: "gold".to_string(),
            })
            .await
            .unwrap();

        // Asserts
        assert_eq!(fetched, None);
    }

    #[tokio::test]
    async fn fetch_propagates_a_storage_failure() {
        // Init
        let mut storage = MockPlansStorage::new();

        // Mocks
        storage
            .expect_fetch_by_id()
            .times(1)
            .return_once(|_| Err(PlansError::Storage("boom".to_string())));

        // Run
        let err = DefaultPlansService::new(Arc::new(storage))
            .fetch_by_id(FetchPlanById {
                plan_id: "free".to_string(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, PlansError::Storage(_)));
    }
}
