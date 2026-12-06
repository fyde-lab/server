use std::sync::Arc;

use async_trait::async_trait;

use super::{FetchPlanById, Plan, PlansService, Result, SetPlan, storage_postgres::PlansStorage};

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

    async fn list(&self) -> Result<Vec<Plan>> {
        self.storage.list().await
    }

    async fn set(&self, input: SetPlan) -> Result<Plan> {
        let SetPlan {
            id,
            max_users,
            max_scripts,
            max_sessions,
            max_size,
        } = input;
        let plan = Plan {
            id,
            max_users,
            max_scripts,
            max_sessions,
            max_size,
        };
        self.storage.upsert(&plan).await?;
        Ok(plan)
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

    #[tokio::test]
    async fn lists_every_plan() {
        // Init
        let mut storage = MockPlansStorage::new();

        // Variables
        let plans = vec![FakePlan::new().build(), FakePlan::new().build()];

        // Mocks
        let returned = plans.clone();
        storage
            .expect_list()
            .times(1)
            .return_once(move || Ok(returned));

        // Run
        let listed = DefaultPlansService::new(Arc::new(storage))
            .list()
            .await
            .unwrap();

        // Asserts
        assert_eq!(listed, plans);
    }

    #[tokio::test]
    async fn sets_a_plan() {
        // Init
        let mut storage = MockPlansStorage::new();

        // Variables
        let plan = FakePlan::new().with_id("gold").build();

        // Mocks
        storage
            .expect_upsert()
            .with(eq(plan.clone()))
            .times(1)
            .return_once(|_| Ok(()));

        // Run
        let set = DefaultPlansService::new(Arc::new(storage))
            .set(SetPlan {
                id: "gold".to_string(),
                max_users: plan.max_users(),
                max_scripts: plan.max_scripts(),
                max_sessions: plan.max_sessions(),
                max_size: plan.max_size(),
            })
            .await
            .unwrap();

        // Asserts
        assert_eq!(set, plan);
    }
}
