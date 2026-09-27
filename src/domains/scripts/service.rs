use std::sync::Arc;

use async_trait::async_trait;
use uuid::Uuid;

use crate::tools::{clock::ClockProvider, uuid::UuidProvider};

use super::{NewScript, Result, Script, ScriptsService, storage_sqlite::ScriptsStorage};

/// The default [`ScriptsService`] implementation: generates a script's id
/// and assigns its initial version, delegating persistence to an injected
/// [`ScriptsStorage`].
pub struct DefaultScriptsService {
    storage: Arc<dyn ScriptsStorage>,
    uuid_provider: Arc<dyn UuidProvider>,
    clock_provider: Arc<dyn ClockProvider>,
}

impl DefaultScriptsService {
    pub fn new(
        storage: Arc<dyn ScriptsStorage>,
        uuid_provider: Arc<dyn UuidProvider>,
        clock_provider: Arc<dyn ClockProvider>,
    ) -> Self {
        Self {
            storage,
            uuid_provider,
            clock_provider,
        }
    }
}

#[async_trait]
impl ScriptsService for DefaultScriptsService {
    async fn create(&self, new_script: NewScript) -> Result<Script> {
        let NewScript {
            user_id,
            name,
            is_public,
            icon,
            script,
        } = new_script;

        let script = Script {
            id: self.uuid_provider.generate(),
            user_id,
            name,
            is_public,
            icon,
            version: 1,
            script,
            last_updated: self.clock_provider.now(),
        };

        self.storage.insert(&script).await?;

        Ok(script)
    }

    async fn fetch_by_id(&self, id: Uuid) -> Result<Option<Script>> {
        self.storage.fetch_by_id(id).await
    }

    async fn enable(&self, user_id: Uuid, script_id: Uuid) -> Result<()> {
        self.storage
            .enable(user_id, script_id, self.clock_provider.now())
            .await
    }

    async fn disable(&self, user_id: Uuid, script_id: Uuid) -> Result<()> {
        self.storage.disable(user_id, script_id).await
    }

    async fn list_enabled(&self, user_id: Uuid) -> Result<Vec<Script>> {
        self.storage.list_enabled(user_id).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::scripts::FakeScript;
    use crate::domains::scripts::storage_sqlite::MockScriptsStorage;
    use crate::domains::users::FakeUser;
    use crate::tools::clock::MockClockProvider;
    use crate::tools::uuid::MockUuidProvider;
    use mockall::predicate::*;

    #[tokio::test]
    async fn creates_a_script_successfully() {
        // Init
        let mut storage = MockScriptsStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut clock_provider = MockClockProvider::new();

        // Variables
        let script = FakeScript::new().build();

        // Mocks
        uuid_provider
            .expect_generate()
            .times(1)
            .return_const(script.id());
        clock_provider
            .expect_now()
            .times(1)
            .return_const(script.last_updated());
        storage
            .expect_insert()
            .with(eq(script.clone()))
            .times(1)
            .return_once(|_| Ok(()));

        // Run
        let created = DefaultScriptsService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(clock_provider),
        )
        .create(NewScript {
            user_id: script.user_id(),
            name: script.name().to_string(),
            is_public: script.is_public(),
            icon: script.icon().map(|icon| icon.to_vec()),
            script: script.script().to_string(),
        })
        .await
        .unwrap();

        // Asserts
        assert_eq!(created, script);
        assert_eq!(created.version(), 1);
    }

    #[tokio::test]
    async fn fetches_a_script_by_id() {
        // Init
        let mut storage = MockScriptsStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let clock_provider = MockClockProvider::new();

        // Variables
        let script = FakeScript::new().build();

        // Mocks
        let returned_script = script.clone();
        storage
            .expect_fetch_by_id()
            .with(eq(script.id()))
            .times(1)
            .return_once(move |_| Ok(Some(returned_script)));

        // Run
        let fetched = DefaultScriptsService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(clock_provider),
        )
        .fetch_by_id(script.id())
        .await
        .unwrap();

        // Asserts
        assert_eq!(fetched, Some(script));
    }

    #[tokio::test]
    async fn fetching_an_unknown_id_returns_none() {
        // Init
        let mut storage = MockScriptsStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let clock_provider = MockClockProvider::new();
        let id = Uuid::now_v7();

        // Mocks
        storage
            .expect_fetch_by_id()
            .with(eq(id))
            .times(1)
            .return_once(|_| Ok(None));

        // Run
        let fetched = DefaultScriptsService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(clock_provider),
        )
        .fetch_by_id(id)
        .await
        .unwrap();

        // Asserts
        assert_eq!(fetched, None);
    }

    #[tokio::test]
    async fn enables_a_script_for_a_user() {
        // Init
        let mut storage = MockScriptsStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let mut clock_provider = MockClockProvider::new();

        // Variables
        let user = FakeUser::new().build();
        let script = FakeScript::new().build();
        let now = crate::testing::random_past_time();

        // Mocks
        clock_provider.expect_now().times(1).return_const(now);
        storage
            .expect_enable()
            .with(eq(user.id()), eq(script.id()), eq(now))
            .times(1)
            .return_once(|_, _, _| Ok(()));

        // Run
        DefaultScriptsService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(clock_provider),
        )
        .enable(user.id(), script.id())
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn disables_a_script_for_a_user() {
        // Init
        let mut storage = MockScriptsStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let clock_provider = MockClockProvider::new();

        // Variables
        let user = FakeUser::new().build();
        let script = FakeScript::new().build();

        // Mocks
        storage
            .expect_disable()
            .with(eq(user.id()), eq(script.id()))
            .times(1)
            .return_once(|_, _| Ok(()));

        // Run
        DefaultScriptsService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(clock_provider),
        )
        .disable(user.id(), script.id())
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn lists_the_scripts_enabled_for_a_user() {
        // Init
        let mut storage = MockScriptsStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let clock_provider = MockClockProvider::new();

        // Variables
        let user = FakeUser::new().build();
        let scripts = vec![FakeScript::new().build(), FakeScript::new().build()];

        // Mocks
        let returned_scripts = scripts.clone();
        storage
            .expect_list_enabled()
            .with(eq(user.id()))
            .times(1)
            .return_once(move |_| Ok(returned_scripts));

        // Run
        let listed = DefaultScriptsService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(clock_provider),
        )
        .list_enabled(user.id())
        .await
        .unwrap();

        // Asserts
        assert_eq!(listed, scripts);
    }
}
