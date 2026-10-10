use std::sync::Arc;

use async_trait::async_trait;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::tools::{clock::ClockProvider, transactor::Transactor, uuid::UuidProvider};

use super::{
    NewScript, Result, Script, ScriptsError, ScriptsService, UpdateScript,
    storage_sqlite::ScriptsStorage,
};

/// Hex-encoded SHA-256 digest of a script's source — see [`Script::checksum`]'s
/// doc comment for why this is computed here rather than accepted from the
/// caller.
fn compute_checksum(script: &str) -> String {
    Sha256::digest(script.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The only [`Script::type`] value accepted today.
const SCRIPT_TYPE_PARSER: &str = "parser";

/// Validates a script's `type` field: must be non-empty and, for now, equal
/// to `"parser"` — see [`Script::type`]'s doc comment for why it's a
/// `String` rather than a single-variant enum.
fn validate_script_type(script_type: &str) -> Result<()> {
    if script_type.is_empty() {
        return Err(ScriptsError::InvalidInput(
            "type must not be empty".to_string(),
        ));
    }

    if script_type != SCRIPT_TYPE_PARSER {
        return Err(ScriptsError::InvalidInput(format!(
            "type must be '{SCRIPT_TYPE_PARSER}', got '{script_type}'"
        )));
    }

    Ok(())
}

/// The default [`ScriptsService`] implementation: generates a script's id
/// and assigns its initial version, delegating persistence to an injected
/// [`ScriptsStorage`] (through an injected [`Transactor`] where several
/// storage calls must be atomic).
pub struct DefaultScriptsService {
    storage: Arc<dyn ScriptsStorage>,
    uuid_provider: Arc<dyn UuidProvider>,
    clock_provider: Arc<dyn ClockProvider>,
    transactor: Arc<dyn Transactor>,
}

impl DefaultScriptsService {
    pub fn new(
        storage: Arc<dyn ScriptsStorage>,
        uuid_provider: Arc<dyn UuidProvider>,
        clock_provider: Arc<dyn ClockProvider>,
        transactor: Arc<dyn Transactor>,
    ) -> Self {
        Self {
            storage,
            uuid_provider,
            clock_provider,
            transactor,
        }
    }
}

#[async_trait]
impl ScriptsService for DefaultScriptsService {
    async fn create(&self, new_script: NewScript) -> Result<Script> {
        let NewScript {
            user_id,
            name,
            description,
            short_description,
            is_public,
            icon,
            script,
            settings,
            r#type,
        } = new_script;

        validate_script_type(&r#type)?;

        let checksum = compute_checksum(&script);
        let script = Script {
            id: self.uuid_provider.generate(),
            user_id,
            name,
            description,
            short_description,
            is_public,
            icon,
            version: 1,
            script,
            settings,
            checksum,
            last_updated: self.clock_provider.now(),
            r#type,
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

    async fn list_public(&self) -> Result<Vec<Script>> {
        self.storage.list_public().await
    }

    async fn update(&self, update: UpdateScript) -> Result<Script> {
        // Read-modify-write in one transaction, so two concurrent updates
        // can't both read the same version and assign the same next one.
        self.transactor
            .transaction(async {
                let existing = self
                    .storage
                    .fetch_by_id(update.id)
                    .await?
                    .ok_or(ScriptsError::NotFound)?;

                if existing.user_id != update.user_id {
                    return Err(ScriptsError::Forbidden);
                }

                validate_script_type(&update.r#type)?;

                let checksum = compute_checksum(&update.script);
                let script = Script {
                    id: existing.id,
                    user_id: existing.user_id,
                    name: update.name,
                    description: update.description,
                    short_description: update.short_description,
                    is_public: update.is_public,
                    icon: update.icon,
                    version: existing.version + 1,
                    script: update.script,
                    settings: update.settings,
                    checksum,
                    last_updated: self.clock_provider.now(),
                    r#type: update.r#type,
                };

                self.storage.update(&script).await?;

                Ok(script)
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::scripts::storage_sqlite::MockScriptsStorage;
    use crate::domains::scripts::{FakeScript, ScriptSettings};
    use crate::domains::users::FakeUser;
    use crate::tools::clock::MockClockProvider;
    use crate::tools::transactor::FakeTransactor;
    use crate::tools::uuid::MockUuidProvider;
    use mockall::predicate::*;

    #[tokio::test]
    async fn creates_a_script_successfully() {
        // Init
        let mut storage = MockScriptsStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut clock_provider = MockClockProvider::new();

        // Variables — checksum is overwritten to the value the service
        // itself will compute from `script.script`, since create() derives
        // it rather than taking FakeScript's random default.
        let mut script = FakeScript::new().build();
        script.checksum = compute_checksum(&script.script);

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
            Arc::new(FakeTransactor::new()),
        )
        .create(NewScript {
            user_id: script.user_id(),
            name: script.name().to_string(),
            description: script.description().to_string(),
            short_description: script.short_description().to_string(),
            is_public: script.is_public(),
            icon: script.icon().map(|icon| icon.to_vec()),
            script: script.script().to_string(),
            settings: script.settings().clone(),
            r#type: script.r#type().to_string(),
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
            Arc::new(FakeTransactor::new()),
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
            Arc::new(FakeTransactor::new()),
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
            Arc::new(FakeTransactor::new()),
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
            Arc::new(FakeTransactor::new()),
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
            Arc::new(FakeTransactor::new()),
        )
        .list_enabled(user.id())
        .await
        .unwrap();

        // Asserts
        assert_eq!(listed, scripts);
    }

    #[tokio::test]
    async fn lists_the_public_scripts() {
        // Init
        let mut storage = MockScriptsStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let clock_provider = MockClockProvider::new();

        // Variables
        let scripts = vec![
            FakeScript::new().with_is_public(true).build(),
            FakeScript::new().with_is_public(true).build(),
        ];

        // Mocks
        let returned_scripts = scripts.clone();
        storage
            .expect_list_public()
            .times(1)
            .return_once(move || Ok(returned_scripts));

        // Run
        let listed = DefaultScriptsService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(clock_provider),
            Arc::new(FakeTransactor::new()),
        )
        .list_public()
        .await
        .unwrap();

        // Asserts
        assert_eq!(listed, scripts);
    }

    #[tokio::test]
    async fn updates_a_script_and_increments_its_version() {
        // Init
        let mut storage = MockScriptsStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let mut clock_provider = MockClockProvider::new();

        // Variables
        let existing = FakeScript::new().with_version(1).build();
        let now = crate::testing::random_past_time();

        // Mocks
        let returned_existing = existing.clone();
        storage
            .expect_fetch_by_id()
            .with(eq(existing.id()))
            .times(1)
            .return_once(move |_| Ok(Some(returned_existing)));
        clock_provider.expect_now().times(1).return_const(now);
        storage
            .expect_update()
            .withf(move |script| script.version() == 2)
            .times(1)
            .return_once(|_| Ok(()));

        // Run
        let transactor = Arc::new(FakeTransactor::new());
        let updated = DefaultScriptsService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(clock_provider),
            transactor.clone(),
        )
        .update(UpdateScript {
            id: existing.id(),
            user_id: existing.user_id(),
            name: "New Name".to_string(),
            description: "New description".to_string(),
            short_description: "New short description".to_string(),
            is_public: true,
            icon: Some(vec![9, 9, 9]),
            script: "echo updated".to_string(),
            settings: ScriptSettings::default(),
            r#type: "parser".to_string(),
        })
        .await
        .unwrap();

        // Asserts
        assert_eq!((transactor.commits(), transactor.rollbacks()), (1, 0));
        assert_eq!(updated.version(), 2);
        assert_eq!(updated.name(), "New Name");
        assert_eq!(updated.last_updated(), now);
        assert_eq!(updated.checksum(), compute_checksum("echo updated"));
    }

    #[tokio::test]
    async fn updating_an_unknown_script_fails_with_not_found() {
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
        let err = DefaultScriptsService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(clock_provider),
            Arc::new(FakeTransactor::new()),
        )
        .update(UpdateScript {
            id,
            user_id: Uuid::now_v7(),
            name: "New Name".to_string(),
            description: "New description".to_string(),
            short_description: "New short description".to_string(),
            is_public: false,
            icon: None,
            script: "echo updated".to_string(),
            settings: ScriptSettings::default(),
            r#type: "parser".to_string(),
        })
        .await
        .unwrap_err();

        // Asserts
        assert!(matches!(err, ScriptsError::NotFound));
    }

    #[tokio::test]
    async fn updating_a_script_owned_by_another_user_fails_with_forbidden() {
        // Init
        let mut storage = MockScriptsStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let clock_provider = MockClockProvider::new();

        // Variables
        let existing = FakeScript::new().build();
        let other_user_id = Uuid::now_v7();

        // Mocks
        let returned_existing = existing.clone();
        storage
            .expect_fetch_by_id()
            .with(eq(existing.id()))
            .times(1)
            .return_once(move |_| Ok(Some(returned_existing)));

        // Run
        let transactor = Arc::new(FakeTransactor::new());
        let err = DefaultScriptsService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(clock_provider),
            transactor.clone(),
        )
        .update(UpdateScript {
            id: existing.id(),
            user_id: other_user_id,
            name: "New Name".to_string(),
            description: "New description".to_string(),
            short_description: "New short description".to_string(),
            is_public: false,
            icon: None,
            script: "echo updated".to_string(),
            settings: ScriptSettings::default(),
            r#type: "parser".to_string(),
        })
        .await
        .unwrap_err();

        // Asserts
        assert_eq!((transactor.commits(), transactor.rollbacks()), (0, 1));
        assert!(matches!(err, ScriptsError::Forbidden));
    }

    #[tokio::test]
    async fn creating_a_script_with_an_empty_type_fails_with_invalid_input() {
        // Init
        let storage = MockScriptsStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let clock_provider = MockClockProvider::new();
        let script = FakeScript::new().build();

        // Run
        let err = DefaultScriptsService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(clock_provider),
            Arc::new(FakeTransactor::new()),
        )
        .create(NewScript {
            user_id: script.user_id(),
            name: script.name().to_string(),
            description: script.description().to_string(),
            short_description: script.short_description().to_string(),
            is_public: script.is_public(),
            icon: script.icon().map(|icon| icon.to_vec()),
            script: script.script().to_string(),
            settings: script.settings().clone(),
            r#type: String::new(),
        })
        .await
        .unwrap_err();

        // Asserts
        assert!(matches!(err, ScriptsError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn creating_a_script_with_an_unsupported_type_fails_with_invalid_input() {
        // Init
        let storage = MockScriptsStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let clock_provider = MockClockProvider::new();
        let script = FakeScript::new().build();

        // Run
        let err = DefaultScriptsService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(clock_provider),
            Arc::new(FakeTransactor::new()),
        )
        .create(NewScript {
            user_id: script.user_id(),
            name: script.name().to_string(),
            description: script.description().to_string(),
            short_description: script.short_description().to_string(),
            is_public: script.is_public(),
            icon: script.icon().map(|icon| icon.to_vec()),
            script: script.script().to_string(),
            settings: script.settings().clone(),
            r#type: "scraper".to_string(),
        })
        .await
        .unwrap_err();

        // Asserts
        assert!(matches!(err, ScriptsError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn updating_a_script_with_an_unsupported_type_fails_with_invalid_input() {
        // Init
        let mut storage = MockScriptsStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let clock_provider = MockClockProvider::new();
        let existing = FakeScript::new().build();

        // Mocks
        let returned_existing = existing.clone();
        storage
            .expect_fetch_by_id()
            .with(eq(existing.id()))
            .times(1)
            .return_once(move |_| Ok(Some(returned_existing)));

        // Run
        let err = DefaultScriptsService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(clock_provider),
            Arc::new(FakeTransactor::new()),
        )
        .update(UpdateScript {
            id: existing.id(),
            user_id: existing.user_id(),
            name: "New Name".to_string(),
            description: "New description".to_string(),
            short_description: "New short description".to_string(),
            is_public: true,
            icon: None,
            script: "echo updated".to_string(),
            settings: ScriptSettings::default(),
            r#type: String::new(),
        })
        .await
        .unwrap_err();

        // Asserts
        assert!(matches!(err, ScriptsError::InvalidInput(_)));
    }

    #[test]
    fn compute_checksum_is_deterministic() {
        assert_eq!(compute_checksum("return 1"), compute_checksum("return 1"));
    }

    #[test]
    fn compute_checksum_differs_for_different_content() {
        assert_ne!(compute_checksum("return 1"), compute_checksum("return 2"));
    }

    #[test]
    fn compute_checksum_is_a_64_char_hex_string() {
        let checksum = compute_checksum("return 1");

        assert_eq!(checksum.len(), 64);
        assert!(checksum.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
