use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use async_trait::async_trait;
use uuid::Uuid;

use crate::domains::users::{FetchUserById, UsersService};
use crate::tools::store::{StoreClient, StoreParameter, StoreParameterType, StoreScript};
use crate::tools::{clock::ClockProvider, transactor::Transactor};

use super::{
    CountScriptEnabledBy, CountUserEnabledScripts, DeleteUserScripts, ListPublicScripts,
    ListScripts, ListUserScripts, Result, Script, ScriptMetadata, ScriptMetadataPage,
    ScriptParameter, ScriptParameterChoice, ScriptParameterType, ScriptSettings, ScriptsCursor,
    ScriptsError, ScriptsPage, ScriptsService, ScriptsStats, storage_postgres::ScriptsStorage,
};

/// How many scripts a listing page holds when the caller doesn't say.
const DEFAULT_PAGE_SIZE: u32 = 20;

/// The most scripts a listing page holds, whatever the caller asks for:
/// a listing carries every script's settings (but neither its content nor
/// its icon), so a page has to stay small enough for the client to decode
/// (tonic's default limit is 4 MiB) — a few KiB per script at most, so a
/// few hundred KiB a page. Large enough for a client to fetch the whole
/// catalog in one call, rather than one round trip per 20 scripts.
const MAX_PAGE_SIZE: u32 = 200;

/// The page size a listing asking for `page_size` gets: [`DEFAULT_PAGE_SIZE`]
/// for 0, at most [`MAX_PAGE_SIZE`].
fn page_limit(page_size: u32) -> u32 {
    match page_size {
        0 => DEFAULT_PAGE_SIZE,
        page_size => page_size.min(MAX_PAGE_SIZE),
    }
}

/// Whole seconds since the Unix epoch, what a page token carries.
fn unix_secs(time: std::time::SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Encodes `cursor` as the opaque `next_page_token` handed to the client:
/// `<sorted_at, in Unix seconds>_<id>`.
fn encode_page_token(cursor: &ScriptsCursor) -> String {
    format!("{}_{}", unix_secs(cursor.sorted_at), cursor.id)
}

/// Decodes a `page_token` [`encode_page_token`] produced, or `None` for an
/// empty one (the first page). Fails with [`ScriptsError::InvalidInput`]
/// for anything else.
fn parse_page_token(page_token: &str) -> Result<Option<ScriptsCursor>> {
    if page_token.is_empty() {
        return Ok(None);
    }

    let invalid = || ScriptsError::InvalidInput(format!("invalid page token '{page_token}'"));
    let (secs, id) = page_token.split_once('_').ok_or_else(invalid)?;
    let secs: i64 = secs.parse().map_err(|_| invalid())?;
    let secs = u64::try_from(secs).map_err(|_| invalid())?;
    let id = Uuid::parse_str(id).map_err(|_| invalid())?;

    Ok(Some(ScriptsCursor {
        sorted_at: UNIX_EPOCH + Duration::from_secs(secs),
        id,
    }))
}

/// The cursor resuming right after `metadata` in [`ScriptsService::list_public`]'s
/// order, at a whole second like the page token carrying it.
fn public_cursor(metadata: &ScriptMetadata) -> ScriptsCursor {
    ScriptsCursor {
        sorted_at: UNIX_EPOCH + Duration::from_secs(unix_secs(metadata.last_updated)),
        id: metadata.id,
    }
}

/// Orders cursors newest first, `id` (descending) breaking ties.
fn newest_first(a: &ScriptsCursor, b: &ScriptsCursor) -> std::cmp::Ordering {
    (b.sorted_at, b.id).cmp(&(a.sorted_at, a.id))
}

/// Whether `cursor` sorts strictly after `after` in [`newest_first`] order.
fn comes_after(cursor: &ScriptsCursor, after: &ScriptsCursor) -> bool {
    (cursor.sorted_at, cursor.id) < (after.sorted_at, after.id)
}

/// Turns the up to `limit + 1` listed scripts into a page of at most
/// `limit`: the extra one, if there, only tells that another page follows,
/// resuming right after this page's last script.
fn into_page(mut listed: Vec<(ScriptMetadata, ScriptsCursor)>, limit: u32) -> ScriptMetadataPage {
    let next_page_token = if listed.len() > limit as usize {
        listed.truncate(limit as usize);
        listed.last().map(|(_, cursor)| encode_page_token(cursor))
    } else {
        None
    };

    ScriptMetadataPage {
        scripts: listed.into_iter().map(|(metadata, _)| metadata).collect(),
        next_page_token,
    }
}

fn parameter_from_store(parameter: StoreParameter) -> ScriptParameter {
    ScriptParameter {
        label: parameter.label,
        placeholder: parameter.placeholder,
        parameter_type: match parameter.parameter_type {
            StoreParameterType::String => ScriptParameterType::String,
            StoreParameterType::Number => ScriptParameterType::Number,
            StoreParameterType::Boolean => ScriptParameterType::Boolean,
        },
        required: parameter.required,
        secret: parameter.secret,
        choices: parameter
            .choices
            .into_iter()
            .map(|choice| ScriptParameterChoice {
                value: choice.value,
                label: choice.label,
            })
            .collect(),
    }
}

/// Splits a script the store serves into its metadata and its source (only
/// there when fetched alone).
fn from_store(script: StoreScript) -> (ScriptMetadata, Option<String>) {
    let metadata = ScriptMetadata {
        id: script.id,
        name: script.name,
        description: script.description,
        short_description: script.short_description,
        // The store only serves approved scripts, for everyone.
        is_public: true,
        icon_id: script.icon_id,
        version: script.version,
        settings: ScriptSettings {
            parameters: script
                .parameters
                .into_iter()
                .map(|(key, parameter)| (key, parameter_from_store(parameter)))
                .collect(),
            allowed_domains: script.allowed_domains,
        },
        last_updated: script.last_updated,
        r#type: script.script_type,
        uses_browser: script.uses_browser,
    };
    (metadata, script.source)
}

/// The default [`ScriptsService`] implementation: reads scripts from the
/// injected [`StoreClient`], keeps which ones each user enabled in an
/// injected [`ScriptsStorage`] (through an injected [`Transactor`] where
/// several storage calls must be atomic), and enforces each user's limit on
/// enabled scripts, looking users up through the injected [`UsersService`].
pub struct DefaultScriptsService {
    storage: Arc<dyn ScriptsStorage>,
    store: Arc<dyn StoreClient>,
    users: Arc<dyn UsersService>,
    clock_provider: Arc<dyn ClockProvider>,
    transactor: Arc<dyn Transactor>,
}

impl DefaultScriptsService {
    pub fn new(
        storage: Arc<dyn ScriptsStorage>,
        store: Arc<dyn StoreClient>,
        users: Arc<dyn UsersService>,
        clock_provider: Arc<dyn ClockProvider>,
        transactor: Arc<dyn Transactor>,
    ) -> Self {
        Self {
            storage,
            store,
            users,
            clock_provider,
            transactor,
        }
    }

    /// Every script the store serves, newest first ([`newest_first`] on
    /// [`public_cursor`]), each with the cursor resuming right after it.
    async fn live_scripts(&self) -> Result<Vec<(ScriptMetadata, ScriptsCursor)>> {
        let mut scripts: Vec<_> = self
            .store
            .list_scripts()
            .await?
            .into_iter()
            .map(|script| {
                let (metadata, _) = from_store(script);
                let cursor = public_cursor(&metadata);
                (metadata, cursor)
            })
            .collect();
        scripts.sort_by(|(_, a), (_, b)| newest_first(a, b));
        Ok(scripts)
    }
}

#[async_trait]
impl ScriptsService for DefaultScriptsService {
    async fn fetch_by_id(&self, id: Uuid) -> Result<Option<Script>> {
        let Some(script) = self.store.fetch_script(id).await? else {
            return Ok(None);
        };
        let (metadata, source) = from_store(script);
        let script = source.ok_or_else(|| {
            ScriptsError::Storage(format!("the store served script {id} without its source"))
        })?;

        Ok(Some(Script { metadata, script }))
    }

    async fn enable(&self, user_id: Uuid, script_id: Uuid) -> Result<()> {
        // Asked of the store before the unit of work, which mustn't wait on
        // the network while it holds the database's lock.
        let served = self
            .store
            .list_scripts()
            .await?
            .iter()
            .any(|script| script.id == script_id);
        if !served {
            return Err(ScriptsError::NotFound);
        }

        // Count-check-insert in one transaction, so two concurrent enables
        // can't both pass the check against the same count.
        self.transactor
            .transaction(async {
                // Already enabled: a no-op, which mustn't be refused even
                // for a user sitting exactly at its limit.
                if self.storage.is_enabled(user_id, script_id).await? {
                    return Ok(());
                }

                let user = self
                    .users
                    .fetch_by_id(FetchUserById { user_id })
                    .await
                    .map_err(|err| {
                        ScriptsError::Storage(format!("failed to fetch user {user_id}: {err}"))
                    })?
                    .ok_or_else(|| ScriptsError::Storage(format!("user {user_id} not found")))?;
                let max_scripts = user.limits().max_scripts;

                let enabled = self.storage.count_enabled_for_user(user_id).await?;
                if enabled >= u64::from(max_scripts) {
                    return Err(ScriptsError::QuotaExceeded(format!(
                        "user {user_id} already has {enabled} scripts enabled, the most its {max_scripts}-script limit allows"
                    )));
                }

                self.storage
                    .enable(user_id, script_id, self.clock_provider.now())
                    .await
            })
            .await
    }

    async fn disable(&self, user_id: Uuid, script_id: Uuid) -> Result<()> {
        self.storage.disable(user_id, script_id).await
    }

    async fn list_enabled(&self, input: ListUserScripts) -> Result<ScriptMetadataPage> {
        let limit = page_limit(input.page_size);
        let after = parse_page_token(&input.page_token)?;

        // One more than the page holds, to tell whether another follows.
        let enabled = self
            .storage
            .list_enabled(input.user_id, after, limit + 1)
            .await?;
        if enabled.is_empty() {
            return Ok(into_page(Vec::new(), limit));
        }

        let mut served: HashMap<Uuid, ScriptMetadata> = self
            .store
            .list_scripts()
            .await?
            .into_iter()
            .map(|script| (script.id, from_store(script).0))
            .collect();

        // The page and its token follow what the user enabled: a script the
        // store no longer serves is left out, without shifting the next
        // page.
        let next_page_token = (enabled.len() > limit as usize)
            .then(|| encode_page_token(&enabled[limit as usize - 1]));
        let scripts = enabled
            .iter()
            .take(limit as usize)
            .filter_map(|cursor| served.remove(&cursor.id))
            .collect();

        Ok(ScriptMetadataPage {
            scripts,
            next_page_token,
        })
    }

    async fn list_public(&self, input: ListPublicScripts) -> Result<ScriptMetadataPage> {
        let limit = page_limit(input.page_size);
        let after = parse_page_token(&input.page_token)?;

        // One more than the page holds, to tell whether another follows.
        let listed = self
            .live_scripts()
            .await?
            .into_iter()
            .filter(|(_, cursor)| after.is_none_or(|after| comes_after(cursor, &after)))
            .take(limit as usize + 1)
            .collect();

        Ok(into_page(listed, limit))
    }

    async fn list_all(&self, input: ListScripts) -> Result<ScriptsPage> {
        // Owners live in the store, and every script it serves is public.
        if input.owner_user_id.is_some() || input.is_public == Some(false) {
            return Ok(ScriptsPage {
                scripts: Vec::new(),
                total: 0,
            });
        }

        let name_contains = input.name_contains.map(|name| name.to_lowercase());
        let matching: Vec<ScriptMetadata> = self
            .live_scripts()
            .await?
            .into_iter()
            .map(|(metadata, _)| metadata)
            .filter(|metadata| {
                input
                    .script_type
                    .as_deref()
                    .is_none_or(|script_type| metadata.r#type == script_type)
            })
            .filter(|metadata| {
                name_contains
                    .as_deref()
                    .is_none_or(|name| metadata.name.to_lowercase().contains(name))
            })
            .collect();

        let total = matching.len() as u64;
        let scripts = matching
            .into_iter()
            .skip(usize::try_from(input.offset).unwrap_or(usize::MAX))
            .take(input.limit as usize)
            .collect();
        Ok(ScriptsPage { scripts, total })
    }

    async fn delete_all_for_user(&self, input: DeleteUserScripts) -> Result<u64> {
        self.storage.delete_all_for_user(input.user_id).await
    }

    async fn stats(&self) -> Result<ScriptsStats> {
        let script_count = self.store.list_scripts().await?.len() as u64;
        Ok(ScriptsStats {
            script_count,
            public_script_count: script_count,
        })
    }

    async fn count_enabled_for_user(&self, input: CountUserEnabledScripts) -> Result<u64> {
        self.storage.count_enabled_for_user(input.user_id).await
    }

    async fn count_enabled_by(&self, input: CountScriptEnabledBy) -> Result<u64> {
        self.storage.count_enabled_by(input.script_id).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::scripts::FakeScriptMetadata;
    use crate::domains::scripts::storage_postgres::MockScriptsStorage;
    use crate::domains::users::{FakeUser, MockUsersService, User, UserLimits};
    use crate::tools::clock::MockClockProvider;
    use crate::tools::store::{MockStoreClient, StoreError, StoreParameterChoice};
    use crate::tools::transactor::FakeTransactor;
    use mockall::predicate::*;

    /// What the store serves for `metadata` (with `source`, if fetched
    /// alone).
    fn store_script(metadata: &ScriptMetadata, source: Option<&str>) -> StoreScript {
        StoreScript {
            id: metadata.id,
            name: metadata.name.clone(),
            version: metadata.version,
            last_updated: metadata.last_updated,
            description: metadata.description.clone(),
            short_description: metadata.short_description.clone(),
            allowed_domains: metadata.settings.allowed_domains.clone(),
            script_type: metadata.r#type.clone(),
            parameters: metadata
                .settings
                .parameters
                .iter()
                .map(|(key, parameter)| {
                    (
                        key.clone(),
                        StoreParameter {
                            label: parameter.label.clone(),
                            placeholder: parameter.placeholder.clone(),
                            parameter_type: match parameter.parameter_type {
                                ScriptParameterType::String => StoreParameterType::String,
                                ScriptParameterType::Number => StoreParameterType::Number,
                                ScriptParameterType::Boolean => StoreParameterType::Boolean,
                            },
                            required: parameter.required,
                            secret: parameter.secret,
                            choices: parameter
                                .choices
                                .iter()
                                .map(|choice| StoreParameterChoice {
                                    value: choice.value.clone(),
                                    label: choice.label.clone(),
                                })
                                .collect(),
                        },
                    )
                })
                .collect(),
            icon_id: metadata.icon_id,
            uses_browser: metadata.uses_browser,
            source: source.map(str::to_string),
        }
    }

    /// A store listing `scripts`, as often as it's asked.
    fn store_serving(scripts: &[ScriptMetadata]) -> MockStoreClient {
        let served: Vec<_> = scripts
            .iter()
            .map(|metadata| store_script(metadata, None))
            .collect();
        let mut store = MockStoreClient::new();
        store
            .expect_list_scripts()
            .returning(move || Ok(served.clone()));
        store
    }

    /// `n` scripts, updated a second apart, oldest first.
    fn scripts_updated_a_second_apart(n: u64) -> Vec<ScriptMetadata> {
        (0..n)
            .map(|i| {
                FakeScriptMetadata::new()
                    .with_last_updated(UNIX_EPOCH + Duration::from_secs(1_700_000_000 + i))
                    .build()
            })
            .collect()
    }

    fn service(
        storage: MockScriptsStorage,
        store: MockStoreClient,
        transactor: Arc<FakeTransactor>,
    ) -> DefaultScriptsService {
        DefaultScriptsService::new(
            Arc::new(storage),
            Arc::new(store),
            Arc::new(MockUsersService::new()),
            Arc::new(MockClockProvider::new()),
            transactor,
        )
    }

    #[tokio::test]
    async fn fetches_a_script_with_its_source_from_the_store() {
        // Variables
        let metadata = FakeScriptMetadata::new().build();
        let id = metadata.id;

        // Mocks
        let mut store = MockStoreClient::new();
        let served = store_script(&metadata, Some("return 1"));
        store
            .expect_fetch_script()
            .with(eq(id))
            .times(1)
            .return_once(move |_| Ok(Some(served)));

        // Run
        let script = service(
            MockScriptsStorage::new(),
            store,
            Arc::new(FakeTransactor::new()),
        )
        .fetch_by_id(id)
        .await
        .unwrap();

        // Asserts
        assert_eq!(
            script,
            Some(Script {
                metadata,
                script: "return 1".to_string(),
            })
        );
    }

    #[tokio::test]
    async fn fetching_a_script_the_store_doesnt_serve_returns_none() {
        let mut store = MockStoreClient::new();
        store.expect_fetch_script().return_once(|_| Ok(None));

        let script = service(
            MockScriptsStorage::new(),
            store,
            Arc::new(FakeTransactor::new()),
        )
        .fetch_by_id(Uuid::now_v7())
        .await
        .unwrap();

        assert_eq!(script, None);
    }

    #[tokio::test]
    async fn a_store_failure_is_a_storage_error() {
        let mut store = MockStoreClient::new();
        store
            .expect_fetch_script()
            .return_once(|_| Err(StoreError("unreachable".to_string())));

        let err = service(
            MockScriptsStorage::new(),
            store,
            Arc::new(FakeTransactor::new()),
        )
        .fetch_by_id(Uuid::now_v7())
        .await
        .unwrap_err();

        assert!(matches!(err, ScriptsError::Storage(_)), "{err:?}");
    }

    /// A user allowed `max_scripts` enabled scripts at once.
    fn user_allowing(max_scripts: u32) -> User {
        let limits = FakeUser::new().build().limits();
        FakeUser::new()
            .with_limits(UserLimits {
                max_scripts,
                ..limits
            })
            .build()
    }

    /// Mocks resolving `user`, with its limits.
    fn users_resolving(user: &User) -> MockUsersService {
        let mut users = MockUsersService::new();
        let returned = user.clone();
        users
            .expect_fetch_by_id()
            .with(eq(FetchUserById { user_id: user.id() }))
            .times(1)
            .return_once(move |_| Ok(Some(returned)));
        users
    }

    #[tokio::test]
    async fn enables_a_script_for_a_user() {
        // Init
        let mut storage = MockScriptsStorage::new();
        let mut clock_provider = MockClockProvider::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let user = user_allowing(5);
        let script = FakeScriptMetadata::new().build();
        let now = crate::testing::random_past_time();
        let users = users_resolving(&user);

        // Mocks
        storage
            .expect_is_enabled()
            .with(eq(user.id()), eq(script.id()))
            .times(1)
            .return_once(|_, _| Ok(false));
        storage
            .expect_count_enabled_for_user()
            .with(eq(user.id()))
            .times(1)
            .return_once(|_| Ok(4));
        clock_provider.expect_now().times(1).return_const(now);
        storage
            .expect_enable()
            .with(eq(user.id()), eq(script.id()), eq(now))
            .times(1)
            .return_once(|_, _, _| Ok(()));

        // Run
        DefaultScriptsService::new(
            Arc::new(storage),
            Arc::new(store_serving(std::slice::from_ref(&script))),
            Arc::new(users),
            Arc::new(clock_provider),
            transactor.clone(),
        )
        .enable(user.id(), script.id())
        .await
        .unwrap();

        // Asserts
        assert_eq!(transactor.commits(), 1);
    }

    #[tokio::test]
    async fn enabling_a_script_the_store_doesnt_serve_fails_with_not_found() {
        // Init
        let mut storage = MockScriptsStorage::new();
        let transactor = Arc::new(FakeTransactor::new());
        storage.expect_enable().never();

        // Run
        let err = service(
            storage,
            store_serving(&[FakeScriptMetadata::new().build()]),
            transactor.clone(),
        )
        .enable(Uuid::now_v7(), Uuid::now_v7())
        .await
        .unwrap_err();

        // Asserts
        assert!(matches!(err, ScriptsError::NotFound), "{err:?}");
        assert_eq!(transactor.commits() + transactor.rollbacks(), 0);
    }

    #[tokio::test]
    async fn enabling_a_script_over_the_users_limit_fails_with_quota_exceeded() {
        // Init
        let mut storage = MockScriptsStorage::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let user = user_allowing(5);
        let script = FakeScriptMetadata::new().build();
        let users = users_resolving(&user);

        // Mocks
        storage
            .expect_is_enabled()
            .times(1)
            .return_once(|_, _| Ok(false));
        storage
            .expect_count_enabled_for_user()
            .with(eq(user.id()))
            .times(1)
            .return_once(|_| Ok(5));
        // No `expect_enable()`: nothing must be enabled.

        // Run
        let err = DefaultScriptsService::new(
            Arc::new(storage),
            Arc::new(store_serving(std::slice::from_ref(&script))),
            Arc::new(users),
            Arc::new(MockClockProvider::new()),
            transactor.clone(),
        )
        .enable(user.id(), script.id())
        .await
        .unwrap_err();

        // Asserts
        assert!(matches!(err, ScriptsError::QuotaExceeded(_)));
        assert_eq!(transactor.rollbacks(), 1);
    }

    #[tokio::test]
    async fn re_enabling_an_enabled_script_is_a_no_op_even_at_the_users_limit() {
        // Init
        let mut storage = MockScriptsStorage::new();

        // Variables
        let user = FakeUser::new().build();
        let script = FakeScriptMetadata::new().build();

        // Mocks
        // No users/count expectations: an already-enabled script
        // short-circuits before the quota is even looked at.
        storage
            .expect_is_enabled()
            .with(eq(user.id()), eq(script.id()))
            .times(1)
            .return_once(|_, _| Ok(true));

        // Run
        service(
            storage,
            store_serving(std::slice::from_ref(&script)),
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
        let (user_id, script_id) = (Uuid::now_v7(), Uuid::now_v7());

        // Mocks
        storage
            .expect_disable()
            .with(eq(user_id), eq(script_id))
            .times(1)
            .return_once(|_, _| Ok(()));

        // Run
        service(
            storage,
            MockStoreClient::new(),
            Arc::new(FakeTransactor::new()),
        )
        .disable(user_id, script_id)
        .await
        .unwrap();
    }

    fn enabled_at(script: &ScriptMetadata, secs: u64) -> ScriptsCursor {
        ScriptsCursor {
            sorted_at: UNIX_EPOCH + Duration::from_secs(secs),
            id: script.id,
        }
    }

    #[tokio::test]
    async fn lists_the_scripts_enabled_for_a_user_as_the_store_serves_them() {
        // Init
        let mut storage = MockScriptsStorage::new();

        // Variables
        let user_id = Uuid::now_v7();
        let scripts = scripts_updated_a_second_apart(3);
        let enabled = vec![
            enabled_at(&scripts[0], 1_700_000_100),
            enabled_at(&scripts[2], 1_700_000_050),
        ];

        // Mocks
        storage
            .expect_list_enabled()
            .with(eq(user_id), eq(None), eq(DEFAULT_PAGE_SIZE + 1))
            .times(1)
            .return_once(move |_, _, _| Ok(enabled));

        // Run
        let page = service(
            storage,
            store_serving(&scripts),
            Arc::new(FakeTransactor::new()),
        )
        .list_enabled(ListUserScripts {
            user_id,
            page_size: 0,
            page_token: String::new(),
        })
        .await
        .unwrap();

        // Asserts
        assert_eq!(
            page,
            ScriptMetadataPage {
                scripts: vec![scripts[0].clone(), scripts[2].clone()],
                next_page_token: None,
            }
        );
    }

    #[tokio::test]
    async fn an_enabled_script_the_store_no_longer_serves_is_left_out_without_shifting_pages() {
        // Init
        let mut storage = MockScriptsStorage::new();

        // Variables
        let user_id = Uuid::now_v7();
        let scripts = scripts_updated_a_second_apart(3);
        let gone = FakeScriptMetadata::new().build();
        let enabled = vec![
            enabled_at(&scripts[0], 1_700_000_300),
            enabled_at(&gone, 1_700_000_200),
            enabled_at(&scripts[1], 1_700_000_100),
        ];
        let last_of_page = enabled[1];

        // Mocks
        storage
            .expect_list_enabled()
            .with(eq(user_id), eq(None), eq(3))
            .times(1)
            .return_once(move |_, _, _| Ok(enabled));

        // Run
        let page = service(
            storage,
            store_serving(&scripts),
            Arc::new(FakeTransactor::new()),
        )
        .list_enabled(ListUserScripts {
            user_id,
            page_size: 2,
            page_token: String::new(),
        })
        .await
        .unwrap();

        // Asserts
        assert_eq!(
            page,
            ScriptMetadataPage {
                scripts: vec![scripts[0].clone()],
                next_page_token: Some(encode_page_token(&last_of_page)),
            }
        );
    }

    #[tokio::test]
    async fn a_user_with_nothing_enabled_lists_nothing_without_asking_the_store() {
        let mut storage = MockScriptsStorage::new();
        storage
            .expect_list_enabled()
            .return_once(|_, _, _| Ok(Vec::new()));

        let page = service(
            storage,
            MockStoreClient::new(),
            Arc::new(FakeTransactor::new()),
        )
        .list_enabled(ListUserScripts {
            user_id: Uuid::now_v7(),
            page_size: 0,
            page_token: String::new(),
        })
        .await
        .unwrap();

        assert_eq!(
            page,
            ScriptMetadataPage {
                scripts: Vec::new(),
                next_page_token: None,
            }
        );
    }

    #[tokio::test]
    async fn listing_enabled_scripts_caps_the_page_size() {
        let mut storage = MockScriptsStorage::new();
        storage
            .expect_list_enabled()
            .with(always(), eq(None), eq(MAX_PAGE_SIZE + 1))
            .times(1)
            .return_once(|_, _, _| Ok(Vec::new()));

        service(
            storage,
            MockStoreClient::new(),
            Arc::new(FakeTransactor::new()),
        )
        .list_enabled(ListUserScripts {
            user_id: Uuid::now_v7(),
            page_size: u32::MAX,
            page_token: String::new(),
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn listing_with_a_malformed_page_token_fails_with_invalid_input() {
        for page_token in [
            "nope",
            "12_not-a-uuid",
            "-1_0190c3f0-0000-7000-8000-000000000000",
        ] {
            // Init
            let mut storage = MockScriptsStorage::new();
            storage.expect_list_enabled().never();
            let service = service(
                storage,
                MockStoreClient::new(),
                Arc::new(FakeTransactor::new()),
            );

            // Run
            let enabled = service
                .list_enabled(ListUserScripts {
                    user_id: Uuid::now_v7(),
                    page_size: 0,
                    page_token: page_token.to_string(),
                })
                .await
                .unwrap_err();
            let public = service
                .list_public(ListPublicScripts {
                    page_size: 0,
                    page_token: page_token.to_string(),
                })
                .await
                .unwrap_err();

            // Asserts
            assert!(
                matches!(enabled, ScriptsError::InvalidInput(_)),
                "{page_token}: {enabled:?}"
            );
            assert!(
                matches!(public, ScriptsError::InvalidInput(_)),
                "{page_token}: {public:?}"
            );
        }
    }

    #[tokio::test]
    async fn lists_every_served_script_most_recently_updated_first_a_page_at_a_time() {
        // Init
        let scripts = scripts_updated_a_second_apart(3);
        let service = service(
            MockScriptsStorage::new(),
            store_serving(&scripts),
            Arc::new(FakeTransactor::new()),
        );

        // Run
        let page = service
            .list_public(ListPublicScripts {
                page_size: 2,
                page_token: String::new(),
            })
            .await
            .unwrap();
        let next_page = service
            .list_public(ListPublicScripts {
                page_size: 2,
                page_token: page.next_page_token.clone().unwrap(),
            })
            .await
            .unwrap();

        // Asserts
        assert_eq!(page.scripts, vec![scripts[2].clone(), scripts[1].clone()]);
        assert_eq!(
            next_page,
            ScriptMetadataPage {
                scripts: vec![scripts[0].clone()],
                next_page_token: None,
            }
        );
        assert!(page.scripts.iter().all(ScriptMetadata::is_public));
    }

    #[tokio::test]
    async fn scripts_updated_within_the_same_second_page_by_id() {
        // Init
        let at = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let scripts: Vec<_> = (0..3)
            .map(|_| FakeScriptMetadata::new().with_last_updated(at).build())
            .collect();
        let service = service(
            MockScriptsStorage::new(),
            store_serving(&scripts),
            Arc::new(FakeTransactor::new()),
        );

        // Run
        let mut listed = Vec::new();
        let mut page_token = String::new();
        loop {
            let page = service
                .list_public(ListPublicScripts {
                    page_size: 1,
                    page_token,
                })
                .await
                .unwrap();
            listed.extend(page.scripts);
            match page.next_page_token {
                Some(token) => page_token = token,
                None => break,
            }
        }

        // Asserts: later UUIDv7 ids first.
        assert_eq!(
            listed,
            vec![scripts[2].clone(), scripts[1].clone(), scripts[0].clone()]
        );
    }

    #[tokio::test]
    async fn lists_every_served_script_filtered_with_the_total() {
        // Init
        let mut scripts = scripts_updated_a_second_apart(4);
        scripts[0] = FakeScriptMetadata::new().with_name("Ameli").build();
        scripts[1] = FakeScriptMetadata::new()
            .with_name("Free Mobile")
            .with_type("scraper")
            .build();
        scripts[2] = FakeScriptMetadata::new()
            .with_name("AMELI pro")
            .with_type("scraper")
            .build();
        let service = service(
            MockScriptsStorage::new(),
            store_serving(&scripts),
            Arc::new(FakeTransactor::new()),
        );

        // Run
        let all = service.list_all(ListScripts::all(1, 2)).await.unwrap();
        let filtered = service
            .list_all(ListScripts {
                script_type: Some("scraper".to_string()),
                name_contains: Some("ameli".to_string()),
                is_public: Some(true),
                ..ListScripts::all(0, 10)
            })
            .await
            .unwrap();
        let owned = service
            .list_all(ListScripts {
                owner_user_id: Some(Uuid::now_v7()),
                ..ListScripts::all(0, 10)
            })
            .await
            .unwrap();
        let private = service
            .list_all(ListScripts {
                is_public: Some(false),
                ..ListScripts::all(0, 10)
            })
            .await
            .unwrap();

        // Asserts
        assert_eq!(all.total, 4);
        assert_eq!(all.scripts.len(), 2);
        assert_eq!(
            filtered,
            ScriptsPage {
                scripts: vec![scripts[2].clone()],
                total: 1,
            }
        );
        assert_eq!(owned.total, 0);
        assert_eq!(private.total, 0);
    }

    #[tokio::test]
    async fn disables_every_script_of_a_user() {
        // Init
        let mut storage = MockScriptsStorage::new();
        let user_id = Uuid::now_v7();

        // Mocks
        storage
            .expect_delete_all_for_user()
            .with(eq(user_id))
            .times(1)
            .return_once(|_| Ok(2));

        // Run
        let disabled = service(
            storage,
            MockStoreClient::new(),
            Arc::new(FakeTransactor::new()),
        )
        .delete_all_for_user(DeleteUserScripts { user_id })
        .await
        .unwrap();

        // Asserts
        assert_eq!(disabled, 2);
    }

    #[tokio::test]
    async fn stats_count_the_served_scripts_all_public() {
        let stats = service(
            MockScriptsStorage::new(),
            store_serving(&scripts_updated_a_second_apart(3)),
            Arc::new(FakeTransactor::new()),
        )
        .stats()
        .await
        .unwrap();

        assert_eq!(
            stats,
            ScriptsStats {
                script_count: 3,
                public_script_count: 3
            }
        );
    }

    #[tokio::test]
    async fn counts_the_scripts_a_user_enabled() {
        let mut storage = MockScriptsStorage::new();
        let user_id = Uuid::now_v7();
        storage
            .expect_count_enabled_for_user()
            .with(eq(user_id))
            .times(1)
            .return_once(|_| Ok(4));

        let count = service(
            storage,
            MockStoreClient::new(),
            Arc::new(FakeTransactor::new()),
        )
        .count_enabled_for_user(CountUserEnabledScripts { user_id })
        .await
        .unwrap();

        assert_eq!(count, 4);
    }

    #[tokio::test]
    async fn counts_the_users_who_enabled_a_script() {
        let mut storage = MockScriptsStorage::new();
        let script_id = Uuid::now_v7();
        storage
            .expect_count_enabled_by()
            .with(eq(script_id))
            .times(1)
            .return_once(|_| Ok(3));

        let count = service(
            storage,
            MockStoreClient::new(),
            Arc::new(FakeTransactor::new()),
        )
        .count_enabled_by(CountScriptEnabledBy { script_id })
        .await
        .unwrap();

        assert_eq!(count, 3);
    }

    #[test]
    fn a_page_token_round_trips_its_cursor() {
        let cursor = ScriptsCursor {
            sorted_at: UNIX_EPOCH + Duration::from_secs(1_700_000_000),
            id: Uuid::now_v7(),
        };

        assert_eq!(
            parse_page_token(&encode_page_token(&cursor)).unwrap(),
            Some(cursor)
        );
    }
}
