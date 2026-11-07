use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use async_trait::async_trait;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::domains::accounts::{AccountsService, FetchAccountPlan};
use crate::domains::icons::{CheckIconExists, IconsService};
use crate::domains::users::{FetchUserById, Role, UsersService};
use crate::tools::{clock::ClockProvider, transactor::Transactor, uuid::UuidProvider};

use super::{
    CountAccountEnabledScripts, DeleteScript, DeleteUserScripts, ListPublicScripts, ListScripts,
    ListUserScripts, NewScript, Result, Script, ScriptMetadata, ScriptMetadataPage, ScriptsCursor,
    ScriptsError, ScriptsPage, ScriptsService, ScriptsStats, SetScriptVisibility, UpdateScript,
    storage_postgres::ScriptsStorage,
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

/// Every [`Script::type`] value accepted: `"scraper"` (logs into a third-party
/// site and fetches documents — every script `fyde-scripts` publishes) and
/// `"parser"` (classifies uploaded documents — what the app's New script
/// creates). Mirrors `fyde-sdk`'s `ScriptType`.
const SCRIPT_TYPES: [&str; 2] = ["scraper", "parser"];

/// Validates a script's `type` field: must be non-empty and one of
/// [`SCRIPT_TYPES`] — see [`Script::type`]'s doc comment for why it's a
/// `String` rather than an enum.
fn validate_script_type(script_type: &str) -> Result<()> {
    if script_type.is_empty() {
        return Err(ScriptsError::InvalidInput(
            "type must not be empty".to_string(),
        ));
    }

    if !SCRIPT_TYPES.contains(&script_type) {
        return Err(ScriptsError::InvalidInput(format!(
            "type must be one of {SCRIPT_TYPES:?}, got '{script_type}'"
        )));
    }

    Ok(())
}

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

/// Encodes `cursor` as the opaque `next_page_token` handed to the client:
/// `<sorted_at, in Unix seconds>_<id>`.
fn encode_page_token(cursor: &ScriptsCursor) -> String {
    let secs = cursor
        .sorted_at
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format!("{secs}_{}", cursor.id)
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

/// Turns the up to `limit + 1` scripts a storage listing returned into a
/// page of at most `limit`: the extra one, if there, only tells that
/// another page follows, resuming right after this page's last script.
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

/// The default [`ScriptsService`] implementation: generates a script's id,
/// assigns its initial version, and enforces each account's plan limit on
/// enabled scripts, delegating persistence to an injected
/// [`ScriptsStorage`] (through an injected [`Transactor`] where several
/// storage calls must be atomic), user/account lookups to the injected
/// [`UsersService`]/[`AccountsService`], and checking a script's icon
/// exists to the injected [`IconsService`].
pub struct DefaultScriptsService {
    storage: Arc<dyn ScriptsStorage>,
    users: Arc<dyn UsersService>,
    accounts: Arc<dyn AccountsService>,
    icons: Arc<dyn IconsService>,
    uuid_provider: Arc<dyn UuidProvider>,
    clock_provider: Arc<dyn ClockProvider>,
    transactor: Arc<dyn Transactor>,
}

impl DefaultScriptsService {
    pub fn new(
        storage: Arc<dyn ScriptsStorage>,
        users: Arc<dyn UsersService>,
        accounts: Arc<dyn AccountsService>,
        icons: Arc<dyn IconsService>,
        uuid_provider: Arc<dyn UuidProvider>,
        clock_provider: Arc<dyn ClockProvider>,
        transactor: Arc<dyn Transactor>,
    ) -> Self {
        Self {
            storage,
            users,
            accounts,
            icons,
            uuid_provider,
            clock_provider,
            transactor,
        }
    }

    /// Fails with [`ScriptsError::InvalidInput`] if `icon_id` is set but
    /// names no icon the `icons` domain stores.
    async fn validate_icon_id(&self, icon_id: Option<Uuid>) -> Result<()> {
        let Some(icon_id) = icon_id else {
            return Ok(());
        };

        let exists = self
            .icons
            .exists(CheckIconExists { icon_id })
            .await
            .map_err(|err| {
                ScriptsError::Storage(format!("failed to look up icon {icon_id}: {err}"))
            })?;
        if !exists {
            return Err(ScriptsError::InvalidInput(format!(
                "icon_id {icon_id} names no existing icon"
            )));
        }

        Ok(())
    }

    /// Fails with [`ScriptsError::PublishForbidden`] if `is_public` is set
    /// by a user who isn't an admin (or no longer exists). Every user is
    /// offered the public scripts and hands them its credentials for
    /// third-party sites, so only an admin may put one there. The role is
    /// only read when it matters, and afresh each time, like `tools::auth`.
    async fn ensure_may_publish(&self, user_id: Uuid, is_public: bool) -> Result<()> {
        if !is_public {
            return Ok(());
        }

        let user = self
            .users
            .fetch_by_id(FetchUserById { user_id })
            .await
            .map_err(|err| {
                ScriptsError::Storage(format!("failed to fetch user {user_id}: {err}"))
            })?;
        match user {
            Some(user) if user.role() == Role::Admin => Ok(()),
            _ => Err(ScriptsError::PublishForbidden),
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
            icon_id,
            script,
            settings,
            r#type,
        } = new_script;

        validate_script_type(&r#type)?;
        self.ensure_may_publish(user_id, is_public).await?;
        self.validate_icon_id(icon_id).await?;

        let checksum = compute_checksum(&script);
        let script = Script {
            id: self.uuid_provider.generate(),
            user_id,
            name,
            description,
            short_description,
            is_public,
            icon_id,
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
        // Count-check-insert in one transaction, so two concurrent enables
        // can't both pass the check against the same count.
        self.transactor
            .transaction(async {
                // Already enabled: a no-op, which mustn't be refused even
                // for an account sitting exactly at its limit.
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
                let account_id = user.account_id();

                let plan = self
                    .accounts
                    .fetch_plan(FetchAccountPlan { account_id })
                    .await
                    .map_err(|err| {
                        ScriptsError::Storage(format!(
                            "failed to fetch the plan of account {account_id}: {err}"
                        ))
                    })?;

                let enabled = self.storage.count_enabled_for_account(account_id).await?;
                if enabled >= u64::from(plan.max_scripts()) {
                    return Err(ScriptsError::QuotaExceeded(format!(
                        "account {account_id} already has {enabled} scripts enabled, the most its {} plan allows",
                        plan.id()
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
        let listed = self
            .storage
            .list_enabled(input.user_id, after, limit + 1)
            .await?;

        Ok(into_page(listed, limit))
    }

    async fn list_public(&self, input: ListPublicScripts) -> Result<ScriptMetadataPage> {
        let limit = page_limit(input.page_size);
        let after = parse_page_token(&input.page_token)?;

        // One more than the page holds, to tell whether another follows.
        let listed = self.storage.list_public(after, limit + 1).await?;

        Ok(into_page(listed, limit))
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
                self.ensure_may_publish(update.user_id, update.is_public)
                    .await?;
                self.validate_icon_id(update.icon_id).await?;

                let checksum = compute_checksum(&update.script);
                let script = Script {
                    id: existing.id,
                    user_id: existing.user_id,
                    name: update.name,
                    description: update.description,
                    short_description: update.short_description,
                    is_public: update.is_public,
                    icon_id: update.icon_id,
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

    async fn list_all(&self, input: ListScripts) -> Result<ScriptsPage> {
        let (scripts, total) = self.storage.list_all(input.offset, input.limit).await?;
        Ok(ScriptsPage { scripts, total })
    }

    async fn set_public(&self, input: SetScriptVisibility) -> Result<()> {
        if self
            .storage
            .set_public(input.script_id, input.is_public)
            .await?
        {
            Ok(())
        } else {
            Err(ScriptsError::NotFound)
        }
    }

    async fn delete(&self, input: DeleteScript) -> Result<()> {
        // The script's enablements and the script itself go together, so a
        // failure never leaves a script disabled for everyone but still
        // there.
        self.transactor
            .transaction(async {
                if self.storage.delete(input.script_id).await? {
                    Ok(())
                } else {
                    Err(ScriptsError::NotFound)
                }
            })
            .await
    }

    async fn delete_all_for_user(&self, input: DeleteUserScripts) -> Result<u64> {
        self.transactor
            .transaction(async { self.storage.delete_all_for_user(input.user_id).await })
            .await
    }

    async fn stats(&self) -> Result<ScriptsStats> {
        let (script_count, public_script_count) = self.storage.stats().await?;
        Ok(ScriptsStats {
            script_count,
            public_script_count,
        })
    }

    async fn count_enabled_for_account(&self, input: CountAccountEnabledScripts) -> Result<u64> {
        self.storage
            .count_enabled_for_account(input.account_id)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::accounts::MockAccountsService;
    use crate::domains::icons::{IconsError, MockIconsService};
    use crate::domains::plans::FakePlan;
    use crate::domains::scripts::storage_postgres::MockScriptsStorage;
    use crate::domains::scripts::{FakeScript, FakeScriptMetadata, ScriptSettings};
    use crate::domains::users::{FakeUser, MockUsersService, User};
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
        let mut icons = MockIconsService::new();

        // Variables — checksum is overwritten to the value the service
        // itself will compute from `script.script`, since create() derives
        // it rather than taking FakeScript's random default.
        let mut script = FakeScript::new().build();
        script.checksum = compute_checksum(&script.script);

        // Mocks
        let icon_id = script.icon_id().unwrap();
        icons
            .expect_exists()
            .withf(move |input| input.icon_id == icon_id)
            .times(1)
            .return_once(|_| Ok(true));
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
            Arc::new(MockUsersService::new()),
            Arc::new(MockAccountsService::new()),
            Arc::new(icons),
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
            icon_id: script.icon_id(),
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
    async fn creates_a_scraper_script_successfully() {
        // Init
        let mut storage = MockScriptsStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut clock_provider = MockClockProvider::new();

        // Variables
        let mut script = FakeScript::new()
            .with_type("scraper")
            .with_icon_id(None)
            .build();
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
            Arc::new(MockUsersService::new()),
            Arc::new(MockAccountsService::new()),
            Arc::new(MockIconsService::new()),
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
            icon_id: script.icon_id(),
            script: script.script().to_string(),
            settings: script.settings().clone(),
            r#type: "scraper".to_string(),
        })
        .await
        .unwrap();

        // Asserts
        assert_eq!(created, script);
    }

    #[tokio::test]
    async fn creating_a_script_with_an_unknown_icon_fails_with_invalid_input() {
        // Init
        let mut icons = MockIconsService::new();

        // Variables
        let icon_id = Uuid::now_v7();

        // Mocks
        icons
            .expect_exists()
            .withf(move |input| input.icon_id == icon_id)
            .times(1)
            .return_once(|_| Ok(false));

        // Run
        let err = DefaultScriptsService::new(
            Arc::new(MockScriptsStorage::new()),
            Arc::new(MockUsersService::new()),
            Arc::new(MockAccountsService::new()),
            Arc::new(icons),
            Arc::new(MockUuidProvider::new()),
            Arc::new(MockClockProvider::new()),
            Arc::new(FakeTransactor::new()),
        )
        .create(NewScript {
            user_id: Uuid::now_v7(),
            name: "My Script".to_string(),
            description: String::new(),
            short_description: String::new(),
            is_public: false,
            icon_id: Some(icon_id),
            script: "echo hello".to_string(),
            settings: ScriptSettings::default(),
            r#type: "parser".to_string(),
        })
        .await
        .unwrap_err();

        // Asserts
        assert!(matches!(err, ScriptsError::InvalidInput(_)), "{err:?}");
    }

    #[tokio::test]
    async fn creating_a_script_fails_when_its_icon_cant_be_looked_up() {
        // Init
        let mut icons = MockIconsService::new();

        // Mocks
        icons
            .expect_exists()
            .times(1)
            .return_once(|_| Err(IconsError::Storage("boom".to_string())));

        // Run
        let err = DefaultScriptsService::new(
            Arc::new(MockScriptsStorage::new()),
            Arc::new(MockUsersService::new()),
            Arc::new(MockAccountsService::new()),
            Arc::new(icons),
            Arc::new(MockUuidProvider::new()),
            Arc::new(MockClockProvider::new()),
            Arc::new(FakeTransactor::new()),
        )
        .create(NewScript {
            user_id: Uuid::now_v7(),
            name: "My Script".to_string(),
            description: String::new(),
            short_description: String::new(),
            is_public: false,
            icon_id: Some(Uuid::now_v7()),
            script: "echo hello".to_string(),
            settings: ScriptSettings::default(),
            r#type: "parser".to_string(),
        })
        .await
        .unwrap_err();

        // Asserts
        assert!(matches!(err, ScriptsError::Storage(_)), "{err:?}");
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
            Arc::new(MockUsersService::new()),
            Arc::new(MockAccountsService::new()),
            Arc::new(MockIconsService::new()),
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
            Arc::new(MockUsersService::new()),
            Arc::new(MockAccountsService::new()),
            Arc::new(MockIconsService::new()),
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

    /// Mocks resolving `user` to its account and the account to a plan
    /// allowing `max_scripts` enabled scripts.
    fn user_on_plan(user: &User, max_scripts: u32) -> (MockUsersService, MockAccountsService) {
        let mut users = MockUsersService::new();
        let mut accounts = MockAccountsService::new();

        let returned = user.clone();
        users
            .expect_fetch_by_id()
            .with(eq(FetchUserById { user_id: user.id() }))
            .times(1)
            .return_once(move |_| Ok(Some(returned)));
        let plan = FakePlan::new().with_max_scripts(max_scripts).build();
        accounts
            .expect_fetch_plan()
            .with(eq(FetchAccountPlan {
                account_id: user.account_id(),
            }))
            .times(1)
            .return_once(move |_| Ok(plan));

        (users, accounts)
    }

    #[tokio::test]
    async fn enables_a_script_for_a_user() {
        // Init
        let mut storage = MockScriptsStorage::new();
        let mut clock_provider = MockClockProvider::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let user = FakeUser::new().build();
        let script = FakeScript::new().build();
        let now = crate::testing::random_past_time();
        let (users, accounts) = user_on_plan(&user, 5);

        // Mocks
        storage
            .expect_is_enabled()
            .with(eq(user.id()), eq(script.id()))
            .times(1)
            .return_once(|_, _| Ok(false));
        storage
            .expect_count_enabled_for_account()
            .with(eq(user.account_id()))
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
            Arc::new(users),
            Arc::new(accounts),
            Arc::new(MockIconsService::new()),
            Arc::new(MockUuidProvider::new()),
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
    async fn enabling_a_script_over_the_plans_limit_fails_with_quota_exceeded() {
        // Init
        let mut storage = MockScriptsStorage::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let user = FakeUser::new().build();
        let script = FakeScript::new().build();
        let (users, accounts) = user_on_plan(&user, 5);

        // Mocks
        storage
            .expect_is_enabled()
            .times(1)
            .return_once(|_, _| Ok(false));
        storage
            .expect_count_enabled_for_account()
            .times(1)
            .return_once(|_| Ok(5));
        // No `expect_enable()`: nothing must be enabled.

        // Run
        let err = DefaultScriptsService::new(
            Arc::new(storage),
            Arc::new(users),
            Arc::new(accounts),
            Arc::new(MockIconsService::new()),
            Arc::new(MockUuidProvider::new()),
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
    async fn re_enabling_an_enabled_script_is_a_no_op_even_at_the_plans_limit() {
        // Init
        let mut storage = MockScriptsStorage::new();

        // Variables
        let user = FakeUser::new().build();
        let script = FakeScript::new().build();

        // Mocks
        // No users/accounts/count expectations: an already-enabled script
        // short-circuits before the quota is even looked at.
        storage
            .expect_is_enabled()
            .with(eq(user.id()), eq(script.id()))
            .times(1)
            .return_once(|_, _| Ok(true));

        // Run
        DefaultScriptsService::new(
            Arc::new(storage),
            Arc::new(MockUsersService::new()),
            Arc::new(MockAccountsService::new()),
            Arc::new(MockIconsService::new()),
            Arc::new(MockUuidProvider::new()),
            Arc::new(MockClockProvider::new()),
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
            Arc::new(MockUsersService::new()),
            Arc::new(MockAccountsService::new()),
            Arc::new(MockIconsService::new()),
            Arc::new(uuid_provider),
            Arc::new(clock_provider),
            Arc::new(FakeTransactor::new()),
        )
        .disable(user.id(), script.id())
        .await
        .unwrap();
    }

    /// `metadata` as a storage listing returns it, with the cursor
    /// resuming right after it — at a whole second, as stored.
    fn listed(metadata: &ScriptMetadata) -> (ScriptMetadata, ScriptsCursor) {
        let secs = metadata
            .last_updated()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cursor = ScriptsCursor {
            sorted_at: UNIX_EPOCH + Duration::from_secs(secs),
            id: metadata.id(),
        };
        (metadata.clone(), cursor)
    }

    #[tokio::test]
    async fn lists_the_scripts_enabled_for_a_user() {
        // Init
        let mut storage = MockScriptsStorage::new();

        // Variables
        let user = FakeUser::new().build();
        let scripts = vec![
            FakeScriptMetadata::new().build(),
            FakeScriptMetadata::new().build(),
        ];

        // Mocks
        let returned = scripts.iter().map(listed).collect();
        storage
            .expect_list_enabled()
            .with(eq(user.id()), eq(None), eq(DEFAULT_PAGE_SIZE + 1))
            .times(1)
            .return_once(move |_, _, _| Ok(returned));

        // Run
        let page = service_with_storage(storage, Arc::new(FakeTransactor::new()))
            .list_enabled(ListUserScripts {
                user_id: user.id(),
                page_size: 0,
                page_token: String::new(),
            })
            .await
            .unwrap();

        // Asserts
        assert_eq!(
            page,
            ScriptMetadataPage {
                scripts,
                next_page_token: None,
            }
        );
    }

    #[tokio::test]
    async fn a_full_page_of_enabled_scripts_hands_out_a_token_resuming_after_it() {
        // Init
        let mut storage = MockScriptsStorage::new();

        // Variables
        let user = FakeUser::new().build();
        let scripts: Vec<_> = (0..3).map(|_| FakeScriptMetadata::new().build()).collect();
        let last_of_page = listed(&scripts[1]).1;

        // Mocks
        let returned = scripts.iter().map(listed).collect();
        storage
            .expect_list_enabled()
            .with(eq(user.id()), eq(None), eq(3))
            .times(1)
            .return_once(move |_, _, _| Ok(returned));
        storage
            .expect_list_enabled()
            .with(eq(user.id()), eq(Some(last_of_page)), eq(3))
            .times(1)
            .return_once(|_, _, _| Ok(Vec::new()));
        let service = service_with_storage(storage, Arc::new(FakeTransactor::new()));

        // Run
        let page = service
            .list_enabled(ListUserScripts {
                user_id: user.id(),
                page_size: 2,
                page_token: String::new(),
            })
            .await
            .unwrap();
        let next_page = service
            .list_enabled(ListUserScripts {
                user_id: user.id(),
                page_size: 2,
                page_token: page.next_page_token.clone().unwrap(),
            })
            .await
            .unwrap();

        // Asserts
        assert_eq!(page.scripts, scripts[..2]);
        assert_eq!(
            next_page,
            ScriptMetadataPage {
                scripts: Vec::new(),
                next_page_token: None,
            }
        );
    }

    #[tokio::test]
    async fn listing_enabled_scripts_caps_the_page_size() {
        // Init
        let mut storage = MockScriptsStorage::new();

        // Variables
        let user = FakeUser::new().build();

        // Mocks
        storage
            .expect_list_enabled()
            .with(eq(user.id()), eq(None), eq(MAX_PAGE_SIZE + 1))
            .times(1)
            .return_once(|_, _, _| Ok(Vec::new()));

        // Run
        service_with_storage(storage, Arc::new(FakeTransactor::new()))
            .list_enabled(ListUserScripts {
                user_id: user.id(),
                page_size: u32::MAX,
                page_token: String::new(),
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn listing_enabled_scripts_with_a_malformed_page_token_fails_with_invalid_input() {
        for page_token in [
            "nope",
            "12_not-a-uuid",
            "-1_0190c3f0-0000-7000-8000-000000000000",
        ] {
            // Init
            let mut storage = MockScriptsStorage::new();
            storage.expect_list_enabled().never();

            // Run
            let err = service_with_storage(storage, Arc::new(FakeTransactor::new()))
                .list_enabled(ListUserScripts {
                    user_id: Uuid::now_v7(),
                    page_size: 0,
                    page_token: page_token.to_string(),
                })
                .await
                .unwrap_err();

            // Asserts
            assert!(
                matches!(err, ScriptsError::InvalidInput(_)),
                "{page_token}: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn lists_the_public_scripts_a_page_at_a_time() {
        // Init
        let mut storage = MockScriptsStorage::new();

        // Variables
        let scripts: Vec<_> = (0..3)
            .map(|_| FakeScriptMetadata::new().with_is_public(true).build())
            .collect();
        let last_of_page = listed(&scripts[1]).1;

        // Mocks
        let first_page = scripts.iter().map(listed).collect();
        storage
            .expect_list_public()
            .with(eq(None), eq(3))
            .times(1)
            .return_once(move |_, _| Ok(first_page));
        let second_page = vec![listed(&scripts[2])];
        storage
            .expect_list_public()
            .with(eq(Some(last_of_page)), eq(3))
            .times(1)
            .return_once(move |_, _| Ok(second_page));
        let service = service_with_storage(storage, Arc::new(FakeTransactor::new()));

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
        assert_eq!(page.scripts, scripts[..2]);
        assert_eq!(
            next_page,
            ScriptMetadataPage {
                scripts: scripts[2..].to_vec(),
                next_page_token: None,
            }
        );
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

    #[tokio::test]
    async fn updates_a_script_and_increments_its_version() {
        // Init
        let mut storage = MockScriptsStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let mut clock_provider = MockClockProvider::new();
        let mut icons = MockIconsService::new();

        // Variables
        let existing = FakeScript::new().with_version(1).build();
        let now = crate::testing::random_past_time();
        let icon_id = Uuid::now_v7();
        let mut users = MockUsersService::new();

        // Mocks
        // Published in the same update, so its owner must be an admin.
        let owner = FakeUser::new()
            .with_id(existing.user_id())
            .with_role(Role::Admin)
            .build();
        users
            .expect_fetch_by_id()
            .withf({
                let user_id = existing.user_id();
                move |input| input.user_id == user_id
            })
            .times(1)
            .return_once(move |_| Ok(Some(owner)));
        let returned_existing = existing.clone();
        storage
            .expect_fetch_by_id()
            .with(eq(existing.id()))
            .times(1)
            .return_once(move |_| Ok(Some(returned_existing)));
        icons
            .expect_exists()
            .withf(move |input| input.icon_id == icon_id)
            .times(1)
            .return_once(|_| Ok(true));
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
            Arc::new(users),
            Arc::new(MockAccountsService::new()),
            Arc::new(icons),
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
            icon_id: Some(icon_id),
            script: "echo updated".to_string(),
            settings: ScriptSettings::default(),
            r#type: "parser".to_string(),
        })
        .await
        .unwrap();

        // Asserts
        assert_eq!((transactor.commits(), transactor.rollbacks()), (1, 0));
        assert_eq!(updated.version(), 2);
        assert!(updated.is_public());
        assert_eq!(updated.name(), "New Name");
        assert_eq!(updated.icon_id(), Some(icon_id));
        assert_eq!(updated.last_updated(), now);
        assert_eq!(updated.checksum(), compute_checksum("echo updated"));
    }

    /// A service with only `users` and `storage` set up, for the checks
    /// that run before anything else is looked up.
    fn service_with(users: MockUsersService, storage: MockScriptsStorage) -> DefaultScriptsService {
        DefaultScriptsService::new(
            Arc::new(storage),
            Arc::new(users),
            Arc::new(MockAccountsService::new()),
            Arc::new(MockIconsService::new()),
            Arc::new(MockUuidProvider::new()),
            Arc::new(MockClockProvider::new()),
            Arc::new(FakeTransactor::new()),
        )
    }

    fn users_resolving(user: Option<User>) -> MockUsersService {
        let mut users = MockUsersService::new();
        users
            .expect_fetch_by_id()
            .times(1)
            .return_once(move |_| Ok(user));
        users
    }

    fn new_public_script(user_id: Uuid) -> NewScript {
        NewScript {
            user_id,
            name: "Bank".to_string(),
            description: String::new(),
            short_description: String::new(),
            is_public: true,
            icon_id: None,
            script: "return {}".to_string(),
            settings: ScriptSettings::default(),
            r#type: "scraper".to_string(),
        }
    }

    #[tokio::test]
    async fn a_regular_user_cant_create_a_public_script() {
        let user = FakeUser::new().with_role(Role::User).build();
        let user_id = user.id();
        // No `expect_insert()`: nothing may be written.
        let service = service_with(users_resolving(Some(user)), MockScriptsStorage::new());

        let err = service
            .create(new_public_script(user_id))
            .await
            .unwrap_err();

        assert!(matches!(err, ScriptsError::PublishForbidden));
    }

    #[tokio::test]
    async fn a_user_that_no_longer_exists_cant_create_a_public_script() {
        let service = service_with(users_resolving(None), MockScriptsStorage::new());

        let err = service
            .create(new_public_script(Uuid::now_v7()))
            .await
            .unwrap_err();

        assert!(matches!(err, ScriptsError::PublishForbidden));
    }

    #[tokio::test]
    async fn an_admin_creates_a_public_script() {
        let admin = FakeUser::new().with_role(Role::Admin).build();
        let admin_id = admin.id();
        let mut storage = MockScriptsStorage::new();
        storage
            .expect_insert()
            .withf(|script| script.is_public())
            .times(1)
            .return_once(|_| Ok(()));
        let mut uuid_provider = MockUuidProvider::new();
        uuid_provider.expect_generate().return_const(Uuid::now_v7());
        let mut clock_provider = MockClockProvider::new();
        clock_provider
            .expect_now()
            .return_const(crate::testing::random_past_time());

        let created = DefaultScriptsService::new(
            Arc::new(storage),
            Arc::new(users_resolving(Some(admin))),
            Arc::new(MockAccountsService::new()),
            Arc::new(MockIconsService::new()),
            Arc::new(uuid_provider),
            Arc::new(clock_provider),
            Arc::new(FakeTransactor::new()),
        )
        .create(new_public_script(admin_id))
        .await
        .unwrap();

        assert!(created.is_public());
    }

    #[tokio::test]
    async fn a_regular_owner_cant_publish_its_script_through_an_update() {
        let owner = FakeUser::new().with_role(Role::User).build();
        let existing = FakeScript::new().with_user_id(owner.id()).build();
        let mut storage = MockScriptsStorage::new();
        let returned = existing.clone();
        storage
            .expect_fetch_by_id()
            .times(1)
            .return_once(move |_| Ok(Some(returned)));
        // No `expect_update()`: nothing may be written.
        let transactor = Arc::new(FakeTransactor::new());

        let err = DefaultScriptsService::new(
            Arc::new(storage),
            Arc::new(users_resolving(Some(owner))),
            Arc::new(MockAccountsService::new()),
            Arc::new(MockIconsService::new()),
            Arc::new(MockUuidProvider::new()),
            Arc::new(MockClockProvider::new()),
            transactor.clone(),
        )
        .update(UpdateScript {
            id: existing.id(),
            user_id: existing.user_id(),
            name: existing.name().to_string(),
            description: String::new(),
            short_description: String::new(),
            is_public: true,
            icon_id: None,
            script: "return { run = steal }".to_string(),
            settings: ScriptSettings::default(),
            r#type: "scraper".to_string(),
        })
        .await
        .unwrap_err();

        assert!(matches!(err, ScriptsError::PublishForbidden));
        assert_eq!((transactor.commits(), transactor.rollbacks()), (0, 1));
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
            Arc::new(MockUsersService::new()),
            Arc::new(MockAccountsService::new()),
            Arc::new(MockIconsService::new()),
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
            icon_id: None,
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
            Arc::new(MockUsersService::new()),
            Arc::new(MockAccountsService::new()),
            Arc::new(MockIconsService::new()),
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
            icon_id: None,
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
            Arc::new(MockUsersService::new()),
            Arc::new(MockAccountsService::new()),
            Arc::new(MockIconsService::new()),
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
            icon_id: script.icon_id(),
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
            Arc::new(MockUsersService::new()),
            Arc::new(MockAccountsService::new()),
            Arc::new(MockIconsService::new()),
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
            icon_id: script.icon_id(),
            script: script.script().to_string(),
            settings: script.settings().clone(),
            r#type: "spreadsheet".to_string(),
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
            Arc::new(MockUsersService::new()),
            Arc::new(MockAccountsService::new()),
            Arc::new(MockIconsService::new()),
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
            icon_id: None,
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

    fn service_with_storage(
        storage: MockScriptsStorage,
        transactor: Arc<FakeTransactor>,
    ) -> DefaultScriptsService {
        DefaultScriptsService::new(
            Arc::new(storage),
            Arc::new(MockUsersService::new()),
            Arc::new(MockAccountsService::new()),
            Arc::new(MockIconsService::new()),
            Arc::new(MockUuidProvider::new()),
            Arc::new(MockClockProvider::new()),
            transactor,
        )
    }

    #[tokio::test]
    async fn lists_a_page_of_every_script() {
        // Init
        let mut storage = MockScriptsStorage::new();

        // Variables
        let scripts = vec![FakeScript::new().build(), FakeScript::new().build()];

        // Mocks
        let returned = scripts.clone();
        storage
            .expect_list_all()
            .with(eq(20), eq(2))
            .times(1)
            .return_once(move |_, _| Ok((returned, 30)));

        // Run
        let page = service_with_storage(storage, Arc::new(FakeTransactor::new()))
            .list_all(ListScripts {
                offset: 20,
                limit: 2,
            })
            .await
            .unwrap();

        // Asserts
        assert_eq!(page, ScriptsPage { scripts, total: 30 });
    }

    #[tokio::test]
    async fn sets_whether_a_script_is_public() {
        // Init
        let mut storage = MockScriptsStorage::new();
        let script_id = Uuid::now_v7();

        // Mocks
        storage
            .expect_set_public()
            .with(eq(script_id), eq(false))
            .times(1)
            .return_once(|_, _| Ok(true));

        // Run
        service_with_storage(storage, Arc::new(FakeTransactor::new()))
            .set_public(SetScriptVisibility {
                script_id,
                is_public: false,
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn setting_the_visibility_of_an_unknown_script_fails_with_not_found() {
        // Init
        let mut storage = MockScriptsStorage::new();

        // Mocks
        storage
            .expect_set_public()
            .times(1)
            .return_once(|_, _| Ok(false));

        // Run
        let err = service_with_storage(storage, Arc::new(FakeTransactor::new()))
            .set_public(SetScriptVisibility {
                script_id: Uuid::now_v7(),
                is_public: true,
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, ScriptsError::NotFound));
    }

    #[tokio::test]
    async fn deletes_a_script_in_one_unit_of_work() {
        // Init
        let mut storage = MockScriptsStorage::new();
        let transactor = Arc::new(FakeTransactor::new());
        let script_id = Uuid::now_v7();

        // Mocks
        storage
            .expect_delete()
            .with(eq(script_id))
            .times(1)
            .return_once(|_| Ok(true));

        // Run
        service_with_storage(storage, transactor.clone())
            .delete(DeleteScript { script_id })
            .await
            .unwrap();

        // Asserts
        assert_eq!(transactor.commits(), 1);
    }

    #[tokio::test]
    async fn deleting_an_unknown_script_fails_with_not_found_and_rolls_back() {
        // Init
        let mut storage = MockScriptsStorage::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Mocks
        storage.expect_delete().times(1).return_once(|_| Ok(false));

        // Run
        let err = service_with_storage(storage, transactor.clone())
            .delete(DeleteScript {
                script_id: Uuid::now_v7(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, ScriptsError::NotFound));
        assert_eq!(transactor.rollbacks(), 1);
    }

    #[tokio::test]
    async fn deletes_every_script_of_a_user() {
        // Init
        let mut storage = MockScriptsStorage::new();
        let transactor = Arc::new(FakeTransactor::new());
        let user_id = Uuid::now_v7();

        // Mocks
        storage
            .expect_delete_all_for_user()
            .with(eq(user_id))
            .times(1)
            .return_once(|_| Ok(2));

        // Run
        let deleted = service_with_storage(storage, transactor.clone())
            .delete_all_for_user(DeleteUserScripts { user_id })
            .await
            .unwrap();

        // Asserts
        assert_eq!(deleted, 2);
        assert_eq!(transactor.commits(), 1);
    }

    #[tokio::test]
    async fn stats_count_every_script_and_the_public_ones() {
        // Init
        let mut storage = MockScriptsStorage::new();

        // Mocks
        storage.expect_stats().times(1).return_once(|| Ok((5, 3)));

        // Run
        let stats = service_with_storage(storage, Arc::new(FakeTransactor::new()))
            .stats()
            .await
            .unwrap();

        // Asserts
        assert_eq!(
            stats,
            ScriptsStats {
                script_count: 5,
                public_script_count: 3
            }
        );
    }

    #[tokio::test]
    async fn counts_the_scripts_enabled_across_an_account() {
        // Init
        let mut storage = MockScriptsStorage::new();

        // Variables
        let account_id = Uuid::now_v7();

        // Mocks
        storage
            .expect_count_enabled_for_account()
            .with(eq(account_id))
            .times(1)
            .return_once(|_| Ok(4));

        // Run
        let count = service_with_storage(storage, Arc::new(FakeTransactor::new()))
            .count_enabled_for_account(CountAccountEnabledScripts { account_id })
            .await
            .unwrap();

        // Asserts
        assert_eq!(count, 4);
    }
}
