use std::sync::Arc;

use async_trait::async_trait;
use sha2::{Digest, Sha256};
use validator::{Validate, ValidationErrors};

use crate::tools::{clock::ClockProvider, transactor::Transactor, uuid::UuidProvider};

use super::models::MAX_ICONS_SIZE_PER_USER;
use super::storage_postgres::IconsStorage;
use super::{CheckIconExists, CreateIcon, FetchIcon, Icon, IconsError, IconsService, Result};

fn invalid_input(errors: ValidationErrors) -> IconsError {
    IconsError::InvalidInput(errors.to_string())
}

/// Hex-encoded SHA-256 digest of an icon's content, which identifies
/// identical images (see [`Icon::checksum`]'s doc comment).
fn compute_checksum(content: &[u8]) -> String {
    Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The default [`IconsService`] implementation: generates an icon's id and
/// checksum, and reuses an existing icon with the same content rather than
/// storing a copy, delegating persistence to an injected [`IconsStorage`]
/// (inside an injected [`Transactor`] where several storage calls must be
/// atomic).
pub struct DefaultIconsService {
    storage: Arc<dyn IconsStorage>,
    uuid_provider: Arc<dyn UuidProvider>,
    clock_provider: Arc<dyn ClockProvider>,
    transactor: Arc<dyn Transactor>,
}

impl DefaultIconsService {
    pub fn new(
        storage: Arc<dyn IconsStorage>,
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
impl IconsService for DefaultIconsService {
    async fn create(&self, input: CreateIcon) -> Result<Icon> {
        input.validate().map_err(invalid_input)?;
        let CreateIcon {
            content,
            created_by,
        } = input;
        let checksum = compute_checksum(&content);

        // Look-up and insert in one unit of work, so two concurrent calls
        // with the same content can't both insert it.
        self.transactor
            .transaction(async {
                if let Some(existing) = self.storage.fetch_by_checksum(&checksum).await? {
                    return Ok(existing);
                }

                let total = self.storage.total_size_created_by(created_by).await?;
                if total.saturating_add(content.len() as u64) > MAX_ICONS_SIZE_PER_USER {
                    return Err(IconsError::QuotaExceeded(format!(
                        "user {created_by} already created {total} bytes of icons, \
                         and may create at most {MAX_ICONS_SIZE_PER_USER}"
                    )));
                }

                let icon = Icon {
                    id: self.uuid_provider.generate(),
                    content,
                    checksum,
                    created_at: self.clock_provider.now(),
                    created_by,
                };
                self.storage.insert(&icon).await?;
                Ok(icon)
            })
            .await
    }

    async fn fetch(&self, input: FetchIcon) -> Result<Icon> {
        let FetchIcon { icon_id } = input;

        self.storage
            .fetch_by_id(icon_id)
            .await?
            .ok_or(IconsError::NotFound)
    }

    async fn exists(&self, input: CheckIconExists) -> Result<bool> {
        let CheckIconExists { icon_id } = input;

        self.storage.exists(icon_id).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::icons::FakeIcon;
    use crate::domains::icons::storage_postgres::MockIconsStorage;
    use crate::tools::clock::MockClockProvider;
    use crate::tools::transactor::FakeTransactor;
    use crate::tools::uuid::MockUuidProvider;
    use mockall::predicate::*;
    use uuid::Uuid;

    fn service(
        storage: MockIconsStorage,
        uuid_provider: MockUuidProvider,
        clock_provider: MockClockProvider,
        transactor: Arc<FakeTransactor>,
    ) -> DefaultIconsService {
        DefaultIconsService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(clock_provider),
            transactor,
        )
    }

    #[tokio::test]
    async fn creates_an_icon_with_a_new_id_and_the_contents_checksum() {
        // Init
        let mut storage = MockIconsStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut clock_provider = MockClockProvider::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let id = Uuid::now_v7();
        let now = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let content = b"hello".to_vec();
        let created_by = Uuid::now_v7();
        // SHA-256 of "hello".
        let checksum = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        let expected = FakeIcon::new()
            .with_id(id)
            .with_content(content.clone())
            .with_checksum(checksum)
            .with_created_at(now)
            .with_created_by(created_by)
            .build();

        // Mocks
        storage
            .expect_fetch_by_checksum()
            .with(eq(checksum))
            .times(1)
            .return_once(|_| Ok(None));
        storage
            .expect_total_size_created_by()
            .with(eq(created_by))
            .times(1)
            .return_once(|_| Ok(0));
        uuid_provider.expect_generate().times(1).return_const(id);
        clock_provider.expect_now().times(1).return_const(now);
        let inserted = expected.clone();
        storage
            .expect_insert()
            .withf(move |icon| *icon == inserted)
            .times(1)
            .return_once(|_| Ok(()));

        // Run
        let icon = service(storage, uuid_provider, clock_provider, transactor.clone())
            .create(CreateIcon {
                content,
                created_by,
            })
            .await
            .unwrap();

        // Asserts
        assert_eq!(icon, expected);
        assert_eq!(transactor.commits(), 1);
    }

    #[tokio::test]
    async fn creating_an_icon_with_existing_content_returns_the_existing_icon() {
        // Init
        let mut storage = MockIconsStorage::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let existing = FakeIcon::new().with_content(b"hello".to_vec()).build();

        // Mocks
        let returned = existing.clone();
        storage
            .expect_fetch_by_checksum()
            .times(1)
            .return_once(move |_| Ok(Some(returned)));
        storage.expect_insert().never();

        // Run
        let icon = service(
            storage,
            MockUuidProvider::new(),
            MockClockProvider::new(),
            transactor,
        )
        .create(CreateIcon {
            content: b"hello".to_vec(),
            created_by: Uuid::now_v7(),
        })
        .await
        .unwrap();

        // Asserts
        assert_eq!(icon, existing);
    }

    #[tokio::test]
    async fn creating_an_icon_past_the_creators_total_fails_with_quota_exceeded() {
        let mut storage = MockIconsStorage::new();
        let transactor = Arc::new(FakeTransactor::new());
        let created_by = Uuid::now_v7();
        storage
            .expect_fetch_by_checksum()
            .times(1)
            .return_once(|_| Ok(None));
        // One byte short of room for a 2-byte icon.
        storage
            .expect_total_size_created_by()
            .with(eq(created_by))
            .times(1)
            .return_once(|_| Ok(MAX_ICONS_SIZE_PER_USER - 1));
        storage.expect_insert().never();

        let err = service(
            storage,
            MockUuidProvider::new(),
            MockClockProvider::new(),
            transactor.clone(),
        )
        .create(CreateIcon {
            content: vec![1, 2],
            created_by,
        })
        .await
        .unwrap_err();

        assert!(matches!(err, IconsError::QuotaExceeded(_)), "{err:?}");
        assert_eq!(transactor.rollbacks(), 1);
    }

    #[tokio::test]
    async fn an_icon_filling_the_creators_total_exactly_is_stored() {
        let mut storage = MockIconsStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut clock_provider = MockClockProvider::new();
        storage
            .expect_fetch_by_checksum()
            .times(1)
            .return_once(|_| Ok(None));
        storage
            .expect_total_size_created_by()
            .times(1)
            .return_once(|_| Ok(MAX_ICONS_SIZE_PER_USER - 2));
        uuid_provider.expect_generate().return_const(Uuid::now_v7());
        clock_provider
            .expect_now()
            .return_const(std::time::UNIX_EPOCH);
        storage.expect_insert().times(1).return_once(|_| Ok(()));

        service(
            storage,
            uuid_provider,
            clock_provider,
            Arc::new(FakeTransactor::new()),
        )
        .create(CreateIcon {
            content: vec![1, 2],
            created_by: Uuid::now_v7(),
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn rejects_invalid_content_before_touching_storage() {
        // Run
        let err = service(
            MockIconsStorage::new(),
            MockUuidProvider::new(),
            MockClockProvider::new(),
            Arc::new(FakeTransactor::new()),
        )
        .create(CreateIcon {
            content: vec![],
            created_by: Uuid::now_v7(),
        })
        .await
        .unwrap_err();

        // Asserts
        assert!(matches!(err, IconsError::InvalidInput(_)), "{err:?}");
    }

    #[tokio::test]
    async fn fetches_an_icon() {
        // Init
        let mut storage = MockIconsStorage::new();

        // Variables
        let icon = FakeIcon::new().build();

        // Mocks
        let returned = icon.clone();
        storage
            .expect_fetch_by_id()
            .with(eq(icon.id()))
            .times(1)
            .return_once(move |_| Ok(Some(returned)));

        // Run
        let fetched = service(
            storage,
            MockUuidProvider::new(),
            MockClockProvider::new(),
            Arc::new(FakeTransactor::new()),
        )
        .fetch(FetchIcon { icon_id: icon.id() })
        .await
        .unwrap();

        // Asserts
        assert_eq!(fetched, icon);
    }

    #[tokio::test]
    async fn fetching_an_unknown_icon_fails_with_not_found() {
        // Init
        let mut storage = MockIconsStorage::new();

        // Mocks
        storage
            .expect_fetch_by_id()
            .times(1)
            .return_once(|_| Ok(None));

        // Run
        let err = service(
            storage,
            MockUuidProvider::new(),
            MockClockProvider::new(),
            Arc::new(FakeTransactor::new()),
        )
        .fetch(FetchIcon {
            icon_id: Uuid::now_v7(),
        })
        .await
        .unwrap_err();

        // Asserts
        assert!(matches!(err, IconsError::NotFound), "{err:?}");
    }

    #[tokio::test]
    async fn tells_whether_an_icon_exists() {
        // Init
        let mut storage = MockIconsStorage::new();

        // Variables
        let icon_id = Uuid::now_v7();

        // Mocks
        storage
            .expect_exists()
            .with(eq(icon_id))
            .times(1)
            .return_once(|_| Ok(true));

        // Run
        let exists = service(
            storage,
            MockUuidProvider::new(),
            MockClockProvider::new(),
            Arc::new(FakeTransactor::new()),
        )
        .exists(CheckIconExists { icon_id })
        .await
        .unwrap();

        // Asserts
        assert!(exists);
    }
}
