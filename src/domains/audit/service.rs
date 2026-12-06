use std::sync::Arc;

use async_trait::async_trait;

use crate::tools::clock::ClockProvider;
use crate::tools::uuid::UuidProvider;

use super::storage_postgres::AuditStorage;
use super::{AuditEvent, AuditEventsPage, AuditService, ListAuditEvents, RecordAuditEvent, Result};

/// The longest a recorded target id is kept, in characters: every id the
/// admin API takes is far shorter (a UUID, a plan or client id, an
/// attribute name), so anything longer is truncated rather than stored
/// whole.
const MAX_TARGET_ID_LEN: usize = 128;

/// Whether `method` (a gRPC path, or `mcp/<tool>`) is an action worth
/// recording, rather than a read: by convention, every admin RPC or MCP
/// tool that only reads is named `Get*`/`List*` (`get_*`/`list_*`).
fn is_action(method: &str) -> bool {
    let name = method.rsplit('/').next().unwrap_or(method);
    !["Get", "List", "get_", "list_"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

/// The default [`AuditService`] implementation, persisting through an
/// injected [`AuditStorage`].
pub struct DefaultAuditService {
    storage: Arc<dyn AuditStorage>,
    uuid_provider: Arc<dyn UuidProvider>,
    clock_provider: Arc<dyn ClockProvider>,
}

impl DefaultAuditService {
    pub fn new(
        storage: Arc<dyn AuditStorage>,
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
impl AuditService for DefaultAuditService {
    async fn record(&self, input: RecordAuditEvent) -> Result<bool> {
        let RecordAuditEvent {
            actor_user_id,
            method,
            target_id,
            status_code,
        } = input;
        if !is_action(&method) {
            return Ok(false);
        }

        let target_id = target_id
            .filter(|target_id| !target_id.is_empty())
            .map(|target_id| target_id.chars().take(MAX_TARGET_ID_LEN).collect());
        self.storage
            .insert(&AuditEvent {
                id: self.uuid_provider.generate(),
                at: self.clock_provider.now(),
                actor_user_id,
                method,
                target_id,
                status_code,
            })
            .await?;
        Ok(true)
    }

    async fn list(&self, input: ListAuditEvents) -> Result<AuditEventsPage> {
        self.storage.list(&input).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::audit::FakeAuditEvent;
    use crate::domains::audit::storage_postgres::MockAuditStorage;
    use crate::tools::clock::MockClockProvider;
    use crate::tools::uuid::MockUuidProvider;
    use mockall::predicate::*;
    use std::time::{Duration, UNIX_EPOCH};
    use uuid::Uuid;

    fn record_input(method: &str, target_id: Option<&str>) -> RecordAuditEvent {
        RecordAuditEvent {
            actor_user_id: Uuid::nil(),
            method: method.to_string(),
            target_id: target_id.map(str::to_string),
            status_code: "OK".to_string(),
        }
    }

    #[test]
    fn reads_are_not_actions() {
        assert!(!is_action("/admin.v1.AdminService/GetStats"));
        assert!(!is_action("/admin.v1.AdminService/ListUsers"));
        assert!(!is_action("/clients.v1.ClientsService/GetClient"));
        assert!(!is_action("mcp/list_reports"));
        assert!(!is_action("mcp/get_script"));
        assert!(is_action("/admin.v1.AdminService/DeleteUser"));
        assert!(is_action("/clients.v1.ClientsService/SetClient"));
        assert!(is_action("mcp/set_plan"));
    }

    #[tokio::test]
    async fn records_an_action_now() {
        // Init
        let mut storage = MockAuditStorage::new();
        let mut uuids = MockUuidProvider::new();
        let mut clock = MockClockProvider::new();

        // Variables
        let id = Uuid::now_v7();
        let at = UNIX_EPOCH + Duration::from_secs(1_700_000_000);

        // Mocks
        uuids.expect_generate().times(1).return_const(id);
        clock.expect_now().times(1).return_const(at);
        storage
            .expect_insert()
            .with(eq(AuditEvent {
                id,
                at,
                actor_user_id: Uuid::nil(),
                method: "/admin.v1.AdminService/DeleteUser".to_string(),
                target_id: Some("abc".to_string()),
                status_code: "OK".to_string(),
            }))
            .times(1)
            .return_once(|_| Ok(()));

        // Run
        let recorded =
            DefaultAuditService::new(Arc::new(storage), Arc::new(uuids), Arc::new(clock))
                .record(record_input(
                    "/admin.v1.AdminService/DeleteUser",
                    Some("abc"),
                ))
                .await
                .unwrap();

        // Asserts
        assert!(recorded);
    }

    #[tokio::test]
    async fn skips_a_read() {
        // No expectations: nothing must be stored.
        let recorded = DefaultAuditService::new(
            Arc::new(MockAuditStorage::new()),
            Arc::new(MockUuidProvider::new()),
            Arc::new(MockClockProvider::new()),
        )
        .record(record_input("/admin.v1.AdminService/ListUsers", None))
        .await
        .unwrap();

        assert!(!recorded);
    }

    #[tokio::test]
    async fn truncates_a_long_target_and_drops_an_empty_one() {
        // Init
        let mut storage = MockAuditStorage::new();
        let mut uuids = MockUuidProvider::new();
        let mut clock = MockClockProvider::new();

        // Mocks
        uuids.expect_generate().returning(Uuid::now_v7);
        clock.expect_now().returning(std::time::SystemTime::now);
        storage
            .expect_insert()
            .withf(|event| event.target_id.as_deref().map(str::len) == Some(MAX_TARGET_ID_LEN))
            .times(1)
            .return_once(|_| Ok(()));
        storage
            .expect_insert()
            .withf(|event| event.target_id.is_none())
            .times(1)
            .return_once(|_| Ok(()));
        let service = DefaultAuditService::new(Arc::new(storage), Arc::new(uuids), Arc::new(clock));

        // Run
        let long = "x".repeat(1000);
        service
            .record(record_input("mcp/set_client", Some(&long)))
            .await
            .unwrap();
        service
            .record(record_input("mcp/set_client", Some("")))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn lists_through_storage() {
        // Init
        let mut storage = MockAuditStorage::new();

        // Variables
        let input = ListAuditEvents {
            offset: 0,
            limit: 10,
            actor_user_id: None,
            target_id: Some("abc".to_string()),
            since: None,
            until: None,
        };
        let event = FakeAuditEvent::new().build();

        // Mocks
        let returned = AuditEventsPage {
            events: vec![event.clone()],
            total: 1,
        };
        storage
            .expect_list()
            .with(eq(input.clone()))
            .times(1)
            .return_once(move |_| Ok(returned));

        // Run
        let page = DefaultAuditService::new(
            Arc::new(storage),
            Arc::new(MockUuidProvider::new()),
            Arc::new(MockClockProvider::new()),
        )
        .list(input)
        .await
        .unwrap();

        // Asserts
        assert_eq!(page.events, vec![event]);
        assert_eq!(page.total, 1);
    }
}
