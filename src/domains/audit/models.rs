use std::time::SystemTime;

use uuid::Uuid;

/// An admin action the server answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    pub(super) id: Uuid,
    /// When the call was answered.
    pub(super) at: SystemTime,
    /// The user whose session made the call (an admin, unless the call was
    /// refused for not being one).
    pub(super) actor_user_id: Uuid,
    /// The gRPC method path, e.g. `/admin.v1.AdminService/DeleteUser`, or
    /// `mcp/<tool>`.
    pub(super) method: String,
    /// What the call targeted, if it names something.
    pub(super) target_id: Option<String>,
    /// `"OK"`, or the name of the gRPC code the call failed with
    /// (`"NOT_FOUND"`...), or `"ERROR"` for an MCP tool that failed.
    pub(super) status_code: String,
}

impl AuditEvent {
    pub fn id(&self) -> Uuid {
        self.id
    }

    pub fn at(&self) -> SystemTime {
        self.at
    }

    pub fn actor_user_id(&self) -> Uuid {
        self.actor_user_id
    }

    pub fn method(&self) -> &str {
        &self.method
    }

    pub fn target_id(&self) -> Option<&str> {
        self.target_id.as_deref()
    }

    pub fn status_code(&self) -> &str {
        &self.status_code
    }
}

/// Input to [`super::AuditService::record`]. Not validated: every field
/// comes from the transport (the authenticated session, the called path,
/// the outcome), except `target_id`, which the service bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordAuditEvent {
    pub actor_user_id: Uuid,
    pub method: String,
    pub target_id: Option<String>,
    pub status_code: String,
}

/// Input to [`super::AuditService::list`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListAuditEvents {
    pub offset: u64,
    pub limit: u32,
    pub actor_user_id: Option<Uuid>,
    pub target_id: Option<String>,
    /// Only events answered at or after this.
    pub since: Option<SystemTime>,
    /// Only events answered before this.
    pub until: Option<SystemTime>,
}

/// A page of events returned by [`super::AuditService::list`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEventsPage {
    pub events: Vec<AuditEvent>,
    /// How many events match the listing in total, across every page.
    pub total: u64,
}

/// Builds an [`AuditEvent`] filled with random-but-plausible data,
/// overridable field by field, for use in tests.
#[cfg(test)]
pub(crate) struct FakeAuditEvent {
    event: AuditEvent,
}

#[cfg(test)]
impl FakeAuditEvent {
    pub(crate) fn new() -> Self {
        Self {
            event: AuditEvent {
                id: Uuid::now_v7(),
                at: crate::testing::random_past_time(),
                actor_user_id: Uuid::new_v4(),
                method: "/admin.v1.AdminService/DeleteUser".to_string(),
                target_id: Some(Uuid::new_v4().to_string()),
                status_code: "OK".to_string(),
            },
        }
    }

    pub(crate) fn with_at(mut self, at: SystemTime) -> Self {
        self.event.at = at;
        self
    }

    pub(crate) fn with_actor_user_id(mut self, actor_user_id: Uuid) -> Self {
        self.event.actor_user_id = actor_user_id;
        self
    }

    pub(crate) fn with_target_id(mut self, target_id: Option<&str>) -> Self {
        self.event.target_id = target_id.map(str::to_string);
        self
    }

    pub(crate) fn build(self) -> AuditEvent {
        self.event
    }
}
