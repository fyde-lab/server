use std::time::SystemTime;

use uuid::Uuid;
use validator::Validate;

/// The largest an icon's content can be, in bytes (1 MiB).
pub const MAX_ICON_SIZE: u64 = 1024 * 1024;

/// An image shown for another entity (e.g. a script's icon), opaque to the
/// server. Never updated once created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Icon {
    pub(super) id: Uuid,
    pub(super) content: Vec<u8>,
    /// Hex-encoded SHA-256 digest of `content`, computed by
    /// `IconsService::create` to find an existing icon with the same
    /// content — never caller-supplied.
    pub(super) checksum: String,
    pub(super) created_at: SystemTime,
    /// The user whose `CreateIcon` call stored this icon, or `None` for an
    /// icon created before creators were recorded, or whose creator's
    /// account was since deleted.
    pub(super) created_by: Option<Uuid>,
}

impl Icon {
    pub fn id(&self) -> Uuid {
        self.id
    }

    /// The encoded image (e.g. a PNG).
    pub fn content(&self) -> &[u8] {
        &self.content
    }

    /// Only read by test fixtures today: production code never needs it
    /// back.
    #[cfg(test)]
    pub fn checksum(&self) -> &str {
        &self.checksum
    }

    /// Only read by test fixtures today, like [`Self::checksum`].
    #[cfg(test)]
    pub fn created_by(&self) -> Option<Uuid> {
        self.created_by
    }
}

/// Input to [`super::IconsService::create`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct CreateIcon {
    #[validate(length(min = 1, max = MAX_ICON_SIZE))]
    pub content: Vec<u8>,
    /// The authenticated user creating the icon, taken from their session by
    /// the gRPC handler — never caller-supplied.
    pub created_by: Uuid,
}

/// Input to [`super::IconsService::fetch`]. Nothing to validate: `icon_id`
/// is already parsed as a UUID by the gRPC handler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchIcon {
    pub icon_id: Uuid,
}

/// Input to [`super::IconsService::exists`]. Nothing to validate, for the
/// same reason as [`FetchIcon`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckIconExists {
    pub icon_id: Uuid,
}

/// Builds an [`Icon`] filled with random-but-plausible data, overridable
/// field by field, for use in tests.
#[cfg(test)]
pub(crate) struct FakeIcon {
    icon: Icon,
}

#[cfg(test)]
impl FakeIcon {
    pub(crate) fn new() -> Self {
        Self {
            icon: Icon {
                id: Uuid::now_v7(),
                content: crate::testing::random_bytes(32),
                checksum: crate::testing::random_hex(32),
                created_at: crate::testing::random_past_time(),
                created_by: Some(Uuid::now_v7()),
            },
        }
    }

    pub(crate) fn with_id(mut self, id: Uuid) -> Self {
        self.icon.id = id;
        self
    }

    pub(crate) fn with_content(mut self, content: Vec<u8>) -> Self {
        self.icon.content = content;
        self
    }

    pub(crate) fn with_checksum(mut self, checksum: impl Into<String>) -> Self {
        self.icon.checksum = checksum.into();
        self
    }

    pub(crate) fn with_created_at(mut self, created_at: SystemTime) -> Self {
        self.icon.created_at = created_at;
        self
    }

    pub(crate) fn with_created_by(mut self, created_by: Option<Uuid>) -> Self {
        self.icon.created_by = created_by;
        self
    }

    pub(crate) fn build(self) -> Icon {
        self.icon
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_icon_accepts_content_up_to_the_limit() {
        let input = CreateIcon {
            content: vec![0; MAX_ICON_SIZE as usize],
            created_by: Uuid::now_v7(),
        };

        assert!(input.validate().is_ok());
    }

    #[test]
    fn create_icon_rejects_empty_content() {
        let input = CreateIcon {
            content: vec![],
            created_by: Uuid::now_v7(),
        };

        assert!(input.validate().is_err());
    }

    #[test]
    fn create_icon_rejects_content_larger_than_the_limit() {
        let input = CreateIcon {
            content: vec![0; MAX_ICON_SIZE as usize + 1],
            created_by: Uuid::now_v7(),
        };

        assert!(input.validate().is_err());
    }

    #[test]
    fn with_methods_override_defaults() {
        let id = Uuid::now_v7();
        let created_by = Some(Uuid::now_v7());
        let created_at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);

        let icon = FakeIcon::new()
            .with_id(id)
            .with_content(vec![1, 2, 3])
            .with_checksum("abc")
            .with_created_at(created_at)
            .with_created_by(created_by)
            .build();

        assert_eq!(
            icon,
            Icon {
                id,
                content: vec![1, 2, 3],
                checksum: "abc".to_string(),
                created_at,
                created_by,
            }
        );
    }
}
