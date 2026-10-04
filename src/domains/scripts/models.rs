use std::time::SystemTime;

use uuid::Uuid;

/// A user-authored script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Script {
    pub(super) id: Uuid,
    pub(super) user_id: Uuid,
    pub(super) name: String,
    pub(super) is_public: bool,
    pub(super) icon: Option<Vec<u8>>,
    pub(super) version: u64,
    pub(super) script: String,
    pub(super) checksum: String,
    pub(super) last_updated: SystemTime,
}

impl Script {
    pub fn id(&self) -> Uuid {
        self.id
    }

    /// Only read by test fixtures today — production code never needs a
    /// script's user id back.
    #[cfg(test)]
    pub fn user_id(&self) -> Uuid {
        self.user_id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn is_public(&self) -> bool {
        self.is_public
    }

    pub fn icon(&self) -> Option<&[u8]> {
        self.icon.as_deref()
    }

    pub fn version(&self) -> u64 {
        self.version
    }

    pub fn script(&self) -> &str {
        &self.script
    }

    /// Hex-encoded SHA-256 digest of [`Self::script`], computed by the
    /// server on create/update (see `ScriptsService::create`/`update`) —
    /// never caller-supplied, so there's no setter for it on [`NewScript`]/
    /// [`UpdateScript`].
    pub fn checksum(&self) -> &str {
        &self.checksum
    }

    pub fn last_updated(&self) -> SystemTime {
        self.last_updated
    }
}

/// A new script to be created by the scripts service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewScript {
    pub user_id: Uuid,
    pub name: String,
    pub is_public: bool,
    pub icon: Option<Vec<u8>>,
    pub script: String,
}

/// A request to update an existing script, made by `user_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateScript {
    pub id: Uuid,
    pub user_id: Uuid,
    pub name: String,
    pub is_public: bool,
    pub icon: Option<Vec<u8>>,
    pub script: String,
}

/// Builds a [`Script`] filled with random-but-plausible data, overridable
/// field by field, for use in tests.
#[cfg(test)]
pub(crate) struct FakeScript {
    script: Script,
}

#[cfg(test)]
impl FakeScript {
    pub(crate) fn new() -> Self {
        Self {
            script: Script {
                id: Uuid::now_v7(),
                user_id: Uuid::now_v7(),
                name: crate::testing::random_hex(8),
                is_public: crate::testing::random_bool(),
                icon: Some(crate::testing::random_bytes(16)),
                version: 1,
                script: crate::testing::random_hex(64),
                checksum: crate::testing::random_hex(64),
                last_updated: crate::testing::random_past_time(),
            },
        }
    }

    pub(crate) fn with_id(mut self, id: Uuid) -> Self {
        self.script.id = id;
        self
    }

    pub(crate) fn with_user_id(mut self, user_id: Uuid) -> Self {
        self.script.user_id = user_id;
        self
    }

    pub(crate) fn with_name(mut self, name: impl Into<String>) -> Self {
        self.script.name = name.into();
        self
    }

    pub(crate) fn with_is_public(mut self, is_public: bool) -> Self {
        self.script.is_public = is_public;
        self
    }

    pub(crate) fn with_icon(mut self, icon: Option<Vec<u8>>) -> Self {
        self.script.icon = icon;
        self
    }

    pub(crate) fn with_version(mut self, version: u64) -> Self {
        self.script.version = version;
        self
    }

    pub(crate) fn with_script(mut self, script: impl Into<String>) -> Self {
        self.script.script = script.into();
        self
    }

    pub(crate) fn with_checksum(mut self, checksum: impl Into<String>) -> Self {
        self.script.checksum = checksum.into();
        self
    }

    pub(crate) fn with_last_updated(mut self, last_updated: SystemTime) -> Self {
        self.script.last_updated = last_updated;
        self
    }

    pub(crate) fn build(self) -> Script {
        self.script
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_script_builds_with_plausible_defaults() {
        let script = FakeScript::new().build();

        assert!(!script.name.is_empty());
        assert!(!script.script.is_empty());
        assert_eq!(script.version, 1);
    }

    #[test]
    fn with_methods_override_defaults() {
        let id = Uuid::now_v7();
        let user_id = Uuid::now_v7();
        let last_updated = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);

        let script = FakeScript::new()
            .with_id(id)
            .with_user_id(user_id)
            .with_name("My Script")
            .with_is_public(true)
            .with_icon(Some(vec![1, 2, 3]))
            .with_version(3)
            .with_script("echo hello")
            .with_checksum("abc123")
            .with_last_updated(last_updated)
            .build();

        assert_eq!(
            script,
            Script {
                id,
                user_id,
                name: "My Script".to_string(),
                is_public: true,
                icon: Some(vec![1, 2, 3]),
                version: 3,
                script: "echo hello".to_string(),
                checksum: "abc123".to_string(),
                last_updated,
            }
        );
    }
}
