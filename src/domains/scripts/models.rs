use std::time::SystemTime;

use uuid::Uuid;

/// A user-authored script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Script {
    pub(super) id: Uuid,
    pub(super) user_id: Uuid,
    pub(super) version: u64,
    pub(super) script: String,
    pub(super) last_updated: SystemTime,
}

impl Script {
    /// Only read by test fixtures today — production code never needs a
    /// script's id back.
    #[cfg(test)]
    pub fn id(&self) -> Uuid {
        self.id
    }

    /// Only read by test fixtures today — production code never needs a
    /// script's user id back.
    #[cfg(test)]
    pub fn user_id(&self) -> Uuid {
        self.user_id
    }

    /// Only read by test fixtures today — production code never needs a
    /// script's version back.
    #[cfg(test)]
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Only read by test fixtures today — production code never needs a
    /// script's content back.
    #[cfg(test)]
    pub fn script(&self) -> &str {
        &self.script
    }

    /// Only read by test fixtures today — production code never needs a
    /// script's last-updated time back.
    #[cfg(test)]
    pub fn last_updated(&self) -> SystemTime {
        self.last_updated
    }
}

/// A new script to be created by the scripts service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewScript {
    pub user_id: Uuid,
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
                version: 1,
                script: crate::testing::random_hex(64),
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

    pub(crate) fn with_version(mut self, version: u64) -> Self {
        self.script.version = version;
        self
    }

    pub(crate) fn with_script(mut self, script: impl Into<String>) -> Self {
        self.script.script = script.into();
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
            .with_version(3)
            .with_script("echo hello")
            .with_last_updated(last_updated)
            .build();

        assert_eq!(
            script,
            Script {
                id,
                user_id,
                version: 3,
                script: "echo hello".to_string(),
                last_updated,
            }
        );
    }
}
