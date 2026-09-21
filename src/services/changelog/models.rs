/// A single logged, opaque write event. The server never reads
/// `encrypted_content` — only the client that wrote it and clients
/// consuming the changelog can decrypt it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangelogEntry {
    /// The entry's auto-incrementing offset in the changelog.
    pub(super) offset: i64,
    pub(super) encrypted_content: Vec<u8>,
}

impl ChangelogEntry {
    pub fn offset(&self) -> i64 {
        self.offset
    }

    pub fn encrypted_content(&self) -> &[u8] {
        &self.encrypted_content
    }
}

/// Builds a [`ChangelogEntry`] filled with random-but-plausible data,
/// overridable field by field, for use in tests.
#[cfg(test)]
pub(crate) struct FakeChangelogEntry {
    entry: ChangelogEntry,
}

#[cfg(test)]
impl FakeChangelogEntry {
    pub(crate) fn new() -> Self {
        Self {
            entry: ChangelogEntry {
                offset: crate::testing::random_u64(10_000) as i64,
                encrypted_content: crate::testing::random_bytes(64),
            },
        }
    }

    pub(crate) fn with_offset(mut self, offset: i64) -> Self {
        self.entry.offset = offset;
        self
    }

    pub(crate) fn with_encrypted_content(mut self, encrypted_content: Vec<u8>) -> Self {
        self.entry.encrypted_content = encrypted_content;
        self
    }

    pub(crate) fn build(self) -> ChangelogEntry {
        self.entry
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_changelog_entry_builds_with_plausible_defaults() {
        let entry = FakeChangelogEntry::new().build();

        assert!(!entry.encrypted_content.is_empty());
    }

    #[test]
    fn with_methods_override_defaults() {
        let entry = FakeChangelogEntry::new()
            .with_offset(42)
            .with_encrypted_content(vec![1, 2, 3])
            .build();

        assert_eq!(
            entry,
            ChangelogEntry {
                offset: 42,
                encrypted_content: vec![1, 2, 3],
            }
        );
    }
}
