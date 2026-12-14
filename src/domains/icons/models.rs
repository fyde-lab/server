use uuid::Uuid;

/// An image shown for a script, opaque to the server. Never updated once
/// created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Icon {
    pub(super) id: Uuid,
    pub(super) content: Vec<u8>,
}

impl Icon {
    pub fn id(&self) -> Uuid {
        self.id
    }

    /// The encoded image (PNG, JPEG or WebP).
    pub fn content(&self) -> &[u8] {
        &self.content
    }
}

/// Input to [`super::IconsService::fetch`]. Nothing to validate: `icon_id`
/// is already parsed as a UUID by the gRPC handler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchIcon {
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

    pub(crate) fn build(self) -> Icon {
        self.icon
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn with_methods_override_defaults() {
        let id = Uuid::now_v7();

        let icon = FakeIcon::new()
            .with_id(id)
            .with_content(vec![1, 2, 3])
            .build();

        assert_eq!(
            icon,
            Icon {
                id,
                content: vec![1, 2, 3],
            }
        );
    }
}
