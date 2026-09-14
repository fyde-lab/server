use uuid::Uuid;

use super::{Result, UuidError, UuidProvider};

/// Test double for [`UuidProvider`] that always returns the same, fixed id
/// from [`generate`](UuidProvider::generate), so tests can assert on a known
/// value instead of a random one. [`parse`](UuidProvider::parse) still
/// delegates to the real `uuid::Uuid` parser.
#[derive(Debug, Clone, Copy)]
pub struct MockUuidProvider {
    id: Uuid,
}

impl MockUuidProvider {
    pub fn new(id: Uuid) -> Self {
        Self { id }
    }
}

impl Default for MockUuidProvider {
    fn default() -> Self {
        Self::new(Uuid::new_v4())
    }
}

impl UuidProvider for MockUuidProvider {
    fn generate(&self) -> Uuid {
        self.id
    }

    fn parse(&self, value: &str) -> Result<Uuid> {
        Uuid::parse_str(value).map_err(|err| UuidError::InvalidFormat(err.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn always_generates_the_configured_id() {
        let id = Uuid::new_v4();
        let provider = MockUuidProvider::new(id);

        assert_eq!(provider.generate(), id);
        assert_eq!(provider.generate(), id);
    }
}
