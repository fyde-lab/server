use uuid::Uuid;

use super::{Result, UuidError, UuidProvider};

/// [`UuidProvider`] implementation backed by [`uuid::Uuid`], generating
/// time-ordered (v7) UUIDs.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultUuidProvider;

impl UuidProvider for DefaultUuidProvider {
    fn generate(&self) -> Uuid {
        Uuid::now_v7()
    }

    fn parse(&self, value: &str) -> Result<Uuid> {
        Uuid::parse_str(value).map_err(|err| UuidError::InvalidFormat(err.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_a_random_uuid() {
        let provider = DefaultUuidProvider;

        let a = provider.generate();
        let b = provider.generate();

        assert_ne!(a, b);
    }

    #[test]
    fn parses_a_valid_uuid() {
        let provider = DefaultUuidProvider;
        let id = Uuid::now_v7();

        let parsed = provider.parse(&id.to_string()).unwrap();

        assert_eq!(parsed, id);
    }

    #[test]
    fn rejects_an_invalid_uuid() {
        let provider = DefaultUuidProvider;

        assert!(provider.parse("not-a-uuid").is_err());
    }
}
