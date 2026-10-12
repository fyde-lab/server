use uuid::Uuid;

use super::UuidProvider;

/// [`UuidProvider`] implementation backed by [`uuid::Uuid`], generating
/// time-ordered (v7) UUIDs.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultUuidProvider;

impl UuidProvider for DefaultUuidProvider {
    fn generate(&self) -> Uuid {
        Uuid::now_v7()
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
}
