use super::TokenProvider;

/// Test double for [`TokenProvider`] that always returns the same, fixed
/// token from [`generate`](TokenProvider::generate), so tests can assert on
/// a known value instead of a random one.
#[derive(Debug, Clone)]
pub struct MockTokenProvider {
    token: String,
}

impl MockTokenProvider {
    pub fn new(token: impl Into<String>) -> Self {
        Self {
            token: token.into(),
        }
    }
}

impl TokenProvider for MockTokenProvider {
    fn generate(&self) -> String {
        self.token.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn always_generates_the_configured_token() {
        let provider = MockTokenProvider::new("fixed-token");

        assert_eq!(provider.generate(), "fixed-token");
        assert_eq!(provider.generate(), "fixed-token");
    }
}
