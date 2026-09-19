use rand_core::{OsRng, RngCore};

use super::TokenProvider;

/// 256 bits of entropy: comfortably above OWASP's 128-bit minimum for
/// session identifiers.
const TOKEN_BYTES: usize = 32;

/// [`TokenProvider`] implementation backed by the OS's CSPRNG.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultTokenProvider;

impl TokenProvider for DefaultTokenProvider {
    fn generate(&self) -> String {
        let mut bytes = [0u8; TOKEN_BYTES];
        OsRng.fill_bytes(&mut bytes);
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_a_token_with_256_bits_of_entropy() {
        let provider = DefaultTokenProvider;

        let token = provider.generate();

        assert_eq!(token.len(), TOKEN_BYTES * 2);
        assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn generates_distinct_tokens() {
        let provider = DefaultTokenProvider;

        assert_ne!(provider.generate(), provider.generate());
    }
}
