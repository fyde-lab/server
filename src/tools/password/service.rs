use argon2::{
    Argon2, PasswordHash, PasswordHasher as _, PasswordVerifier,
    password_hash::{SaltString, rand_core::OsRng},
};

use super::{PasswordError, PasswordHasher, Result};

/// [`PasswordHasher`] implementation backed by Argon2id, using the
/// OWASP-recommended parameters (`Argon2::default()`: 19 MiB memory, 2
/// iterations, 1 degree of parallelism) with a fresh random salt per
/// password.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultPasswordHasher;

impl PasswordHasher for DefaultPasswordHasher {
    fn hash(&self, password: &str) -> Result<String> {
        let salt = SaltString::generate(&mut OsRng);
        Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map(|hash| hash.to_string())
            .map_err(|err| PasswordError::Hash(err.to_string()))
    }

    fn verify(&self, password: &str, hash: &str) -> Result<bool> {
        let parsed_hash =
            PasswordHash::new(hash).map_err(|err| PasswordError::Verify(err.to_string()))?;

        Ok(Argon2::default()
            .verify_password(password.as_bytes(), &parsed_hash)
            .is_ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_and_verifies_a_password() {
        let hasher = DefaultPasswordHasher;

        let hash = hasher.hash("correct horse battery staple").unwrap();

        assert_ne!(hash, "correct horse battery staple");
        assert!(
            hasher
                .verify("correct horse battery staple", &hash)
                .unwrap()
        );
    }

    #[test]
    fn rejects_an_incorrect_password() {
        let hasher = DefaultPasswordHasher;

        let hash = hasher.hash("correct horse battery staple").unwrap();

        assert!(!hasher.verify("wrong password", &hash).unwrap());
    }

    #[test]
    fn generates_a_different_hash_each_time() {
        let hasher = DefaultPasswordHasher;

        let first = hasher.hash("correct horse battery staple").unwrap();
        let second = hasher.hash("correct horse battery staple").unwrap();

        assert_ne!(first, second);
    }

    #[test]
    fn rejects_a_malformed_hash() {
        let hasher = DefaultPasswordHasher;

        assert!(hasher.verify("whatever", "not-a-valid-hash").is_err());
    }
}
