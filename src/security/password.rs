use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};

/// Error type for password hashing and verification failures
#[derive(Debug)]
pub enum PasswordError {
    HashingFailed(String),
    VerificationFailed,
}

impl std::fmt::Display for PasswordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PasswordError::HashingFailed(msg) => write!(f, "Password hashing failed: {}", msg),
            PasswordError::VerificationFailed => write!(f, "Invalid password credentials"),
        }
    }
}

impl std::error::Error for PasswordError {}

/// Class-like utility component handling OWASP Argon2id password security
pub struct PasswordHasherService;

impl PasswordHasherService {
    /// Hashes a plain-text password using the OWASP gold standard Argon2id algorithm
    pub fn hash(plain_password: &str) -> Result<String, PasswordError> {
        let salt = SaltString::generate(&mut OsRng);
        let argon2 = Argon2::default();

        argon2
            .hash_password(plain_password.as_bytes(), &salt)
            .map(|hash| hash.to_string())
            .map_err(|e| PasswordError::HashingFailed(e.to_string()))
    }

    /// Verifies a plain-text password against a stored Argon2id hash string
    pub fn verify(plain_password: &str, stored_hash: &str) -> Result<(), PasswordError> {
        let parsed_hash =
            PasswordHash::new(stored_hash).map_err(|_| PasswordError::VerificationFailed)?;
        let argon2 = Argon2::default();

        argon2
            .verify_password(plain_password.as_bytes(), &parsed_hash)
            .map_err(|_| PasswordError::VerificationFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_password_service() {
        let raw = "SecurePassword123!";
        let hashed = PasswordHasherService::hash(raw).expect("Hashing failed");
        assert!(PasswordHasherService::verify(raw, &hashed).is_ok());
        assert!(PasswordHasherService::verify("WrongPass", &hashed).is_err());
    }
}
