use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Claims payload embedded inside signed JWT tokens
#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub email: String,
    pub role: String,
    pub exp: usize,
    pub iat: usize,
}

#[derive(Debug)]
pub enum JwtError {
    TokenCreationError,
    InvalidToken,
    ExpiredToken,
}

impl std::fmt::Display for JwtError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JwtError::TokenCreationError => write!(f, "Failed to create JWT token"),
            JwtError::InvalidToken => write!(f, "Invalid JWT token signature or payload"),
            JwtError::ExpiredToken => write!(f, "JWT token has expired"),
        }
    }
}

impl std::error::Error for JwtError {}

/// Class-like security manager for JSON Web Token issuance and verification
pub struct JwtTokenManager {
    secret: String,
}

impl JwtTokenManager {
    /// Creates a new JwtTokenManager instance wrapping the signing secret
    pub fn new(secret: String) -> Self {
        Self { secret }
    }

    /// Issues a signed JWT access token for an authenticated account
    pub fn generate_token(
        &self,
        account_id: Uuid,
        email: &str,
        role: &str,
        validity_hours: i64,
    ) -> Result<String, JwtError> {
        let now = Utc::now();
        let expires_at = now + Duration::hours(validity_hours);

        let claims = Claims {
            sub: account_id.to_string(),
            email: email.to_string(),
            role: role.to_string(),
            exp: expires_at.timestamp() as usize,
            iat: now.timestamp() as usize,
        };

        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(self.secret.as_bytes()),
        )
        .map_err(|_| JwtError::TokenCreationError)
    }

    /// Validates a raw JWT token string against the configured secret
    pub fn validate_token(&self, token: &str) -> Result<Claims, JwtError> {
        let validation = Validation::default();
        decode::<Claims>(
            token,
            &DecodingKey::from_secret(self.secret.as_bytes()),
            &validation,
        )
        .map(|data| data.claims)
        .map_err(|e| match e.kind() {
            jsonwebtoken::errors::ErrorKind::ExpiredSignature => JwtError::ExpiredToken,
            _ => JwtError::InvalidToken,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_jwt_manager() {
        let manager = JwtTokenManager::new("test_secret_12345".to_string());
        let id = Uuid::now_v7();
        let token = manager
            .generate_token(id, "admin@auc.com", "SuperAdmin", 1)
            .unwrap();

        let claims = manager.validate_token(&token).unwrap();
        assert_eq!(claims.sub, id.to_string());
        assert_eq!(claims.role, "SuperAdmin");
    }
}
