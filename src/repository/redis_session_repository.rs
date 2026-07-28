use core_entities::{Session, SessionRepository};
use redis::{Client, Commands};
use std::sync::Arc;

/// Class-like encapsulated Repository implementing fast Redis caching for active Sessions
#[derive(Clone)]
pub struct RedisSessionRepository {
    client: Arc<Client>,
}

impl RedisSessionRepository {
    /// Creates a new RedisSessionRepository given a Redis connection client
    pub fn new(client: Client) -> Self {
        Self {
            client: Arc::new(client),
        }
    }

    fn key(token_hash: &str) -> String {
        format!("session:{}", token_hash)
    }
}

impl SessionRepository for RedisSessionRepository {
    fn save_session(&self, session: &Session) -> Result<(), String> {
        let mut conn = self
            .client
            .get_connection()
            .map_err(|e| format!("Redis connection error: {}", e))?;

        let key = Self::key(&session.token_hash);
        let payload = serde_json::to_string(session)
            .map_err(|e| format!("Session serialization error: {}", e))?;

        // Calculate TTL in seconds until expiration
        let ttl_seconds = (session.expires_at - chrono::Utc::now()).num_seconds();
        if ttl_seconds <= 0 {
            return Err("Session has already expired".to_string());
        }

        let _: () = conn
            .set_ex(&key, payload, ttl_seconds as u64)
            .map_err(|e| format!("Redis SETEX error: {}", e))?;

        Ok(())
    }

    fn find_session_by_token_hash(&self, token_hash: &str) -> Result<Option<Session>, String> {
        let mut conn = self
            .client
            .get_connection()
            .map_err(|e| format!("Redis connection error: {}", e))?;

        let key = Self::key(token_hash);
        let val: Option<String> = conn
            .get(&key)
            .map_err(|e| format!("Redis GET error: {}", e))?;

        match val {
            Some(json_str) => {
                let session: Session = serde_json::from_str(&json_str)
                    .map_err(|e| format!("Session deserialization error: {}", e))?;
                Ok(Some(session))
            }
            None => Ok(None),
        }
    }

    fn delete_session(&self, token_hash: &str) -> Result<(), String> {
        let mut conn = self
            .client
            .get_connection()
            .map_err(|e| format!("Redis connection error: {}", e))?;

        let key = Self::key(token_hash);
        let _: () = conn
            .del(&key)
            .map_err(|e| format!("Redis DEL error: {}", e))?;

        Ok(())
    }
}
