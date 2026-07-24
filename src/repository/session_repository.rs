use core_entities::{Session, SessionRepository};
use sqlx::PgPool;

/// Repository class managing Session persistence operations in `identity_db`
pub struct PostgresSessionRepository {
    pool: PgPool,
}

impl PostgresSessionRepository {
    /// Class constructor
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl SessionRepository for PostgresSessionRepository {
    fn save_session(&self, session: &Session) -> Result<(), String> {
        let pool = self.pool.clone();
        let session = session.clone();

        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async move {
                sqlx::query!(
                    r#"
                    INSERT INTO auth.sessions (token_hash, account_id, device_info, expires_at, created_at)
                    VALUES ($1, $2, $3, $4, $5)
                    "#,
                    session.token_hash,
                    session.account_id,
                    session.device_info,
                    session.expires_at,
                    session.created_at
                )
                .execute(&pool)
                .await
                .map_err(|e| format!("Database query error: {}", e))?;

                Ok(())
            })
        })
    }

    fn find_session_by_token_hash(&self, token_hash: &str) -> Result<Option<Session>, String> {
        let pool = self.pool.clone();
        let token_hash = token_hash.to_string();

        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async move {
                let record = sqlx::query!(
                    r#"
                    SELECT token_hash, account_id, device_info, expires_at, created_at
                    FROM auth.sessions
                    WHERE token_hash = $1
                    "#,
                    token_hash
                )
                .fetch_optional(&pool)
                .await
                .map_err(|e| format!("Database query error: {}", e))?;

                if let Some(row) = record {
                    Ok(Some(Session {
                        token_hash: row.token_hash,
                        account_id: row.account_id,
                        device_info: row.device_info,
                        expires_at: row.expires_at,
                        created_at: row.created_at,
                    }))
                } else {
                    Ok(None)
                }
            })
        })
    }

    fn delete_session(&self, token_hash: &str) -> Result<(), String> {
        let pool = self.pool.clone();
        let token_hash = token_hash.to_string();

        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async move {
                sqlx::query!(
                    r#"
                    DELETE FROM auth.sessions
                    WHERE token_hash = $1
                    "#,
                    token_hash
                )
                .execute(&pool)
                .await
                .map_err(|e| format!("Database query error: {}", e))?;

                Ok(())
            })
        })
    }
}
