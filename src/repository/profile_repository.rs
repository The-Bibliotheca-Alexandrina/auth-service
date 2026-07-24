use core_entities::{UserProfile, UserProfileRepository};
use sqlx::PgPool;
use uuid::Uuid;

/// Repository class managing UserProfile persistence operations in `identity_db`
pub struct PostgresProfileRepository {
    pool: PgPool,
}

impl PostgresProfileRepository {
    /// Class constructor
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl UserProfileRepository for PostgresProfileRepository {
    fn save_profile(&self, profile: &UserProfile) -> Result<(), String> {
        let pool = self.pool.clone();
        let profile = profile.clone();

        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async move {
                sqlx::query!(
                    r#"
                    INSERT INTO profiles.users (account_id, first_name, last_name, avatar_url, language_code, timezone)
                    VALUES ($1, $2, $3, $4, $5, $6)
                    ON CONFLICT (account_id) DO UPDATE SET
                        first_name = EXCLUDED.first_name,
                        last_name = EXCLUDED.last_name,
                        avatar_url = EXCLUDED.avatar_url,
                        language_code = EXCLUDED.language_code,
                        timezone = EXCLUDED.timezone
                    "#,
                    profile.account_id,
                    profile.first_name,
                    profile.last_name,
                    profile.avatar_url,
                    profile.language_code,
                    profile.timezone
                )
                .execute(&pool)
                .await
                .map_err(|e| format!("Database query error: {}", e))?;

                Ok(())
            })
        })
    }

    fn find_profile_by_account_id(&self, account_id: Uuid) -> Result<Option<UserProfile>, String> {
        let pool = self.pool.clone();

        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async move {
                let record = sqlx::query!(
                    r#"
                    SELECT account_id, first_name, last_name, avatar_url, language_code, timezone
                    FROM profiles.users
                    WHERE account_id = $1
                    "#,
                    account_id
                )
                .fetch_optional(&pool)
                .await
                .map_err(|e| format!("Database query error: {}", e))?;

                if let Some(row) = record {
                    Ok(Some(UserProfile {
                        account_id: row.account_id,
                        first_name: row.first_name,
                        last_name: row.last_name,
                        avatar_url: row.avatar_url,
                        language_code: row.language_code,
                        timezone: row.timezone,
                    }))
                } else {
                    Ok(None)
                }
            })
        })
    }
}
