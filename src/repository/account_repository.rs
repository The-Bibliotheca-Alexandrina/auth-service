use core_entities::{Account, AccountRepository, AccountStatus, UserRole};
use sqlx::PgPool;
use uuid::Uuid;

/// Repository class managing Account persistence operations in `identity_db`
pub struct PostgresAccountRepository {
    pool: PgPool,
}

impl PostgresAccountRepository {
    /// Class constructor
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl AccountRepository for PostgresAccountRepository {
    fn save_account(&self, account: &Account) -> Result<(), String> {
        let pool = self.pool.clone();
        let account = account.clone();

        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async move {
                let role_str = match account.role {
                    UserRole::SuperAdmin => "SuperAdmin",
                    UserRole::Admin => "Admin",
                    UserRole::User => "User",
                };

                let status_str = match account.status {
                    AccountStatus::Pending => "Pending",
                    AccountStatus::Active => "Active",
                    AccountStatus::Suspended => "Suspended",
                };

                sqlx::query!(
                    r#"
                    INSERT INTO auth.accounts (id, email, password_hash, role, status, mfa_secret, created_at, updated_at)
                    VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                    ON CONFLICT (id) DO UPDATE SET
                        email = EXCLUDED.email,
                        password_hash = EXCLUDED.password_hash,
                        role = EXCLUDED.role,
                        status = EXCLUDED.status,
                        mfa_secret = EXCLUDED.mfa_secret,
                        updated_at = EXCLUDED.updated_at
                    "#,
                    account.id,
                    account.email,
                    account.password_hash,
                    role_str,
                    status_str,
                    account.mfa_secret,
                    account.created_at,
                    account.updated_at
                )
                .execute(&pool)
                .await
                .map_err(|e| format!("Database query error: {}", e))?;

                Ok(())
            })
        })
    }

    fn find_account_by_email(&self, email: &str) -> Result<Option<Account>, String> {
        let pool = self.pool.clone();
        let email = email.to_lowercase().trim().to_string();

        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async move {
                let record = sqlx::query!(
                    r#"
                    SELECT id, email, password_hash, role, status, mfa_secret, created_at, updated_at
                    FROM auth.accounts
                    WHERE email = $1
                    "#,
                    email
                )
                .fetch_optional(&pool)
                .await
                .map_err(|e| format!("Database query error: {}", e))?;

                if let Some(row) = record {
                    let role = match row.role.as_str() {
                        "SuperAdmin" => UserRole::SuperAdmin,
                        "Admin" => UserRole::Admin,
                        _ => UserRole::User,
                    };

                    let status = match row.status.as_str() {
                        "Pending" => AccountStatus::Pending,
                        "Suspended" => AccountStatus::Suspended,
                        _ => AccountStatus::Active,
                    };

                    Ok(Some(Account {
                        id: row.id,
                        email: row.email,
                        password_hash: row.password_hash,
                        role,
                        status,
                        mfa_secret: row.mfa_secret,
                        created_at: row.created_at,
                        updated_at: row.updated_at,
                    }))
                } else {
                    Ok(None)
                }
            })
        })
    }

    fn find_account_by_id(&self, id: Uuid) -> Result<Option<Account>, String> {
        let pool = self.pool.clone();

        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async move {
                let record = sqlx::query!(
                    r#"
                    SELECT id, email, password_hash, role, status, mfa_secret, created_at, updated_at
                    FROM auth.accounts
                    WHERE id = $1
                    "#,
                    id
                )
                .fetch_optional(&pool)
                .await
                .map_err(|e| format!("Database query error: {}", e))?;

                if let Some(row) = record {
                    let role = match row.role.as_str() {
                        "SuperAdmin" => UserRole::SuperAdmin,
                        "Admin" => UserRole::Admin,
                        _ => UserRole::User,
                    };

                    let status = match row.status.as_str() {
                        "Pending" => AccountStatus::Pending,
                        "Suspended" => AccountStatus::Suspended,
                        _ => AccountStatus::Active,
                    };

                    Ok(Some(Account {
                        id: row.id,
                        email: row.email,
                        password_hash: row.password_hash,
                        role,
                        status,
                        mfa_secret: row.mfa_secret,
                        created_at: row.created_at,
                        updated_at: row.updated_at,
                    }))
                } else {
                    Ok(None)
                }
            })
        })
    }
}
