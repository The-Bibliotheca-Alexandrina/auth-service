use crate::models::{AuthResponse, RegisterRequest};
use crate::security::{JwtTokenManager, PasswordHasherService};
use crate::AppState;
use axum::{extract::State, http::StatusCode, Json};
use core_entities::{Account, AccountRepository, UserProfile, UserProfileRepository, UserRole};
use std::sync::Arc;

/// Handler function for user registration: `POST /auth/register`
pub async fn register_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<RegisterRequest>,
) -> Result<(StatusCode, Json<AuthResponse>), (StatusCode, String)> {
    // 1. Check if email already exists
    if let Ok(Some(_)) = state.account_repo.find_account_by_email(&payload.email) {
        return Err((
            StatusCode::CONFLICT,
            "An account with this email address already exists".to_string(),
        ));
    }

    // 2. Hash password securely using Argon2id
    let hashed_password = PasswordHasherService::hash(&payload.password)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    // 3. Determine user role (defaults to User, supports Admin/SuperAdmin for future Admin panel)
    let role = match payload.role.as_dereference() {
        Some("SuperAdmin") => UserRole::SuperAdmin,
        Some("Admin") => UserRole::Admin,
        _ => UserRole::User,
    };

    // 4. Instantiate Account and UserProfile domain entities
    let account = Account::new(payload.email, hashed_password, role.clone());
    let profile = UserProfile::new(
        account.id,
        payload.first_name.clone(),
        payload.last_name.clone(),
    );

    // 5. Persist Account and Profile inside identity_db
    state
        .account_repo
        .save_account(&account)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;

    state
        .profile_repo
        .save_profile(&profile)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let role_str = format!("{:?}", role);

    // 6. Issue JWT access token
    let jwt_manager = JwtTokenManager::new(state.jwt_secret.clone());
    let token = jwt_manager
        .generate_token(account.id, &account.email, &role_str, 24)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok((
        StatusCode::CREATED,
        Json(AuthResponse {
            token,
            account_id: account.id.to_string(),
            email: account.email,
            role: role_str,
        }),
    ))
}
