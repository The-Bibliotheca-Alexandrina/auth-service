use crate::models::{AuthResponse, LoginRequest};
use crate::security::{JwtTokenManager, PasswordHasherService};
use crate::AppState;
use axum::{extract::State, http::StatusCode, Json};
use core_entities::AccountRepository;
use std::sync::Arc;

/// Handler function for user login authentication: `POST /auth/login`
pub async fn login_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<LoginRequest>,
) -> Result<Json<AuthResponse>, (StatusCode, String)> {
    // 1. Retrieve account by email
    let account = state
        .account_repo
        .find_account_by_email(&payload.email)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?
        .ok_or((StatusCode::UNAUTHORIZED, "Invalid credentials".to_string()))?;

    // 2. Verify account status
    if !account.is_active() {
        return Err((
            StatusCode::FORBIDDEN,
            "Account is suspended or pending activation".to_string(),
        ));
    }

    // 3. Verify password with Argon2id
    PasswordHasherService::verify(&payload.password, &account.password_hash)
        .map_err(|_| (StatusCode::UNAUTHORIZED, "Invalid credentials".to_string()))?;

    let role_str = format!("{:?}", account.role);

    // 4. Issue JWT access token
    let jwt_manager = JwtTokenManager::new(state.jwt_secret.clone());
    let token = jwt_manager
        .generate_token(account.id, &account.email, &role_str, 24)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(AuthResponse {
        token,
        account_id: account.id.to_string(),
        email: account.email,
        role: role_str,
    }))
}
