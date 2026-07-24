use crate::models::MeResponse;
use crate::security::JwtTokenManager;
use crate::AppState;
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use core_entities::{AccountRepository, UserProfileRepository};
use std::sync::Arc;
use uuid::Uuid;

/// Handler function for fetching user profile: `GET /auth/me`
pub async fn me_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<MeResponse>, (StatusCode, String)> {
    // 1. Extract Bearer token header
    let auth_header = headers
        .get("Authorization")
        .and_then(|h| h.to_str().ok())
        .ok_or((
            StatusCode::UNAUTHORIZED,
            "Missing Authorization header".to_string(),
        ))?;

    if !auth_header.starts_with("Bearer ") {
        return Err((
            StatusCode::UNAUTHORIZED,
            "Invalid Bearer token format".to_string(),
        ));
    }

    let token = &auth_header[7..];

    // 2. Validate JWT signature and expiration
    let jwt_manager = JwtTokenManager::new(state.jwt_secret.clone());
    let claims = jwt_manager
        .validate_token(token)
        .map_err(|e| (StatusCode::UNAUTHORIZED, e.to_string()))?;

    let account_id = Uuid::parse_str(&claims.sub)
        .map_err(|_| (StatusCode::UNAUTHORIZED, "Invalid account ID".to_string()))?;

    // 3. Fetch account & profile from repository
    let account = state
        .account_repo
        .find_account_by_id(account_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?
        .ok_or((StatusCode::NOT_FOUND, "Account not found".to_string()))?;

    let profile = state
        .profile_repo
        .find_profile_by_account_id(account_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?
        .ok_or((StatusCode::NOT_FOUND, "Profile not found".to_string()))?;

    Ok(Json(MeResponse {
        account_id: account.id.to_string(),
        email: account.email,
        role: format!("{:?}", account.role),
        first_name: profile.first_name,
        last_name: profile.last_name,
        language_code: profile.language_code,
    }))
}
