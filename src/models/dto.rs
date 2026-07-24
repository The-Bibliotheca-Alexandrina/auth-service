use serde::{Deserialize, Serialize};

/// Request DTO for user registration (`POST /auth/register`)
#[derive(Debug, Deserialize)]
pub struct RegisterRequest {
    pub email: String,
    pub password: String,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub role: Option<String>,
}

/// Request DTO for login (`POST /auth/login`)
#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
}

/// Response DTO for successful authentication
#[derive(Debug, Serialize)]
pub struct AuthResponse {
    pub token: String,
    pub account_id: String,
    pub email: String,
    pub role: String,
}

/// Response DTO for user profile endpoint (`GET /auth/me`)
#[derive(Debug, Serialize)]
pub struct MeResponse {
    pub account_id: String,
    pub email: String,
    pub role: String,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub language_code: String,
}
