mod handlers;
mod models;
mod repository;
mod security;

use axum::{
    routing::{get, post},
    Router,
};
use core_entities::{AccountRepository, SessionRepository, UserProfileRepository};
use dotenvy::dotenv;
use handlers::{login_handler, me_handler, register_handler};
use repository::{
    PostgresAccountRepository, PostgresProfileRepository, PostgresSessionRepository,
    RedisSessionRepository,
};
use sqlx::postgres::PgPoolOptions;
use std::{net::SocketAddr, sync::Arc};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

/// Hexagonal Application State container referencing Domain Ports via Trait Objects
pub struct AppState {
    pub jwt_secret: String,
    pub account_repo: Arc<dyn AccountRepository>,
    pub profile_repo: Arc<dyn UserProfileRepository>,
    pub session_repo: Arc<dyn SessionRepository>,
    pub redis_session_repo: Option<Arc<dyn SessionRepository>>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Load environment variables from .env file
    let _ = dotenv();

    // 2. Initialize tracing subscriber for logging
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "auth_service=debug,info".into()),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    tracing::info!("Initializing AUC Enterprise Auth Microservice...");

    // 3. Resolve configuration parameters
    let database_url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://postgres:postgres@localhost:5432/identity_db".to_string());
    let redis_url = std::env::var("REDIS_URL")
        .unwrap_or_else(|_| "redis://127.0.0.1:6379".to_string());
    let jwt_secret = std::env::var("JWT_SECRET")
        .unwrap_or_else(|_| "auc_enterprise_default_jwt_secret_key_32_bytes!".to_string());
    let port: u16 = std::env::var("PORT")
        .unwrap_or_else(|_| "3001".to_string())
        .parse()
        .expect("PORT must be a valid u16 number");

    tracing::info!("Connecting to identity_db at: {}", database_url);

    // 4. Create SQLx PostgreSQL Connection Pool
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect_lazy(&database_url)?;

    // 5. Connect to Redis Client if available
    let redis_session_repo: Option<Arc<dyn SessionRepository>> = match redis::Client::open(redis_url.clone()) {
        Ok(client) => {
            tracing::info!("Connected to Redis at: {}", redis_url);
            Some(Arc::new(RedisSessionRepository::new(client)))
        }
        Err(e) => {
            tracing::warn!("Failed to initialize Redis client ({}). Falling back to PostgreSQL sessions.", e);
            None
        }
    };

    // 6. Instantiate Repository Adapters
    let account_repo: Arc<dyn AccountRepository> = Arc::new(PostgresAccountRepository::new(pool.clone()));
    let profile_repo: Arc<dyn UserProfileRepository> = Arc::new(PostgresProfileRepository::new(pool.clone()));
    let session_repo: Arc<dyn SessionRepository> = Arc::new(PostgresSessionRepository::new(pool));

    let app_state = Arc::new(AppState {
        jwt_secret,
        account_repo,
        profile_repo,
        session_repo,
        redis_session_repo,
    });

    // 7. Build Axum HTTP Router with Modular Handlers
    let app = Router::new()
        .route("/auth/register", post(register_handler))
        .route("/auth/login", post(login_handler))
        .route("/auth/me", get(me_handler))
        .with_state(app_state);

    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    tracing::info!("Auth Microservice HTTP Server listening on http://{}", addr);

    // 8. Bind and run HTTP server
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;

    Ok(())
}
