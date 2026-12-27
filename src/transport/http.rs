use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware;
use axum::routing::get;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use serde_json::json;
use tokio::net::TcpListener;
use tracing::info;

use crate::config::AppConfig;
use crate::error::AppError;
use crate::mcp::server::TailscaleMcpServer;
use crate::security::auth::{HttpAuthState, http_auth_middleware};
use crate::security::rate_limit::{RateLimiter, rate_limit_middleware};

const MAX_HTTP_BODY_BYTES: usize = 2 * 1024 * 1024; // 2 MiB

pub fn build_http_router(config: Arc<AppConfig>) -> Result<Router, AppError> {
    let bearer_token = config.http_bearer_token.clone().ok_or_else(|| {
        AppError::Config("HTTP transport requires MCP_HTTP_BEARER_TOKEN".to_string())
    })?;

    let auth_state = Arc::new(HttpAuthState {
        bearer_token,
        extra_allowed_hosts: config.allowed_hosts.clone(),
    });
    let rate_limiter = Arc::new(RateLimiter::new(120, Duration::from_secs(60)));

    let server_config = Arc::clone(&config);
    let mcp_service = StreamableHttpService::new(
        move || Ok(TailscaleMcpServer::new(Arc::clone(&server_config))),
        LocalSessionManager::default().into(),
        StreamableHttpServerConfig::default(),
    );

    let mcp_router = Router::new()
        .nest_service("/mcp", mcp_service)
        .layer(middleware::from_fn(move |req, next| {
            let state = Arc::clone(&auth_state);
            http_auth_middleware(state, req, next)
        }));

    let app = Router::new()
        .route(
            "/health",
            get(|| async {
                axum::Json(json!({
                    "status": "ok",
                    "server": "tailscale-mcp-rust",
                    "version": env!("CARGO_PKG_VERSION"),
                }))
            }),
        )
        .merge(mcp_router)
        .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
        .layer(middleware::from_fn(move |req, next| {
            let limiter = Arc::clone(&rate_limiter);
            rate_limit_middleware(limiter, req, next)
        }));

    Ok(app)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {
            info!("Received SIGINT, shutting down Tailscale MCP HTTP server gracefully");
        }
        () = terminate => {
            info!("Received SIGTERM, shutting down Tailscale MCP HTTP server gracefully");
        }
    }
}

pub async fn start_http_transport(config: Arc<AppConfig>) -> Result<(), AppError> {
    let addr = format!("{}:{}", config.http_bind_host, config.http_port);
    let app = build_http_router(Arc::clone(&config))?;

    let listener = TcpListener::bind(&addr)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to bind {addr}: {e}")))?;

    info!(
        host = %config.http_bind_host,
        port = config.http_port,
        "Tailscale MCP HTTP server listening on /mcp"
    );

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .map_err(|e| AppError::Internal(format!("HTTP server error: {e}")))?;

    Ok(())
}
