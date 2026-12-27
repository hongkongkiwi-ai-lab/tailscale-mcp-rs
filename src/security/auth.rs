use std::net::IpAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use subtle::ConstantTimeEq;
use url::Url;

#[derive(Debug, Clone)]
pub struct HttpAuthState {
    pub bearer_token: String,
    pub extra_allowed_hosts: Vec<String>,
}

/// Constant-time validation of an `Authorization: Bearer <token>` header.
pub fn validate_bearer_token(authorization: Option<&str>, expected_token: &str) -> bool {
    let Some(header_val) = authorization else {
        return false;
    };
    let Some(received) = header_val.strip_prefix("Bearer ") else {
        return false;
    };
    let received_bytes = received.as_bytes();
    let expected_bytes = expected_token.as_bytes();
    if received_bytes.len() != expected_bytes.len() {
        return false;
    }
    bool::from(received_bytes.ct_eq(expected_bytes))
}

/// Normalize a Host header by stripping port and bracketed IPv6 wrappers.
pub fn normalize_host_header(host_header: &str) -> String {
    let trimmed = host_header.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        let addr = &rest[..end];
        if addr.parse::<IpAddr>().is_ok() {
            return addr.to_ascii_lowercase();
        }
    }
    trimmed.split(':').next().unwrap_or("").to_ascii_lowercase()
}

/// Normalize an entry in `MCP_ALLOWED_HOSTS` (accepts `[::1]`, `::1`, `example.com:8080`, etc.).
pub fn normalize_allowed_host(allowed: &str) -> String {
    let trimmed = allowed.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        return rest[..end].to_ascii_lowercase();
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return trimmed.to_ascii_lowercase();
    }
    trimmed.split(':').next().unwrap_or("").to_ascii_lowercase()
}

/// Check if an incoming `Host` header is permitted (DNS rebinding protection).
pub fn is_allowed_host(host_header: Option<&str>, extra_hosts: &[String]) -> bool {
    let Some(raw) = host_header else {
        return false;
    };
    let host = normalize_host_header(raw);
    if host.is_empty() {
        return false;
    }
    if host == "localhost" || host == "127.0.0.1" || host == "::1" || host.ends_with(".localhost") {
        return true;
    }
    extra_hosts
        .iter()
        .any(|allowed| normalize_allowed_host(allowed) == host)
}

/// Check if an incoming `Origin` header is permitted (prevents cross-origin browser attacks).
/// Non-browser MCP clients typically omit `Origin`; when absent, requests are allowed.
/// When present, the origin must be a valid `http`/`https` URL whose host is loopback or in `extra_hosts`.
pub fn is_allowed_origin(origin_header: Option<&str>, extra_hosts: &[String]) -> bool {
    let Some(raw) = origin_header else {
        return true;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return false;
    }
    let Ok(parsed) = Url::parse(trimmed) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    is_allowed_host(Some(host), extra_hosts)
}

pub async fn http_auth_middleware(
    state: Arc<HttpAuthState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let host_header = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok());

    if !is_allowed_host(host_header, &state.extra_allowed_hosts) {
        return (
            StatusCode::FORBIDDEN,
            axum::Json(json!({ "error": "Forbidden host header" })),
        )
            .into_response();
    }

    if let Some(origin_val) = req.headers().get(header::ORIGIN) {
        let origin_str = origin_val.to_str().ok();
        if origin_str.is_none() || !is_allowed_origin(origin_str, &state.extra_allowed_hosts) {
            return (
                StatusCode::FORBIDDEN,
                axum::Json(json!({ "error": "Forbidden origin header" })),
            )
                .into_response();
        }
    }

    let auth_header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());

    if !validate_bearer_token(auth_header, &state.bearer_token) {
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({ "error": "Unauthorized" })),
        )
            .into_response();
    }

    next.run(req).await
}
