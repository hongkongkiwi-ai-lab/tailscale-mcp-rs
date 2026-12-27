#[cfg(feature = "native")]
use rmcp::model::{CallToolResult, ContentBlock};
#[cfg(feature = "native")]
use serde_json::Value;
use thiserror::Error;

use crate::security::redaction::redact;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Risk level denied: {0}")]
    RiskLevelDenied(String),

    #[error("Validation error: {0}")]
    Validation(String),

    #[error("Tailscale API error ({status_code}): {message}")]
    Api { status_code: u16, message: String },

    #[error("Tailscale CLI error: {0}")]
    Cli(String),

    #[error("OAuth error: {0}")]
    OAuth(String),

    #[error("Internal error: {0}")]
    Internal(String),
}

impl AppError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Config(_) => "config_error",
            Self::RiskLevelDenied(_) => "risk_level_denied",
            Self::Validation(_) => "validation_error",
            Self::Api { .. } => "tailscale_api_error",
            Self::Cli(_) => "tailscale_cli_error",
            Self::OAuth(_) => "oauth_error",
            Self::Internal(_) => "internal_error",
        }
    }

    pub fn redacted_message(&self) -> String {
        redact(&self.to_string())
    }

    /// Convert an error into a safe MCP tool error result.
    /// Intentionally omits `structuredContent` so MCP clients do not reject error payloads
    /// against tool `outputSchema`.
    #[cfg(feature = "native")]
    pub fn to_tool_result(&self) -> CallToolResult {
        CallToolResult::error(vec![ContentBlock::text(self.redacted_message())])
    }
}

#[cfg(feature = "native")]
pub fn json_tool_result(value: &Value) -> CallToolResult {
    let text = serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".to_string());
    let mut result = CallToolResult::success(vec![ContentBlock::text(text)]);
    result.structured_content = Some(value.clone());
    result
}
