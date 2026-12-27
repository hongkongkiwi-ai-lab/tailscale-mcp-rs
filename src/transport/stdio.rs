use std::sync::Arc;

use rmcp::ServiceExt;
use rmcp::transport::stdio;
use tracing::info;

use crate::config::AppConfig;
use crate::error::AppError;
use crate::mcp::server::TailscaleMcpServer;

pub async fn start_stdio_transport(config: Arc<AppConfig>) -> Result<(), AppError> {
    let server = TailscaleMcpServer::new(config);
    info!("Tailscale MCP server starting over stdio");
    let service = server
        .serve(stdio())
        .await
        .map_err(|e| AppError::Internal(format!("Failed to start stdio MCP server: {e}")))?;
    service
        .waiting()
        .await
        .map_err(|e| AppError::Internal(format!("Stdio MCP server stopped with error: {e}")))?;
    Ok(())
}
