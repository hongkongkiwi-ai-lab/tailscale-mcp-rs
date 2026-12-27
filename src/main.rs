use std::sync::Arc;

use clap::Parser;
use tracing::error;
use tracing_subscriber::EnvFilter;

use tailscale_mcp_rust::config::{AppConfig, CliArgs, TransportMode};
use tailscale_mcp_rust::transport::{http, stdio};

#[tokio::main]
async fn main() {
    let _ = dotenvy::dotenv();
    let args = CliArgs::parse();

    let config = match AppConfig::from_env_and_args(&args) {
        Ok(cfg) => Arc::new(cfg),
        Err(e) => {
            eprintln!("Fatal startup error: {}", e.redacted_message());
            std::process::exit(1);
        }
    };

    // Always log to stderr so stdout remains clean for stdio JSON-RPC frames.
    let filter =
        EnvFilter::try_new(&config.log_level).unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();

    let res = match config.transport {
        TransportMode::Stdio => stdio::start_stdio_transport(config).await,
        TransportMode::Http => http::start_http_transport(config).await,
    };

    if let Err(e) = res {
        error!(error = %e.redacted_message(), "Fatal runtime error");
        std::process::exit(1);
    }
}
