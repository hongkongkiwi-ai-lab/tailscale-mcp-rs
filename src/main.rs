use std::sync::Arc;

use clap::Parser;
use tracing::error;
use tracing_subscriber::EnvFilter;

use tailscale_mcp_rust::cli::{Command, run_cli_command};
use tailscale_mcp_rust::config::{AppConfig, CliArgs, TransportMode};
use tailscale_mcp_rust::transport::{http, stdio};

#[tokio::main]
async fn main() {
    let _ = dotenvy::dotenv();
    let mut args = CliArgs::parse();
    tailscale_mcp_rust::proxy::set_cli_overrides(args.proxy.clone(), args.no_proxy.clone());

    // If `serve` subcommand was used, fold its flags into the top-level CliArgs
    let subcommand = match args.command.take() {
        Some(Command::Serve {
            stdio,
            http,
            host,
            port,
        }) => {
            if stdio {
                args.stdio = true;
            }
            if http {
                args.http = true;
            }
            if host.is_some() {
                args.host = host;
            }
            if port.is_some() {
                args.port = port;
            }
            None
        }
        other => other,
    };

    let config = match AppConfig::from_env_and_args(&args) {
        Ok(cfg) => Arc::new(cfg),
        Err(e) => {
            eprintln!("Fatal startup error: {}", e.redacted_message());
            std::process::exit(1);
        }
    };
    config.proxy.emit_warnings();

    // Always log to stderr so stdout remains clean for stdio JSON-RPC frames and CLI JSON output
    let filter = EnvFilter::try_new(&config.log_level).unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();

    if let Some(cmd) = subcommand {
        match run_cli_command(config, cmd).await {
            Ok(val) => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".to_string())
                );
            }
            Err(e) => {
                eprintln!("Error: {}", e.redacted_message());
                std::process::exit(1);
            }
        }
        return;
    }

    let res = match config.transport {
        TransportMode::Stdio => stdio::start_stdio_transport(config).await,
        TransportMode::Http => http::start_http_transport(config).await,
    };

    if let Err(e) = res {
        error!(error = %e.redacted_message(), "Fatal runtime error");
        std::process::exit(1);
    }
}
