use std::net::IpAddr;

#[cfg(feature = "native")]
use clap::Parser;
use url::Url;

use crate::error::AppError;
use crate::proxy::ProxyConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportMode {
    Stdio,
    Http,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ToolRisk {
    Read = 1,
    Write = 2,
    Admin = 3,
}

impl ToolRisk {
    pub fn parse(value: &str) -> Result<Self, AppError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "read" => Ok(Self::Read),
            "write" => Ok(Self::Write),
            "admin" => Ok(Self::Admin),
            other => Err(AppError::Config(format!(
                "Invalid TAILSCALE_ALLOWED_TOOL_RISK '{other}': expected read, write, or admin"
            ))),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Admin => "admin",
        }
    }
}

#[cfg(feature = "native")]
#[derive(Debug, Clone, Parser)]
#[command(
    name = "tailscale-mcp-rust",
    version,
    about = "Pure-Rust Tailscale MCP server (stdio & Streamable HTTP) and full CLI"
)]
pub struct CliArgs {
    /// Run over stdio transport (default when no subcommand is given)
    #[arg(long, conflicts_with = "http")]
    pub stdio: bool,

    /// Run over Streamable HTTP transport
    #[arg(long, conflicts_with = "stdio")]
    pub http: bool,

    /// Bind host for HTTP transport (overrides MCP_HTTP_BIND_HOST)
    #[arg(long)]
    pub host: Option<String>,

    /// Bind port for HTTP transport (overrides MCP_HTTP_PORT)
    #[arg(long)]
    pub port: Option<u16>,

    /// Outbound proxy URL (overrides MCP_PROXY, HTTPS_PROXY, HTTP_PROXY, ALL_PROXY, SOCKS_PROXY)
    #[arg(long, global = true)]
    pub proxy: Option<String>,

    /// Comma-separated proxy bypass list (overrides NO_PROXY)
    #[arg(long = "no-proxy", global = true)]
    pub no_proxy: Option<String>,

    /// Optional CLI subcommand (omit to run MCP server)
    #[command(subcommand)]
    pub command: Option<crate::cli::Command>,
}

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub transport: TransportMode,
    pub http_bind_host: String,
    pub http_port: u16,
    pub http_bearer_token: Option<String>,
    pub allowed_hosts: Vec<String>,
    pub tailnet: String,
    pub api_base_url: String,
    pub api_key: Option<String>,
    pub oauth_client_id: Option<String>,
    pub oauth_client_secret: Option<String>,
    pub cli_path: String,
    pub allowed_tool_risk: ToolRisk,
    pub log_level: String,
    pub proxy: ProxyConfig,
}

impl AppConfig {
    #[cfg(feature = "native")]
    pub fn from_env_and_args(args: &CliArgs) -> Result<Self, AppError> {
        let env_map: Vec<(String, String)> = std::env::vars().collect();
        Self::from_pairs(&env_map, args)
    }

    #[cfg(feature = "native")]
    pub fn from_pairs(pairs: &[(String, String)], args: &CliArgs) -> Result<Self, AppError> {
        let get = |key: &str| -> Option<String> {
            pairs
                .iter()
                .rev()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.clone())
                .filter(|v| !v.is_empty())
        };

        let transport = if args.http {
            TransportMode::Http
        } else if args.stdio {
            TransportMode::Stdio
        } else {
            match get("MCP_TRANSPORT")
                .unwrap_or_else(|| "stdio".to_string())
                .to_ascii_lowercase()
                .as_str()
            {
                "stdio" => TransportMode::Stdio,
                "http" => TransportMode::Http,
                other => {
                    return Err(AppError::Config(format!(
                        "Invalid MCP_TRANSPORT '{other}': expected stdio or http"
                    )));
                }
            }
        };

        let http_bind_host = args
            .host
            .clone()
            .or_else(|| get("MCP_HTTP_BIND_HOST"))
            .unwrap_or_else(|| "127.0.0.1".to_string());

        let http_port = match args.port {
            Some(p) => p,
            None => match get("MCP_HTTP_PORT") {
                Some(raw) => raw.parse::<u16>().map_err(|_| {
                    AppError::Config(format!("Invalid MCP_HTTP_PORT '{raw}': expected 1..=65535"))
                })?,
                None => 3000,
            },
        };
        if http_port == 0 {
            return Err(AppError::Config(
                "MCP_HTTP_PORT must be between 1 and 65535".to_string(),
            ));
        }

        let http_bearer_token = get("MCP_HTTP_BEARER_TOKEN");
        if let Some(ref token) = http_bearer_token
            && token.len() < 32
        {
            return Err(AppError::Config(
                "MCP_HTTP_BEARER_TOKEN must be at least 32 characters".to_string(),
            ));
        }

        let allowed_hosts = get("MCP_ALLOWED_HOSTS")
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        let tailnet = get("TAILSCALE_TAILNET").unwrap_or_else(|| "-".to_string());

        let api_base_url = get("TAILSCALE_API_BASE_URL")
            .unwrap_or_else(|| "https://api.tailscale.com".to_string());
        validate_api_base_url(&api_base_url)?;

        let api_key = get("TAILSCALE_API_KEY");
        let oauth_client_id = get("TAILSCALE_OAUTH_CLIENT_ID");
        let oauth_client_secret = get("TAILSCALE_OAUTH_CLIENT_SECRET");

        let has_oauth_id = oauth_client_id.is_some();
        let has_oauth_secret = oauth_client_secret.is_some();
        if has_oauth_id != has_oauth_secret {
            return Err(AppError::Config(
                "Set both TAILSCALE_OAUTH_CLIENT_ID and TAILSCALE_OAUTH_CLIENT_SECRET".to_string(),
            ));
        }

        let has_oauth = has_oauth_id && has_oauth_secret;
        let has_api_key = api_key.is_some();
        if !has_oauth && !has_api_key {
            return Err(AppError::Config(
                "Set OAuth credentials (TAILSCALE_OAUTH_CLIENT_ID + TAILSCALE_OAUTH_CLIENT_SECRET) or TAILSCALE_API_KEY"
                    .to_string(),
            ));
        }

        if transport == TransportMode::Http && http_bearer_token.is_none() {
            return Err(AppError::Config(
                "HTTP transport requires MCP_HTTP_BEARER_TOKEN".to_string(),
            ));
        }

        let cli_path = get("TAILSCALE_CLI_PATH").unwrap_or_else(|| "tailscale".to_string());
        let allowed_tool_risk = match get("TAILSCALE_ALLOWED_TOOL_RISK") {
            Some(v) => ToolRisk::parse(&v)?,
            None => ToolRisk::Read,
        };
        let log_level = get("LOG_LEVEL").unwrap_or_else(|| "info".to_string());
        let proxy =
            ProxyConfig::from_pairs_and_cli(pairs, args.proxy.as_deref(), args.no_proxy.as_deref());
        proxy.validate()?;

        Ok(Self {
            transport,
            http_bind_host,
            http_port,
            http_bearer_token,
            allowed_hosts,
            tailnet,
            api_base_url: api_base_url.trim_end_matches('/').to_string(),
            api_key,
            oauth_client_id,
            oauth_client_secret,
            cli_path,
            allowed_tool_risk,
            log_level,
            proxy,
        })
    }

    pub fn has_oauth(&self) -> bool {
        self.oauth_client_id.is_some() && self.oauth_client_secret.is_some()
    }

    /// Construct an `AppConfig` from key/value environment bindings (used by WASM Workers).
    pub fn from_worker_env(
        tailnet: Option<String>,
        api_base_url: Option<String>,
        api_key: Option<String>,
        oauth_client_id: Option<String>,
        oauth_client_secret: Option<String>,
        allowed_tool_risk: Option<String>,
    ) -> Result<Self, AppError> {
        let clean = |v: Option<String>| v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let tailnet = clean(tailnet).unwrap_or_else(|| "-".to_string());
        let api_base_url =
            clean(api_base_url).unwrap_or_else(|| "https://api.tailscale.com".to_string());
        validate_api_base_url(&api_base_url)?;

        let api_key = clean(api_key);
        let oauth_client_id = clean(oauth_client_id);
        let oauth_client_secret = clean(oauth_client_secret);

        let has_oauth_id = oauth_client_id.is_some();
        let has_oauth_secret = oauth_client_secret.is_some();
        if has_oauth_id != has_oauth_secret {
            return Err(AppError::Config(
                "Set both TAILSCALE_OAUTH_CLIENT_ID and TAILSCALE_OAUTH_CLIENT_SECRET".to_string(),
            ));
        }

        let allowed_tool_risk = match clean(allowed_tool_risk) {
            Some(v) => ToolRisk::parse(&v)?,
            None => ToolRisk::Read,
        };

        Ok(Self {
            transport: TransportMode::Http,
            http_bind_host: "0.0.0.0".to_string(),
            http_port: 0,
            http_bearer_token: None,
            allowed_hosts: Vec::new(),
            tailnet,
            api_base_url: api_base_url.trim_end_matches('/').to_string(),
            api_key,
            oauth_client_id,
            oauth_client_secret,
            cli_path: "tailscale".to_string(),
            allowed_tool_risk,
            log_level: "info".to_string(),
            proxy: ProxyConfig::default(),
        })
    }
}

fn validate_api_base_url(raw: &str) -> Result<(), AppError> {
    let parsed = Url::parse(raw)
        .map_err(|e| AppError::Config(format!("Invalid TAILSCALE_API_BASE_URL '{raw}': {e}")))?;

    match parsed.scheme() {
        "https" => Ok(()),
        "http" => {
            let host = parsed.host_str().unwrap_or_default();
            let stripped = host.trim_start_matches('[').trim_end_matches(']');
            let is_loopback = stripped.eq_ignore_ascii_case("localhost")
                || stripped
                    .parse::<IpAddr>()
                    .map(|ip| ip.is_loopback())
                    .unwrap_or(false);
            if is_loopback {
                Ok(())
            } else {
                Err(AppError::Config(
                    "TAILSCALE_API_BASE_URL must use https (http allowed only for localhost/loopback)"
                        .to_string(),
                ))
            }
        }
        other => Err(AppError::Config(format!(
            "TAILSCALE_API_BASE_URL has unsupported scheme '{other}': expected https"
        ))),
    }
}
