use std::sync::OnceLock;

use crate::error::AppError;

/// Environment variables checked for outbound proxy configuration, in precedence order.
pub const PROXY_ENV_KEYS: &[&str] = &[
    "MCP_PROXY",
    "mcp_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
    "SOCKS_PROXY",
    "socks_proxy",
];

/// Environment variables checked for no-proxy bypass lists, in precedence order.
pub const NO_PROXY_ENV_KEYS: &[&str] = &["NO_PROXY", "no_proxy"];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CliProxyOverrides {
    pub proxy: Option<String>,
    pub no_proxy: Option<String>,
}

static CLI_OVERRIDES: OnceLock<CliProxyOverrides> = OnceLock::new();

/// Register global CLI `--proxy` and `--no-proxy` flags for later lookups
/// (such as `ProxyConfig::for_account`).
pub fn set_cli_overrides(proxy: Option<String>, no_proxy: Option<String>) {
    let _ = CLI_OVERRIDES.set(CliProxyOverrides { proxy, no_proxy });
}

/// Returns the registered global CLI proxy overrides, if any.
pub fn cli_overrides() -> CliProxyOverrides {
    CLI_OVERRIDES.get().cloned().unwrap_or_default()
}

/// Resolved outbound proxy configuration from account/session overrides, CLI flags, and environment variables.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyConfig {
    pub proxy_url: Option<String>,
    pub no_proxy: Option<String>,
    pub insecure: bool,
    pub bypass: bool,
    pub warnings: Vec<String>,
}

/// Redacts embedded `user:pass@` or `user@` credentials from a proxy URL.
pub fn redact_proxy_url(raw: &str) -> String {
    let (prefix, rest) = match raw.find("://") {
        Some(idx) => (&raw[..idx + 3], &raw[idx + 3..]),
        None => ("", raw),
    };

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let suffix = &rest[authority_end..];

    let Some(at_idx) = authority.rfind('@') else {
        return raw.to_string();
    };

    let userinfo = &authority[..at_idx];
    let hostport = &authority[at_idx + 1..];
    let redacted_userinfo = if userinfo.contains(':') {
        "***:***"
    } else {
        "***"
    };

    format!("{prefix}{redacted_userinfo}@{hostport}{suffix}")
}

fn non_empty(val: Option<&str>) -> Option<&str> {
    val.map(str::trim).filter(|s| !s.is_empty())
}

fn is_bypass(val: &str) -> bool {
    matches!(val.trim().to_ascii_lowercase().as_str(), "direct" | "none")
}

fn get_pair<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .rev()
        .find(|(k, _)| k == key)
        .and_then(|(_, v)| non_empty(Some(v.as_str())))
}

fn is_truthy(val: &str) -> bool {
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

impl ProxyConfig {
    /// Resolves proxy configuration with per-account / per-session overrides.
    /// Precedence: account/session override > CLI flags > env vars.
    pub fn for_account(account_proxy: Option<&str>, account_no_proxy: Option<&str>) -> Self {
        let pairs: Vec<(String, String)> = std::env::vars().collect();
        let overrides = cli_overrides();
        Self::from_pairs_cli_and_account(
            &pairs,
            overrides.proxy.as_deref(),
            overrides.no_proxy.as_deref(),
            account_proxy,
            account_no_proxy,
        )
    }

    /// Resolves proxy configuration from key-value env pairs and optional CLI flags.
    pub fn from_pairs_and_cli(
        pairs: &[(String, String)],
        cli_proxy: Option<&str>,
        cli_no_proxy: Option<&str>,
    ) -> Self {
        Self::from_pairs_cli_and_account(pairs, cli_proxy, cli_no_proxy, None, None)
    }

    /// Resolves proxy configuration from env pairs, optional CLI flags, and optional account overrides.
    /// Precedence: account/session override > CLI flags > env vars.
    pub fn from_pairs_cli_and_account(
        pairs: &[(String, String)],
        cli_proxy: Option<&str>,
        cli_no_proxy: Option<&str>,
        account_proxy: Option<&str>,
        account_no_proxy: Option<&str>,
    ) -> Self {
        let mut warnings = Vec::new();

        let env_proxies: Vec<(&str, &str)> = PROXY_ENV_KEYS
            .iter()
            .filter_map(|&k| get_pair(pairs, k).map(|v| (k, v)))
            .collect();

        let (proxy_url, bypass) = if let Some(acct_val) = non_empty(account_proxy) {
            if is_bypass(acct_val) {
                (None, true)
            } else {
                (Some(acct_val.to_string()), false)
            }
        } else if let Some(cli_val) = non_empty(cli_proxy) {
            if !env_proxies.is_empty() {
                let env_desc: Vec<String> = env_proxies
                    .iter()
                    .map(|(k, v)| format!("{k}={}", redact_proxy_url(v)))
                    .collect();
                warnings.push(format!(
                    "Warning: --proxy ({}) overrides proxy environment variable(s): {}",
                    redact_proxy_url(cli_val),
                    env_desc.join(", ")
                ));
            }
            if is_bypass(cli_val) {
                (None, true)
            } else {
                (Some(cli_val.to_string()), false)
            }
        } else if let Some((_, env_val)) = env_proxies.first() {
            if is_bypass(env_val) {
                (None, true)
            } else {
                (Some((*env_val).to_string()), false)
            }
        } else {
            (None, false)
        };

        let env_no_proxies: Vec<(&str, &str)> = NO_PROXY_ENV_KEYS
            .iter()
            .filter_map(|&k| get_pair(pairs, k).map(|v| (k, v)))
            .collect();

        let no_proxy = if let Some(acct_val) = non_empty(account_no_proxy) {
            Some(acct_val.to_string())
        } else if let Some(cli_val) = non_empty(cli_no_proxy) {
            if !env_no_proxies.is_empty() {
                let env_desc: Vec<String> = env_no_proxies
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect();
                warnings.push(format!(
                    "Warning: --no-proxy ({cli_val}) overrides environment variable(s): {}",
                    env_desc.join(", ")
                ));
            }
            Some(cli_val.to_string())
        } else {
            env_no_proxies.first().map(|(_, v)| (*v).to_string())
        };

        let insecure = get_pair(pairs, "MCP_PROXY_INSECURE").is_some_and(is_truthy);
        if insecure {
            warnings.push(
                "Warning: MCP_PROXY_INSECURE is enabled; TLS certificate verification is disabled for outbound HTTP requests."
                    .to_string(),
            );
        }

        Self {
            proxy_url,
            no_proxy,
            insecure,
            bypass,
            warnings,
        }
    }

    /// Validates that the configured proxy URL (if any) can be parsed by `reqwest`.
    #[cfg(feature = "native")]
    pub fn validate(&self) -> Result<(), AppError> {
        if self.bypass {
            return Ok(());
        }
        if let Some(ref raw_url) = self.proxy_url {
            reqwest::Proxy::all(raw_url).map_err(|e| {
                AppError::Config(format!(
                    "Invalid proxy URL '{}': {e}",
                    redact_proxy_url(raw_url)
                ))
            })?;
        }
        Ok(())
    }

    #[cfg(not(feature = "native"))]
    pub fn validate(&self) -> Result<(), AppError> {
        Ok(())
    }

    /// Emits configuration warnings to stderr (never stdout).
    pub fn emit_warnings(&self) {
        for warning in &self.warnings {
            eprintln!("{warning}");
        }
    }
}

/// Applies the resolved outbound proxy and TLS settings onto a `reqwest::ClientBuilder`.
#[cfg(feature = "native")]
pub fn apply_proxy_to_client_builder(
    mut builder: reqwest::ClientBuilder,
    config: &ProxyConfig,
) -> Result<reqwest::ClientBuilder, AppError> {
    // Disable reqwest's implicit environment proxy discovery so ProxyConfig precedence is authoritative.
    builder = builder.no_proxy();

    if !config.bypass
        && let Some(ref raw_url) = config.proxy_url
    {
        let mut proxy = reqwest::Proxy::all(raw_url).map_err(|e| {
            AppError::Config(format!(
                "Invalid proxy URL '{}': {e}",
                redact_proxy_url(raw_url)
            ))
        })?;
        if let Some(ref no_proxy_list) = config.no_proxy {
            proxy = proxy.no_proxy(reqwest::NoProxy::from_string(no_proxy_list));
        }
        builder = builder.proxy(proxy);
    }

    if config.insecure {
        builder = builder.danger_accept_invalid_certs(true);
    }

    Ok(builder)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
        items
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn redacts_credentials_in_proxy_urls() {
        assert_eq!(
            redact_proxy_url("http://alice:s3cr3t@proxy.example:8080/path"),
            "http://***:***@proxy.example:8080/path"
        );
        assert_eq!(
            redact_proxy_url("socks5h://token@127.0.0.1:1080"),
            "socks5h://***@127.0.0.1:1080"
        );
        assert_eq!(
            redact_proxy_url("http://127.0.0.1:8080"),
            "http://127.0.0.1:8080"
        );
    }

    #[test]
    fn account_override_takes_precedence_over_cli_and_env() {
        let env = pairs(&[
            ("MCP_PROXY", "http://env.proxy:8080"),
            ("NO_PROXY", "env.local"),
        ]);
        let cfg = ProxyConfig::from_pairs_cli_and_account(
            &env,
            Some("http://cli.proxy:9090"),
            Some("cli.local"),
            Some("socks5h://acct:secret@127.0.0.1:1080"),
            Some("acct.local"),
        );
        assert_eq!(
            cfg.proxy_url.as_deref(),
            Some("socks5h://acct:secret@127.0.0.1:1080")
        );
        assert_eq!(cfg.no_proxy.as_deref(), Some("acct.local"));
        assert!(!cfg.bypass);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn direct_and_none_bypass_disables_all_proxies() {
        let env = pairs(&[
            ("HTTPS_PROXY", "http://env.proxy:8080"),
            ("SOCKS_PROXY", "socks5h://127.0.0.1:1080"),
        ]);
        for bypass_val in ["direct", "DIRECT", "none", "None"] {
            let cfg_acct = ProxyConfig::from_pairs_cli_and_account(
                &env,
                Some("http://cli.proxy:9090"),
                None,
                Some(bypass_val),
                None,
            );
            assert!(cfg_acct.bypass);
            assert!(cfg_acct.proxy_url.is_none());
            assert!(cfg_acct.validate().is_ok());

            let cfg_cli = ProxyConfig::from_pairs_and_cli(&env, Some(bypass_val), None);
            assert!(cfg_cli.bypass);
            assert!(cfg_cli.proxy_url.is_none());
            assert!(cfg_cli.validate().is_ok());

            let env_bypass = pairs(&[
                ("MCP_PROXY", bypass_val),
                ("HTTPS_PROXY", "http://env.proxy:8080"),
            ]);
            let cfg_env = ProxyConfig::from_pairs_and_cli(&env_bypass, None, None);
            assert!(cfg_env.bypass);
            assert!(cfg_env.proxy_url.is_none());
            assert!(cfg_env.validate().is_ok());
        }
    }

    #[cfg(feature = "native")]
    #[test]
    fn supports_all_proxy_schemes() {
        for url in [
            "http://127.0.0.1:8080",
            "https://127.0.0.1:8443",
            "socks5://127.0.0.1:1080",
            "socks5h://127.0.0.1:1080",
            "socks4://127.0.0.1:1080",
            "socks4a://127.0.0.1:1080",
        ] {
            let cfg = ProxyConfig::from_pairs_and_cli(&[], Some(url), None);
            assert!(cfg.validate().is_ok(), "failed to validate {url}");
            assert!(apply_proxy_to_client_builder(reqwest::Client::builder(), &cfg).is_ok());
        }
    }

    #[cfg(feature = "native")]
    #[tokio::test]
    async fn routes_http_request_through_configured_proxy() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nproxied";
            sock.write_all(resp.as_bytes()).await.unwrap();
            req
        });

        let cfg = ProxyConfig::from_pairs_and_cli(&[], Some(&format!("http://{addr}")), None);
        let client = apply_proxy_to_client_builder(reqwest::Client::builder(), &cfg)
            .unwrap()
            .build()
            .unwrap();
        let body = client
            .get("http://example.test/hello")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let captured = server.await.unwrap();

        assert_eq!(body, "proxied");
        assert!(
            captured.starts_with("GET http://example.test/hello HTTP/1.1"),
            "unexpected proxy request line, got: {captured}"
        );
    }
}
