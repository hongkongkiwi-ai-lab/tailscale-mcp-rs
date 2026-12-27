use crate::error::AppError;

/// Environment variables checked for outbound proxy configuration, in precedence order.
pub const PROXY_ENV_KEYS: &[&str] = &[
    "MCP_PROXY",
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

/// Resolved outbound proxy configuration from CLI flags and environment variables.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyConfig {
    pub proxy_url: Option<String>,
    pub no_proxy: Option<String>,
    pub insecure: bool,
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
    /// Resolves proxy configuration from key-value env pairs and optional CLI flags.
    pub fn from_pairs_and_cli(
        pairs: &[(String, String)],
        cli_proxy: Option<&str>,
        cli_no_proxy: Option<&str>,
    ) -> Self {
        let mut warnings = Vec::new();

        let env_proxies: Vec<(&str, &str)> = PROXY_ENV_KEYS
            .iter()
            .filter_map(|&k| get_pair(pairs, k).map(|v| (k, v)))
            .collect();

        let proxy_url = if let Some(cli_val) = non_empty(cli_proxy) {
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
            Some(cli_val.to_string())
        } else {
            env_proxies.first().map(|(_, v)| (*v).to_string())
        };

        let env_no_proxies: Vec<(&str, &str)> = NO_PROXY_ENV_KEYS
            .iter()
            .filter_map(|&k| get_pair(pairs, k).map(|v| (k, v)))
            .collect();

        let no_proxy = if let Some(cli_val) = non_empty(cli_no_proxy) {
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
            warnings,
        }
    }

    /// Validates that the configured proxy URL (if any) can be parsed by `reqwest`.
    #[cfg(feature = "native")]
    pub fn validate(&self) -> Result<(), AppError> {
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

    if let Some(ref raw_url) = config.proxy_url {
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
