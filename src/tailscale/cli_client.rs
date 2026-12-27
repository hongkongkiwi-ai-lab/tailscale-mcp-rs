use std::process::Stdio;
use std::time::Duration;

use serde_json::Value;
use tokio::process::Command;
use tracing::debug;

use crate::error::AppError;
use crate::security::redaction::redact;
use crate::tailscale::validation::{
    validate_login_server, validate_routes, validate_string_input, validate_target,
};

const DEFAULT_CLI_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Default, Clone)]
pub struct ConnectOptions {
    pub accept_routes: bool,
    pub accept_dns: bool,
    pub hostname: Option<String>,
    pub advertise_routes: Option<Vec<String>>,
    pub auth_key: Option<String>,
    pub login_server: Option<String>,
}

#[derive(Clone)]
pub struct TailscaleCliClient {
    cli_path: String,
    timeout: Duration,
}

impl TailscaleCliClient {
    pub fn new(cli_path: String) -> Self {
        Self {
            cli_path,
            timeout: DEFAULT_CLI_TIMEOUT,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub async fn is_available(&self) -> bool {
        self.execute(&["version"]).await.is_ok()
    }

    pub async fn status(&self) -> Result<Value, AppError> {
        let stdout = self.execute(&["status", "--json"]).await?;
        let text = if stdout.is_empty() { "{}" } else { &stdout };
        serde_json::from_str::<Value>(text)
            .map_err(|e| AppError::Cli(format!("Failed to parse tailscale status JSON: {e}")))
    }

    pub async fn list_devices(&self) -> Result<Vec<Value>, AppError> {
        let status = self.status().await?;
        let peers = status
            .get("Peer")
            .and_then(|v| v.as_object())
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        Ok(peers)
    }

    pub async fn connect(&self, opts: &ConnectOptions) -> Result<String, AppError> {
        let mut args = vec!["up".to_string()];

        if let Some(ref server) = opts.login_server {
            validate_login_server(server)?;
            args.push(format!("--login-server={server}"));
        }
        if opts.accept_routes {
            args.push("--accept-routes".to_string());
        }
        if opts.accept_dns {
            args.push("--accept-dns".to_string());
        }
        if let Some(ref hostname) = opts.hostname {
            validate_string_input(hostname, "hostname")?;
            args.push(format!("--hostname={hostname}"));
        }
        if let Some(ref routes) = opts.advertise_routes
            && !routes.is_empty()
        {
            validate_routes(routes)?;
            args.push(format!("--advertise-routes={}", routes.join(",")));
        }
        if let Some(ref auth_key) = opts.auth_key {
            validate_string_input(auth_key, "authKey")?;
            args.push(format!("--authkey={auth_key}"));
        }

        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.execute(&arg_refs).await
    }

    pub async fn disconnect(&self) -> Result<String, AppError> {
        self.execute(&["down"]).await
    }

    pub async fn ping(&self, target: &str, count: u32) -> Result<String, AppError> {
        validate_target(target)?;
        let count_str = count.to_string();
        self.execute(&["ping", "-c", &count_str, target]).await
    }

    pub async fn version(&self) -> Result<String, AppError> {
        self.execute(&["version"]).await
    }

    pub async fn set_exit_node(&self, node_id: Option<&str>) -> Result<String, AppError> {
        if let Some(id) = node_id
            && !id.is_empty()
        {
            validate_target(id)?;
            let flag = format!("--exit-node={id}");
            return self.execute(&["set", &flag]).await;
        }
        self.execute(&["set", "--exit-node="]).await
    }

    async fn execute(&self, args: &[&str]) -> Result<String, AppError> {
        let redacted_cmd = redact(&format!("{} {}", self.cli_path, args.join(" ")));
        debug!(command = %redacted_cmd, "Executing Tailscale CLI");

        let mut cmd = Command::new(&self.cli_path);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let output = tokio::time::timeout(self.timeout, cmd.output())
            .await
            .map_err(|_| {
                AppError::Cli(format!(
                    "Tailscale CLI command timed out after {}s",
                    self.timeout.as_secs()
                ))
            })?
            .map_err(|e| {
                AppError::Cli(redact(&format!("Failed to execute {}: {e}", self.cli_path)))
            })?;

        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let stderr = redact(String::from_utf8_lossy(&output.stderr).trim());

        if !output.status.success() {
            let code = output.status.code().unwrap_or(1);
            let msg = if !stderr.is_empty() {
                stderr
            } else {
                format!("tailscale exited with code {code}")
            };
            return Err(AppError::Cli(msg));
        }

        Ok(stdout)
    }
}
