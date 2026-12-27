use std::collections::BTreeSet;
use std::sync::Arc;

use serde_json::{Value, json};
use tracing::warn;

use crate::config::AppConfig;
use crate::error::AppError;
use crate::http_backend::HttpBackend;
use crate::tailscale::api_client::TailscaleApiClient;
#[cfg(feature = "native")]
use crate::tailscale::cli_client::{ConnectOptions, TailscaleCliClient};
use crate::tailscale::models::{DeviceSummary, TailnetSummary, normalize_device};

#[derive(Clone)]
pub struct TailscaleService {
    pub api: TailscaleApiClient,
    #[cfg(feature = "native")]
    pub cli: TailscaleCliClient,
}

impl TailscaleService {
    #[cfg(feature = "native")]
    pub fn new(config: Arc<AppConfig>) -> Self {
        let cli = TailscaleCliClient::new(config.cli_path.clone());
        let api = TailscaleApiClient::new(config);
        Self { api, cli }
    }

    pub fn with_backend(config: Arc<AppConfig>, http: Arc<dyn HttpBackend>) -> Self {
        #[cfg(feature = "native")]
        let cli = TailscaleCliClient::new(config.cli_path.clone());
        let api = TailscaleApiClient::with_backend(config, http);
        Self {
            api,
            #[cfg(feature = "native")]
            cli,
        }
    }

    pub async fn list_devices(
        &self,
        include_offline: bool,
        include_routes: bool,
    ) -> Result<Vec<DeviceSummary>, AppError> {
        let raw_devices = match self.api.list_devices(include_routes).await {
            Ok(devices) => devices,
            Err(api_err) => {
                #[cfg(feature = "native")]
                {
                    warn!(error = %api_err, "API device list failed; trying Tailscale CLI");
                    match self.cli.list_devices().await {
                        Ok(cli_devices) => cli_devices,
                        Err(_) => return Err(api_err),
                    }
                }
                #[cfg(not(feature = "native"))]
                {
                    return Err(api_err);
                }
            }
        };

        let devices = raw_devices
            .iter()
            .map(normalize_device)
            .filter(|d| include_offline || d.online != Some(false))
            .collect();
        Ok(devices)
    }

    pub async fn get_device(&self, device_id: &str) -> Result<DeviceSummary, AppError> {
        let raw = self.api.get_device(device_id).await?;
        Ok(normalize_device(&raw))
    }

    pub async fn device_action(&self, device_id: &str, action: &str) -> Result<String, AppError> {
        match action {
            "authorize" => {
                self.api.set_device_authorized(device_id, true).await?;
            }
            "deauthorize" => {
                self.api.set_device_authorized(device_id, false).await?;
            }
            "delete" => {
                self.api.delete_device(device_id).await?;
            }
            "expire-key" => {
                self.api.expire_device_key(device_id).await?;
            }
            other => {
                return Err(AppError::Validation(format!(
                    "Unsupported device action: {other}"
                )));
            }
        }
        Ok(format!("Successfully performed {action} on {device_id}"))
    }

    pub async fn manage_routes(
        &self,
        device_id: &str,
        routes: &[String],
        enable: bool,
    ) -> Result<String, AppError> {
        let current = self.api.get_device_routes(device_id).await?;
        let mut enabled: BTreeSet<String> = current
            .get("enabledRoutes")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default();

        for route in routes {
            if enable {
                enabled.insert(route.clone());
            } else {
                enabled.remove(route);
            }
        }

        let updated: Vec<String> = enabled.into_iter().collect();
        self.api.set_device_routes(device_id, &updated).await?;
        Ok(format!(
            "{} routes for {device_id}",
            if enable { "Enabled" } else { "Disabled" }
        ))
    }

    pub async fn get_network_status(&self) -> Result<Value, AppError> {
        #[cfg(feature = "native")]
        if let Ok(cli_status) = self.cli.status().await {
            return Ok(cli_status);
        }
        self.api.get_tailnet_info().await
    }

    #[cfg(feature = "native")]
    pub async fn connect(&self, opts: &ConnectOptions) -> Result<String, AppError> {
        let out = self.cli.connect(opts).await?;
        Ok(if out.is_empty() {
            "Connected".to_string()
        } else {
            out
        })
    }

    #[cfg(feature = "native")]
    pub async fn disconnect(&self) -> Result<String, AppError> {
        let out = self.cli.disconnect().await?;
        Ok(if out.is_empty() {
            "Disconnected".to_string()
        } else {
            out
        })
    }

    #[cfg(feature = "native")]
    pub async fn ping(&self, target: &str, count: u32) -> Result<String, AppError> {
        self.cli.ping(target, count).await
    }

    pub async fn get_version(&self) -> Value {
        #[cfg(feature = "native")]
        if let Ok(version) = self.cli.version().await {
            return Value::String(version);
        }
        json!({
            "version": "Tailscale API v2",
            "cliAvailable": false
        })
    }

    pub async fn get_tailnet_summary(&self) -> TailnetSummary {
        #[cfg(feature = "native")]
        let (tailnet_res, devices_res) =
            tokio::join!(self.api.get_tailnet_info(), self.list_devices(true, true));
        #[cfg(not(feature = "native"))]
        let (tailnet_res, devices_res) = (
            self.api.get_tailnet_info().await,
            self.list_devices(true, true).await,
        );

        let devices = match devices_res {
            Ok(d) => d,
            Err(e) => {
                warn!(error = %e, "Tailnet summary: device listing failed; returning summary without devices");
                Vec::new()
            }
        };

        let record = tailnet_res.ok().unwrap_or(Value::Null);
        let obj = record.as_object();

        TailnetSummary {
            name: obj
                .and_then(|m| m.get("name"))
                .and_then(|v| v.as_str())
                .map(ToString::to_string),
            organization: obj
                .and_then(|m| m.get("organization"))
                .and_then(|v| v.as_str())
                .map(ToString::to_string),
            dns: obj.and_then(|m| m.get("dns")).cloned(),
            magic_dns: obj
                .and_then(|m| m.get("magicDNS").or_else(|| m.get("MagicDNSEnabled")))
                .and_then(|v| v.as_bool()),
            file_sharing: obj
                .and_then(|m| m.get("fileSharing"))
                .and_then(|v| v.as_bool()),
            network_lock_enabled: obj
                .and_then(|m| m.get("networkLockEnabled"))
                .and_then(|v| v.as_bool()),
            devices,
        }
    }
}
