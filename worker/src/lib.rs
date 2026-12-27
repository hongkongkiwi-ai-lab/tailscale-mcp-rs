use std::collections::BTreeSet;
use std::sync::Arc;

use async_trait::async_trait;
use schemars::JsonSchema;
use serde_json::{Value, json};
use tailscale_mcp_rust::config::{AppConfig, ToolRisk};
use tailscale_mcp_rust::error::AppError;
use tailscale_mcp_rust::http_backend::{HttpBackend, HttpRequest, HttpResponse};
use tailscale_mcp_rust::mcp::params::{
    ConnectNetworkParams, DeviceActionParams, GetDeviceParams, GetTailnetInfoParams,
    ListDevicesParams, ManageAclParams, ManageContactsParams, ManageDeviceConfigParams,
    ManageDeviceTagsParams, ManageDnsParams, ManageExitNodesParams, ManageFileSharingParams,
    ManageInvitesParams, ManageKeysParams, ManageLoggingParams, ManageNetworkLockParams,
    ManagePolicyFileParams, ManagePostureParams, ManageRoutesParams, ManageServicesParams,
    ManageTailnetSettingsParams, ManageUsersParams, ManageWebhooksParams, NetworkStatusParams,
    PingPeerParams,
};
use tailscale_mcp_rust::security::scopes::require_risk;
use tailscale_mcp_rust::tailscale::service::TailscaleService;
use worker::{Context, Env, Fetch, Headers, Method, Request, RequestInit, Response, Result};

const SERVER_NAME: &str = "tailscale-mcp-rust";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_PROTOCOL_VERSION: &str = "2025-06-18";

#[derive(Clone, Default)]
struct WorkerHttpBackend;

#[async_trait]
impl HttpBackend for WorkerHttpBackend {
    async fn send(&self, request: HttpRequest) -> std::result::Result<HttpResponse, String> {
        // Workers fetch uses wasm-bindgen JsFuture, which is intentionally !Send.
        // Run on the isolate's local executor and hand the result back over a Send channel.
        let (sender, receiver) = futures::channel::oneshot::channel();
        wasm_bindgen_futures::spawn_local(async move {
            let result = Self::send_inner(request).await;
            let _ = sender.send(result);
        });
        receiver
            .await
            .map_err(|e| format!("Worker HTTP channel failed: {e}"))?
    }
}

impl WorkerHttpBackend {
    async fn send_inner(request: HttpRequest) -> std::result::Result<HttpResponse, String> {
        let worker_method = match request.method.as_str() {
            "GET" => Method::Get,
            "POST" => Method::Post,
            "PUT" => Method::Put,
            "PATCH" => Method::Patch,
            "DELETE" => Method::Delete,
            "HEAD" => Method::Head,
            other => return Err(format!("Unsupported HTTP method: {other}")),
        };

        let headers = Headers::new();
        headers
            .set(
                "User-Agent",
                concat!("tailscale-mcp-worker/", env!("CARGO_PKG_VERSION")),
            )
            .map_err(|e| format!("Failed to set User-Agent: {e}"))?;
        for (name, value) in &request.headers {
            headers
                .set(name, value)
                .map_err(|e| format!("Failed to set header {name}: {e}"))?;
        }

        let mut init = RequestInit::new();
        init.with_method(worker_method).with_headers(headers);
        if let Some(payload) = request.body {
            let js_array = worker::js_sys::Uint8Array::from(payload.as_slice());
            init.with_body(Some(js_array.into()));
        }

        let req = Request::new_with_init(&request.url, &init).map_err(|e| {
            format!(
                "Failed to construct Worker Request for {}: {e}",
                request.url
            )
        })?;
        let mut response = Fetch::Request(req)
            .send()
            .await
            .map_err(|e| format!("Worker fetch failed for {}: {e}", request.url))?;

        let status = response.status_code();
        let headers: Vec<(String, String)> = response.headers().entries().collect();
        let body = response.bytes().await.map_err(|e| {
            format!(
                "Failed to read Worker response body for {}: {e}",
                request.url
            )
        })?;

        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

fn env_var(env: &Env, key: &str) -> Option<String> {
    env.var(key)
        .ok()
        .map(|v| v.to_string())
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn build_service(env: &Env) -> std::result::Result<(Arc<AppConfig>, TailscaleService), String> {
    let config = AppConfig::from_worker_env(
        env_var(env, "TAILSCALE_TAILNET"),
        env_var(env, "TAILSCALE_API_BASE_URL"),
        env_var(env, "TAILSCALE_API_KEY"),
        env_var(env, "TAILSCALE_OAUTH_CLIENT_ID"),
        env_var(env, "TAILSCALE_OAUTH_CLIENT_SECRET"),
        env_var(env, "TAILSCALE_ALLOWED_TOOL_RISK"),
    )
    .map_err(|e| e.redacted_message())?;
    let config = Arc::new(config);
    let service = TailscaleService::with_backend(Arc::clone(&config), Arc::new(WorkerHttpBackend));
    Ok((config, service))
}

fn schema<T: JsonSchema>() -> Value {
    serde_json::to_value(schemars::schema_for!(T)).unwrap_or_else(|_| json!({ "type": "object" }))
}

fn empty_schema() -> Value {
    json!({
        "type": "object",
        "properties": {}
    })
}

fn tool_def(
    name: &str,
    description: &str,
    input_schema: Value,
    read_only: bool,
    destructive: bool,
) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": input_schema,
        "annotations": {
            "readOnlyHint": read_only,
            "destructiveHint": destructive,
            "idempotentHint": read_only,
            "openWorldHint": true
        }
    })
}

fn tools_list() -> Value {
    json!([
        tool_def(
            "list_devices",
            "List devices in the configured Tailscale tailnet.",
            schema::<ListDevicesParams>(),
            true,
            false
        ),
        tool_def(
            "device_action",
            "Authorize, deauthorize, delete, or expire a device key.",
            schema::<DeviceActionParams>(),
            false,
            true
        ),
        tool_def(
            "manage_routes",
            "Enable or disable advertised routes for a device.",
            schema::<ManageRoutesParams>(),
            false,
            true
        ),
        tool_def(
            "get_network_status",
            "Get current Tailscale network status.",
            schema::<NetworkStatusParams>(),
            true,
            false
        ),
        tool_def(
            "connect_network",
            "Connect this host to Tailscale with optional CLI flags (requires local CLI; unavailable in Workers).",
            schema::<ConnectNetworkParams>(),
            false,
            true
        ),
        tool_def(
            "disconnect_network",
            "Disconnect this host from Tailscale (requires local CLI; unavailable in Workers).",
            empty_schema(),
            false,
            true
        ),
        tool_def(
            "ping_peer",
            "Ping a Tailscale peer through the local Tailscale CLI (unavailable in Workers).",
            schema::<PingPeerParams>(),
            true,
            false
        ),
        tool_def(
            "get_version",
            "Get local Tailscale CLI version information.",
            empty_schema(),
            true,
            false
        ),
        tool_def(
            "manage_acl",
            "Read, validate, preview, or update the tailnet ACL policy.",
            schema::<ManageAclParams>(),
            false,
            false
        ),
        tool_def(
            "manage_dns",
            "Read or update Tailscale DNS settings (nameservers, MagicDNS, search paths, split DNS, and full DNS config).",
            schema::<ManageDnsParams>(),
            false,
            false
        ),
        tool_def(
            "manage_keys",
            "List, get, create, or delete Tailscale auth keys.",
            schema::<ManageKeysParams>(),
            false,
            true
        ),
        tool_def(
            "manage_policy_file",
            "Read or update the tailnet policy file.",
            schema::<ManagePolicyFileParams>(),
            false,
            false
        ),
        tool_def(
            "manage_network_lock",
            "Network lock status and mutation operations.",
            schema::<ManageNetworkLockParams>(),
            false,
            false
        ),
        tool_def(
            "get_tailnet_info",
            "Get detailed information about the configured tailnet.",
            schema::<GetTailnetInfoParams>(),
            true,
            false
        ),
        tool_def(
            "manage_file_sharing",
            "Read or update tailnet file sharing settings.",
            schema::<ManageFileSharingParams>(),
            false,
            false
        ),
        tool_def(
            "manage_exit_nodes",
            "List exit nodes, set local exit node, or advertise routes.",
            schema::<ManageExitNodesParams>(),
            false,
            false
        ),
        tool_def(
            "manage_webhooks",
            "List, get, create, update, test, rotate secret, or delete Tailscale webhooks.",
            schema::<ManageWebhooksParams>(),
            false,
            false
        ),
        tool_def(
            "manage_device_tags",
            "Read or update tags for a device.",
            schema::<ManageDeviceTagsParams>(),
            false,
            false
        ),
        tool_def(
            "get_version_info",
            "Compatibility alias for server version details.",
            empty_schema(),
            true,
            false
        ),
        tool_def(
            "get_device",
            "Get full details for a single Tailscale device by ID.",
            schema::<GetDeviceParams>(),
            true,
            false
        ),
        tool_def(
            "manage_device_config",
            "Rename a device, set its IPv4 address, toggle key expiry, or manage custom device posture attributes.",
            schema::<ManageDeviceConfigParams>(),
            false,
            false
        ),
        tool_def(
            "manage_users",
            "List, inspect, approve, suspend, restore, delete, or update roles for tailnet users.",
            schema::<ManageUsersParams>(),
            false,
            true
        ),
        tool_def(
            "manage_contacts",
            "Read or update tailnet contact email addresses (account, support, security).",
            schema::<ManageContactsParams>(),
            false,
            false
        ),
        tool_def(
            "manage_tailnet_settings",
            "Read or update full tailnet settings (device approval, key expiry, network flow logs, posture, etc.).",
            schema::<ManageTailnetSettingsParams>(),
            false,
            false
        ),
        tool_def(
            "manage_logging",
            "Query tailnet configuration audit logs, network flow logs, or logstream status/configuration.",
            schema::<ManageLoggingParams>(),
            false,
            false
        ),
        tool_def(
            "manage_posture",
            "List, create, update, or delete device posture provider integrations.",
            schema::<ManagePostureParams>(),
            false,
            false
        ),
        tool_def(
            "manage_invites",
            "List, create, or delete device sharing invites and user invites.",
            schema::<ManageInvitesParams>(),
            false,
            false
        ),
        tool_def(
            "manage_services",
            "List, inspect, create/update, delete, or approve devices for Tailscale Services (VIPServices).",
            schema::<ManageServicesParams>(),
            false,
            false
        )
    ])
}

async fn call_tool(
    config: &AppConfig,
    tailscale: &TailscaleService,
    name: &str,
    args: Value,
) -> std::result::Result<Value, AppError> {
    fn parse<T: serde::de::DeserializeOwned>(val: Value) -> std::result::Result<T, AppError> {
        serde_json::from_value(val).map_err(|e| AppError::Validation(e.to_string()))
    }
    fn require_str<'a>(
        val: Option<&'a str>,
        field: &str,
    ) -> std::result::Result<&'a str, AppError> {
        val.filter(|s| !s.is_empty())
            .ok_or_else(|| AppError::Validation(format!("{field} is required")))
    }

    match name {
        "list_devices" => {
            require_risk(config, ToolRisk::Read)?;
            let p: ListDevicesParams = parse(args)?;
            let devices = tailscale
                .list_devices(p.include_offline, p.include_routes)
                .await?;
            Ok(json!({ "devices": devices }))
        }
        "device_action" => {
            let p: DeviceActionParams = parse(args)?;
            let required = if p.action == "delete" || p.action == "deauthorize" {
                ToolRisk::Admin
            } else {
                ToolRisk::Write
            };
            require_risk(config, required)?;
            if p.device_id.is_empty() {
                return Err(AppError::Validation(
                    "deviceId must not be empty".to_string(),
                ));
            }
            let message = tailscale.device_action(&p.device_id, &p.action).await?;
            Ok(json!({ "message": message }))
        }
        "manage_routes" => {
            require_risk(config, ToolRisk::Write)?;
            let p: ManageRoutesParams = parse(args)?;
            if p.device_id.is_empty() {
                return Err(AppError::Validation(
                    "deviceId must not be empty".to_string(),
                ));
            }
            let enable = match p.action.as_str() {
                "enable" => true,
                "disable" => false,
                other => {
                    return Err(AppError::Validation(format!(
                        "Invalid action '{other}': expected enable or disable"
                    )));
                }
            };
            let message = tailscale
                .manage_routes(&p.device_id, &p.routes, enable)
                .await?;
            Ok(json!({ "message": message }))
        }
        "get_network_status" => {
            require_risk(config, ToolRisk::Read)?;
            let _p: NetworkStatusParams = parse(args)?;
            let status = tailscale.get_network_status().await?;
            Ok(json!({ "status": status }))
        }
        "connect_network" => {
            require_risk(config, ToolRisk::Admin)?;
            let _p: ConnectNetworkParams = parse(args)?;
            Err(AppError::Cli(
                "connect_network requires the local Tailscale CLI and is unavailable in Cloudflare Workers"
                    .to_string(),
            ))
        }
        "disconnect_network" => {
            require_risk(config, ToolRisk::Admin)?;
            Err(AppError::Cli(
                "disconnect_network requires the local Tailscale CLI and is unavailable in Cloudflare Workers"
                    .to_string(),
            ))
        }
        "ping_peer" => {
            require_risk(config, ToolRisk::Read)?;
            let _p: PingPeerParams = parse(args)?;
            Err(AppError::Cli(
                "ping_peer requires the local Tailscale CLI and is unavailable in Cloudflare Workers"
                    .to_string(),
            ))
        }
        "get_version" => {
            require_risk(config, ToolRisk::Read)?;
            let version = tailscale.get_version().await;
            Ok(json!({ "message": version }))
        }
        "manage_acl" => {
            let p: ManageAclParams = parse(args)?;
            let required = if matches!(p.operation.as_str(), "get" | "validate" | "preview") {
                ToolRisk::Read
            } else {
                ToolRisk::Write
            };
            require_risk(config, required)?;
            let acl_str = match p.acl_config {
                Some(Value::String(s)) => s,
                Some(v) => serde_json::to_string_pretty(&v).unwrap_or_else(|_| "{}".to_string()),
                None => "{}".to_string(),
            };
            let data = match p.operation.as_str() {
                "get" => tailscale.api.get_acl().await?,
                "update" => tailscale.api.update_acl(acl_str).await?,
                "validate" => tailscale.api.validate_acl(acl_str).await?,
                "preview" => {
                    let preview_type = p.preview_type.as_deref().unwrap_or("user");
                    let target = p
                        .preview_for
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            AppError::Validation("previewFor is required for preview".to_string())
                        })?;
                    tailscale
                        .api
                        .preview_acl(preview_type, target, &acl_str)
                        .await?
                }
                other => {
                    return Err(AppError::Validation(format!(
                        "Invalid ACL operation '{other}': expected get, update, validate, or preview"
                    )));
                }
            };
            Ok(json!({ "data": data }))
        }
        "manage_dns" => {
            let p: ManageDnsParams = parse(args)?;
            let required = if p.operation.starts_with("get_") {
                ToolRisk::Read
            } else {
                ToolRisk::Write
            };
            require_risk(config, required)?;
            let data = match p.operation.as_str() {
                "get_nameservers" => tailscale.api.get_dns_nameservers().await?,
                "set_nameservers" => {
                    let ns = p.nameservers.unwrap_or_default();
                    tailscale.api.set_dns_nameservers(&ns).await?
                }
                "get_preferences" => tailscale.api.get_dns_preferences().await?,
                "set_preferences" => {
                    tailscale
                        .api
                        .set_dns_preferences(p.magic_dns.unwrap_or(false))
                        .await?
                }
                "get_searchpaths" => tailscale.api.get_dns_search_paths().await?,
                "set_searchpaths" => {
                    let sp = p.search_paths.unwrap_or_default();
                    tailscale.api.set_dns_search_paths(&sp).await?
                }
                "get_split_dns" => tailscale.api.get_split_dns().await?,
                "set_split_dns" => {
                    tailscale
                        .api
                        .set_split_dns(p.split_dns.unwrap_or_else(|| json!({})))
                        .await?
                }
                "patch_split_dns" => {
                    tailscale
                        .api
                        .patch_split_dns(p.split_dns.unwrap_or_else(|| json!({})))
                        .await?
                }
                "get_configuration" => tailscale.api.get_dns_configuration().await?,
                "set_configuration" => {
                    tailscale
                        .api
                        .set_dns_configuration(p.config.unwrap_or_else(|| json!({})))
                        .await?
                }
                other => {
                    return Err(AppError::Validation(format!(
                        "Invalid DNS operation '{other}'"
                    )));
                }
            };
            let payload = if data.is_null() {
                json!({ "message": "DNS settings updated" })
            } else {
                data
            };
            Ok(json!({ "data": payload }))
        }
        "manage_keys" => {
            let p: ManageKeysParams = parse(args)?;
            let required = if matches!(p.operation.as_str(), "list" | "get") {
                ToolRisk::Read
            } else {
                ToolRisk::Admin
            };
            require_risk(config, required)?;
            let data = match p.operation.as_str() {
                "list" => tailscale.api.list_auth_keys().await?,
                "get" => {
                    let id = p
                        .key_id
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            AppError::Validation("keyId is required for get".to_string())
                        })?;
                    tailscale.api.get_auth_key(id).await?
                }
                "create" => {
                    tailscale
                        .api
                        .create_auth_key(p.key_config.unwrap_or_else(|| json!({})))
                        .await?
                }
                "delete" => {
                    let id = p
                        .key_id
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            AppError::Validation("keyId is required for delete".to_string())
                        })?;
                    tailscale.api.delete_auth_key(id).await?;
                    json!({ "message": format!("Auth key {id} deleted") })
                }
                other => {
                    return Err(AppError::Validation(format!(
                        "Invalid key operation '{other}': expected list, get, create, or delete"
                    )));
                }
            };
            Ok(json!({ "data": data }))
        }
        "manage_policy_file" => {
            let p: ManagePolicyFileParams = parse(args)?;
            let required = if p.operation == "get" {
                ToolRisk::Read
            } else {
                ToolRisk::Write
            };
            require_risk(config, required)?;
            let data = match p.operation.as_str() {
                "get" => tailscale.api.get_acl().await?,
                "update" => {
                    let policy =
                        p.policy
                            .as_deref()
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| {
                                AppError::Validation("policy is required for update".to_string())
                            })?;
                    tailscale.api.update_acl(policy.to_string()).await?
                }
                "test_access" => json!({ "message": "test_access is not implemented" }),
                other => {
                    return Err(AppError::Validation(format!(
                        "Invalid policy operation '{other}': expected get, update, or test_access"
                    )));
                }
            };
            let payload = if data.is_null() {
                json!({ "message": "Policy updated" })
            } else {
                data
            };
            Ok(json!({ "data": payload }))
        }
        "manage_network_lock" => {
            let p: ManageNetworkLockParams = parse(args)?;
            let required = if p.operation == "status" {
                ToolRisk::Read
            } else {
                ToolRisk::Admin
            };
            require_risk(config, required)?;
            Ok(json!({
                "message": format!(
                    "Network lock management requires endpoint-specific implementation (operation: {})",
                    p.operation
                )
            }))
        }
        "get_tailnet_info" => {
            require_risk(config, ToolRisk::Read)?;
            let _p: GetTailnetInfoParams = parse(args)?;
            let summary = tailscale.get_tailnet_summary().await;
            Ok(json!({ "tailnet": summary }))
        }
        "manage_file_sharing" => {
            let p: ManageFileSharingParams = parse(args)?;
            let required = if p.operation == "get_status" {
                ToolRisk::Read
            } else {
                ToolRisk::Write
            };
            require_risk(config, required)?;
            let data = match p.operation.as_str() {
                "get_status" => tailscale.api.get_tailnet_settings().await?,
                "enable" | "disable" => {
                    let enabled = p.operation == "enable";
                    let data = tailscale
                        .api
                        .set_tailnet_settings(json!({ "fileSharing": enabled }))
                        .await?;
                    if data.is_null() {
                        json!({
                            "message": format!(
                                "File sharing {}",
                                if enabled { "enabled" } else { "disabled" }
                            )
                        })
                    } else {
                        data
                    }
                }
                other => {
                    return Err(AppError::Validation(format!(
                        "Invalid file sharing operation '{other}': expected get_status, enable, or disable"
                    )));
                }
            };
            Ok(json!({ "data": data }))
        }
        "manage_exit_nodes" => {
            let p: ManageExitNodesParams = parse(args)?;
            let required = if p.operation == "list" {
                ToolRisk::Read
            } else {
                ToolRisk::Admin
            };
            require_risk(config, required)?;
            let data = match p.operation.as_str() {
                "list" => {
                    let devices = tailscale.list_devices(true, true).await?;
                    let exit_nodes: Vec<_> = devices
                        .into_iter()
                        .filter(|d| {
                            d.advertised_routes
                                .as_ref()
                                .map(|routes| {
                                    routes.iter().any(|r| r == "0.0.0.0/0" || r == "::/0")
                                })
                                .unwrap_or(false)
                        })
                        .collect();
                    json!(exit_nodes)
                }
                "set" | "clear" => {
                    return Err(AppError::Cli(
                        "Setting or clearing the local exit node requires the local Tailscale CLI and is unavailable in Cloudflare Workers"
                            .to_string(),
                    ));
                }
                "advertise" | "stop_advertising" => {
                    let device_id = p.device_id.unwrap_or_default();
                    if device_id.is_empty() {
                        return Err(AppError::Validation(
                            "deviceId is required for advertise/stop_advertising".to_string(),
                        ));
                    }
                    let routes = p
                        .routes
                        .unwrap_or_else(|| vec!["0.0.0.0/0".to_string(), "::/0".to_string()]);
                    let enable = p.operation == "advertise";
                    let msg = tailscale.manage_routes(&device_id, &routes, enable).await?;
                    json!({ "message": msg })
                }
                other => {
                    return Err(AppError::Validation(format!(
                        "Invalid exit node operation '{other}'"
                    )));
                }
            };
            Ok(json!({ "data": data }))
        }
        "manage_webhooks" => {
            let p: ManageWebhooksParams = parse(args)?;
            let required = if matches!(p.operation.as_str(), "list" | "get") {
                ToolRisk::Read
            } else {
                ToolRisk::Admin
            };
            require_risk(config, required)?;
            let data = match p.operation.as_str() {
                "list" => tailscale.api.list_webhooks().await?,
                "get" => {
                    tailscale
                        .api
                        .get_webhook(require_str(p.webhook_id.as_deref(), "webhookId")?)
                        .await?
                }
                "create" => {
                    tailscale
                        .api
                        .create_webhook(p.config.unwrap_or_else(|| json!({})))
                        .await?
                }
                "update" => {
                    tailscale
                        .api
                        .update_webhook(
                            require_str(p.webhook_id.as_deref(), "webhookId")?,
                            p.config.unwrap_or_else(|| json!({})),
                        )
                        .await?
                }
                "delete" => {
                    tailscale
                        .api
                        .delete_webhook(require_str(p.webhook_id.as_deref(), "webhookId")?)
                        .await?
                }
                "test" => {
                    tailscale
                        .api
                        .test_webhook(require_str(p.webhook_id.as_deref(), "webhookId")?)
                        .await?
                }
                "rotate_secret" => {
                    tailscale
                        .api
                        .rotate_webhook_secret(require_str(p.webhook_id.as_deref(), "webhookId")?)
                        .await?
                }
                other => {
                    return Err(AppError::Validation(format!(
                        "Invalid webhook operation '{other}': expected list, get, create, update, delete, test, or rotate_secret"
                    )));
                }
            };
            let payload = if data.is_null() {
                json!({ "message": "Webhook operation completed" })
            } else {
                data
            };
            Ok(json!({ "data": payload }))
        }
        "manage_device_tags" => {
            let p: ManageDeviceTagsParams = parse(args)?;
            let required = if p.operation == "get_tags" {
                ToolRisk::Read
            } else {
                ToolRisk::Write
            };
            require_risk(config, required)?;
            let device = tailscale.get_device(&p.device_id).await?;
            if p.operation == "get_tags" {
                return Ok(json!({ "data": { "tags": device.tags } }));
            }
            let input_tags = p.tags.unwrap_or_default();
            let next_tags: Vec<String> = match p.operation.as_str() {
                "set_tags" => input_tags,
                "add_tags" => {
                    let mut set: BTreeSet<String> = device.tags.into_iter().collect();
                    for t in input_tags {
                        set.insert(t);
                    }
                    set.into_iter().collect()
                }
                "remove_tags" => {
                    let remove: BTreeSet<String> = input_tags.into_iter().collect();
                    device
                        .tags
                        .into_iter()
                        .filter(|t| !remove.contains(t))
                        .collect()
                }
                other => {
                    return Err(AppError::Validation(format!(
                        "Invalid tag operation '{other}'"
                    )));
                }
            };
            tailscale
                .api
                .set_device_tags(&p.device_id, &next_tags)
                .await?;
            Ok(json!({ "data": { "tags": next_tags } }))
        }
        "get_version_info" => {
            require_risk(config, ToolRisk::Read)?;
            Ok(json!({ "message": format!("{SERVER_NAME} v{SERVER_VERSION}") }))
        }
        "get_device" => {
            require_risk(config, ToolRisk::Read)?;
            let p: GetDeviceParams = parse(args)?;
            if p.device_id.is_empty() {
                return Err(AppError::Validation(
                    "deviceId must not be empty".to_string(),
                ));
            }
            let data = tailscale.api.get_device(&p.device_id).await?;
            Ok(json!({ "data": data }))
        }
        "manage_device_config" => {
            let p: ManageDeviceConfigParams = parse(args)?;
            let required = if p.operation == "get_posture_attributes" {
                ToolRisk::Read
            } else {
                ToolRisk::Write
            };
            require_risk(config, required)?;
            if p.device_id.is_empty() {
                return Err(AppError::Validation(
                    "deviceId must not be empty".to_string(),
                ));
            }
            let data =
                match p.operation.as_str() {
                    "set_name" => {
                        let name =
                            p.name.as_deref().filter(|s| !s.is_empty()).ok_or_else(|| {
                                AppError::Validation("name is required".to_string())
                            })?;
                        tailscale.api.set_device_name(&p.device_id, name).await?
                    }
                    "set_ip" => {
                        let ip =
                            p.ipv4.as_deref().filter(|s| !s.is_empty()).ok_or_else(|| {
                                AppError::Validation("ipv4 is required".to_string())
                            })?;
                        tailscale.api.set_device_ip(&p.device_id, ip).await?
                    }
                    "set_key_expiry" => {
                        let disabled = p.key_expiry_disabled.ok_or_else(|| {
                            AppError::Validation("keyExpiryDisabled is required".to_string())
                        })?;
                        tailscale
                            .api
                            .set_device_key_expiry_disabled(&p.device_id, disabled)
                            .await?
                    }
                    "get_posture_attributes" => {
                        tailscale
                            .api
                            .get_device_posture_attributes(&p.device_id)
                            .await?
                    }
                    "set_posture_attribute" => {
                        let key = p
                            .attribute_key
                            .as_deref()
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| {
                                AppError::Validation(
                                    "attributeKey and attributeValue are required".to_string(),
                                )
                            })?;
                        let val = p.attribute_value.ok_or_else(|| {
                            AppError::Validation(
                                "attributeKey and attributeValue are required".to_string(),
                            )
                        })?;
                        tailscale
                            .api
                            .set_device_posture_attribute(&p.device_id, key, val)
                            .await?
                    }
                    "delete_posture_attribute" => {
                        let key = p
                            .attribute_key
                            .as_deref()
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| {
                                AppError::Validation("attributeKey is required".to_string())
                            })?;
                        tailscale
                            .api
                            .delete_device_posture_attribute(&p.device_id, key)
                            .await?
                    }
                    other => {
                        return Err(AppError::Validation(format!(
                            "Invalid device config operation '{other}'"
                        )));
                    }
                };
            let payload = if data.is_null() {
                json!({ "message": "Device configuration updated" })
            } else {
                data
            };
            Ok(json!({ "data": payload }))
        }
        "manage_users" => {
            let p: ManageUsersParams = parse(args)?;
            let required = if matches!(p.operation.as_str(), "list" | "get") {
                ToolRisk::Read
            } else {
                ToolRisk::Admin
            };
            require_risk(config, required)?;
            let data = match p.operation.as_str() {
                "list" => {
                    tailscale
                        .api
                        .list_users(p.user_type.as_deref(), p.role.as_deref())
                        .await?
                }
                "get" => {
                    tailscale
                        .api
                        .get_user(require_str(p.user_id.as_deref(), "userId")?)
                        .await?
                }
                "approve" => {
                    tailscale
                        .api
                        .approve_user(require_str(p.user_id.as_deref(), "userId")?)
                        .await?
                }
                "suspend" => {
                    tailscale
                        .api
                        .suspend_user(require_str(p.user_id.as_deref(), "userId")?)
                        .await?
                }
                "restore" => {
                    tailscale
                        .api
                        .restore_user(require_str(p.user_id.as_deref(), "userId")?)
                        .await?
                }
                "delete" => {
                    tailscale
                        .api
                        .delete_user(require_str(p.user_id.as_deref(), "userId")?)
                        .await?
                }
                "update_role" => {
                    let uid = require_str(p.user_id.as_deref(), "userId")?;
                    let role = p.role.as_deref().filter(|s| !s.is_empty()).ok_or_else(|| {
                        AppError::Validation("userId and role are required".to_string())
                    })?;
                    tailscale.api.update_user_role(uid, role).await?
                }
                other => {
                    return Err(AppError::Validation(format!(
                        "Invalid user operation '{other}': expected list, get, approve, suspend, restore, delete, or update_role"
                    )));
                }
            };
            let payload = if data.is_null() {
                json!({ "message": "User operation completed" })
            } else {
                data
            };
            Ok(json!({ "data": payload }))
        }
        "manage_contacts" => {
            let p: ManageContactsParams = parse(args)?;
            let required = if p.operation == "get" {
                ToolRisk::Read
            } else {
                ToolRisk::Write
            };
            require_risk(config, required)?;
            let data = match p.operation.as_str() {
                "get" => tailscale.api.get_contacts().await?,
                "update" => {
                    let ct = p
                        .contact_type
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            AppError::Validation("contactType and email are required".to_string())
                        })?;
                    let email = p
                        .email
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            AppError::Validation("contactType and email are required".to_string())
                        })?;
                    tailscale.api.update_contact(ct, email).await?
                }
                other => {
                    return Err(AppError::Validation(format!(
                        "Invalid contacts operation '{other}': expected get or update"
                    )));
                }
            };
            let payload = if data.is_null() {
                json!({ "message": "Contact updated" })
            } else {
                data
            };
            Ok(json!({ "data": payload }))
        }
        "manage_tailnet_settings" => {
            let p: ManageTailnetSettingsParams = parse(args)?;
            let required = if p.operation == "get" {
                ToolRisk::Read
            } else {
                ToolRisk::Admin
            };
            require_risk(config, required)?;
            let data = match p.operation.as_str() {
                "get" => tailscale.api.get_tailnet_settings().await?,
                "update" => {
                    tailscale
                        .api
                        .set_tailnet_settings(p.settings.unwrap_or_else(|| json!({})))
                        .await?
                }
                other => {
                    return Err(AppError::Validation(format!(
                        "Invalid tailnet settings operation '{other}': expected get or update"
                    )));
                }
            };
            let payload = if data.is_null() {
                json!({ "message": "Tailnet settings updated" })
            } else {
                data
            };
            Ok(json!({ "data": payload }))
        }
        "manage_logging" => {
            let p: ManageLoggingParams = parse(args)?;
            let required = if matches!(
                p.operation.as_str(),
                "audit_logs" | "network_logs" | "logstream_status"
            ) {
                ToolRisk::Read
            } else {
                ToolRisk::Admin
            };
            require_risk(config, required)?;
            let data = match p.operation.as_str() {
                "audit_logs" => {
                    let start = p
                        .start
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            AppError::Validation(
                                "start and end RFC3339 timestamps are required".to_string(),
                            )
                        })?;
                    let end = p.end.as_deref().filter(|s| !s.is_empty()).ok_or_else(|| {
                        AppError::Validation(
                            "start and end RFC3339 timestamps are required".to_string(),
                        )
                    })?;
                    tailscale
                        .api
                        .get_audit_logs(
                            start,
                            end,
                            p.actor.as_deref(),
                            p.target.as_deref(),
                            p.event.as_deref(),
                            p.action.as_deref(),
                        )
                        .await?
                }
                "network_logs" => {
                    let start = p
                        .start
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            AppError::Validation(
                                "start and end RFC3339 timestamps are required".to_string(),
                            )
                        })?;
                    let end = p.end.as_deref().filter(|s| !s.is_empty()).ok_or_else(|| {
                        AppError::Validation(
                            "start and end RFC3339 timestamps are required".to_string(),
                        )
                    })?;
                    tailscale.api.get_network_logs(start, end).await?
                }
                "logstream_status" => {
                    let lt = p.log_type.as_deref().unwrap_or("configuration");
                    tailscale.api.get_logstream_status(lt).await?
                }
                "logstream_config" => {
                    let lt = p.log_type.as_deref().unwrap_or("configuration");
                    tailscale.api.get_logstream_config(lt).await?
                }
                other => {
                    return Err(AppError::Validation(format!(
                        "Invalid logging operation '{other}': expected audit_logs, network_logs, logstream_status, or logstream_config"
                    )));
                }
            };
            Ok(json!({ "data": data }))
        }
        "manage_posture" => {
            let p: ManagePostureParams = parse(args)?;
            let required = if p.operation == "list" {
                ToolRisk::Read
            } else {
                ToolRisk::Admin
            };
            require_risk(config, required)?;
            let data = match p.operation.as_str() {
                "list" => tailscale.api.list_posture_integrations().await?,
                "create" => {
                    tailscale
                        .api
                        .create_posture_integration(p.config.unwrap_or_else(|| json!({})))
                        .await?
                }
                "update" => {
                    tailscale
                        .api
                        .update_posture_integration(
                            require_str(p.integration_id.as_deref(), "integrationId")?,
                            p.config.unwrap_or_else(|| json!({})),
                        )
                        .await?
                }
                "delete" => {
                    tailscale
                        .api
                        .delete_posture_integration(require_str(
                            p.integration_id.as_deref(),
                            "integrationId",
                        )?)
                        .await?
                }
                other => {
                    return Err(AppError::Validation(format!(
                        "Invalid posture operation '{other}': expected list, create, update, or delete"
                    )));
                }
            };
            let payload = if data.is_null() {
                json!({ "message": "Posture integration operation completed" })
            } else {
                data
            };
            Ok(json!({ "data": payload }))
        }
        "manage_invites" => {
            let p: ManageInvitesParams = parse(args)?;
            let required = if matches!(p.operation.as_str(), "list_device" | "list_user") {
                ToolRisk::Read
            } else {
                ToolRisk::Admin
            };
            require_risk(config, required)?;
            let data = match p.operation.as_str() {
                "list_device" => {
                    let id = p
                        .device_id
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| AppError::Validation("deviceId is required".to_string()))?;
                    tailscale.api.list_device_invites(id).await?
                }
                "create_device" => {
                    let id = p
                        .device_id
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| AppError::Validation("deviceId is required".to_string()))?;
                    tailscale
                        .api
                        .create_device_invite(id, p.config.unwrap_or_else(|| json!({})))
                        .await?
                }
                "delete_device" => {
                    let id = p
                        .invite_id
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| AppError::Validation("inviteId is required".to_string()))?;
                    tailscale.api.delete_device_invite(id).await?
                }
                "list_user" => tailscale.api.list_user_invites().await?,
                "create_user" => {
                    tailscale
                        .api
                        .create_user_invite(p.config.unwrap_or_else(|| json!({})))
                        .await?
                }
                "delete_user" => {
                    let id = p
                        .invite_id
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| AppError::Validation("inviteId is required".to_string()))?;
                    tailscale.api.delete_user_invite(id).await?
                }
                other => {
                    return Err(AppError::Validation(format!(
                        "Invalid invite operation '{other}'"
                    )));
                }
            };
            let payload = if data.is_null() {
                json!({ "message": "Invite operation completed" })
            } else {
                data
            };
            Ok(json!({ "data": payload }))
        }
        "manage_services" => {
            let p: ManageServicesParams = parse(args)?;
            let required = if matches!(p.operation.as_str(), "list" | "get" | "list_devices") {
                ToolRisk::Read
            } else {
                ToolRisk::Admin
            };
            require_risk(config, required)?;
            let data = match p.operation.as_str() {
                "list" => tailscale.api.list_services().await?,
                "get" => {
                    tailscale
                        .api
                        .get_service(require_str(p.service_name.as_deref(), "serviceName")?)
                        .await?
                }
                "set" => {
                    tailscale
                        .api
                        .set_service(
                            require_str(p.service_name.as_deref(), "serviceName")?,
                            p.config.unwrap_or_else(|| json!({})),
                        )
                        .await?
                }
                "delete" => {
                    tailscale
                        .api
                        .delete_service(require_str(p.service_name.as_deref(), "serviceName")?)
                        .await?
                }
                "list_devices" => {
                    tailscale
                        .api
                        .list_service_devices(require_str(
                            p.service_name.as_deref(),
                            "serviceName",
                        )?)
                        .await?
                }
                "approve_device" => {
                    let svc = require_str(p.service_name.as_deref(), "serviceName")?;
                    let dev = p
                        .device_id
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            AppError::Validation(
                                "serviceName and deviceId are required".to_string(),
                            )
                        })?;
                    tailscale
                        .api
                        .approve_service_device(svc, dev, p.approved.unwrap_or(true))
                        .await?
                }
                other => {
                    return Err(AppError::Validation(format!(
                        "Invalid service operation '{other}'"
                    )));
                }
            };
            let payload = if data.is_null() {
                json!({ "message": "Service operation completed" })
            } else {
                data
            };
            Ok(json!({ "data": payload }))
        }
        other => Err(AppError::Validation(format!("Unknown tool: {other}"))),
    }
}

async fn read_resource(
    config: &AppConfig,
    tailscale: &TailscaleService,
    uri: &str,
) -> std::result::Result<Value, (i32, String)> {
    require_risk(config, ToolRisk::Read).map_err(|e| (-32602, e.redacted_message()))?;
    if uri == "tailscale://tailnet/summary" {
        let summary = tailscale.get_tailnet_summary().await;
        let text = serde_json::to_string_pretty(&summary).map_err(|e| (-32603, e.to_string()))?;
        return Ok(json!({
            "contents": [{ "uri": uri, "mimeType": "application/json", "text": text }]
        }));
    }
    if uri == "tailscale://devices" {
        let devices = tailscale
            .list_devices(true, true)
            .await
            .map_err(|e| (-32603, e.redacted_message()))?;
        let text = serde_json::to_string_pretty(&devices).map_err(|e| (-32603, e.to_string()))?;
        return Ok(json!({
            "contents": [{ "uri": uri, "mimeType": "application/json", "text": text }]
        }));
    }
    if let Some(device_id) = uri.strip_prefix("tailscale://devices/") {
        if device_id.is_empty() {
            return Err((-32602, "deviceId must not be empty".to_string()));
        }
        let device = tailscale
            .get_device(device_id)
            .await
            .map_err(|e| (-32603, e.redacted_message()))?;
        let text = serde_json::to_string_pretty(&device).map_err(|e| (-32603, e.to_string()))?;
        return Ok(json!({
            "contents": [{ "uri": uri, "mimeType": "application/json", "text": text }]
        }));
    }
    if uri == "tailscale://acl/current" {
        let acl = tailscale
            .api
            .get_acl()
            .await
            .map_err(|e| (-32603, e.redacted_message()))?;
        let text = match acl {
            Value::String(s) => s,
            other => serde_json::to_string_pretty(&other).unwrap_or_default(),
        };
        return Ok(json!({
            "contents": [{ "uri": uri, "mimeType": "application/hujson", "text": text }]
        }));
    }
    Err((-32002, format!("Unknown resource URI: {uri}")))
}

fn cors(mut response: Response) -> Result<Response> {
    let headers = response.headers_mut();
    headers.set("Access-Control-Allow-Origin", "*")?;
    headers.set(
        "Access-Control-Allow-Headers",
        "Content-Type, Authorization, X-API-Key, Mcp-Session-Id",
    )?;
    headers.set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")?;
    headers.set("Access-Control-Expose-Headers", "Mcp-Session-Id")?;
    Ok(response)
}

fn json_response(value: &Value, status: u16) -> Result<Response> {
    cors(Response::from_json(value)?.with_status(status))
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (l, r) in left.iter().zip(right.iter()) {
        diff |= l ^ r;
    }
    diff == 0
}

fn authorized(req: &Request, env: &Env) -> bool {
    let expected = ["MCP_API_KEY", "MCP_HTTP_BEARER_TOKEN", "MCP_AUTH_TOKEN"]
        .into_iter()
        .find_map(|key| env_var(env, key));
    let Some(expected) = expected else {
        return true;
    };
    let bearer = req
        .headers()
        .get("Authorization")
        .ok()
        .flatten()
        .and_then(|value| value.strip_prefix("Bearer ").map(str::to_string));
    let api_key = req.headers().get("X-API-Key").ok().flatten();
    bearer.is_some_and(|v| constant_time_eq(v.as_bytes(), expected.as_bytes()))
        || api_key.is_some_and(|v| constant_time_eq(v.as_bytes(), expected.as_bytes()))
}

async fn handle_one(env: &Env, item: Value) -> Option<Value> {
    let id = item.get("id").cloned().unwrap_or(Value::Null);
    let method = item.get("method").and_then(Value::as_str).unwrap_or("");
    let params = item.get("params").cloned().unwrap_or_else(|| json!({}));

    if method.starts_with("notifications/") {
        return None;
    }

    let result = match method {
        "initialize" => {
            let protocol = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_PROTOCOL_VERSION);
            Ok(json!({
                "protocolVersion": protocol,
                "capabilities": {
                    "tools": { "listChanged": false },
                    "resources": { "subscribe": false, "listChanged": false },
                    "prompts": { "listChanged": false }
                },
                "serverInfo": {
                    "name": SERVER_NAME,
                    "version": SERVER_VERSION
                },
                "instructions": "Pure-Rust Tailscale MCP server providing tailnet device, route, DNS, ACL, key, webhook, exit node, and Tailscale API v2 management."
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tools_list() })),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match build_service(env) {
                Ok((config, service)) => match call_tool(&config, &service, name, args).await {
                    Ok(val) => {
                        let text =
                            serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".to_string());
                        Ok(json!({
                            "content": [{ "type": "text", "text": text }],
                            "structuredContent": val
                        }))
                    }
                    Err(e) => Ok(json!({
                        "content": [{ "type": "text", "text": e.redacted_message() }],
                        "isError": true
                    })),
                },
                Err(msg) => Ok(json!({
                    "content": [{ "type": "text", "text": msg }],
                    "isError": true
                })),
            }
        }
        "resources/list" => Ok(json!({
            "resources": [
                {
                    "uri": "tailscale://tailnet/summary",
                    "name": "Tailnet Summary",
                    "description": "Current tailnet health, DNS, and device summary.",
                    "mimeType": "application/json"
                },
                {
                    "uri": "tailscale://devices",
                    "name": "Devices",
                    "description": "All devices visible in the configured Tailscale tailnet.",
                    "mimeType": "application/json"
                },
                {
                    "uri": "tailscale://acl/current",
                    "name": "Current ACL",
                    "description": "Current tailnet ACL policy.",
                    "mimeType": "application/hujson"
                }
            ]
        })),
        "resources/templates/list" => Ok(json!({
            "resourceTemplates": [
                {
                    "uriTemplate": "tailscale://devices/{deviceId}",
                    "name": "Device by ID",
                    "description": "Single Tailscale device by ID.",
                    "mimeType": "application/json"
                }
            ]
        })),
        "resources/read" => {
            let uri = params.get("uri").and_then(Value::as_str).unwrap_or("");
            match build_service(env) {
                Ok((config, service)) => read_resource(&config, &service, uri).await,
                Err(msg) => Err((-32603, msg)),
            }
        }
        "prompts/list" => Ok(json!({
            "prompts": [
                {
                    "name": "diagnose_tailnet_connectivity",
                    "description": "Guide a safe read-only investigation of tailnet connectivity.",
                    "arguments": [
                        { "name": "sourceDevice", "description": "Optional source device name or ID", "required": false },
                        { "name": "targetDevice", "description": "Optional target device name or ID", "required": false }
                    ]
                },
                {
                    "name": "review_acl_change",
                    "description": "Review a proposed ACL or policy change for least privilege risks.",
                    "arguments": [
                        { "name": "proposedPolicy", "description": "Proposed ACL or policy content", "required": true },
                        { "name": "goal", "description": "Optional intended goal of the policy change", "required": false }
                    ]
                }
            ]
        })),
        "prompts/get" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").and_then(Value::as_object);
            let get_arg = |k: &str| {
                args.and_then(|m| m.get(k))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            };
            match name {
                "diagnose_tailnet_connectivity" => {
                    let src = get_arg("sourceDevice").unwrap_or_else(|| "unspecified".to_string());
                    let dst = get_arg("targetDevice").unwrap_or_else(|| "unspecified".to_string());
                    let msg = format!(
                        "Diagnose Tailscale connectivity using read-only tools only.\nSource device: {src}\nTarget device: {dst}\n\nCheck tailscale://tailnet/summary, list_devices, get_network_status, and DNS settings before proposing any mutations."
                    );
                    Ok(json!({
                        "description": "Guide a safe read-only investigation of tailnet connectivity.",
                        "messages": [{ "role": "user", "content": { "type": "text", "text": msg } }]
                    }))
                }
                "review_acl_change" => match get_arg("proposedPolicy") {
                    Some(proposal) => {
                        let goal = get_arg("goal").unwrap_or_else(|| "unspecified".to_string());
                        let msg = format!(
                            "Review this Tailscale ACL/policy change for correctness, least privilege, tests, SSH exposure, tag ownership, and device posture impact.\n\nGoal: {goal}\n\nProposed policy:\n```hujson\n{proposal}\n```"
                        );
                        Ok(json!({
                            "description": "Review a proposed ACL or policy change for least privilege risks.",
                            "messages": [{ "role": "user", "content": { "type": "text", "text": msg } }]
                        }))
                    }
                    None => Err((-32602, "proposedPolicy argument is required".to_string())),
                },
                other => Err((-32602, format!("Unknown prompt: {other}"))),
            }
        }
        other => Err((-32601, format!("Method not found: {other}"))),
    };

    Some(match result {
        Ok(res) => json!({ "jsonrpc": "2.0", "id": id, "result": res }),
        Err((code, message)) => {
            json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
        }
    })
}

async fn handle_mcp_payload(env: &Env, body: &str) -> Result<Response> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return json_response(
            &json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": "Empty request body" }
            }),
            400,
        );
    }

    let parsed: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(e) => {
            return json_response(
                &json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                }),
                400,
            );
        }
    };

    if let Some(batch) = parsed.as_array() {
        if batch.is_empty() {
            return json_response(
                &json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32600, "message": "Empty JSON-RPC batch" }
                }),
                400,
            );
        }
        let mut responses = Vec::with_capacity(batch.len());
        for item in batch {
            if let Some(resp) = handle_one(env, item.clone()).await {
                responses.push(resp);
            }
        }
        if responses.is_empty() {
            return cors(Response::empty()?.with_status(202));
        }
        return json_response(&Value::Array(responses), 200);
    }

    match handle_one(env, parsed).await {
        Some(resp) => json_response(&resp, 200),
        None => cors(Response::empty()?.with_status(202)),
    }
}

#[worker::event(fetch)]
async fn main(mut req: Request, env: Env, _ctx: Context) -> Result<Response> {
    let path = req.path();

    if req.method() == Method::Options {
        return cors(Response::empty()?.with_status(204));
    }

    if path == "/health" {
        return json_response(
            &json!({
                "status": "ok",
                "server": SERVER_NAME,
                "version": SERVER_VERSION,
                "transport": "streamable-http",
                "runtime": "cloudflare-workers"
            }),
            200,
        );
    }

    if path != "/mcp" && path != "/" {
        return cors(Response::error("Not Found", 404)?);
    }

    if !authorized(&req, &env) {
        return cors(Response::error("Unauthorized", 401)?);
    }

    if req.method() == Method::Delete {
        return cors(Response::empty()?.with_status(200));
    }

    if req.method() != Method::Post {
        return cors(Response::error(
            "Use POST /mcp with a JSON-RPC 2.0 body",
            405,
        )?);
    }

    let body = req.text().await?;
    handle_mcp_payload(&env, &body).await
}
