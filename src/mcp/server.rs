use std::collections::BTreeSet;
use std::sync::Arc;

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{
    CallToolResult, GetPromptRequestParams, GetPromptResponse, GetPromptResult, Implementation,
    ListPromptsResult, ListResourceTemplatesResult, ListResourcesResult, PaginatedRequestParams,
    Prompt, PromptArgument, PromptMessage, ReadResourceRequestParams, ReadResourceResponse,
    ReadResourceResult, Resource, ResourceContents, ResourceTemplate, Role, ServerCapabilities,
    ServerConfig,
};
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler, tool, tool_handler, tool_router};
use serde_json::{Value, json};

use crate::config::{AppConfig, ToolRisk};
use crate::error::{AppError, json_tool_result};
use crate::mcp::params::*;
use crate::security::scopes::require_risk;
use crate::tailscale::cli_client::ConnectOptions;
use crate::tailscale::service::TailscaleService;

#[derive(Clone)]
pub struct TailscaleMcpServer {
    config: Arc<AppConfig>,
    tailscale: TailscaleService,
    tool_router: ToolRouter<Self>,
}

impl TailscaleMcpServer {
    pub fn new(config: Arc<AppConfig>) -> Self {
        let tailscale = TailscaleService::new(Arc::clone(&config));
        Self {
            config,
            tailscale,
            tool_router: Self::tool_router(),
        }
    }

    pub fn list_tool_definitions(&self) -> Vec<rmcp::model::Tool> {
        self.tool_router.list_all()
    }

    fn require(&self, risk: ToolRisk) -> Result<(), AppError> {
        require_risk(&self.config, risk)
    }
}

#[tool_router]
impl TailscaleMcpServer {
    // 1. list_devices
    #[tool(
        name = "list_devices",
        description = "List devices in the configured Tailscale tailnet.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn list_devices(&self, Parameters(p): Parameters<ListDevicesParams>) -> CallToolResult {
        if let Err(e) = self.require(ToolRisk::Read) {
            return e.to_tool_result();
        }
        match self
            .tailscale
            .list_devices(p.include_offline, p.include_routes)
            .await
        {
            Ok(mut devices) => {
                if !p.include_routes {
                    for d in &mut devices {
                        d.advertised_routes = None;
                        d.enabled_routes = None;
                    }
                }
                json_tool_result(&json!({ "devices": devices }))
            }
            Err(e) => e.to_tool_result(),
        }
    }

    // 2. device_action
    #[tool(
        name = "device_action",
        description = "Authorize, deauthorize, delete, or expire a device key.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn device_action(&self, Parameters(p): Parameters<DeviceActionParams>) -> CallToolResult {
        let required = if p.action == "delete" || p.action == "deauthorize" {
            ToolRisk::Admin
        } else {
            ToolRisk::Write
        };
        if let Err(e) = self.require(required) {
            return e.to_tool_result();
        }
        if p.device_id.is_empty() {
            return AppError::Validation("deviceId must not be empty".to_string()).to_tool_result();
        }
        match self.tailscale.device_action(&p.device_id, &p.action).await {
            Ok(message) => json_tool_result(&json!({ "message": message })),
            Err(e) => e.to_tool_result(),
        }
    }

    // 3. manage_routes
    #[tool(
        name = "manage_routes",
        description = "Enable or disable advertised routes for a device.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn manage_routes(&self, Parameters(p): Parameters<ManageRoutesParams>) -> CallToolResult {
        if let Err(e) = self.require(ToolRisk::Write) {
            return e.to_tool_result();
        }
        if p.device_id.is_empty() {
            return AppError::Validation("deviceId must not be empty".to_string()).to_tool_result();
        }
        let enable = match p.action.as_str() {
            "enable" => true,
            "disable" => false,
            other => {
                return AppError::Validation(format!(
                    "Invalid action '{other}': expected enable or disable"
                ))
                .to_tool_result();
            }
        };
        match self
            .tailscale
            .manage_routes(&p.device_id, &p.routes, enable)
            .await
        {
            Ok(message) => json_tool_result(&json!({ "message": message })),
            Err(e) => e.to_tool_result(),
        }
    }

    // 4. get_network_status
    #[tool(
        name = "get_network_status",
        description = "Get current Tailscale network status.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_network_status(
        &self,
        Parameters(_p): Parameters<NetworkStatusParams>,
    ) -> CallToolResult {
        if let Err(e) = self.require(ToolRisk::Read) {
            return e.to_tool_result();
        }
        match self.tailscale.get_network_status().await {
            Ok(status) => json_tool_result(&json!({ "status": status })),
            Err(e) => e.to_tool_result(),
        }
    }

    // 5. connect_network
    #[tool(
        name = "connect_network",
        description = "Connect this host to Tailscale with optional CLI flags.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn connect_network(
        &self,
        Parameters(p): Parameters<ConnectNetworkParams>,
    ) -> CallToolResult {
        if let Err(e) = self.require(ToolRisk::Admin) {
            return e.to_tool_result();
        }
        let opts = ConnectOptions {
            accept_routes: p.accept_routes,
            accept_dns: p.accept_dns,
            hostname: p.hostname,
            advertise_routes: p.advertise_routes,
            auth_key: p.auth_key,
            login_server: p.login_server,
        };
        match self.tailscale.connect(&opts).await {
            Ok(message) => json_tool_result(&json!({ "message": message })),
            Err(e) => e.to_tool_result(),
        }
    }

    // 6. disconnect_network
    #[tool(
        name = "disconnect_network",
        description = "Disconnect this host from Tailscale.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn disconnect_network(&self) -> CallToolResult {
        if let Err(e) = self.require(ToolRisk::Admin) {
            return e.to_tool_result();
        }
        match self.tailscale.disconnect().await {
            Ok(message) => json_tool_result(&json!({ "message": message })),
            Err(e) => e.to_tool_result(),
        }
    }

    // 7. ping_peer
    #[tool(
        name = "ping_peer",
        description = "Ping a Tailscale peer through the local Tailscale CLI.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn ping_peer(&self, Parameters(p): Parameters<PingPeerParams>) -> CallToolResult {
        if let Err(e) = self.require(ToolRisk::Read) {
            return e.to_tool_result();
        }
        if p.count == 0 || p.count > 100 {
            return AppError::Validation("count must be between 1 and 100".to_string())
                .to_tool_result();
        }
        match self.tailscale.ping(&p.target, p.count).await {
            Ok(message) => json_tool_result(&json!({ "message": message })),
            Err(e) => e.to_tool_result(),
        }
    }

    // 8. get_version
    #[tool(
        name = "get_version",
        description = "Get local Tailscale CLI version information.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn get_version(&self) -> CallToolResult {
        if let Err(e) = self.require(ToolRisk::Read) {
            return e.to_tool_result();
        }
        let version = self.tailscale.get_version().await;
        let message = match version {
            Value::String(s) => s,
            other => serde_json::to_string(&other).unwrap_or_default(),
        };
        json_tool_result(&json!({ "message": message }))
    }

    // 9. manage_acl
    #[tool(
        name = "manage_acl",
        description = "Read, validate, preview, or update the tailnet ACL policy.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn manage_acl(&self, Parameters(p): Parameters<ManageAclParams>) -> CallToolResult {
        let required = if matches!(p.operation.as_str(), "get" | "validate" | "preview") {
            ToolRisk::Read
        } else {
            ToolRisk::Admin
        };
        if let Err(e) = self.require(required) {
            return e.to_tool_result();
        }
        let acl_str = |cfg: Option<Value>| -> String {
            match cfg {
                Some(Value::String(s)) => s,
                Some(v) => serde_json::to_string_pretty(&v).unwrap_or_else(|_| "{}".to_string()),
                None => "{}".to_string(),
            }
        };
        let result = match p.operation.as_str() {
            "get" => self.tailscale.api.get_acl().await,
            "update" => self.tailscale.api.update_acl(acl_str(p.acl_config)).await,
            "validate" => self.tailscale.api.validate_acl(acl_str(p.acl_config)).await,
            "preview" => {
                let preview_type = p.preview_type.as_deref().unwrap_or("user");
                match p.preview_for.as_deref() {
                    Some(target) if !target.is_empty() => {
                        self.tailscale
                            .api
                            .preview_acl(preview_type, target, &acl_str(p.acl_config))
                            .await
                    }
                    _ => Err(AppError::Validation(
                        "previewFor is required for preview".to_string(),
                    )),
                }
            }
            other => Err(AppError::Validation(format!(
                "Invalid ACL operation '{other}': expected get, update, validate, or preview"
            ))),
        };
        match result {
            Ok(data) => json_tool_result(&json!({ "data": data })),
            Err(e) => e.to_tool_result(),
        }
    }

    // 10. manage_dns
    #[tool(
        name = "manage_dns",
        description = "Read or update Tailscale DNS settings (nameservers, MagicDNS, search paths, split DNS, and full DNS config).",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn manage_dns(&self, Parameters(p): Parameters<ManageDnsParams>) -> CallToolResult {
        let is_read = p.operation.starts_with("get_");
        let required = if is_read {
            ToolRisk::Read
        } else {
            ToolRisk::Admin
        };
        if let Err(e) = self.require(required) {
            return e.to_tool_result();
        }
        let result = match p.operation.as_str() {
            "get_nameservers" => self.tailscale.api.get_dns_nameservers().await,
            "set_nameservers" => {
                let ns = p.nameservers.unwrap_or_default();
                self.tailscale.api.set_dns_nameservers(&ns).await
            }
            "get_preferences" => self.tailscale.api.get_dns_preferences().await,
            "set_preferences" => {
                self.tailscale
                    .api
                    .set_dns_preferences(p.magic_dns.unwrap_or(false))
                    .await
            }
            "get_searchpaths" => self.tailscale.api.get_dns_search_paths().await,
            "set_searchpaths" => {
                let sp = p.search_paths.unwrap_or_default();
                self.tailscale.api.set_dns_search_paths(&sp).await
            }
            "get_split_dns" => self.tailscale.api.get_split_dns().await,
            "set_split_dns" => {
                self.tailscale
                    .api
                    .set_split_dns(p.split_dns.unwrap_or_else(|| json!({})))
                    .await
            }
            "patch_split_dns" => {
                self.tailscale
                    .api
                    .patch_split_dns(p.split_dns.unwrap_or_else(|| json!({})))
                    .await
            }
            "get_configuration" => self.tailscale.api.get_dns_configuration().await,
            "set_configuration" => {
                self.tailscale
                    .api
                    .set_dns_configuration(p.config.unwrap_or_else(|| json!({})))
                    .await
            }
            other => Err(AppError::Validation(format!(
                "Invalid DNS operation '{other}'"
            ))),
        };
        match result {
            Ok(data) => {
                let payload = if data.is_null() {
                    json!({ "message": "DNS settings updated" })
                } else {
                    data
                };
                json_tool_result(&json!({ "data": payload }))
            }
            Err(e) => e.to_tool_result(),
        }
    }

    // 11. manage_keys
    #[tool(
        name = "manage_keys",
        description = "List, get, create, or delete Tailscale auth keys.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn manage_keys(&self, Parameters(p): Parameters<ManageKeysParams>) -> CallToolResult {
        let required = if matches!(p.operation.as_str(), "list" | "get") {
            ToolRisk::Read
        } else {
            ToolRisk::Admin
        };
        if let Err(e) = self.require(required) {
            return e.to_tool_result();
        }
        let result = match p.operation.as_str() {
            "list" => self.tailscale.api.list_auth_keys().await,
            "get" => match p.key_id {
                Some(ref id) if !id.is_empty() => self.tailscale.api.get_auth_key(id).await,
                _ => Err(AppError::Validation(
                    "keyId is required for get".to_string(),
                )),
            },
            "create" => {
                self.tailscale
                    .api
                    .create_auth_key(p.key_config.unwrap_or_else(|| json!({})))
                    .await
            }
            "delete" => match p.key_id {
                Some(ref id) if !id.is_empty() => {
                    match self.tailscale.api.delete_auth_key(id).await {
                        Ok(_) => Ok(json!({ "message": format!("Auth key {id} deleted") })),
                        Err(e) => Err(e),
                    }
                }
                _ => Err(AppError::Validation(
                    "keyId is required for delete".to_string(),
                )),
            },
            other => Err(AppError::Validation(format!(
                "Invalid key operation '{other}': expected list, get, create, or delete"
            ))),
        };
        match result {
            Ok(data) => json_tool_result(&json!({ "data": data })),
            Err(e) => e.to_tool_result(),
        }
    }

    // 12. manage_policy_file
    #[tool(
        name = "manage_policy_file",
        description = "Read or update the tailnet policy file.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn manage_policy_file(
        &self,
        Parameters(p): Parameters<ManagePolicyFileParams>,
    ) -> CallToolResult {
        let required = if p.operation == "get" {
            ToolRisk::Read
        } else {
            ToolRisk::Admin
        };
        if let Err(e) = self.require(required) {
            return e.to_tool_result();
        }
        let result = match p.operation.as_str() {
            "get" => self.tailscale.api.get_acl().await,
            "update" => match p.policy {
                Some(policy) if !policy.is_empty() => self.tailscale.api.update_acl(policy).await,
                _ => Err(AppError::Validation(
                    "policy is required for update".to_string(),
                )),
            },
            "test_access" => Err(AppError::Validation(
                "test_access is not implemented".to_string(),
            )),
            other => Err(AppError::Validation(format!(
                "Invalid policy operation '{other}': expected get, update, or test_access"
            ))),
        };
        match result {
            Ok(data) => {
                let payload = if data.is_null() {
                    json!({ "message": "Policy updated" })
                } else {
                    data
                };
                json_tool_result(&json!({ "data": payload }))
            }
            Err(e) => e.to_tool_result(),
        }
    }

    // 13. manage_network_lock
    #[tool(
        name = "manage_network_lock",
        description = "Network lock status and mutation operations.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn manage_network_lock(
        &self,
        Parameters(p): Parameters<ManageNetworkLockParams>,
    ) -> CallToolResult {
        let required = if p.operation == "status" {
            ToolRisk::Read
        } else {
            ToolRisk::Admin
        };
        if let Err(e) = self.require(required) {
            return e.to_tool_result();
        }
        let message = format!(
            "Network lock management requires endpoint-specific implementation (operation: {})",
            p.operation
        );
        json_tool_result(&json!({ "message": message }))
    }

    // 14. get_tailnet_info
    #[tool(
        name = "get_tailnet_info",
        description = "Get detailed information about the configured tailnet.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_tailnet_info(
        &self,
        Parameters(_p): Parameters<GetTailnetInfoParams>,
    ) -> CallToolResult {
        if let Err(e) = self.require(ToolRisk::Read) {
            return e.to_tool_result();
        }
        let tailnet = self.tailscale.get_tailnet_summary().await;
        json_tool_result(&json!({ "tailnet": tailnet }))
    }

    // 15. manage_file_sharing
    #[tool(
        name = "manage_file_sharing",
        description = "Read or update tailnet file sharing settings.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn manage_file_sharing(
        &self,
        Parameters(p): Parameters<ManageFileSharingParams>,
    ) -> CallToolResult {
        let required = if p.operation == "get_status" {
            ToolRisk::Read
        } else {
            ToolRisk::Write
        };
        if let Err(e) = self.require(required) {
            return e.to_tool_result();
        }
        let result = match p.operation.as_str() {
            "get_status" => self.tailscale.api.get_tailnet_settings().await,
            "enable" | "disable" => {
                let enabled = p.operation == "enable";
                self.tailscale
                    .api
                    .set_tailnet_settings(json!({ "fileSharing": enabled }))
                    .await
                    .map(|data| {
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
                    })
            }
            other => Err(AppError::Validation(format!(
                "Invalid file sharing operation '{other}': expected get_status, enable, or disable"
            ))),
        };
        match result {
            Ok(data) => json_tool_result(&json!({ "data": data })),
            Err(e) => e.to_tool_result(),
        }
    }

    // 16. manage_exit_nodes
    #[tool(
        name = "manage_exit_nodes",
        description = "List exit nodes, set local exit node, or advertise routes.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn manage_exit_nodes(
        &self,
        Parameters(p): Parameters<ManageExitNodesParams>,
    ) -> CallToolResult {
        let required = if p.operation == "list" {
            ToolRisk::Read
        } else {
            ToolRisk::Admin
        };
        if let Err(e) = self.require(required) {
            return e.to_tool_result();
        }
        let result: Result<Value, AppError> = match p.operation.as_str() {
            "list" => match self.tailscale.list_devices(true, true).await {
                Ok(devices) => {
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
                    Ok(json!(exit_nodes))
                }
                Err(e) => Err(e),
            },
            "set" => self
                .tailscale
                .cli
                .set_exit_node(p.device_id.as_deref())
                .await
                .map(|msg| {
                    json!({ "message": if msg.is_empty() { "Operation completed".to_string() } else { msg } })
                }),
            "clear" => self
                .tailscale
                .cli
                .set_exit_node(None)
                .await
                .map(|msg| {
                    json!({ "message": if msg.is_empty() { "Operation completed".to_string() } else { msg } })
                }),
            "advertise" | "stop_advertising" => {
                let device_id = p.device_id.unwrap_or_default();
                if device_id.is_empty() {
                    Err(AppError::Validation(
                        "deviceId is required for advertise/stop_advertising".to_string(),
                    ))
                } else {
                    let routes = p
                        .routes
                        .unwrap_or_else(|| vec!["0.0.0.0/0".to_string(), "::/0".to_string()]);
                    let enable = p.operation == "advertise";
                    self.tailscale
                        .manage_routes(&device_id, &routes, enable)
                        .await
                        .map(|msg| json!({ "message": msg }))
                }
            }
            other => Err(AppError::Validation(format!(
                "Invalid exit node operation '{other}'"
            ))),
        };
        match result {
            Ok(data) => json_tool_result(&json!({ "data": data })),
            Err(e) => e.to_tool_result(),
        }
    }

    // 17. manage_webhooks
    #[tool(
        name = "manage_webhooks",
        description = "List, get, create, update, test, rotate secret, or delete Tailscale webhooks.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn manage_webhooks(
        &self,
        Parameters(p): Parameters<ManageWebhooksParams>,
    ) -> CallToolResult {
        let required = if matches!(p.operation.as_str(), "list" | "get") {
            ToolRisk::Read
        } else {
            ToolRisk::Admin
        };
        if let Err(e) = self.require(required) {
            return e.to_tool_result();
        }
        let result = match p.operation.as_str() {
            "list" => self.tailscale.api.list_webhooks().await,
            "get" => match p.webhook_id {
                Some(ref id) if !id.is_empty() => self.tailscale.api.get_webhook(id).await,
                _ => Err(AppError::Validation("webhookId is required".to_string())),
            },
            "create" => {
                self.tailscale
                    .api
                    .create_webhook(p.config.unwrap_or_else(|| json!({})))
                    .await
            }
            "update" => match p.webhook_id {
                Some(ref id) if !id.is_empty() => {
                    self.tailscale
                        .api
                        .update_webhook(id, p.config.unwrap_or_else(|| json!({})))
                        .await
                }
                _ => Err(AppError::Validation("webhookId is required".to_string())),
            },
            "delete" => match p.webhook_id {
                Some(ref id) if !id.is_empty() => self.tailscale.api.delete_webhook(id).await,
                _ => Err(AppError::Validation("webhookId is required".to_string())),
            },
            "test" => match p.webhook_id {
                Some(ref id) if !id.is_empty() => self.tailscale.api.test_webhook(id).await,
                _ => Err(AppError::Validation("webhookId is required".to_string())),
            },
            "rotate_secret" => match p.webhook_id {
                Some(ref id) if !id.is_empty() => {
                    self.tailscale.api.rotate_webhook_secret(id).await
                }
                _ => Err(AppError::Validation("webhookId is required".to_string())),
            },
            other => Err(AppError::Validation(format!(
                "Invalid webhook operation '{other}': expected list, get, create, update, delete, test, or rotate_secret"
            ))),
        };
        match result {
            Ok(data) => {
                let payload = if data.is_null() {
                    json!({ "message": "Webhook operation completed" })
                } else {
                    data
                };
                json_tool_result(&json!({ "data": payload }))
            }
            Err(e) => e.to_tool_result(),
        }
    }

    // 18. manage_device_tags
    #[tool(
        name = "manage_device_tags",
        description = "Read or update tags for a device.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn manage_device_tags(
        &self,
        Parameters(p): Parameters<ManageDeviceTagsParams>,
    ) -> CallToolResult {
        let required = if p.operation == "get_tags" {
            ToolRisk::Read
        } else {
            ToolRisk::Write
        };
        if let Err(e) = self.require(required) {
            return e.to_tool_result();
        }
        let device = match self.tailscale.get_device(&p.device_id).await {
            Ok(d) => d,
            Err(e) => return e.to_tool_result(),
        };

        if p.operation == "get_tags" {
            return json_tool_result(&json!({ "data": { "tags": device.tags } }));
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
                return AppError::Validation(format!("Invalid tag operation '{other}'"))
                    .to_tool_result();
            }
        };

        match self
            .tailscale
            .api
            .set_device_tags(&p.device_id, &next_tags)
            .await
        {
            Ok(_) => json_tool_result(&json!({ "data": { "tags": next_tags } })),
            Err(e) => e.to_tool_result(),
        }
    }

    // 19. get_version_info (compatibility alias)
    #[tool(
        name = "get_version_info",
        description = "Compatibility alias for server version details.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn get_version_info(&self) -> CallToolResult {
        if let Err(e) = self.require(ToolRisk::Read) {
            return e.to_tool_result();
        }
        let message = format!("tailscale-mcp-rust {}", env!("CARGO_PKG_VERSION"));
        json_tool_result(&json!({ "message": message }))
    }

    // 20. get_device
    #[tool(
        name = "get_device",
        description = "Get full details for a specific Tailscale device by ID.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_device(&self, Parameters(p): Parameters<GetDeviceParams>) -> CallToolResult {
        if let Err(e) = self.require(ToolRisk::Read) {
            return e.to_tool_result();
        }
        if p.device_id.is_empty() {
            return AppError::Validation("deviceId must not be empty".to_string()).to_tool_result();
        }
        match self.tailscale.api.get_device(&p.device_id).await {
            Ok(data) => json_tool_result(&json!({ "data": data })),
            Err(e) => e.to_tool_result(),
        }
    }

    // 21. manage_device_config
    #[tool(
        name = "manage_device_config",
        description = "Rename a device, set its IPv4 address, toggle key expiry, or manage custom device posture attributes.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn manage_device_config(
        &self,
        Parameters(p): Parameters<ManageDeviceConfigParams>,
    ) -> CallToolResult {
        let required = if p.operation == "get_posture_attributes" {
            ToolRisk::Read
        } else {
            ToolRisk::Write
        };
        if let Err(e) = self.require(required) {
            return e.to_tool_result();
        }
        if p.device_id.is_empty() {
            return AppError::Validation("deviceId must not be empty".to_string()).to_tool_result();
        }
        let result = match p.operation.as_str() {
            "set_name" => match p.name.as_deref() {
                Some(name) if !name.is_empty() => {
                    self.tailscale.api.set_device_name(&p.device_id, name).await
                }
                _ => Err(AppError::Validation("name is required".to_string())),
            },
            "set_ip" => match p.ipv4.as_deref() {
                Some(ip) if !ip.is_empty() => {
                    self.tailscale.api.set_device_ip(&p.device_id, ip).await
                }
                _ => Err(AppError::Validation("ipv4 is required".to_string())),
            },
            "set_key_expiry" => match p.key_expiry_disabled {
                Some(disabled) => {
                    self.tailscale
                        .api
                        .set_device_key_expiry_disabled(&p.device_id, disabled)
                        .await
                }
                None => Err(AppError::Validation(
                    "keyExpiryDisabled is required".to_string(),
                )),
            },
            "get_posture_attributes" => {
                self.tailscale
                    .api
                    .get_device_posture_attributes(&p.device_id)
                    .await
            }
            "set_posture_attribute" => match (p.attribute_key.as_deref(), p.attribute_value) {
                (Some(key), Some(val)) if !key.is_empty() => {
                    self.tailscale
                        .api
                        .set_device_posture_attribute(&p.device_id, key, val)
                        .await
                }
                _ => Err(AppError::Validation(
                    "attributeKey and attributeValue are required".to_string(),
                )),
            },
            "delete_posture_attribute" => match p.attribute_key.as_deref() {
                Some(key) if !key.is_empty() => {
                    self.tailscale
                        .api
                        .delete_device_posture_attribute(&p.device_id, key)
                        .await
                }
                _ => Err(AppError::Validation("attributeKey is required".to_string())),
            },
            other => Err(AppError::Validation(format!(
                "Invalid device config operation '{other}'"
            ))),
        };
        match result {
            Ok(data) => {
                let payload = if data.is_null() {
                    json!({ "message": "Device configuration updated" })
                } else {
                    data
                };
                json_tool_result(&json!({ "data": payload }))
            }
            Err(e) => e.to_tool_result(),
        }
    }

    // 22. manage_users
    #[tool(
        name = "manage_users",
        description = "List, inspect, approve, suspend, restore, delete, or update roles for tailnet users.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn manage_users(&self, Parameters(p): Parameters<ManageUsersParams>) -> CallToolResult {
        let required = if matches!(p.operation.as_str(), "list" | "get") {
            ToolRisk::Read
        } else {
            ToolRisk::Admin
        };
        if let Err(e) = self.require(required) {
            return e.to_tool_result();
        }
        let result = match p.operation.as_str() {
            "list" => {
                self.tailscale
                    .api
                    .list_users(p.user_type.as_deref(), p.role.as_deref())
                    .await
            }
            "get" => match p.user_id.as_deref() {
                Some(id) if !id.is_empty() => self.tailscale.api.get_user(id).await,
                _ => Err(AppError::Validation("userId is required".to_string())),
            },
            "approve" => match p.user_id.as_deref() {
                Some(id) if !id.is_empty() => self.tailscale.api.approve_user(id).await,
                _ => Err(AppError::Validation("userId is required".to_string())),
            },
            "suspend" => match p.user_id.as_deref() {
                Some(id) if !id.is_empty() => self.tailscale.api.suspend_user(id).await,
                _ => Err(AppError::Validation("userId is required".to_string())),
            },
            "restore" => match p.user_id.as_deref() {
                Some(id) if !id.is_empty() => self.tailscale.api.restore_user(id).await,
                _ => Err(AppError::Validation("userId is required".to_string())),
            },
            "delete" => match p.user_id.as_deref() {
                Some(id) if !id.is_empty() => self.tailscale.api.delete_user(id).await,
                _ => Err(AppError::Validation("userId is required".to_string())),
            },
            "update_role" => match (p.user_id.as_deref(), p.role.as_deref()) {
                (Some(id), Some(role)) if !id.is_empty() && !role.is_empty() => {
                    self.tailscale.api.update_user_role(id, role).await
                }
                _ => Err(AppError::Validation(
                    "userId and role are required".to_string(),
                )),
            },
            other => Err(AppError::Validation(format!(
                "Invalid user operation '{other}': expected list, get, approve, suspend, restore, delete, or update_role"
            ))),
        };
        match result {
            Ok(data) => {
                let payload = if data.is_null() {
                    json!({ "message": "User operation completed" })
                } else {
                    data
                };
                json_tool_result(&json!({ "data": payload }))
            }
            Err(e) => e.to_tool_result(),
        }
    }

    // 23. manage_contacts
    #[tool(
        name = "manage_contacts",
        description = "Read or update tailnet contact email addresses (account, support, security).",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn manage_contacts(
        &self,
        Parameters(p): Parameters<ManageContactsParams>,
    ) -> CallToolResult {
        let required = if p.operation == "get" {
            ToolRisk::Read
        } else {
            ToolRisk::Write
        };
        if let Err(e) = self.require(required) {
            return e.to_tool_result();
        }
        let result = match p.operation.as_str() {
            "get" => self.tailscale.api.get_contacts().await,
            "update" => match (p.contact_type.as_deref(), p.email.as_deref()) {
                (Some(ct), Some(email)) if !ct.is_empty() && !email.is_empty() => {
                    self.tailscale.api.update_contact(ct, email).await
                }
                _ => Err(AppError::Validation(
                    "contactType and email are required".to_string(),
                )),
            },
            other => Err(AppError::Validation(format!(
                "Invalid contacts operation '{other}': expected get or update"
            ))),
        };
        match result {
            Ok(data) => {
                let payload = if data.is_null() {
                    json!({ "message": "Contact updated" })
                } else {
                    data
                };
                json_tool_result(&json!({ "data": payload }))
            }
            Err(e) => e.to_tool_result(),
        }
    }

    // 24. manage_tailnet_settings
    #[tool(
        name = "manage_tailnet_settings",
        description = "Read or update full tailnet settings (device approval, key expiry, network flow logs, posture, etc.).",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn manage_tailnet_settings(
        &self,
        Parameters(p): Parameters<ManageTailnetSettingsParams>,
    ) -> CallToolResult {
        let required = if p.operation == "get" {
            ToolRisk::Read
        } else {
            ToolRisk::Admin
        };
        if let Err(e) = self.require(required) {
            return e.to_tool_result();
        }
        let result = match p.operation.as_str() {
            "get" => self.tailscale.api.get_tailnet_settings().await,
            "update" => {
                self.tailscale
                    .api
                    .set_tailnet_settings(p.settings.unwrap_or_else(|| json!({})))
                    .await
            }
            other => Err(AppError::Validation(format!(
                "Invalid tailnet settings operation '{other}': expected get or update"
            ))),
        };
        match result {
            Ok(data) => {
                let payload = if data.is_null() {
                    json!({ "message": "Tailnet settings updated" })
                } else {
                    data
                };
                json_tool_result(&json!({ "data": payload }))
            }
            Err(e) => e.to_tool_result(),
        }
    }

    // 25. manage_logging
    #[tool(
        name = "manage_logging",
        description = "Query tailnet configuration audit logs, network flow logs, or logstream status/configuration.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn manage_logging(
        &self,
        Parameters(p): Parameters<ManageLoggingParams>,
    ) -> CallToolResult {
        if let Err(e) = self.require(ToolRisk::Read) {
            return e.to_tool_result();
        }
        let result = match p.operation.as_str() {
            "audit_logs" => match (p.start.as_deref(), p.end.as_deref()) {
                (Some(start), Some(end)) if !start.is_empty() && !end.is_empty() => {
                    self.tailscale
                        .api
                        .get_audit_logs(
                            start,
                            end,
                            p.actor.as_deref(),
                            p.target.as_deref(),
                            p.event.as_deref(),
                            p.action.as_deref(),
                        )
                        .await
                }
                _ => Err(AppError::Validation(
                    "start and end RFC3339 timestamps are required".to_string(),
                )),
            },
            "network_logs" => match (p.start.as_deref(), p.end.as_deref()) {
                (Some(start), Some(end)) if !start.is_empty() && !end.is_empty() => {
                    self.tailscale.api.get_network_logs(start, end).await
                }
                _ => Err(AppError::Validation(
                    "start and end RFC3339 timestamps are required".to_string(),
                )),
            },
            "logstream_status" => {
                let lt = p.log_type.as_deref().unwrap_or("configuration");
                self.tailscale.api.get_logstream_status(lt).await
            }
            "logstream_config" => {
                let lt = p.log_type.as_deref().unwrap_or("configuration");
                self.tailscale.api.get_logstream_config(lt).await
            }
            other => Err(AppError::Validation(format!(
                "Invalid logging operation '{other}': expected audit_logs, network_logs, logstream_status, or logstream_config"
            ))),
        };
        match result {
            Ok(data) => json_tool_result(&json!({ "data": data })),
            Err(e) => e.to_tool_result(),
        }
    }

    // 26. manage_posture
    #[tool(
        name = "manage_posture",
        description = "List, create, update, or delete device posture provider integrations.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn manage_posture(
        &self,
        Parameters(p): Parameters<ManagePostureParams>,
    ) -> CallToolResult {
        let required = if p.operation == "list" {
            ToolRisk::Read
        } else {
            ToolRisk::Admin
        };
        if let Err(e) = self.require(required) {
            return e.to_tool_result();
        }
        let result = match p.operation.as_str() {
            "list" => self.tailscale.api.list_posture_integrations().await,
            "create" => {
                self.tailscale
                    .api
                    .create_posture_integration(p.config.unwrap_or_else(|| json!({})))
                    .await
            }
            "update" => match p.integration_id.as_deref() {
                Some(id) if !id.is_empty() => {
                    self.tailscale
                        .api
                        .update_posture_integration(id, p.config.unwrap_or_else(|| json!({})))
                        .await
                }
                _ => Err(AppError::Validation(
                    "integrationId is required".to_string(),
                )),
            },
            "delete" => match p.integration_id.as_deref() {
                Some(id) if !id.is_empty() => {
                    self.tailscale.api.delete_posture_integration(id).await
                }
                _ => Err(AppError::Validation(
                    "integrationId is required".to_string(),
                )),
            },
            other => Err(AppError::Validation(format!(
                "Invalid posture operation '{other}': expected list, create, update, or delete"
            ))),
        };
        match result {
            Ok(data) => {
                let payload = if data.is_null() {
                    json!({ "message": "Posture integration operation completed" })
                } else {
                    data
                };
                json_tool_result(&json!({ "data": payload }))
            }
            Err(e) => e.to_tool_result(),
        }
    }

    // 27. manage_invites
    #[tool(
        name = "manage_invites",
        description = "List, create, or delete device sharing invites and user invites.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn manage_invites(
        &self,
        Parameters(p): Parameters<ManageInvitesParams>,
    ) -> CallToolResult {
        let required = if matches!(p.operation.as_str(), "list_device" | "list_user") {
            ToolRisk::Read
        } else {
            ToolRisk::Admin
        };
        if let Err(e) = self.require(required) {
            return e.to_tool_result();
        }
        let result = match p.operation.as_str() {
            "list_device" => match p.device_id.as_deref() {
                Some(id) if !id.is_empty() => self.tailscale.api.list_device_invites(id).await,
                _ => Err(AppError::Validation("deviceId is required".to_string())),
            },
            "create_device" => match p.device_id.as_deref() {
                Some(id) if !id.is_empty() => {
                    self.tailscale
                        .api
                        .create_device_invite(id, p.config.unwrap_or_else(|| json!({})))
                        .await
                }
                _ => Err(AppError::Validation("deviceId is required".to_string())),
            },
            "delete_device" => match p.invite_id.as_deref() {
                Some(id) if !id.is_empty() => self.tailscale.api.delete_device_invite(id).await,
                _ => Err(AppError::Validation("inviteId is required".to_string())),
            },
            "list_user" => self.tailscale.api.list_user_invites().await,
            "create_user" => {
                self.tailscale
                    .api
                    .create_user_invite(p.config.unwrap_or_else(|| json!({})))
                    .await
            }
            "delete_user" => match p.invite_id.as_deref() {
                Some(id) if !id.is_empty() => self.tailscale.api.delete_user_invite(id).await,
                _ => Err(AppError::Validation("inviteId is required".to_string())),
            },
            other => Err(AppError::Validation(format!(
                "Invalid invite operation '{other}'"
            ))),
        };
        match result {
            Ok(data) => {
                let payload = if data.is_null() {
                    json!({ "message": "Invite operation completed" })
                } else {
                    data
                };
                json_tool_result(&json!({ "data": payload }))
            }
            Err(e) => e.to_tool_result(),
        }
    }

    // 28. manage_services
    #[tool(
        name = "manage_services",
        description = "List, inspect, create/update, delete, or approve devices for Tailscale Services (VIPServices).",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn manage_services(
        &self,
        Parameters(p): Parameters<ManageServicesParams>,
    ) -> CallToolResult {
        let required = if matches!(p.operation.as_str(), "list" | "get" | "list_devices") {
            ToolRisk::Read
        } else {
            ToolRisk::Admin
        };
        if let Err(e) = self.require(required) {
            return e.to_tool_result();
        }
        let result = match p.operation.as_str() {
            "list" => self.tailscale.api.list_services().await,
            "get" => match p.service_name.as_deref() {
                Some(name) if !name.is_empty() => self.tailscale.api.get_service(name).await,
                _ => Err(AppError::Validation("serviceName is required".to_string())),
            },
            "set" => match p.service_name.as_deref() {
                Some(name) if !name.is_empty() => {
                    self.tailscale
                        .api
                        .set_service(name, p.config.unwrap_or_else(|| json!({})))
                        .await
                }
                _ => Err(AppError::Validation("serviceName is required".to_string())),
            },
            "delete" => match p.service_name.as_deref() {
                Some(name) if !name.is_empty() => self.tailscale.api.delete_service(name).await,
                _ => Err(AppError::Validation("serviceName is required".to_string())),
            },
            "list_devices" => match p.service_name.as_deref() {
                Some(name) if !name.is_empty() => {
                    self.tailscale.api.list_service_devices(name).await
                }
                _ => Err(AppError::Validation("serviceName is required".to_string())),
            },
            "approve_device" => match (p.service_name.as_deref(), p.device_id.as_deref()) {
                (Some(name), Some(dev)) if !name.is_empty() && !dev.is_empty() => {
                    self.tailscale
                        .api
                        .approve_service_device(name, dev, p.approved.unwrap_or(true))
                        .await
                }
                _ => Err(AppError::Validation(
                    "serviceName and deviceId are required".to_string(),
                )),
            },
            other => Err(AppError::Validation(format!(
                "Invalid service operation '{other}'"
            ))),
        };
        match result {
            Ok(data) => {
                let payload = if data.is_null() {
                    json!({ "message": "Service operation completed" })
                } else {
                    data
                };
                json_tool_result(&json!({ "data": payload }))
            }
            Err(e) => e.to_tool_result(),
        }
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for TailscaleMcpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_resources()
                .enable_prompts()
                .build(),
        )
        .with_server_info(Implementation::new(
            "tailscale-mcp-rust",
            env!("CARGO_PKG_VERSION"),
        ))
        .with_instructions(
            "Pure-Rust Tailscale MCP server providing tailnet device, route, DNS, ACL, key, webhook, exit node, and CLI management.",
        )
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        let tailnet_summary = Resource::new("tailscale://tailnet/summary", "Tailnet Summary")
            .with_description("Current tailnet health, DNS, and device summary.")
            .with_mime_type("application/json");

        let devices = Resource::new("tailscale://devices", "Devices")
            .with_description("All devices visible in the configured tailnet.")
            .with_mime_type("application/json");

        let acl = Resource::new("tailscale://acl/current", "Current ACL")
            .with_description("Current tailnet ACL policy.")
            .with_mime_type("application/hujson");

        Ok(ListResourcesResult::with_all_items(vec![
            tailnet_summary,
            devices,
            acl,
        ]))
    }

    async fn list_resource_templates(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourceTemplatesResult, McpError> {
        let device_tpl = ResourceTemplate::new("tailscale://devices/{deviceId}", "Device")
            .with_description("A single Tailscale device by ID.")
            .with_mime_type("application/json");

        Ok(ListResourceTemplatesResult::with_all_items(vec![
            device_tpl,
        ]))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        self.require(ToolRisk::Read)
            .map_err(|e| McpError::invalid_request(e.redacted_message(), None))?;

        let uri = request.uri.as_str();
        if uri == "tailscale://tailnet/summary" {
            let summary = self.tailscale.get_tailnet_summary().await;
            let text = serde_json::to_string_pretty(&summary)
                .map_err(|e| McpError::internal_error(e.to_string(), None))?;
            return Ok(ReadResourceResult::new(vec![
                ResourceContents::text(text, uri).with_mime_type("application/json"),
            ])
            .into());
        }

        if uri == "tailscale://devices" {
            let devices = self
                .tailscale
                .list_devices(true, true)
                .await
                .map_err(|e| McpError::internal_error(e.redacted_message(), None))?;
            let text = serde_json::to_string_pretty(&devices)
                .map_err(|e| McpError::internal_error(e.to_string(), None))?;
            return Ok(ReadResourceResult::new(vec![
                ResourceContents::text(text, uri).with_mime_type("application/json"),
            ])
            .into());
        }

        if let Some(device_id) = uri.strip_prefix("tailscale://devices/") {
            if device_id.is_empty() {
                return Err(McpError::invalid_params("deviceId must not be empty", None));
            }
            let device = self
                .tailscale
                .get_device(device_id)
                .await
                .map_err(|e| McpError::internal_error(e.redacted_message(), None))?;
            let text = serde_json::to_string_pretty(&device)
                .map_err(|e| McpError::internal_error(e.to_string(), None))?;
            return Ok(ReadResourceResult::new(vec![
                ResourceContents::text(text, uri).with_mime_type("application/json"),
            ])
            .into());
        }

        if uri == "tailscale://acl/current" {
            let acl = self
                .tailscale
                .api
                .get_acl()
                .await
                .map_err(|e| McpError::internal_error(e.redacted_message(), None))?;
            let text = match acl {
                Value::String(s) => s,
                other => serde_json::to_string_pretty(&other).unwrap_or_default(),
            };
            return Ok(ReadResourceResult::new(vec![
                ResourceContents::text(text, uri).with_mime_type("application/hujson"),
            ])
            .into());
        }

        Err(McpError::resource_not_found(
            format!("Unknown resource URI: {uri}"),
            None,
        ))
    }

    async fn list_prompts(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, McpError> {
        let diagnose = Prompt::new(
            "diagnose_tailnet_connectivity",
            Some("Guide a safe read-only investigation of tailnet connectivity."),
            Some(vec![
                PromptArgument::new("sourceDevice")
                    .with_description("Optional source device name or ID")
                    .with_required(false),
                PromptArgument::new("targetDevice")
                    .with_description("Optional target device name or ID")
                    .with_required(false),
            ]),
        );

        let review_acl = Prompt::new(
            "review_acl_change",
            Some("Review a proposed ACL or policy change for least privilege risks."),
            Some(vec![
                PromptArgument::new("proposedPolicy")
                    .with_description("Proposed ACL or policy content")
                    .with_required(true),
                PromptArgument::new("goal")
                    .with_description("Optional intended goal of the policy change")
                    .with_required(false),
            ]),
        );

        Ok(ListPromptsResult::with_all_items(vec![
            diagnose, review_acl,
        ]))
    }

    async fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<GetPromptResponse, McpError> {
        let args = request.arguments.unwrap_or_default();
        let get_arg = |k: &str| -> Option<String> {
            args.get(k)
                .and_then(|v| v.as_str())
                .map(ToString::to_string)
        };

        match request.name.as_str() {
            "diagnose_tailnet_connectivity" => {
                let src = get_arg("sourceDevice").unwrap_or_else(|| "unspecified".to_string());
                let dst = get_arg("targetDevice").unwrap_or_else(|| "unspecified".to_string());
                let msg = format!(
                    "Diagnose Tailscale connectivity using read-only tools only.\n\
                     Source device: {src}\n\
                     Target device: {dst}\n\n\
                     Check tailscale://tailnet/summary, list_devices, get_network_status, and DNS settings before proposing any mutations."
                );
                Ok(
                    GetPromptResult::new(vec![PromptMessage::new_text(Role::User, msg)])
                        .with_description(
                            "Guide a safe read-only investigation of tailnet connectivity.",
                        )
                        .into(),
                )
            }
            "review_acl_change" => {
                let proposed = get_arg("proposedPolicy").ok_or_else(|| {
                    McpError::invalid_params("proposedPolicy argument is required", None)
                })?;
                let goal = get_arg("goal").unwrap_or_else(|| "unspecified".to_string());
                let msg = format!(
                    "Review this Tailscale ACL/policy change for correctness, least privilege, tests, SSH exposure, tag ownership, and device posture impact.\n\
                     Goal: {goal}\n\n\
                     {proposed}"
                );
                Ok(
                    GetPromptResult::new(vec![PromptMessage::new_text(Role::User, msg)])
                        .with_description(
                            "Review a proposed ACL or policy change for least privilege risks.",
                        )
                        .into(),
                )
            }
            other => Err(McpError::invalid_params(
                format!("Unknown prompt: {other}"),
                None,
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CliArgs;

    fn test_server_with_risk(risk: &str) -> TailscaleMcpServer {
        let args = CliArgs {
            stdio: false,
            http: false,
            host: None,
            port: None,
            proxy: None,
            no_proxy: None,
            command: None,
        };
        let pairs = vec![
            (
                "TAILSCALE_API_KEY".to_string(),
                "tskey-api-test".to_string(),
            ),
            ("TAILSCALE_ALLOWED_TOOL_RISK".to_string(), risk.to_string()),
        ];
        let cfg = Arc::new(AppConfig::from_pairs(&pairs, &args).unwrap());
        TailscaleMcpServer::new(cfg)
    }

    #[tokio::test]
    async fn acl_dns_policy_mutations_require_admin_risk() {
        let server = test_server_with_risk("write");

        let acl_res = server
            .manage_acl(Parameters(ManageAclParams {
                operation: "update".to_string(),
                acl_config: Some(json!({})),
                preview_type: None,
                preview_for: None,
            }))
            .await;
        assert_eq!(acl_res.is_error, Some(true));
        let acl_text = format!("{:?}", acl_res.content);
        assert!(acl_text.contains("admin"));

        let dns_res = server
            .manage_dns(Parameters(ManageDnsParams {
                operation: "set_nameservers".to_string(),
                nameservers: Some(vec!["1.1.1.1".to_string()]),
                magic_dns: None,
                search_paths: None,
                split_dns: None,
                config: None,
            }))
            .await;
        assert_eq!(dns_res.is_error, Some(true));
        let dns_text = format!("{:?}", dns_res.content);
        assert!(dns_text.contains("admin"));

        let policy_res = server
            .manage_policy_file(Parameters(ManagePolicyFileParams {
                operation: "update".to_string(),
                policy: Some("{}".to_string()),
            }))
            .await;
        assert_eq!(policy_res.is_error, Some(true));
        let policy_text = format!("{:?}", policy_res.content);
        assert!(policy_text.contains("admin"));
    }
}
