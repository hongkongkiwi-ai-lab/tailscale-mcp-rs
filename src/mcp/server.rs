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
        annotations(read_only_hint = true)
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
        annotations(destructive_hint = true)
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
        annotations(destructive_hint = false)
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
        annotations(read_only_hint = true)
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
        description = "Connect this host to Tailscale with optional CLI flags."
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
        annotations(destructive_hint = true)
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
        annotations(read_only_hint = true)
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
        annotations(read_only_hint = true)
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
        description = "Read, validate, or update the tailnet ACL policy."
    )]
    async fn manage_acl(&self, Parameters(p): Parameters<ManageAclParams>) -> CallToolResult {
        let required = if p.operation == "get" {
            ToolRisk::Read
        } else {
            ToolRisk::Write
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
            other => Err(AppError::Validation(format!(
                "Invalid ACL operation '{other}': expected get, update, or validate"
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
        description = "Read or update Tailscale DNS settings."
    )]
    async fn manage_dns(&self, Parameters(p): Parameters<ManageDnsParams>) -> CallToolResult {
        let is_read = p.operation.starts_with("get_");
        let required = if is_read {
            ToolRisk::Read
        } else {
            ToolRisk::Write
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
        description = "List, create, or delete Tailscale auth keys.",
        annotations(destructive_hint = true)
    )]
    async fn manage_keys(&self, Parameters(p): Parameters<ManageKeysParams>) -> CallToolResult {
        let required = if p.operation == "list" {
            ToolRisk::Read
        } else {
            ToolRisk::Admin
        };
        if let Err(e) = self.require(required) {
            return e.to_tool_result();
        }
        let result = match p.operation.as_str() {
            "list" => self.tailscale.api.list_auth_keys().await,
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
                "Invalid key operation '{other}': expected list, create, or delete"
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
        description = "Read or update the tailnet policy file."
    )]
    async fn manage_policy_file(
        &self,
        Parameters(p): Parameters<ManagePolicyFileParams>,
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
        description = "Network lock status and mutation operations."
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
        annotations(read_only_hint = true)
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
        description = "Read or update tailnet file sharing settings."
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
        description = "List exit nodes, set local exit node, or advertise routes."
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
        description = "List, create, test, or delete Tailscale webhooks."
    )]
    async fn manage_webhooks(
        &self,
        Parameters(p): Parameters<ManageWebhooksParams>,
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
            "list" => self.tailscale.api.list_webhooks().await,
            "create" => {
                self.tailscale
                    .api
                    .create_webhook(p.config.unwrap_or_else(|| json!({})))
                    .await
            }
            "delete" => match p.webhook_id {
                Some(ref id) if !id.is_empty() => self.tailscale.api.delete_webhook(id).await,
                _ => Err(AppError::Validation("webhookId is required".to_string())),
            },
            "test" => match p.webhook_id {
                Some(ref id) if !id.is_empty() => self.tailscale.api.test_webhook(id).await,
                _ => Err(AppError::Validation("webhookId is required".to_string())),
            },
            other => Err(AppError::Validation(format!(
                "Invalid webhook operation '{other}': expected list, create, delete, or test"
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
        description = "Read or update tags for a device."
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
        annotations(read_only_hint = true)
    )]
    async fn get_version_info(&self) -> CallToolResult {
        if let Err(e) = self.require(ToolRisk::Read) {
            return e.to_tool_result();
        }
        let message = format!("tailscale-mcp-rust {}", env!("CARGO_PKG_VERSION"));
        json_tool_result(&json!({ "message": message }))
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
