use clap::Subcommand;
use serde_json::{Value, json};

use crate::config::AppConfig;
use crate::error::AppError;
use crate::tailscale::service::TailscaleService;

#[derive(Debug, Clone, Subcommand)]
pub enum Command {
    /// Run as an MCP server (stdio by default, or Streamable HTTP with --http)
    Serve {
        /// Run over stdio transport
        #[arg(long, conflicts_with = "http")]
        stdio: bool,
        /// Run over Streamable HTTP transport
        #[arg(long, conflicts_with = "stdio")]
        http: bool,
        /// Bind host for HTTP transport
        #[arg(long)]
        host: Option<String>,
        /// Bind port for HTTP transport
        #[arg(long)]
        port: Option<u16>,
    },
    /// Diagnose API credentials, tailnet connectivity, and local Tailscale CLI availability
    Diagnose,
    /// Manage tailnet devices, routes, tags, names, IPs, and posture attributes
    Devices {
        #[command(subcommand)]
        action: DevicesCmd,
    },
    /// Manage tailnet users and roles
    Users {
        #[command(subcommand)]
        action: UsersCmd,
    },
    /// Manage tailnet DNS (nameservers, MagicDNS, search paths, split DNS, full config)
    Dns {
        #[command(subcommand)]
        action: DnsCmd,
    },
    /// Read, validate, preview, or update the tailnet ACL policy
    Acl {
        #[command(subcommand)]
        action: AclCmd,
    },
    /// Manage Tailscale auth keys
    Keys {
        #[command(subcommand)]
        action: KeysCmd,
    },
    /// Manage Tailscale webhooks
    Webhooks {
        #[command(subcommand)]
        action: WebhooksCmd,
    },
    /// Inspect tailnet summary, settings, and contacts
    Tailnet {
        #[command(subcommand)]
        action: TailnetCmd,
    },
    /// Query audit logs, network flow logs, and logstream status
    Logs {
        #[command(subcommand)]
        action: LogsCmd,
    },
    /// Manage device posture provider integrations
    Posture {
        #[command(subcommand)]
        action: PostureCmd,
    },
    /// Manage device and user invites
    Invites {
        #[command(subcommand)]
        action: InvitesCmd,
    },
    /// Manage Tailscale Services (VIPServices)
    Services {
        #[command(subcommand)]
        action: ServicesCmd,
    },
    /// Local Tailscale CLI operations (status, ping, version)
    Local {
        #[command(subcommand)]
        action: LocalCmd,
    },
}

#[derive(Debug, Clone, Subcommand)]
pub enum DevicesCmd {
    /// List devices in the tailnet
    List {
        #[arg(long, default_value_t = false)]
        include_routes: bool,
        #[arg(long, default_value_t = true)]
        include_offline: bool,
    },
    /// Get full details for a single device
    Get { device_id: String },
    /// Authorize a device
    Authorize { device_id: String },
    /// Deauthorize a device
    Deauthorize { device_id: String },
    /// Delete a device
    Delete { device_id: String },
    /// Expire a device's node key
    ExpireKey { device_id: String },
    /// Rename a device
    Rename { device_id: String, name: String },
    /// Set a device's IPv4 address
    SetIp { device_id: String, ipv4: String },
    /// Enable or disable key expiry for a device
    KeyExpiry {
        device_id: String,
        #[arg(long)]
        disabled: bool,
    },
    /// Enable or disable subnet/exit routes on a device
    Routes {
        device_id: String,
        #[arg(long, conflicts_with = "disable")]
        enable: bool,
        #[arg(long, conflicts_with = "enable")]
        disable: bool,
        routes: Vec<String>,
    },
    /// Get or set tags on a device
    Tags {
        device_id: String,
        #[arg(long)]
        set: Option<Vec<String>>,
    },
    /// Get custom posture attributes for a device
    PostureAttrs { device_id: String },
}

#[derive(Debug, Clone, Subcommand)]
pub enum UsersCmd {
    /// List tailnet users
    List {
        #[arg(long)]
        user_type: Option<String>,
        #[arg(long)]
        role: Option<String>,
    },
    /// Get details for a specific user
    Get { user_id: String },
    /// Approve a pending user
    Approve { user_id: String },
    /// Suspend a user
    Suspend { user_id: String },
    /// Restore a suspended user
    Restore { user_id: String },
    /// Delete a user
    Delete { user_id: String },
    /// Update a user's role
    SetRole { user_id: String, role: String },
}

#[derive(Debug, Clone, Subcommand)]
pub enum DnsCmd {
    /// Get configured DNS nameservers
    Nameservers,
    /// Set DNS nameservers
    SetNameservers { nameservers: Vec<String> },
    /// Get DNS preferences (MagicDNS)
    Preferences,
    /// Enable or disable MagicDNS
    MagicDns {
        #[arg(value_parser = clap::value_parser!(bool))]
        enabled: bool,
    },
    /// Get DNS search paths
    Searchpaths,
    /// Set DNS search paths
    SetSearchpaths { paths: Vec<String> },
    /// Get Split DNS configuration
    SplitDns,
    /// Get full DNS configuration
    Config,
}

#[derive(Debug, Clone, Subcommand)]
pub enum AclCmd {
    /// Get the current tailnet ACL policy
    Get,
    /// Validate an ACL policy JSON/HuJSON string or @filepath
    Validate { policy: String },
    /// Update the tailnet ACL policy from a JSON/HuJSON string or @filepath
    Update { policy: String },
    /// Preview ACL rules for a user or IP:port
    Preview {
        #[arg(long, default_value = "user")]
        preview_type: String,
        #[arg(long)]
        preview_for: String,
        policy: String,
    },
}

#[derive(Debug, Clone, Subcommand)]
pub enum KeysCmd {
    /// List auth keys
    List,
    /// Get details for a specific auth key
    Get { key_id: String },
    /// Create a new auth key from JSON config
    Create {
        #[arg(long, default_value = "{}")]
        json: String,
    },
    /// Delete an auth key
    Delete { key_id: String },
}

#[derive(Debug, Clone, Subcommand)]
pub enum WebhooksCmd {
    /// List webhooks
    List,
    /// Get a webhook by ID
    Get { webhook_id: String },
    /// Create a webhook from JSON config
    Create {
        #[arg(long)]
        json: String,
    },
    /// Update a webhook from JSON config
    Update {
        webhook_id: String,
        #[arg(long)]
        json: String,
    },
    /// Trigger a test webhook event
    Test { webhook_id: String },
    /// Rotate a webhook's signing secret
    Rotate { webhook_id: String },
    /// Delete a webhook
    Delete { webhook_id: String },
}

#[derive(Debug, Clone, Subcommand)]
pub enum TailnetCmd {
    /// Get tailnet summary (name, devices, DNS, settings)
    Info,
    /// Get full tailnet settings
    Settings,
    /// Update tailnet settings from JSON
    UpdateSettings {
        #[arg(long)]
        json: String,
    },
    /// Get tailnet contact emails
    Contacts,
    /// Update a tailnet contact email (account, support, security)
    UpdateContact { contact_type: String, email: String },
}

#[derive(Debug, Clone, Subcommand)]
pub enum LogsCmd {
    /// Query configuration audit logs
    Audit {
        #[arg(long)]
        start: String,
        #[arg(long)]
        end: String,
        #[arg(long)]
        actor: Option<String>,
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        event: Option<String>,
        #[arg(long)]
        action: Option<String>,
    },
    /// Query network flow logs
    Network {
        #[arg(long)]
        start: String,
        #[arg(long)]
        end: String,
    },
    /// Get logstream status (configuration or network)
    StreamStatus {
        #[arg(default_value = "configuration")]
        log_type: String,
    },
    /// Get logstream config (configuration or network)
    StreamConfig {
        #[arg(default_value = "configuration")]
        log_type: String,
    },
}

#[derive(Debug, Clone, Subcommand)]
pub enum PostureCmd {
    /// List device posture integrations
    List,
    /// Create a posture integration from JSON
    Create {
        #[arg(long)]
        json: String,
    },
    /// Update a posture integration from JSON
    Update {
        integration_id: String,
        #[arg(long)]
        json: String,
    },
    /// Delete a posture integration
    Delete { integration_id: String },
}

#[derive(Debug, Clone, Subcommand)]
pub enum InvitesCmd {
    /// List sharing invites for a device
    ListDevice { device_id: String },
    /// Create a device sharing invite from JSON
    CreateDevice {
        device_id: String,
        #[arg(long, default_value = "{}")]
        json: String,
    },
    /// Delete a device sharing invite
    DeleteDevice { invite_id: String },
    /// List user invites
    ListUser,
    /// Create a user invite from JSON
    CreateUser {
        #[arg(long)]
        json: String,
    },
    /// Delete a user invite
    DeleteUser { invite_id: String },
}

#[derive(Debug, Clone, Subcommand)]
pub enum ServicesCmd {
    /// List Tailscale Services (VIPServices)
    List,
    /// Get a service by name
    Get { service_name: String },
    /// Create or update a service from JSON
    Set {
        service_name: String,
        #[arg(long)]
        json: String,
    },
    /// Delete a service
    Delete { service_name: String },
    /// List devices advertising a service
    Devices { service_name: String },
    /// Approve or unapprove a device for a service
    ApproveDevice {
        service_name: String,
        device_id: String,
        #[arg(long, default_value_t = true)]
        approved: bool,
    },
}

#[derive(Debug, Clone, Subcommand)]
pub enum LocalCmd {
    /// Get local Tailscale CLI status
    Status,
    /// Ping a Tailscale peer via local CLI
    Ping {
        target: String,
        #[arg(long, default_value_t = 4)]
        count: u32,
    },
    /// Get local Tailscale CLI version
    Version,
}

fn parse_json_arg(raw: &str) -> Result<Value, AppError> {
    if let Some(path) = raw.strip_prefix('@') {
        let content = std::fs::read_to_string(path)
            .map_err(|e| AppError::Validation(format!("Failed to read {path}: {e}")))?;
        serde_json::from_str(&content)
            .map_err(|e| AppError::Validation(format!("Invalid JSON in {path}: {e}")))
    } else {
        serde_json::from_str(raw)
            .map_err(|e| AppError::Validation(format!("Invalid JSON argument: {e}")))
    }
}

fn read_text_or_file(raw: &str) -> Result<String, AppError> {
    if let Some(path) = raw.strip_prefix('@') {
        std::fs::read_to_string(path)
            .map_err(|e| AppError::Validation(format!("Failed to read {path}: {e}")))
    } else {
        Ok(raw.to_string())
    }
}

/// Execute a CLI subcommand and return the JSON result to print to stdout.
pub async fn run_cli_command(
    config: std::sync::Arc<AppConfig>,
    cmd: Command,
) -> Result<Value, AppError> {
    let ts = TailscaleService::new(config.clone());
    match cmd {
        Command::Serve { .. } => Err(AppError::Internal(
            "serve command must be handled by main".to_string(),
        )),
        Command::Diagnose => {
            let api_res = ts.api.list_devices(false).await;
            let cli_res = ts.cli.version().await;
            Ok(json!({
                "version": env!("CARGO_PKG_VERSION"),
                "tailnet": config.tailnet,
                "authMode": if config.has_oauth() { "oauth2" } else { "api_key" },
                "allowedToolRisk": config.allowed_tool_risk.as_str(),
                "api": match api_res {
                    Ok(devs) => json!({ "ok": true, "deviceCount": devs.len() }),
                    Err(e) => json!({ "ok": false, "error": e.redacted_message() }),
                },
                "cli": match cli_res {
                    Ok(v) => json!({ "ok": true, "path": config.cli_path, "version": v }),
                    Err(e) => json!({ "ok": false, "path": config.cli_path, "error": e.redacted_message() }),
                },
            }))
        }
        Command::Devices { action } => match action {
            DevicesCmd::List {
                include_routes,
                include_offline,
            } => {
                let devs = ts.list_devices(include_offline, include_routes).await?;
                Ok(json!({ "devices": devs }))
            }
            DevicesCmd::Get { device_id } => ts.api.get_device(&device_id).await,
            DevicesCmd::Authorize { device_id } => {
                let msg = ts.device_action(&device_id, "authorize").await?;
                Ok(json!({ "message": msg }))
            }
            DevicesCmd::Deauthorize { device_id } => {
                let msg = ts.device_action(&device_id, "deauthorize").await?;
                Ok(json!({ "message": msg }))
            }
            DevicesCmd::Delete { device_id } => {
                let msg = ts.device_action(&device_id, "delete").await?;
                Ok(json!({ "message": msg }))
            }
            DevicesCmd::ExpireKey { device_id } => {
                let msg = ts.device_action(&device_id, "expire-key").await?;
                Ok(json!({ "message": msg }))
            }
            DevicesCmd::Rename { device_id, name } => {
                ts.api.set_device_name(&device_id, &name).await
            }
            DevicesCmd::SetIp { device_id, ipv4 } => ts.api.set_device_ip(&device_id, &ipv4).await,
            DevicesCmd::KeyExpiry {
                device_id,
                disabled,
            } => {
                ts.api
                    .set_device_key_expiry_disabled(&device_id, disabled)
                    .await
            }
            DevicesCmd::Routes {
                device_id,
                enable,
                disable,
                routes,
            } => {
                if !enable && !disable {
                    return Err(AppError::Validation(
                        "Specify --enable or --disable".to_string(),
                    ));
                }
                let msg = ts.manage_routes(&device_id, &routes, enable).await?;
                Ok(json!({ "message": msg }))
            }
            DevicesCmd::Tags { device_id, set } => match set {
                Some(tags) => {
                    ts.api.set_device_tags(&device_id, &tags).await?;
                    Ok(json!({ "tags": tags }))
                }
                None => {
                    let dev = ts.get_device(&device_id).await?;
                    Ok(json!({ "tags": dev.tags }))
                }
            },
            DevicesCmd::PostureAttrs { device_id } => {
                ts.api.get_device_posture_attributes(&device_id).await
            }
        },
        Command::Users { action } => match action {
            UsersCmd::List { user_type, role } => {
                ts.api
                    .list_users(user_type.as_deref(), role.as_deref())
                    .await
            }
            UsersCmd::Get { user_id } => ts.api.get_user(&user_id).await,
            UsersCmd::Approve { user_id } => ts.api.approve_user(&user_id).await,
            UsersCmd::Suspend { user_id } => ts.api.suspend_user(&user_id).await,
            UsersCmd::Restore { user_id } => ts.api.restore_user(&user_id).await,
            UsersCmd::Delete { user_id } => ts.api.delete_user(&user_id).await,
            UsersCmd::SetRole { user_id, role } => ts.api.update_user_role(&user_id, &role).await,
        },
        Command::Dns { action } => match action {
            DnsCmd::Nameservers => ts.api.get_dns_nameservers().await,
            DnsCmd::SetNameservers { nameservers } => {
                ts.api.set_dns_nameservers(&nameservers).await
            }
            DnsCmd::Preferences => ts.api.get_dns_preferences().await,
            DnsCmd::MagicDns { enabled } => ts.api.set_dns_preferences(enabled).await,
            DnsCmd::Searchpaths => ts.api.get_dns_search_paths().await,
            DnsCmd::SetSearchpaths { paths } => ts.api.set_dns_search_paths(&paths).await,
            DnsCmd::SplitDns => ts.api.get_split_dns().await,
            DnsCmd::Config => ts.api.get_dns_configuration().await,
        },
        Command::Acl { action } => match action {
            AclCmd::Get => ts.api.get_acl().await,
            AclCmd::Validate { policy } => {
                let text = read_text_or_file(&policy)?;
                ts.api.validate_acl(text).await
            }
            AclCmd::Update { policy } => {
                let text = read_text_or_file(&policy)?;
                ts.api.update_acl(text).await
            }
            AclCmd::Preview {
                preview_type,
                preview_for,
                policy,
            } => {
                let text = read_text_or_file(&policy)?;
                ts.api.preview_acl(&preview_type, &preview_for, &text).await
            }
        },
        Command::Keys { action } => match action {
            KeysCmd::List => ts.api.list_auth_keys().await,
            KeysCmd::Get { key_id } => ts.api.get_auth_key(&key_id).await,
            KeysCmd::Create { json: raw } => ts.api.create_auth_key(parse_json_arg(&raw)?).await,
            KeysCmd::Delete { key_id } => ts.api.delete_auth_key(&key_id).await,
        },
        Command::Webhooks { action } => match action {
            WebhooksCmd::List => ts.api.list_webhooks().await,
            WebhooksCmd::Get { webhook_id } => ts.api.get_webhook(&webhook_id).await,
            WebhooksCmd::Create { json: raw } => ts.api.create_webhook(parse_json_arg(&raw)?).await,
            WebhooksCmd::Update {
                webhook_id,
                json: raw,
            } => {
                ts.api
                    .update_webhook(&webhook_id, parse_json_arg(&raw)?)
                    .await
            }
            WebhooksCmd::Test { webhook_id } => ts.api.test_webhook(&webhook_id).await,
            WebhooksCmd::Rotate { webhook_id } => ts.api.rotate_webhook_secret(&webhook_id).await,
            WebhooksCmd::Delete { webhook_id } => ts.api.delete_webhook(&webhook_id).await,
        },
        Command::Tailnet { action } => {
            match action {
                TailnetCmd::Info => Ok(serde_json::to_value(ts.get_tailnet_summary().await)
                    .unwrap_or_else(|_| json!({}))),
                TailnetCmd::Settings => ts.api.get_tailnet_settings().await,
                TailnetCmd::UpdateSettings { json: raw } => {
                    ts.api.set_tailnet_settings(parse_json_arg(&raw)?).await
                }
                TailnetCmd::Contacts => ts.api.get_contacts().await,
                TailnetCmd::UpdateContact {
                    contact_type,
                    email,
                } => ts.api.update_contact(&contact_type, &email).await,
            }
        }
        Command::Logs { action } => match action {
            LogsCmd::Audit {
                start,
                end,
                actor,
                target,
                event,
                action,
            } => {
                ts.api
                    .get_audit_logs(
                        &start,
                        &end,
                        actor.as_deref(),
                        target.as_deref(),
                        event.as_deref(),
                        action.as_deref(),
                    )
                    .await
            }
            LogsCmd::Network { start, end } => ts.api.get_network_logs(&start, &end).await,
            LogsCmd::StreamStatus { log_type } => ts.api.get_logstream_status(&log_type).await,
            LogsCmd::StreamConfig { log_type } => ts.api.get_logstream_config(&log_type).await,
        },
        Command::Posture { action } => match action {
            PostureCmd::List => ts.api.list_posture_integrations().await,
            PostureCmd::Create { json: raw } => {
                ts.api
                    .create_posture_integration(parse_json_arg(&raw)?)
                    .await
            }
            PostureCmd::Update {
                integration_id,
                json: raw,
            } => {
                ts.api
                    .update_posture_integration(&integration_id, parse_json_arg(&raw)?)
                    .await
            }
            PostureCmd::Delete { integration_id } => {
                ts.api.delete_posture_integration(&integration_id).await
            }
        },
        Command::Invites { action } => match action {
            InvitesCmd::ListDevice { device_id } => ts.api.list_device_invites(&device_id).await,
            InvitesCmd::CreateDevice {
                device_id,
                json: raw,
            } => {
                ts.api
                    .create_device_invite(&device_id, parse_json_arg(&raw)?)
                    .await
            }
            InvitesCmd::DeleteDevice { invite_id } => ts.api.delete_device_invite(&invite_id).await,
            InvitesCmd::ListUser => ts.api.list_user_invites().await,
            InvitesCmd::CreateUser { json: raw } => {
                ts.api.create_user_invite(parse_json_arg(&raw)?).await
            }
            InvitesCmd::DeleteUser { invite_id } => ts.api.delete_user_invite(&invite_id).await,
        },
        Command::Services { action } => match action {
            ServicesCmd::List => ts.api.list_services().await,
            ServicesCmd::Get { service_name } => ts.api.get_service(&service_name).await,
            ServicesCmd::Set {
                service_name,
                json: raw,
            } => {
                ts.api
                    .set_service(&service_name, parse_json_arg(&raw)?)
                    .await
            }
            ServicesCmd::Delete { service_name } => ts.api.delete_service(&service_name).await,
            ServicesCmd::Devices { service_name } => {
                ts.api.list_service_devices(&service_name).await
            }
            ServicesCmd::ApproveDevice {
                service_name,
                device_id,
                approved,
            } => {
                ts.api
                    .approve_service_device(&service_name, &device_id, approved)
                    .await
            }
        },
        Command::Local { action } => match action {
            LocalCmd::Status => ts.get_network_status().await,
            LocalCmd::Ping { target, count } => {
                let out = ts.ping(&target, count).await?;
                Ok(json!({ "output": out }))
            }
            LocalCmd::Version => Ok(ts.get_version().await),
        },
    }
}
