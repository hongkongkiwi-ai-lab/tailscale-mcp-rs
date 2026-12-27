use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

fn default_true() -> bool {
    true
}

fn default_ping_count() -> u32 {
    4
}

fn default_json_format() -> String {
    "json".to_string()
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ListDevicesParams {
    /// Include advertised and enabled routes on each device (default: false)
    #[serde(default)]
    pub include_routes: bool,
    /// Include offline devices (default: true)
    #[serde(default = "default_true")]
    pub include_offline: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeviceActionParams {
    /// Tailscale device ID
    pub device_id: String,
    /// Action to perform: authorize, deauthorize, delete, or expire-key
    pub action: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManageRoutesParams {
    /// Tailscale device ID
    pub device_id: String,
    /// CIDR routes to enable or disable
    pub routes: Vec<String>,
    /// Route action: enable or disable
    pub action: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct NetworkStatusParams {
    /// Output format: json or summary (default: json)
    #[serde(default = "default_json_format")]
    pub format: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ConnectNetworkParams {
    /// Accept advertised subnet routes
    #[serde(default)]
    pub accept_routes: bool,
    /// Accept tailnet DNS settings
    #[serde(default)]
    pub accept_dns: bool,
    /// Optional hostname override
    pub hostname: Option<String>,
    /// Optional CIDR routes to advertise
    pub advertise_routes: Option<Vec<String>>,
    /// Optional Tailscale auth key
    pub auth_key: Option<String>,
    /// Optional custom control server URL
    pub login_server: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PingPeerParams {
    /// Target Tailscale IP address or hostname
    pub target: String,
    /// Number of ping probes (1-100, default: 4)
    #[serde(default = "default_ping_count")]
    pub count: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManageAclParams {
    /// ACL operation: get, update, validate, or preview
    pub operation: String,
    /// ACL configuration object or HuJSON string (for update/validate/preview)
    pub acl_config: Option<Value>,
    /// Preview target type: "user" or "ipport" (for preview)
    pub preview_type: Option<String>,
    /// User email or IP:port to preview rules for (for preview)
    pub preview_for: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManageDnsParams {
    /// DNS operation: get_nameservers, set_nameservers, get_preferences, set_preferences, get_searchpaths, set_searchpaths, get_split_dns, set_split_dns, patch_split_dns, get_configuration, set_configuration
    pub operation: String,
    /// Nameserver IP addresses (for set_nameservers)
    pub nameservers: Option<Vec<String>>,
    /// Enable or disable MagicDNS (for set_preferences)
    #[serde(rename = "magicDNS")]
    pub magic_dns: Option<bool>,
    /// DNS search domains (for set_searchpaths)
    pub search_paths: Option<Vec<String>>,
    /// Split DNS domain-to-nameservers map (for set_split_dns / patch_split_dns)
    pub split_dns: Option<Value>,
    /// Full DNS configuration object (for set_configuration)
    pub config: Option<Value>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManageKeysParams {
    /// Key operation: list, get, create, or delete
    pub operation: String,
    /// Key ID (required for get/delete)
    pub key_id: Option<String>,
    /// Key creation configuration (for create)
    pub key_config: Option<Value>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManagePolicyFileParams {
    /// Policy operation: get, update, or test_access
    pub operation: String,
    /// Raw HuJSON policy text (required for update)
    pub policy: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManageNetworkLockParams {
    /// Network lock operation: status, enable, disable, add_key, remove_key, list_keys
    pub operation: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct GetTailnetInfoParams {
    /// Include extended tailnet details (default: false)
    #[serde(default)]
    pub include_details: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManageFileSharingParams {
    /// File sharing operation: get_status, enable, or disable
    pub operation: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManageExitNodesParams {
    /// Exit node operation: list, set, clear, advertise, or stop_advertising
    pub operation: String,
    /// Device ID (for set/advertise/stop_advertising)
    pub device_id: Option<String>,
    /// Optional CIDR routes (defaults to ["0.0.0.0/0", "::/0"] for advertise/stop_advertising)
    pub routes: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManageWebhooksParams {
    /// Webhook operation: list, get, create, update, delete, test, or rotate_secret
    pub operation: String,
    /// Webhook ID (required for get/update/delete/test/rotate_secret)
    pub webhook_id: Option<String>,
    /// Webhook configuration object (for create/update)
    pub config: Option<Value>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManageDeviceTagsParams {
    /// Tag operation: get_tags, set_tags, add_tags, or remove_tags
    pub operation: String,
    /// Tailscale device ID
    pub device_id: String,
    /// Tags to set, add, or remove (e.g. ["tag:prod"])
    pub tags: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct GetDeviceParams {
    /// Tailscale device ID or node ID
    pub device_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManageDeviceConfigParams {
    /// Operation: set_name, set_ip, set_key_expiry, get_posture_attributes, set_posture_attribute, delete_posture_attribute
    pub operation: String,
    /// Tailscale device ID
    pub device_id: String,
    /// New device hostname (for set_name)
    pub name: Option<String>,
    /// New Tailscale IPv4 address (for set_ip)
    pub ipv4: Option<String>,
    /// Whether key expiry is disabled (for set_key_expiry)
    pub key_expiry_disabled: Option<bool>,
    /// Custom posture attribute key, e.g. "custom:myAttr" (for set/delete_posture_attribute)
    pub attribute_key: Option<String>,
    /// Custom posture attribute value (for set_posture_attribute)
    pub attribute_value: Option<Value>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManageUsersParams {
    /// User operation: list, get, approve, suspend, restore, delete, or update_role
    pub operation: String,
    /// User ID (required for get/approve/suspend/restore/delete/update_role)
    pub user_id: Option<String>,
    /// Filter by user type: member, shared, or all (for list)
    pub user_type: Option<String>,
    /// User role: owner, member, admin, it-admin, network-admin, billing-admin, auditor (for list filter or update_role)
    pub role: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManageContactsParams {
    /// Contact operation: get or update
    pub operation: String,
    /// Contact type: account, support, or security (for update)
    pub contact_type: Option<String>,
    /// New contact email address (for update)
    pub email: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManageTailnetSettingsParams {
    /// Settings operation: get or update
    pub operation: String,
    /// Partial tailnet settings JSON object (for update)
    pub settings: Option<Value>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManageLoggingParams {
    /// Logging operation: audit_logs, network_logs, logstream_status, or logstream_config
    pub operation: String,
    /// RFC3339 start timestamp (required for audit_logs / network_logs)
    pub start: Option<String>,
    /// RFC3339 end timestamp (required for audit_logs / network_logs)
    pub end: Option<String>,
    /// Optional actor filter (for audit_logs)
    pub actor: Option<String>,
    /// Optional target filter (for audit_logs)
    pub target: Option<String>,
    /// Optional event filter (for audit_logs)
    pub event: Option<String>,
    /// Optional action filter (for audit_logs)
    pub action: Option<String>,
    /// Logstream type: "configuration" or "network" (for logstream_status / logstream_config)
    pub log_type: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManagePostureParams {
    /// Posture integration operation: list, create, update, or delete
    pub operation: String,
    /// Posture integration ID (required for update/delete)
    pub integration_id: Option<String>,
    /// Posture integration configuration object (for create/update)
    pub config: Option<Value>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManageInvitesParams {
    /// Invite operation: list_device, create_device, delete_device, list_user, create_user, or delete_user
    pub operation: String,
    /// Device ID (required for list_device / create_device)
    pub device_id: Option<String>,
    /// Invite ID (required for delete_device / delete_user)
    pub invite_id: Option<String>,
    /// Invite configuration object (for create_device / create_user)
    pub config: Option<Value>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManageServicesParams {
    /// Service operation: list, get, set, delete, list_devices, or approve_device
    pub operation: String,
    /// Service name, e.g. "svc:my-service" (required for get/set/delete/list_devices/approve_device)
    pub service_name: Option<String>,
    /// Service configuration object (for set)
    pub config: Option<Value>,
    /// Device ID (for approve_device)
    pub device_id: Option<String>,
    /// Whether the device is approved to advertise the service (for approve_device)
    pub approved: Option<bool>,
}
