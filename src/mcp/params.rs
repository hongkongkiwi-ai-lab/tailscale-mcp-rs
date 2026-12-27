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
    /// ACL operation: get, update, or validate
    pub operation: String,
    /// ACL configuration object or HuJSON string (for update/validate)
    pub acl_config: Option<Value>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManageDnsParams {
    /// DNS operation: get_nameservers, set_nameservers, get_preferences, set_preferences, get_searchpaths, set_searchpaths
    pub operation: String,
    /// Nameserver IP addresses (for set_nameservers)
    pub nameservers: Option<Vec<String>>,
    /// Enable or disable MagicDNS (for set_preferences)
    #[serde(rename = "magicDNS")]
    pub magic_dns: Option<bool>,
    /// DNS search domains (for set_searchpaths)
    pub search_paths: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ManageKeysParams {
    /// Key operation: list, create, or delete
    pub operation: String,
    /// Key ID (required for delete)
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
    /// Webhook operation: list, create, delete, or test
    pub operation: String,
    /// Webhook ID (required for delete/test)
    pub webhook_id: Option<String>,
    /// Webhook configuration object (for create)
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
