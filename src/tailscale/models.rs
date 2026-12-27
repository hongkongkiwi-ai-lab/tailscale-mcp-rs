use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DeviceSummary {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub online: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorized: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<String>,
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advertised_routes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled_routes: Option<Vec<String>>,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "camelCase")]
pub struct TailnetSummary {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub magic_dns: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_sharing: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_lock_enabled: Option<bool>,
    #[serde(default)]
    pub devices: Vec<DeviceSummary>,
}

pub fn normalize_device(input: &Value) -> DeviceSummary {
    if let Some(s) = input.as_str() {
        return DeviceSummary {
            id: s.to_string(),
            name: s.to_string(),
            hostname: Some(s.to_string()),
            addresses: vec![],
            advertised_routes: Some(vec![]),
            enabled_routes: Some(vec![]),
            tags: vec![],
            ..Default::default()
        };
    }

    let obj = input.as_object();
    let get_str = |keys: &[&str]| -> Option<String> {
        let obj = obj?;
        for k in keys {
            if let Some(v) = obj.get(*k).and_then(|v| v.as_str()) {
                return Some(v.to_string());
            }
        }
        None
    };
    let get_bool = |keys: &[&str]| -> Option<bool> {
        let obj = obj?;
        for k in keys {
            if let Some(v) = obj.get(*k).and_then(|v| v.as_bool()) {
                return Some(v);
            }
        }
        None
    };
    let get_str_vec = |keys: &[&str]| -> Vec<String> {
        let Some(obj) = obj else {
            return Vec::new();
        };
        for k in keys {
            if let Some(arr) = obj.get(*k).and_then(|v| v.as_array()) {
                return arr
                    .iter()
                    .filter_map(|v| v.as_str().map(ToString::to_string))
                    .collect();
            }
        }
        Vec::new()
    };

    DeviceSummary {
        id: get_str(&["id", "ID", "name", "HostName"]).unwrap_or_default(),
        name: get_str(&["name", "HostName", "hostname"]).unwrap_or_default(),
        hostname: get_str(&["hostname", "HostName"]),
        os: get_str(&["os", "OS"]),
        online: get_bool(&["online", "Online"]),
        authorized: get_bool(&["authorized"]),
        last_seen: get_str(&["lastSeen", "LastSeen"]),
        addresses: get_str_vec(&["addresses", "TailscaleIPs"]),
        advertised_routes: Some(get_str_vec(&["advertisedRoutes"])),
        enabled_routes: Some(get_str_vec(&["enabledRoutes"])),
        tags: get_str_vec(&["tags"]),
    }
}
