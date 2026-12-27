use std::sync::Arc;
#[cfg(feature = "native")]
use std::time::Duration;

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Value, json};
use tracing::error;

use crate::config::AppConfig;
use crate::error::AppError;
#[cfg(feature = "native")]
use crate::http_backend::ReqwestBackend;
use crate::http_backend::{HttpBackend, HttpRequest};
#[cfg(feature = "native")]
use crate::proxy::apply_proxy_to_client_builder;
use crate::tailscale::oauth::OAuthTokenProvider;

#[allow(clippy::upper_case_acronyms)]
#[derive(Debug, Clone, Copy)]
enum Method {
    GET,
    POST,
    PUT,
    PATCH,
    DELETE,
}

impl Method {
    fn as_str(self) -> &'static str {
        match self {
            Self::GET => "GET",
            Self::POST => "POST",
            Self::PUT => "PUT",
            Self::PATCH => "PATCH",
            Self::DELETE => "DELETE",
        }
    }
}

/// RFC 3986 unreserved characters (`-`, `_`, `.`, `~`) remain unencoded, matching JS `encodeURIComponent`.
const SEGMENT_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

fn encode_segment(segment: &str) -> String {
    utf8_percent_encode(segment, SEGMENT_ENCODE_SET).to_string()
}

#[derive(Clone)]
pub struct TailscaleApiClient {
    config: Arc<AppConfig>,
    http: Arc<dyn HttpBackend>,
    oauth: OAuthTokenProvider,
}

impl TailscaleApiClient {
    #[cfg(feature = "native")]
    pub fn new(config: Arc<AppConfig>) -> Self {
        let builder = reqwest::Client::builder()
            .user_agent(concat!("tailscale-mcp-rust/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none());
        let builder = apply_proxy_to_client_builder(builder, &config.proxy)
            .expect("validated proxy configuration");
        let client = builder.build().expect("reqwest client");
        Self::with_backend(config, Arc::new(ReqwestBackend::new(client)))
    }

    pub fn with_backend(config: Arc<AppConfig>, http: Arc<dyn HttpBackend>) -> Self {
        let oauth = OAuthTokenProvider::with_backend(Arc::clone(&config), Arc::clone(&http));
        Self {
            config,
            http,
            oauth,
        }
    }

    fn tailnet(&self) -> String {
        encode_segment(&self.config.tailnet)
    }

    async fn auth_header(&self) -> Result<String, AppError> {
        if self.oauth.is_configured() {
            let token = self.oauth.get_access_token().await?;
            return Ok(format!("Bearer {token}"));
        }
        if let Some(ref key) = self.config.api_key {
            return Ok(format!("Bearer {key}"));
        }
        Err(AppError::Config(
            "No Tailscale API credentials configured".to_string(),
        ))
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        json_body: Option<Value>,
        raw_body: Option<(String, &'static str)>,
        accept: Option<&'static str>,
    ) -> Result<Value, AppError> {
        let auth = self.auth_header().await?;
        let url = format!("{}/api/v2{path}", self.config.api_base_url);

        let mut headers = vec![
            ("Authorization".to_string(), auth),
            (
                "Accept".to_string(),
                accept.unwrap_or("application/json").to_string(),
            ),
        ];

        let body = if let Some(body) = json_body {
            headers.push(("Content-Type".to_string(), "application/json".to_string()));
            Some(serde_json::to_vec(&body).map_err(|e| AppError::Internal(e.to_string()))?)
        } else if let Some((text, content_type)) = raw_body {
            headers.push(("Content-Type".to_string(), content_type.to_string()));
            Some(text.into_bytes())
        } else {
            None
        };

        let resp = self
            .http
            .send(HttpRequest {
                method: method.as_str().to_string(),
                url,
                headers,
                body,
            })
            .await
            .map_err(|e| {
                error!(error = %e, "Tailscale API request failed");
                AppError::Api {
                    status_code: 0,
                    message: e,
                }
            })?;

        let status = resp.status;
        let content_type = resp.header("content-type").unwrap_or("").to_string();

        let text = String::from_utf8_lossy(&resp.body).into_owned();
        let data = if content_type.contains("application/json") && !text.is_empty() {
            serde_json::from_str::<Value>(&text).unwrap_or(Value::String(text.clone()))
        } else if text.is_empty() {
            Value::Null
        } else {
            Value::String(text.clone())
        };

        if !(200..300).contains(&status) {
            let message = data
                .get("message")
                .and_then(|v| v.as_str())
                .map(ToString::to_string)
                .or_else(|| {
                    data.as_str()
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                })
                .unwrap_or_else(|| format!("HTTP {status}"));
            return Err(AppError::Api {
                status_code: status,
                message,
            });
        }

        Ok(data)
    }

    // --- Devices ---

    pub async fn list_devices(&self, include_routes: bool) -> Result<Vec<Value>, AppError> {
        let fields = if include_routes { "all" } else { "default" };
        let path = format!("/tailnet/{}/devices?fields={fields}", self.tailnet());
        let data = self.request(Method::GET, &path, None, None, None).await?;
        let devices = data
            .get("devices")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(devices)
    }

    pub async fn get_device(&self, device_id: &str) -> Result<Value, AppError> {
        let path = format!("/device/{}", encode_segment(device_id));
        self.request(Method::GET, &path, None, None, None).await
    }

    pub async fn set_device_authorized(
        &self,
        device_id: &str,
        authorized: bool,
    ) -> Result<Value, AppError> {
        let path = format!("/device/{}/authorized", encode_segment(device_id));
        self.request(
            Method::POST,
            &path,
            Some(json!({ "authorized": authorized })),
            None,
            None,
        )
        .await
    }

    pub async fn delete_device(&self, device_id: &str) -> Result<Value, AppError> {
        let path = format!("/device/{}", encode_segment(device_id));
        self.request(Method::DELETE, &path, None, None, None).await
    }

    pub async fn expire_device_key(&self, device_id: &str) -> Result<Value, AppError> {
        let path = format!("/device/{}/expire", encode_segment(device_id));
        self.request(Method::POST, &path, None, None, None).await
    }

    pub async fn get_device_routes(&self, device_id: &str) -> Result<Value, AppError> {
        let path = format!("/device/{}/routes", encode_segment(device_id));
        self.request(Method::GET, &path, None, None, None).await
    }

    pub async fn set_device_routes(
        &self,
        device_id: &str,
        routes: &[String],
    ) -> Result<Value, AppError> {
        let path = format!("/device/{}/routes", encode_segment(device_id));
        self.request(
            Method::POST,
            &path,
            Some(json!({ "routes": routes })),
            None,
            None,
        )
        .await
    }

    pub async fn set_device_tags(
        &self,
        device_id: &str,
        tags: &[String],
    ) -> Result<Value, AppError> {
        let path = format!("/device/{}/tags", encode_segment(device_id));
        self.request(
            Method::POST,
            &path,
            Some(json!({ "tags": tags })),
            None,
            None,
        )
        .await
    }

    // --- Tailnet & ACL ---

    pub async fn get_tailnet_info(&self) -> Result<Value, AppError> {
        let path = format!("/tailnet/{}", self.tailnet());
        self.request(Method::GET, &path, None, None, None).await
    }

    pub async fn get_acl(&self) -> Result<Value, AppError> {
        let path = format!("/tailnet/{}/acl", self.tailnet());
        self.request(Method::GET, &path, None, None, Some("application/hujson"))
            .await
    }

    pub async fn update_acl(&self, acl_config: String) -> Result<Value, AppError> {
        let path = format!("/tailnet/{}/acl", self.tailnet());
        self.request(
            Method::POST,
            &path,
            None,
            Some((acl_config.to_string(), "application/hujson")),
            None,
        )
        .await
    }

    pub async fn validate_acl(&self, acl_config: String) -> Result<Value, AppError> {
        let path = format!("/tailnet/{}/acl/validate", self.tailnet());
        self.request(
            Method::POST,
            &path,
            None,
            Some((acl_config.to_string(), "application/hujson")),
            None,
        )
        .await
    }

    // --- DNS ---

    pub async fn get_dns_nameservers(&self) -> Result<Value, AppError> {
        let path = format!("/tailnet/{}/dns/nameservers", self.tailnet());
        self.request(Method::GET, &path, None, None, None).await
    }

    pub async fn set_dns_nameservers(&self, dns: &[String]) -> Result<Value, AppError> {
        let path = format!("/tailnet/{}/dns/nameservers", self.tailnet());
        self.request(Method::POST, &path, Some(json!({ "dns": dns })), None, None)
            .await
    }

    pub async fn get_dns_preferences(&self) -> Result<Value, AppError> {
        let path = format!("/tailnet/{}/dns/preferences", self.tailnet());
        self.request(Method::GET, &path, None, None, None).await
    }

    pub async fn set_dns_preferences(&self, magic_dns: bool) -> Result<Value, AppError> {
        let path = format!("/tailnet/{}/dns/preferences", self.tailnet());
        self.request(
            Method::POST,
            &path,
            Some(json!({ "magicDNS": magic_dns })),
            None,
            None,
        )
        .await
    }

    pub async fn get_dns_search_paths(&self) -> Result<Value, AppError> {
        let path = format!("/tailnet/{}/dns/searchpaths", self.tailnet());
        self.request(Method::GET, &path, None, None, None).await
    }

    pub async fn set_dns_search_paths(&self, search_paths: &[String]) -> Result<Value, AppError> {
        let path = format!("/tailnet/{}/dns/searchpaths", self.tailnet());
        self.request(
            Method::POST,
            &path,
            Some(json!({ "searchPaths": search_paths })),
            None,
            None,
        )
        .await
    }

    // --- Auth Keys ---

    pub async fn list_auth_keys(&self) -> Result<Value, AppError> {
        let path = format!("/tailnet/{}/keys", self.tailnet());
        self.request(Method::GET, &path, None, None, None).await
    }

    pub async fn create_auth_key(&self, key_config: Value) -> Result<Value, AppError> {
        let path = format!("/tailnet/{}/keys", self.tailnet());
        self.request(Method::POST, &path, Some(key_config), None, None)
            .await
    }

    pub async fn delete_auth_key(&self, key_id: &str) -> Result<Value, AppError> {
        let path = format!(
            "/tailnet/{}/keys/{}",
            self.tailnet(),
            encode_segment(key_id)
        );
        self.request(Method::DELETE, &path, None, None, None).await
    }

    // --- Tailnet Settings ---

    pub async fn get_tailnet_settings(&self) -> Result<Value, AppError> {
        let path = format!("/tailnet/{}/settings", self.tailnet());
        self.request(Method::GET, &path, None, None, None).await
    }

    pub async fn set_tailnet_settings(&self, settings: Value) -> Result<Value, AppError> {
        let path = format!("/tailnet/{}/settings", self.tailnet());
        self.request(Method::POST, &path, Some(settings), None, None)
            .await
    }

    // --- Webhooks ---

    pub async fn list_webhooks(&self) -> Result<Value, AppError> {
        let path = format!("/tailnet/{}/webhooks", self.tailnet());
        self.request(Method::GET, &path, None, None, None).await
    }

    pub async fn create_webhook(&self, config: Value) -> Result<Value, AppError> {
        let path = format!("/tailnet/{}/webhooks", self.tailnet());
        self.request(Method::POST, &path, Some(config), None, None)
            .await
    }

    pub async fn delete_webhook(&self, webhook_id: &str) -> Result<Value, AppError> {
        let path = format!(
            "/tailnet/{}/webhooks/{}",
            self.tailnet(),
            encode_segment(webhook_id)
        );
        self.request(Method::DELETE, &path, None, None, None).await
    }

    pub async fn test_webhook(&self, webhook_id: &str) -> Result<Value, AppError> {
        let path = format!(
            "/tailnet/{}/webhooks/{}/test",
            self.tailnet(),
            encode_segment(webhook_id)
        );
        self.request(Method::POST, &path, None, None, None).await
    }

    pub async fn get_webhook(&self, webhook_id: &str) -> Result<Value, AppError> {
        let path = format!("/webhooks/{}", encode_segment(webhook_id));
        self.request(Method::GET, &path, None, None, None).await
    }

    pub async fn update_webhook(&self, webhook_id: &str, config: Value) -> Result<Value, AppError> {
        let path = format!("/webhooks/{}", encode_segment(webhook_id));
        self.request(Method::PATCH, &path, Some(config), None, None)
            .await
    }

    pub async fn rotate_webhook_secret(&self, webhook_id: &str) -> Result<Value, AppError> {
        let path = format!("/webhooks/{}/rotate", encode_segment(webhook_id));
        self.request(Method::POST, &path, None, None, None).await
    }

    // --- Extended Device Operations ---

    pub async fn set_device_name(&self, device_id: &str, name: &str) -> Result<Value, AppError> {
        let path = format!("/device/{}/name", encode_segment(device_id));
        self.request(
            Method::POST,
            &path,
            Some(json!({ "name": name })),
            None,
            None,
        )
        .await
    }

    pub async fn set_device_ip(&self, device_id: &str, ipv4: &str) -> Result<Value, AppError> {
        let path = format!("/device/{}/ip", encode_segment(device_id));
        self.request(
            Method::POST,
            &path,
            Some(json!({ "ipv4": ipv4 })),
            None,
            None,
        )
        .await
    }

    pub async fn set_device_key_expiry_disabled(
        &self,
        device_id: &str,
        disabled: bool,
    ) -> Result<Value, AppError> {
        let path = format!("/device/{}/key", encode_segment(device_id));
        self.request(
            Method::POST,
            &path,
            Some(json!({ "keyExpiryDisabled": disabled })),
            None,
            None,
        )
        .await
    }

    pub async fn get_device_posture_attributes(&self, device_id: &str) -> Result<Value, AppError> {
        let path = format!("/device/{}/attributes", encode_segment(device_id));
        self.request(Method::GET, &path, None, None, None).await
    }

    pub async fn set_device_posture_attribute(
        &self,
        device_id: &str,
        attribute_key: &str,
        value: Value,
    ) -> Result<Value, AppError> {
        let path = format!(
            "/device/{}/attributes/{}",
            encode_segment(device_id),
            encode_segment(attribute_key)
        );
        self.request(
            Method::POST,
            &path,
            Some(json!({ "value": value })),
            None,
            None,
        )
        .await
    }

    pub async fn delete_device_posture_attribute(
        &self,
        device_id: &str,
        attribute_key: &str,
    ) -> Result<Value, AppError> {
        let path = format!(
            "/device/{}/attributes/{}",
            encode_segment(device_id),
            encode_segment(attribute_key)
        );
        self.request(Method::DELETE, &path, None, None, None).await
    }

    // --- Extended Auth Keys ---

    pub async fn get_auth_key(&self, key_id: &str) -> Result<Value, AppError> {
        let path = format!(
            "/tailnet/{}/keys/{}",
            self.tailnet(),
            encode_segment(key_id)
        );
        self.request(Method::GET, &path, None, None, None).await
    }

    // --- Extended ACL / Policy ---

    pub async fn preview_acl(
        &self,
        preview_type: &str,
        preview_for: &str,
        acl_config: &str,
    ) -> Result<Value, AppError> {
        let path = format!(
            "/tailnet/{}/acl/preview?type={}&previewFor={}",
            self.tailnet(),
            encode_segment(preview_type),
            encode_segment(preview_for)
        );
        self.request(
            Method::POST,
            &path,
            None,
            Some((acl_config.to_string(), "application/hujson")),
            None,
        )
        .await
    }

    // --- Extended DNS (Split DNS & Full Configuration) ---

    pub async fn get_split_dns(&self) -> Result<Value, AppError> {
        let path = format!("/tailnet/{}/dns/split-dns", self.tailnet());
        self.request(Method::GET, &path, None, None, None).await
    }

    pub async fn set_split_dns(&self, split_dns: Value) -> Result<Value, AppError> {
        let path = format!("/tailnet/{}/dns/split-dns", self.tailnet());
        self.request(Method::PUT, &path, Some(split_dns), None, None)
            .await
    }

    pub async fn patch_split_dns(&self, split_dns: Value) -> Result<Value, AppError> {
        let path = format!("/tailnet/{}/dns/split-dns", self.tailnet());
        self.request(Method::PATCH, &path, Some(split_dns), None, None)
            .await
    }

    pub async fn get_dns_configuration(&self) -> Result<Value, AppError> {
        let path = format!("/tailnet/{}/dns/configuration", self.tailnet());
        self.request(Method::GET, &path, None, None, None).await
    }

    pub async fn set_dns_configuration(&self, config: Value) -> Result<Value, AppError> {
        let path = format!("/tailnet/{}/dns/configuration", self.tailnet());
        self.request(Method::POST, &path, Some(config), None, None)
            .await
    }

    // --- Users ---

    pub async fn list_users(
        &self,
        user_type: Option<&str>,
        role: Option<&str>,
    ) -> Result<Value, AppError> {
        let mut params = Vec::new();
        if let Some(t) = user_type
            && !t.is_empty()
        {
            params.push(format!("type={}", encode_segment(t)));
        }
        if let Some(r) = role
            && !r.is_empty()
        {
            params.push(format!("role={}", encode_segment(r)));
        }
        let query = if params.is_empty() {
            String::new()
        } else {
            format!("?{}", params.join("&"))
        };
        let path = format!("/tailnet/{}/users{query}", self.tailnet());
        self.request(Method::GET, &path, None, None, None).await
    }

    pub async fn get_user(&self, user_id: &str) -> Result<Value, AppError> {
        let path = format!("/users/{}", encode_segment(user_id));
        self.request(Method::GET, &path, None, None, None).await
    }

    pub async fn approve_user(&self, user_id: &str) -> Result<Value, AppError> {
        let path = format!("/users/{}/approve", encode_segment(user_id));
        self.request(Method::POST, &path, None, None, None).await
    }

    pub async fn suspend_user(&self, user_id: &str) -> Result<Value, AppError> {
        let path = format!("/users/{}/suspend", encode_segment(user_id));
        self.request(Method::POST, &path, None, None, None).await
    }

    pub async fn restore_user(&self, user_id: &str) -> Result<Value, AppError> {
        let path = format!("/users/{}/restore", encode_segment(user_id));
        self.request(Method::POST, &path, None, None, None).await
    }

    pub async fn delete_user(&self, user_id: &str) -> Result<Value, AppError> {
        let path = format!("/users/{}/delete", encode_segment(user_id));
        self.request(Method::POST, &path, None, None, None).await
    }

    pub async fn update_user_role(&self, user_id: &str, role: &str) -> Result<Value, AppError> {
        let path = format!("/users/{}/role", encode_segment(user_id));
        self.request(
            Method::POST,
            &path,
            Some(json!({ "role": role })),
            None,
            None,
        )
        .await
    }

    // --- Contacts ---

    pub async fn get_contacts(&self) -> Result<Value, AppError> {
        let path = format!("/tailnet/{}/contacts", self.tailnet());
        self.request(Method::GET, &path, None, None, None).await
    }

    pub async fn update_contact(&self, contact_type: &str, email: &str) -> Result<Value, AppError> {
        let path = format!(
            "/tailnet/{}/contacts/{}",
            self.tailnet(),
            encode_segment(contact_type)
        );
        self.request(
            Method::PATCH,
            &path,
            Some(json!({ "email": email })),
            None,
            None,
        )
        .await
    }

    // --- Logging (Audit & Network Flow Logs + Logstream) ---

    pub async fn get_audit_logs(
        &self,
        start: &str,
        end: &str,
        actor: Option<&str>,
        target: Option<&str>,
        event: Option<&str>,
        action: Option<&str>,
    ) -> Result<Value, AppError> {
        let mut params = vec![
            format!("start={}", encode_segment(start)),
            format!("end={}", encode_segment(end)),
        ];
        if let Some(v) = actor
            && !v.is_empty()
        {
            params.push(format!("actor={}", encode_segment(v)));
        }
        if let Some(v) = target
            && !v.is_empty()
        {
            params.push(format!("target={}", encode_segment(v)));
        }
        if let Some(v) = event
            && !v.is_empty()
        {
            params.push(format!("event={}", encode_segment(v)));
        }
        if let Some(v) = action
            && !v.is_empty()
        {
            params.push(format!("action={}", encode_segment(v)));
        }
        let path = format!(
            "/tailnet/{}/logging/configuration?{}",
            self.tailnet(),
            params.join("&")
        );
        self.request(Method::GET, &path, None, None, None).await
    }

    pub async fn get_network_logs(&self, start: &str, end: &str) -> Result<Value, AppError> {
        let path = format!(
            "/tailnet/{}/logging/network?start={}&end={}",
            self.tailnet(),
            encode_segment(start),
            encode_segment(end)
        );
        self.request(Method::GET, &path, None, None, None).await
    }

    pub async fn get_logstream_status(&self, log_type: &str) -> Result<Value, AppError> {
        let path = format!(
            "/tailnet/{}/logging/{}/stream/status",
            self.tailnet(),
            encode_segment(log_type)
        );
        self.request(Method::GET, &path, None, None, None).await
    }

    pub async fn get_logstream_config(&self, log_type: &str) -> Result<Value, AppError> {
        let path = format!(
            "/tailnet/{}/logging/{}/stream",
            self.tailnet(),
            encode_segment(log_type)
        );
        self.request(Method::GET, &path, None, None, None).await
    }

    // --- Device Posture Integrations ---

    pub async fn list_posture_integrations(&self) -> Result<Value, AppError> {
        let path = format!("/tailnet/{}/posture/integrations", self.tailnet());
        self.request(Method::GET, &path, None, None, None).await
    }

    pub async fn create_posture_integration(&self, config: Value) -> Result<Value, AppError> {
        let path = format!("/tailnet/{}/posture/integrations", self.tailnet());
        self.request(Method::POST, &path, Some(config), None, None)
            .await
    }

    pub async fn update_posture_integration(
        &self,
        integration_id: &str,
        config: Value,
    ) -> Result<Value, AppError> {
        let path = format!("/posture/integrations/{}", encode_segment(integration_id));
        self.request(Method::PATCH, &path, Some(config), None, None)
            .await
    }

    pub async fn delete_posture_integration(
        &self,
        integration_id: &str,
    ) -> Result<Value, AppError> {
        let path = format!("/posture/integrations/{}", encode_segment(integration_id));
        self.request(Method::DELETE, &path, None, None, None).await
    }

    // --- Device & User Invites ---

    pub async fn list_device_invites(&self, device_id: &str) -> Result<Value, AppError> {
        let path = format!("/device/{}/device-invites", encode_segment(device_id));
        self.request(Method::GET, &path, None, None, None).await
    }

    pub async fn create_device_invite(
        &self,
        device_id: &str,
        config: Value,
    ) -> Result<Value, AppError> {
        let path = format!("/device/{}/device-invites", encode_segment(device_id));
        self.request(Method::POST, &path, Some(config), None, None)
            .await
    }

    pub async fn delete_device_invite(&self, invite_id: &str) -> Result<Value, AppError> {
        let path = format!("/device-invites/{}", encode_segment(invite_id));
        self.request(Method::DELETE, &path, None, None, None).await
    }

    pub async fn list_user_invites(&self) -> Result<Value, AppError> {
        let path = format!("/tailnet/{}/user-invites", self.tailnet());
        self.request(Method::GET, &path, None, None, None).await
    }

    pub async fn create_user_invite(&self, config: Value) -> Result<Value, AppError> {
        let path = format!("/tailnet/{}/user-invites", self.tailnet());
        self.request(Method::POST, &path, Some(config), None, None)
            .await
    }

    pub async fn delete_user_invite(&self, invite_id: &str) -> Result<Value, AppError> {
        let path = format!("/user-invites/{}", encode_segment(invite_id));
        self.request(Method::DELETE, &path, None, None, None).await
    }

    // --- Services (Tailscale VIPServices) ---

    pub async fn list_services(&self) -> Result<Value, AppError> {
        let path = format!("/tailnet/{}/services", self.tailnet());
        self.request(Method::GET, &path, None, None, None).await
    }

    pub async fn get_service(&self, service_name: &str) -> Result<Value, AppError> {
        let path = format!(
            "/tailnet/{}/services/{}",
            self.tailnet(),
            encode_segment(service_name)
        );
        self.request(Method::GET, &path, None, None, None).await
    }

    pub async fn set_service(&self, service_name: &str, config: Value) -> Result<Value, AppError> {
        let path = format!(
            "/tailnet/{}/services/{}",
            self.tailnet(),
            encode_segment(service_name)
        );
        self.request(Method::PUT, &path, Some(config), None, None)
            .await
    }

    pub async fn delete_service(&self, service_name: &str) -> Result<Value, AppError> {
        let path = format!(
            "/tailnet/{}/services/{}",
            self.tailnet(),
            encode_segment(service_name)
        );
        self.request(Method::DELETE, &path, None, None, None).await
    }

    pub async fn list_service_devices(&self, service_name: &str) -> Result<Value, AppError> {
        let path = format!(
            "/tailnet/{}/services/{}/devices",
            self.tailnet(),
            encode_segment(service_name)
        );
        self.request(Method::GET, &path, None, None, None).await
    }

    pub async fn approve_service_device(
        &self,
        service_name: &str,
        device_id: &str,
        approved: bool,
    ) -> Result<Value, AppError> {
        let path = format!(
            "/tailnet/{}/services/{}/device/{}/approved",
            self.tailnet(),
            encode_segment(service_name),
            encode_segment(device_id)
        );
        self.request(
            Method::POST,
            &path,
            Some(json!({ "approved": approved })),
            None,
            None,
        )
        .await
    }
}
