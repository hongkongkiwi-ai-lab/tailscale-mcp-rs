use std::sync::Arc;
#[cfg(feature = "native")]
use std::time::{Duration, Instant};

use serde::Deserialize;
#[cfg(feature = "native")]
use tokio::sync::Mutex;
use tracing::error;

use crate::config::AppConfig;
use crate::error::AppError;
#[cfg(feature = "native")]
use crate::http_backend::ReqwestBackend;
use crate::http_backend::{HttpBackend, HttpRequest};

#[derive(Debug, Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
    #[cfg_attr(not(feature = "native"), allow(dead_code))]
    expires_in: u64,
}

#[cfg(feature = "native")]
#[derive(Debug, Clone)]
struct CachedToken {
    access_token: String,
    expires_at: Instant,
}

#[derive(Clone)]
pub struct OAuthTokenProvider {
    config: Arc<AppConfig>,
    http: Arc<dyn HttpBackend>,
    #[cfg(feature = "native")]
    cache: Arc<Mutex<Option<CachedToken>>>,
}

impl OAuthTokenProvider {
    #[cfg(feature = "native")]
    pub fn new(config: Arc<AppConfig>, http: reqwest::Client) -> Self {
        Self::with_backend(config, Arc::new(ReqwestBackend::new(http)))
    }

    pub fn with_backend(config: Arc<AppConfig>, http: Arc<dyn HttpBackend>) -> Self {
        Self {
            config,
            http,
            #[cfg(feature = "native")]
            cache: Arc::new(Mutex::new(None)),
        }
    }

    pub fn is_configured(&self) -> bool {
        self.config.has_oauth()
    }

    async fn fetch_token(&self) -> Result<OAuthTokenResponse, AppError> {
        let client_id =
            self.config.oauth_client_id.as_deref().ok_or_else(|| {
                AppError::OAuth("OAuth credentials are not configured".to_string())
            })?;
        let client_secret =
            self.config.oauth_client_secret.as_deref().ok_or_else(|| {
                AppError::OAuth("OAuth credentials are not configured".to_string())
            })?;

        let url = format!("{}/api/v2/oauth/token", self.config.api_base_url);
        let form_body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", client_id)
            .append_pair("client_secret", client_secret)
            .finish();

        let resp = self
            .http
            .send(HttpRequest {
                method: "POST".to_string(),
                url,
                headers: vec![(
                    "Content-Type".to_string(),
                    "application/x-www-form-urlencoded".to_string(),
                )],
                body: Some(form_body.into_bytes()),
            })
            .await
            .map_err(|e| AppError::OAuth(format!("OAuth token request error: {e}")))?;

        if !(200..300).contains(&resp.status) {
            let status = resp.status;
            error!(status, "OAuth token request failed");
            return Err(AppError::OAuth(format!(
                "OAuth token request failed: HTTP {status}"
            )));
        }

        serde_json::from_slice(&resp.body)
            .map_err(|e| AppError::OAuth(format!("Invalid OAuth token response: {e}")))
    }

    #[cfg(feature = "native")]
    pub async fn get_access_token(&self) -> Result<String, AppError> {
        let mut guard = self.cache.lock().await;
        if let Some(ref cached) = *guard
            && Instant::now() + Duration::from_secs(60) < cached.expires_at
        {
            return Ok(cached.access_token.clone());
        }

        let token = self.fetch_token().await?;
        let expires_at = Instant::now() + Duration::from_secs(token.expires_in);
        let access_token = token.access_token;
        *guard = Some(CachedToken {
            access_token: access_token.clone(),
            expires_at,
        });
        Ok(access_token)
    }

    #[cfg(not(feature = "native"))]
    pub async fn get_access_token(&self) -> Result<String, AppError> {
        let token = self.fetch_token().await?;
        Ok(token.access_token)
    }
}
