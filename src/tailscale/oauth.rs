use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Deserialize;
use tokio::sync::Mutex;
use tracing::error;

use crate::config::AppConfig;
use crate::error::AppError;

#[derive(Debug, Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
    expires_in: u64,
}

#[derive(Debug, Clone)]
struct CachedToken {
    access_token: String,
    expires_at: Instant,
}

#[derive(Clone)]
pub struct OAuthTokenProvider {
    config: Arc<AppConfig>,
    http: reqwest::Client,
    cache: Arc<Mutex<Option<CachedToken>>>,
}

impl OAuthTokenProvider {
    pub fn new(config: Arc<AppConfig>, http: reqwest::Client) -> Self {
        Self {
            config,
            http,
            cache: Arc::new(Mutex::new(None)),
        }
    }

    pub fn is_configured(&self) -> bool {
        self.config.has_oauth()
    }

    pub async fn get_access_token(&self) -> Result<String, AppError> {
        let mut guard = self.cache.lock().await;
        if let Some(ref cached) = *guard
            && Instant::now() + Duration::from_secs(60) < cached.expires_at
        {
            return Ok(cached.access_token.clone());
        }

        let client_id = self
            .config
            .oauth_client_id
            .as_deref()
            .ok_or_else(|| AppError::OAuth("OAuth credentials are not configured".to_string()))?;
        let client_secret = self
            .config
            .oauth_client_secret
            .as_deref()
            .ok_or_else(|| AppError::OAuth("OAuth credentials are not configured".to_string()))?;

        let url = format!("{}/api/v2/oauth/token", self.config.api_base_url);
        let resp = self
            .http
            .post(&url)
            .form(&[("client_id", client_id), ("client_secret", client_secret)])
            .send()
            .await
            .map_err(|e| AppError::OAuth(format!("OAuth token request error: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            error!(status, "OAuth token request failed");
            return Err(AppError::OAuth(format!(
                "OAuth token request failed: HTTP {status}"
            )));
        }

        let token: OAuthTokenResponse = resp
            .json()
            .await
            .map_err(|e| AppError::OAuth(format!("Invalid OAuth token response: {e}")))?;

        let expires_at = Instant::now() + Duration::from_secs(token.expires_in);
        let access_token = token.access_token;
        *guard = Some(CachedToken {
            access_token: access_token.clone(),
            expires_at,
        });
        Ok(access_token)
    }
}
