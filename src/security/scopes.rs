use crate::config::{AppConfig, ToolRisk};
use crate::error::AppError;

pub fn require_risk(config: &AppConfig, required: ToolRisk) -> Result<(), AppError> {
    if config.allowed_tool_risk < required {
        return Err(AppError::RiskLevelDenied(format!(
            "Tool requires '{}' risk level (current TAILSCALE_ALLOWED_TOOL_RISK='{}')",
            required.as_str(),
            config.allowed_tool_risk.as_str()
        )));
    }
    Ok(())
}
