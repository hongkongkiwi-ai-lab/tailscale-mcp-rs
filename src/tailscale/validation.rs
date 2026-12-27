use std::net::IpAddr;
use std::sync::LazyLock;

use ipnet::IpNet;
use regex::Regex;

use crate::error::AppError;

const DANGEROUS_CHARS: &[char] = &[
    ';', '&', '|', '`', '$', '(', ')', '{', '}', '[', ']', '<', '>', '\'', '"', '\\', '\n', '\r',
    '\t',
];

static VALID_HOSTNAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$")
        .expect("valid regex")
});

static LOOKS_LIKE_IPV4_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d+(\.\d+)+$").expect("valid regex"));

pub fn is_valid_ip(ip: &str) -> bool {
    ip.parse::<IpAddr>().is_ok()
}

pub fn is_valid_cidr(cidr: &str) -> bool {
    cidr.parse::<IpNet>().is_ok()
}

pub fn validate_target(target: &str) -> Result<(), AppError> {
    if target.is_empty() {
        return Err(AppError::Validation("Invalid target specified".to_string()));
    }
    for ch in DANGEROUS_CHARS {
        if target.contains(*ch) {
            return Err(AppError::Validation(format!(
                "Invalid character '{ch}' in target"
            )));
        }
    }
    if target.contains("--") || target.starts_with('-') || target.contains("..") {
        return Err(AppError::Validation(
            "Target contains invalid characters or format".to_string(),
        ));
    }
    if target.len() > 253 {
        return Err(AppError::Validation("Target too long".to_string()));
    }
    if is_valid_ip(target) {
        return Ok(());
    }
    if LOOKS_LIKE_IPV4_RE.is_match(target) {
        return Err(AppError::Validation(
            "Invalid IPv4 address format".to_string(),
        ));
    }
    if target.contains(':') {
        return Err(AppError::Validation(
            "Invalid IPv6 address format".to_string(),
        ));
    }
    if !VALID_HOSTNAME_RE.is_match(target) {
        return Err(AppError::Validation(
            "Target must be a valid IP address or hostname".to_string(),
        ));
    }
    Ok(())
}

pub fn validate_string_input(input: &str, field_name: &str) -> Result<(), AppError> {
    for ch in DANGEROUS_CHARS {
        if input.contains(*ch) {
            return Err(AppError::Validation(format!(
                "Invalid character '{ch}' in {field_name}"
            )));
        }
    }
    if input.len() > 255 {
        return Err(AppError::Validation(format!("{field_name} too long")));
    }
    Ok(())
}

pub fn validate_routes(routes: &[String]) -> Result<(), AppError> {
    if routes.is_empty() {
        return Err(AppError::Validation(
            "Routes must be a non-empty array".to_string(),
        ));
    }
    for route in routes {
        if !is_valid_cidr(route) {
            return Err(AppError::Validation(format!(
                "Invalid CIDR format: {route}"
            )));
        }
    }
    Ok(())
}
