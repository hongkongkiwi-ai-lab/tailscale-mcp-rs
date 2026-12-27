use std::sync::LazyLock;

use regex::Regex;

static TSKEY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"tskey-[A-Za-z0-9_-]+").expect("valid regex"));
static BEARER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/-]+=*").expect("valid regex"));
static AUTHKEY_FLAG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(--authkey(?:=|\s+))\S+").expect("valid regex"));
static SECRET_KV_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)((?:apiKey|authKey|accessToken|clientSecret|authorization)["']?\s*[:=]\s*["']?)[^\s"',}]+"#)
        .expect("valid regex")
});

/// Redact Tailscale API keys, OAuth secrets, Bearer tokens, and authkey flags from strings.
pub fn redact(input: &str) -> String {
    let s = TSKEY_RE.replace_all(input, "[REDACTED]");
    let s = BEARER_RE.replace_all(&s, "${1}[REDACTED]");
    let s = AUTHKEY_FLAG_RE.replace_all(&s, "${1}[REDACTED]");
    let s = SECRET_KV_RE.replace_all(&s, "${1}[REDACTED]");
    s.into_owned()
}
