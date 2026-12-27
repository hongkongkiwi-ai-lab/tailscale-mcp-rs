# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately via GitHub Security Advisories on this repository instead of opening a public issue.

## Security Model

- **Risk-tier gating:** `TAILSCALE_ALLOWED_TOOL_RISK` defaults to `read`. Set `write` or `admin` explicitly only when needed.
- **Credentials:** Prefer Tailscale OAuth2 client credentials (`TAILSCALE_OAUTH_CLIENT_ID` / `TAILSCALE_OAUTH_CLIENT_SECRET`) with least-privilege scopes over legacy `tskey-api-*` keys.
- **HTTP transport:** Requires a minimum 32-character `MCP_HTTP_BEARER_TOKEN` (verified in constant time), enforces DNS-rebinding `Host` allowlisting, and rate-limits by peer address.
- **Secret redaction:** Auth keys, API keys, OAuth secrets, and bearer tokens are redacted from logs, errors, and CLI output.
