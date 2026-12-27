# tailscale-mcp-rust

Pure-Rust Model Context Protocol (MCP) server for Tailscale — full Tailscale API v2 + local CLI integration over **stdio** and **Streamable HTTP**.

## Features

- **19 MCP Tools**:
  - **Devices & Routes**: `list_devices`, `device_action`, `manage_routes`
  - **Network & CLI**: `get_network_status`, `connect_network`, `disconnect_network`, `ping_peer`, `get_version`
  - **ACL, DNS, Keys & Policy**: `manage_acl`, `manage_dns`, `manage_keys`, `manage_policy_file`, `manage_network_lock`
  - **Admin**: `get_tailnet_info`, `manage_file_sharing`, `manage_exit_nodes`, `manage_webhooks`, `manage_device_tags`, `get_version_info`
- **4 MCP Resources**:
  - `tailscale://tailnet/summary`
  - `tailscale://devices`
  - `tailscale://devices/{deviceId}` (template)
  - `tailscale://acl/current`
- **2 MCP Prompts**:
  - `diagnose_tailnet_connectivity`
  - `review_acl_change`
- **Security**:
  - Risk-tier gating via `TAILSCALE_ALLOWED_TOOL_RISK` (`read` default, `write`, `admin`)
  - OAuth 2.0 client credentials with automatic token caching & refresh (or legacy `TAILSCALE_API_KEY`)
  - Constant-time Bearer token auth, DNS-rebinding `Host` header validation, and per-IP rate limiting (120 req/min) for HTTP transport
  - Shell-free CLI execution (`tokio::process::Command`), strict IP/CIDR/hostname validation, and secret redaction

## Configuration

See [`.env.example`](.env.example).

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `TAILSCALE_OAUTH_CLIENT_ID` | OAuth | — | Tailscale OAuth client ID |
| `TAILSCALE_OAUTH_CLIENT_SECRET` | OAuth | — | Tailscale OAuth client secret |
| `TAILSCALE_API_KEY` | Legacy | — | Tailscale API key (`tskey-api-...`) |
| `TAILSCALE_TAILNET` | No | `-` | Tailnet name or `-` for default |
| `TAILSCALE_ALLOWED_TOOL_RISK` | No | `read` | `read`, `write`, or `admin` |
| `TAILSCALE_API_BASE_URL` | No | `https://api.tailscale.com` | API base URL (HTTPS required except loopback) |
| `TAILSCALE_CLI_PATH` | No | `tailscale` | Path to local `tailscale` CLI binary |
| `MCP_TRANSPORT` | No | `stdio` | `stdio` or `http` |
| `MCP_HTTP_BIND_HOST` | No | `127.0.0.1` | HTTP bind host |
| `MCP_HTTP_PORT` | No | `3000` | HTTP bind port |
| `MCP_HTTP_BEARER_TOKEN` | HTTP | — | Bearer token (min 32 chars) for `/mcp` |
| `MCP_ALLOWED_HOSTS` | No | — | Comma-separated extra allowed `Host` headers |
| `LOG_LEVEL` | No | `info` | `tracing` filter level (logged to stderr) |

## Build & Run

```bash
cargo build --release

# Stdio transport (default)
TAILSCALE_OAUTH_CLIENT_ID=... TAILSCALE_OAUTH_CLIENT_SECRET=... ./target/release/tailscale-mcp-rust

# Streamable HTTP transport
MCP_HTTP_BEARER_TOKEN=$(openssl rand -hex 32) \
TAILSCALE_OAUTH_CLIENT_ID=... TAILSCALE_OAUTH_CLIENT_SECRET=... \
./target/release/tailscale-mcp-rust --http --host 127.0.0.1 --port 3000
```
