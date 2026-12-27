---
name: tailscale-mcp-rust
description: Manage Tailscale tailnets, devices, subnet routes, exit nodes, DNS, ACLs, auth keys, webhooks, users, posture integrations, invites, and VIPServices via CLI or MCP (stdio, Streamable HTTP, or Cloudflare Workers).
---

# Tailscale CLI & MCP (`tailscale-mcp-rust`)

`tailscale-mcp-rust` manages Tailscale tailnets via the Tailscale API v2 and optional local `tailscale` CLI. It runs as a JSON CLI (`tailscale-mcp-rust <subcommand>`), a local stdio MCP server, a Streamable HTTP MCP server, or a pure-WASM Cloudflare Worker.

## Installation

Build and install from source:

```bash
cargo install --git https://github.com/hongkongkiwi-ai-lab/tailscale-mcp-rust --locked
```

Or build locally:

```bash
cargo build --release
# Binary: ./target/release/tailscale-mcp-rust
```

## Configuration & Environment Variables

Configure either OAuth client credentials (recommended) or an API key:

| Env Var | Default | Description |
| --- | --- | --- |
| `TAILSCALE_OAUTH_CLIENT_ID` | unset | Tailscale OAuth client ID (paired with `TAILSCALE_OAUTH_CLIENT_SECRET`) |
| `TAILSCALE_OAUTH_CLIENT_SECRET` | unset | Tailscale OAuth client secret |
| `TAILSCALE_API_KEY` | unset | Legacy Tailscale API key (`tskey-api-...`), mutually exclusive with OAuth |
| `TAILSCALE_TAILNET` | `-` | Tailnet name or `-` for default tailnet |
| `TAILSCALE_ALLOWED_TOOL_RISK` | `read` | Risk-tier gate: `read`, `write`, or `admin` |
| `TAILSCALE_API_BASE_URL` | `https://api.tailscale.com` | Override Tailscale API base URL (HTTPS required except localhost) |
| `TAILSCALE_CLI_PATH` | `tailscale` | Path to local `tailscale` binary |
| `MCP_TRANSPORT` | `stdio` | Default MCP transport (`stdio` or `http`) |
| `MCP_HTTP_BIND_HOST` | `127.0.0.1` | Bind host for `--http` mode |
| `MCP_HTTP_PORT` | `3000` | Bind port for `--http` mode |
| `MCP_HTTP_BEARER_TOKEN` | unset | Bearer token (min 32 chars) required for `--http` mode |
| `MCP_API_KEY` | unset | Optional Bearer / `X-API-Key` auth for Cloudflare Worker mode |
| `MCP_ALLOWED_HOSTS` | unset | Comma-separated extra allowed `Host` headers for HTTP mode |
| `LOG_LEVEL` | `info` | Tracing filter level (logged to stderr) |

## CLI Usage

```bash
# Connectivity diagnostics & status
tailscale-mcp-rust diagnose
tailscale-mcp-rust local status

# Devices, routes, tags, rename, IP, posture attributes
tailscale-mcp-rust devices list --include-routes
tailscale-mcp-rust devices get <device_id>
tailscale-mcp-rust devices rename <device_id> new-hostname

# Users, contacts, tailnet settings
tailscale-mcp-rust users list
tailscale-mcp-rust tailnet info
tailscale-mcp-rust tailnet settings
tailscale-mcp-rust tailnet contacts

# DNS, ACLs, auth keys, webhooks, logs, posture, invites, services
tailscale-mcp-rust dns config
tailscale-mcp-rust dns split-dns
tailscale-mcp-rust acl get
tailscale-mcp-rust keys list
tailscale-mcp-rust webhooks list
tailscale-mcp-rust logs audit --start 2026-01-01T00:00:00Z --end 2026-01-02T00:00:00Z
tailscale-mcp-rust posture list
tailscale-mcp-rust invites list-user
tailscale-mcp-rust services list
```

## MCP Server Usage

### Stdio (local MCP clients)

```bash
tailscale-mcp-rust --stdio
```

Client config:

```json
{
  "mcpServers": {
    "tailscale": {
      "command": "tailscale-mcp-rust",
      "args": ["--stdio"],
      "env": {
        "TAILSCALE_OAUTH_CLIENT_ID": "...",
        "TAILSCALE_OAUTH_CLIENT_SECRET": "...",
        "TAILSCALE_ALLOWED_TOOL_RISK": "read"
      }
    }
  }
}
```

### Streamable HTTP (self-hosted)

```bash
MCP_HTTP_BEARER_TOKEN=$(openssl rand -hex 32) \
  tailscale-mcp-rust --http --host 127.0.0.1 --port 3000
```

### Cloudflare Worker (pure Rust WASM)

Deploy `worker/` with `cd worker && npx wrangler deploy` after setting `TAILSCALE_OAUTH_CLIENT_ID` + `TAILSCALE_OAUTH_CLIENT_SECRET` (or `TAILSCALE_API_KEY`) and optional `MCP_API_KEY`. Connect MCP clients to `https://<worker-name>.<account>.workers.dev/mcp`.

## Tools (28), Resources (3 + 1 template), and Prompts (2)

- **Devices & Routes**: `list_devices`, `get_device`, `device_action`, `manage_device_config`, `manage_routes`, `manage_device_tags`
- **Network & Local CLI**: `get_network_status`, `connect_network`, `disconnect_network`, `ping_peer`, `get_version`
- **DNS, ACL & Keys**: `manage_dns`, `manage_acl`, `manage_policy_file`, `manage_keys`, `manage_network_lock`
- **Admin, Logs & Services**: `manage_users`, `manage_contacts`, `manage_tailnet_settings`, `manage_logging`, `manage_posture`, `get_tailnet_info`, `manage_file_sharing`, `manage_exit_nodes`, `manage_webhooks`, `manage_invites`, `manage_services`, `get_version_info`
- **Resources**: `tailscale://tailnet/summary`, `tailscale://devices`, `tailscale://devices/{deviceId}`, `tailscale://acl/current`
- **Prompts**: `diagnose_tailnet_connectivity`, `review_acl_change`
