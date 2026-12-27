![Networking / MCP · Tailnet tools](.github/readme.svg)

# Tailscale MCP

**Inspect devices and routes, review access policies and manage a tailnet from an MCP client or your terminal.**

[Configuration](#configuration) · [MCP setup](#mcp-server-mode-stdio--streamable-http) · [Standalone CLI](#standalone-cli-mode) · [Environment template](.env.example)

Use `tailscale-mcp-rust` as a JSON CLI, a local stdio server or a Streamable HTTP endpoint. Start with the default `read` policy to inspect the tailnet before enabling changes.

## Features

- **Dual-Mode Binary**: Run as an MCP server (`stdio` or Streamable HTTP `/mcp` + `/health`) **or** directly from your terminal as a full JSON CLI (`tailscale-mcp-rust <subcommand>`).
- **28 MCP Tools**:
  - **Devices & Routes**: `list_devices`, `get_device`, `device_action`, `manage_device_config` (rename, set IPv4, key expiry, custom posture attributes), `manage_routes`, `manage_device_tags`
  - **Network & Local CLI**: `get_network_status`, `connect_network`, `disconnect_network`, `ping_peer`, `get_version`
  - **ACL, DNS, Keys & Policy**: `manage_acl` (get, validate, preview, update), `manage_dns` (nameservers, MagicDNS, search paths, split DNS, full DNS config), `manage_keys` (list, get, create, delete), `manage_policy_file`, `manage_network_lock`
  - **Users, Contacts, Logs & Posture**: `manage_users` (list, get, approve, suspend, restore, delete, update role), `manage_contacts`, `manage_tailnet_settings`, `manage_logging` (audit logs, network flow logs, logstream status/config), `manage_posture` (posture provider integrations)
  - **Admin, Invites & Services**: `get_tailnet_info`, `manage_file_sharing`, `manage_exit_nodes`, `manage_webhooks` (list, get, create, update, test, rotate secret, delete), `manage_invites` (device & user invites), `manage_services` (Tailscale VIPServices), `get_version_info`
- **4 MCP Resources**:
  - `tailscale://tailnet/summary`
  - `tailscale://devices`
  - `tailscale://devices/{deviceId}` (template)
  - `tailscale://acl/current`
- **2 MCP Prompts**:
  - `diagnose_tailnet_connectivity`
  - `review_acl_change`
- **Security**:
  - Risk-tier gating via `TAILSCALE_ALLOWED_TOOL_RISK` (`read` | `write` | `admin`, defaults to `read`)
  - Constant-time bearer token auth (`MCP_HTTP_BEARER_TOKEN`, min 32 chars) for HTTP transport
  - DNS-rebinding `Host` header validation (`MCP_ALLOWED_HOSTS`) and per-peer IP rate limiting
  - Shell-free CLI execution (`tokio::process::Command`), strict IP/CIDR/hostname validation, and secret redaction

## Configuration

See [`.env.example`](.env.example).

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `TAILSCALE_OAUTH_CLIENT_ID` | OAuth | - | Tailscale OAuth client ID |
| `TAILSCALE_OAUTH_CLIENT_SECRET` | OAuth | - | Tailscale OAuth client secret |
| `TAILSCALE_API_KEY` | Legacy | - | Tailscale API key (`tskey-api-...`), mutually exclusive with OAuth |
| `TAILSCALE_TAILNET` | No | `-` | Tailnet name or `-` for default |
| `TAILSCALE_ALLOWED_TOOL_RISK` | No | `read` | `read`, `write`, or `admin` |
| `TAILSCALE_API_BASE_URL` | No | `https://api.tailscale.com` | HTTPS required except localhost |
| `TAILSCALE_CLI_PATH` | No | `tailscale` | Path to local `tailscale` binary |
| `MCP_TRANSPORT` | No | `stdio` | `stdio` or `http` |
| `MCP_HTTP_BIND_HOST` | No | `127.0.0.1` | HTTP bind host |
| `MCP_HTTP_PORT` | No | `3000` | HTTP bind port |
| `MCP_HTTP_BEARER_TOKEN` | HTTP | - | Bearer token (min 32 chars) for `/mcp` |
| `MCP_ALLOWED_HOSTS` | No | - | Comma-separated extra allowed `Host` headers |
| `LOG_LEVEL` | No | `info` | `tracing` filter level (logged to stderr) |

## Usage

### MCP Server Mode (stdio & Streamable HTTP)

```bash
# Build
cargo build --release

# MCP over stdio (default)
TAILSCALE_OAUTH_CLIENT_ID=... TAILSCALE_OAUTH_CLIENT_SECRET=... ./target/release/tailscale-mcp-rust
# or explicitly:
./target/release/tailscale-mcp-rust serve --stdio

# MCP over Streamable HTTP
MCP_HTTP_BEARER_TOKEN=$(openssl rand -hex 32) \
  TAILSCALE_OAUTH_CLIENT_ID=... TAILSCALE_OAUTH_CLIENT_SECRET=... \
  ./target/release/tailscale-mcp-rust serve --http --host 127.0.0.1 --port 3000
```

### Standalone CLI Mode

Every Tailscale API v2 resource and local CLI helper can also be invoked directly as a JSON CLI:

```bash
# Check auth, tailnet connectivity, and local CLI status
tailscale-mcp-rust diagnose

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
tailscale-mcp-rust local status
```
