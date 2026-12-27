# Pure-WASM Cloudflare Worker (`tailscale-mcp`)

Stateless Streamable HTTP MCP server compiled directly to `wasm32-unknown-unknown` using `workers-rs`, reusing the core `tailscale-mcp-rust` API v2 client and OAuth provider with Cloudflare `fetch` as its `HttpBackend`.

## Endpoints

- `GET /health` — liveness probe (`200 OK`, no auth required)
- `POST /mcp` (and `POST /`) — Streamable HTTP JSON-RPC 2.0 endpoint exposing all 28 Tailscale MCP tools, 3 resources, 1 resource template, and 2 prompts
- `DELETE /mcp` (and `DELETE /`) — stateless session termination (`200 OK`)
- `OPTIONS *` — CORS preflight (`204 No Content`)

> Note: Local-CLI-only tools (`connect_network`, `disconnect_network`, `ping_peer`, and local exit-node `set`/`clear`) return a clear error in Workers because there is no local `tailscale` binary in the isolate. All Tailscale API v2 tools work natively.

## Build & Deploy

```bash
# Requires Rust with wasm32-unknown-unknown target and worker-build@0.8.0
rustup target add wasm32-unknown-unknown
cargo install worker-build@0.8.0

cd worker
./build.sh

# Configure Tailscale credentials (choose OAuth OR API key)
npx wrangler secret put TAILSCALE_OAUTH_CLIENT_ID
npx wrangler secret put TAILSCALE_OAUTH_CLIENT_SECRET
# OR:
# npx wrangler secret put TAILSCALE_API_KEY

# Optional: protect /mcp with Bearer token or X-API-Key
npx wrangler secret put MCP_API_KEY

# Optional vars: TAILSCALE_TAILNET (default: -), TAILSCALE_ALLOWED_TOOL_RISK (read|write|admin, default: read)
npx wrangler deploy
```

## Local Dev Server

```bash
npx wrangler dev --port 8787
curl http://localhost:8787/health
```
