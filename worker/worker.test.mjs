import test from "node:test";
import assert from "node:assert/strict";
import { createHandler, TOOL_DEFINITIONS } from "./src/index.js";

function makeRequest(path, { method = "POST", body, headers = {} } = {}) {
  return new Request(`https://worker.example${path}`, {
    method,
    headers: {
      ...(body !== undefined ? { "content-type": "application/json" } : {}),
      ...headers,
    },
    body: body !== undefined ? (typeof body === "string" ? body : JSON.stringify(body)) : undefined,
  });
}

test("GET /health returns ok", async () => {
  const handler = createHandler();
  const res = await handler.fetch(makeRequest("/health", { method: "GET" }), {});
  assert.equal(res.status, 200);
  const json = await res.json();
  assert.equal(json.status, "ok");
  assert.equal(json.server, "tailscale-mcp-rust");
});

test("POST /mcp enforces optional MCP_TOKEN Bearer auth", async () => {
  const handler = createHandler();
  const env = { MCP_TOKEN: "secret-mcp-token", TAILSCALE_API_KEY: "tskey-api-test" };

  const missing = await handler.fetch(
    makeRequest("/mcp", { body: { jsonrpc: "2.0", id: 1, method: "ping" } }),
    env
  );
  assert.equal(missing.status, 401);

  const wrong = await handler.fetch(
    makeRequest("/mcp", {
      body: { jsonrpc: "2.0", id: 1, method: "ping" },
      headers: { authorization: "Bearer wrong-token" },
    }),
    env
  );
  assert.equal(wrong.status, 401);

  const valid = await handler.fetch(
    makeRequest("/mcp", {
      body: { jsonrpc: "2.0", id: 1, method: "ping" },
      headers: { authorization: "Bearer secret-mcp-token" },
    }),
    env
  );
  assert.equal(valid.status, 200);
  const body = await valid.json();
  assert.deepEqual(body, { jsonrpc: "2.0", id: 1, result: {} });
});

test("initialize and notifications/initialized", async () => {
  const handler = createHandler();
  const initRes = await handler.fetch(
    makeRequest("/mcp", {
      body: {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: { protocolVersion: "2025-03-26" },
      },
    }),
    {}
  );
  assert.equal(initRes.status, 200);
  const initJson = await initRes.json();
  assert.equal(initJson.result.protocolVersion, "2025-03-26");
  assert.equal(initJson.result.serverInfo.name, "tailscale-mcp-rust");
  assert.ok(initJson.result.capabilities.tools);

  const notifRes = await handler.fetch(
    makeRequest("/mcp", {
      body: { jsonrpc: "2.0", method: "notifications/initialized" },
    }),
    {}
  );
  assert.equal(notifRes.status, 202);
});

test("tools/list exposes all 28 Tailscale MCP tools", async () => {
  const handler = createHandler();
  const res = await handler.fetch(
    makeRequest("/mcp", { body: { jsonrpc: "2.0", id: 2, method: "tools/list" } }),
    {}
  );
  assert.equal(res.status, 200);
  const json = await res.json();
  assert.equal(json.result.tools.length, 28);
  assert.equal(json.result.tools.length, TOOL_DEFINITIONS.length);
  const names = new Set(json.result.tools.map((t) => t.name));
  for (const expected of [
    "list_devices",
    "get_device",
    "device_action",
    "manage_routes",
    "manage_acl",
    "manage_dns",
    "manage_keys",
    "manage_webhooks",
    "manage_device_tags",
    "manage_services",
  ]) {
    assert.ok(names.has(expected), `missing tool ${expected}`);
  }
});

test("mocked tools/call: list_devices with API key and risk enforcement", async () => {
  const calls = [];
  const mockFetch = async (url, init) => {
    calls.push({ url, method: init.method, headers: init.headers, body: init.body });
    return new Response(
      JSON.stringify({
        devices: [
          {
            id: "dev-1",
            name: "node1.ts.net",
            online: true,
            advertisedRoutes: ["10.0.0.0/24"],
            enabledRoutes: ["10.0.0.0/24"],
          },
          {
            id: "dev-2",
            name: "node2.ts.net",
            online: false,
            advertisedRoutes: [],
            enabledRoutes: [],
          },
        ],
      }),
      { status: 200, headers: { "content-type": "application/json" } }
    );
  };

  const handler = createHandler({ fetchImpl: mockFetch });
  const env = {
    TAILSCALE_API_KEY: "tskey-api-mock",
    TAILSCALE_TAILNET: "example.com",
    TAILSCALE_ALLOWED_TOOL_RISK: "read",
  };

  const res = await handler.fetch(
    makeRequest("/mcp", {
      body: {
        jsonrpc: "2.0",
        id: 10,
        method: "tools/call",
        params: {
          name: "list_devices",
          arguments: { includeRoutes: false, includeOffline: false },
        },
      },
    }),
    env
  );
  assert.equal(res.status, 200);
  const json = await res.json();
  assert.equal(json.result.isError, undefined);
  assert.equal(json.result.structuredContent.devices.length, 1);
  assert.equal(json.result.structuredContent.devices[0].id, "dev-1");
  assert.equal(json.result.structuredContent.devices[0].advertisedRoutes, undefined);
  assert.equal(calls[0].url, "https://api.tailscale.com/api/v2/tailnet/example.com/devices");
  assert.equal(calls[0].headers.authorization, "Bearer tskey-api-mock");

  // Write tool denied under read risk
  const denied = await handler.fetch(
    makeRequest("/mcp", {
      body: {
        jsonrpc: "2.0",
        id: 11,
        method: "tools/call",
        params: {
          name: "manage_routes",
          arguments: { deviceId: "dev-1", routes: ["10.1.0.0/16"], enable: true },
        },
      },
    }),
    env
  );
  const deniedJson = await denied.json();
  assert.equal(deniedJson.result.isError, true);
  assert.equal(deniedJson.result.structuredContent.error.code, "risk_level_denied");
});

test("mocked tools/call: OAuth client credentials and write/admin operations", async () => {
  const calls = [];
  const mockFetch = async (url, init) => {
    calls.push({ url, method: init.method, headers: init.headers, body: init.body });
    if (url.endsWith("/api/v2/oauth/token")) {
      return new Response(JSON.stringify({ access_token: "oauth-tok-123", expires_in: 3600 }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (url.endsWith("/api/v2/device/dev-9/routes") && init.method === "GET") {
      return new Response(JSON.stringify({ enabledRoutes: ["10.0.0.0/24"] }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (url.endsWith("/api/v2/device/dev-9/routes") && init.method === "POST") {
      return new Response(JSON.stringify({ enabledRoutes: ["10.0.0.0/24", "192.168.1.0/24"] }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (url.endsWith("/api/v2/device/dev-9") && init.method === "DELETE") {
      return new Response(null, { status: 200 });
    }
    return new Response("not found", { status: 404 });
  };

  const handler = createHandler({ fetchImpl: mockFetch });
  const env = {
    TAILSCALE_OAUTH_CLIENT_ID: "cid-1",
    TAILSCALE_OAUTH_CLIENT_SECRET: "csec-1",
    TAILSCALE_TAILNET: "-",
    TAILSCALE_ALLOWED_TOOL_RISK: "admin",
  };

  const routeRes = await handler.fetch(
    makeRequest("/mcp", {
      body: {
        jsonrpc: "2.0",
        id: 20,
        method: "tools/call",
        params: {
          name: "manage_routes",
          arguments: { deviceId: "dev-9", routes: ["192.168.1.0/24"], enable: true },
        },
      },
    }),
    env
  );
  const routeJson = await routeRes.json();
  assert.equal(routeJson.result.isError, undefined);
  assert.match(routeJson.result.structuredContent.message, /Enabled routes/);
  assert.equal(calls[0].url, "https://api.tailscale.com/api/v2/oauth/token");
  assert.equal(calls[1].headers.authorization, "Bearer oauth-tok-123");
  assert.deepEqual(JSON.parse(calls[2].body), { routes: ["10.0.0.0/24", "192.168.1.0/24"] });

  const delRes = await handler.fetch(
    makeRequest("/mcp", {
      body: {
        jsonrpc: "2.0",
        id: 21,
        method: "tools/call",
        params: {
          name: "device_action",
          arguments: { deviceId: "dev-9", action: "delete" },
        },
      },
    }),
    env
  );
  const delJson = await delRes.json();
  assert.equal(delJson.result.isError, undefined);
  assert.match(delJson.result.structuredContent.message, /delete on dev-9/);
});

test("mocked resources/read and error redaction", async () => {
  const mockFetch = async (url) => {
    if (url.endsWith("/acl")) {
      return new Response("// HuJSON ACL\n{\"acls\": []}", {
        status: 200,
        headers: { "content-type": "application/hujson" },
      });
    }
    return new Response("failed using tskey-api-secret123", { status: 500 });
  };
  const handler = createHandler({ fetchImpl: mockFetch });
  const env = { TAILSCALE_API_KEY: "tskey-api-secret123" };

  const res = await handler.fetch(
    makeRequest("/mcp", {
      body: {
        jsonrpc: "2.0",
        id: 30,
        method: "resources/read",
        params: { uri: "tailscale://acl/current" },
      },
    }),
    env
  );
  const json = await res.json();
  assert.equal(json.result.contents[0].mimeType, "application/hujson");
  assert.match(json.result.contents[0].text, /HuJSON ACL/);

  const errRes = await handler.fetch(
    makeRequest("/mcp", {
      body: {
        jsonrpc: "2.0",
        id: 31,
        method: "tools/call",
        params: { name: "get_device", arguments: { deviceId: "missing" } },
      },
    }),
    env
  );
  const errJson = await errRes.json();
  assert.equal(errJson.result.isError, true);
  assert.doesNotMatch(errJson.result.structuredContent.error.message, /tskey-api-secret123/);
  assert.match(errJson.result.structuredContent.error.message, /\[REDACTED\]/);
});
