const SERVER_NAME = "tailscale-mcp-rust";
const SERVER_VERSION = "1.0.0";
const SUPPORTED_PROTOCOL_VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"];

const RISK_LEVELS = {
  read: 1,
  write: 2,
  admin: 3,
};

const oauthCache = new Map();

function constantTimeEquals(a, b) {
  const enc = new TextEncoder();
  const aBytes = enc.encode(a);
  const bBytes = enc.encode(b);
  if (aBytes.length !== bBytes.length) return false;
  let diff = 0;
  for (let i = 0; i < aBytes.length; i += 1) {
    diff |= aBytes[i] ^ bBytes[i];
  }
  return diff === 0;
}

function isAuthorized(request, env) {
  const expected = String(env.MCP_TOKEN || env.MCP_HTTP_BEARER_TOKEN || "").trim();
  if (!expected) return true;
  const auth = request.headers.get("authorization") || "";
  if (auth.startsWith("Bearer ") || auth.startsWith("bearer ")) {
    const token = auth.slice(7).trim();
    return constantTimeEquals(token, expected);
  }
  return false;
}

function redactSecrets(input) {
  return String(input || "")
    .replace(/tskey-[A-Za-z0-9-]+/g, "[REDACTED]")
    .replace(/(Bearer\s+)[A-Za-z0-9._-]+/gi, "$1[REDACTED]")
    .replace(/(client_secret=)[^\s&]+/gi, "$1[REDACTED]");
}

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function rpcOk(id, result) {
  return { jsonrpc: "2.0", id, result };
}

function rpcErr(id, code, message, data) {
  const error = { code, message };
  if (data !== undefined) error.data = data;
  return { jsonrpc: "2.0", id, error };
}

function toolOk(data) {
  return {
    content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
    structuredContent: data,
  };
}

function toolErr(error) {
  const code = error?.code || "internal_error";
  const message = redactSecrets(error?.message || String(error));
  const payload = { error: { code, message } };
  return {
    content: [{ type: "text", text: JSON.stringify(payload) }],
    structuredContent: payload,
    isError: true,
  };
}

class AppError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

function parseAllowedRisk(env) {
  const raw = String(env.TAILSCALE_ALLOWED_TOOL_RISK || "read")
    .trim()
    .toLowerCase();
  if (!(raw in RISK_LEVELS)) {
    throw new AppError(
      "config_error",
      `Invalid TAILSCALE_ALLOWED_TOOL_RISK '${raw}': expected read, write, or admin`
    );
  }
  return raw;
}

function requireRisk(env, required) {
  const current = parseAllowedRisk(env);
  if (RISK_LEVELS[current] < RISK_LEVELS[required]) {
    throw new AppError(
      "risk_level_denied",
      `Tool requires '${required}' risk level (current TAILSCALE_ALLOWED_TOOL_RISK='${current}')`
    );
  }
}

function validateApiBaseUrl(rawUrl) {
  const base = String(rawUrl || "https://api.tailscale.com")
    .trim()
    .replace(/\/+$/, "");
  let parsed;
  try {
    parsed = new URL(base);
  } catch {
    throw new AppError("config_error", `Invalid TAILSCALE_API_BASE_URL '${base}'`);
  }
  const host = parsed.hostname.toLowerCase();
  const isLocal = host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]";
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLocal)) {
    throw new AppError(
      "config_error",
      `TAILSCALE_API_BASE_URL must use https (http allowed only for localhost/loopback)`
    );
  }
  return base;
}

function encodeSeg(value) {
  return encodeURIComponent(String(value));
}

function requireNonEmpty(value, fieldName) {
  const s = typeof value === "string" ? value.trim() : "";
  if (!s) {
    throw new AppError("validation_error", `${fieldName} must not be empty`);
  }
  return s;
}

function requireObject(value, message) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new AppError("validation_error", message);
  }
  return value;
}

class TailscaleApiClient {
  constructor(env, fetchImpl = fetch) {
    this.env = env;
    this.fetch = fetchImpl;
    this.baseUrl = validateApiBaseUrl(env.TAILSCALE_API_BASE_URL);
    this.tailnetRaw = String(env.TAILSCALE_TAILNET || "-").trim() || "-";
    this.apiKey = String(env.TAILSCALE_API_KEY || "").trim() || null;
    this.oauthClientId = String(env.TAILSCALE_OAUTH_CLIENT_ID || "").trim() || null;
    this.oauthClientSecret = String(env.TAILSCALE_OAUTH_CLIENT_SECRET || "").trim() || null;
    if ((this.oauthClientId && !this.oauthClientSecret) || (!this.oauthClientId && this.oauthClientSecret)) {
      throw new AppError(
        "config_error",
        "Set both TAILSCALE_OAUTH_CLIENT_ID and TAILSCALE_OAUTH_CLIENT_SECRET"
      );
    }
    if (!this.apiKey && !this.oauthClientId) {
      throw new AppError(
        "config_error",
        "Set OAuth credentials (TAILSCALE_OAUTH_CLIENT_ID + TAILSCALE_OAUTH_CLIENT_SECRET) or TAILSCALE_API_KEY"
      );
    }
  }

  get tailnet() {
    return encodeSeg(this.tailnetRaw);
  }

  async getAuthHeader() {
    if (this.apiKey) {
      return `Bearer ${this.apiKey}`;
    }
    const cacheKey = `${this.baseUrl}::${this.oauthClientId}`;
    const cached = oauthCache.get(cacheKey);
    if (cached && Date.now() + 60_000 < cached.expiresAt) {
      return `Bearer ${cached.accessToken}`;
    }
    const body = new URLSearchParams({
      client_id: this.oauthClientId,
      client_secret: this.oauthClientSecret,
    });
    const resp = await this.fetch(`${this.baseUrl}/api/v2/oauth/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: body.toString(),
    });
    if (!resp.ok) {
      throw new AppError("oauth_error", `OAuth token request failed: HTTP ${resp.status}`);
    }
    const token = await resp.json();
    if (!token || typeof token.access_token !== "string") {
      throw new AppError("oauth_error", "Invalid OAuth token response");
    }
    const expiresIn = Number(token.expires_in || 3600);
    oauthCache.set(cacheKey, {
      accessToken: token.access_token,
      expiresAt: Date.now() + expiresIn * 1000,
    });
    return `Bearer ${token.access_token}`;
  }

  async request(method, path, { jsonBody, rawBody, accept } = {}) {
    const auth = await this.getAuthHeader();
    const url = `${this.baseUrl}/api/v2${path}`;
    const headers = {
      authorization: auth,
      accept: accept || "application/json",
      "user-agent": `${SERVER_NAME}/${SERVER_VERSION}`,
    };
    let body;
    if (rawBody !== undefined) {
      headers["content-type"] = rawBody.contentType;
      body = rawBody.data;
    } else if (jsonBody !== undefined) {
      headers["content-type"] = "application/json";
      body = JSON.stringify(jsonBody);
    }

    const resp = await this.fetch(url, { method, headers, body });
    const contentType = resp.headers.get("content-type") || "";
    const text = await resp.text();
    if (!resp.ok) {
      let message = `HTTP ${resp.status}`;
      try {
        const parsed = JSON.parse(text);
        if (parsed && typeof parsed.message === "string") {
          message = parsed.message;
        }
      } catch {
        if (text) message = text;
      }
      throw new AppError("tailscale_api_error", `Tailscale API error (${resp.status}): ${message}`);
    }
    if (!text) return null;
    if (contentType.includes("application/json")) {
      try {
        return JSON.parse(text);
      } catch {
        return text;
      }
    }
    try {
      return JSON.parse(text);
    } catch {
      return text;
    }
  }

  async listDevices(includeRoutes = false, includeOffline = true) {
    const path = includeRoutes
      ? `/tailnet/${this.tailnet}/devices?fields=all`
      : `/tailnet/${this.tailnet}/devices`;
    const data = await this.request("GET", path);
    let devices = Array.isArray(data?.devices) ? data.devices : [];
    if (!includeOffline) {
      devices = devices.filter((d) => d?.online !== false);
    }
    if (!includeRoutes) {
      devices = devices.map((d) => {
        const copy = { ...d };
        delete copy.advertisedRoutes;
        delete copy.enabledRoutes;
        return copy;
      });
    }
    return devices;
  }

  getDevice(deviceId) {
    return this.request("GET", `/device/${encodeSeg(deviceId)}`);
  }

  setDeviceAuthorized(deviceId, authorized) {
    return this.request("POST", `/device/${encodeSeg(deviceId)}/authorized`, {
      jsonBody: { authorized },
    });
  }

  deleteDevice(deviceId) {
    return this.request("DELETE", `/device/${encodeSeg(deviceId)}`);
  }

  expireDeviceKey(deviceId) {
    return this.request("POST", `/device/${encodeSeg(deviceId)}/expire`);
  }

  getDeviceRoutes(deviceId) {
    return this.request("GET", `/device/${encodeSeg(deviceId)}/routes`);
  }

  setDeviceRoutes(deviceId, routes) {
    return this.request("POST", `/device/${encodeSeg(deviceId)}/routes`, {
      jsonBody: { routes },
    });
  }

  setDeviceTags(deviceId, tags) {
    return this.request("POST", `/device/${encodeSeg(deviceId)}/tags`, {
      jsonBody: { tags },
    });
  }

  setDeviceName(deviceId, name) {
    return this.request("POST", `/device/${encodeSeg(deviceId)}/name`, {
      jsonBody: { name },
    });
  }

  setDeviceIp(deviceId, ipv4) {
    return this.request("POST", `/device/${encodeSeg(deviceId)}/ip`, {
      jsonBody: { ipv4 },
    });
  }

  setDeviceKeyExpiry(deviceId, keyExpiryDisabled) {
    return this.request("POST", `/device/${encodeSeg(deviceId)}/key`, {
      jsonBody: { keyExpiryDisabled },
    });
  }

  getDevicePostureAttributes(deviceId) {
    return this.request("GET", `/device/${encodeSeg(deviceId)}/attributes`);
  }

  setDevicePostureAttribute(deviceId, key, value) {
    return this.request("POST", `/device/${encodeSeg(deviceId)}/attributes/${encodeSeg(key)}`, {
      jsonBody: { value },
    });
  }

  deleteDevicePostureAttribute(deviceId, key) {
    return this.request("DELETE", `/device/${encodeSeg(deviceId)}/attributes/${encodeSeg(key)}`);
  }

  getAcl() {
    return this.request("GET", `/tailnet/${this.tailnet}/acl`, { accept: "application/hujson" });
  }

  updateAcl(aclConfig) {
    const data = typeof aclConfig === "string" ? aclConfig : JSON.stringify(aclConfig);
    return this.request("POST", `/tailnet/${this.tailnet}/acl`, {
      rawBody: { data, contentType: "application/hujson" },
    });
  }

  validateAcl(aclConfig) {
    const data = typeof aclConfig === "string" ? aclConfig : JSON.stringify(aclConfig);
    return this.request("POST", `/tailnet/${this.tailnet}/acl/validate`, {
      rawBody: { data, contentType: "application/hujson" },
    });
  }

  previewAcl(previewType, previewFor, aclConfig) {
    const data = typeof aclConfig === "string" ? aclConfig : JSON.stringify(aclConfig);
    return this.request(
      "POST",
      `/tailnet/${this.tailnet}/acl/preview?type=${encodeSeg(previewType)}&previewFor=${encodeSeg(previewFor)}`,
      { rawBody: { data, contentType: "application/hujson" } }
    );
  }

  getDnsNameservers() {
    return this.request("GET", `/tailnet/${this.tailnet}/dns/nameservers`);
  }

  setDnsNameservers(dns) {
    return this.request("POST", `/tailnet/${this.tailnet}/dns/nameservers`, { jsonBody: { dns } });
  }

  getDnsPreferences() {
    return this.request("GET", `/tailnet/${this.tailnet}/dns/preferences`);
  }

  setDnsPreferences(magicDNS) {
    return this.request("POST", `/tailnet/${this.tailnet}/dns/preferences`, { jsonBody: { magicDNS } });
  }

  getDnsSearchpaths() {
    return this.request("GET", `/tailnet/${this.tailnet}/dns/searchpaths`);
  }

  setDnsSearchpaths(searchPaths) {
    return this.request("POST", `/tailnet/${this.tailnet}/dns/searchpaths`, {
      jsonBody: { searchPaths },
    });
  }

  getSplitDns() {
    return this.request("GET", `/tailnet/${this.tailnet}/dns/split-dns`);
  }

  setSplitDns(splitDns) {
    return this.request("PUT", `/tailnet/${this.tailnet}/dns/split-dns`, { jsonBody: splitDns });
  }

  patchSplitDns(splitDns) {
    return this.request("PATCH", `/tailnet/${this.tailnet}/dns/split-dns`, { jsonBody: splitDns });
  }

  getDnsConfiguration() {
    return this.request("GET", `/tailnet/${this.tailnet}/dns/configuration`);
  }

  setDnsConfiguration(config) {
    return this.request("POST", `/tailnet/${this.tailnet}/dns/configuration`, { jsonBody: config });
  }

  listAuthKeys() {
    return this.request("GET", `/tailnet/${this.tailnet}/keys`);
  }

  getAuthKey(keyId) {
    return this.request("GET", `/tailnet/${this.tailnet}/keys/${encodeSeg(keyId)}`);
  }

  createAuthKey(config) {
    return this.request("POST", `/tailnet/${this.tailnet}/keys`, { jsonBody: config });
  }

  deleteAuthKey(keyId) {
    return this.request("DELETE", `/tailnet/${this.tailnet}/keys/${encodeSeg(keyId)}`);
  }

  getTailnetInfo() {
    return this.request("GET", `/tailnet/${this.tailnet}/settings`);
  }

  getTailnetSettings() {
    return this.request("GET", `/tailnet/${this.tailnet}/settings`);
  }

  updateTailnetSettings(settings) {
    return this.request("PATCH", `/tailnet/${this.tailnet}/settings`, { jsonBody: settings });
  }

  listWebhooks() {
    return this.request("GET", `/tailnet/${this.tailnet}/webhooks`);
  }

  getWebhook(webhookId) {
    return this.request("GET", `/webhooks/${encodeSeg(webhookId)}`);
  }

  createWebhook(config) {
    return this.request("POST", `/tailnet/${this.tailnet}/webhooks`, { jsonBody: config });
  }

  updateWebhook(webhookId, config) {
    return this.request("PATCH", `/webhooks/${encodeSeg(webhookId)}`, { jsonBody: config });
  }

  deleteWebhook(webhookId) {
    return this.request("DELETE", `/webhooks/${encodeSeg(webhookId)}`);
  }

  testWebhook(webhookId) {
    return this.request("POST", `/webhooks/${encodeSeg(webhookId)}/test`);
  }

  rotateWebhookSecret(webhookId) {
    return this.request("POST", `/webhooks/${encodeSeg(webhookId)}/rotate`);
  }

  listUsers(userType, role) {
    const params = [];
    if (userType) params.push(`type=${encodeSeg(userType)}`);
    if (role) params.push(`role=${encodeSeg(role)}`);
    const qs = params.length ? `?${params.join("&")}` : "";
    return this.request("GET", `/tailnet/${this.tailnet}/users${qs}`);
  }

  getUser(userId) {
    return this.request("GET", `/users/${encodeSeg(userId)}`);
  }

  approveUser(userId) {
    return this.request("POST", `/users/${encodeSeg(userId)}/approve`);
  }

  suspendUser(userId) {
    return this.request("POST", `/users/${encodeSeg(userId)}/suspend`);
  }

  restoreUser(userId) {
    return this.request("POST", `/users/${encodeSeg(userId)}/restore`);
  }

  deleteUser(userId) {
    return this.request("POST", `/users/${encodeSeg(userId)}/delete`);
  }

  updateUserRole(userId, role) {
    return this.request("POST", `/users/${encodeSeg(userId)}/role`, { jsonBody: { role } });
  }

  getContacts() {
    return this.request("GET", `/tailnet/${this.tailnet}/contacts`);
  }

  updateContact(contactType, email) {
    return this.request("PATCH", `/tailnet/${this.tailnet}/contacts/${encodeSeg(contactType)}`, {
      jsonBody: { email },
    });
  }

  getAuditLogs({ start, end, actor, target, action }) {
    const params = [`start=${encodeSeg(start)}`, `end=${encodeSeg(end)}`];
    if (actor) params.push(`actor=${encodeSeg(actor)}`);
    if (target) params.push(`target=${encodeSeg(target)}`);
    if (action) params.push(`action=${encodeSeg(action)}`);
    return this.request("GET", `/tailnet/${this.tailnet}/logging/configuration?${params.join("&")}`);
  }

  getNetworkLogs({ start, end }) {
    return this.request(
      "GET",
      `/tailnet/${this.tailnet}/logging/network?start=${encodeSeg(start)}&end=${encodeSeg(end)}`
    );
  }

  getLogstreamStatus(logType) {
    return this.request("GET", `/tailnet/${this.tailnet}/logging/${encodeSeg(logType)}/stream/status`);
  }

  getLogstreamConfig(logType) {
    return this.request("GET", `/tailnet/${this.tailnet}/logging/${encodeSeg(logType)}/stream`);
  }

  listPostureIntegrations() {
    return this.request("GET", `/tailnet/${this.tailnet}/posture/integrations`);
  }

  createPostureIntegration(config) {
    return this.request("POST", `/tailnet/${this.tailnet}/posture/integrations`, { jsonBody: config });
  }

  updatePostureIntegration(integrationId, config) {
    return this.request("PATCH", `/posture/integrations/${encodeSeg(integrationId)}`, {
      jsonBody: config,
    });
  }

  deletePostureIntegration(integrationId) {
    return this.request("DELETE", `/posture/integrations/${encodeSeg(integrationId)}`);
  }

  listDeviceInvites(deviceId) {
    return this.request("GET", `/device/${encodeSeg(deviceId)}/device-invites`);
  }

  createDeviceInvite(deviceId, config) {
    return this.request("POST", `/device/${encodeSeg(deviceId)}/device-invites`, { jsonBody: config });
  }

  deleteDeviceInvite(inviteId) {
    return this.request("DELETE", `/device-invites/${encodeSeg(inviteId)}`);
  }

  listUserInvites() {
    return this.request("GET", `/tailnet/${this.tailnet}/user-invites`);
  }

  createUserInvite(config) {
    return this.request("POST", `/tailnet/${this.tailnet}/user-invites`, { jsonBody: config });
  }

  deleteUserInvite(inviteId) {
    return this.request("DELETE", `/user-invites/${encodeSeg(inviteId)}`);
  }

  listServices() {
    return this.request("GET", `/tailnet/${this.tailnet}/services`);
  }

  getService(serviceName) {
    return this.request("GET", `/tailnet/${this.tailnet}/services/${encodeSeg(serviceName)}`);
  }

  setService(serviceName, config) {
    return this.request("PUT", `/tailnet/${this.tailnet}/services/${encodeSeg(serviceName)}`, {
      jsonBody: config,
    });
  }

  deleteService(serviceName) {
    return this.request("DELETE", `/tailnet/${this.tailnet}/services/${encodeSeg(serviceName)}`);
  }

  listServiceDevices(serviceName) {
    return this.request("GET", `/tailnet/${this.tailnet}/services/${encodeSeg(serviceName)}/devices`);
  }

  approveServiceDevice(serviceName, deviceId, approved) {
    return this.request(
      "POST",
      `/tailnet/${this.tailnet}/services/${encodeSeg(serviceName)}/device/${encodeSeg(deviceId)}/approved`,
      { jsonBody: { approved } }
    );
  }

  async getTailnetSummary() {
    const [settingsRes, devicesRes] = await Promise.allSettled([
      this.getTailnetInfo(),
      this.listDevices(true, true),
    ]);
    const record = settingsRes.status === "fulfilled" && settingsRes.value ? settingsRes.value : {};
    const devices = devicesRes.status === "fulfilled" ? devicesRes.value : [];
    return {
      name: record.name ?? null,
      organization: record.organization ?? null,
      dns: record.dns ?? null,
      magicDNS: record.magicDNS ?? record.MagicDNSEnabled ?? null,
      fileSharing: record.fileSharing ?? null,
      networkLockEnabled: record.networkLockEnabled ?? null,
      devices,
    };
  }
}

export const TOOL_DEFINITIONS = [
  {
    name: "list_devices",
    description: "List devices in the configured Tailscale tailnet.",
    annotations: { readOnlyHint: true },
    inputSchema: {
      type: "object",
      properties: {
        includeRoutes: {
          type: "boolean",
          default: false,
          description: "Include advertised and enabled routes on each device (default: false)",
        },
        includeOffline: {
          type: "boolean",
          default: true,
          description: "Include offline devices (default: true)",
        },
      },
    },
  },
  {
    name: "device_action",
    description: "Authorize, deauthorize, delete, or expire a device key.",
    annotations: { destructiveHint: true },
    inputSchema: {
      type: "object",
      required: ["deviceId", "action"],
      properties: {
        deviceId: { type: "string", description: "Tailscale device ID" },
        action: {
          type: "string",
          enum: ["authorize", "deauthorize", "delete", "expire-key"],
          description: "Action to perform: authorize, deauthorize, delete, or expire-key",
        },
      },
    },
  },
  {
    name: "manage_routes",
    description: "Enable or disable advertised routes for a device.",
    annotations: { destructiveHint: false },
    inputSchema: {
      type: "object",
      required: ["deviceId", "routes", "enable"],
      properties: {
        deviceId: { type: "string", description: "Tailscale device ID" },
        routes: { type: "array", items: { type: "string" }, description: "CIDR routes to enable or disable" },
        enable: { type: "boolean", description: "Whether to enable (true) or disable (false) the routes" },
      },
    },
  },
  {
    name: "get_network_status",
    description: "Get current Tailscale network status.",
    annotations: { readOnlyHint: true },
    inputSchema: {
      type: "object",
      properties: {
        format: { type: "string", default: "json", description: "Output format: json or summary (default: json)" },
      },
    },
  },
  {
    name: "connect_network",
    description: "Connect this host to Tailscale with optional CLI flags (unavailable in Cloudflare Workers).",
    annotations: { destructiveHint: false },
    inputSchema: {
      type: "object",
      properties: {
        acceptRoutes: { type: "boolean", default: false },
        acceptDns: { type: "boolean", default: true },
        hostname: { type: "string" },
        advertiseRoutes: { type: "array", items: { type: "string" } },
        authKey: { type: "string" },
        loginServer: { type: "string" },
      },
    },
  },
  {
    name: "disconnect_network",
    description: "Disconnect this host from Tailscale (unavailable in Cloudflare Workers).",
    annotations: { destructiveHint: true },
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "ping_peer",
    description: "Ping a Tailscale peer through the local Tailscale CLI (unavailable in Cloudflare Workers).",
    annotations: { readOnlyHint: true },
    inputSchema: {
      type: "object",
      required: ["target"],
      properties: {
        target: { type: "string", description: "Target Tailscale IP address or hostname" },
        count: { type: "integer", default: 4, minimum: 1, maximum: 100 },
      },
    },
  },
  {
    name: "get_version",
    description: "Get Tailscale API/CLI version information.",
    annotations: { readOnlyHint: true },
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "manage_acl",
    description: "Read, validate, preview, or update the tailnet ACL policy.",
    inputSchema: {
      type: "object",
      required: ["operation"],
      properties: {
        operation: { type: "string", enum: ["get", "update", "validate", "preview"] },
        aclConfig: { description: "ACL configuration object or HuJSON string (for update/validate/preview)" },
        previewFor: { type: "string", enum: ["user", "ipport"], description: "Preview target type (for preview)" },
        previewTarget: { type: "string", description: "User email or IP:port to preview rules for (for preview)" },
      },
    },
  },
  {
    name: "manage_dns",
    description: "Read or update Tailscale DNS settings (nameservers, MagicDNS, search paths, split DNS, and full DNS config).",
    inputSchema: {
      type: "object",
      required: ["operation"],
      properties: {
        operation: {
          type: "string",
          enum: [
            "get_nameservers",
            "set_nameservers",
            "get_preferences",
            "set_preferences",
            "get_searchpaths",
            "set_searchpaths",
            "get_split_dns",
            "set_split_dns",
            "patch_split_dns",
            "get_configuration",
            "set_configuration",
          ],
        },
        nameservers: { type: "array", items: { type: "string" } },
        magicDNS: { type: "boolean" },
        searchPaths: { type: "array", items: { type: "string" } },
        splitDns: { type: "object" },
        configuration: { type: "object" },
      },
    },
  },
  {
    name: "manage_keys",
    description: "List, get, create, or delete Tailscale auth keys.",
    annotations: { destructiveHint: true },
    inputSchema: {
      type: "object",
      required: ["operation"],
      properties: {
        operation: { type: "string", enum: ["list", "get", "create", "delete"] },
        keyId: { type: "string" },
        keyConfig: { type: "object" },
      },
    },
  },
  {
    name: "manage_policy_file",
    description: "Read or update the tailnet policy file.",
    inputSchema: {
      type: "object",
      required: ["operation"],
      properties: {
        operation: { type: "string", enum: ["get", "update", "test_access"] },
        policy: { type: "string" },
      },
    },
  },
  {
    name: "manage_network_lock",
    description: "Network Lock status and mutation operations (requires local tailnet key signing).",
    inputSchema: {
      type: "object",
      required: ["operation"],
      properties: {
        operation: {
          type: "string",
          enum: ["status", "enable", "disable", "add_key", "remove_key", "list_keys"],
        },
      },
    },
  },
  {
    name: "get_tailnet_info",
    description: "Get detailed information about the configured tailnet.",
    annotations: { readOnlyHint: true },
    inputSchema: {
      type: "object",
      properties: {
        includeDetails: { type: "boolean", default: false },
      },
    },
  },
  {
    name: "manage_file_sharing",
    description: "Read or update tailnet file sharing settings.",
    inputSchema: {
      type: "object",
      required: ["operation"],
      properties: {
        operation: { type: "string", enum: ["get_status", "enable", "disable"] },
      },
    },
  },
  {
    name: "manage_exit_nodes",
    description: "List exit nodes, or advertise/stop advertising exit node routes for a device.",
    inputSchema: {
      type: "object",
      required: ["operation"],
      properties: {
        operation: { type: "string", enum: ["list", "set", "clear", "advertise", "stop_advertising"] },
        deviceId: { type: "string" },
        routes: { type: "array", items: { type: "string" } },
      },
    },
  },
  {
    name: "manage_webhooks",
    description: "List, get, create, update, test, rotate secret, or delete Tailscale webhooks.",
    inputSchema: {
      type: "object",
      required: ["operation"],
      properties: {
        operation: {
          type: "string",
          enum: ["list", "get", "create", "update", "delete", "test", "rotate_secret"],
        },
        webhookId: { type: "string" },
        config: { type: "object" },
      },
    },
  },
  {
    name: "manage_device_tags",
    description: "Read or update tags for a device.",
    inputSchema: {
      type: "object",
      required: ["operation", "deviceId"],
      properties: {
        operation: { type: "string", enum: ["get_tags", "set_tags", "add_tags", "remove_tags"] },
        deviceId: { type: "string" },
        tags: { type: "array", items: { type: "string" } },
      },
    },
  },
  {
    name: "get_version_info",
    description: "Compatibility alias for server version details.",
    annotations: { readOnlyHint: true },
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "get_device",
    description: "Get full details for a specific Tailscale device by ID.",
    annotations: { readOnlyHint: true },
    inputSchema: {
      type: "object",
      required: ["deviceId"],
      properties: {
        deviceId: { type: "string" },
      },
    },
  },
  {
    name: "manage_device_config",
    description: "Rename a device, set its IPv4 address, toggle key expiry, or manage custom device posture attributes.",
    inputSchema: {
      type: "object",
      required: ["operation", "deviceId"],
      properties: {
        operation: {
          type: "string",
          enum: [
            "set_name",
            "set_ip",
            "set_key_expiry",
            "get_posture_attributes",
            "set_posture_attribute",
            "delete_posture_attribute",
          ],
        },
        deviceId: { type: "string" },
        name: { type: "string" },
        ipv4: { type: "string" },
        keyExpiryDisabled: { type: "boolean" },
        attributeKey: { type: "string" },
        attributeValue: {},
      },
    },
  },
  {
    name: "manage_users",
    description: "List, inspect, approve, suspend, restore, delete, or update roles for tailnet users.",
    annotations: { destructiveHint: true },
    inputSchema: {
      type: "object",
      required: ["operation"],
      properties: {
        operation: {
          type: "string",
          enum: ["list", "get", "approve", "suspend", "restore", "delete", "update_role"],
        },
        userId: { type: "string" },
        userType: { type: "string", enum: ["member", "shared", "all"] },
        role: { type: "string" },
      },
    },
  },
  {
    name: "manage_contacts",
    description: "Read or update tailnet contact email addresses (account, support, security).",
    inputSchema: {
      type: "object",
      required: ["operation"],
      properties: {
        operation: { type: "string", enum: ["get", "update"] },
        contactType: { type: "string", enum: ["account", "support", "security"] },
        email: { type: "string" },
      },
    },
  },
  {
    name: "manage_tailnet_settings",
    description: "Read or update full tailnet settings (device approval, key expiry, network flow logs, posture, etc.).",
    inputSchema: {
      type: "object",
      required: ["operation"],
      properties: {
        operation: { type: "string", enum: ["get", "update"] },
        settings: { type: "object" },
      },
    },
  },
  {
    name: "manage_logging",
    description: "Query tailnet configuration audit logs, network flow logs, or logstream status/configuration.",
    annotations: { readOnlyHint: true },
    inputSchema: {
      type: "object",
      required: ["operation"],
      properties: {
        operation: {
          type: "string",
          enum: ["audit_logs", "network_logs", "logstream_status", "logstream_config"],
        },
        start: { type: "string" },
        end: { type: "string" },
        actor: { type: "string" },
        target: { type: "string" },
        action: { type: "string" },
        logType: { type: "string", enum: ["configuration", "network"] },
      },
    },
  },
  {
    name: "manage_posture",
    description: "List, create, update, or delete device posture provider integrations.",
    inputSchema: {
      type: "object",
      required: ["operation"],
      properties: {
        operation: { type: "string", enum: ["list", "create", "update", "delete"] },
        integrationId: { type: "string" },
        config: { type: "object" },
      },
    },
  },
  {
    name: "manage_invites",
    description: "List, create, or delete device sharing invites and user invites.",
    inputSchema: {
      type: "object",
      required: ["operation"],
      properties: {
        operation: {
          type: "string",
          enum: [
            "list_device",
            "create_device",
            "delete_device",
            "list_user",
            "create_user",
            "delete_user",
          ],
        },
        deviceId: { type: "string" },
        inviteId: { type: "string" },
        config: { type: "object" },
      },
    },
  },
  {
    name: "manage_services",
    description: "List, inspect, create/update, delete, or approve devices for Tailscale Services (VIPServices).",
    inputSchema: {
      type: "object",
      required: ["operation"],
      properties: {
        operation: {
          type: "string",
          enum: ["list", "get", "set", "delete", "list_devices", "approve_device"],
        },
        serviceName: { type: "string" },
        config: { type: "object" },
        deviceId: { type: "string" },
        approved: { type: "boolean" },
      },
    },
  },
];

const RESOURCE_DEFINITIONS = [
  {
    uri: "tailscale://tailnet/summary",
    name: "Tailnet Summary",
    description: "Current tailnet health, DNS, and device summary.",
    mimeType: "application/json",
  },
  {
    uri: "tailscale://devices",
    name: "Tailnet Devices",
    description: "All devices visible in the tailnet.",
    mimeType: "application/json",
  },
  {
    uri: "tailscale://acl/current",
    name: "Current ACL",
    description: "Current tailnet ACL policy.",
    mimeType: "application/hujson",
  },
];

const RESOURCE_TEMPLATE_DEFINITIONS = [
  {
    uriTemplate: "tailscale://devices/{deviceId}",
    name: "Tailscale Device",
    description: "A single Tailscale device by ID.",
    mimeType: "application/json",
  },
];

const PROMPT_DEFINITIONS = [
  {
    name: "diagnose_tailnet_connectivity",
    description: "Guide a safe read-only investigation of tailnet connectivity.",
    arguments: [
      { name: "sourceDevice", description: "Optional source device name or ID", required: false },
      { name: "targetDevice", description: "Optional target device name or ID", required: false },
    ],
  },
  {
    name: "review_acl_change",
    description: "Review a proposed ACL or policy change for least privilege risks.",
    arguments: [
      { name: "proposedPolicy", description: "Proposed ACL or policy content", required: true },
      { name: "goal", description: "Optional intended goal of the policy change", required: false },
    ],
  },
];

async function executeTool(name, args, env, clientFactory) {
  const p = args && typeof args === "object" ? args : {};
  const client = () => clientFactory(env);

  switch (name) {
    case "list_devices": {
      requireRisk(env, "read");
      const includeRoutes = Boolean(p.includeRoutes ?? false);
      const includeOffline = p.includeOffline === undefined ? true : Boolean(p.includeOffline);
      const devices = await client().listDevices(includeRoutes, includeOffline);
      return { devices };
    }
    case "device_action": {
      const action = requireNonEmpty(p.action, "action");
      const required = action === "delete" || action === "deauthorize" ? "admin" : "write";
      requireRisk(env, required);
      const deviceId = requireNonEmpty(p.deviceId, "deviceId");
      const api = client();
      if (action === "authorize") {
        await api.setDeviceAuthorized(deviceId, true);
      } else if (action === "deauthorize") {
        await api.setDeviceAuthorized(deviceId, false);
      } else if (action === "delete") {
        await api.deleteDevice(deviceId);
      } else if (action === "expire-key") {
        await api.expireDeviceKey(deviceId);
      } else {
        throw new AppError("validation_error", `Unsupported device action: ${action}`);
      }
      return { message: `Successfully performed ${action} on ${deviceId}` };
    }
    case "manage_routes": {
      requireRisk(env, "write");
      const deviceId = requireNonEmpty(p.deviceId, "deviceId");
      const routes = Array.isArray(p.routes) ? p.routes.map(String) : [];
      const enable = Boolean(p.enable);
      const api = client();
      const current = await api.getDeviceRoutes(deviceId);
      const enabledSet = new Set(Array.isArray(current?.enabledRoutes) ? current.enabledRoutes : []);
      for (const r of routes) {
        if (enable) enabledSet.add(r);
        else enabledSet.delete(r);
      }
      await api.setDeviceRoutes(deviceId, [...enabledSet]);
      return { message: `${enable ? "Enabled" : "Disabled"} routes for ${deviceId}` };
    }
    case "get_network_status": {
      requireRisk(env, "read");
      const status = await client().getTailnetInfo();
      return { status };
    }
    case "connect_network": {
      requireRisk(env, "admin");
      throw new AppError(
        "cli_unavailable",
        "connect_network requires the local Tailscale CLI, which is unavailable in Cloudflare Workers"
      );
    }
    case "disconnect_network": {
      requireRisk(env, "admin");
      throw new AppError(
        "cli_unavailable",
        "disconnect_network requires the local Tailscale CLI, which is unavailable in Cloudflare Workers"
      );
    }
    case "ping_peer": {
      requireRisk(env, "read");
      const count = p.count === undefined ? 4 : Number(p.count);
      if (!Number.isInteger(count) || count < 1 || count > 100) {
        throw new AppError("validation_error", "Count must be between 1 and 100");
      }
      throw new AppError(
        "cli_unavailable",
        "ping_peer requires the local Tailscale CLI, which is unavailable in Cloudflare Workers"
      );
    }
    case "get_version": {
      requireRisk(env, "read");
      return { version: "Tailscale API v2", cliAvailable: false };
    }
    case "manage_acl": {
      const op = requireNonEmpty(p.operation, "operation");
      const required = ["get", "validate", "preview"].includes(op) ? "read" : "write";
      requireRisk(env, required);
      const api = client();
      if (op === "get") {
        return { data: await api.getAcl() };
      }
      if (op === "update") {
        if (p.aclConfig === undefined || p.aclConfig === null) {
          throw new AppError("validation_error", "aclConfig is required for update");
        }
        return { data: await api.updateAcl(p.aclConfig) };
      }
      if (op === "validate") {
        if (p.aclConfig === undefined || p.aclConfig === null) {
          throw new AppError("validation_error", "aclConfig is required for validate");
        }
        return { data: await api.validateAcl(p.aclConfig) };
      }
      if (op === "preview") {
        const previewType = p.previewFor || "user";
        const target = requireNonEmpty(p.previewTarget, "previewTarget");
        return { data: await api.previewAcl(previewType, target, p.aclConfig ?? {}) };
      }
      throw new AppError(
        "validation_error",
        `Invalid ACL operation '${op}': expected get, update, validate, or preview`
      );
    }
    case "manage_dns": {
      const op = requireNonEmpty(p.operation, "operation");
      const required = op.startsWith("get_") ? "read" : "write";
      requireRisk(env, required);
      const api = client();
      let payload;
      switch (op) {
        case "get_nameservers":
          payload = await api.getDnsNameservers();
          break;
        case "set_nameservers":
          payload = await api.setDnsNameservers(Array.isArray(p.nameservers) ? p.nameservers : []);
          break;
        case "get_preferences":
          payload = await api.getDnsPreferences();
          break;
        case "set_preferences":
          payload = await api.setDnsPreferences(Boolean(p.magicDNS));
          break;
        case "get_searchpaths":
          payload = await api.getDnsSearchpaths();
          break;
        case "set_searchpaths":
          payload = await api.setDnsSearchpaths(Array.isArray(p.searchPaths) ? p.searchPaths : []);
          break;
        case "get_split_dns":
          payload = await api.getSplitDns();
          break;
        case "set_split_dns":
          payload = await api.setSplitDns(p.splitDns ?? {});
          break;
        case "patch_split_dns":
          payload = await api.patchSplitDns(p.splitDns ?? {});
          break;
        case "get_configuration":
          payload = await api.getDnsConfiguration();
          break;
        case "set_configuration":
          payload = await api.setDnsConfiguration(p.configuration ?? {});
          break;
        default:
          throw new AppError("validation_error", `Invalid DNS operation '${op}'`);
      }
      return payload ?? { message: "DNS settings updated" };
    }
    case "manage_keys": {
      const op = requireNonEmpty(p.operation, "operation");
      const required = op === "list" || op === "get" ? "read" : "admin";
      requireRisk(env, required);
      const api = client();
      if (op === "list") return { data: await api.listAuthKeys() };
      if (op === "get") {
        const keyId = requireNonEmpty(p.keyId, "keyId");
        return { data: await api.getAuthKey(keyId) };
      }
      if (op === "create") {
        return { data: await api.createAuthKey(p.keyConfig ?? {}) };
      }
      if (op === "delete") {
        const keyId = requireNonEmpty(p.keyId, "keyId");
        await api.deleteAuthKey(keyId);
        return { message: "Auth key deleted" };
      }
      throw new AppError(
        "validation_error",
        `Invalid key operation '${op}': expected list, get, create, or delete`
      );
    }
    case "manage_policy_file": {
      const op = requireNonEmpty(p.operation, "operation");
      requireRisk(env, op === "get" ? "read" : "write");
      const api = client();
      if (op === "get") return { data: await api.getAcl() };
      if (op === "update") {
        const policy = requireNonEmpty(p.policy, "policy");
        const payload = await api.updateAcl(policy);
        return payload ?? { message: "Policy updated" };
      }
      if (op === "test_access") {
        throw new AppError("validation_error", "test_access is not implemented");
      }
      throw new AppError(
        "validation_error",
        `Invalid policy operation '${op}': expected get, update, or test_access`
      );
    }
    case "manage_network_lock": {
      const op = requireNonEmpty(p.operation, "operation");
      requireRisk(env, op === "status" ? "read" : "admin");
      throw new AppError(
        "validation_error",
        `Network lock management requires endpoint-specific implementation (operation: ${op})`
      );
    }
    case "get_tailnet_info": {
      requireRisk(env, "read");
      return { tailnet: await client().getTailnetSummary() };
    }
    case "manage_file_sharing": {
      const op = requireNonEmpty(p.operation, "operation");
      requireRisk(env, op === "get_status" ? "read" : "write");
      const api = client();
      if (op === "get_status") {
        return { data: await api.getTailnetSettings() };
      }
      if (op === "enable" || op === "disable") {
        const enabled = op === "enable";
        const data = await api.updateTailnetSettings({ fileSharing: enabled });
        return data ?? { message: `File sharing ${enabled ? "enabled" : "disabled"}` };
      }
      throw new AppError(
        "validation_error",
        `Invalid file sharing operation '${op}': expected get_status, enable, or disable`
      );
    }
    case "manage_exit_nodes": {
      const op = requireNonEmpty(p.operation, "operation");
      requireRisk(env, op === "list" ? "read" : "admin");
      const api = client();
      if (op === "list") {
        const devices = await api.listDevices(true, true);
        const exitNodes = devices.filter(
          (d) =>
            Array.isArray(d.advertisedRoutes) &&
            d.advertisedRoutes.some((r) => r === "0.0.0.0/0" || r === "::/0")
        );
        return { exitNodes };
      }
      if (op === "advertise" || op === "stop_advertising") {
        const deviceId = requireNonEmpty(p.deviceId, "deviceId");
        const routes = Array.isArray(p.routes) && p.routes.length ? p.routes : ["0.0.0.0/0", "::/0"];
        const enable = op === "advertise";
        const current = await api.getDeviceRoutes(deviceId);
        const enabledSet = new Set(Array.isArray(current?.enabledRoutes) ? current.enabledRoutes : []);
        for (const r of routes) {
          if (enable) enabledSet.add(r);
          else enabledSet.delete(r);
        }
        await api.setDeviceRoutes(deviceId, [...enabledSet]);
        return { message: `${enable ? "Enabled" : "Disabled"} routes for ${deviceId}` };
      }
      if (op === "set" || op === "clear") {
        throw new AppError(
          "cli_unavailable",
          `manage_exit_nodes '${op}' requires the local Tailscale CLI, which is unavailable in Cloudflare Workers`
        );
      }
      throw new AppError("validation_error", `Invalid exit node operation '${op}'`);
    }
    case "manage_webhooks": {
      const op = requireNonEmpty(p.operation, "operation");
      requireRisk(env, op === "list" || op === "get" ? "read" : "admin");
      const api = client();
      let payload;
      switch (op) {
        case "list":
          payload = await api.listWebhooks();
          break;
        case "get":
          payload = await api.getWebhook(requireNonEmpty(p.webhookId, "webhookId"));
          break;
        case "create":
          payload = await api.createWebhook(p.config ?? {});
          break;
        case "update":
          payload = await api.updateWebhook(requireNonEmpty(p.webhookId, "webhookId"), p.config ?? {});
          break;
        case "delete":
          payload = await api.deleteWebhook(requireNonEmpty(p.webhookId, "webhookId"));
          break;
        case "test":
          payload = await api.testWebhook(requireNonEmpty(p.webhookId, "webhookId"));
          break;
        case "rotate_secret":
          payload = await api.rotateWebhookSecret(requireNonEmpty(p.webhookId, "webhookId"));
          break;
        default:
          throw new AppError("validation_error", `Invalid webhook operation '${op}'`);
      }
      return { data: payload ?? { message: "Webhook operation completed" } };
    }
    case "manage_device_tags": {
      const op = requireNonEmpty(p.operation, "operation");
      requireRisk(env, op === "get_tags" ? "read" : "write");
      const deviceId = requireNonEmpty(p.deviceId, "deviceId");
      const api = client();
      const device = await api.getDevice(deviceId);
      const currentTags = Array.isArray(device?.tags) ? device.tags : [];
      if (op === "get_tags") {
        return { data: { tags: currentTags } };
      }
      const inputTags = Array.isArray(p.tags) ? p.tags.map(String) : [];
      let nextTags;
      if (op === "set_tags") {
        nextTags = inputTags;
      } else if (op === "add_tags") {
        const set = new Set([...currentTags, ...inputTags]);
        nextTags = [...set];
      } else if (op === "remove_tags") {
        const removeSet = new Set(inputTags);
        nextTags = currentTags.filter((t) => !removeSet.has(t));
      } else {
        throw new AppError("validation_error", `Invalid tag operation '${op}'`);
      }
      await api.setDeviceTags(deviceId, nextTags);
      return { data: { tags: nextTags } };
    }
    case "get_version_info": {
      requireRisk(env, "read");
      return { message: `${SERVER_NAME} (${SERVER_VERSION})` };
    }
    case "get_device": {
      requireRisk(env, "read");
      const deviceId = requireNonEmpty(p.deviceId, "deviceId");
      return { data: await client().getDevice(deviceId) };
    }
    case "manage_device_config": {
      const op = requireNonEmpty(p.operation, "operation");
      requireRisk(env, op === "get_posture_attributes" ? "read" : "write");
      const deviceId = requireNonEmpty(p.deviceId, "deviceId");
      const api = client();
      let payload;
      switch (op) {
        case "set_name":
          payload = await api.setDeviceName(deviceId, requireNonEmpty(p.name, "name"));
          break;
        case "set_ip":
          payload = await api.setDeviceIp(deviceId, requireNonEmpty(p.ipv4, "ipv4"));
          break;
        case "set_key_expiry":
          if (typeof p.keyExpiryDisabled !== "boolean") {
            throw new AppError("validation_error", "keyExpiryDisabled is required");
          }
          payload = await api.setDeviceKeyExpiry(deviceId, p.keyExpiryDisabled);
          break;
        case "get_posture_attributes":
          payload = await api.getDevicePostureAttributes(deviceId);
          break;
        case "set_posture_attribute": {
          const key = requireNonEmpty(p.attributeKey, "attributeKey");
          if (p.attributeValue === undefined) {
            throw new AppError("validation_error", "attributeKey and attributeValue are required");
          }
          payload = await api.setDevicePostureAttribute(deviceId, key, p.attributeValue);
          break;
        }
        case "delete_posture_attribute":
          payload = await api.deleteDevicePostureAttribute(
            deviceId,
            requireNonEmpty(p.attributeKey, "attributeKey")
          );
          break;
        default:
          throw new AppError("validation_error", `Invalid device config operation '${op}'`);
      }
      return { data: payload ?? { message: "Device configuration updated" } };
    }
    case "manage_users": {
      const op = requireNonEmpty(p.operation, "operation");
      requireRisk(env, op === "list" || op === "get" ? "read" : "admin");
      const api = client();
      let payload;
      switch (op) {
        case "list":
          payload = await api.listUsers(p.userType, p.role);
          break;
        case "get":
          payload = await api.getUser(requireNonEmpty(p.userId, "userId"));
          break;
        case "approve":
          payload = await api.approveUser(requireNonEmpty(p.userId, "userId"));
          break;
        case "suspend":
          payload = await api.suspendUser(requireNonEmpty(p.userId, "userId"));
          break;
        case "restore":
          payload = await api.restoreUser(requireNonEmpty(p.userId, "userId"));
          break;
        case "delete":
          payload = await api.deleteUser(requireNonEmpty(p.userId, "userId"));
          break;
        case "update_role":
          payload = await api.updateUserRole(
            requireNonEmpty(p.userId, "userId"),
            requireNonEmpty(p.role, "role")
          );
          break;
        default:
          throw new AppError("validation_error", `Invalid user operation '${op}'`);
      }
      return { data: payload ?? { message: "User operation completed" } };
    }
    case "manage_contacts": {
      const op = requireNonEmpty(p.operation, "operation");
      requireRisk(env, op === "get" ? "read" : "write");
      const api = client();
      if (op === "get") {
        return { data: await api.getContacts() };
      }
      if (op === "update") {
        const contactType = requireNonEmpty(p.contactType, "contactType");
        const email = requireNonEmpty(p.email, "email");
        const payload = await api.updateContact(contactType, email);
        return { data: payload ?? { message: "Contact updated" } };
      }
      throw new AppError("validation_error", `Invalid contacts operation '${op}': expected get or update`);
    }
    case "manage_tailnet_settings": {
      const op = requireNonEmpty(p.operation, "operation");
      requireRisk(env, op === "get" ? "read" : "admin");
      const api = client();
      if (op === "get") return { data: await api.getTailnetSettings() };
      if (op === "update") {
        const payload = await api.updateTailnetSettings(p.settings ?? {});
        return { data: payload ?? { message: "Tailnet settings updated" } };
      }
      throw new AppError("validation_error", `Invalid tailnet settings operation '${op}'`);
    }
    case "manage_logging": {
      requireRisk(env, "read");
      const op = requireNonEmpty(p.operation, "operation");
      const api = client();
      if (op === "audit_logs") {
        const start = requireNonEmpty(p.start, "start");
        const end = requireNonEmpty(p.end, "end");
        return {
          data: await api.getAuditLogs({
            start,
            end,
            actor: p.actor,
            target: p.target,
            action: p.action,
          }),
        };
      }
      if (op === "network_logs") {
        const start = requireNonEmpty(p.start, "start");
        const end = requireNonEmpty(p.end, "end");
        return { data: await api.getNetworkLogs({ start, end }) };
      }
      if (op === "logstream_status") {
        return { data: await api.getLogstreamStatus(p.logType || "configuration") };
      }
      if (op === "logstream_config") {
        return { data: await api.getLogstreamConfig(p.logType || "configuration") };
      }
      throw new AppError("validation_error", `Invalid logging operation '${op}'`);
    }
    case "manage_posture": {
      const op = requireNonEmpty(p.operation, "operation");
      requireRisk(env, op === "list" ? "read" : "admin");
      const api = client();
      let payload;
      switch (op) {
        case "list":
          payload = await api.listPostureIntegrations();
          break;
        case "create":
          payload = await api.createPostureIntegration(p.config ?? {});
          break;
        case "update":
          payload = await api.updatePostureIntegration(
            requireNonEmpty(p.integrationId, "integrationId"),
            p.config ?? {}
          );
          break;
        case "delete":
          payload = await api.deletePostureIntegration(
            requireNonEmpty(p.integrationId, "integrationId")
          );
          break;
        default:
          throw new AppError("validation_error", `Invalid posture operation '${op}'`);
      }
      return { data: payload ?? { message: "Posture integration operation completed" } };
    }
    case "manage_invites": {
      const op = requireNonEmpty(p.operation, "operation");
      requireRisk(env, op === "list_device" || op === "list_user" ? "read" : "admin");
      const api = client();
      let payload;
      switch (op) {
        case "list_device":
          payload = await api.listDeviceInvites(requireNonEmpty(p.deviceId, "deviceId"));
          break;
        case "create_device":
          payload = await api.createDeviceInvite(
            requireNonEmpty(p.deviceId, "deviceId"),
            p.config ?? {}
          );
          break;
        case "delete_device":
          payload = await api.deleteDeviceInvite(requireNonEmpty(p.inviteId, "inviteId"));
          break;
        case "list_user":
          payload = await api.listUserInvites();
          break;
        case "create_user":
          payload = await api.createUserInvite(p.config ?? {});
          break;
        case "delete_user":
          payload = await api.deleteUserInvite(requireNonEmpty(p.inviteId, "inviteId"));
          break;
        default:
          throw new AppError("validation_error", `Invalid invite operation '${op}'`);
      }
      return { data: payload ?? { message: "Invite operation completed" } };
    }
    case "manage_services": {
      const op = requireNonEmpty(p.operation, "operation");
      requireRisk(
        env,
        op === "list" || op === "get" || op === "list_devices" ? "read" : "admin"
      );
      const api = client();
      let payload;
      switch (op) {
        case "list":
          payload = await api.listServices();
          break;
        case "get":
          payload = await api.getService(requireNonEmpty(p.serviceName, "serviceName"));
          break;
        case "set":
          payload = await api.setService(
            requireNonEmpty(p.serviceName, "serviceName"),
            p.config ?? {}
          );
          break;
        case "delete":
          payload = await api.deleteService(requireNonEmpty(p.serviceName, "serviceName"));
          break;
        case "list_devices":
          payload = await api.listServiceDevices(requireNonEmpty(p.serviceName, "serviceName"));
          break;
        case "approve_device":
          payload = await api.approveServiceDevice(
            requireNonEmpty(p.serviceName, "serviceName"),
            requireNonEmpty(p.deviceId, "deviceId"),
            Boolean(p.approved)
          );
          break;
        default:
          throw new AppError("validation_error", `Invalid service operation '${op}'`);
      }
      return { data: payload ?? { message: "Service operation completed" } };
    }
    default:
      throw new AppError("validation_error", `Unknown tool: ${name}`);
  }
}

async function readResource(uri, env, clientFactory) {
  requireRisk(env, "read");
  const api = clientFactory(env);
  if (uri === "tailscale://tailnet/summary") {
    const summary = await api.getTailnetSummary();
    return {
      contents: [
        { uri, mimeType: "application/json", text: JSON.stringify(summary, null, 2) },
      ],
    };
  }
  if (uri === "tailscale://devices") {
    const devices = await api.listDevices(true, true);
    return {
      contents: [
        { uri, mimeType: "application/json", text: JSON.stringify(devices, null, 2) },
      ],
    };
  }
  if (uri.startsWith("tailscale://devices/")) {
    const deviceId = uri.slice("tailscale://devices/".length);
    if (!deviceId) throw { code: -32602, message: "deviceId must not be empty" };
    const device = await api.getDevice(deviceId);
    return {
      contents: [
        { uri, mimeType: "application/json", text: JSON.stringify(device, null, 2) },
      ],
    };
  }
  if (uri === "tailscale://acl/current") {
    const acl = await api.getAcl();
    const text = typeof acl === "string" ? acl : JSON.stringify(acl, null, 2);
    return {
      contents: [{ uri, mimeType: "application/hujson", text }],
    };
  }
  throw { code: -32002, message: `Unknown resource URI: ${uri}` };
}

function getPrompt(name, args) {
  const p = args && typeof args === "object" ? args : {};
  if (name === "diagnose_tailnet_connectivity") {
    const src = p.sourceDevice || "unspecified";
    const dst = p.targetDevice || "unspecified";
    return {
      description: "Diagnose Tailscale connectivity using read-only tools only.",
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text: `Source device: ${src}\nTarget device: ${dst}\nCheck tailscale://tailnet/summary, list_devices, get_network_status, and DNS settings before proposing any mutations.`,
          },
        },
      ],
    };
  }
  if (name === "review_acl_change") {
    const proposed = typeof p.proposedPolicy === "string" ? p.proposedPolicy : "";
    if (!proposed) {
      throw { code: -32602, message: "proposedPolicy argument is required" };
    }
    const goal = p.goal || "unspecified";
    return {
      description: "Review a proposed ACL or policy change for least privilege risks.",
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text: `Goal: ${goal}\n\nReview this Tailscale ACL/policy change for correctness, least privilege, tests, SSH exposure, tag ownership, and device posture impact:\n\n${proposed}`,
          },
        },
      ],
    };
  }
  throw { code: -32602, message: `Unknown prompt: ${name}` };
}

async function handleRpcMessage(msg, env, clientFactory) {
  if (!msg || typeof msg !== "object" || typeof msg.method !== "string") {
    return rpcErr(msg?.id ?? null, -32600, "Invalid JSON-RPC request");
  }
  const hasId = msg.id !== undefined && msg.id !== null;
  if (!hasId) {
    return null;
  }
  const id = msg.id;
  const params = msg.params && typeof msg.params === "object" ? msg.params : {};

  switch (msg.method) {
    case "initialize": {
      const requested = typeof params.protocolVersion === "string"
        ? params.protocolVersion
        : SUPPORTED_PROTOCOL_VERSIONS[0];
      const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.includes(requested)
        ? requested
        : SUPPORTED_PROTOCOL_VERSIONS[0];
      return rpcOk(id, {
        protocolVersion,
        capabilities: {
          tools: {},
          resources: {},
          prompts: {},
        },
        serverInfo: {
          name: SERVER_NAME,
          version: SERVER_VERSION,
        },
        instructions:
          "Pure-JS Tailscale MCP worker providing tailnet device, route, DNS, ACL, key, webhook, user, posture, invite, and service management via Tailscale API v2.",
      });
    }
    case "ping":
      return rpcOk(id, {});
    case "tools/list":
      return rpcOk(id, { tools: TOOL_DEFINITIONS });
    case "tools/call": {
      const name = typeof params.name === "string" ? params.name : "";
      try {
        const result = await executeTool(name, params.arguments, env, clientFactory);
        return rpcOk(id, toolOk(result));
      } catch (err) {
        return rpcOk(id, toolErr(err));
      }
    }
    case "resources/list":
      return rpcOk(id, { resources: RESOURCE_DEFINITIONS });
    case "resources/templates/list":
      return rpcOk(id, { resourceTemplates: RESOURCE_TEMPLATE_DEFINITIONS });
    case "resources/read": {
      const uri = typeof params.uri === "string" ? params.uri : "";
      try {
        const result = await readResource(uri, env, clientFactory);
        return rpcOk(id, result);
      } catch (err) {
        return rpcErr(id, err?.code ?? -32603, redactSecrets(err?.message || String(err)));
      }
    }
    case "prompts/list":
      return rpcOk(id, { prompts: PROMPT_DEFINITIONS });
    case "prompts/get": {
      const name = typeof params.name === "string" ? params.name : "";
      try {
        const result = getPrompt(name, params.arguments);
        return rpcOk(id, result);
      } catch (err) {
        return rpcErr(id, err?.code ?? -32602, err?.message || String(err));
      }
    }
    default:
      return rpcErr(id, -32601, `Method not found: ${msg.method}`);
  }
}

export function createHandler({ fetchImpl = fetch } = {}) {
  const clientFactory = (env) => new TailscaleApiClient(env, fetchImpl);

  return {
    async fetch(request, env = {}) {
      const url = new URL(request.url);
      const path = url.pathname;

      if (path === "/health") {
        if (request.method !== "GET") {
          return jsonResponse({ error: "Method not allowed" }, 405);
        }
        return jsonResponse({
          status: "ok",
          server: SERVER_NAME,
          version: SERVER_VERSION,
        });
      }

      if (path === "/mcp") {
        if (request.method !== "POST") {
          return jsonResponse(
            {
              jsonrpc: "2.0",
              id: null,
              error: { code: -32600, message: "Method not allowed. Use POST /mcp for JSON-RPC requests." },
            },
            405
          );
        }

        if (!isAuthorized(request, env)) {
          return jsonResponse(
            {
              jsonrpc: "2.0",
              id: null,
              error: { code: -32001, message: "Unauthorized: valid Bearer token required" },
            },
            401
          );
        }

        const rawBody = await request.text();
        const trimmed = rawBody.trim();
        if (!trimmed) {
          return jsonResponse(rpcErr(null, -32600, "Parse error: empty request body"), 400);
        }

        let payload;
        try {
          payload = JSON.parse(trimmed);
        } catch (err) {
          return jsonResponse(rpcErr(null, -32700, `Parse error: ${err.message}`), 400);
        }

        if (Array.isArray(payload)) {
          if (payload.length === 0) {
            return jsonResponse(rpcErr(null, -32600, "Invalid Request: empty batch"), 400);
          }
          const responses = [];
          for (const item of payload) {
            const resp = await handleRpcMessage(item, env, clientFactory);
            if (resp) responses.push(resp);
          }
          if (responses.length === 0) {
            return new Response(null, { status: 202 });
          }
          return jsonResponse(responses, 200);
        }

        const resp = await handleRpcMessage(payload, env, clientFactory);
        if (!resp) {
          return new Response(null, { status: 202 });
        }
        return jsonResponse(resp, 200);
      }

      return jsonResponse({ error: "Not found" }, 404);
    },
  };
}

export default createHandler();
