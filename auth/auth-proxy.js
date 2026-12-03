// auth/auth-proxy.js
// HTTP auth proxy for ssh-mcp. Checks an API key, resolves SSH aliases, forwards to core.

const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

// Normalize env secrets: trim whitespace (newlines sneak in via Portainer/compose)
// and strip literal wrapping quotes if a YAML value was pasted.
function normalizeSecret(v) {
  let s = String(v || "").trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) s = s.slice(1, -1).trim();
  return s;
}

const API_KEY = normalizeSecret(process.env.SSHMCP_API_KEY);
const TARGET_HOST = process.env.SSHMCP_TARGET_HOST || "sshmcp-core";
const TARGET_PORT = parseInt(process.env.SSHMCP_TARGET_PORT || "8000", 10);
// Upstream MCP endpoint path. mingyang91/ssh-mcp serves streamable HTTP at "/"
// (not "/mcp"), so the proxy maps whatever path the client used to this one.
const TARGET_PATH = process.env.SSHMCP_TARGET_PATH || "/";
const LISTEN_PORT = parseInt(process.env.SSHMCP_LISTEN_PORT || "8822", 10);
const ADMIN_PORT = parseInt(process.env.SSHMCP_ADMIN_PORT || "8825", 10);
const ADMIN_PASSWORD = normalizeSecret(process.env.SSHMCP_ADMIN_PASSWORD || "");
const ALIASES_FILE =
  process.env.SSHMCP_ALIASES_FILE ||
  path.join(__dirname, "data", "ssh_aliases.json");

// Brute-force protection: after AUTH_MAX_FAILS failed attempts within
// AUTH_WINDOW_MS, a client address is locked out for AUTH_LOCK_MS (HTTP 429).
// Set SSHMCP_AUTH_MAX_FAILS=0 to disable.
const intEnv = (name, def) => {
  const n = parseInt(process.env[name] || "", 10);
  return Number.isFinite(n) && n >= 0 ? n : def;
};
const AUTH_MAX_FAILS = intEnv("SSHMCP_AUTH_MAX_FAILS", 10);
const AUTH_WINDOW_MS = intEnv("SSHMCP_AUTH_WINDOW_MS", 60000);
const AUTH_LOCK_MS = intEnv("SSHMCP_AUTH_LOCK_MS", 300000);

if (!API_KEY) {
  console.error("SSHMCP_API_KEY is not set – exiting.");
  process.exit(1);
}

// --- Alias registry (plaintext for now; upgrade path: docker secrets + key_path) ---
let aliases = {};

function loadAliases() {
  try {
    aliases = JSON.parse(fs.readFileSync(ALIASES_FILE, "utf8"));
    console.log(`Loaded ${Object.keys(aliases).length} SSH aliases from ${ALIASES_FILE}`);
  } catch (err) {
    console.error(`Warning: cannot load aliases file ${ALIASES_FILE}: ${err.message}`);
    aliases = {};
  }
}

function resolveAlias(name) {
  if (typeof name !== "string") return null;
  return aliases[name] || null;
}

function aliasListText() {
  const entries = Object.keys(aliases)
    .sort()
    .map((key) => {
      const a = aliases[key];
      return {
        alias: key,
        host: a.host,
        port: a.port != null ? a.port : 22,
        username: a.username,
        usesKey: Boolean(a.key_path),
      };
    });
  return JSON.stringify({ aliases: entries }, null, 2);
}

// Inject stored host/port/credentials when ssh_connect is addressed by alias.
function applyAlias(msg) {
  let name;
  let args;
  if (msg.method === "tools/call" && msg.params && msg.params.arguments) {
    name = msg.params.name;
    args = msg.params.arguments;
  } else {
    name = msg.method;
    args = msg.params;
  }
  if (name !== "ssh_connect" || !args || typeof args !== "object") return;

  const alias = resolveAlias(args.address);
  if (!alias) return;

  args.address = `${alias.host}:${alias.port != null ? alias.port : 22}`;
  if (!args.username) args.username = alias.username;
  if (!args.password && !args.key_path) {
    if (alias.key_path) args.key_path = alias.key_path;
    else if (alias.password) args.password = alias.password;
  }
}

function aliasToolDefinition() {
  return {
    name: "ssh_list_aliases",
    description:
      "List all configured SSH aliases (alias, host, port, username). Never includes passwords or keys.",
    inputSchema: { type: "object", properties: {} },
  };
}

function isAliasListRequest(msg) {
  return (
    msg &&
    (msg.method === "ssh_list_aliases" ||
      (msg.method === "tools/call" &&
        msg.params &&
        msg.params.name === "ssh_list_aliases"))
  );
}

function aliasResponse(msg) {
  return {
    jsonrpc: "2.0",
    id: msg.id !== undefined ? msg.id : null,
    result: {
      content: [{ type: "text", text: aliasListText() }],
      isError: false,
    },
  };
}

function sendJson(res, status, payload) {
  const body = Buffer.from(JSON.stringify(payload), "utf8");
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": body.length,
  });
  res.end(body);
}

function respondDirect(msg, res) {
  sendJson(res, 200, aliasResponse(msg));
}

// Append ssh_list_aliases to every tools/list result in a parsed JSON-RPC payload.
function patchToolsInPayload(parsed) {
  const messages = Array.isArray(parsed) ? parsed : [parsed];
  for (const m of messages) {
    const tools = m && m.result && Array.isArray(m.result.tools) ? m.result.tools : null;
    if (tools && !tools.some((t) => t && t.name === "ssh_list_aliases")) {
      tools.push(aliasToolDefinition());
    }
  }
}

// Handles both plain JSON and SSE (text/event-stream, "data: {...}" lines).
function patchToolsList(raw, contentType) {
  try {
    if (/text\/event-stream/i.test(contentType || "")) {
      return raw
        .split(/(\r?\n)/) // keep line separators as separate parts
        .map((part) => {
          if (!part.startsWith("data:")) return part;
          const json = part.slice(5).trim();
          if (!json) return part;
          try {
            const parsed = JSON.parse(json);
            patchToolsInPayload(parsed);
            return "data: " + JSON.stringify(parsed);
          } catch {
            return part; // not JSON (e.g. keep-alive) – leave untouched
          }
        })
        .join("");
    }
    const parsed = JSON.parse(raw);
    patchToolsInPayload(parsed);
    return JSON.stringify(parsed);
  } catch {
    return raw;
  }
}

// Merge locally answered responses (ssh_list_aliases) into the upstream
// response of a JSON-RPC batch. Returns { body, status?, contentType? }.
function mergeLocalResponses(raw, contentType, status, locals) {
  if (!locals.length || status >= 400) return { body: raw };
  if (/text\/event-stream/i.test(contentType || "")) {
    const sep = !raw || /(\r?\n){2}$/.test(raw) ? "" : /\r?\n$/.test(raw) ? "\n" : "\n\n";
    const extra = locals.map((r) => "event: message\ndata: " + JSON.stringify(r) + "\n\n").join("");
    return { body: raw + sep + extra };
  }
  if (!raw.trim()) {
    // Upstream had nothing to say (e.g. 202 for notifications only).
    return { body: JSON.stringify(locals), status: 200, contentType: "application/json" };
  }
  try {
    const parsed = JSON.parse(raw);
    const all = (Array.isArray(parsed) ? parsed : [parsed]).concat(locals);
    return { body: JSON.stringify(all) };
  } catch {
    return { body: raw };
  }
}

function makeResponseHandler(patchTools, locals) {
  return (raw, contentType, status) => {
    let body = patchTools ? patchToolsList(raw, contentType) : raw;
    return mergeLocalResponses(body, contentType, status, locals || []);
  };
}

function forward(req, res, modifiedBody, onResponse) {
  const headers = { ...req.headers };
  delete headers["content-length"];
  // When the body is patched we need it uncompressed.
  if (onResponse) delete headers["accept-encoding"];

  // Map the client's URL onto the upstream endpoint: host is fixed, but the
  // path is the upstream TARGET_PATH so clients can use /mcp while the core
  // serves "/". Query string (if any) is preserved.
  const u = new URL(req.url, "http://mcp.local");
  const upstreamPath = TARGET_PATH + (u.search || "");

  const proxyReq = http.request(
    {
      hostname: TARGET_HOST,
      port: TARGET_PORT,
      path: upstreamPath,
      method: req.method,
      headers,
    },
    (proxyRes) => {
      if (onResponse) {
        const chunks = [];
        proxyRes.on("data", (c) => chunks.push(c));
        proxyRes.on("end", () => {
          const out = onResponse(
            Buffer.concat(chunks).toString("utf8"),
            proxyRes.headers["content-type"],
            proxyRes.statusCode || 500
          );
          const body = typeof out === "string" ? out : out.body;
          // The patched body differs in length from the upstream response, so
          // recompute Content-Length, and never send it together with chunked
          // Transfer-Encoding (invalid HTTP).
          const outHeaders = { ...proxyRes.headers };
          delete outHeaders["transfer-encoding"];
          if (out.contentType) outHeaders["content-type"] = out.contentType;
          outHeaders["content-length"] = Buffer.byteLength(body);
          res.writeHead(out.status || proxyRes.statusCode || 500, outHeaders);
          res.end(body);
        });
      } else {
        res.writeHead(proxyRes.statusCode || 500, proxyRes.headers);
        proxyRes.pipe(res, { end: true });
      }
    }
  );

  proxyReq.on("error", (err) => {
    console.error("Error in proxy request:", err);
    res.writeHead(502, { "Content-Type": "text/plain" });
    res.end("Bad Gateway");
  });

  if (modifiedBody === undefined) {
    req.pipe(proxyReq, { end: true });
  } else {
    proxyReq.end(modifiedBody);
  }
}

loadAliases();

// Compare SHA-256 digests with timingSafeEqual: constant time and independent
// of the length of the supplied token.
const sha256 = (s) => crypto.createHash("sha256").update(String(s), "utf8").digest();
const API_KEY_DIGEST = sha256(API_KEY);

function isAuthorized(authHeader) {
  const raw = String(authHeader || "").trim();
  // scheme is case-insensitive per RFC 7235; be tolerant of stray whitespace
  if (!/^bearer\s+/i.test(raw)) return false;
  const token = raw.replace(/^bearer\s+/i, "").trim();
  return crypto.timingSafeEqual(sha256(token), API_KEY_DIGEST);
}

// --- Failed-auth tracking per client address ---
// NOTE: behind a reverse proxy every client may share the proxy's address, so
// the lockout then applies to all of them. X-Forwarded-For is deliberately
// not trusted (it is client-controlled).
const MAX_TRACKED_CLIENTS = 10000;
const failures = new Map(); // address -> { count, first, lockedUntil }

function clientAddress(req) {
  return (req.socket && req.socket.remoteAddress) || "unknown";
}

function lockRemainingMs(addr, now) {
  if (!AUTH_MAX_FAILS) return 0;
  const e = failures.get(addr);
  return e && e.lockedUntil > now ? e.lockedUntil - now : 0;
}

function recordFailure(addr, now) {
  if (!AUTH_MAX_FAILS) return;
  let e = failures.get(addr);
  if (!e || (e.lockedUntil <= now && now - e.first > AUTH_WINDOW_MS)) {
    if (!e && failures.size >= MAX_TRACKED_CLIENTS) {
      failures.delete(failures.keys().next().value); // drop the oldest entry
    }
    e = { count: 0, first: now, lockedUntil: 0 };
    failures.set(addr, e);
  }
  e.count += 1;
  if (e.count >= AUTH_MAX_FAILS) e.lockedUntil = now + AUTH_LOCK_MS;
}

setInterval(() => {
  const now = Date.now();
  for (const [addr, e] of failures) {
    if (e.lockedUntil <= now && now - e.first > AUTH_WINDOW_MS) failures.delete(addr);
  }
}, 60000).unref();

const server = http.createServer((req, res) => {
  // Respond to OPTIONS requests directly to prevent them from hitting the
  // upstream MCP server (which may not support them or crash on non-post paths).
  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "POST, GET, OPTIONS",
      "Access-Control-Allow-Headers": "Authorization, Content-Type",
    });
    res.end();
    return;
  }

  // Unauthenticated liveness probe for Docker/Portainer. Exposes nothing but "ok".
  if (req.method === "GET" || req.method === "HEAD") {
    const pathOnly = String(req.url || "").split("?")[0];
    if (pathOnly === "/health") {
      const body = JSON.stringify({ status: "ok" });
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(body),
        "Cache-Control": "no-store",
      });
      res.end(req.method === "HEAD" ? undefined : body);
      return;
    }
  }

  // Locked-out clients are rejected before the key is even compared, so a
  // brute-force attempt gets no further signal.
  const addr = clientAddress(req);
  const now = Date.now();
  const lockedMs = lockRemainingMs(addr, now);
  if (lockedMs > 0) {
    res.writeHead(429, {
      "Content-Type": "text/plain",
      "Retry-After": String(Math.ceil(lockedMs / 1000)),
    });
    res.end("Too Many Requests");
    return;
  }

  if (!isAuthorized(req.headers["authorization"])) {
    recordFailure(addr, now);
    res.writeHead(401, { "Content-Type": "text/plain" });
    res.end("Unauthorized");
    return;
  }

  if (req.method !== "POST") {
    forward(req, res);
    return;
  }

  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    const rawBody = Buffer.concat(chunks).toString("utf8");
    let jsonBody = null;
    try {
      jsonBody = JSON.parse(rawBody);
    } catch {
      // Not JSON (SSE etc.) – forward untouched.
    }

    if (!jsonBody) {
      req.body = rawBody; // no-op placeholder; forward below uses original stream
      forward(req, res);
      return;
    }

    // Single JSON-RPC message.
    if (!Array.isArray(jsonBody)) {
      if (jsonBody && typeof jsonBody === "object") {
        if (isAliasListRequest(jsonBody)) {
          respondDirect(jsonBody, res);
          return;
        }
        applyAlias(jsonBody);
      }
      const intercept = jsonBody && jsonBody.method === "tools/list";
      const newBody = Buffer.from(JSON.stringify(jsonBody), "utf8");
      forward(req, res, newBody, intercept ? makeResponseHandler(true, []) : undefined);
      return;
    }

    // JSON-RPC batch: answer ssh_list_aliases locally, forward everything else,
    // then merge both sets of responses.
    const locals = [];
    const upstreamMessages = [];
    let interceptTools = false;
    for (const m of jsonBody) {
      if (m && typeof m === "object") {
        if (isAliasListRequest(m)) {
          if (m.id !== undefined) locals.push(aliasResponse(m)); // notifications get no reply
          continue;
        }
        if (m.method === "tools/list") interceptTools = true;
        applyAlias(m);
      }
      upstreamMessages.push(m);
    }

    if (upstreamMessages.length === 0) {
      if (locals.length === 0) {
        res.writeHead(202);
        res.end();
      } else {
        sendJson(res, 200, locals);
      }
      return;
    }

    const newBody = Buffer.from(JSON.stringify(upstreamMessages), "utf8");
    const needsHandler = interceptTools || locals.length > 0;
    forward(req, res, newBody, needsHandler ? makeResponseHandler(interceptTools, locals) : undefined);
  });
});

// Auth check is per-request; aliases are loaded from file fresh on each read.
// The admin server mutates the file and calls onReload (loadAliases) to keep
// the in-memory registry in sync.

server.listen(LISTEN_PORT, () => {
  console.log(
    `Auth proxy listening on port ${LISTEN_PORT}, forwarding to ${TARGET_HOST}:${TARGET_PORT}`
  );
});

// Admin server (UI + REST API for the alias registry) on its own port.
// Disabled when SSHMCP_ADMIN_PASSWORD is empty.
const { startAdminServer } = require("./admin-server.js");
startAdminServer({
  port: ADMIN_PORT,
  password: ADMIN_PASSWORD,
  aliasesFile: ALIASES_FILE,
  onReload: loadAliases, // reload aliases after every admin change so the proxy uses them immediately
});
