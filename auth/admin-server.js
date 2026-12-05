// auth/admin-server.js
// Password-protected admin server for the SSH alias registry.
// Serves the web UI (auth/admin-ui.html) plus a REST API on the admin port (default 8825).
// The CLI (auth/manage-aliases.mjs) talks to the same REST API.
// Auth: a single password. Login sets an HttpOnly cookie; the API also
// accepts "X-Admin-Token: <hmac>" (used by the CLI). Both tokens are an
// HMAC-SHA256 of the password - possession of the token == admin access.
//
// API: /api/aliases[/<name>], GET /api/export[?secrets=1],
//      POST /api/import?mode=merge|replace[&dry_run=1],
//      GET /api/hostkeys, PUT|DELETE /api/hostkeys/<host:port>
//
// Hardening: constant-time credential checks, lockout after repeated failed
// logins / wrong tokens (HTTP 429, see SSHMCP_AUTH_* env vars), security
// headers, and a Secure cookie flag when served behind HTTPS.

const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const MAX_ALIASES = 20;
const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$/;
const FP_RE = /^SHA256:[A-Za-z0-9+/]{43}$/;
const ADDR_RE = /^[A-Za-z0-9._:\[\]-]{1,260}$/;
const UI_FILE = path.join(__dirname, "admin-ui.html");

// Own-property check: names like "constructor" or "toString" are NOT existing aliases.
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const isPlainObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

function tokenFor(password) {
  return crypto
    .createHmac("sha256", String(password))
    .update("sshmcp-admin-session-v1")
    .digest("hex");
}

// Constant-time string comparison (hashes first, so lengths do not leak).
function safeEqual(a, b) {
  const ha = crypto.createHash("sha256").update(String(a), "utf8").digest();
  const hb = crypto.createHash("sha256").update(String(b), "utf8").digest();
  return crypto.timingSafeEqual(ha, hb);
}

function readJson(file) {
  try {
    const d = JSON.parse(fs.readFileSync(file, "utf8"));
    return isPlainObject(d) ? d : {};
  } catch {
    return {};
  }
}

// Atomic write: write a temp file, then rename over the target.
function writeJson(file, data) {
  const tmp = file + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + "\n", { encoding: "utf8", mode: 0o600 });
  fs.renameSync(tmp, file);
}

function publicView(aliases) {
  return Object.keys(aliases)
    .sort()
    .map((name) => {
      const a = aliases[name];
      return {
        alias: name,
        host: a.host,
        port: a.port != null ? a.port : 22,
        username: a.username,
        hasPassword: Boolean(a.password),
        hasKeyPath: Boolean(a.key_path),
      };
    });
}

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq > 0) out[part.slice(0, eq).trim()] = part.slice(eq + 1).trim();
  }
  return out;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (c) => {
      size += c.length;
      if (size > 1024 * 1024) {
        reject(new Error("body too large"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Cache-Control": "no-store",
};

function send(res, status, type, body) {
  const buf = Buffer.from(body, "utf8");
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    "Content-Type": type,
    "Content-Length": buf.length,
  });
  res.end(buf);
}

function sendJson(res, status, obj, extraHeaders) {
  const buf = Buffer.from(JSON.stringify(obj, null, 2), "utf8");
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    "Content-Type": "application/json",
    "Content-Length": buf.length,
    ...(extraHeaders || {}),
  });
  res.end(buf);
}

function decode(s) {
  try {
    return decodeURIComponent(s);
  } catch {
    return null;
  }
}

// Validate one entry for create (existing == null) or update.
// Returns { error } or { entry }.
function validateEntry(name, body, existing) {
  if (!NAME_RE.test(name)) {
    return { error: "invalid alias name (a-z0-9, _ , - , max 32 chars)" };
  }
  if (!isPlainObject(body)) return { error: "entry must be an object" };
  if (body.host !== undefined && (typeof body.host !== "string" || !body.host.trim())) {
    return { error: "host must be a non-empty string" };
  }
  if (body.username !== undefined && (typeof body.username !== "string" || !body.username.trim())) {
    return { error: "username must be a non-empty string" };
  }
  if (body.port !== undefined) {
    const port = Number(body.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return { error: "port must be an integer between 1 and 65535" };
    }
  }
  if (body.password !== undefined && typeof body.password !== "string") {
    return { error: "password must be a string" };
  }
  if (body.key_path !== undefined && typeof body.key_path !== "string") {
    return { error: "key_path must be a string" };
  }

  const entry = existing
    ? {
        host: existing.host,
        port: existing.port,
        username: existing.username,
        password: existing.password,
        key_path: existing.key_path,
      }
    : {};

  if (body.host !== undefined) entry.host = body.host.trim();
  if (body.username !== undefined) entry.username = body.username.trim();
  if (body.port !== undefined) entry.port = Number(body.port);
  if (body.password !== undefined) entry.password = body.password === "" ? undefined : body.password;
  if (body.key_path !== undefined) entry.key_path = body.key_path === "" ? undefined : body.key_path;

  if (!entry.host || !entry.username || (!entry.password && !entry.key_path)) {
    return { error: "host, username and (password or key_path) are required" };
  }
  return { entry };
}

// Export format: { version: 1, exported_at, secrets, aliases: { name: {...} } }.
// Without secrets, passwords are left out (entries keep host/port/username/key_path).
function buildExport(aliases, withSecrets) {
  const out = {};
  for (const name of Object.keys(aliases).sort()) {
    const a = aliases[name];
    const e = { host: a.host, port: a.port != null ? a.port : 22, username: a.username };
    if (a.key_path) e.key_path = a.key_path;
    if (withSecrets && a.password) e.password = a.password;
    out[name] = e;
  }
  return { version: 1, exported_at: new Date().toISOString(), secrets: Boolean(withSecrets), aliases: out };
}

// Accepts the export format ({version, aliases}) or a plain alias map.
function extractImportMap(body) {
  if (!isPlainObject(body)) return { error: "import body must be a JSON object" };
  if (own(body, "aliases") && isPlainObject(body.aliases) && typeof body.aliases.host !== "string") {
    return { map: body.aliases };
  }
  return { map: body };
}

// Compute the result of an import without touching the disk.
// Entries without credentials inherit the existing alias' credentials.
function planImport(current, importMap, mode) {
  const names = Object.keys(importMap);
  const errors = [];
  const valid = {};
  for (const name of names) {
    const existing = own(current, name) ? current[name] : null;
    const r = validateEntry(name, importMap[name], existing);
    if (r.error) errors.push({ alias: name, error: r.error });
    else valid[name] = r.entry;
  }
  const next = mode === "replace" ? {} : { ...current };
  for (const name of Object.keys(valid)) next[name] = valid[name];
  const nextNames = Object.keys(next);
  const added = Object.keys(valid).filter((n) => !own(current, n)).sort();
  const updated = Object.keys(valid).filter((n) => own(current, n)).sort();
  const removed = mode === "replace" ? Object.keys(current).filter((n) => !own(next, n)).sort() : [];
  return { next, valid, errors, added, updated, removed, total: nextNames.length, count: names.length };
}

function startAdminServer({ port, password, aliasesFile, onReload, knownHostsFile, knownHosts }) {
  // Trim: env values from Portainer often carry trailing whitespace/newlines,
  // or literal wrapping quotes when a YAML value was pasted into the field.
  let p = String(password || "").trim();
  if ((p.startsWith('"') && p.endsWith('"')) || (p.startsWith("'") && p.endsWith("'"))) {
    p = p.slice(1, -1).trim();
  }
  password = p;
  if (!password) {
    console.warn("SSHMCP_ADMIN_PASSWORD is not set - admin server disabled.");
    return null;
  }
  if (password === "CHANGE_ME_ADMIN" || password.length < 12) {
    console.warn("WARNING: the admin password is a placeholder or shorter than 12 characters - set a strong SSHMCP_ADMIN_PASSWORD.");
  }

  const expectedToken = tokenFor(password);

  // Host-key store (shared file with the SSH core); created lazily.
  let hk = knownHosts || null;
  const getKnownHosts = () => {
    if (!hk) {
      const file =
        knownHostsFile ||
        process.env.SSHMCP_KNOWN_HOSTS_FILE ||
        path.join(path.dirname(aliasesFile), "known_hosts.json");
      hk = require("./ssh-core.js").createKnownHosts(file);
    }
    return hk;
  };
  const hostKeyMode = () => {
    const m = String(process.env.SSHMCP_HOSTKEY_MODE || "tofu").toLowerCase();
    return ["tofu", "strict", "off"].includes(m) ? m : "tofu";
  };

  // Lockout per client address (same settings as the MCP proxy).
  const intEnv = (name, def) => {
    const n = parseInt(process.env[name] || "", 10);
    return Number.isFinite(n) && n >= 0 ? n : def;
  };
  const maxFails = intEnv("SSHMCP_AUTH_MAX_FAILS", 10);
  const windowMs = intEnv("SSHMCP_AUTH_WINDOW_MS", 60000);
  const lockMs = intEnv("SSHMCP_AUTH_LOCK_MS", 300000);
  const MAX_TRACKED = 10000;
  const failures = new Map(); // address -> { count, first, lockedUntil }

  const addrOf = (req) => (req.socket && req.socket.remoteAddress) || "unknown";
  const lockRemaining = (addr, now) => {
    if (!maxFails) return 0;
    const e = failures.get(addr);
    return e && e.lockedUntil > now ? e.lockedUntil - now : 0;
  };
  const recordFailure = (addr, now) => {
    if (!maxFails) return;
    let e = failures.get(addr);
    if (!e || (e.lockedUntil <= now && now - e.first > windowMs)) {
      if (!e && failures.size >= MAX_TRACKED) failures.delete(failures.keys().next().value);
      e = { count: 0, first: now, lockedUntil: 0 };
      failures.set(addr, e);
    }
    e.count += 1;
    if (e.count >= maxFails) e.lockedUntil = now + lockMs;
  };
  const sweep = setInterval(() => {
    const now = Date.now();
    for (const [addr, e] of failures) {
      if (e.lockedUntil <= now && now - e.first > windowMs) failures.delete(addr);
    }
  }, 60000);
  sweep.unref();

  const tooMany = (res, ms) =>
    sendJson(res, 429, { error: "too many failed attempts" }, { "Retry-After": String(Math.ceil(ms / 1000)) });

  const saveAliases = (res, aliases, failMsg) => {
    try {
      writeJson(aliasesFile, aliases);
    } catch (err) {
      sendJson(res, 500, { error: failMsg + err.code + " - ist das data/ Verzeichnis beschreibbar?" });
      return false;
    }
    if (onReload) onReload();
    return true;
  };

  async function handle(req, res) {
    const url = new URL(req.url, "http://localhost");
    const cookies = parseCookies(req.headers.cookie);
    const token = cookies.sshmcp_admin || req.headers["x-admin-token"];
    const authed = Boolean(token) && safeEqual(token, expectedToken);
    const addr = addrOf(req);
    const now = Date.now();

    // Web UI (single static file, no secrets in it)
    if (req.method === "GET" && (url.pathname === "/" || url.pathname === "/index.html")) {
      let html;
      try {
        html = fs.readFileSync(UI_FILE, "utf8");
      } catch {
        return send(res, 500, "text/plain; charset=utf-8", "admin-ui.html fehlt im Image (Dockerfile: COPY auth/admin-ui.html ./admin-ui.html)");
      }
      return send(res, 200, "text/html; charset=utf-8", html);
    }

    // Everything below (login + API) is subject to the lockout.
    const lockedMs = lockRemaining(addr, now);
    if (lockedMs > 0) return tooMany(res, lockedMs);

    // Login (no auth required)
    if (req.method === "POST" && url.pathname === "/login") {
      let bodyErr = null;
      let ok = false;
      try {
        const body = JSON.parse(await readBody(req));
        ok = safeEqual(String(body.password).trim(), password);
      } catch (err) {
        bodyErr = err.message;
      }
      if (bodyErr || !ok) {
        recordFailure(addr, now);
        return sendJson(res, 401, { error: bodyErr || "invalid password" });
      }
      const secure =
        (req.socket && req.socket.encrypted) || req.headers["x-forwarded-proto"] === "https" ? "; Secure" : "";
      return sendJson(res, 200, { ok: true }, {
        "Set-Cookie": `sshmcp_admin=${expectedToken}; HttpOnly; SameSite=Lax; Path=/${secure}`,
      });
    }

    if (!authed) {
      // Requests without any credential (e.g. the UI probing before login) are
      // not counted; a presented but wrong token is.
      if (token) recordFailure(addr, now);
      return sendJson(res, 401, { error: "unauthorized" });
    }

    const base = "/api/aliases";
    const aliasMatch = url.pathname.match(/^\/api\/aliases\/([^/]+)$/);
    const hostKeyMatch = url.pathname.match(/^\/api\/hostkeys\/([^/]+)$/);

    if (req.method === "GET" && url.pathname === base) {
      return sendJson(res, 200, { aliases: publicView(readJson(aliasesFile)) });
    }

    if (aliasMatch) {
      const name = decode(aliasMatch[1]);
      if (name === null) return sendJson(res, 400, { error: "invalid alias name encoding" });

      if (req.method === "GET") {
        const aliases = readJson(aliasesFile);
        if (!own(aliases, name)) return sendJson(res, 404, { error: "alias not found" });
        return sendJson(res, 200, { alias: name, ...publicView(aliases).find((x) => x.alias === name) });
      }

      if (req.method === "PUT") {
        let body;
        try {
          body = JSON.parse(await readBody(req));
        } catch (err) {
          return sendJson(res, 400, { error: "invalid JSON: " + err.message });
        }
        const aliases = readJson(aliasesFile);
        const existing = own(aliases, name) ? aliases[name] : null;
        const result = validateEntry(name, body, existing);
        if (result.error) return sendJson(res, 400, { error: result.error });
        if (!existing && Object.keys(aliases).length >= MAX_ALIASES) {
          return sendJson(res, 400, { error: `maximum of ${MAX_ALIASES} aliases reached` });
        }
        aliases[name] = result.entry;
        if (!saveAliases(res, aliases, "Speichern fehlgeschlagen: ")) return;
        return sendJson(res, 200, { ok: true, ...publicView(aliases).find((x) => x.alias === name) });
      }

      if (req.method === "DELETE") {
        const aliases = readJson(aliasesFile);
        if (!own(aliases, name)) return sendJson(res, 404, { error: "alias not found" });
        delete aliases[name];
        if (!saveAliases(res, aliases, "Löschen fehlgeschlagen: ")) return;
        return sendJson(res, 200, { ok: true });
      }
    }

    // ----- export -----
    if (req.method === "GET" && url.pathname === "/api/export") {
      const withSecrets = url.searchParams.get("secrets") === "1";
      const date = new Date().toISOString().slice(0, 10);
      const filename = `ssh_aliases${withSecrets ? "_backup" : ""}-${date}.json`;
      return sendJson(res, 200, buildExport(readJson(aliasesFile), withSecrets), {
        "Content-Disposition": `attachment; filename="${filename}"`,
      });
    }

    // ----- import -----
    if (req.method === "POST" && url.pathname === "/api/import") {
      const mode = url.searchParams.get("mode") || "merge";
      if (mode !== "merge" && mode !== "replace") {
        return sendJson(res, 400, { error: "mode must be merge or replace" });
      }
      const dryRun = url.searchParams.get("dry_run") === "1";
      let body;
      try {
        body = JSON.parse(await readBody(req));
      } catch (err) {
        return sendJson(res, 400, { error: "invalid JSON: " + err.message });
      }
      const ex = extractImportMap(body);
      if (ex.error) return sendJson(res, 400, { error: ex.error });
      if (Object.keys(ex.map).length === 0) return sendJson(res, 400, { error: "no aliases to import" });

      const current = readJson(aliasesFile);
      const plan = planImport(current, ex.map, mode);
      const summary = {
        mode,
        dry_run: dryRun,
        added: plan.added,
        updated: plan.updated,
        removed: plan.removed,
        errors: plan.errors,
        total: plan.total,
      };
      if (mode === "replace" && plan.errors.length) {
        return sendJson(res, 400, { ok: false, error: "replace aborted: not all entries are valid", ...summary, added: [], updated: [], removed: [] });
      }
      if (plan.total > MAX_ALIASES) {
        return sendJson(res, 400, { ok: false, error: `maximum of ${MAX_ALIASES} aliases exceeded`, ...summary, added: [], updated: [], removed: [] });
      }
      if (!Object.keys(plan.valid).length) {
        return sendJson(res, 400, { ok: false, error: "no valid entries", ...summary });
      }
      if (dryRun) return sendJson(res, 200, { ok: true, ...summary });
      if (!saveAliases(res, plan.next, "Import fehlgeschlagen: ")) return;
      return sendJson(res, 200, { ok: true, ...summary });
    }

    // ----- host keys -----
    if (req.method === "GET" && url.pathname === "/api/hostkeys") {
      try {
        return sendJson(res, 200, { mode: hostKeyMode(), hostkeys: getKnownHosts().list() });
      } catch (err) {
        return sendJson(res, 500, { error: "host key store unavailable: " + err.message });
      }
    }

    if (hostKeyMatch) {
      const address = decode(hostKeyMatch[1]);
      if (address === null || !ADDR_RE.test(address)) {
        return sendJson(res, 400, { error: "invalid address (expected host:port)" });
      }
      const key = address.toLowerCase();
      if (req.method === "PUT") {
        let body;
        try {
          body = JSON.parse(await readBody(req));
        } catch (err) {
          return sendJson(res, 400, { error: "invalid JSON: " + err.message });
        }
        const fp = isPlainObject(body) ? body.fingerprint : undefined;
        if (typeof fp !== "string" || !FP_RE.test(fp)) {
          return sendJson(res, 400, { error: "fingerprint must look like SHA256:<43 base64 chars>" });
        }
        try {
          const persisted = getKnownHosts().pin(key, fp);
          return sendJson(res, 200, { ok: true, address: key, fingerprint: fp, persisted });
        } catch (err) {
          return sendJson(res, 400, { error: err.message });
        }
      }
      if (req.method === "DELETE") {
        try {
          if (!getKnownHosts().forget(key)) return sendJson(res, 404, { error: "host key not found" });
          return sendJson(res, 200, { ok: true });
        } catch (err) {
          return sendJson(res, 500, { error: "forget failed: " + err.message });
        }
      }
    }

    return sendJson(res, 404, { error: "not found" });
  }

  const server = http.createServer((req, res) => {
    handle(req, res).catch((err) => {
      console.error("[admin] request error:", err.message);
      if (!res.headersSent) sendJson(res, 500, { error: "internal error" });
      else res.end();
    });
  });

  server.on("close", () => clearInterval(sweep));

  server.listen(port, () => {
    console.log(`Admin server (alias registry) listening on port ${port}`);
  });

  return server;
}

module.exports = { startAdminServer, tokenFor };

// Allow running standalone: node auth/admin-server.js
if (require.main === module) {
  const PORT = parseInt(process.env.SSHMCP_ADMIN_PORT || "8825", 10);
  const FILE = process.env.SSHMCP_ALIASES_FILE || path.join(__dirname, "data", "ssh_aliases.json");
  startAdminServer({ port: PORT, password: process.env.SSHMCP_ADMIN_PASSWORD || "", aliasesFile: FILE });
}
