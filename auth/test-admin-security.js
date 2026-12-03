// Tests for admin-server hardening: lockout, constant-time checks, headers, cookie flags.
// Run: node auth/test-admin-security.js
const assert = require("node:assert");
const http = require("node:http");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

process.env.SSHMCP_AUTH_MAX_FAILS = "3";
process.env.SSHMCP_AUTH_WINDOW_MS = "60000";
process.env.SSHMCP_AUTH_LOCK_MS = "1500";

const { startAdminServer, tokenFor } = require("./admin-server.js");

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sshmcp-admin-sec-"));
const aliasesFile = path.join(tmpDir, "aliases.json");
const port = 18927;
const password = "a-long-test-password";
const token = tokenFor(password);

function req(method, p, { token: tk, body, headers } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? null : Buffer.from(JSON.stringify(body), "utf8");
    const r = http.request(
      {
        hostname: "127.0.0.1",
        port,
        path: p,
        method,
        headers: {
          ...(tk ? { "X-Admin-Token": tk } : {}),
          ...(payload ? { "Content-Type": "application/json", "Content-Length": payload.length } : {}),
          ...(headers || {}),
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json = null;
          try { json = JSON.parse(text); } catch {}
          resolve({ status: res.statusCode, json, text, headers: res.headers });
        });
      }
    );
    r.on("error", reject);
    payload ? r.end(payload) : r.end();
  });
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let server;
(async () => {
  server = startAdminServer({ port, password, aliasesFile });
  await sleep(300);

  // security headers on UI and API
  const ui = await req("GET", "/");
  assert.strictEqual(ui.status, 200);
  assert.strictEqual(ui.headers["x-frame-options"], "DENY");
  assert.strictEqual(ui.headers["x-content-type-options"], "nosniff");
  assert.strictEqual(ui.headers["cache-control"], "no-store");
  const api = await req("GET", "/api/aliases", { token });
  assert.strictEqual(api.status, 200);
  assert.strictEqual(api.headers["x-frame-options"], "DENY");
  console.log("PASS - security headers on UI and API");

  // requests without credentials are never counted
  for (let i = 0; i < 10; i++) {
    assert.strictEqual((await req("GET", "/api/aliases")).status, 401);
  }
  assert.strictEqual((await req("GET", "/api/aliases", { token })).status, 200);
  console.log("PASS - credential-less probes do not trigger lockout");

  // cookie flags
  const login = await req("POST", "/login", { body: { password } });
  assert.strictEqual(login.status, 200);
  const cookie = String(login.headers["set-cookie"]);
  assert.ok(/HttpOnly/.test(cookie) && /SameSite=Lax/.test(cookie) && !/Secure/.test(cookie));
  const loginTls = await req("POST", "/login", { body: { password }, headers: { "X-Forwarded-Proto": "https" } });
  assert.ok(/Secure/.test(String(loginTls.headers["set-cookie"])), "Secure behind https proxy");
  console.log("PASS - cookie flags (HttpOnly, SameSite, Secure behind https)");

  // CRUD still works with the cookie-less token
  let r = await req("PUT", "/api/aliases/ssh1", { token, body: { host: "10.0.0.11", username: "root", password: "s3cret" } });
  assert.strictEqual(r.status, 200);
  r = await req("GET", "/api/aliases", { token });
  assert.ok(r.json.aliases.length === 1 && !JSON.stringify(r.json).includes("s3cret"));
  r = await req("DELETE", "/api/aliases/ssh1", { token });
  assert.strictEqual(r.status, 200);
  console.log("PASS - CRUD smoke test");

  // lockout: 2 wrong tokens + 1 wrong password = 3 failures
  assert.strictEqual((await req("GET", "/api/aliases", { token: "wrong-1" })).status, 401);
  assert.strictEqual((await req("GET", "/api/aliases", { token: "wrong-2" })).status, 401);
  assert.strictEqual((await req("POST", "/login", { body: { password: "nope" } })).status, 401);
  const locked = await req("GET", "/api/aliases", { token });
  assert.strictEqual(locked.status, 429, "valid token rejected while locked");
  assert.ok(Number(locked.headers["retry-after"]) >= 1, "Retry-After present");
  assert.strictEqual((await req("POST", "/login", { body: { password } })).status, 429, "valid login rejected while locked");
  assert.strictEqual((await req("GET", "/")).status, 200, "UI page stays reachable");
  console.log("PASS - lockout after repeated failures (token + login)");

  await sleep(1700);
  assert.strictEqual((await req("GET", "/api/aliases", { token })).status, 200, "works again after lock expires");
  console.log("PASS - lock expires");

  console.log("ALL ADMIN SECURITY TESTS PASSED");
  server.close();
  fs.rmSync(tmpDir, { recursive: true, force: true });
  process.exit(0);
})().catch((err) => {
  console.error("FAIL:", err.message);
  if (server) server.close();
  process.exit(1);
});
