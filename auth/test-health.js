// Tests for the unauthenticated /health endpoint of the auth proxy.
const { spawn } = require("child_process");
const http = require("http");

const PROXY_PORT = 18824;

function request(method, urlPath) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: "127.0.0.1", port: PROXY_PORT, path: urlPath, method },
      (res) => {
        let b = "";
        res.on("data", (c) => (b += c));
        res.on("end", () => resolve({ status: res.statusCode, body: b, headers: res.headers }));
      }
    );
    req.on("error", reject);
    req.end();
  });
}

async function main() {
  const proxy = spawn(process.execPath, [require("path").resolve("auth/auth-proxy.js")], {
    env: {
      ...process.env,
      SSHMCP_API_KEY: "health-test-key",
      SSHMCP_TARGET_HOST: "127.0.0.1",
      SSHMCP_TARGET_PORT: "1", // unreachable on purpose: /health must not depend on upstream
      SSHMCP_LISTEN_PORT: String(PROXY_PORT),
      SSHMCP_ADMIN_PASSWORD: "",
      SSHMCP_ALIASES_FILE: require("path").join(require("os").tmpdir(), "health-test-missing.json"),
    },
    stdio: "pipe",
  });
  await new Promise((r) => setTimeout(r, 700));

  const results = [];
  const check = (name, cond, extra) => {
    results.push(!!cond);
    console.log(`${cond ? "PASS" : "FAIL"} - ${name}${!cond && extra ? " :: " + extra : ""}`);
  };

  const a = await request("GET", "/health");
  check("GET /health without auth -> 200 {status:ok}", a.status === 200 && a.body === '{"status":"ok"}', a.status + " " + a.body);

  const b = await request("HEAD", "/health");
  check("HEAD /health -> 200, empty body", b.status === 200 && b.body === "", String(b.status));

  const c = await request("GET", "/health?probe=1");
  check("GET /health?probe=1 -> 200", c.status === 200, String(c.status));

  const d = await request("GET", "/mcp");
  check("GET /mcp without auth -> 401", d.status === 401, String(d.status));

  const e = await request("POST", "/health");
  check("POST /health without auth -> 401", e.status === 401, String(e.status));

  const f = await request("GET", "/healthz");
  check("GET /healthz without auth -> 401", f.status === 401, String(f.status));

  proxy.kill();
  if (results.some((ok) => !ok)) process.exit(1);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
