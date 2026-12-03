// Tests for timing-safe key check and failed-auth lockout in the auth proxy.
const { spawn } = require("child_process");
const http = require("http");
const os = require("os");
const path = require("path");

const PROXY_PORT = 18825;
const KEY = "security-test-key";

function request(method, urlPath, token) {
  return new Promise((resolve, reject) => {
    const headers = token === undefined ? {} : { Authorization: token };
    const req = http.request(
      { host: "127.0.0.1", port: PROXY_PORT, path: urlPath, method, headers },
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
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function main() {
  const proxy = spawn(process.execPath, [path.resolve("auth/auth-proxy.js")], {
    env: {
      ...process.env,
      SSHMCP_API_KEY: KEY,
      SSHMCP_TARGET_HOST: "127.0.0.1",
      SSHMCP_TARGET_PORT: "1", // unreachable: an authorized request ends in 502, never 401/429
      SSHMCP_LISTEN_PORT: String(PROXY_PORT),
      SSHMCP_ADMIN_PASSWORD: "",
      SSHMCP_ALIASES_FILE: path.join(os.tmpdir(), "security-test-missing.json"),
      SSHMCP_AUTH_MAX_FAILS: "3",
      SSHMCP_AUTH_WINDOW_MS: "60000",
      SSHMCP_AUTH_LOCK_MS: "2000",
    },
    stdio: "pipe",
  });
  proxy.stderr.on("data", () => {});
  await sleep(700);

  const results = [];
  const check = (name, cond, extra) => {
    results.push(!!cond);
    console.log(`${cond ? "PASS" : "FAIL"} - ${name}${!cond && extra ? " :: " + extra : ""}`);
  };

  const ok = await request("GET", "/mcp", "Bearer " + KEY);
  check("valid key is accepted (not 401/429)", ok.status !== 401 && ok.status !== 429, String(ok.status));

  const lower = await request("GET", "/mcp", "bearer  " + KEY + "  ");
  check("lowercase scheme + extra whitespace still accepted", lower.status !== 401 && lower.status !== 429, String(lower.status));

  const f1 = await request("GET", "/mcp", "Bearer wrong");
  const f2 = await request("GET", "/mcp", "Bearer " + "x".repeat(5000));
  check("wrong keys (short and very long) -> 401", f1.status === 401 && f2.status === 401, f1.status + "," + f2.status);

  const noHeader = await request("GET", "/mcp");
  check("third failure (no header) -> 401", noHeader.status === 401, String(noHeader.status));

  const locked = await request("GET", "/mcp", "Bearer wrong");
  check(
    "4th attempt -> 429 with Retry-After",
    locked.status === 429 && Number(locked.headers["retry-after"]) >= 1,
    locked.status + " " + locked.headers["retry-after"]
  );

  const lockedValid = await request("GET", "/mcp", "Bearer " + KEY);
  check("valid key is also rejected while locked", lockedValid.status === 429, String(lockedValid.status));

  const health = await request("GET", "/health");
  check("/health stays reachable while locked", health.status === 200, String(health.status));

  const opts = await request("OPTIONS", "/mcp");
  check("OPTIONS stays reachable while locked", opts.status === 204, String(opts.status));

  await sleep(2300);
  const after = await request("GET", "/mcp", "Bearer " + KEY);
  check("valid key works again after lock expires", after.status !== 401 && after.status !== 429, String(after.status));

  proxy.kill();
  if (results.some((r) => !r)) process.exit(1);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
