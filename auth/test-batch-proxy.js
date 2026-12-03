// Tests for SSE tools/list patching and JSON-RPC batch handling in the auth proxy.
// Spins up a mock upstream core, starts the proxy with test env, asserts behavior.
const { spawn } = require("child_process");
const http = require("http");
const os = require("os");
const path = require("path");
const fs = require("fs");

const API_KEY = "batch-test-key";
const PROXY_PORT = 18823;
const MOCK_PORT = 18001;

let upstreamCalls = 0;
let lastUpstreamBody = null;

// Mock core: answers every message that has an id. Header x-mode: sse switches
// to a chunked text/event-stream response.
const mock = http.createServer((req, res) => {
  upstreamCalls++;
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    const parsed = JSON.parse(body);
    lastUpstreamBody = parsed;
    const msgs = Array.isArray(parsed) ? parsed : [parsed];
    const replies = msgs
      .filter((m) => m.id !== undefined)
      .map((m) => ({
        jsonrpc: "2.0",
        id: m.id,
        result:
          m.method === "tools/list"
            ? { tools: [{ name: "ssh_connect" }] }
            : { content: [{ type: "text", text: "echo:" + m.method }] },
      }));
    if (replies.length === 0) {
      res.writeHead(202);
      res.end();
      return;
    }
    const out = Array.isArray(parsed) ? replies : replies[0];
    if (req.headers["x-mode"] === "sse") {
      res.writeHead(200, { "Content-Type": "text/event-stream" }); // chunked, no content-length
      res.write("event: message\n");
      res.end("data: " + JSON.stringify(out) + "\n\n");
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(out));
  });
});

function post(payload, extraHeaders) {
  return new Promise((resolve, reject) => {
    const data = JSON.stringify(payload);
    const req = http.request(
      {
        host: "127.0.0.1",
        port: PROXY_PORT,
        path: "/mcp",
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(data),
          Authorization: "Bearer " + API_KEY,
          ...(extraHeaders || {}),
        },
      },
      (res) => {
        let b = "";
        res.on("data", (c) => (b += c));
        res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, raw: b }));
      }
    );
    req.on("error", reject);
    req.end(data);
  });
}

const parseJson = (r) => JSON.parse(r.raw);
function parseSse(r) {
  const out = [];
  for (const line of r.raw.split(/\r?\n/)) {
    if (!line.startsWith("data:")) continue;
    const p = JSON.parse(line.slice(5).trim());
    (Array.isArray(p) ? p : [p]).forEach((m) => out.push(m));
  }
  return out;
}
const aliasCall = (id) => ({ jsonrpc: "2.0", id, method: "tools/call", params: { name: "ssh_list_aliases", arguments: {} } });

async function main() {
  const tmpdir = fs.mkdtempSync(path.join(os.tmpdir(), "batchtest-"));
  const aliasesFile = path.join(tmpdir, "ssh_aliases.json");
  fs.writeFileSync(aliasesFile, JSON.stringify({ ssh1: { host: "10.9.9.9", port: 2222, username: "alice", password: "s3cret" } }));

  await new Promise((r) => mock.listen(MOCK_PORT, r));
  const proxy = spawn(process.execPath, [path.resolve("auth/auth-proxy.js")], {
    env: {
      ...process.env,
      SSHMCP_API_KEY: API_KEY,
      SSHMCP_TARGET_HOST: "127.0.0.1",
      SSHMCP_TARGET_PORT: String(MOCK_PORT),
      SSHMCP_TARGET_PATH: "/",
      SSHMCP_LISTEN_PORT: String(PROXY_PORT),
      SSHMCP_ADMIN_PASSWORD: "",
      SSHMCP_ALIASES_FILE: aliasesFile,
    },
    stdio: "pipe",
  });
  proxy.stderr.on("data", (d) => process.stderr.write(d));
  await new Promise((r) => setTimeout(r, 700));

  const results = [];
  const check = (name, cond, extra) => {
    results.push(!!cond);
    console.log(`${cond ? "PASS" : "FAIL"} - ${name}${!cond && extra ? " :: " + extra : ""}`);
  };

  // 1. SSE tools/list gets ssh_list_aliases and a valid content-length
  const s1 = await post({ jsonrpc: "2.0", id: 1, method: "tools/list" }, { "x-mode": "sse" });
  const sse1 = parseSse(s1);
  const names1 = sse1[0] && sse1[0].result.tools.map((t) => t.name);
  check(
    "SSE tools/list is patched, no chunked+content-length conflict",
    names1 && names1.includes("ssh_connect") && names1.includes("ssh_list_aliases") &&
      !s1.headers["transfer-encoding"] && Number(s1.headers["content-length"]) === Buffer.byteLength(s1.raw),
    s1.raw
  );

  // 2. single ssh_list_aliases request still returns a single object, no upstream call
  let before = upstreamCalls;
  const s2 = await post(aliasCall(2));
  const j2 = parseJson(s2);
  check("single alias call -> object, upstream untouched", !Array.isArray(j2) && j2.id === 2 && upstreamCalls === before, s2.raw);

  // 3. mixed batch keeps the other request and merges the alias answer
  before = upstreamCalls;
  const s3 = await post([{ jsonrpc: "2.0", id: 10, method: "ping" }, aliasCall(11)]);
  const j3 = parseJson(s3);
  const ids3 = Array.isArray(j3) ? j3.map((m) => m.id).sort() : [];
  check(
    "mixed batch -> both responses, alias call not forwarded",
    ids3.join() === "10,11" && upstreamCalls === before + 1 && lastUpstreamBody.length === 1 && lastUpstreamBody[0].id === 10,
    s3.raw
  );
  const aliasReply = Array.isArray(j3) && j3.find((m) => m.id === 11);
  check(
    "alias answer inside batch has aliases and no secrets",
    aliasReply && /ssh1/.test(aliasReply.result.content[0].text) && !/s3cret/.test(s3.raw),
    s3.raw
  );

  // 4. alias-only batch -> answered locally as array
  before = upstreamCalls;
  const s4 = await post([aliasCall(20), aliasCall(21)]);
  const j4 = parseJson(s4);
  check("alias-only batch -> array of 2, upstream untouched", Array.isArray(j4) && j4.length === 2 && upstreamCalls === before, s4.raw);

  // 5. alias notification (no id) in a batch gets no reply
  const s5 = await post([{ jsonrpc: "2.0", id: 30, method: "ping" }, { jsonrpc: "2.0", method: "ssh_list_aliases" }]);
  const j5 = parseJson(s5);
  check("alias notification in batch produces no response", Array.isArray(j5) && j5.length === 1 && j5[0].id === 30, s5.raw);

  // 6. alias-only batch of notifications -> 202, empty
  before = upstreamCalls;
  const s6 = await post([{ jsonrpc: "2.0", method: "ssh_list_aliases" }]);
  check("alias-notification-only batch -> 202", s6.status === 202 && s6.raw === "" && upstreamCalls === before, "status=" + s6.status);

  // 7. batch with tools/list + alias call: tools patched and merged
  const s7 = await post([{ jsonrpc: "2.0", id: 40, method: "tools/list" }, aliasCall(41)]);
  const j7 = parseJson(s7);
  const tl = Array.isArray(j7) && j7.find((m) => m.id === 40);
  check(
    "batch tools/list patched and merged with alias answer",
    tl && tl.result.tools.some((t) => t.name === "ssh_list_aliases") && j7.some((m) => m.id === 41),
    s7.raw
  );

  // 8. mixed batch over SSE: alias answer appended as an extra event
  const s8 = await post([{ jsonrpc: "2.0", id: 50, method: "ping" }, aliasCall(51)], { "x-mode": "sse" });
  const ids8 = parseSse(s8).map((m) => m.id).sort();
  check("mixed batch over SSE -> both responses", ids8.join() === "50,51", s8.raw);

  // 9. upstream got no alias message and ssh_connect alias in a batch is still resolved
  await post([
    { jsonrpc: "2.0", id: 60, method: "tools/call", params: { name: "ssh_connect", arguments: { address: "ssh1" } } },
    aliasCall(61),
  ]);
  const fwd = lastUpstreamBody[0].params.arguments;
  check(
    "ssh_connect alias in batch still resolved",
    lastUpstreamBody.length === 1 && fwd.address === "10.9.9.9:2222" && fwd.username === "alice",
    JSON.stringify(lastUpstreamBody)
  );

  proxy.kill();
  mock.close();
  fs.rmSync(tmpdir, { recursive: true, force: true });
  if (results.some((ok) => !ok)) process.exit(1);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
