// Tests for the embedded SSH MCP core (fake ssh2 client, real HTTP).
// Run: node auth/test-ssh-core.js
const assert = require("node:assert");
const { EventEmitter } = require("node:events");
const { startCore, parseAddress } = require("./ssh-core.js");

const connects = [];
class FakeClient extends EventEmitter {
  connect(cfg) {
    connects.push(cfg);
    setImmediate(() => (cfg.password === "bad" ? this.emit("error", new Error("All configured authentication methods failed")) : this.emit("ready")));
  }
  exec(cmd, cb) {
    const stream = new EventEmitter();
    stream.stderr = new EventEmitter();
    stream.close = () => setImmediate(() => stream.emit("close", null, "SIGTERM"));
    setImmediate(() => {
      cb(null, stream);
      if (cmd === "hang") return;
      if (cmd === "fail") { stream.stderr.emit("data", Buffer.from("boom")); return stream.emit("close", 3); }
      if (cmd === "long") { stream.emit("data", Buffer.from("x".repeat(500))); return stream.emit("close", 0); }
      stream.emit("data", Buffer.from("out:" + cmd));
      stream.emit("close", 0);
    });
  }
  forwardOut(a, b, c, d, cb) { cb(new Error("no route")); }
  end() { setImmediate(() => this.emit("close")); }
}

const PORT = 18930;
const base = `http://127.0.0.1:${PORT}/`;
const post = async (body, headers) => {
  const res = await fetch(base, { method: "POST", headers: { "Content-Type": "application/json", ...(headers || {}) }, body: typeof body === "string" ? body : JSON.stringify(body) });
  const text = await res.text();
  return { status: res.status, headers: res.headers, json: text ? JSON.parse(text) : null };
};
let rid = 0;
const call = async (name, args) => {
  const r = await post({ jsonrpc: "2.0", id: ++rid, method: "tools/call", params: { name, arguments: args } });
  const result = r.json.result;
  let data = result.content[0].text;
  if (!result.isError) { try { data = JSON.parse(data); } catch {} }
  return { isError: result.isError, data };
};

(async () => {
  const handle = startCore({ Client: FakeClient, port: PORT, maxSessions: 2, execTimeoutMs: 300, maxOutput: 100, reservedPorts: [8822] });
  await new Promise((r) => setTimeout(r, 200));

  assert.deepStrictEqual(parseAddress("example.com:2222"), { host: "example.com", port: 2222 });
  assert.deepStrictEqual(parseAddress("example.com"), { host: "example.com", port: 22 });
  assert.deepStrictEqual(parseAddress("[::1]:2200"), { host: "::1", port: 2200 });
  assert.throws(() => parseAddress("host:99999"));
  console.log("PASS - address parsing");

  let r = await post({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "t", version: "1" } } });
  assert.strictEqual(r.json.result.protocolVersion, "2025-03-26");
  assert.ok(r.json.result.capabilities.tools && r.headers.get("mcp-session-id"));
  r = await post({ jsonrpc: "2.0", method: "notifications/initialized" });
  assert.strictEqual(r.status, 202);
  r = await post({ jsonrpc: "2.0", id: 2, method: "ping" });
  assert.deepStrictEqual(r.json.result, {});
  console.log("PASS - initialize / notification / ping");

  r = await post({ jsonrpc: "2.0", id: 3, method: "tools/list" });
  const names = r.json.result.tools.map((t) => t.name).sort();
  assert.deepStrictEqual(names, ["ssh_connect", "ssh_disconnect", "ssh_execute", "ssh_forward", "ssh_list_sessions"]);
  assert.ok(r.json.result.tools.every((t) => t.inputSchema && t.inputSchema.type === "object"));
  console.log("PASS - tools/list");

  const c1 = await call("ssh_connect", { address: "example.com:2222", username: "u", password: "pw" });
  assert.ok(!c1.isError && c1.data.authenticated && c1.data.session_id);
  assert.strictEqual(connects[0].port, 2222);
  assert.strictEqual(connects[0].host, "example.com");
  const sid = c1.data.session_id;
  console.log("PASS - ssh_connect (password)");

  const bad = await call("ssh_connect", { address: "h:22", username: "u", password: "bad" });
  assert.ok(bad.isError && /Failed to connect/.test(bad.data));
  const nocred = await call("ssh_connect", { address: "h:22", username: "u" });
  assert.ok(nocred.isError && /no credentials/.test(nocred.data));
  const nokey = await call("ssh_connect", { address: "h:22", username: "u", key_path: "/nonexistent/key" });
  assert.ok(nokey.isError && /cannot read key_path/.test(nokey.data));
  console.log("PASS - connect failures reported as tool errors");

  let e = await call("ssh_execute", { session_id: sid, command: "ls -la" });
  assert.deepStrictEqual([e.data.stdout, e.data.exit_code], ["out:ls -la", 0]);
  e = await call("ssh_execute", { session_id: sid, command: "fail" });
  assert.deepStrictEqual([e.data.stderr, e.data.exit_code], ["boom", 3]);
  e = await call("ssh_execute", { session_id: sid, command: "hang" });
  assert.strictEqual(e.data.timed_out, true);
  e = await call("ssh_execute", { session_id: sid, command: "long" });
  assert.ok(e.data.truncated && e.data.stdout.length === 100);
  console.log("PASS - ssh_execute (ok, failure, timeout, output cap)");

  const l = await call("ssh_list_sessions", {});
  assert.ok(l.data.some((s) => s.session_id === sid && s.address === "example.com:2222"));
  console.log("PASS - ssh_list_sessions");

  const fwBad = await call("ssh_forward", { session_id: sid, local_port: 8822, remote_address: "h", remote_port: 80 });
  assert.ok(fwBad.isError && /reserved/.test(fwBad.data));
  const fwLow = await call("ssh_forward", { session_id: sid, local_port: 80, remote_address: "h", remote_port: 80 });
  assert.ok(fwLow.isError);
  console.log("PASS - ssh_forward port restrictions");

  const c2 = await call("ssh_connect", { address: "b:22", username: "u", password: "pw" });
  const c3 = await call("ssh_connect", { address: "c:22", username: "u", password: "pw" });
  assert.ok(!c2.isError && c3.isError && /session limit/.test(c3.data));
  console.log("PASS - session limit");

  const d = await call("ssh_disconnect", { session_id: sid });
  assert.ok(!d.isError && /disconnected/.test(d.data));
  const after = await call("ssh_execute", { session_id: sid, command: "ls" });
  assert.ok(after.isError && /unknown session_id/.test(after.data));
  console.log("PASS - ssh_disconnect invalidates the session");

  r = await post([{ jsonrpc: "2.0", id: 10, method: "tools/list" }, { jsonrpc: "2.0", id: 11, method: "ping" }]);
  assert.ok(Array.isArray(r.json) && r.json.length === 2);
  r = await post([{ jsonrpc: "2.0", method: "notifications/initialized" }]);
  assert.strictEqual(r.status, 202);
  r = await post({ jsonrpc: "2.0", id: 12, method: "nope" });
  assert.strictEqual(r.json.error.code, -32601);
  r = await post({ jsonrpc: "2.0", id: 13, method: "tools/call", params: { name: "rm_rf", arguments: {} } });
  assert.strictEqual(r.json.error.code, -32602);
  r = await post("{not json");
  assert.strictEqual(r.status, 400);
  assert.strictEqual(r.json.error.code, -32700);
  const get = await fetch(base);
  assert.strictEqual(get.status, 405);
  console.log("PASS - batches, notifications, JSON-RPC errors, GET 405");

  console.log("ALL SSH CORE TESTS PASSED");
  handle.close();
  process.exit(0);
})().catch((err) => {
  console.error("FAIL:", err.stack || err.message);
  process.exit(1);
});
