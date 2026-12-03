// Tests for the embedded SSH MCP core (fake ssh2 client, real HTTP).
// Run: node auth/test-ssh-core.js
const assert = require("node:assert");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { EventEmitter } = require("node:events");
const { Readable, Writable } = require("node:stream");
const { startCore, parseAddress, createKnownHosts, toFingerprint } = require("./ssh-core.js");

const HEX_A = "a".repeat(64);
const HEX_B = "b".repeat(64);
const FP_A = toFingerprint(HEX_A);
const FP_B = toFingerprint(HEX_B);
const hostHex = { "good.example": HEX_A, "changed.example": HEX_B, "new.example": HEX_A };

const files = new Map([["/etc/hostname", Buffer.from("fakehost\n")], ["/bin/blob", Buffer.from([1, 2, 0, 3])], ["/big", Buffer.alloc(300, 65)]]);
const writes = [];
const sftpFake = {
  on() {},
  stat(p, cb) {
    if (p === "/dir") return cb(null, { size: 0, isDirectory: () => true });
    if (!files.has(p)) return cb(new Error("No such file"));
    cb(null, { size: files.get(p).length, isDirectory: () => false });
  },
  readdir(p, cb) {
    cb(null, [
      { filename: "b.txt", attrs: { mode: 0o100644, size: 5, mtime: 1700000000 } },
      { filename: "a", attrs: { mode: 0o040755, size: 4096, mtime: 1700000001 } },
    ]);
  },
  createReadStream(p) {
    return Readable.from([files.get(p)]);
  },
  createWriteStream(p, o) {
    const chunks = [];
    const w = new Writable({
      write(c, e, cb) { chunks.push(c); cb(); },
      final(cb) {
        if (o.flags === "wx" && files.has(p)) { cb(new Error("Failure")); return; }
        files.set(p, Buffer.concat(chunks));
        writes.push({ p, flags: o.flags, mode: o.mode });
        cb();
      },
    });
    return w;
  },
};

class FakeClient extends EventEmitter {
  connect(cfg) {
    this.cfg = cfg;
    setImmediate(() => {
      if (cfg.password === "bad") return this.emit("error", new Error("All configured authentication methods failed"));
      const hex = hostHex[cfg.host] || HEX_A;
      if (cfg.hostVerifier && cfg.hostVerifier(hex) === false) return this.emit("error", new Error("Handshake failed: Host denied (verification failed)"));
      this.emit("ready");
    });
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
  sftp(cb) { setImmediate(() => cb(null, sftpFake)); }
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
const connect = (host, extra) => call("ssh_connect", { address: `${host}:22`, username: "u", password: "pw", ...(extra || {}) });

(async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sshcore-"));
  const khFile = path.join(tmp, "known_hosts.json");
  const knownHosts = createKnownHosts(khFile);
  const handle = startCore({ Client: FakeClient, port: PORT, maxSessions: 4, execTimeoutMs: 300, maxOutput: 100, maxFileBytes: 200, reservedPorts: [8822], knownHosts, hostKeyMode: "tofu" });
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
  r = await post({ jsonrpc: "2.0", id: 3, method: "tools/list" });
  const names = r.json.result.tools.map((t) => t.name).sort();
  assert.deepStrictEqual(names, [
    "ssh_connect", "ssh_disconnect", "ssh_download_file", "ssh_execute", "ssh_forward", "ssh_forward_close",
    "ssh_host_status", "ssh_list_files", "ssh_list_hostkeys", "ssh_list_sessions", "ssh_system_info", "ssh_upload_file",
  ]);
  assert.ok(r.json.result.tools.every((t) => t.inputSchema && t.inputSchema.type === "object"));
  console.log("PASS - initialize, notifications, tools/list (12 tools)");

  // host keys: TOFU
  const c1 = await connect("good.example");
  assert.ok(!c1.isError && c1.data.host_key === FP_A && /new/.test(c1.data.host_key_status), JSON.stringify(c1.data));
  assert.strictEqual(knownHosts.get("good.example:22").fingerprint, FP_A);
  assert.strictEqual(fs.statSync(khFile).mode & 0o777, 0o600);
  const c1b = await connect("good.example");
  assert.strictEqual(c1b.data.host_key_status, "verified");
  console.log("PASS - host key pinned on first use (file mode 0600), verified afterwards");

  knownHosts.pin("changed.example:22", FP_A);
  const mm = await connect("changed.example");
  assert.ok(mm.isError && /HOST KEY MISMATCH/.test(mm.data) && mm.data.includes(FP_A) && mm.data.includes(FP_B), mm.data);
  console.log("PASS - changed host key is rejected with both fingerprints");

  const hk = await call("ssh_list_hostkeys", {});
  assert.ok(hk.data.hostkeys.some((k) => k.address === "good.example:22") && hk.data.mode === "tofu");
  assert.ok(!TOOLS_HAVE_FORGET(await post({ jsonrpc: "2.0", id: 99, method: "tools/list" })), "no forget tool for MCP clients");
  console.log("PASS - hostkeys listable, but not forgettable via MCP");

  // strict + off modes
  const strict = startCore({ Client: FakeClient, port: PORT + 1, knownHosts, hostKeyMode: "strict" });
  const off = startCore({ Client: FakeClient, port: PORT + 2, knownHosts: createKnownHosts(path.join(tmp, "x.json")), hostKeyMode: "off" });
  await new Promise((r2) => setTimeout(r2, 100));
  const callOn = async (port, name, args) => {
    const rr = await fetch(`http://127.0.0.1:${port}/`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }) });
    const j = await rr.json();
    return { isError: j.result.isError, text: j.result.content[0].text };
  };
  const sUnknown = await callOn(PORT + 1, "ssh_connect", { address: "new.example:22", username: "u", password: "pw" });
  assert.ok(sUnknown.isError && /strict mode/.test(sUnknown.text) && sUnknown.text.includes(FP_A));
  const sKnown = await callOn(PORT + 1, "ssh_connect", { address: "good.example:22", username: "u", password: "pw" });
  assert.ok(!sKnown.isError);
  const oAny = await callOn(PORT + 2, "ssh_connect", { address: "changed.example:22", username: "u", password: "pw" });
  assert.ok(!oAny.isError && /unchecked/.test(oAny.text));
  strict.close(); off.close();
  console.log("PASS - strict mode rejects unknown keys, off mode skips the check");

  // plain behaviour
  const sid = c1.data.session_id;
  const bad = await connect("good.example", { password: "bad" });
  assert.ok(bad.isError && /Failed to connect/.test(bad.data));
  const nocred = await call("ssh_connect", { address: "h:22", username: "u" });
  assert.ok(nocred.isError && /no credentials/.test(nocred.data));
  let e = await call("ssh_execute", { session_id: sid, command: "ls -la" });
  assert.deepStrictEqual([e.data.stdout, e.data.exit_code], ["out:ls -la", 0]);
  e = await call("ssh_execute", { session_id: sid, command: "fail" });
  assert.deepStrictEqual([e.data.stderr, e.data.exit_code], ["boom", 3]);
  e = await call("ssh_execute", { session_id: sid, command: "hang" });
  assert.strictEqual(e.data.timed_out, true);
  e = await call("ssh_execute", { session_id: sid, command: "long" });
  assert.ok(e.data.truncated && e.data.stdout.length === 100);
  const si = await call("ssh_system_info", { session_id: sid });
  assert.ok(/hostname; uname/.test(si.data.stdout));
  console.log("PASS - connect errors, execute (ok, failure, timeout, cap), system info");

  // SFTP tools
  const ls = await call("ssh_list_files", { session_id: sid, path: "/tmp" });
  assert.deepStrictEqual(ls.data.entries.map((x) => [x.name, x.type, x.mode]), [["a", "dir", "0755"], ["b.txt", "file", "0644"]]);
  const dl = await call("ssh_download_file", { session_id: sid, path: "/etc/hostname" });
  assert.deepStrictEqual([dl.data.content, dl.data.encoding], ["fakehost\n", "utf8"]);
  const bin = await call("ssh_download_file", { session_id: sid, path: "/bin/blob" });
  assert.strictEqual(bin.data.encoding, "base64");
  assert.strictEqual(Buffer.from(bin.data.content, "base64").length, 4);
  const big = await call("ssh_download_file", { session_id: sid, path: "/big" });
  assert.ok(big.isError && /too large/.test(big.data));
  const dir = await call("ssh_download_file", { session_id: sid, path: "/dir" });
  assert.ok(dir.isError && /directory/.test(dir.data));
  const up = await call("ssh_upload_file", { session_id: sid, path: "/tmp/new.txt", content: "hello", mode: "0640" });
  assert.ok(!up.isError && up.data.bytes === 5);
  assert.strictEqual(files.get("/tmp/new.txt").toString(), "hello");
  assert.deepStrictEqual([writes[0].flags, writes[0].mode], ["wx", 0o640]);
  const up2 = await call("ssh_upload_file", { session_id: sid, path: "/tmp/new.txt", content: "again" });
  assert.ok(up2.isError && /overwrite=true/.test(up2.data));
  const up3 = await call("ssh_upload_file", { session_id: sid, path: "/tmp/new.txt", content: Buffer.from("again").toString("base64"), encoding: "base64", overwrite: true });
  assert.ok(!up3.isError && files.get("/tmp/new.txt").toString() === "again");
  assert.ok((await call("ssh_upload_file", { session_id: sid, path: "/x", content: "y".repeat(300) })).isError);
  assert.ok((await call("ssh_upload_file", { session_id: sid, path: "/x", content: "a", mode: "rwx" })).isError);
  assert.ok((await call("ssh_upload_file", { session_id: sid, path: "/x", content: "%%%", encoding: "base64" })).isError);
  console.log("PASS - SFTP list/download/upload incl. limits, binary, overwrite protection");

  // misc tools
  const hs = await call("ssh_host_status", { address: `127.0.0.1:${PORT}` });
  assert.ok(hs.data.reachable && hs.data.latency_ms >= 0 && hs.data.pinned_host_key === null);
  const hs2 = await call("ssh_host_status", { address: "127.0.0.1:1" });
  assert.strictEqual(hs2.data.reachable, false);
  assert.ok((await call("ssh_forward", { session_id: sid, local_port: 8822, remote_address: "h", remote_port: 80 })).isError);
  assert.ok((await call("ssh_forward_close", { session_id: sid, local_port: 12345 })).isError);
  const l = await call("ssh_list_sessions", {});
  assert.ok(l.data.some((s) => s.session_id === sid));
  console.log("PASS - host status, forward restrictions, list sessions");

  const d = await call("ssh_disconnect", { session_id: sid });
  assert.ok(!d.isError);
  assert.ok((await call("ssh_execute", { session_id: sid, command: "ls" })).isError);
  r = await post([{ jsonrpc: "2.0", id: 10, method: "tools/list" }, { jsonrpc: "2.0", id: 11, method: "ping" }]);
  assert.ok(Array.isArray(r.json) && r.json.length === 2);
  r = await post({ jsonrpc: "2.0", id: 13, method: "tools/call", params: { name: "rm_rf", arguments: {} } });
  assert.strictEqual(r.json.error.code, -32602);
  r = await post("{not json");
  assert.strictEqual(r.status, 400);
  assert.strictEqual((await fetch(base)).status, 405);
  console.log("PASS - disconnect, batches, JSON-RPC errors");

  // known hosts store
  const kh = createKnownHosts(path.join(tmp, "k2.json"));
  assert.throws(() => kh.pin("bad addr", FP_A));
  assert.throws(() => kh.pin("a:22", "SHA256:short"));
  assert.strictEqual(kh.pin("a:22", FP_A), true);
  assert.strictEqual(kh.forget("a:22"), true);
  assert.strictEqual(kh.forget("a:22"), false);
  fs.writeFileSync(path.join(tmp, "plainfile"), "x");
  const ro = createKnownHosts(path.join(tmp, "plainfile", "k.json"));
  assert.strictEqual(ro.pin("a:22", FP_A), false);
  assert.strictEqual(ro.check("a:22", FP_B, "tofu").ok, false, "in-memory pin still detects mismatches");
  console.log("PASS - known hosts store (validation, forget, unwritable fallback)");

  console.log("ALL SSH CORE TESTS PASSED");
  handle.close();
  fs.rmSync(tmp, { recursive: true, force: true });
  process.exit(0);
})().catch((err) => {
  console.error("FAIL:", err.stack || err.message);
  process.exit(1);
});

function TOOLS_HAVE_FORGET(listResp) {
  return listResp.json.result.tools.some((t) => /forget|pin/.test(t.name));
}
