// auth/ssh-core.js
// Embedded MCP SSH server (replaces the separate mingyang91/ssh-mcp container).
// Speaks MCP "streamable HTTP" (JSON responses, no server-initiated SSE) and
// keeps SSH sessions in-process using the `ssh2` library.
//
// Tools: ssh_connect, ssh_execute, ssh_system_info, ssh_list_files,
// ssh_download_file, ssh_upload_file, ssh_forward, ssh_forward_close,
// ssh_disconnect, ssh_list_sessions, ssh_host_status, ssh_list_hostkeys.
// The auth proxy still sits in front, resolves aliases and checks the API key;
// this server only listens on 127.0.0.1 inside the container.
//
// Host keys: trust-on-first-use by default (SSHMCP_HOSTKEY_MODE=tofu|strict|off),
// pinned fingerprints live in a known_hosts JSON file shared with the admin UI.
// MCP clients can only LIST pinned keys; forgetting/pinning is admin-only.

const http = require("http");
const net = require("net");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const SERVER_INFO = { name: "ssh-mcp-node", version: "1.1.0" };
const SUPPORTED_VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"];

const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const FP_RE = /^SHA256:[A-Za-z0-9+/]{43}$/;
const ADDR_RE = /^[A-Za-z0-9._:\[\]-]{1,260}$/;

// ---------- host key store ----------
function toFingerprint(h) {
  if (typeof h === "string" && FP_RE.test(h)) return h;
  let buf;
  if (Buffer.isBuffer(h)) buf = h;
  else if (typeof h === "string" && /^[0-9a-fA-F]{64}$/.test(h)) buf = Buffer.from(h, "hex");
  else throw new Error("unsupported host key hash");
  return "SHA256:" + buf.toString("base64").replace(/=+$/, "");
}

function hostKeyAddress(host, port) {
  const h = String(host).toLowerCase();
  return `${h.includes(":") ? "[" + h + "]" : h}:${port}`;
}

function createKnownHosts(file) {
  const memory = {};
  const readFileOnly = () => {
    try {
      const d = JSON.parse(fs.readFileSync(file, "utf8"));
      if (d && typeof d === "object" && !Array.isArray(d)) return d;
    } catch {}
    return {};
  };
  const write = (d) => {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const tmp = file + ".tmp";
    fs.writeFileSync(tmp, JSON.stringify(d, null, 2) + "\n", { mode: 0o600 });
    fs.renameSync(tmp, file);
  };
  const all = () => ({ ...readFileOnly(), ...memory });

  const api = {
    list() {
      const d = all();
      return Object.keys(d).sort().map((address) => ({ address, fingerprint: d[address].fingerprint, first_seen: d[address].first_seen }));
    },
    get(address) {
      const d = all();
      return own(d, address) ? d[address] : null;
    },
    // returns true when persisted to disk, false when only kept in memory
    pin(address, fingerprint) {
      if (!ADDR_RE.test(String(address))) throw new Error("invalid address (expected host:port)");
      if (!FP_RE.test(String(fingerprint))) throw new Error("invalid fingerprint (expected SHA256:<43 base64 chars>)");
      const entry = { fingerprint, first_seen: new Date().toISOString() };
      try {
        const d = readFileOnly();
        d[address] = entry;
        write(d);
        delete memory[address];
        return true;
      } catch {
        memory[address] = entry;
        return false;
      }
    },
    forget(address) {
      const d = readFileOnly();
      const had = own(d, address) || own(memory, address);
      delete memory[address];
      if (own(d, address)) {
        delete d[address];
        write(d);
      }
      return had;
    },
    check(address, fingerprint, mode) {
      if (mode === "off") return { ok: true, status: "unchecked" };
      const known = api.get(address);
      if (known) {
        if (known.fingerprint === fingerprint) return { ok: true, status: "verified" };
        return {
          ok: false,
          status: "mismatch",
          message:
            `HOST KEY MISMATCH for ${address}: pinned ${known.fingerprint}, server presented ${fingerprint}. ` +
            "This can mean a man-in-the-middle attack or a re-installed host. Verify out-of-band; an admin can forget the old key in the admin UI (Host-Keys).",
        };
      }
      if (mode === "strict") {
        return {
          ok: false,
          status: "unknown",
          message: `Unknown host key for ${address} (${fingerprint}); strict mode is on. An admin must pin this fingerprint in the admin UI (Host-Keys) first.`,
        };
      }
      const persisted = api.pin(address, fingerprint);
      return { ok: true, status: persisted ? "new (pinned on first use)" : "new (pinned in memory only - known_hosts not writable)" };
    },
  };
  return api;
}

// ---------- tools ----------
const S = (description) => ({ type: "string", description });
const TOOLS = [
  {
    name: "ssh_connect",
    description:
      "Connect to an SSH server (password, key_path or SSH agent). Verifies the host key (trust on first use). Returns a session_id for the other tools.",
    inputSchema: {
      type: "object",
      properties: {
        address: S("host:port (port defaults to 22) or a configured alias"),
        username: S("SSH username (optional for aliases)"),
        password: S("Password (optional)"),
        key_path: S("Path to a private key file (optional)"),
        passphrase: S("Passphrase for the private key (optional)"),
      },
      required: ["address"],
    },
  },
  {
    name: "ssh_execute",
    description: "Run a command in an existing SSH session. Returns stdout, stderr and exit_code.",
    inputSchema: {
      type: "object",
      properties: { session_id: S("Session id"), command: S("Shell command"), timeout_seconds: { type: "number", description: "Optional timeout" } },
      required: ["session_id", "command"],
    },
  },
  {
    name: "ssh_system_info",
    description: "Quick read-only overview of the remote host: hostname, kernel, uptime, root disk usage and memory.",
    inputSchema: { type: "object", properties: { session_id: S("Session id") }, required: ["session_id"] },
  },
  {
    name: "ssh_list_files",
    description: "List a remote directory via SFTP (name, type, size, mode, mtime).",
    inputSchema: {
      type: "object",
      properties: { session_id: S("Session id"), path: S("Remote directory (default: .)") },
      required: ["session_id"],
    },
  },
  {
    name: "ssh_download_file",
    description:
      "Read a remote file via SFTP and return its content (utf8 text, or base64 for binary files). Size is limited by the server.",
    inputSchema: {
      type: "object",
      properties: {
        session_id: S("Session id"),
        path: S("Remote file path"),
        encoding: { type: "string", enum: ["utf8", "base64"], description: "Default utf8 (switches to base64 automatically for binary data)" },
      },
      required: ["session_id", "path"],
    },
  },
  {
    name: "ssh_upload_file",
    description: "Write a file on the remote host via SFTP. Refuses to overwrite unless overwrite=true.",
    inputSchema: {
      type: "object",
      properties: {
        session_id: S("Session id"),
        path: S("Remote file path"),
        content: S("File content"),
        encoding: { type: "string", enum: ["utf8", "base64"], description: "How content is encoded (default utf8)" },
        overwrite: { type: "boolean", description: "Overwrite an existing file (default false)" },
        mode: S("Optional octal file mode, e.g. 0644"),
      },
      required: ["session_id", "path", "content"],
    },
  },
  {
    name: "ssh_forward",
    description:
      "Open a local port forward (127.0.0.1:local_port inside the server container -> remote_address:remote_port through the SSH session).",
    inputSchema: {
      type: "object",
      properties: { session_id: S("Session id"), local_port: { type: "integer" }, remote_address: { type: "string" }, remote_port: { type: "integer" } },
      required: ["session_id", "local_port", "remote_address", "remote_port"],
    },
  },
  {
    name: "ssh_forward_close",
    description: "Close a port forward opened with ssh_forward.",
    inputSchema: { type: "object", properties: { session_id: S("Session id"), local_port: { type: "integer" } }, required: ["session_id", "local_port"] },
  },
  {
    name: "ssh_disconnect",
    description: "Close an SSH session (and its port forwards).",
    inputSchema: { type: "object", properties: { session_id: S("Session id") }, required: ["session_id"] },
  },
  {
    name: "ssh_list_sessions",
    description: "List the active SSH sessions.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "ssh_host_status",
    description: "Check whether host:port accepts TCP connections (latency) and show the pinned host key fingerprint, if any. No login.",
    inputSchema: { type: "object", properties: { address: S("host:port (port defaults to 22) or a configured alias") }, required: ["address"] },
  },
  {
    name: "ssh_list_hostkeys",
    description: "List the pinned SSH host key fingerprints (read-only; pinning and forgetting is done by an admin).",
    inputSchema: { type: "object", properties: {} },
  },
];

function parseAddress(address) {
  const s = String(address || "").trim();
  let host;
  let port;
  const bracket = /^\[([^\]]+)\](?::(\d+))?$/.exec(s);
  if (bracket) {
    host = bracket[1];
    port = bracket[2];
  } else {
    const i = s.lastIndexOf(":");
    if (i > 0 && s.indexOf(":") === i) {
      host = s.slice(0, i);
      port = s.slice(i + 1);
    } else {
      host = s;
    }
  }
  const portNum = port ? Number(port) : 22;
  if (!host || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    throw new Error("invalid address (expected host:port)");
  }
  return { host, port: portNum };
}

const intOpt = (v, def) => (Number.isFinite(Number(v)) && Number(v) > 0 ? Number(v) : def);
const call = (fn) => new Promise((resolve, reject) => fn((err, val) => (err ? reject(err) : resolve(val))));
const typeOf = (mode) => {
  const t = mode & 0o170000;
  return t === 0o040000 ? "dir" : t === 0o120000 ? "symlink" : t === 0o100000 ? "file" : "other";
};

function createCore(opts = {}) {
  const getClient = () => opts.Client || require("ssh2").Client;
  const maxSessions = intOpt(opts.maxSessions ?? process.env.SSHMCP_MAX_SESSIONS, 20);
  const idleMs = intOpt(opts.idleMs ?? process.env.SSHMCP_SESSION_IDLE_MS, 15 * 60 * 1000);
  const execTimeoutMs = intOpt(opts.execTimeoutMs ?? process.env.SSHMCP_EXEC_TIMEOUT_MS, 120000);
  const maxOutput = intOpt(opts.maxOutput ?? process.env.SSHMCP_MAX_OUTPUT, 1024 * 1024);
  const maxFile = intOpt(opts.maxFileBytes ?? process.env.SSHMCP_MAX_FILE_BYTES, 1024 * 1024);
  const reservedPorts = new Set(opts.reservedPorts || []);
  const modeRaw = String(opts.hostKeyMode ?? process.env.SSHMCP_HOSTKEY_MODE ?? "tofu").toLowerCase();
  const hostKeyMode = ["tofu", "strict", "off"].includes(modeRaw) ? modeRaw : "tofu";
  const known = opts.knownHosts || createKnownHosts(opts.knownHostsFile || process.env.SSHMCP_KNOWN_HOSTS_FILE || "/data/known_hosts.json");

  const sessions = new Map(); // id -> { conn, sftp, host, port, username, created, last, forwards: Map }

  function dropSession(id) {
    const s = sessions.get(id);
    if (!s) return false;
    sessions.delete(id);
    for (const f of s.forwards.values()) {
      try { f.close(); } catch {}
    }
    try { s.conn.end(); } catch {}
    return true;
  }

  const sweeper = setInterval(() => {
    const now = Date.now();
    for (const [id, s] of sessions) if (now - s.last > idleMs) dropSession(id);
  }, 30000);
  sweeper.unref();

  function getSession(id) {
    const s = sessions.get(String(id || ""));
    if (!s) throw new Error("unknown session_id (not connected or session expired)");
    s.last = Date.now();
    return s;
  }

  function connect(args) {
    if (sessions.size >= maxSessions) throw new Error(`session limit reached (${maxSessions})`);
    const { host, port } = parseAddress(args.address);
    if (typeof args.username !== "string" || !args.username) throw new Error("username is required");
    const cfg = { host, port, username: args.username, readyTimeout: 15000, keepaliveInterval: 15000, keepaliveCountMax: 3 };
    if (args.password) {
      cfg.password = String(args.password);
    } else if (args.key_path) {
      try {
        cfg.privateKey = fs.readFileSync(String(args.key_path));
      } catch (err) {
        throw new Error(`cannot read key_path: ${err.code || err.message}`);
      }
      if (args.passphrase) cfg.passphrase = String(args.passphrase);
    } else if (process.env.SSH_AUTH_SOCK) {
      cfg.agent = process.env.SSH_AUTH_SOCK;
    } else {
      throw new Error("no credentials: provide password, key_path or run with an SSH agent");
    }

    const address = hostKeyAddress(host, port);
    let verdict = null;
    cfg.hostHash = "sha256";
    cfg.hostVerifier = (hash) => {
      try {
        const fingerprint = toFingerprint(hash);
        verdict = { ...known.check(address, fingerprint, hostKeyMode), fingerprint };
      } catch (err) {
        verdict = { ok: false, status: "error", message: `cannot verify host key: ${err.message}` };
      }
      return verdict.ok;
    };

    const Client = getClient();
    return new Promise((resolve, reject) => {
      const conn = new Client();
      let settled = false;
      conn.once("ready", () => {
        settled = true;
        const id = crypto.randomUUID();
        const now = Date.now();
        sessions.set(id, { conn, sftp: null, host, port, username: args.username, created: now, last: now, forwards: new Map() });
        conn.on("close", () => dropSession(id));
        resolve({
          session_id: id,
          message: `Successfully connected to ${args.username}@${host}:${port}`,
          authenticated: true,
          host_key: verdict ? verdict.fingerprint : undefined,
          host_key_status: verdict ? verdict.status : undefined,
        });
      });
      conn.on("error", (err) => {
        if (!settled) {
          settled = true;
          reject(new Error(verdict && !verdict.ok ? verdict.message : `Failed to connect: ${err.message}`));
        }
      });
      try {
        conn.connect(cfg);
      } catch (err) {
        settled = true;
        reject(new Error(`Failed to connect: ${err.message}`));
      }
    });
  }

  function runCommand(s, command, timeoutMs) {
    return new Promise((resolve, reject) => {
      s.conn.exec(command, (err, stream) => {
        if (err) return reject(err);
        let stdout = "";
        let stderr = "";
        let truncated = false;
        let timedOut = false;
        let done = false;
        const add = (cur, chunk) => {
          if (cur.length >= maxOutput) {
            truncated = true;
            return cur;
          }
          const next = cur + chunk.toString("utf8");
          if (next.length > maxOutput) {
            truncated = true;
            return next.slice(0, maxOutput);
          }
          return next;
        };
        const finish = (code, signal) => {
          if (done) return;
          done = true;
          clearTimeout(timer);
          s.last = Date.now();
          const out = { stdout, stderr, exit_code: code == null ? null : code };
          if (signal) out.signal = signal;
          if (timedOut) out.timed_out = true;
          if (truncated) out.truncated = true;
          resolve(out);
        };
        const timer = setTimeout(() => {
          timedOut = true;
          try { stream.close(); } catch {}
          setTimeout(() => finish(null, null), 200).unref();
        }, timeoutMs);
        stream.on("data", (d) => { stdout = add(stdout, d); });
        if (stream.stderr) stream.stderr.on("data", (d) => { stderr = add(stderr, d); });
        stream.on("close", (code, signal) => finish(code, signal));
      });
    });
  }

  function execute(args) {
    const s = getSession(args.session_id);
    const command = String(args.command || "");
    if (!command) throw new Error("command is required");
    const timeoutMs = args.timeout_seconds ? intOpt(args.timeout_seconds * 1000, execTimeoutMs) : execTimeoutMs;
    return runCommand(s, command, timeoutMs);
  }

  function systemInfo(args) {
    const s = getSession(args.session_id);
    const cmd = "hostname; uname -srm; uptime; df -h / 2>/dev/null | tail -n 2; free -m 2>/dev/null | head -n 2";
    return runCommand(s, cmd, Math.min(execTimeoutMs, 30000));
  }

  async function sftpOf(s) {
    if (s.sftp) return s.sftp;
    const sftp = await call((cb) => s.conn.sftp(cb));
    s.sftp = sftp;
    if (sftp.on) sftp.on("close", () => { if (s.sftp === sftp) s.sftp = null; });
    return sftp;
  }

  async function listFiles(args) {
    const s = getSession(args.session_id);
    const dir = String(args.path || ".");
    const sftp = await sftpOf(s);
    const list = await call((cb) => sftp.readdir(dir, cb));
    const LIMIT = 1000;
    const entries = list
      .slice()
      .sort((a, b) => String(a.filename).localeCompare(String(b.filename)))
      .slice(0, LIMIT)
      .map((e) => ({
        name: e.filename,
        type: typeOf(e.attrs.mode || 0),
        size: e.attrs.size,
        mode: ((e.attrs.mode || 0) & 0o7777).toString(8).padStart(4, "0"),
        mtime: e.attrs.mtime ? new Date(e.attrs.mtime * 1000).toISOString() : null,
      }));
    return { path: dir, count: list.length, truncated: list.length > LIMIT, entries };
  }

  async function downloadFile(args) {
    const s = getSession(args.session_id);
    const file = String(args.path || "");
    if (!file) throw new Error("path is required");
    const sftp = await sftpOf(s);
    const st = await call((cb) => sftp.stat(file, cb));
    if (typeof st.isDirectory === "function" && st.isDirectory()) throw new Error("path is a directory (use ssh_list_files)");
    if (st.size > maxFile) throw new Error(`file too large (${st.size} bytes, limit ${maxFile}); use ssh_execute (e.g. head/tail) instead`);
    const buf = await new Promise((resolve, reject) => {
      const chunks = [];
      let size = 0;
      const rs = sftp.createReadStream(file, { start: 0, end: maxFile });
      rs.on("data", (c) => {
        size += c.length;
        if (size > maxFile) {
          rs.destroy();
          reject(new Error(`file too large (limit ${maxFile})`));
          return;
        }
        chunks.push(c);
      });
      rs.on("error", reject);
      rs.on("end", () => resolve(Buffer.concat(chunks)));
    });
    let encoding = args.encoding === "base64" ? "base64" : "utf8";
    if (encoding === "utf8" && buf.includes(0)) encoding = "base64";
    return { path: file, size: buf.length, encoding, content: buf.toString(encoding) };
  }

  async function uploadFile(args) {
    const s = getSession(args.session_id);
    const file = String(args.path || "");
    if (!file) throw new Error("path is required");
    if (typeof args.content !== "string") throw new Error("content must be a string");
    let data;
    if (args.encoding === "base64") {
      if (!/^[A-Za-z0-9+/=\s]*$/.test(args.content)) throw new Error("content is not valid base64");
      data = Buffer.from(args.content, "base64");
    } else {
      data = Buffer.from(args.content, "utf8");
    }
    if (data.length > maxFile) throw new Error(`content too large (${data.length} bytes, limit ${maxFile})`);
    let fileMode;
    if (args.mode !== undefined) {
      if (!/^[0-7]{3,4}$/.test(String(args.mode))) throw new Error("mode must be octal, e.g. 0644");
      fileMode = parseInt(String(args.mode), 8);
    }
    const overwrite = args.overwrite === true;
    const sftp = await sftpOf(s);
    await new Promise((resolve, reject) => {
      const ws = sftp.createWriteStream(file, { flags: overwrite ? "w" : "wx", ...(fileMode !== undefined ? { mode: fileMode } : {}) });
      ws.on("error", (err) =>
        reject(new Error(overwrite ? err.message : `${err.message} (the file may already exist - set overwrite=true to replace it)`))
      );
      ws.on("close", resolve);
      ws.end(data);
    });
    return { path: file, bytes: data.length, overwritten_allowed: overwrite };
  }

  async function forward(args) {
    const s = getSession(args.session_id);
    const localPort = Number(args.local_port);
    const remotePort = Number(args.remote_port);
    const remoteAddress = String(args.remote_address || "");
    if (!Number.isInteger(localPort) || localPort < 1024 || localPort > 65535) throw new Error("local_port must be 1024-65535");
    if (reservedPorts.has(localPort)) throw new Error("local_port is reserved by the gateway");
    if (!remoteAddress || !Number.isInteger(remotePort) || remotePort < 1 || remotePort > 65535) throw new Error("invalid remote_address/remote_port");
    if (s.forwards.has(localPort)) throw new Error(`local_port ${localPort} is already forwarded`);

    const server = net.createServer((sock) => {
      s.conn.forwardOut("127.0.0.1", sock.remotePort || 0, remoteAddress, remotePort, (err, stream) => {
        if (err) return sock.destroy();
        sock.pipe(stream).pipe(sock);
        stream.on("close", () => sock.destroy());
        sock.on("close", () => stream.destroy && stream.destroy());
      });
    });
    await new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(localPort, "127.0.0.1", resolve);
    });
    s.forwards.set(localPort, server);
    return { local_address: `127.0.0.1:${localPort}`, remote_address: `${remoteAddress}:${remotePort}`, active: true };
  }

  function forwardClose(args) {
    const s = getSession(args.session_id);
    const port = Number(args.local_port);
    const f = s.forwards.get(port);
    if (!f) throw new Error(`no forward on local_port ${args.local_port}`);
    f.close();
    s.forwards.delete(port);
    return `Forward on 127.0.0.1:${port} closed`;
  }

  function listSessions() {
    const now = Date.now();
    return [...sessions].map(([id, s]) => ({
      session_id: id,
      address: `${s.host}:${s.port}`,
      username: s.username,
      idle_seconds: Math.round((now - s.last) / 1000),
      forwards: [...s.forwards.keys()],
    }));
  }

  async function hostStatus(args) {
    const { host, port } = parseAddress(args.address);
    const started = Date.now();
    const reachable = await new Promise((resolve) => {
      const sock = net.connect({ host, port });
      const done = (ok) => { sock.destroy(); resolve(ok); };
      sock.setTimeout(5000, () => done(false));
      sock.once("connect", () => done(true));
      sock.once("error", () => done(false));
    });
    const pinned = known.get(hostKeyAddress(host, port));
    return {
      address: `${host}:${port}`,
      reachable,
      latency_ms: reachable ? Date.now() - started : null,
      pinned_host_key: pinned ? pinned.fingerprint : null,
      hostkey_mode: hostKeyMode,
    };
  }

  async function callTool(name, args) {
    args = args && typeof args === "object" ? args : {};
    switch (name) {
      case "ssh_connect": return connect(args);
      case "ssh_execute": return execute(args);
      case "ssh_system_info": return systemInfo(args);
      case "ssh_list_files": return listFiles(args);
      case "ssh_download_file": return downloadFile(args);
      case "ssh_upload_file": return uploadFile(args);
      case "ssh_forward": return forward(args);
      case "ssh_forward_close": return forwardClose(args);
      case "ssh_disconnect": {
        getSession(args.session_id);
        dropSession(String(args.session_id));
        return `Session ${args.session_id} disconnected successfully`;
      }
      case "ssh_list_sessions": return listSessions();
      case "ssh_host_status": return hostStatus(args);
      case "ssh_list_hostkeys": return { mode: hostKeyMode, hostkeys: known.list() };
      default: return undefined;
    }
  }

  const rpcError = (id, code, message) => ({ jsonrpc: "2.0", id: id === undefined ? null : id, error: { code, message } });

  async function handleMessage(msg) {
    if (!msg || typeof msg !== "object" || Array.isArray(msg) || msg.jsonrpc !== "2.0") {
      return rpcError(msg && msg.id, -32600, "Invalid Request");
    }
    if (typeof msg.method !== "string") return null; // a response from the client: nothing to do
    if (msg.id === undefined) return null; // notification
    const id = msg.id;
    const ok = (result) => ({ jsonrpc: "2.0", id, result });

    switch (msg.method) {
      case "initialize": {
        const wanted = msg.params && msg.params.protocolVersion;
        return ok({
          protocolVersion: SUPPORTED_VERSIONS.includes(wanted) ? wanted : SUPPORTED_VERSIONS[0],
          capabilities: { tools: { listChanged: false } },
          serverInfo: SERVER_INFO,
        });
      }
      case "ping": return ok({});
      case "tools/list": return ok({ tools: TOOLS });
      case "tools/call": {
        const name = msg.params && msg.params.name;
        if (!TOOLS.some((t) => t.name === name)) return rpcError(id, -32602, `Unknown tool: ${name}`);
        try {
          const out = await callTool(name, msg.params.arguments);
          const text = typeof out === "string" ? out : JSON.stringify(out, null, 2);
          return ok({ content: [{ type: "text", text }], isError: false });
        } catch (err) {
          return ok({ content: [{ type: "text", text: err.message || String(err) }], isError: true });
        }
      }
      default: return rpcError(id, -32601, `Method not found: ${msg.method}`);
    }
  }

  function readBody(req) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let size = 0;
      req.on("data", (c) => {
        size += c.length;
        if (size > 8 * 1024 * 1024) {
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

  function sendJson(res, status, obj, headers) {
    const buf = Buffer.from(JSON.stringify(obj), "utf8");
    res.writeHead(status, { "Content-Type": "application/json", "Content-Length": buf.length, ...(headers || {}) });
    res.end(buf);
  }

  async function handleHttp(req, res) {
    if (req.method === "DELETE") { res.writeHead(200); return res.end(); }
    if (req.method !== "POST") {
      res.writeHead(405, { Allow: "POST, DELETE" });
      return res.end();
    }
    let body;
    try {
      body = JSON.parse(await readBody(req));
    } catch {
      return sendJson(res, 400, rpcError(null, -32700, "Parse error"));
    }
    const batch = Array.isArray(body);
    const msgs = batch ? body : [body];
    if (batch && msgs.length === 0) return sendJson(res, 400, rpcError(null, -32600, "Invalid Request"));

    const responses = (await Promise.all(msgs.map(handleMessage))).filter(Boolean);
    const headers = msgs.some((m) => m && m.method === "initialize") ? { "Mcp-Session-Id": crypto.randomUUID() } : {};
    if (!responses.length) {
      res.writeHead(202, headers);
      return res.end();
    }
    return sendJson(res, 200, batch ? responses : responses[0], headers);
  }

  function close() {
    clearInterval(sweeper);
    for (const id of [...sessions.keys()]) dropSession(id);
  }

  return { handleMessage, handleHttp, listSessions, close, TOOLS, known, hostKeyMode };
}

// Start the embedded core on 127.0.0.1 (not reachable from outside the container).
function startCore(opts = {}) {
  const port = intOpt(opts.port ?? process.env.SSHMCP_CORE_PORT, 8000);
  const core = createCore(opts);
  const server = http.createServer((req, res) => {
    core.handleHttp(req, res).catch((err) => {
      console.error("[core] request error:", err.message);
      if (!res.headersSent) res.writeHead(500);
      res.end();
    });
  });
  server.listen(port, "127.0.0.1", () =>
    console.log(`[core] embedded SSH MCP server listening on 127.0.0.1:${port} (host key mode: ${core.hostKeyMode})`)
  );
  return {
    server,
    core,
    port,
    close() {
      core.close();
      server.close();
    },
  };
}

module.exports = { createCore, startCore, createKnownHosts, parseAddress, toFingerprint, hostKeyAddress, TOOLS, FP_RE, ADDR_RE };
