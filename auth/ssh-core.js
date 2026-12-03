// auth/ssh-core.js
// Embedded MCP SSH server (replaces the separate mingyang91/ssh-mcp container).
// Speaks MCP "streamable HTTP" (JSON responses, no server-initiated SSE) and
// keeps SSH sessions in-process using the `ssh2` library.
//
// Tools: ssh_connect, ssh_execute, ssh_forward, ssh_disconnect, ssh_list_sessions
// (same names/parameters as the original Rust server). The auth proxy still
// sits in front, resolves aliases and checks the API key; this server only
// listens on 127.0.0.1 inside the container.

const http = require("http");
const net = require("net");
const fs = require("fs");
const crypto = require("crypto");

const SERVER_INFO = { name: "ssh-mcp-node", version: "1.0.0" };
const SUPPORTED_VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"];

const TOOLS = [
  {
    name: "ssh_connect",
    description:
      "Connect to an SSH server. Authenticate with password, key_path (private key file inside the container) or the SSH agent. Returns a session_id for the other tools.",
    inputSchema: {
      type: "object",
      properties: {
        address: { type: "string", description: "host:port (port defaults to 22) or a configured alias" },
        username: { type: "string", description: "SSH username (optional for aliases)" },
        password: { type: "string", description: "Password (optional)" },
        key_path: { type: "string", description: "Path to a private key file (optional)" },
        passphrase: { type: "string", description: "Passphrase for the private key (optional)" },
      },
      required: ["address"],
    },
  },
  {
    name: "ssh_execute",
    description: "Run a command in an existing SSH session. Returns stdout, stderr and exit_code.",
    inputSchema: {
      type: "object",
      properties: {
        session_id: { type: "string" },
        command: { type: "string" },
        timeout_seconds: { type: "number", description: "Optional timeout (default from server config)" },
      },
      required: ["session_id", "command"],
    },
  },
  {
    name: "ssh_forward",
    description:
      "Open a local port forward (127.0.0.1:local_port inside the server container -> remote_address:remote_port through the SSH session).",
    inputSchema: {
      type: "object",
      properties: {
        session_id: { type: "string" },
        local_port: { type: "integer" },
        remote_address: { type: "string" },
        remote_port: { type: "integer" },
      },
      required: ["session_id", "local_port", "remote_address", "remote_port"],
    },
  },
  {
    name: "ssh_disconnect",
    description: "Close an SSH session (and its port forwards).",
    inputSchema: { type: "object", properties: { session_id: { type: "string" } }, required: ["session_id"] },
  },
  {
    name: "ssh_list_sessions",
    description: "List the active SSH sessions.",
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

function createCore(opts = {}) {
  const getClient = () => opts.Client || require("ssh2").Client;
  const maxSessions = intOpt(opts.maxSessions ?? process.env.SSHMCP_MAX_SESSIONS, 20);
  const idleMs = intOpt(opts.idleMs ?? process.env.SSHMCP_SESSION_IDLE_MS, 15 * 60 * 1000);
  const execTimeoutMs = intOpt(opts.execTimeoutMs ?? process.env.SSHMCP_EXEC_TIMEOUT_MS, 120000);
  const maxOutput = intOpt(opts.maxOutput ?? process.env.SSHMCP_MAX_OUTPUT, 1024 * 1024);
  const reservedPorts = new Set(opts.reservedPorts || []);

  const sessions = new Map(); // id -> { conn, host, port, username, created, last, forwards: Map }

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

    const Client = getClient();
    return new Promise((resolve, reject) => {
      const conn = new Client();
      let settled = false;
      conn.once("ready", () => {
        settled = true;
        const id = crypto.randomUUID();
        const now = Date.now();
        sessions.set(id, { conn, host, port, username: args.username, created: now, last: now, forwards: new Map() });
        conn.on("close", () => dropSession(id));
        resolve({
          session_id: id,
          message: `Successfully connected to ${args.username}@${host}:${port}`,
          authenticated: true,
        });
      });
      conn.on("error", (err) => {
        if (!settled) {
          settled = true;
          reject(new Error(`Failed to connect: ${err.message}`));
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

  function execute(args) {
    const s = getSession(args.session_id);
    const command = String(args.command || "");
    if (!command) throw new Error("command is required");
    const timeoutMs = args.timeout_seconds ? intOpt(args.timeout_seconds * 1000, execTimeoutMs) : execTimeoutMs;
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

  async function callTool(name, args) {
    args = args && typeof args === "object" ? args : {};
    switch (name) {
      case "ssh_connect": return connect(args);
      case "ssh_execute": return execute(args);
      case "ssh_forward": return forward(args);
      case "ssh_disconnect": {
        getSession(args.session_id);
        dropSession(String(args.session_id));
        return `Session ${args.session_id} disconnected successfully`;
      }
      case "ssh_list_sessions": return listSessions();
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

  return { handleMessage, handleHttp, listSessions, close, TOOLS };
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
  server.listen(port, "127.0.0.1", () => console.log(`[core] embedded SSH MCP server listening on 127.0.0.1:${port}`));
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

module.exports = { createCore, startCore, parseAddress, TOOLS };
