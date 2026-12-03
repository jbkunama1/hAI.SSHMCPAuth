// auth/start.js
// Container entry point. Starts, in one process:
//   1. the embedded SSH MCP core on 127.0.0.1:SSHMCP_CORE_PORT (default 8000),
//   2. the auth proxy (+ admin server), pointed at that core,
//   3. the Telegram admin bot, if configured.
// Set SSHMCP_EMBEDDED_CORE=0 to use an external core container instead
// (SSHMCP_TARGET_HOST / SSHMCP_TARGET_PORT then apply as before).

const path = require("path");

// Pinned SSH host keys live next to the alias registry unless configured otherwise.
if (!process.env.SSHMCP_KNOWN_HOSTS_FILE) {
  process.env.SSHMCP_KNOWN_HOSTS_FILE = path.join(
    path.dirname(process.env.SSHMCP_ALIASES_FILE || "/data/ssh_aliases.json"),
    "known_hosts.json"
  );
}

const embedded = process.env.SSHMCP_EMBEDDED_CORE !== "0";

if (embedded) {
  const corePort = parseInt(process.env.SSHMCP_CORE_PORT || "8000", 10);
  process.env.SSHMCP_TARGET_HOST = "127.0.0.1";
  process.env.SSHMCP_TARGET_PORT = String(corePort);
  process.env.SSHMCP_TARGET_PATH = "/";
  try {
    require.resolve("ssh2");
  } catch {
    console.error("[core] WARNING: the 'ssh2' module is missing - ssh_connect will fail.");
  }
  const adminPort = parseInt(process.env.SSHMCP_ADMIN_PORT || "8825", 10);
  const listenPort = parseInt(process.env.SSHMCP_LISTEN_PORT || "8822", 10);
  require("./ssh-core.js").startCore({ port: corePort, reservedPorts: [corePort, adminPort, listenPort] });
}

require("./auth-proxy.js");
require("./telegram-bot.js").startFromEnv();
