// auth/telegram-bot.js
// Telegram admin bot for the SSH alias registry (long polling, no webhook).
//
// It is a pure CLIENT of the admin REST API (127.0.0.1:SSHMCP_ADMIN_PORT), so
// the alias file is never touched directly and the proxy reloads aliases through
// the existing admin path. Secrets (passwords, key paths) are never shown:
// the admin API does not return them. Adding aliases with credentials through
// chat is intentionally NOT supported - use the admin web UI / CLI for that.
//
// Access control: only private chats with Telegram user IDs listed in
// SSHMCP_TELEGRAM_ADMIN_IDS are served; everyone else is silently ignored.

const net = require("net");
const { tokenFor } = require("./admin-server.js");

const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$/;

const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function normalizeSecret(v) {
  let s = String(v || "").trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) s = s.slice(1, -1).trim();
  return s;
}

function parseAdminIds(value) {
  const ids = new Set();
  for (const part of String(value || "").split(/[,\s]+/)) {
    if (/^\d+$/.test(part)) ids.add(Number(part));
  }
  return ids;
}

// TCP reachability check (is something listening on host:port?).
function tcpCheck(host, port, timeoutMs = 3000) {
  return new Promise((resolve) => {
    const started = Date.now();
    const socket = net.connect({ host, port: Number(port) });
    let done = false;
    const finish = (ok, error) => {
      if (done) return;
      done = true;
      socket.destroy();
      resolve({ ok, ms: Date.now() - started, error });
    };
    socket.setTimeout(timeoutMs, () => finish(false, "timeout"));
    socket.once("connect", () => finish(true));
    socket.once("error", (err) => finish(false, err.code || err.message));
  });
}

function createBot(opts) {
  const {
    token,
    adminIds,
    apiBase = "https://api.telegram.org",
    adminBase,
    adminToken,
    coreHost,
    corePort,
    pollTimeout = 30,
    check = tcpCheck,
    log = (...a) => console.log("[telegram]", ...a),
  } = opts;

  let running = false;
  let offset = 0;
  let abort = null;

  const redact = (s) => String(s).split(token).join("<token>");

  async function tg(method, params) {
    const res = await fetch(`${apiBase}/bot${token}/${method}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(params || {}),
      signal: method === "getUpdates" && abort ? abort.signal : undefined,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.ok) {
      const err = new Error(`${method} failed: ${res.status} ${data.description || ""}`.trim());
      err.status = res.status;
      throw err;
    }
    return data.result;
  }

  async function admin(method, path) {
    const res = await fetch(`${adminBase}${path}`, { method, headers: { "X-Admin-Token": adminToken } });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || `admin API ${res.status}`);
      err.status = res.status;
      throw err;
    }
    return data;
  }

  const btn = (text, data) => ({ text, callback_data: data });
  const kb = (rows) => ({ inline_keyboard: rows });
  const MENU_BTN = [btn("⬅ Menü", "menu")];

  // ---------- views: each returns { text, keyboard } ----------
  function menuView() {
    return {
      text: "<b>SSH-Gateway Admin</b>\nWas möchtest du tun?",
      keyboard: kb([
        [btn("📋 Aliase", "list"), btn("🩺 Status alle", "ca")],
        [btn("🔌 Core-Status", "core")],
      ]),
    };
  }

  async function listView() {
    const { aliases } = await admin("GET", "/api/aliases");
    if (!aliases.length) {
      return { text: "Noch keine Aliase hinterlegt.\nNeue Aliase legst du im Admin-Web-UI oder per CLI an.", keyboard: kb([MENU_BTN]) };
    }
    const rows = [];
    for (let i = 0; i < aliases.length; i += 2) {
      rows.push(aliases.slice(i, i + 2).map((a) => btn(a.alias, "a:" + a.alias)));
    }
    rows.push(MENU_BTN);
    return { text: `<b>Aliase</b> (${aliases.length})`, keyboard: kb(rows) };
  }

  const detailKeyboard = (name) =>
    kb([
      [btn("🩺 Prüfen", "c:" + name), btn("🗑 Löschen", "d:" + name)],
      [btn("⬅ Liste", "list")],
    ]);

  async function detailView(name, extra) {
    const a = await admin("GET", "/api/aliases/" + encodeURIComponent(name));
    const auth = [a.hasPassword ? "Passwort" : null, a.hasKeyPath ? "Key" : null].filter(Boolean).join(" + ") || "–";
    return {
      text:
        `<b>${esc(a.alias)}</b>\nHost: <code>${esc(a.host)}:${esc(a.port)}</code>\nUser: <code>${esc(a.username)}</code>\nAuth: ${auth}` +
        (extra ? "\n\n" + extra : ""),
      keyboard: detailKeyboard(name),
    };
  }

  const statusLine = (label, r) => `${r.ok ? "✅" : "❌"} ${esc(label)} – ${r.ok ? r.ms + " ms" : esc(r.error || "nicht erreichbar")}`;

  async function checkOneView(name) {
    const a = await admin("GET", "/api/aliases/" + encodeURIComponent(name));
    const r = await check(a.host, a.port);
    return detailView(name, statusLine(`${a.host}:${a.port}`, r));
  }

  async function checkAllView() {
    const { aliases } = await admin("GET", "/api/aliases");
    const results = await Promise.all(aliases.map((a) => check(a.host, a.port)));
    const core = coreHost ? await check(coreHost, corePort) : null;
    const lines = aliases.map((a, i) => statusLine(a.alias, results[i]));
    if (core) lines.push("", statusLine("Core (ssh-mcp)", core));
    return { text: "<b>Status</b>\n" + (lines.join("\n") || "Keine Aliase."), keyboard: kb([[btn("🔄 Neu prüfen", "ca")], MENU_BTN]) };
  }

  async function coreView() {
    const r = coreHost ? await check(coreHost, corePort) : { ok: false, error: "nicht konfiguriert" };
    return { text: "<b>Core-Status</b>\n" + statusLine("ssh-mcp", r), keyboard: kb([[btn("🔄 Neu prüfen", "core")], MENU_BTN]) };
  }

  function confirmDeleteView(name) {
    return {
      text: `Alias <b>${esc(name)}</b> wirklich löschen?\nDie Zugangsdaten gehen dabei verloren.`,
      keyboard: kb([[btn("✅ Ja, löschen", "dy:" + name), btn("❌ Abbrechen", "a:" + name)]]),
    };
  }

  // ---------- Telegram plumbing ----------
  async function show(ctx, view) {
    const params = { text: view.text, parse_mode: "HTML", reply_markup: view.keyboard, disable_web_page_preview: true };
    if (ctx.messageId) {
      try {
        await tg("editMessageText", { chat_id: ctx.chatId, message_id: ctx.messageId, ...params });
      } catch (err) {
        if (!/not modified/i.test(err.message)) throw err;
      }
    } else {
      await tg("sendMessage", { chat_id: ctx.chatId, ...params });
    }
  }

  async function notifyOthers(actorId, text) {
    for (const id of adminIds) {
      if (id === actorId) continue;
      try {
        await tg("sendMessage", { chat_id: id, text, parse_mode: "HTML" });
      } catch (err) {
        log("audit notify failed:", redact(err.message));
      }
    }
  }

  async function route(ctx, data) {
    if (data === "menu") return menuView();
    if (data === "list") return listView();
    if (data === "ca") return checkAllView();
    if (data === "core") return coreView();
    const m = /^(a|c|d|dy):(.+)$/.exec(data);
    if (!m || !NAME_RE.test(m[2])) return menuView();
    const [, action, name] = m;
    if (action === "a") return detailView(name);
    if (action === "c") return checkOneView(name);
    if (action === "d") return confirmDeleteView(name);
    // action === "dy"
    await admin("DELETE", "/api/aliases/" + encodeURIComponent(name));
    log(`AUDIT user ${ctx.userId} deleted alias "${name}"`);
    await notifyOthers(ctx.userId, `🗑 Alias <b>${esc(name)}</b> wurde von Admin ${ctx.userId} gelöscht.`);
    const view = await listView();
    return { ...view, text: `✅ Alias <b>${esc(name)}</b> gelöscht.\n\n${view.text}` };
  }

  async function handleUpdate(update) {
    const cb = update.callback_query;
    const msg = update.message;
    const from = cb ? cb.from : msg && msg.from;
    const chat = cb ? cb.message && cb.message.chat : msg && msg.chat;

    if (!from || !adminIds.has(from.id) || !chat || chat.type !== "private") {
      if (cb) await tg("answerCallbackQuery", { callback_query_id: cb.id }).catch(() => {});
      log(`ignored update from unauthorized user ${from ? from.id : "?"}`);
      return;
    }

    const ctx = { userId: from.id, chatId: chat.id, messageId: cb && cb.message ? cb.message.message_id : null };

    if (cb) {
      let view;
      try {
        view = await route(ctx, String(cb.data || ""));
      } catch (err) {
        log("action failed:", redact(err.message));
        view = { text: `⚠️ Fehler: ${esc(err.message)}`, keyboard: kb([MENU_BTN]) };
      }
      await tg("answerCallbackQuery", { callback_query_id: cb.id }).catch(() => {});
      await show(ctx, view);
      return;
    }

    const text = String((msg && msg.text) || "").trim();
    if (/^\/(start|menu|help)(@\w+)?$/i.test(text)) return show(ctx, menuView());
    return show(ctx, { text: "Nutze /menu, um das Admin-Menü zu öffnen.", keyboard: kb([[btn("Menü öffnen", "menu")]]) });
  }

  async function loop() {
    let backoff = 1000;
    while (running) {
      try {
        abort = new AbortController();
        const updates = await tg("getUpdates", { offset, timeout: pollTimeout, allowed_updates: ["message", "callback_query"] });
        backoff = 1000;
        for (const update of updates) {
          offset = update.update_id + 1;
          try {
            await handleUpdate(update);
          } catch (err) {
            log("handler error:", redact(err.message));
          }
        }
      } catch (err) {
        if (!running) break;
        log(`polling error (retry in ${backoff} ms):`, redact(err.message));
        await sleep(backoff);
        backoff = Math.min(backoff * 2, 30000);
      }
    }
  }

  return {
    handleUpdate,
    start() {
      if (running) return;
      running = true;
      log(`bot started for ${adminIds.size} admin(s)`);
      loop();
    },
    stop() {
      running = false;
      if (abort) abort.abort();
    },
  };
}

// Start from environment; returns the bot or null when not configured.
function startFromEnv(env = process.env) {
  const token = normalizeSecret(env.SSHMCP_TELEGRAM_TOKEN);
  if (!token) {
    console.log("[telegram] SSHMCP_TELEGRAM_TOKEN not set - bot disabled.");
    return null;
  }
  const adminIds = parseAdminIds(env.SSHMCP_TELEGRAM_ADMIN_IDS);
  if (adminIds.size === 0) {
    console.error("[telegram] SSHMCP_TELEGRAM_ADMIN_IDS is empty - bot NOT started (refusing to run without a whitelist).");
    return null;
  }
  const adminPassword = normalizeSecret(env.SSHMCP_ADMIN_PASSWORD);
  if (!adminPassword) {
    console.error("[telegram] SSHMCP_ADMIN_PASSWORD is empty - the bot needs the admin API; bot NOT started.");
    return null;
  }
  const bot = createBot({
    token,
    adminIds,
    apiBase: env.SSHMCP_TELEGRAM_API_BASE || "https://api.telegram.org",
    adminBase: `http://127.0.0.1:${parseInt(env.SSHMCP_ADMIN_PORT || "8825", 10)}`,
    adminToken: tokenFor(adminPassword),
    coreHost: env.SSHMCP_TARGET_HOST || "sshmcp-core",
    corePort: parseInt(env.SSHMCP_TARGET_PORT || "8000", 10),
  });
  bot.start();
  return bot;
}

module.exports = { createBot, startFromEnv, parseAdminIds, tcpCheck };
