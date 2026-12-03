// Tests for the Telegram admin bot (mock Telegram API + mock admin API, no network).
// Run: node auth/test-telegram-bot.js
const assert = require("node:assert");
const http = require("node:http");
const { createBot, parseAdminIds } = require("./telegram-bot.js");

const TOKEN = "123456:TEST-TOKEN";
const ADMIN = 1001;
const ADMIN2 = 1002;
const STRANGER = 9999;

const calls = []; // calls made to the mock Telegram API
const aliases = {
  ssh1: { host: "127.0.0.1", port: 0, username: "alice", hasPassword: true, hasKeyPath: false },
  ssh2: { host: "127.0.0.1", port: 1, username: "bob", hasPassword: false, hasKeyPath: true },
};
const adminCalls = [];

function jsonServer(handler) {
  return new Promise((resolve) => {
    const s = http.createServer((req, res) => {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => handler(req, res, body));
    });
    s.listen(0, "127.0.0.1", () => resolve(s));
  });
}
const send = (res, status, obj) => {
  const b = JSON.stringify(obj);
  res.writeHead(status, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(b) });
  res.end(b);
};

(async () => {
  const tgServer = await jsonServer((req, res, body) => {
    const method = req.url.split("/").pop();
    if (!req.url.startsWith(`/bot${TOKEN}/`)) return send(res, 404, { ok: false });
    const params = body ? JSON.parse(body) : {};
    calls.push({ method, params });
    if (method === "getUpdates") return send(res, 200, { ok: true, result: [] });
    return send(res, 200, { ok: true, result: true });
  });
  aliases.ssh1.port = tgServer.address().port; // an open port, so ssh1 is "reachable"

  const adminServer = await jsonServer((req, res) => {
    adminCalls.push(`${req.method} ${req.url}`);
    if (req.headers["x-admin-token"] !== "good-token") return send(res, 401, { error: "unauthorized" });
    const m = /^\/api\/aliases(?:\/([^/]+))?$/.exec(req.url);
    if (!m) return send(res, 404, { error: "not found" });
    const name = m[1];
    if (req.method === "GET" && !name) {
      return send(res, 200, { aliases: Object.entries(aliases).map(([alias, a]) => ({ alias, ...a })) });
    }
    if (!aliases[name]) return send(res, 404, { error: "alias not found" });
    if (req.method === "GET") return send(res, 200, { alias: name, ...aliases[name] });
    if (req.method === "DELETE") { delete aliases[name]; return send(res, 200, { ok: true }); }
    return send(res, 405, { error: "method" });
  });

  const logs = [];
  const bot = createBot({
    token: TOKEN,
    adminIds: parseAdminIds(`${ADMIN}, ${ADMIN2}`),
    apiBase: `http://127.0.0.1:${tgServer.address().port}`,
    adminBase: `http://127.0.0.1:${adminServer.address().port}`,
    adminToken: "good-token",
    coreHost: "127.0.0.1",
    corePort: adminServer.address().port,
    log: (...a) => logs.push(a.join(" ")),
  });

  const lastCall = (m) => [...calls].reverse().find((c) => c.method === m);
  const msg = (from, text, uid = 1) => ({ update_id: uid, message: { message_id: 5, from: { id: from }, chat: { id: from, type: "private" }, text } });
  const cbq = (from, data, uid = 2) => ({ update_id: uid, callback_query: { id: "cb" + uid, from: { id: from }, message: { message_id: 7, chat: { id: from, type: "private" } }, data } });
  const buttons = (c) => c.params.reply_markup.inline_keyboard.flat().map((b) => b.callback_data);

  // 0. ID parsing
  assert.deepStrictEqual([...parseAdminIds("1, 2 ,x,3")], [1, 2, 3]);
  assert.strictEqual(parseAdminIds("").size, 0);
  console.log("PASS - admin ID parsing");

  // 1. /start from an admin -> menu with inline keyboard
  await bot.handleUpdate(msg(ADMIN, "/start"));
  let c = lastCall("sendMessage");
  assert.ok(c && c.params.chat_id === ADMIN && c.params.parse_mode === "HTML");
  assert.ok(buttons(c).includes("list") && buttons(c).includes("ca") && buttons(c).includes("core"));
  console.log("PASS - /start shows inline menu");

  // 2. stranger: no reply, no admin API access
  calls.length = 0; adminCalls.length = 0;
  await bot.handleUpdate(msg(STRANGER, "/start"));
  await bot.handleUpdate(cbq(STRANGER, "dy:ssh2"));
  assert.ok(!calls.some((x) => x.method === "sendMessage" || x.method === "editMessageText"), "no reply to stranger");
  assert.strictEqual(adminCalls.length, 0, "stranger triggered no admin API call");
  assert.ok(aliases.ssh2, "stranger could not delete");
  const group = { update_id: 3, message: { message_id: 1, from: { id: ADMIN }, chat: { id: -5, type: "group" }, text: "/menu" } };
  await bot.handleUpdate(group);
  assert.ok(!calls.some((x) => x.method === "sendMessage"), "group chats are ignored even for admins");
  console.log("PASS - unauthorized users and group chats ignored");

  // 3. list
  await bot.handleUpdate(cbq(ADMIN, "list"));
  c = lastCall("editMessageText");
  assert.ok(c.params.message_id === 7 && buttons(c).includes("a:ssh1") && buttons(c).includes("a:ssh2"));
  assert.ok(lastCall("answerCallbackQuery"), "callback answered");
  console.log("PASS - alias list via inline buttons (message edited in place)");

  // 4. detail: no secrets
  await bot.handleUpdate(cbq(ADMIN, "a:ssh1"));
  c = lastCall("editMessageText");
  assert.ok(/alice/.test(c.params.text) && /Passwort/.test(c.params.text) && !/s3cret/.test(c.params.text));
  assert.ok(buttons(c).includes("c:ssh1") && buttons(c).includes("d:ssh1"));
  console.log("PASS - alias detail without secrets");

  // 5. status of all + core
  await bot.handleUpdate(cbq(ADMIN, "ca"));
  c = lastCall("editMessageText");
  assert.ok(/✅ ssh1/.test(c.params.text) && /❌ ssh2/.test(c.params.text) && /✅ Core/.test(c.params.text), c.params.text);
  console.log("PASS - host status (reachable / unreachable / core)");

  // 6. delete needs confirmation, then notifies the other admin
  calls.length = 0;
  await bot.handleUpdate(cbq(ADMIN, "d:ssh2"));
  assert.ok(aliases.ssh2, "not deleted before confirmation");
  assert.ok(buttons(lastCall("editMessageText")).includes("dy:ssh2"));
  await bot.handleUpdate(cbq(ADMIN, "dy:ssh2"));
  assert.ok(!aliases.ssh2, "deleted after confirmation");
  const notify = calls.find((x) => x.method === "sendMessage" && x.params.chat_id === ADMIN2);
  assert.ok(notify && /ssh2/.test(notify.params.text), "other admin notified");
  assert.ok(logs.some((l) => /AUDIT user 1001 deleted alias "ssh2"/.test(l)), "audit log written");
  console.log("PASS - delete with confirmation, audit log and notification");

  // 7. malicious callback data never reaches the admin API
  adminCalls.length = 0;
  await bot.handleUpdate(cbq(ADMIN, "a:../../etc/passwd"));
  await bot.handleUpdate(cbq(ADMIN, "dy:ssh1/../x"));
  assert.ok(!adminCalls.some((x) => /\.\./.test(x)), "no traversal to admin API");
  assert.ok(aliases.ssh1, "ssh1 untouched");
  console.log("PASS - invalid callback data is rejected");

  // 8. admin API errors are shown, not thrown
  await bot.handleUpdate(cbq(ADMIN, "a:nope"));
  assert.ok(/Fehler/.test(lastCall("editMessageText").params.text));
  console.log("PASS - admin API errors surface as messages");

  // 9. polling loop confirms offsets and stops cleanly
  calls.length = 0;
  bot.start();
  await new Promise((r) => setTimeout(r, 300));
  bot.stop();
  const polls = calls.filter((x) => x.method === "getUpdates");
  assert.ok(polls.length >= 1 && polls[0].params.timeout === 30);
  assert.deepStrictEqual(polls[0].params.allowed_updates, ["message", "callback_query"]);
  assert.ok(!logs.some((l) => l.includes(TOKEN)), "token never logged");
  console.log("PASS - long polling parameters, token never logged");

  console.log("ALL TELEGRAM BOT TESTS PASSED");
  tgServer.close(); adminServer.close();
  process.exit(0);
})().catch((e) => {
  console.error("FAIL:", e.stack || e.message);
  process.exit(1);
});
