// auth/test-admin-import.js
// Tests: export, import (dry-run/merge/replace), backup roundtrip, limits, prototype names, host keys, UI delivery.
// Run: node auth/test-admin-import.js
const assert = require("assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { startAdminServer, tokenFor } = require("./admin-server.js");

const PASSWORD = "test-password-123456";
const FP1 = "SHA256:" + "A".repeat(43);
const FP2 = "SHA256:" + "B".repeat(43);
let passed = 0;
let failed = 0;

async function group(name, fn) {
  try {
    await fn();
    passed++;
    console.log("ok   - " + name);
  } catch (err) {
    failed++;
    console.log("FAIL - " + name + "\n       " + (err && err.stack ? err.stack : err));
  }
}

async function main() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "admin-import-"));
  const aliasesFile = path.join(dir, "ssh_aliases.json");
  const knownHostsFile = path.join(dir, "known_hosts.json");
  const write = (o) => fs.writeFileSync(aliasesFile, JSON.stringify(o));
  const read = () => JSON.parse(fs.readFileSync(aliasesFile, "utf8"));
  write({
    web: { host: "10.0.0.1", port: 22, username: "root", password: "secret-web" },
    db: { host: "10.0.0.2", port: 2222, username: "admin", key_path: "/keys/id_ed25519" },
  });

  const server = startAdminServer({ port: 0, password: PASSWORD, aliasesFile, knownHostsFile });
  await new Promise((resolve) => (server.listening ? resolve() : server.once("listening", resolve)));
  const base = "http://127.0.0.1:" + server.address().port;
  const headers = { "X-Admin-Token": tokenFor(PASSWORD) };

  const req = async (method, url, body, extra) => {
    const opt = { method, headers: { ...headers, ...(body !== undefined ? { "Content-Type": "application/json" } : {}), ...(extra || {}) } };
    if (body !== undefined) opt.body = typeof body === "string" ? body : JSON.stringify(body);
    const r = await fetch(base + url, opt);
    const text = await r.text();
    let json = null;
    try { json = JSON.parse(text); } catch {}
    return { status: r.status, headers: r.headers, text, json };
  };

  await group("1. Export (ohne und mit Secrets, Dateiname)", async () => {
    const plain = await req("GET", "/api/export");
    assert.strictEqual(plain.status, 200);
    assert.match(plain.headers.get("content-disposition"), /^attachment; filename="ssh_aliases-\d{4}-\d{2}-\d{2}\.json"$/);
    assert.strictEqual(plain.json.version, 1);
    assert.strictEqual(plain.json.secrets, false);
    assert.strictEqual(plain.json.aliases.web.host, "10.0.0.1");
    assert.ok(!plain.text.includes("secret-web"), "password leaked");
    assert.strictEqual(plain.json.aliases.db.key_path, "/keys/id_ed25519");
    const bak = await req("GET", "/api/export?secrets=1");
    assert.match(bak.headers.get("content-disposition"), /ssh_aliases_backup-\d{4}-\d{2}-\d{2}\.json/);
    assert.strictEqual(bak.json.secrets, true);
    assert.strictEqual(bak.json.aliases.web.password, "secret-web");
    const noauth = await fetch(base + "/api/export");
    assert.strictEqual(noauth.status, 401);
  });

  await group("2. Dry-Run ändert nichts", async () => {
    const before = fs.readFileSync(aliasesFile, "utf8");
    const r = await req("POST", "/api/import?mode=merge&dry_run=1", { new1: { host: "h", username: "u", password: "p" } });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.json.dry_run, true);
    assert.deepStrictEqual(r.json.added, ["new1"]);
    assert.strictEqual(fs.readFileSync(aliasesFile, "utf8"), before);
  });

  await group("3. Merge (neu, Update, Credentials erben)", async () => {
    const r = await req("POST", "/api/import?mode=merge", {
      version: 1,
      aliases: { web: { host: "10.0.0.99", port: 22, username: "root" }, extra: { host: "h2", username: "u2", password: "p2" } },
    });
    assert.strictEqual(r.status, 200);
    assert.deepStrictEqual(r.json.added, ["extra"]);
    assert.deepStrictEqual(r.json.updated, ["web"]);
    const a = read();
    assert.strictEqual(a.web.host, "10.0.0.99");
    assert.strictEqual(a.web.password, "secret-web");
    assert.ok(a.db && a.extra);
    const bad = await req("POST", "/api/import?mode=merge", { orphan: { host: "x", username: "y" }, good: { host: "g", username: "g", password: "g" } });
    assert.strictEqual(bad.status, 200);
    assert.strictEqual(bad.json.errors.length, 1);
    assert.strictEqual(bad.json.errors[0].alias, "orphan");
    assert.ok(read().good && !read().orphan);
  });

  await group("4. Replace ist atomar", async () => {
    const before = fs.readFileSync(aliasesFile, "utf8");
    const bad = await req("POST", "/api/import?mode=replace", { ok1: { host: "a", username: "b", password: "c" }, broken: { host: "a" } });
    assert.strictEqual(bad.status, 400);
    assert.strictEqual(fs.readFileSync(aliasesFile, "utf8"), before);
    const good = await req("POST", "/api/import?mode=replace", { web: { host: "w2", username: "root" }, only: { host: "o", username: "o", key_path: "/keys/k" } });
    assert.strictEqual(good.status, 200);
    assert.deepStrictEqual(Object.keys(read()).sort(), ["only", "web"]);
    assert.strictEqual(read().web.password, "secret-web");
    assert.ok(good.json.removed.includes("db"));
  });

  await group("5. Backup-Roundtrip", async () => {
    write({ a1: { host: "h1", port: 22, username: "u1", password: "pw1" }, a2: { host: "h2", port: 2200, username: "u2", key_path: "/keys/x" } });
    const original = read();
    const bak = await req("GET", "/api/export?secrets=1");
    write({ zzz: { host: "z", port: 22, username: "z", password: "z" } });
    const r = await req("POST", "/api/import?mode=replace", bak.text);
    assert.strictEqual(r.status, 200);
    assert.deepStrictEqual(read(), original);
  });

  await group("6. Limit und Fehlerfälle", async () => {
    write({});
    const many = {};
    for (let i = 0; i < 21; i++) many["h" + i] = { host: "h", username: "u", password: "p" };
    const over = await req("POST", "/api/import?mode=replace", many);
    assert.strictEqual(over.status, 400);
    assert.deepStrictEqual(read(), {});
    delete many.h20;
    assert.strictEqual((await req("POST", "/api/import?mode=replace", many)).status, 200);
    assert.strictEqual((await req("POST", "/api/import?mode=merge", { extra1: { host: "h", username: "u", password: "p" } })).status, 400);
    assert.strictEqual((await req("POST", "/api/import?mode=bogus", many)).status, 400);
    assert.strictEqual((await req("POST", "/api/import", "{not json")).status, 400);
    assert.strictEqual((await req("POST", "/api/import", [1, 2])).status, 400);
    assert.strictEqual((await req("POST", "/api/import", {})).status, 400);
    assert.strictEqual((await req("POST", "/api/import", { "bad name!": { host: "h", username: "u", password: "p" } })).status, 400);
    assert.strictEqual((await req("POST", "/api/import", { x1: { host: "h", username: "u", password: "p", port: 70000 } })).status, 400);
  });

  await group("7. Prototyp-Namen sind keine vorhandenen Aliase", async () => {
    write({});
    assert.strictEqual((await req("GET", "/api/aliases/constructor")).status, 404);
    assert.strictEqual((await req("GET", "/api/aliases/toString")).status, 404);
    assert.strictEqual((await req("DELETE", "/api/aliases/constructor")).status, 404);
    const r = await req("POST", "/api/import?mode=merge&dry_run=1", { constructor: { host: "h", username: "u" } });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.json.errors[0].alias, "constructor");
    const ok = await req("PUT", "/api/aliases/constructor", { host: "h", username: "u", password: "p" });
    assert.strictEqual(ok.status, 200);
    assert.strictEqual((await req("GET", "/api/aliases/constructor")).status, 200);
    assert.strictEqual((await req("GET", "/api/aliases/%E0%A4%A")).status, 400);
  });

  await group("8. Host-Keys (Liste, Festlegen, Vergessen)", async () => {
    assert.deepStrictEqual((await req("GET", "/api/hostkeys")).json.hostkeys, []);
    const put = await req("PUT", "/api/hostkeys/" + encodeURIComponent("10.0.0.1:22"), { fingerprint: FP1 });
    assert.strictEqual(put.status, 200);
    assert.strictEqual(put.json.persisted, true);
    const put2 = await req("PUT", "/api/hostkeys/" + encodeURIComponent("Example.COM:2222"), { fingerprint: FP2 });
    assert.strictEqual(put2.json.address, "example.com:2222");
    const list = (await req("GET", "/api/hostkeys")).json;
    assert.ok(["tofu", "strict", "off"].includes(list.mode));
    assert.deepStrictEqual(list.hostkeys.map((h) => h.address), ["10.0.0.1:22", "example.com:2222"]);
    assert.ok(fs.existsSync(knownHostsFile));
    assert.strictEqual((await req("PUT", "/api/hostkeys/" + encodeURIComponent("10.0.0.1:22"), { fingerprint: "nope" })).status, 400);
    assert.strictEqual((await req("PUT", "/api/hostkeys/" + encodeURIComponent("bad host!:22"), { fingerprint: FP1 })).status, 400);
    assert.strictEqual((await req("DELETE", "/api/hostkeys/" + encodeURIComponent("10.0.0.1:22"))).status, 200);
    assert.strictEqual((await req("DELETE", "/api/hostkeys/" + encodeURIComponent("10.0.0.1:22"))).status, 404);
    assert.strictEqual((await fetch(base + "/api/hostkeys")).status, 401);
  });

  await group("9. UI wird ausgeliefert", async () => {
    const r = await fetch(base + "/");
    assert.strictEqual(r.status, 200);
    assert.match(r.headers.get("content-type"), /text\/html/);
    const html = await r.text();
    assert.ok(html.includes("SSH Alias Registry"));
    assert.ok(!/src=['"]\/admin-ui/.test(html), "UI must be self-contained");
    assert.strictEqual(html, fs.readFileSync(path.join(__dirname, "admin-ui.html"), "utf8"));
    assert.strictEqual((await fetch(base + "/index.html")).status, 200);
  });

  server.close();
  fs.rmSync(dir, { recursive: true, force: true });
  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
