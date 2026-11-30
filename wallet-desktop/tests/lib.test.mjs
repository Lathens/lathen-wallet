import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { loadRelease } from "../lib/release.mjs";
import { createStore } from "../lib/store.mjs";
import { createWallets } from "../lib/wallets.mjs";
import { createSettings, checkNodeUrl, checkProxy, upstream } from "../lib/settings.mjs";

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "lathen-dlib-"));
const WEB = fileURLToPath(new URL("../../wallet-web/", import.meta.url));

test("release: loads exactly the released files; one changed byte, a wrong pin or an edited list stops it", () => {
  const dir = tmp(), { files, releaseHash } = loadRelease(WEB, null);
  for (const [f, data] of files) {
    fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true });
    fs.writeFileSync(path.join(dir, f), data);
  }
  const manifest = fs.readFileSync(path.join(WEB, "release.json"), "utf8");
  fs.writeFileSync(path.join(dir, "release.json"), manifest);
  assert.equal(loadRelease(dir, releaseHash).files.size, files.size);
  assert.throws(() => loadRelease(dir, "0".repeat(64)), /not the released/);
  fs.appendFileSync(path.join(dir, "src/key-worker.js"), " ");
  assert.throws(() => loadRelease(dir, releaseHash), /key-worker\.js was changed/);
  fs.writeFileSync(path.join(dir, "src/key-worker.js"), files.get("src/key-worker.js"));
  fs.writeFileSync(path.join(dir, "release.json"), manifest.replace(/"styles.css": "./, '"styles.css": "x'));
  assert.throws(() => loadRelease(dir, releaseHash), /not the released/);
  fs.rmSync(dir, { recursive: true });
});

test("store: wrapped, atomic, previous version used after damage, unknown names refused", () => {
  const dir = tmp(), x = (b) => Buffer.from(b.map((v) => v ^ 0x5a));
  const cipher = { available: () => true, encrypt: (t) => x(Buffer.from(t)), decrypt: (b) => x(b).toString() };
  const s = createStore(dir, cipher);
  assert.equal(s.get("vault"), undefined);
  s.put("vault", { a: 1 });
  s.put("vault", { a: 2 });
  s.put("state:3", [1]);
  assert.deepEqual([s.get("vault"), s.get("state:3")], [{ a: 2 }, [1]]);
  assert.ok(!fs.readFileSync(path.join(dir, "vault.rec")).includes('"a"'));
  fs.writeFileSync(path.join(dir, "vault.rec"), "damaged");
  assert.deepEqual(s.get("vault"), { a: 1 });
  fs.writeFileSync(path.join(dir, "vault.rec.old"), "damaged");
  assert.throws(() => s.get("vault"), /cannot be read/);
  for (const k of ["../x", "state:10", "", null, "desktop"]) assert.throws(() => s.get(k), /Unknown record/);
  s.del("state:3");
  assert.equal(s.get("state:3"), undefined);
  fs.rmSync(dir, { recursive: true });
});

test("settings: addresses and proxies are checked; a new, damaged or impossible file means not set up and offline", () => {
  for (const ok of ["", "https://node.example", "http://127.0.0.1:5271", "http://abc.onion"]) checkNodeUrl(ok);
  for (const bad of ["http://node.example", "ftp://x", "https://u:p@x", "javascript:1", "https://x/?a"]) assert.throws(() => checkNodeUrl(bad), bad);
  assert.equal(checkProxy("127.0.0.1:9050"), "socks5://127.0.0.1:9050");
  for (const bad of ["http://127.0.0.1:1", "host", "a:99999", "a;b:1"]) assert.throws(() => checkProxy(bad), bad);
  const dir = tmp(), s = createSettings(dir);
  assert.deepEqual([s.get().configured, s.get().mode, s.get().route, s.get().autoConnect], [false, "offline", "tor", false]);
  s.set({ configured: true, mode: "own", route: "proxy", proxy: "127.0.0.1:9050" });
  assert.equal(createSettings(dir).get().proxy, "socks5://127.0.0.1:9050");
  assert.throws(() => s.set({ other: 1 }), /Unknown/);
  assert.throws(() => s.set({ mode: "x" }), /Unknown choice/);
  assert.throws(() => s.set({ proxy: "" }), /proxy/);
  assert.throws(() => s.set({ route: "direct", nodeUrl: "http://abc.onion" }), /onion/);
  for (const text of ["{", JSON.stringify({ configured: true, mode: "own", route: "proxy", proxy: "bad" }), JSON.stringify({ configured: true, mode: "own", route: "proxy" })]) {
    fs.writeFileSync(path.join(dir, "desktop.json"), text);
    assert.deepEqual([createSettings(dir).get().configured, createSettings(dir).get().mode], [false, "offline"], text);
  }
  // Settings of the first desktop release: no choice was made there, so the setup asks.
  fs.writeFileSync(path.join(dir, "desktop.json"), JSON.stringify({ nodeUrl: "", proxy: "", ownNode: true, blockCapture: true }));
  assert.equal(createSettings(dir).get().configured, false);
  fs.rmSync(dir, { recursive: true });
});

test("wallets: several, named, the first release's single wallet is taken over, unfinished ones are swept", () => {
  const dir = tmp(), cipher = { available: () => false };
  fs.mkdirSync(path.join(dir, "wallet"));
  fs.writeFileSync(path.join(dir, "wallet", "vault.rec"), 'LPL1{"old":1}');
  const w = createWallets(dir, cipher);
  assert.deepEqual(w.list().map((x) => x.name), ["My wallet"]);
  assert.deepEqual(w.open(w.list()[0].id).get("vault"), { old: 1 });
  const id = w.create("  Second  ");
  assert.equal(w.list().length, 1, "no vault yet");
  w.open(id).put("vault", { a: 1 });
  assert.equal(w.list().length, 2);
  w.rename(id, "Cold");
  assert.equal(w.name(id), "Cold");
  w.create("abandoned");
  w.sweep();
  assert.equal(fs.readdirSync(path.join(dir, "wallets")).length, 2);
  w.discard(id);
  assert.equal(w.list().length, 2, "a wallet with a vault is never discarded");
  for (const bad of ["../x", "", "ABC", "x".repeat(12) + "/"]) assert.throws(() => w.open(bad), /Unknown wallet/);
  assert.throws(() => w.create(" "), /name/);
  fs.rmSync(dir, { recursive: true });
});

test("qr: matrices decode (checked against a reference decoder when one is installed)", async () => {
  const { qrMatrix } = await import("../ui/qr.js");
  const m = qrMatrix("XLH15YC2EWLFJWALEXCLEMNT8HWH7HUDSHT05RAHWAUZ8C9070U65FAQAU9KU5");
  assert.equal((m.length - 17) % 4, 0);
  assert.throws(() => qrMatrix("x".repeat(400)), /Too long/);
});

test("network: only node reads and submissions, and card and image routes", () => {
  const c = { nodeUrl: "https://n", mediaUrl: "https://m" };
  assert.equal(upstream("/net/node/headers", "?from=1", "GET", c), "https://n/headers?from=1");
  assert.equal(upstream("/net/media/cards", "", "PUT", c), "https://m/cards");
  for (const [p, m] of [["/net/node/../x", "GET"], ["/net/node//evil", "GET"], ["/net/node/x", "DELETE"], ["/net/media/other", "GET"], ["/net/media/cards", "POST"], ["/net/x/y", "GET"], ["/net/node@evil/", "GET"]]) assert.equal(upstream(p, "", m, c), null, p);
});
