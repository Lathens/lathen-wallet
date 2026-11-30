// The built connector (dist/, exactly what is shipped) against the real v5 node with real proofs.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { realChain, sleep, XLH } from "../../shielded-core/tests/helpers/wallet-web-env.mjs";
import { deriveKeys, phraseSeed, generatePhrase, platformRandom, WalletCore, memoryStorage, makeHttp, receiveKey, address, note, invoices as inv } from "../../shielded-core/js/wallet-core/index.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
execFileSync(process.execPath, [path.join(HERE, "..", "build.mjs")]);
const { createConnector, signWebhook, verifyWebhook } = await import("../dist/lathen-connector/connector.mjs");
const API = "api-key-for-the-test-0123456789", SECRET = "webhook-secret-for-the-test-01";

test("invoice rules: exact, partial, over, late, wrong asset, wrong reference, cancelled", () => {
  const A = "11".repeat(32), B = "22".repeat(32), i = inv.newInvoice({ id: "x", reference: "R-1", asset: A, amount: "100", ticker: "XLH", decimals: 8, expiresAt: 2000, now: 1000 });
  const p = (id, amount, over = {}) => ({ id, asset: A, amount: String(amount), reference: "R-1", time: 1500, height: 3, ...over }), st = (list, now = 1600, x = i) => inv.invoiceState(x, list, now);
  assert.equal(st([]).state, "waiting");
  assert.deepEqual([st([p(1, 40)]).state, st([p(1, 40)]).due], ["partial", "60"]);
  assert.equal(st([p(1, 40), p(2, 60)]).state, "paid");
  assert.equal(st([p(1, 101)]).state, "overpaid");
  assert.equal(st([p(1, 100, { asset: B })]).state, "waiting");
  assert.equal(st([p(1, 100, { reference: "R-2" }), p(2, 100, { reference: "" })]).state, "waiting");
  assert.equal(st([], 2001).state, "expired");
  assert.deepEqual([st([p(1, 100, { time: 2500 })], 3000).state, st([p(1, 100, { time: 2500 })], 3000).late], ["paid", true]);
  assert.equal(st([p(1, 10)], 1600, { ...i, cancelled: true }).state, "cancelled");
  for (const bad of ["", "a b", "x".repeat(65), "é"]) assert.throws(() => inv.newInvoice({ ...i, reference: bad, now: 1000 }), /reference/);
});

test("webhook signatures: right secret only, unchanged body only, recent only", () => {
  const body = '{"a":1}', h = signWebhook(SECRET, body);
  assert.equal(verifyWebhook(SECRET, h, body), true);
  for (const [s, hd, b] of [["other-secret-0123456789012", h, body], [SECRET, h, body + " "], [SECRET, h.replace("t=", "t=1"), body], [SECRET, "", body]]) assert.equal(verifyWebhook(s, hd, b), false);
  assert.equal(verifyWebhook(SECRET, signWebhook(SECRET, body, Math.floor(Date.now() / 1000) - 600), body), false);
});

test("connector: real payments, API, webhooks, restart; and the key cannot spend", { timeout: 300000 }, async (t) => {
  const chain = await realChain(), dir = fs.mkdtempSync(path.join(os.tmpdir(), "lathen-biz-"));
  const seed = await phraseSeed(generatePhrase(platformRandom)), keys = deriveKeys(seed, 3), genesis = chain.genesis;
  const probe = await WalletCore.open({ genesis, keys, storage: memoryStorage(), random: platformRandom, http: makeHttp(), prover: { info: () => ({}) }, nodeUrl: chain.node.url() });
  const key = receiveKey.exportReceiveKey({ seed, index: 3, keys, chainId: probe.chainId, genesisHash: probe.card().genesisHash }), card = note.encodeCard(probe.card());
  const hooks = [];
  let refuse = 1;
  const shop = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c)).on("end", () => {
      if (refuse-- > 0) return res.writeHead(500).end();
      hooks.push({ ok: verifyWebhook(SECRET, req.headers["x-lathen-signature"], body), ...JSON.parse(body) });
      res.writeHead(200).end();
    });
  });
  await new Promise((r) => shop.listen(0, "127.0.0.1", r));
  const options = { genesis, key, nodeUrl: chain.node.url(), stateDir: path.join(dir, "data"), apiKey: API, webhookUrl: `http://127.0.0.1:${shop.address().port}/`, webhookSecret: SECRET, pollMs: 400, retryMs: [300, 300, 300] };
  let c = await createConnector(options), base = `http://127.0.0.1:${await c.start({ port: 0 })}`;
  const call = async (method, p, body, auth = API) => {
    const r = await fetch(base + p, { method, headers: { Authorization: "Bearer " + auth, "Content-Type": "application/json" }, body: body && JSON.stringify(body) });
    return { status: r.status, ...(await r.json()) };
  };
  const until = async (fn, ms = 20000) => {
    for (const end = Date.now() + ms; Date.now() < end; await sleep(150)) {
      const v = await fn();
      if (v) return v;
    }
    throw Error("timed out");
  };
  const pay = (amount, reference, asset = chain.nodeSide.view().native) => chain.nodeSide.pay({ to: card, asset, amount: String(amount), reference });
  try {
    await t.test("the key holds no spend key and no nullifier key, and the wallet made from it refuses to spend", async () => {
      const v = JSON.parse(Buffer.from(key.split(".")[1], "base64url").toString());
      assert.deepEqual(Object.keys(v).sort(), ["chainId", "check", "genesisHash", "kemSeed", "owner", "type"]);
      const everything = key + Buffer.from(key.split(".")[1], "base64url").toString() + Buffer.from(v.kemSeed, "base64").toString("hex");
      for (const s of [keys.ask, keys.nk, Buffer.from(seed).toString("hex").slice(0, 32), deriveKeys(seed, 0).owner]) assert.ok(!everything.includes(s));
      const w = receiveKey.importReceiveKey(key);
      assert.deepEqual([w.ask, w.nk, w.watchOnly], [null, null, true]);
      assert.equal(Buffer.compare(Buffer.from(w.kemSecret), Buffer.from(keys.kemSecret)), 0);
      assert.throws(() => receiveKey.importReceiveKey(key.slice(0, -8)), /not a receive-only|damaged/);
      assert.throws(() => receiveKey.importReceiveKey(key, { chainId: "00".repeat(32) }), /another chain/);
    });
    await t.test("API: needs the key; checks every field", async () => {
      assert.equal((await call("GET", "/v1/status", null, "wrong-key-wrong-key-wrong")).status, 401);
      for (const bad of [{}, { amount: "0" }, { amount: "-1" }, { amount: "1.123456789" }, { amount: "1", reference: "a b" }, { amount: "1", expiresInMinutes: 0 }, { amount: "1", metadata: [] }, { amount: "1", asset: "DOGE" }]) assert.equal((await call("POST", "/v1/invoices", bad)).status, 400, JSON.stringify(bad));
      assert.equal((await call("POST", "/v1/invoices", { amount: "1", asset: "ab".repeat(32) })).status, 404);
      assert.equal((await call("GET", "/v1/invoices/inv_" + "0".repeat(18))).status, 404);
    });
    let one;
    await t.test("an invoice: link, partial, paid; the reference is found inside the encrypted note", async () => {
      one = await call("POST", "/v1/invoices", { amount: "12.5", reference: "ORDER-1042", expiresInMinutes: 60, metadata: { cart: 7 } });
      assert.equal(one.status, "waiting");
      assert.equal(one.address, c.address);
      assert.deepEqual(address.parseAddressText(one.link), { address: c.address, amount: "12.5", reference: "ORDER-1042" });
      assert.equal((await call("POST", "/v1/invoices", { amount: "1", reference: "ORDER-1042" })).status, 409);
      await pay(5n * XLH, "ORDER-1042");
      assert.equal((await until(async () => ((x) => x.status === "partial" && x)(await call("GET", "/v1/invoices/" + one.id)))).due, "7.5");
      await pay(75n * XLH / 10n, "ORDER-1042");
      const done = await until(async () => ((x) => x.status === "paid" && x)(await call("GET", "/v1/invoices/" + one.id)));
      assert.deepEqual([done.received, done.due, done.payments.length, done.metadata], ["12.5", "0", 2, { cart: 7 }]);
      assert.ok(done.paidAt);
    });
    await t.test("a token invoice by contract address; a payment without a reference is reported, never counted", async () => {
      const bought = await chain.nodeSide.poolTrade({ poolId: chain.L.poolId, side: "buy", amountIn: String(XLH) });
      assert.equal(bought.state, "included");
      const tok = await call("POST", "/v1/invoices", { amount: "1000", asset: chain.L.tokenAsset, reference: "TOK-1" });
      assert.deepEqual([tok.ticker, tok.asset], ["MOON", chain.L.tokenAsset]);
      await pay(1000n * 10n ** 8n, "TOK-1"); // XLH, the wrong asset
      await pay(3n * XLH, "");
      await pay(1000n * 10n ** 8n, "TOK-1", chain.L.tokenDigest);
      const d = await until(async () => ((x) => x.status === "paid" && x)(await call("GET", "/v1/invoices/" + tok.id)));
      assert.equal(d.received, "1000");
      const list = (await call("GET", "/v1/payments")).payments;
      assert.ok(list.some((p) => p.reference === null && p.amount === "3" && p.invoice === null));
      assert.ok(list.some((p) => p.reference === "TOK-1" && p.asset === "XLH" && p.invoice === null), "the wrong asset does not pay a token invoice");
    });
    await t.test("webhooks: signed, retried after a failure, one per change", async () => {
      await until(() => hooks.filter((h) => h.type === "invoice.paid").length === 2 && hooks.filter((h) => h.type === "payment.unmatched").length === 2);
      assert.ok(hooks.every((h) => h.ok));
      assert.equal(hooks.filter((h) => h.type === "invoice.partial" && h.data.reference === "ORDER-1042").length, 1);
      assert.equal(new Set(hooks.map((h) => h.id)).size, hooks.length);
    });
    await t.test("restart: nothing is lost and nothing is announced twice; overpaid and cancelled", async () => {
      const before = hooks.length;
      await c.stop();
      c = await createConnector(options);
      base = `http://127.0.0.1:${await c.start({ port: 0 })}`;
      await until(async () => (await call("GET", "/v1/status")).synced);
      assert.equal((await call("GET", "/v1/invoices/" + one.id)).status, "paid");
      await sleep(1200);
      assert.equal(hooks.length, before);
      await pay(XLH, "ORDER-1042");
      await until(async () => (await call("GET", "/v1/invoices/" + one.id)).status === "overpaid");
      const x = await call("POST", "/v1/invoices", { amount: "1" });
      assert.equal((await call("POST", `/v1/invoices/${x.id}/cancel`, {})).status, "cancelled");
      await assert.rejects(c.wallet.pay({ to: card, asset: c.wallet.view().native, amount: "1" }), /cannot spend/);
    });
    await t.test("the state on disk is encrypted and holds no reference, amount or key in the clear", () => {
      const s = fs.readFileSync(path.join(dir, "data", "wallet-state.json"), "utf8");
      for (const v of ["ORDER-1042", keys.owner, key.slice(24, 60)]) assert.ok(!s.includes(v));
    });
  } finally {
    await c.stop().catch(() => {});
    shop.close();
    await chain.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
