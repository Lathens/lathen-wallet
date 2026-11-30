// Lathen platform connector: a small HTTP server for a shop or platform. It holds a receive-only key
// (no spend key), follows the chain itself, verifies every payment, matches payments to invoices by
// their hidden reference, and tells the platform through a JSON API and signed webhooks.
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { WalletCore, makeHttp, platformRandom, receiveKey, invoices as inv, address as addr, market, amount as units } from "@core/index.mjs";
import { externalAsset } from "@codec";

const sha = (t) => createHash("sha256").update(t).digest();
const isHex64 = (v) => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
const MAX_BODY = 16 * 1024, RETRY_MS = [5e3, 30e3, 120e3, 600e3, 3600e3, 6 * 3600e3, 24 * 3600e3];

function writeAtomic(file, text) {
  fs.writeFileSync(file + ".tmp", text, { mode: 0o600 });
  fs.renameSync(file + ".tmp", file);
}
/** X-Lathen-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256(secret, t + "." + body)> */
export const signWebhook = (secret, body, t = Math.floor(Date.now() / 1000)) => `t=${t},v1=${createHmac("sha256", secret).update(`${t}.${body}`).digest("hex")}`;
export function verifyWebhook(secret, header, body, { toleranceSeconds = 300, now = Date.now() } = {}) {
  const m = /^t=(\d{1,12}),v1=([0-9a-f]{64})$/.exec(String(header ?? ""));
  if (!m || Math.abs(now / 1000 - Number(m[1])) > toleranceSeconds) return false;
  return timingSafeEqual(Buffer.from(m[2], "hex"), Buffer.from(signWebhook(secret, body, m[1]).split("v1=")[1], "hex"));
}

export async function createConnector({ genesis, key, nodeUrl, stateDir, apiKey, webhookUrl = "", webhookSecret = "", pollMs = 5000, retryMs = RETRY_MS, fetchImpl = fetch, now = () => Date.now(), log = () => {} }) {
  if (typeof apiKey !== "string" || apiKey.length < 24) throw Error("The API key must have at least 24 characters");
  if (webhookUrl && !/^https:\/\//.test(webhookUrl) && !/^http:\/\/(127\.0\.0\.1|localhost)(:|\/)/.test(webhookUrl)) throw Error("The webhook address must be https (or on this computer)");
  if (webhookUrl && webhookSecret.length < 24) throw Error("The webhook secret must have at least 24 characters");
  fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const keys = receiveKey.importReceiveKey(key, { chainId: genesis.chainId }), stateFile = path.join(stateDir, "wallet-state.json"), bookFile = path.join(stateDir, "invoices.json");
  const wallet = await WalletCore.open({
    genesis, keys, nodeUrl, random: platformRandom, http: makeHttp(fetchImpl), prover: { info: () => ({ real: false, available: false }) },
    storage: { get: async (k) => (k === "state" && fs.existsSync(stateFile) ? JSON.parse(fs.readFileSync(stateFile, "utf8")) : undefined), put: async (k, v) => k === "state" && writeAtomic(stateFile, JSON.stringify(v)) },
  });
  if (wallet.card().genesisHash !== keys.genesisHash) throw Error("This receive-only key is for another chain");
  const address = addr.encodeAddress(wallet.card().check), coin = wallet.view().native;
  const book = fs.existsSync(bookFile) ? JSON.parse(fs.readFileSync(bookFile, "utf8")) : { invoices: {}, tokens: {}, events: [], seen: {} };
  const save = () => writeAtomic(bookFile, JSON.stringify(book));
  const payments = () => wallet.receipts(1e6).filter((p) => !p.genesis);
  let lastSync = 0, error = "Not synchronised yet";

  // ---- what the platform sees ----
  const labelOf = (asset) => (asset === coin ? { ticker: "XLH", decimals: 8 } : Object.values(book.tokens).find((t) => t.digest === asset) ?? { ticker: null, decimals: 0 });
  const publicPayment = (p) => {
    const l = labelOf(p.asset);
    return { id: p.id, reference: p.reference || null, asset: p.asset === coin ? "XLH" : p.asset, ticker: l.ticker, amount: units.formatUnits(BigInt(p.amount), l.decimals), units: p.amount, block: p.height, time: p.time ? new Date(p.time).toISOString() : null, invoice: Object.values(book.invoices).find((i) => i.reference === p.reference && i.asset === p.asset)?.id ?? null };
  };
  function publicInvoice(i, all = payments()) {
    const s = inv.invoiceState(i, all, now()), f = (v) => units.formatUnits(BigInt(v), i.decimals);
    return {
      id: i.id, status: s.state, reference: i.reference, asset: i.asset === coin ? "XLH" : i.contract, ticker: i.ticker, amount: f(i.amount), received: f(s.received), due: f(s.due), late: s.late, description: i.description, address,
      link: addr.encodeRequestUri({ address, reference: i.reference, ...(i.asset === coin ? { amount: f(i.amount) } : { units: i.amount, asset: i.asset }) }),
      createdAt: new Date(i.createdAt).toISOString(), expiresAt: i.expiresAt ? new Date(i.expiresAt).toISOString() : null, paidAt: s.paidAt ? new Date(s.paidAt).toISOString() : null, payments: s.payments, metadata: i.metadata ?? {},
    };
  }
  async function tokenOf(asset) {
    if (asset === undefined || asset === "XLH") return { asset: coin, ticker: "XLH", decimals: 8, contract: null };
    const contract = String(asset).toLowerCase();
    if (!isHex64(contract)) throw Object.assign(Error("asset is XLH or a token's contract address"), { status: 400 });
    if (!book.tokens[contract]) {
      const p = await wallet.findPool(contract);
      if (!p || p.tokenAsset !== contract) throw Object.assign(Error("No token with this contract address"), { status: 404 });
      const r = market.readPool({ ...p });
      book.tokens[contract] = { digest: externalAsset(contract), ticker: r.ticker, decimals: r.decimals };
    }
    const t = book.tokens[contract];
    return { asset: t.digest, ticker: t.ticker, decimals: t.decimals, contract };
  }
  async function create(d) {
    const bad = (m) => Object.assign(Error(m), { status: 400 });
    const t = await tokenOf(d.asset), at = now(), id = "inv_" + randomBytes(9).toString("hex");
    let amount, expiresAt = null;
    try {
      amount = units.parseUnits(String(d.amount ?? ""), t.decimals).toString();
    } catch (e) {
      throw bad(e.message);
    }
    if (d.expiresInMinutes !== undefined) {
      if (!Number.isSafeInteger(d.expiresInMinutes) || d.expiresInMinutes < 1 || d.expiresInMinutes > 525600) throw bad("expiresInMinutes is 1 to 525600");
      expiresAt = at + d.expiresInMinutes * 60000;
    }
    const metadata = d.metadata ?? {};
    if (typeof metadata !== "object" || Array.isArray(metadata) || JSON.stringify(metadata).length > 2000) throw bad("metadata is an object of at most 2000 characters");
    let i;
    try {
      i = inv.newInvoice({ id, reference: d.reference === undefined ? randomBytes(8).toString("hex") : String(d.reference), asset: t.asset, amount, ticker: t.ticker, decimals: t.decimals, description: d.description ?? "", expiresAt, now: at });
    } catch (e) {
      throw bad(e.message);
    }
    if (Object.values(book.invoices).some((x) => x.reference === i.reference)) throw Object.assign(Error("An invoice with this reference already exists"), { status: 409 });
    book.invoices[id] = { ...i, contract: t.contract, metadata };
    book.seen[id] = "waiting";
    save();
    return publicInvoice(book.invoices[id]);
  }

  // ---- events and webhooks: written down first, sent until the platform answers 2xx ----
  function event(type, data) {
    book.events.push({ id: "evt_" + randomBytes(9).toString("hex"), type, at: now(), data, tries: 0, nextAt: now(), done: !webhookUrl });
    while (book.events.length > 5000) book.events.shift();
  }
  function notice() {
    const all = payments();
    let changed = false;
    for (const i of Object.values(book.invoices)) {
      const s = inv.invoiceState(i, all, now()), tag = s.state + ":" + s.received;
      if (book.seen[i.id] === tag || (s.state === "waiting" && book.seen[i.id] === "waiting")) continue;
      book.seen[i.id] = tag;
      event("invoice." + s.state, publicInvoice(i, all));
      changed = true;
    }
    book.seen.payments ??= {};
    const known = new Set(inv.unmatched(Object.values(book.invoices), all).map((p) => p.id));
    for (const p of all) {
      if (book.seen.payments[p.id]) continue;
      book.seen.payments[p.id] = 1;
      if (known.has(p.id)) event("payment.unmatched", publicPayment(p));
      changed = true;
    }
    if (changed) save();
  }
  let sending = false;
  async function deliver() {
    if (!webhookUrl || sending) return;
    sending = true;
    try {
      for (const e of book.events.filter((x) => !x.done && x.nextAt <= now())) {
        const body = JSON.stringify({ id: e.id, type: e.type, createdAt: new Date(e.at).toISOString(), data: e.data });
        let ok = false;
        try {
          const res = await fetchImpl(webhookUrl, { method: "POST", body, headers: { "Content-Type": "application/json", "X-Lathen-Signature": signWebhook(webhookSecret, body), "X-Lathen-Event": e.id }, redirect: "error", signal: AbortSignal.timeout(15000) });
          ok = res.status >= 200 && res.status < 300;
        } catch {
          ok = false;
        }
        e.tries++;
        if (ok) e.done = true;
        else if (e.tries > retryMs.length) e.done = e.failed = true;
        else e.nextAt = now() + retryMs[e.tries - 1];
        save();
      }
    } finally {
      sending = false;
    }
  }
  let running = null, timer = null;
  function tick() {
    return (running ??= (async () => {
      try {
        await wallet.exclusive(() => wallet.sync());
        lastSync = now();
        error = "";
      } catch (e) {
        error = e.message;
        log("sync: " + e.message);
      }
      // Only what the chain has shown so far counts; with no fresh view nothing is called expired.
      if (!error) notice();
      await deliver();
    })().finally(() => (running = null)));
  }

  // ---- API ----
  const keyHash = sha(apiKey);
  const server = http.createServer(async (req, res) => {
    const send = (status, data) => {
      const text = JSON.stringify(data);
      res.writeHead(status, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(text), "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" });
      res.end(text);
    };
    try {
      const url = new URL(req.url, "http://connector"), route = url.pathname;
      if (route === "/health") return send(200, { ok: true });
      const given = /^Bearer (.{1,256})$/.exec(req.headers.authorization ?? "")?.[1] ?? "";
      if (!timingSafeEqual(sha(given), keyHash)) return send(401, { error: "Wrong or missing API key" });
      let body = {};
      if (req.method === "POST") {
        const chunks = [];
        let n = 0;
        for await (const c of req) {
          if ((n += c.length) > MAX_BODY) return send(413, { error: "Too large" });
          chunks.push(c);
        }
        try {
          body = n ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : {};
        } catch {
          return send(400, { error: "The body is not JSON" });
        }
        if (!body || typeof body !== "object" || Array.isArray(body)) return send(400, { error: "The body must be an object" });
      }
      const limit = Math.min(200, Math.max(1, Number(url.searchParams.get("limit")) || 50));
      if (req.method === "GET" && route === "/v1/status") return send(200, { address, block: wallet.s.height, synced: !error && now() - lastSync < Math.max(60000, pollMs * 4), error: error || null, invoices: Object.keys(book.invoices).length, webhooksWaiting: book.events.filter((e) => !e.done).length });
      if (req.method === "POST" && route === "/v1/invoices") return send(201, await create(body));
      if (req.method === "GET" && route === "/v1/invoices") {
        const all = payments(), status = url.searchParams.get("status"), reference = url.searchParams.get("reference");
        return send(200, { invoices: Object.values(book.invoices).sort((a, b) => b.createdAt - a.createdAt).map((i) => publicInvoice(i, all)).filter((i) => (!status || i.status === status) && (!reference || i.reference === reference)).slice(0, limit) });
      }
      const m = /^\/v1\/invoices\/(inv_[0-9a-f]{18})(\/cancel)?$/.exec(route);
      if (m) {
        const i = book.invoices[m[1]];
        if (!i) return send(404, { error: "Unknown invoice" });
        if (req.method === "GET" && !m[2]) return send(200, publicInvoice(i));
        if (req.method === "POST" && m[2]) {
          i.cancelled = true;
          save();
          notice();
          return send(200, publicInvoice(i));
        }
      }
      if (req.method === "GET" && route === "/v1/payments") return send(200, { payments: payments().reverse().slice(0, limit).map(publicPayment) });
      if (req.method === "GET" && route === "/v1/events") return send(200, { events: book.events.slice(-limit).reverse().map(({ id, type, at, data, done, failed, tries }) => ({ id, type, createdAt: new Date(at).toISOString(), delivered: done && !failed && !!webhookUrl, tries, data })) });
      send(404, { error: "Not found" });
    } catch (e) {
      send(e.status ?? 500, { error: e.status ? e.message : "The connector could not do that" });
      if (!e.status) log(e.message);
    }
  });
  server.requestTimeout = 15000;
  server.headersTimeout = 10000;
  return {
    address, server, tick, wallet,
    start: ({ port = 8787, host = "127.0.0.1" } = {}) => new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(port, host, () => {
        timer = setInterval(tick, pollMs);
        tick();
        resolve(server.address().port);
      });
    }),
    async stop() {
      clearInterval(timer);
      server.closeAllConnections();
      await new Promise((r) => server.close(r));
      await running;
    },
  };
}
