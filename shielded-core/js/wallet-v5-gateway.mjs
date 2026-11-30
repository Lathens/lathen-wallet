// Loopback gateway for the downloadable v5 wallet (js/wallet-v5-node.mjs). Same access control,
// routes and site-pairing protocol as the v4 gateway (js/wallet-v4-gateway.mjs,
// docs/wallet/site-connect.md): loopback Host allow-list, local Origin, a per-process session
// token in X-Wallet-Token, JSON only, bounded bodies, 404 for anything else, and /connect/*
// for paired sites through js/wallet-v4-connect.mjs unchanged. No route returns or accepts a
// key, a phrase or a passphrase. Importing this module starts nothing.
import http from "node:http";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { createSiteConnector } from "./wallet-v4-connect.mjs";
import { DISCLOSURES, DEFAULT_SLIPPAGE_BPS, MAX_SLIPPAGE_BPS } from "./wallet-core/index.mjs";
import { toJson } from "./wallet-core/bytes.mjs";

const TOKEN_HEADER = "x-wallet-token";
const sha256 = (t) => createHash("sha256").update(t).digest();
const PHASES = ["preparing", "proving", "submitting", "submitted", "included"];
const BODY = { "/pay": 64 * 1024, "/contacts": 16 * 1024, "/exchange/inspect": 64 * 1024, "/exchange/accept": 64 * 1024, "/exchange/complete": 2 * 1024 * 1024 };
const integer = (v) => (v === undefined ? undefined : Number.isSafeInteger(v) ? v : NaN);

export function createWalletGatewayV5({ wallet, port = 0, connect = {} }) {
  if (!wallet || typeof wallet.sync !== "function" || wallet.view().statementVersion !== 5) throw Error("A v5 wallet is required");
  const token = randomBytes(32).toString("hex"),
    tokenDigest = sha256(token),
    jobs = new Map();
  let active = false;
  const common = { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cross-Origin-Resource-Policy": "same-origin" };
  const reply = (res, code, data) => {
    res.writeHead(code, { ...common, "Content-Type": "application/json" });
    res.end(toJson(data));
  };
  const authorized = (req) => {
    const given = req.headers[TOKEN_HEADER];
    return typeof given === "string" && given.length <= 256 && timingSafeEqual(sha256(given), tokenDigest);
  };
  const publicJob = (j) => ({ id: j.id, action: j.action, status: j.status, phase: j.phase, elapsedMs: (j.finished ?? Date.now()) - j.started, timeline: j.timeline, ...(j.error ? { error: j.error } : {}), ...(j.failure ? { failure: j.failure } : {}), ...(j.result !== undefined ? { result: j.result } : {}) });
  const trade = (side) => (d) => wallet.poolTrade({ poolId: d.poolId, side, amountIn: d.amountIn, ...(d.slippageBps === undefined ? {} : { slippageBps: integer(d.slippageBps) }), ...(d.minOut === undefined ? {} : { minOut: d.minOut }), ...(d.ttlBlocks === undefined ? {} : { ttlBlocks: integer(d.ttlBlocks) }) });
  const DIRECT = {
      "/quote": (d) => wallet.quote({ poolId: d.poolId, side: d.side, amountIn: d.amountIn, ...(d.slippageBps === undefined ? {} : { slippageBps: integer(d.slippageBps) }) }),
      "/launch/preview": (d) => wallet.launchPreview(d.params),
      "/payment-request": (d) => wallet.createPaymentRequest(d.asset, d.amount),
      "/contacts": (d) => wallet.importContact(d.card, { alias: d.alias }),
      "/exchange/inspect": (d) => wallet.inspectOffer(d.offer),
    },
    JOBS = {
      "/sync": () => wallet.sync(),
      "/issue": (d) => wallet.issue(d.ticker, d.supply),
      "/pay": (d) => wallet.pay(d.request !== undefined ? { request: d.request } : { to: d.to, asset: d.asset, amount: d.amount }),
      "/split": (d) => wallet.split({ asset: d.asset, amount: d.amount }),
      "/merge": (d) => wallet.merge(d.asset),
      "/exchange/offer": (d) => wallet.createOffer({ kind: d.kind, giveAsset: d.giveAsset, giveAmount: d.giveAmount, takeAsset: d.takeAsset, takeAmount: d.takeAmount, ...(d.expiryBlocks === undefined ? {} : { expiryBlocks: integer(d.expiryBlocks) }) }),
      "/exchange/accept": (d) => wallet.acceptOffer(d.offer, d.expect ?? null),
      "/exchange/complete": (d) => wallet.completeExchange(d.message),
      "/exchange/cancel": (d) => wallet.cancelExchange(d.id),
      "/launch": (d) => wallet.launch(d.params),
      "/pool/buy": trade("buy"),
      "/pool/sell": trade("sell"),
    };
  function startJob(route, data) {
    if (active) return null;
    active = true;
    const record = { id: randomBytes(8).toString("hex"), action: route.slice(1), status: "running", phase: "preparing", started: Date.now(), timeline: [{ phase: "preparing", atMs: 0 }] };
    jobs.set(record.id, record);
    while (jobs.size > 8) jobs.delete(jobs.keys().next().value);
    wallet.exclusive(async () => {
      wallet.onPhase = (u) => {
        if (!PHASES.includes(u.phase)) return;
        record.phase = u.phase;
        record.timeline.push({ phase: u.phase, atMs: Date.now() - record.started });
      };
      try {
        record.result = JSON.parse(toJson(await JOBS[route](data)));
        record.status = "complete";
      } catch (error) {
        record.status = "failed";
        record.error = String(error?.message ?? "Operation failed").replace(/[\u0000-\u001f\u007f]+/g, " ").slice(0, 600);
        if (error?.failure) record.failure = { category: error.failure.category };
      } finally {
        record.finished = Date.now();
        wallet.onPhase = null;
        active = false;
      }
    });
    return record;
  }
  const own = () => {
    const bound = server.address()?.port ?? port;
    return [`http://127.0.0.1:${bound}`, `http://localhost:${bound}`];
  };
  // The v4 site connector reads view().balances, quote(), launchPreview() and exclusive().
  const connector = connect.disabled ? null : createSiteConnector({ wallet, startJob, isBusy: () => active, ownOrigins: own, allowedOrigins: connect.allowedOrigins ?? null, limits: connect.limits });
  const server = http.createServer(async (req, res) => {
    try {
      const bound = server.address()?.port ?? port;
      if (![`127.0.0.1:${bound}`, `localhost:${bound}`].includes(req.headers.host)) return reply(res, 403, { error: "Loopback host required" });
      const route = new URL(req.url, "http://localhost").pathname;
      if (connector && route.startsWith("/connect/")) return await connector.handleSite(req, res, route);
      if (req.headers.origin && !own().includes(req.headers.origin)) return reply(res, 403, { error: "Local origin required" });
      if (req.method === "GET" && route === "/health") return reply(res, 200, { ok: true, service: "lathen-wallet-gateway", statementVersion: 5, chainId: wallet.chainId, height: wallet.s.height });
      if (["cross-site", "same-site"].includes(req.headers["sec-fetch-site"])) return reply(res, 403, { error: "Local origin required" });
      if (!authorized(req)) return reply(res, 401, { error: "Wallet session token required" });
      if (req.method === "GET") {
        if (route === "/state") return reply(res, 200, { ...wallet.view(), active, jobs: [...jobs.values()].map(publicJob), disclosures: DISCLOSURES, defaults: { slippageBps: DEFAULT_SLIPPAGE_BPS, maxSlippageBps: MAX_SLIPPAGE_BPS } });
        if (route === "/receiving-card") return reply(res, 200, wallet.receivingCard());
        if (route === "/sites" && connector) return reply(res, 200, connector.adminState());
        const poolId = /^\/pools\/([0-9a-f]{64})$/.exec(route)?.[1];
        if (route !== "/pools" && !poolId) return reply(res, 404, { error: "Not found" });
        if (active) return reply(res, 409, { error: "Wait for the current proof to finish" });
        return reply(res, 200, await wallet.exclusive(() => (poolId ? wallet.pool(poolId) : wallet.pools())));
      }
      const direct = Object.hasOwn(DIRECT, route),
        job = Object.hasOwn(JOBS, route),
        site = !!connector && connector.adminRoutes.includes(route);
      if (req.method !== "POST" || (!direct && !job && !site)) return reply(res, 404, { error: "Not found" });
      if (!req.headers["content-type"]?.startsWith("application/json")) return reply(res, 403, { error: "Wallet token and JSON required" });
      const limit = BODY[route] ?? 8192;
      const chunks = [];
      let size = 0;
      for await (const c of req) {
        size += c.length;
        if (size > limit) return reply(res, 413, { error: "Request too large" });
        chunks.push(c);
      }
      let data;
      try {
        data = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
      } catch {
        return reply(res, 400, { error: "Malformed JSON" });
      }
      if (!data || typeof data !== "object" || Array.isArray(data)) return reply(res, 400, { error: "A JSON object is required" });
      if (site)
        try {
          return reply(res, 200, await connector.handleAdmin(route, data));
        } catch (error) {
          return reply(res, error instanceof connector.Refusal ? error.status : 400, { error: String(error?.message ?? "Request rejected").slice(0, 600) });
        }
      if (active) return reply(res, 409, { error: "Wait for the current proof to finish" });
      if (direct) return reply(res, 200, await wallet.exclusive(() => DIRECT[route](data)));
      reply(res, 202, { id: startJob(route, data).id });
    } catch (error) {
      reply(res, 400, { error: String(error?.message ?? "Request rejected").replace(/[\u0000-\u001f\u007f]+/g, " ").slice(0, 600) });
    }
  });
  return { server, token, statementVersion: 5 };
}
