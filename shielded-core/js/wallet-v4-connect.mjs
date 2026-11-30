// Site connector for the statement v4 wallet gateway: lets a web page on another origin
// (the project website, the launchpad on its own domain) PAIR with the user's local wallet
// app and PROPOSE actions to it. The page never holds a key, never sees a note and can
// never make the wallet prove or submit anything: every proposal waits in the wallet's
// own page until the user approves it there, and the wallet recomputes everything itself.
// Protocol, permissions and threat analysis: docs/wallet/site-connect.md.
//
// Routed from js/wallet-v4-gateway.mjs:
//   /connect/*  site-facing, cross-origin, after the gateway's loopback Host check;
//   /sites*     wallet-page-facing, behind the gateway's own X-Wallet-Token and local Origin.
// Importing this module starts nothing.
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { DISCLOSURES_V4, MAX_SLIPPAGE_BPS } from "./wallet-v4-ops.mjs";

export const CONNECT_SERVICE = "lathen-wallet-connect";
export const CONNECT_PROTOCOL_VERSION = 1;
export const SITE_TOKEN_HEADER = "x-site-token";
export const PERMISSIONS = Object.freeze(["view_balances", "propose_transactions"]);
export const PROPOSAL_ACTIONS = Object.freeze(["pay", "pool-buy", "pool-sell", "exchange-offer", "launch"]);
export const CONNECT_LIMITS = Object.freeze({
  pairingTtlMs: 120_000, // a pending pairing request lives this long
  pairsPerOriginPerMinute: 3,
  maxPendingPairings: 8,
  maxSites: 32,
  proposalTtlMs: 10 * 60_000, // an unanswered proposal expires
  proposalsPerOriginPerMinute: 10,
  maxPendingProposalsPerOrigin: 5,
  maxProposals: 64, // records kept (pending and finished)
  reviewValidMs: 120_000, // the wallet's own review must be this fresh to approve
  bodyLimit: 16 * 1024,
});

const sha256 = (text) => createHash("sha256").update(text).digest();
const HEX64 = /^[0-9a-f]{64}$/;
const AMOUNT = /^[1-9][0-9]{0,18}$/;
const CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"; // no 0/O, 1/I/L
const CODE_LENGTH = 8;
const SITE_ROUTES = Object.freeze({
  "GET /connect/hello": "public",
  "POST /connect/pair": "public",
  "POST /connect/pair/status": "public",
  "GET /connect/session": "site",
  "GET /connect/balances": "site",
  "POST /connect/quote": "site",
  "POST /connect/propose": "site",
  "GET /connect/proposals": "site",
  "POST /connect/disconnect": "site",
});
const ALLOWED_REQUEST_HEADERS = new Set(["content-type", "x-site-token"]);

/**
 * An origin a site may pair from: https with a host name (lowercase, as browsers send it,
 * IDNs in punycode), or http only for localhost / 127.0.0.1 (development). Never "null",
 * never a path, never credentials.
 */
export function isAcceptableOrigin(origin) {
  if (typeof origin !== "string" || origin.length > 253) return false;
  const label = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
  return (
    new RegExp(`^https://${label}(?:\\.${label})*(?::[1-9][0-9]{0,4})?$`).test(origin) ||
    /^http:\/\/(?:localhost|127\.0\.0\.1)(?::[1-9][0-9]{0,4})?$/.test(origin)
  );
}

/**
 * Operator settings from the environment of the wallet service:
 *   LATHEN_CONNECT_ORIGINS   comma-separated exact origins; only these sites may pair
 *                            (e.g. the project's own website and launchpad domains)
 *   LATHEN_CONNECT_DISABLED  "1" turns site pairing off entirely
 */
export function connectOptionsFromEnv(env = {}) {
  if (env.LATHEN_CONNECT_DISABLED === "1") return { disabled: true };
  const list = String(env.LATHEN_CONNECT_ORIGINS ?? "")
    .split(",")
    .map((o) => o.trim())
    .filter(Boolean);
  for (const origin of list) if (!isAcceptableOrigin(origin)) throw Error(`LATHEN_CONNECT_ORIGINS: not an acceptable site origin: ${origin}`);
  return list.length ? { allowedOrigins: list } : {};
}

function verificationCode() {
  let code = "";
  while (code.length < CODE_LENGTH) {
    for (const byte of randomBytes(16)) {
      if (byte >= 248) continue; // 248 = 8 * 31: rejection sampling keeps the code uniform
      code += CODE_ALPHABET[byte % CODE_ALPHABET.length];
      if (code.length === CODE_LENGTH) break;
    }
  }
  return code.slice(0, 4) + "-" + code.slice(4);
}

class Refusal extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}
const refuse = (status, message) => {
  throw new Refusal(status, message);
};
const clean = (error) => String(error?.message ?? "Request rejected").replace(/[\u0000-\u001f\u007f]+/g, " ").slice(0, 300);

function exactKeys(object, required, optional = []) {
  if (!object || typeof object !== "object" || Array.isArray(object)) refuse(400, "A JSON object is required");
  for (const key of Object.keys(object)) if (!required.includes(key) && !optional.includes(key)) refuse(400, `Unexpected field ${key}`);
  for (const key of required) if (object[key] === undefined) refuse(400, `Missing field ${key}`);
}
const text = (value, max, name) => (typeof value === "string" && value.length > 0 && value.length <= max ? value : refuse(400, `${name} must be a string`));
const hex = (value, name) => (typeof value === "string" && HEX64.test(value) ? value : refuse(400, `${name} must be 64 hex characters`));
const amount = (value, name) => (typeof value === "string" && AMOUNT.test(value) ? value : refuse(400, `${name} must be a canonical decimal string`));

/** Validates what a site proposes. Only the shape: the wallet checks the substance itself. */
export function validateProposal(body) {
  exactKeys(body, ["action", "params"]);
  const { action, params } = body;
  if (!PROPOSAL_ACTIONS.includes(action)) refuse(400, "Unknown action");
  if (action === "pay") {
    if (params?.request !== undefined) {
      exactKeys(params, ["request"]);
      return { action, params: { request: text(params.request, 8192, "request") } };
    }
    exactKeys(params, ["to", "asset", "amount"]);
    return { action, params: { to: text(params.to, 4096, "to"), asset: hex(params.asset, "asset"), amount: amount(params.amount, "amount") } };
  }
  if (action === "pool-buy" || action === "pool-sell") {
    exactKeys(params, ["poolId", "amountIn"], ["slippageBps"]);
    const slippageBps = params.slippageBps ?? 50;
    if (!Number.isSafeInteger(slippageBps) || slippageBps < 0 || slippageBps > MAX_SLIPPAGE_BPS) refuse(400, "slippageBps is out of range");
    return { action, params: { poolId: hex(params.poolId, "poolId"), amountIn: amount(params.amountIn, "amountIn"), slippageBps } };
  }
  if (action === "exchange-offer") {
    exactKeys(params, ["kind", "giveAsset", "giveAmount", "takeAsset", "takeAmount"]);
    if (!["public", "private"].includes(params.kind)) refuse(400, "kind must be public or private");
    return {
      action,
      params: {
        kind: params.kind,
        giveAsset: hex(params.giveAsset, "giveAsset"),
        giveAmount: amount(params.giveAmount, "giveAmount"),
        takeAsset: hex(params.takeAsset, "takeAsset"),
        takeAmount: amount(params.takeAmount, "takeAmount"),
      },
    };
  }
  // launch: the parameters are checked and completed by the wallet's own preview.
  exactKeys(params, ["params"]);
  if (!params.params || typeof params.params !== "object" || Array.isArray(params.params)) refuse(400, "params.params must be an object");
  if (JSON.stringify(params.params).length > 4096) refuse(400, "Launch parameters are too large");
  return { action, params: { params: JSON.parse(JSON.stringify(params.params)) } };
}

/**
 * @param wallet        the WalletV4 (balances, quote, launchPreview, exclusive)
 * @param startJob      (route, data) -> live job record, or null when the wallet is busy
 * @param isBusy        () -> true while a proof job runs
 * @param ownOrigins    () -> the gateway's own origins (never accepted as a site)
 * @param allowedOrigins optional exact-origin list the operator restricts pairing to
 */
export function createSiteConnector({ wallet, startJob, isBusy, ownOrigins = () => [], allowedOrigins = null, limits = {}, now = Date.now }) {
  const L = { ...CONNECT_LIMITS, ...limits };
  let allow = null;
  if (allowedOrigins != null) {
    if (!Array.isArray(allowedOrigins)) throw Error("allowedOrigins must be a list of origins");
    for (const origin of allowedOrigins) if (!isAcceptableOrigin(origin)) throw Error(`Not an acceptable site origin: ${origin}`);
    allow = new Set(allowedOrigins);
  }
  const pairings = new Map(), // requestId -> { id, origin, code, requested, expiresAt, state: waiting|approved|denied, granted }
    pairTimes = new Map(), // origin -> [request times in the last minute]
    sites = new Map(), // origin -> { origin, digest, permissions, createdAt, lastUsedAt }
    proposals = new Map(), // id -> { id, origin, action, params, status, createdAt, updatedAt, review, job }
    proposeTimes = new Map();

  function sweep() {
    const t = now();
    for (const [id, p] of pairings) if (p.expiresAt <= t) pairings.delete(id);
    for (const p of proposals.values()) if (p.status === "pending" && p.createdAt + L.proposalTtlMs <= t) settle(p, "expired");
    while (proposals.size > L.maxProposals) {
      const finished = [...proposals.values()].find((p) => !["pending", "approved", "proving", "submitted"].includes(status(p)));
      if (!finished) break;
      proposals.delete(finished.id);
    }
  }
  function settle(p, next) {
    p.status = next;
    p.updatedAt = now();
  }
  /** Status a site may see, derived from the wallet's own job once the user approved. */
  function status(p) {
    if (!p.job) return p.status;
    const job = p.job;
    let next;
    if (job.status === "failed") next = "failed";
    else if (job.status === "complete") next = job.phase === "included" ? "included" : "complete";
    else next = job.phase === "preparing" ? "approved" : job.phase === "proving" ? "proving" : "submitted";
    if (next !== p.status) settle(p, next);
    return p.status;
  }
  function rateLimited(map, origin, perMinute) {
    const t = now(),
      times = (map.get(origin) ?? []).filter((x) => x > t - 60_000);
    if (times.length >= perMinute) return true;
    times.push(t);
    map.set(origin, times);
    return false;
  }
  function acceptable(origin) {
    return isAcceptableOrigin(origin) && (!allow || allow.has(origin)) && !ownOrigins().includes(origin);
  }
  function session(req, origin) {
    const site = sites.get(origin),
      given = req.headers[SITE_TOKEN_HEADER];
    if (typeof given !== "string" || given.length > 128) return null;
    // Constant time over the token; a wrong origin finds no session at all.
    const ok = timingSafeEqual(sha256(given), site ? site.digest : sha256("\u0000no session"));
    return ok && site ? site : null;
  }

  // ---- site-facing --------------------------------------------------------------------
  function headers(origin) {
    return {
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      "Content-Type": "application/json",
      Vary: "Origin",
      // The exact origin, never "*", and never Access-Control-Allow-Credentials: the
      // protocol uses no cookie and no browser credential of any kind.
      ...(origin ? { "Access-Control-Allow-Origin": origin } : {}),
    };
  }
  function send(res, code, data, origin) {
    res.writeHead(code, headers(origin));
    res.end(JSON.stringify(data));
  }
  async function body(req) {
    if (!req.headers["content-type"]?.startsWith("application/json")) refuse(415, "JSON required");
    if (Number(req.headers["content-length"]) > L.bodyLimit) refuse(413, "Request too large");
    const chunks = [];
    let size = 0;
    for await (const chunk of req) {
      size += chunk.length;
      if (size > L.bodyLimit) refuse(413, "Request too large");
      chunks.push(chunk);
    }
    let data;
    try {
      data = JSON.parse(Buffer.concat(chunks, size).toString("utf8") || "{}");
    } catch {
      refuse(400, "Malformed JSON");
    }
    if (!data || typeof data !== "object" || Array.isArray(data)) refuse(400, "A JSON object is required");
    return data;
  }

  /** Handles one request whose path starts with /connect/. The caller has checked the Host. */
  async function handleSite(req, res, route) {
    sweep();
    const origin = req.headers.origin;
    // A browser always sends Origin on these requests (cross-origin fetch, preflight). No
    // Origin, "null", http on a public host, or an origin outside the operator's list: refused,
    // with no CORS header so the page cannot even read the refusal.
    if (typeof origin !== "string" || !acceptable(origin)) return send(res, 403, { error: "Origin not accepted" }, null);
    if (req.method === "OPTIONS") return preflight(req, res, route, origin);
    const kind = SITE_ROUTES[req.method + " " + route];
    if (!kind) return send(res, 404, { error: "Not found" }, origin);
    try {
      if (kind === "public") return await publicRoute(req, res, route, origin);
      const site = session(req, origin);
      // An accepted origin may read the bare "Not paired" refusal (nothing else): after a wallet
      // restart or a revocation the site must be able to tell "pair again" from "no wallet app".
      // It learns nothing it could not learn from /connect/pair, which answers it anyway.
      if (!site) return send(res, 401, { error: "Not paired" }, origin);
      site.lastUsedAt = now();
      return await siteRoute(req, res, route, origin, site);
    } catch (error) {
      return send(res, error instanceof Refusal ? error.status : 400, { error: clean(error) }, origin);
    }
  }

  function preflight(req, res, route, origin) {
    const kind = SITE_ROUTES[(req.headers["access-control-request-method"] ?? "") + " " + route];
    const asked = String(req.headers["access-control-request-headers"] ?? "")
      .split(",")
      .map((h) => h.trim().toLowerCase())
      .filter(Boolean);
    // Any accepted origin may preflight; the request itself still needs a valid token for this origin.
    if (!kind || !asked.every((h) => ALLOWED_REQUEST_HEADERS.has(h))) {
      res.writeHead(403, { "Cache-Control": "no-store", Vary: "Origin" });
      return res.end();
    }
    res.writeHead(204, {
      "Cache-Control": "no-store",
      "Access-Control-Allow-Origin": origin,
      "Access-Control-Allow-Methods": "GET, POST",
      "Access-Control-Allow-Headers": "Content-Type, X-Site-Token",
      "Access-Control-Max-Age": "60",
      // Chrome's Private Network Access: a public https page reaching loopback must be
      // allowed explicitly in the preflight.
      ...(req.headers["access-control-request-private-network"] === "true" ? { "Access-Control-Allow-Private-Network": "true" } : {}),
      Vary: "Origin, Access-Control-Request-Method, Access-Control-Request-Headers, Access-Control-Request-Private-Network",
    });
    res.end();
  }

  async function publicRoute(req, res, route, origin) {
    // Discovery: the service and protocol only. No chain, height, name or balance.
    if (route === "/connect/hello") return send(res, 200, { service: CONNECT_SERVICE, protocolVersion: CONNECT_PROTOCOL_VERSION }, origin);
    const data = await body(req);
    if (route === "/connect/pair") {
      exactKeys(data, [], ["permissions"]);
      const requested = data.permissions ?? ["propose_transactions"];
      if (!Array.isArray(requested) || !requested.every((p) => PERMISSIONS.includes(p))) refuse(400, "Unknown permission");
      if (rateLimited(pairTimes, origin, L.pairsPerOriginPerMinute)) refuse(429, "Too many pairing requests; wait a minute");
      // One open request per origin: a new one replaces the old.
      for (const [id, p] of pairings) if (p.origin === origin) pairings.delete(id);
      if (pairings.size >= L.maxPendingPairings) refuse(429, "Too many pairing requests are waiting");
      const id = randomBytes(16).toString("hex"),
        request = { id, origin, code: verificationCode(), requested: [...new Set(requested)], expiresAt: now() + L.pairingTtlMs, state: "waiting", granted: null };
      pairings.set(id, request);
      return send(res, 200, { requestId: id, code: request.code, expiresInMs: L.pairingTtlMs }, origin);
    }
    // /connect/pair/status
    exactKeys(data, ["requestId"]);
    const request = typeof data.requestId === "string" ? pairings.get(data.requestId) : undefined;
    // Unknown, expired, another origin's, already collected: all the same answer. A denied
    // request keeps answering "pending" until it would have expired, so a site cannot tell
    // a denial from a user who did nothing.
    if (!request || request.origin !== origin) return send(res, 200, { status: "expired" }, origin);
    if (request.state !== "approved") return send(res, 200, { status: "pending", expiresInMs: Math.max(0, request.expiresAt - now()) }, origin);
    pairings.delete(request.id); // the token is handed out exactly once
    if (sites.size >= L.maxSites && !sites.has(origin)) return send(res, 200, { status: "expired" }, origin);
    const token = randomBytes(32).toString("hex");
    sites.set(origin, { origin, digest: sha256(token), permissions: request.granted, createdAt: now(), lastUsedAt: now() });
    return send(res, 200, { status: "approved", token, permissions: request.granted }, origin);
  }

  async function siteRoute(req, res, route, origin, site) {
    const may = (permission) => site.permissions.includes(permission) || refuse(403, "Permission not granted");
    if (route === "/connect/session") return send(res, 200, { origin, permissions: site.permissions, protocolVersion: CONNECT_PROTOCOL_VERSION }, origin);
    if (route === "/connect/balances") {
      may("view_balances");
      const view = wallet.view();
      return send(res, 200, { balances: view.balances.map((b) => ({ asset: b.asset, label: b.label ?? null, available: String(b.available), ...(b.native && Number.isInteger(b.decimals) ? { decimals: b.decimals } : {}) })) }, origin);
    }
    if (route === "/connect/proposals") {
      const own = [...proposals.values()].filter((p) => p.origin === origin);
      return send(res, 200, { proposals: own.map((p) => ({ id: p.id, action: p.action, status: status(p), updatedAt: p.updatedAt })) }, origin);
    }
    if (route === "/connect/disconnect") {
      await body(req);
      revoke(origin);
      return send(res, 200, { disconnected: true }, origin);
    }
    const data = await body(req);
    if (route === "/connect/quote") {
      exactKeys(data, ["poolId", "side", "amountIn"], ["slippageBps"]);
      if (!["buy", "sell"].includes(data.side)) refuse(400, "side must be buy or sell");
      if (isBusy()) refuse(409, "The wallet is busy");
      const q = await wallet.exclusive(() =>
        wallet.quote({ poolId: hex(data.poolId, "poolId"), side: data.side, amountIn: amount(data.amountIn, "amountIn"), ...(data.slippageBps === undefined ? {} : { slippageBps: data.slippageBps }) }),
      );
      return send(res, 200, JSON.parse(JSON.stringify(q, (k, v) => (typeof v === "bigint" ? v.toString(10) : v))), origin);
    }
    // /connect/propose
    may("propose_transactions");
    const proposal = validateProposal(data);
    const open = [...proposals.values()].filter((p) => p.origin === origin && p.status === "pending").length;
    if (open >= L.maxPendingProposalsPerOrigin) refuse(429, "Too many proposals are waiting for the wallet");
    if (rateLimited(proposeTimes, origin, L.proposalsPerOriginPerMinute)) refuse(429, "Too many proposals; wait a minute");
    const id = randomBytes(12).toString("hex"),
      t = now();
    proposals.set(id, { id, origin, ...proposal, status: "pending", createdAt: t, updatedAt: t, review: null, job: null });
    sweep();
    return send(res, 200, { proposalId: id, status: "pending" }, origin);
  }

  function revoke(origin) {
    sites.delete(origin);
    for (const p of proposals.values()) if (p.origin === origin && p.status === "pending") settle(p, "rejected");
  }

  // ---- wallet-page-facing (the gateway has already required X-Wallet-Token) ---------------
  function adminState() {
    sweep();
    const t = now();
    return {
      protocolVersion: CONNECT_PROTOCOL_VERSION,
      allowedOrigins: allow ? [...allow] : null,
      permissions: PERMISSIONS,
      pending: [...pairings.values()]
        .filter((p) => p.state !== "denied")
        .map((p) => ({ id: p.id, origin: p.origin, code: p.code, requested: p.requested, state: p.state, expiresInMs: Math.max(0, p.expiresAt - t) })),
      sites: [...sites.values()].map((s) => ({ origin: s.origin, permissions: s.permissions, createdAt: s.createdAt, lastUsedAt: s.lastUsedAt })),
      proposals: [...proposals.values()]
        .reverse()
        .map((p) => ({ id: p.id, origin: p.origin, action: p.action, params: p.params, status: status(p), createdAt: p.createdAt, review: p.review, jobId: p.job?.id ?? null })),
    };
  }
  const pendingProposal = (id) => {
    const p = typeof id === "string" ? proposals.get(id) : undefined;
    if (!p) refuse(404, "No such proposal");
    if (status(p) !== "pending") refuse(409, "This proposal is no longer waiting");
    return p;
  };
  /** The wallet's own view of a proposal: its own quote, preview and disclosure texts. */
  async function review(p) {
    const d = p.params;
    if (p.action === "pool-buy" || p.action === "pool-sell") {
      const q = await wallet.exclusive(() => wallet.quote({ poolId: d.poolId, side: p.action.slice(5), amountIn: d.amountIn, slippageBps: d.slippageBps }));
      return JSON.parse(JSON.stringify({ kind: "pool", side: p.action.slice(5), quote: q, publishes: DISCLOSURES_V4.pool }, (k, v) => (typeof v === "bigint" ? v.toString(10) : v)));
    }
    if (p.action === "launch") {
      const preview = await wallet.exclusive(() => wallet.launchPreview(d.params));
      return JSON.parse(JSON.stringify({ kind: "launch", preview, publishes: DISCLOSURES_V4.launch }, (k, v) => (typeof v === "bigint" ? v.toString(10) : v)));
    }
    const balances = wallet.view().balances;
    if (p.action === "pay") {
      const held = d.asset ? balances.find((b) => b.asset === d.asset) : null;
      return { kind: "pay", ...d, available: held ? String(held.available) : d.asset ? "0" : null, publishes: DISCLOSURES_V4.common + " " + DISCLOSURES_V4.pay };
    }
    const held = balances.find((b) => b.asset === d.giveAsset);
    return { kind: "exchange-offer", ...d, available: held ? String(held.available) : "0", publishes: d.kind === "public" ? DISCLOSURES_V4.exchangePublic : DISCLOSURES_V4.exchangePrivate };
  }
  /** What the wallet runs once the user approves: built from the wallet's review, not the site. */
  function jobFor(p) {
    const d = p.params,
      r = p.review;
    if (p.action === "pool-buy" || p.action === "pool-sell")
      return ["/pool/" + r.side, { poolId: d.poolId, amountIn: d.amountIn, slippageBps: r.quote.slippageBps, minOut: r.quote.minOut }];
    if (p.action === "launch") return ["/launch", { params: r.preview.params }];
    if (p.action === "pay") return ["/pay", d.request !== undefined ? { request: d.request } : { to: d.to, asset: d.asset, amount: d.amount }];
    return ["/exchange/offer", { ...d }];
  }
  const ADMIN = {
    "/sites/approve": (data) => {
      exactKeys(data, ["id", "permissions"]);
      const request = typeof data.id === "string" ? pairings.get(data.id) : undefined;
      if (!request || request.state !== "waiting") refuse(404, "No such pairing request");
      if (!Array.isArray(data.permissions) || !data.permissions.every((p) => PERMISSIONS.includes(p))) refuse(400, "Unknown permission");
      request.state = "approved";
      request.granted = PERMISSIONS.filter((p) => data.permissions.includes(p));
      return { approved: request.origin, permissions: request.granted };
    },
    "/sites/deny": (data) => {
      exactKeys(data, ["id"]);
      const request = typeof data.id === "string" ? pairings.get(data.id) : undefined;
      if (request) request.state = "denied";
      return { denied: true };
    },
    "/sites/revoke": (data) => {
      exactKeys(data, ["origin"]);
      revoke(String(data.origin));
      return { revoked: true };
    },
    "/sites/proposals/review": async (data) => {
      exactKeys(data, ["id"]);
      const p = pendingProposal(data.id);
      if (isBusy()) refuse(409, "Wait for the current proof to finish");
      p.review = { ...(await review(p)), at: now() };
      return { id: p.id, review: p.review };
    },
    "/sites/proposals/approve": (data) => {
      exactKeys(data, ["id"]);
      const p = pendingProposal(data.id);
      if (!p.review || now() - p.review.at > L.reviewValidMs) refuse(409, "Show the wallet's own review first");
      const [route, job] = jobFor(p),
        record = startJob(route, job);
      if (!record) refuse(409, "Wait for the current proof to finish");
      p.job = record;
      settle(p, "approved");
      return { id: p.id, jobId: record.id };
    },
    "/sites/proposals/reject": (data) => {
      exactKeys(data, ["id"]);
      settle(pendingProposal(data.id), "rejected");
      return { rejected: true };
    },
  };
  async function handleAdmin(route, data) {
    sweep();
    return ADMIN[route](data);
  }
  return { handleSite, adminState, handleAdmin, adminRoutes: Object.keys(ADMIN), Refusal };
}
export { Refusal };
