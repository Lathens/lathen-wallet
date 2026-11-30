// Wallet-facing HTTP API, separated from the P2P port.
//
// The chain node keeps its full HTTP API on a loopback port (js/v4-node.mjs
// already refuses any other Host). This gateway is the only thing an operator
// exposes to wallets, in one of two modes:
//
//   private  loopback only, for the operator's own wallet. Everything the node
//            offers is forwarded. Refuses to bind a non-loopback address, with
//            no override.
//   public   for other people's wallets. Read routes and transaction
//            submission only, with strict per-address and global limits. Block
//            pushes and anything not on the allow-list do not exist here.
//
// The gateway keeps no log, does not forward client headers (no
// X-Forwarded-For, no User-Agent, no cookies), and never stores a client
// address next to a transaction. It cannot hide the client's address from the
// operator of the machine: see docs/chain/p2p.md section 9.
//
//
import http from "node:http";
import { isLoopback, normalizeIp, TokenBucket, BoundedMap } from "./p2p-peers.mjs";

const KiB = 1024,
  MiB = 1024 * KiB;
export const RPC_DEFAULTS = Object.freeze({
  maxConnections: 256,
  maxConcurrentPerIp: 8,
  maxConcurrentUpstream: 32,
  readsPerSecPerIp: 20,
  readBurstPerIp: 40,
  submitsPerMinutePerIp: 6,
  maxSubmitsInFlight: 8,
  maxUrlBytes: 512,
  maxSubmitBytes: 2 * MiB,
  maxResponseBytes: 64 * MiB,
  headersTimeoutMs: 10_000,
  bodyTimeoutMs: 30_000,
  upstreamTimeoutMs: 120_000,
  exemptLoopback: false, // public mode: rate-limit loopback clients too (reverse proxies)
});

// Public mode allow-list. Everything else answers 404.
export const PUBLIC_ROUTES = Object.freeze({
  GET: Object.freeze([
    /^\/state$/,
    /^\/protocol$/,
    /^\/upgrades$/,
    /^\/blocks$/,
    /^\/headers$/,
    /^\/effects$/,
    /^\/tape$/,
    /^\/trades$/,
    /^\/transactions\/[0-9a-f]{1,128}$/,
    /^\/assets$/,
    /^\/launches$/,
    /^\/market$/,
    /^\/pools$/,
    /^\/pools\/[0-9a-zA-Z_-]{1,128}$/,
  ]),
  POST: Object.freeze([/^\/transactions$/]),
});
// Fields of the node's own /state answer that describe the operator's setup.
const STATE_PRIVATE_FIELDS = ["gossipError", "role"];
const QUERY = /^[a-zA-Z0-9_=&.,-]*$/;

export function createRpcGateway({
  mode,
  upstream, // { host = "127.0.0.1", port }
  listen = {}, // { host = "127.0.0.1", port = 0 }
  allowNonLoopback = false,
  limits: overrides = {},
  submit = null, // optional async (bodyBuffer) => { status, body }: replaces POST /transactions forwarding
  now = () => Date.now(),
} = {}) {
  if (mode !== "private" && mode !== "public") throw new TypeError("mode must be 'private' or 'public'");
  if (!Number.isInteger(upstream?.port)) throw new TypeError("upstream.port is required");
  const upstreamHost = upstream.host ?? "127.0.0.1";
  if (!isLoopback(upstreamHost)) throw new Error("The node API must be reached over loopback");
  const host = listen.host ?? "127.0.0.1";
  if (mode === "private" && !isLoopback(host)) throw new Error("A private API gateway binds loopback only");
  if (mode === "public" && !isLoopback(host) && !(allowNonLoopback || listen.allowNonLoopback))
    throw new Error("Refusing a non-loopback API bind address without allowNonLoopback");
  const limits = { ...RPC_DEFAULTS, ...overrides },
    readBuckets = new BoundedMap(8192),
    submitBuckets = new BoundedMap(8192),
    perIp = new Map();
  let upstreamBusy = 0,
    submitsInFlight = 0,
    address = null;
  const counters = { served: 0, refused: 0, limited: 0 };

  function reply(res, status, body, headers = {}) {
    if (res.headersSent) return res.destroy();
    const text = Buffer.from(JSON.stringify(body));
    res.writeHead(status, {
      "content-type": "application/json",
      "content-length": text.length,
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      connection: "close",
      ...headers,
    });
    res.end(text);
    if (status >= 400) counters.refused++;
  }
  function allowed(bucketMap, ip, rate, burst) {
    if (limits.exemptLoopback && isLoopback(ip)) return true;
    let bucket = bucketMap.get(ip);
    if (!bucket) bucketMap.set(ip, (bucket = new TokenBucket(rate, burst, now())));
    return bucket.take(1, now());
  }
  function readBody(req, max) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let size = 0;
      const timer = setTimeout(() => reject(Object.assign(new Error("Body timeout"), { status: 408 })), limits.bodyTimeoutMs);
      req.on("data", (chunk) => {
        size += chunk.length;
        if (size > max) {
          clearTimeout(timer);
          reject(Object.assign(new Error("Message too large"), { status: 413 }));
          req.destroy();
        } else chunks.push(chunk);
      });
      req.on("end", () => (clearTimeout(timer), resolve(Buffer.concat(chunks, size))));
      req.on("error", (error) => (clearTimeout(timer), reject(error)));
    });
  }
  // Forward to the node over loopback with a fresh, minimal header set.
  function forward(method, pathAndQuery, body, res, { filterState = false } = {}) {
    return new Promise((resolve) => {
      const headers = { host: `127.0.0.1:${upstream.port}`, accept: "application/json" };
      if (body) Object.assign(headers, { "content-type": "application/json", "content-length": body.length });
      const out = http.request({ host: upstreamHost, port: upstream.port, method, path: pathAndQuery, headers, timeout: limits.upstreamTimeoutMs }, (answer) => {
        const chunks = [];
        let size = 0;
        answer.on("data", (chunk) => {
          size += chunk.length;
          if (size > limits.maxResponseBytes) {
            out.destroy();
            reply(res, 502, { error: "Upstream response too large" });
            return resolve();
          }
          chunks.push(chunk);
        });
        answer.on("end", () => {
          let payload = Buffer.concat(chunks, size);
          if (filterState && answer.statusCode === 200) {
            try {
              const state = JSON.parse(payload.toString("utf8"));
              for (const field of STATE_PRIVATE_FIELDS) delete state[field];
              payload = Buffer.from(JSON.stringify(state));
            } catch {
              reply(res, 502, { error: "Bad upstream response" });
              return resolve();
            }
          }
          if (!res.headersSent) {
            const extra = answer.headers["retry-after"] ? { "retry-after": String(answer.headers["retry-after"]).slice(0, 8) } : {};
            res.writeHead(answer.statusCode ?? 502, {
              "content-type": "application/json",
              "content-length": payload.length,
              "cache-control": "no-store",
              "x-content-type-options": "nosniff",
              connection: "close",
              ...extra,
            });
            res.end(payload);
            counters.served++;
          }
          resolve();
        });
        answer.on("error", () => (reply(res, 502, { error: "Node unavailable" }), resolve()));
      });
      out.on("timeout", () => out.destroy(new Error("timeout")));
      out.on("error", () => (reply(res, 502, { error: "Node unavailable" }), resolve()));
      out.end(body ?? undefined);
    });
  }

  async function handle(req, res) {
    const ip = normalizeIp(req.socket.remoteAddress ?? "");
    const active = (perIp.get(ip) ?? 0) + 1;
    perIp.set(ip, active);
    res.on("close", () => {
      const left = (perIp.get(ip) ?? 1) - 1;
      if (left <= 0) perIp.delete(ip);
      else perIp.set(ip, left);
    });
    try {
      if (!req.url || req.url.length > limits.maxUrlBytes) return reply(res, 414, { error: "URL too long" });
      const q = req.url.indexOf("?"),
        route = q < 0 ? req.url : req.url.slice(0, q),
        query = q < 0 ? "" : req.url.slice(q + 1);
      if (mode === "private") {
        // The operator's own wallet on the same machine: same rules as the node.
        if (!isLoopback(ip)) return reply(res, 403, { error: "Loopback only" });
        if (!["GET", "POST"].includes(req.method)) return reply(res, 405, { error: "Method not allowed" });
        if (req.headers.origin) return reply(res, 403, { error: "Direct browser access is disabled" });
        const body = req.method === "POST" ? await readBody(req, 48 * MiB) : null;
        return await forward(req.method, req.url, body, res);
      }
      // ---- public mode
      if (active > limits.maxConcurrentPerIp) {
        counters.limited++;
        return reply(res, 429, { error: "Too many concurrent requests" }, { "retry-after": "1" });
      }
      // Browsers are sent to a wallet gateway; this endpoint answers no
      // cross-origin request and sets no CORS header.
      if (req.headers.origin) return reply(res, 403, { error: "Direct browser access is disabled" });
      const routes = PUBLIC_ROUTES[req.method];
      if (!routes || !routes.some((r) => r.test(route)) || !QUERY.test(query)) return reply(res, 404, { error: "Not found" });
      if (req.method === "GET") {
        if (!allowed(readBuckets, ip, limits.readsPerSecPerIp, limits.readBurstPerIp)) {
          counters.limited++;
          return reply(res, 429, { error: "Rate limit" }, { "retry-after": "1" });
        }
        if (upstreamBusy >= limits.maxConcurrentUpstream) return reply(res, 503, { error: "Busy" }, { "retry-after": "1" });
        upstreamBusy++;
        try {
          return await forward("GET", query ? `${route}?${query}` : route, null, res, { filterState: route === "/state" });
        } finally {
          upstreamBusy--;
        }
      }
      // POST /transactions. Everything that can be refused without the body is.
      if (!String(req.headers["content-type"] ?? "").startsWith("application/json")) return reply(res, 415, { error: "JSON required" });
      if (Number(req.headers["content-length"]) > limits.maxSubmitBytes) return reply(res, 413, { error: "Message too large" });
      if (!allowed(submitBuckets, ip, limits.submitsPerMinutePerIp / 60, limits.submitsPerMinutePerIp)) {
        counters.limited++;
        return reply(res, 429, { error: "Rate limit" }, { "retry-after": "10" });
      }
      if (submitsInFlight >= limits.maxSubmitsInFlight) return reply(res, 503, { error: "Busy" }, { "retry-after": "1" });
      submitsInFlight++;
      try {
        const body = await readBody(req, limits.maxSubmitBytes);
        if (submit) {
          const result = await submit(body);
          return reply(res, result?.status ?? 200, result?.body ?? {});
        }
        return await forward("POST", "/transactions", body, res);
      } finally {
        submitsInFlight--;
      }
    } catch (error) {
      reply(res, Number.isInteger(error?.status) ? error.status : 500, { error: Number.isInteger(error?.status) ? error.message : "Internal error" });
    }
  }

  const server = http.createServer({ maxHeaderSize: 8 * KiB }, (req, res) => void handle(req, res));
  server.headersTimeout = limits.headersTimeoutMs;
  server.requestTimeout = limits.headersTimeoutMs + limits.bodyTimeoutMs;
  server.keepAliveTimeout = 1_000;
  server.maxConnections = limits.maxConnections;
  return {
    mode,
    get address() {
      return address;
    },
    counters: () => ({ ...counters }),
    listen() {
      return new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen({ host, port: listen.port ?? 0, exclusive: true }, () => {
          server.off("error", reject);
          address = { host, port: server.address().port };
          resolve(address);
        });
      });
    },
    close() {
      return new Promise((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections?.();
      });
    },
  };
}
