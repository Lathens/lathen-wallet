#!/usr/bin/env node
// Content-addressed token-image host for a launchpad operator.
// Node standard library only. See docs/protocol/token-metadata.md.
//
//   PUT /media          body = image bytes -> 200 { sha256, mediaType, bytes }
//   GET /media/<sha256> -> the image, or 451 if blocked, or 404
//   PUT /cards          body = { chainId, owner, kemPublic } (a receiving card's public data)
//                       -> 200 { check }
//   GET /cards/<check>  -> that JSON. The wallet's short addresses (js/wallet-core/address.mjs) name a
//                       card by its check; a wallet recomputes it, so this host cannot substitute a key.
//
// The chain stores only { sha256, mediaType, bytes }; this server is where the
// bytes live. It accepts only still PNG, JPEG and WebP images that pass
// terminal/src/media-check.js (the same checker the launch form runs), names
// files by the SHA-256 of their bytes, never logs client addresses and keeps an
// operator blocklist (media-admin.mjs). Loopback only unless --public is given.

import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import "../terminal/src/media-check.js";
import { addressCheck, isCanonicalDigest } from "../js/v5-codec.mjs";

const check = globalThis.XLHT.mediaCheck;
export const MAX_IMAGE_BYTES = check.MAX_BYTES;
export const DEFAULT_PORT = 4890;
export const MAX_CARD_BYTES = 4096, KEM_PUBLIC_BYTES = 1568;
const HEX64 = /^[0-9a-f]{64}$/;
const EXT = { "image/png": "png", "image/jpeg": "jpg", "image/webp": "webp" };
const TYPE_OF_EXT = { png: "image/png", jpg: "image/jpeg", webp: "image/webp" };
const LOOPBACK = /^(127\.\d+\.\d+\.\d+|::1|localhost)$/;

// ---- blocklist (shared with media-admin.mjs) --------------------------------

export function blocklistPath(dir) {
  return path.join(dir, "blocklist.json");
}
export function readBlocklist(dir) {
  try {
    const j = JSON.parse(fs.readFileSync(blocklistPath(dir), "utf8"));
    if (j && j.version === 1 && j.blocked && typeof j.blocked === "object") return j;
  } catch (e) {
    if (e.code !== "ENOENT") throw Error("blocklist.json is unreadable; refusing to serve until it is fixed");
  }
  return { version: 1, blocked: {} };
}
export function writeBlocklist(dir, list) {
  const file = blocklistPath(dir);
  const tmp = file + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(list, null, 2) + "\n");
  fs.renameSync(tmp, file);
}
export function storedFile(dir, sha) {
  for (const ext of Object.values(EXT)) {
    const f = path.join(dir, "objects", `${sha}.${ext}`);
    if (fs.existsSync(f)) return f;
  }
  return null;
}

// ---- receiving cards ---------------------------------------------------------

/** Canonical stored form and check of a card entry, or null. */
export function readCard(bytes) {
  try {
    const j = JSON.parse(Buffer.from(bytes).toString("utf8"));
    if (Object.keys(j).sort().join() !== "chainId,kemPublic,owner") return null;
    for (const k of ["chainId", "owner"]) if (typeof j[k] !== "string" || !HEX64.test(j[k]) || !isCanonicalDigest(j[k])) return null;
    const kem = Buffer.from(String(j.kemPublic), "base64");
    if (kem.length !== KEM_PUBLIC_BYTES || kem.toString("base64") !== j.kemPublic) return null;
    return { check: addressCheck(j.chainId, 0, j.owner, new Uint8Array(kem)), text: JSON.stringify({ chainId: j.chainId, owner: j.owner, kemPublic: j.kemPublic }) };
  } catch {
    return null;
  }
}

// ---- server -----------------------------------------------------------------

export function createMediaServer({
  dir,
  maxTotalBytes = 2 * 1024 ** 3,
  putPerMinute = 20,
  getPerMinute = 600,
  cardPutPerMinute = 120, // every visitor shares the tunnel's address; the proxy limits each client
  maxCards = 200000,
  allowOrigins = null, // null: loopback origins only; array of exact origins otherwise
  loopbackOnly = true,
} = {}) {
  if (!dir) throw Error("dir is required");
  fs.mkdirSync(path.join(dir, "objects"), { recursive: true });
  const cardsDir = path.join(dir, "cards");
  fs.mkdirSync(cardsDir, { recursive: true });
  let cards = fs.readdirSync(cardsDir).filter((f) => f.endsWith(".json")).length;
  let total = 0;
  for (const name of fs.readdirSync(path.join(dir, "objects"))) total += fs.statSync(path.join(dir, "objects", name)).size;

  // Fixed one-minute windows per address, kept in memory only (never written, never logged).
  const windows = new Map();
  const limited = (ip, kind, max) => {
    const now = Date.now();
    const key = kind + "|" + ip;
    let w = windows.get(key);
    if (!w || now - w.start >= 60000) {
      w = { start: now, n: 0 };
      windows.set(key, w);
      if (windows.size > 10000) for (const [k, v] of windows) if (now - v.start >= 60000) windows.delete(k);
    }
    return ++w.n > max;
  };

  const originOk = (origin) => {
    if (!origin) return false;
    if (Array.isArray(allowOrigins)) return allowOrigins.includes(origin);
    try {
      const u = new URL(origin);
      return u.protocol === "http:" && LOOPBACK.test(u.hostname.replace(/^\[|\]$/g, ""));
    } catch {
      return false;
    }
  };

  const server = http.createServer((req, res) => {
    const base = {
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      "Content-Security-Policy": "default-src 'none'; sandbox",
      "Cross-Origin-Resource-Policy": "cross-origin",
    };
    const send = (status, type, body, extra = {}) => {
      const buf = Buffer.isBuffer(body) ? body : Buffer.from(body);
      res.writeHead(status, { ...base, ...extra, "Content-Type": type, "Content-Length": buf.length });
      res.end(req.method === "HEAD" ? undefined : buf);
    };
    const text = (status, message, extra) => send(status, "text/plain; charset=utf-8", message + "\n", { "Cache-Control": "no-store", ...extra });
    const json = (status, obj) => send(status, "application/json", JSON.stringify(obj), { "Cache-Control": "no-store", ...corsPut });

    const origin = req.headers.origin;
    const corsPut = origin && originOk(origin) ? { "Access-Control-Allow-Origin": origin, Vary: "Origin" } : {};
    if (loopbackOnly) {
      const host = String(req.headers.host || "").replace(/:\d+$/, "").replace(/^\[|\]$/g, "");
      if (!LOOPBACK.test(host)) return text(421, "Unexpected Host header");
    }
    const ip = req.socket.remoteAddress || "";
    let pathname;
    try {
      pathname = new URL(req.url, "http://media.invalid").pathname;
    } catch {
      return text(400, "Bad request");
    }

    if (req.method === "OPTIONS") {
      if ((pathname !== "/media" && pathname !== "/cards") || !Object.keys(corsPut).length) return text(403, "Origin not allowed");
      res.writeHead(204, {
        ...base,
        ...corsPut,
        "Access-Control-Allow-Methods": "PUT, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type",
        "Access-Control-Max-Age": "600",
      });
      return res.end();
    }

    const card = pathname === "/cards";
    if (req.method === "PUT" && (pathname === "/media" || card)) {
      const cap = card ? MAX_CARD_BYTES : MAX_IMAGE_BYTES;
      if (card ? limited(ip, "card", cardPutPerMinute) : limited(ip, "put", putPerMinute)) {
        req.resume();
        return text(429, "Too many uploads; try again in a minute", { "Retry-After": "60", ...corsPut });
      }
      if (Object.keys(corsPut).length === 0 && origin) {
        req.resume();
        return text(403, "Origin not allowed");
      }
      const declared = Number(req.headers["content-length"]);
      if (!Number.isInteger(declared)) {
        req.resume();
        return text(411, "Content-Length is required", corsPut);
      }
      if (declared > cap) {
        req.resume();
        return text(413, `${card ? "Cards" : "Images"} are limited to ${cap} bytes`, corsPut);
      }
      const chunks = [];
      let got = 0;
      let dead = false;
      req.on("data", (c) => {
        got += c.length;
        if (got > cap && !dead) {
          dead = true;
          text(413, `Uploads are limited to ${cap} bytes`, { Connection: "close", ...corsPut });
          req.destroy();
        } else if (!dead) chunks.push(c);
      });
      req.on("end", () => {
        if (dead) return;
        // The client's Content-Type is ignored: the bytes decide.
        const bytes = new Uint8Array(Buffer.concat(chunks));
        if (card) {
          const c = readCard(bytes);
          if (!c) return json(415, { error: "rejected", reason: "not a receiving card" });
          const file = path.join(cardsDir, c.check + ".json");
          if (!fs.existsSync(file)) {
            if (cards >= maxCards) return text(507, "The card directory is full", corsPut);
            const tmp = file + "." + crypto.randomBytes(6).toString("hex") + ".tmp";
            fs.writeFileSync(tmp, c.text);
            fs.renameSync(tmp, file);
            cards += 1;
          }
          return json(200, { check: c.check });
        }
        const verdict = check.check(bytes);
        if (!verdict.ok) return json(415, { error: "rejected", reason: verdict.reason });
        const sha = crypto.createHash("sha256").update(bytes).digest("hex");
        let list;
        try {
          list = readBlocklist(dir);
        } catch (e) {
          return text(503, e.message);
        }
        if (list.blocked[sha]) return text(451, "This image is blocked by the operator", corsPut);
        const file = path.join(dir, "objects", `${sha}.${EXT[verdict.mediaType]}`);
        if (!fs.existsSync(file)) {
          if (total + bytes.length > maxTotalBytes) return text(507, "The image store is full", corsPut);
          const tmp = file + "." + crypto.randomBytes(6).toString("hex") + ".tmp";
          fs.writeFileSync(tmp, bytes);
          fs.renameSync(tmp, file);
          total += bytes.length;
        }
        return json(200, { sha256: sha, mediaType: verdict.mediaType, bytes: bytes.length });
      });
      req.on("error", () => {});
      return;
    }

    if (req.method === "GET" || req.method === "HEAD") {
      const cm = /^\/cards\/([0-9a-f]{64})$/.exec(pathname);
      if (cm) {
        if (limited(ip, "get", getPerMinute)) return text(429, "Too many requests", { "Retry-After": "60", "Access-Control-Allow-Origin": "*" });
        const file = path.join(cardsDir, cm[1] + ".json");
        if (!fs.existsSync(file)) return text(404, "Not found", { "Access-Control-Allow-Origin": "*" });
        return send(200, "application/json", fs.readFileSync(file), { "Cache-Control": "no-store", "Access-Control-Allow-Origin": "*" });
      }
      const m = /^\/media\/([0-9a-f]{64})$/.exec(pathname);
      if (!m) return text(404, "Not found");
      if (limited(ip, "get", getPerMinute)) return text(429, "Too many requests", { "Retry-After": "60" });
      const sha = m[1];
      let list;
      try {
        list = readBlocklist(dir);
      } catch (e) {
        return text(503, e.message);
      }
      if (list.blocked[sha]) return text(451, "Unavailable for legal or policy reasons", { "Access-Control-Allow-Origin": "*" });
      const file = storedFile(dir, sha);
      if (!file) return text(404, "Not found", { "Access-Control-Allow-Origin": "*" });
      const body = fs.readFileSync(file);
      return send(200, TYPE_OF_EXT[path.extname(file).slice(1)], body, {
        "Cache-Control": "public, max-age=31536000, immutable",
        "Access-Control-Allow-Origin": "*",
        ETag: `"${sha}"`,
      });
    }

    if (pathname === "/media" || card || /^\/cards\/[0-9a-f]{64}$/.test(pathname) || /^\/media\/[0-9a-f]{64}$/.test(pathname)) {
      return text(405, "Method not allowed", { Allow: "GET, HEAD, PUT, OPTIONS" });
    }
    return text(404, "Not found");
  });
  server.requestTimeout = 15000;
  server.headersTimeout = 10000;
  return server;
}

// ---- CLI --------------------------------------------------------------------

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { values: o } = parseArgs({
    options: {
      dir: { type: "string" },
      port: { type: "string", default: String(DEFAULT_PORT) },
      host: { type: "string", default: "127.0.0.1" },
      public: { type: "boolean", default: false },
      "allow-origin": { type: "string", multiple: true },
      "max-total-mb": { type: "string", default: "2048" },
    },
  });
  if (!o.dir) throw Error("--dir <storage directory> is required");
  const loopback = LOOPBACK.test(o.host);
  if (!loopback && !o.public)
    throw Error("Refusing a non-loopback --host without --public. Put the server behind your own TLS front end and pass --public deliberately.");
  const server = createMediaServer({
    dir: path.resolve(o.dir),
    maxTotalBytes: Number(o["max-total-mb"]) * 1024 * 1024,
    allowOrigins: o["allow-origin"]?.length ? o["allow-origin"] : null,
    loopbackOnly: loopback,
  });
  server.listen(Number(o.port), o.host, () => {
    console.log(`Media host on http://${o.host}:${server.address().port}/media (no request logging)`);
  });
  for (const s of ["SIGINT", "SIGTERM"]) process.on(s, () => process.exit(0));
}
