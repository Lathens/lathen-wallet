#!/usr/bin/env node
// Static server for the web wallet with the response headers it relies on. It is the reference
// for the production web server's configuration (docs/wallet/v5-web-wallet.md section 9) and
// is used by the browser tests. Serves only files under wallet-web/, GET/HEAD only.
//
//   node wallet-web/tools/serve.mjs [--port 6410] [--host 127.0.0.1]
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const WEB = path.resolve(fileURLToPath(new URL("..", import.meta.url)));
export const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".mjs": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".json": "application/json", ".svg": "image/svg+xml", ".wasm": "application/wasm", ".txt": "text/plain; charset=utf-8" };
const originOf = (u) => {
  try {
    return u ? new URL(u).origin : null;
  } catch {
    return null;
  }
};

/** Every header of one response, from the operator configuration. */
export function headersFor(file, config) {
  const connect = ["'self'", ...[config.nodeUrl, config.indexerUrl, config.mediaUrl].map(originOf).filter(Boolean), ...(config.allowLoopbackNode ? ["http://127.0.0.1:*", "http://localhost:*"] : [])];
  const page = path.basename(file),
    embed = page === "embed.html",
    ancestors = embed ? (config.siteOrigins ?? []).join(" ") || "'none'" : "'none'";
  const csp = [
    "default-src 'none'",
    "script-src 'self' 'wasm-unsafe-eval'",
    "worker-src 'self'",
    `connect-src ${[...new Set(connect)].join(" ")}`,
    `img-src 'self' blob: ${originOf(config.mediaUrl) ?? ""}`.trim(),
    "style-src 'self'",
    "font-src 'none'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
    "manifest-src 'self'",
    `frame-ancestors ${ancestors}`,
  ].join("; ");
  return {
    "Content-Security-Policy": csp,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), bluetooth=(), interest-cohort=()",
    ...(embed ? {} : { "X-Frame-Options": "DENY" }),
    // The app page is isolated from other windows; the wallet window must keep its opener (the
    // site that opened it) to talk to it, so it is not.
    ...(page === "index.html" ? { "Cross-Origin-Opener-Policy": "same-origin" } : {}),
    "Cache-Control": /\.(html|json)$/.test(file) ? "no-cache" : "public, max-age=300",
  };
}

export function createWalletServer({ config: override = {}, genesis = null, root = WEB } = {}) {
  const base = JSON.parse(fs.readFileSync(path.join(root, "config", "operator.json"), "utf8")),
    config = { ...base, ...override };
  return http.createServer((req, res) => {
    if (req.method !== "GET" && req.method !== "HEAD") {
      res.writeHead(405, { Allow: "GET, HEAD" });
      return res.end();
    }
    let rel = decodeURIComponent(new URL(req.url, "http://x").pathname);
    if (rel.endsWith("/")) rel += "index.html";
    rel = rel.replace(/^\/+/, "");
    const file = path.resolve(root, rel);
    if (!file.startsWith(root + path.sep) || rel.split("/").some((p) => p.startsWith(".") || p === "tools")) {
      res.writeHead(404);
      return res.end();
    }
    let body;
    if (rel === "config/operator.json") body = Buffer.from(JSON.stringify(config));
    else if (rel === config.genesis && genesis) body = Buffer.from(JSON.stringify(genesis));
    else if (fs.existsSync(file) && fs.statSync(file).isFile()) body = fs.readFileSync(file);
    else {
      res.writeHead(404, { "Content-Type": "text/plain" });
      return res.end("Not found");
    }
    res.writeHead(200, { "Content-Type": TYPES[path.extname(file)] ?? "application/octet-stream", ...headersFor(file, config) });
    res.end(req.method === "HEAD" ? undefined : body);
  });
}

const entry = process.argv[1] && path.resolve(process.argv[1]).toLowerCase() === fileURLToPath(import.meta.url).toLowerCase();
if (entry) {
  const arg = (n, d) => (process.argv.includes(n) ? process.argv[process.argv.indexOf(n) + 1] : d);
  const port = Number(arg("--port", 6410)), host = arg("--host", "127.0.0.1");
  createWalletServer().listen(port, host, () => console.log(`Web wallet on http://${host}:${port}/`));
}
