// The wallet's own full node, in its own process. It opens no connection itself: pages of blocks
// are asked from the main process. Every block's certificate and every proof in it is verified
// before the block is stored. HTTP on 127.0.0.1 only, for the wallet in this app.
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const port = process.parentPort;
const waiting = new Map();
let seq = 0, node = null, timer = null, sourceHeight = 0;
const say = (state, extra = {}) => port.postMessage({ type: "status", state, ...extra });

function fetchBlocks(url) {
  const u = new URL(url);
  if (u.pathname !== "/blocks") return Promise.reject(Error("Not a block request"));
  const id = ++seq;
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => (waiting.delete(id), reject(Error("timeout"))), 60000);
    waiting.set(id, (m) => {
      clearTimeout(t);
      if (!m.status) return reject(Error("The source could not be reached"));
      sourceHeight = Number(m.height) || sourceHeight;
      resolve(new Response(m.body, { status: m.status, headers: { "x-lathen-height": String(m.height ?? 0) } }));
    });
    port.postMessage({ type: "fetch", id, from: u.searchParams.get("from"), limit: u.searchParams.get("limit") });
  });
}
async function start(m) {
  const at = (file) => pathToFileURL(path.join(m.core, file)).href;
  const [{ createNode }, { loadVerifierV5 }] = await Promise.all([import(at("node-core.mjs")), import(at("v5-verifier.mjs"))]);
  const genesis = JSON.parse(m.genesis), dir = path.join(m.stateDir, String(genesis.chainId).slice(0, 16));
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, "genesis.json"), m.genesis);
  const verifier = await loadVerifierV5(genesis, { modulePath: m.module });
  node = await createNode({ stateDir: dir, role: "follower", port: 0, peerUrl: "http://source.invalid", fetchImpl: fetchBlocks, verifier, log: () => {}, limits: { syncIntervalMs: 2000, peerTimeoutMs: 60000 } });
  const { port: p } = await node.listen();
  const report = () => {
    const behind = sourceHeight > node.ledger.height, error = node.gossipError ? String(node.gossipError() ?? "").slice(0, 160) : "";
    say(sourceHeight && !behind ? "ready" : "syncing", { port: p, height: node.ledger.height, source: sourceHeight, error: /conflict/i.test(error) ? error : "" });
  };
  timer = setInterval(report, 1000);
  report();
}
async function stop() {
  clearInterval(timer);
  try {
    await node?.close();
  } finally {
    process.exit(0);
  }
}
port.on("message", ({ data: m }) => {
  if (m.type === "fetched") {
    const fn = waiting.get(m.id);
    waiting.delete(m.id);
    fn?.(m);
  } else if (m.type === "catch-up") node?.catchUp?.();
  else if (m.type === "start") start(m).catch((e) => (say("error", { error: String(e?.message ?? e).slice(0, 200) }), setTimeout(() => process.exit(1), 200)));
  else if (m.type === "stop") stop();
});
