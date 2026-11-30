// Environment of the web wallet browser tests: the real v5 node with the wasm verifier, the
// wallet server, three host sites. Ports 64xx, loopback.
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { createWalletServer } from "../../../wallet-web/tools/serve.mjs";
import { createMediaServer } from "../../media/media-server.mjs";
import { createNode } from "../../js/node-core.mjs";
import { loadVerifierV5 } from "../../js/v5-verifier.mjs";
import { createGenesisV5 } from "../../js/v5-genesis.mjs";
import { makeGenesisAllocationV5, treasuryRecipientV5 } from "../../js/v5-native-allocation.mjs";
import { sealNote } from "../../js/wallet-v5-node.mjs";
import { createProverAdapter, memoryStorage, makeHttp, generatePhrase, platformRandom, receivingKeyFromPhrase, unlockWallet } from "../../js/wallet-core/index.mjs";
import { sha256 } from "../../js/wallet-core/crypto.mjs";
import { NATIVE_ASSET_ID, hexToBytes, base64ToBytes, chainIdFromSeed } from "../../js/v5-codec.mjs";
export const W = "http://localhost:6410", A = "http://localhost:6411", B = "http://127.0.0.1:6412", C = "http://localhost:6413";
export const PASSWORD = "browser test password";
export const XLH = 100_000_000n;
export const MODULE_URL = new URL("../../../wallet-web/vendor/lathen-v5/js/lathen-v5.mjs", import.meta.url);
const here = fileURLToPath(new URL("./", import.meta.url));
const term = fileURLToPath(new URL("../../terminal/src/", import.meta.url));
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export function hostServer() {
  const files = {
    "/": [fs.readFileSync(here + "wallet-host/index.html"), "text/html"],
    "/host.js": [fs.readFileSync(here + "wallet-host/host.js"), "text/javascript"],
    "/config.js": [Buffer.from(`window.SITE_CONFIG = { walletOrigin: "${W}" };`), "text/javascript"],
    "/wallet-connect.js": [fs.readFileSync(term + "wallet-connect.js"), "text/javascript"],
    "/wallet-panel.js": [fs.readFileSync(term + "wallet-panel.js"), "text/javascript"],
    "/wallet-panel.css": [fs.readFileSync(term + "wallet-panel.css"), "text/css"],
  };
  return (req, res) => {
    if (req.url === "/favicon.ico") return res.writeHead(204).end();
    const f = files[new URL(req.url, "http://x").pathname];
    if (!f) return res.writeHead(404).end();
    res.writeHead(200, { "Content-Type": f[1], "Cache-Control": "no-store" });
    res.end(f[0]);
  };
}
export async function listenBoth(mk, port, { v6 = true } = {}) {
  const servers = [];
  const s4 = mk();
  await new Promise((r) => s4.listen(port, "127.0.0.1", r));
  servers.push(s4);
  if (v6)
    try {
      const s6 = mk();
      await new Promise((r, j) => (s6.once("error", j), s6.listen(port, "::1", r)));
      servers.push(s6);
    } catch {
      /* no IPv6 loopback */
    }
  return servers;
}
export const detRandomSource = `(sha256) => { let c = 0; return (n) => { const out = new Uint8Array(n); for (let o = 0; o < n; o += 32) { const h = sha256(new TextEncoder().encode("det/" + c++)); out.set(h.subarray(0, Math.min(32, n - o)), o); } return out; }; }`;
export const detRandom = eval(detRandomSource)(sha256);

/** A real v5 chain whose whole XLH supply belongs to phrase P; a Node wallet of P launches a pool. */
export async function realChain() {
  const v5 = await import(MODULE_URL.href);
  await v5.init();
  const info = v5.info(),
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "lathen-wallet-web-")),
    stateDir = path.join(dir, "chain"),
    P = generatePhrase(platformRandom),
    chainId = chainIdFromSeed(platformRandom(32));
  const { allocation } = makeGenesisAllocationV5({ chainId, recipients: [treasuryRecipientV5(await receivingKeyFromPhrase(P), 4)], sealNote });
  createGenesisV5({ directory: stateDir, chainId, circuitId: info.circuitId, parameterSetId: info.parameterSetId, genesisTime: Date.now() - 60_000, native: { allocation }, marketEnabled: true });
  const genesis = JSON.parse(fs.readFileSync(path.join(stateDir, "genesis.json"), "utf8"));
  // The production adapter (worker thread, pinned circuit id and parameter set) on the vendored module.
  const verifier = await loadVerifierV5(genesis, { modulePath: fileURLToPath(MODULE_URL) });
  const node = await createNode({ stateDir, role: "proposer", port: 6420, verifier, log: () => {}, limits: { lingerMs: 200 }, walletOrigins: [W] });
  await node.listen();
  const nodeSide = (await unlockWallet({ phrase: P, genesis, storage: memoryStorage(), http: makeHttp(), prover: createProverAdapter(v5), nodeUrl: node.url(), sleep: (ms) => sleep(Math.min(ms, 300)) })).wallet;
  await nodeSide.sync();
  const L = await nodeSide.launch({ name: "Moon Token", ticker: "MOON", curveSupply: "1000000000000000", virtualQuote: String(30n * XLH) });
  assert.equal(L.state, "included");
  return { v5, info, dir, genesis, node, P, nodeSide, L, close: async () => (await node.close(), await verifier.close(), fs.rmSync(dir, { recursive: true, force: true })) };
}
export async function startServers(chain) {
  const servers = [];
  const walletServer = () => createWalletServer({ config: { walletOrigin: W, siteOrigins: [A, B], nodeUrl: chain.node.url(), indexerUrl: null, mediaUrl: "http://127.0.0.1:6430", kdfIterations: 100000, allowLoopbackNode: true }, genesis: chain.genesis });
  servers.push(...(await listenBoth(() => createMediaServer({ dir: path.join(chain.dir, "media"), allowOrigins: [W] }), 6430, { v6: false })));
  servers.push(...(await listenBoth(walletServer, 6410)));
  for (const port of [6411, 6413]) servers.push(...(await listenBoth(() => http.createServer(hostServer()), port)));
  servers.push(...(await listenBoth(() => http.createServer(hostServer()), 6412, { v6: false })));
  return () => {
    for (const s of servers) {
      s.closeAllConnections?.();
      s.close();
    }
  };
}
export async function restore(browser, ctx, phrase) {
  const page = await browser.open(W + "/", ctx);
  await page.click("#restore");
  await page.type("#restore-phrase", phrase);
  await page.type("#password", PASSWORD);
  await page.type("#password2", PASSWORD);
  await page.click("#go");
  await page.waitFor(`!!document.querySelector('.bal[data-asset="${NATIVE_ASSET_ID}"]')`, { timeoutMs: 90000 });
  return page;
}
