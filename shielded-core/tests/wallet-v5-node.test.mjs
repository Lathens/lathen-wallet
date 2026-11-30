// The downloadable v5 wallet: file store, non-interactive creation for launch tooling, the same
// phrase giving the same wallet as the core in memory, the gateway and the v4 site-pairing
// protocol. Fake v5 node (TEST DOUBLE) and TEST-ONLY stub prover.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { main } from "../js/wallet-v5-cli.mjs";
import { openWalletV5, createStoreV5, FILES } from "../js/wallet-v5-node.mjs";
import { createWalletGatewayV5 } from "../js/wallet-v5-gateway.mjs";
import { NATIVE_ASSET_ID } from "../js/v5-codec.mjs";
import { makeWorld, XLH, avail, stubProver } from "./helpers/wallet-v5-harness.mjs";
import { makeGenesis, FakeNodeV5 } from "./helpers/v5-fake-node.mjs";
import { keysFromPhrase } from "../js/wallet-core/index.mjs";

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "xlh-v5-wallet-"));
const N = NATIVE_ASSET_ID;

test("CLI: create from a passphrase file, phrase to a file, receiving key; restore elsewhere gives the same wallet", async () => {
  const base = tmp(),
    pass = path.join(base, "pass.txt"),
    phraseFile = path.join(base, "phrase.txt"),
    out = [];
  fs.writeFileSync(pass, "a long passphrase for tests\n");
  const env = { LATHEN_WALLET_PASSPHRASE_FILE: pass };
  await main(["create", "--dir", path.join(base, "a"), "--name", "treasury", "--phrase-out", phraseFile], { env, log: (l) => out.push(l) });
  assert.ok(!out.join("\n").includes(fs.readFileSync(phraseFile, "utf8").trim().split(" ")[0] + " "), "the phrase is not logged");
  const vaultText = fs.readFileSync(path.join(base, "a", FILES.vault), "utf8");
  assert.equal(JSON.parse(vaultText).kdf.iterations, 600_000);
  out.length = 0;
  await main(["receiving-key", "--dir", path.join(base, "a")], { env, log: (l) => out.push(l) });
  const key = JSON.parse(out[0]),
    words = fs.readFileSync(phraseFile, "utf8").trim(),
    k = await keysFromPhrase(words);
  assert.equal(key.owner, k.owner);
  await main(["restore", "--dir", path.join(base, "b")], { env: { ...env, LATHEN_WALLET_PHRASE_FILE: phraseFile }, log: () => {} });
  const metaA = JSON.parse(fs.readFileSync(path.join(base, "a", FILES.meta), "utf8")),
    metaB = JSON.parse(fs.readFileSync(path.join(base, "b", FILES.meta), "utf8"));
  assert.equal(metaA.walletId, metaB.walletId);
  await assert.rejects(main(["create", "--dir", path.join(base, "a")], { env, log: () => {} }), /not empty/);
  fs.writeFileSync(pass, "wrong passphrase here\n");
  await assert.rejects(main(["receiving-key", "--dir", path.join(base, "a")], { env, log: () => {} }), /Wrong password/);
  fs.rmSync(base, { recursive: true, force: true });
});

test("file store and memory store from the same phrase hold identical notes; state survives a restart", async () => {
  const world = await makeWorld();
  const { alice, bob } = world.wallets;
  await alice.pay({ to: bob.receivingCard().text, asset: N, amount: 7n * XLH });
  const dir = path.join(tmp(), "w");
  await createStoreV5({ directory: dir, passphrase: "file store passphrase", phrase: world.phrases.alice, iterations: 100_000 });
  const opened = await openWalletV5({ directory: dir, passphrase: "file store passphrase", genesis: world.genesis, nodeUrl: "http://fake", prover: stubProver(), fetchImpl: world.node.fetch });
  await opened.wallet.sync();
  const strip = (w) => w.notes.map(({ leaf, amount, asset, spentHeight, nullifier }) => ({ leaf, amount, asset, spentHeight, nullifier }));
  assert.deepEqual(strip(opened.wallet), strip(alice));
  assert.ok(!fs.readFileSync(path.join(dir, FILES.state), "utf8").includes(alice.notes[0].salt));
  await opened.wallet.pay({ to: bob.receivingCard().text, asset: N, amount: XLH });
  const again = await openWalletV5({ directory: dir, passphrase: "file store passphrase", genesis: world.genesis, nodeUrl: "http://fake", prover: stubProver(), fetchImpl: world.node.fetch });
  assert.equal(again.wallet.s.height, opened.wallet.s.height);
  assert.equal(avail(again.wallet, N), 992n * XLH);
});

async function call(base, route, { method = "GET", body, headers = {} } = {}) {
  const r = await fetch(base + route, { method, headers: { ...(body ? { "Content-Type": "application/json" } : {}), ...headers }, body: body ? JSON.stringify(body) : undefined });
  return { status: r.status, data: await r.json().catch(() => null) };
}

test("gateway: token, health, state; a paired site proposes a pool order that runs only after the wallet's own review", async () => {
  const world = await makeWorld({ names: ["alice", "carol"], funded: { alice: 100n * XLH, carol: 20n * XLH } });
  const { alice, carol } = world.wallets;
  const L = await alice.launch({ name: "Moon Token", ticker: "MOON", curveSupply: "1000000000000000", virtualQuote: String(30n * XLH) });
  await carol.sync();
  const site = "https://lathens.fun",
    gw = createWalletGatewayV5({ wallet: carol, connect: { allowedOrigins: [site] } });
  await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${gw.server.address().port}`,
    T = { "X-Wallet-Token": gw.token };
  try {
    assert.equal((await call(base, "/health")).data.statementVersion, 5);
    assert.equal((await call(base, "/state")).status, 401);
    const state = await call(base, "/state", { headers: T });
    assert.equal(state.data.balances[0].available, String(20n * XLH));
    assert.ok(!JSON.stringify(state.data).includes(carol.keys.ask));
    // pairing as v4
    assert.equal((await call(base, "/connect/hello", { headers: { Origin: "https://evil.example" } })).status, 403);
    const pair = await call(base, "/connect/pair", { method: "POST", body: { permissions: ["view_balances", "propose_transactions"] }, headers: { Origin: site } });
    const admin = await call(base, "/sites", { headers: T });
    assert.equal(admin.data.pending[0].code, pair.data.code);
    await call(base, "/sites/approve", { method: "POST", body: { id: admin.data.pending[0].id, permissions: ["view_balances", "propose_transactions"] }, headers: T });
    const st = await call(base, "/connect/pair/status", { method: "POST", body: { requestId: pair.data.requestId }, headers: { Origin: site } });
    assert.equal(st.data.status, "approved");
    const S = { Origin: site, "X-Site-Token": st.data.token };
    assert.equal((await call(base, "/connect/balances", { headers: S })).data.balances[0].decimals, 8);
    const prop = await call(base, "/connect/propose", { method: "POST", body: { action: "pool-buy", params: { poolId: L.poolId, amountIn: String(XLH), slippageBps: 100 } }, headers: S });
    const id = prop.data.proposalId;
    assert.equal((await call(base, "/sites/proposals/approve", { method: "POST", body: { id }, headers: T })).status, 409, "no approval before the wallet's own review");
    const review = await call(base, "/sites/proposals/review", { method: "POST", body: { id }, headers: T });
    assert.equal(review.data.review.quote.amountIn, String(XLH));
    assert.ok(Number(review.data.review.quote.minOut) > 0);
    await call(base, "/sites/proposals/approve", { method: "POST", body: { id }, headers: T });
    for (let i = 0; i < 100; i++) {
      const p = await call(base, "/connect/proposals", { headers: S });
      if (["included", "complete", "failed"].includes(p.data.proposals[0].status)) break;
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.equal((await call(base, "/connect/proposals", { headers: S })).data.proposals[0].status, "included");
    assert.ok(avail(carol, L.tokenDigest) > 0n);
  } finally {
    gw.server.close();
  }
});

test("loadProver initialises a wrapper that exports init() (the staged v5 module refuses prove/info before it)", async () => {
  const { loadProver } = await import("../js/wallet-v5-node.mjs");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "xlh-prover-"));
  try {
    const file = path.join(dir, "wrapper.mjs");
    fs.writeFileSync(file, `let ready = false;
const need = () => { if (!ready) throw new Error("call init() first"); };
export async function init() { ready = true; }
export const info = () => (need(), { name: "test-wrapper", circuitId: "00" });
export const prove = () => (need(), new Uint8Array(0));
export const verify = () => (need(), false);
`);
    const prover = await loadProver(file);
    assert.equal(prover.info().name, "test-wrapper");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
