// The v5 wallet core against the REAL v5 node (js/node-core.mjs -> js/v4-node.mjs with a v5
// genesis, the real market module) with REAL proofs: the staged v5 WebAssembly prover in the
// wallet and its verifier injected into the node. Temp directory, ephemeral loopback port,
// throwaway keys. Skips when the vendored module is missing.
//
// The node's verifier is the production adapter (js/v5-verifier.mjs, worker thread) on the
// vendored module, with a genesis pinning the module's real circuitId and parameterSetId.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createNode } from "../js/node-core.mjs";
import { loadVerifierV5 } from "../js/v5-verifier.mjs";
import { createGenesisV5 } from "../js/v5-genesis.mjs";
import { makeGenesisAllocationV5, treasuryRecipientV5 } from "../js/v5-native-allocation.mjs";
import { chainIdFromSeed, NATIVE_ASSET_ID } from "../js/v5-codec.mjs";
import { sealNote } from "../js/wallet-v5-node.mjs";
import { generatePhrase, platformRandom, receivingKeyFromPhrase, unlockWallet, memoryStorage, makeHttp, createProverAdapter } from "../js/wallet-core/index.mjs";

const MODULE = fileURLToPath(new URL("../../wallet-web/vendor/lathen-v5/js/lathen-v5.mjs", import.meta.url));
const XLH = 100_000_000n;
const avail = (w, a) => BigInt(w.balances().find((b) => b.asset === a)?.available ?? "0");

test("real v5 node + real wasm proofs: genesis notes, payment, launch, pool buy and sell, exchange", { skip: !fs.existsSync(MODULE) && "no vendored v5 module", timeout: 600000 }, async (t) => {
  const v5 = await import(new URL("../../wallet-web/vendor/lathen-v5/js/lathen-v5.mjs", import.meta.url).href);
  await v5.init();
  const info = v5.info();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "lathen-wallet-v5-real-")),
    stateDir = path.join(dir, "chain");
  const phrases = { alice: generatePhrase(platformRandom), bob: generatePhrase(platformRandom) };
  const chainId = chainIdFromSeed(platformRandom(32));
  const { allocation } = makeGenesisAllocationV5({ chainId, recipients: [treasuryRecipientV5(await receivingKeyFromPhrase(phrases.alice), 4)], sealNote });
  createGenesisV5({ directory: stateDir, chainId, circuitId: info.circuitId, parameterSetId: info.parameterSetId, genesisTime: Date.now() - 60_000, native: { allocation }, marketEnabled: true });
  const genesis = JSON.parse(fs.readFileSync(path.join(stateDir, "genesis.json"), "utf8"));
  let verified = 0;
  const production = await loadVerifierV5(genesis, { modulePath: MODULE });
  t.after(() => production.close());
  const verifier = async (command, input, options) => {
    const r = await production(command, input, options);
    if (r?.verified === true) verified++;
    return r;
  };
  const node = await createNode({ stateDir, role: "proposer", port: 0, verifier, log: () => {}, limits: { lingerMs: 200 } });
  await node.listen();
  t.after(async () => {
    await node.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  const times = [];
  const prover = createProverAdapter(v5);
  const open = async (name) =>
    (await unlockWallet({ phrase: phrases[name], genesis, storage: memoryStorage(), http: makeHttp(), prover, nodeUrl: node.url(), name, sleep: (ms) => new Promise((r) => setTimeout(r, Math.min(ms, 300))) })).wallet;
  const alice = await open("alice"), bob = await open("bob");
  await alice.sync();
  assert.equal(avail(alice, NATIVE_ASSET_ID), 1_000_000_000n * XLH, "the whole genesis supply, recognised by trial decryption");
  const op = async (w, label, fn) => {
    const r = await fn();
    assert.equal(r.state, "included", `${label}: ${r.reason}`);
    const last = w.view().operations.filter((o) => o.proofMs != null).at(-1);
    times.push({ label, proofMs: last.proofMs, real: last.provedReal });
    return r;
  };
  await op(alice, "pay", () => alice.pay({ to: bob.receivingCard().text, asset: NATIVE_ASSET_ID, amount: 50n * XLH }));
  await bob.sync();
  assert.equal(avail(bob, NATIVE_ASSET_ID), 50n * XLH);
  const L = await op(alice, "launch", () => alice.launch({ name: "Real Token", ticker: "REAL", curveSupply: "1000000000000000", virtualQuote: String(30n * XLH), description: "Launched with a real proof" }));
  await bob.sync();
  const q = await bob.quote({ poolId: L.poolId, side: "buy", amountIn: String(XLH), slippageBps: 100 });
  await op(bob, "pool-buy", () => bob.poolTrade({ poolId: L.poolId, side: "buy", amountIn: String(XLH), slippageBps: 100 }));
  assert.equal(avail(bob, L.tokenDigest), BigInt(q.amountOut), "ledger-created output credited from the slot-2 hint and the tape");
  await op(bob, "pool-sell", () => bob.poolTrade({ poolId: L.poolId, side: "sell", amountIn: String(BigInt(q.amountOut) / 2n), slippageBps: 100 }));
  const offer = await alice.createOffer({ kind: "public", giveAsset: NATIVE_ASSET_ID, giveAmount: String(5n * XLH), takeAsset: L.tokenDigest, takeAmount: "1000" });
  await bob.sync();
  const accepted = await bob.acceptOffer(offer.message);
  times.push({ label: "exchange (responder half)", proofMs: bob.view().operations.filter((o) => o.proofMs != null).at(-1).proofMs, real: true });
  await op(alice, "exchange (initiator half)", () => alice.completeExchange(accepted.message));
  await bob.sync();
  assert.equal(avail(alice, L.tokenDigest), 1000n);
  assert.ok(verified >= 6, "every transaction went through the wasm verifier");
  assert.ok(times.every((x) => x.real === true));
  console.log("REAL PROOF TIMES (Node, ms) " + JSON.stringify(times));
});
