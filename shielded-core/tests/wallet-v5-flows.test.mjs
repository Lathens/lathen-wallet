// v5 wallet core against the in-process fake v5 node (TEST DOUBLE) with the TEST-ONLY stub
// prover: every operation with two and three wallets, sync verification, restart in the
// middle of an operation, backup and restore from the phrase.
import test from "node:test";
import assert from "node:assert/strict";
import { NATIVE_ASSET_ID, KIND } from "../js/v5-codec.mjs";
import { memoryStorage, unlockWallet, makeHttp, platformRandom, vault, keysFromPhrase } from "../js/wallet-core/index.mjs";
import { makeWorld, XLH, avail, stubProver } from "./helpers/wallet-v5-harness.mjs";
import { makeGenesis, FakeNodeV5 } from "./helpers/v5-fake-node.mjs";
import { makeReceivingKey } from "../js/wallet-core/note.mjs";

const N = NATIVE_ASSET_ID;
const LAUNCH = { name: "Moon Token", ticker: "MOON", curveSupply: "1000000000000000", virtualQuote: String(30n * XLH), description: "A token for the tests" };

test("two wallets: genesis note recognised, pay to a receiving card, change, payment request", async () => {
  const { wallets: { alice, bob } } = await makeWorld();
  assert.equal(avail(alice, N), 1000n * XLH);
  assert.equal(alice.notes[0].source, "genesis");
  const r = await alice.pay({ to: bob.receivingCard().text, asset: N, amount: 12n * XLH });
  assert.equal(r.state, "included");
  await bob.sync();
  assert.equal(avail(bob, N), 12n * XLH);
  assert.equal(avail(alice, N), 988n * XLH);
  const req = bob.createPaymentRequest(N, String(3n * XLH));
  await alice.pay({ request: req.text });
  await bob.sync();
  assert.equal(avail(bob, N), 15n * XLH);
  assert.equal(bob.view().requests[0].status, "paid");
  const op = alice.view().operations.at(-1);
  assert.deepEqual(op.timeline.map((t) => t.phase), ["preparing", "proving", "submitting", "submitted", "included"]);
  assert.equal(op.provedReal, false, "the stub is reported as not a real proof");
});

test("three wallets: issuance, private and public exchange, launch with metadata, pool buy and sell, payment chain", async () => {
  const world = await makeWorld({ names: ["alice", "bob", "carol"], funded: { alice: 1000n * XLH, bob: 50n * XLH } });
  const { alice, bob, carol } = world.wallets;
  const gold = await bob.issue("GOLD", 5000n);
  assert.equal(gold.state, "included");
  assert.equal(avail(bob, gold.asset), 5000n);
  // private exchange: alice gives 20 XLH for 100 GOLD
  const offer = await alice.createOffer({ kind: "private", giveAsset: N, giveAmount: String(20n * XLH), takeAsset: gold.asset, takeAmount: "100" });
  await bob.sync();
  const seen = bob.inspectOffer(offer.message);
  assert.deepEqual([seen.give.amount, seen.take.amount], ["100", String(20n * XLH)]);
  await assert.rejects(bob.acceptOffer(offer.message, { give: { asset: gold.asset, amount: "99" }, take: seen.take }), /differs/);
  const acc = await bob.acceptOffer(offer.message, { give: seen.give, take: seen.take });
  const done = await alice.completeExchange(acc.message);
  assert.equal(done.state, "included");
  await bob.sync();
  assert.equal(avail(alice, gold.asset), 100n);
  assert.equal(avail(bob, N), 70n * XLH);
  assert.equal(bob.view().operations.find((o) => o.action === "exchange-accept").state, "included");
  assert.equal(world.node.blocks.at(-1).effects.transactions[0].kind, KIND.EXCHANGE_PRIVATE);
  // public exchange the other way, carol not involved
  const offer2 = await bob.createOffer({ kind: "public", giveAsset: gold.asset, giveAmount: "10", takeAsset: N, takeAmount: String(XLH) });
  await alice.sync();
  const acc2 = await alice.acceptOffer(offer2.message);
  await bob.completeExchange(acc2.message);
  await alice.sync();
  assert.equal(avail(alice, gold.asset), 110n);
  // launch, then carol (funded by a payment) buys and sells
  const L = await alice.launch(LAUNCH);
  assert.equal(L.state, "included");
  assert.ok(world.node.pools.has(L.poolId));
  assert.equal(world.node.pools.get(L.poolId).params.description, LAUNCH.description);
  await alice.pay({ to: carol.receivingCard().text, asset: N, amount: 5n * XLH });
  await carol.sync();
  const q = await carol.quote({ poolId: L.poolId, side: "buy", amountIn: String(XLH), slippageBps: 100 });
  const buy = await carol.poolTrade({ poolId: L.poolId, side: "buy", amountIn: String(XLH), slippageBps: 100 });
  assert.equal(buy.state, "included");
  assert.equal(avail(carol, L.tokenDigest), BigInt(q.amountOut), "ledger-created note credited through the slot-2 envelope");
  assert.equal(carol.notes.find((n) => n.asset === L.tokenDigest).source, "pool");
  assert.equal(carol.view().trades[0].state, "settled");
  const held = avail(carol, L.tokenDigest);
  const sell = await carol.poolTrade({ poolId: L.poolId, side: "sell", amountIn: String(held / 2n), slippageBps: 100 });
  assert.equal(sell.state, "included");
  assert.equal(avail(carol, L.tokenDigest), held - held / 2n);
  assert.ok(avail(carol, N) > 4n * XLH);
  // carol pays bob, bob pays alice
  await carol.pay({ to: bob.receivingCard().text, asset: N, amount: XLH });
  await bob.sync();
  await bob.pay({ to: alice.receivingCard().text, asset: N, amount: XLH });
  await alice.sync();
  for (const w of [alice, bob, carol]) assert.equal(w.view().operations.filter((o) => ["preparing", "proving", "submitting", "submitted"].includes(o.state)).length, 0);
});

test("pool trade refused on slippage: failed with category, inputs released", async () => {
  const world = await makeWorld({ names: ["alice", "carol"], funded: { alice: 100n * XLH, carol: 10n * XLH } });
  const { alice, carol } = world.wallets;
  const L = await alice.launch(LAUNCH);
  await carol.sync();
  const q = await carol.quote({ poolId: L.poolId, side: "buy", amountIn: String(XLH) });
  await assert.rejects(carol.poolTrade({ poolId: L.poolId, side: "buy", amountIn: String(XLH), minOut: String(BigInt(q.amountOut) + 1n) }), (e) => e.failure?.category === "slippage");
  assert.equal(avail(carol, N), 10n * XLH);
  assert.equal(carol.view().trades.length, 0);
});

test("sync verification: bad certificate, missing quorum, history conflict, forged effects", async () => {
  const world = await makeWorld({ names: ["alice", "bob"], validators: 3 });
  const { alice, bob } = world.wallets;
  await alice.pay({ to: bob.receivingCard().text, asset: N, amount: XLH });
  const node = world.node,
    b = node.blocks[0],
    saved = structuredClone(b);
  b.header.certificate.signatures[0] = saved.header.certificate.signatures[1];
  await assert.rejects(bob.sync(), /validator signature does not verify/);
  b.header = structuredClone(saved.header);
  b.header.certificate.signers = [0];
  b.header.certificate.signatures = [saved.header.certificate.signatures[0]];
  await assert.rejects(bob.sync(), /validator signature does not verify/);
  b.header = structuredClone(saved.header);
  b.effects.transactions[0].leaves[0] = b.effects.transactions[0].leaves[1];
  await assert.rejects(bob.sync(), /note root does not match/);
  b.effects = structuredClone(saved.effects);
  b.header.time += 1;
  await assert.rejects(bob.sync(), /validator signature does not verify/);
  b.header = saved.header;
  await bob.sync();
  assert.equal(avail(bob, N), XLH);
  node.blocks[0].header = { ...saved.header, commitment: "ab".repeat(32) };
  node.tick();
  await assert.rejects(bob.sync(), /history conflict/);
  assert.equal(bob.s.height, 1, "nothing applied");
});

test("restart in the middle: an unsent proof is abandoned and released; a lost answer settles from the chain", async () => {
  const world = await makeWorld();
  const { alice, bob } = world.wallets;
  // 1. proving never finishes (the tab closed): reopen from the same storage.
  const hanging = { info: () => ({ real: false }), prove: () => new Promise(() => {}), verify: async () => false };
  alice.prover = hanging;
  alice.pay({ to: bob.receivingCard().text, asset: N, amount: XLH }).catch(() => {});
  for (let i = 0; i < 50 && !alice.ops.operations.some((o) => o.state === "proving"); i++) await new Promise((r) => setTimeout(r, 10));
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(avail(alice, N), 0n, "reserved while proving");
  const reopened = await world.open("alice");
  assert.equal(reopened.view().operations.at(-1).state, "abandoned");
  assert.equal(avail(reopened, N), 1000n * XLH);
  // 2. the node includes it but the answer is lost: kept reserved, never resubmitted, settled by sync.
  world.node.dropNextAnswer = true;
  const before = world.node.submissions;
  const r = await reopened.pay({ to: bob.receivingCard().text, asset: N, amount: XLH });
  assert.equal(world.node.submissions, before + 1);
  assert.equal(r.state, "included", "found in a verified block after the lost answer");
  // 3. held by the node across a restart, included later.
  world.node.hold = true;
  const r2 = await reopened.pay({ to: bob.receivingCard().text, asset: N, amount: XLH }).catch((e) => e);
  assert.equal(r2.state, "submitted");
  const again = await world.open("alice");
  assert.equal(again.view().operations.at(-1).state, "submitted");
  world.node.hold = false;
  world.node.release();
  await again.sync();
  assert.equal(again.view().operations.at(-1).state, "included");
  await bob.sync();
  assert.equal(avail(bob, N), 2n * XLH);
  assert.equal(world.node.submissions, before + 2, "nothing was resubmitted");
});

test("an operation not included by its expiry fails and frees its inputs", async () => {
  const world = await makeWorld();
  const { alice, bob } = world.wallets;
  world.node.hold = true;
  const r = await alice.pay({ to: bob.receivingCard().text, asset: N, amount: XLH });
  assert.equal(r.state, "submitted");
  world.node.held = [];
  world.node.hold = false;
  world.node.tick(70);
  await alice.sync();
  assert.equal(alice.view().operations.at(-1).state, "failed");
  assert.equal(avail(alice, N), 1000n * XLH);
});

test("restore from the phrase alone (fresh storage) finds genesis, received and pool-created notes; backup restores records", async () => {
  const world = await makeWorld({ names: ["alice", "carol"], funded: { alice: 100n * XLH } });
  const { alice, carol } = world.wallets;
  const L = await alice.launch(LAUNCH);
  await alice.poolTrade({ poolId: L.poolId, side: "buy", amountIn: String(2n * XLH) });
  await alice.pay({ to: carol.receivingCard().text, asset: N, amount: XLH });
  const before = alice.balances();
  const restored = await world.open("alice", { storage: memoryStorage() });
  assert.deepEqual(restored.balances().map((b) => b.asset), [N]);
  await restored.sync();
  assert.deepEqual(restored.balances().map(({ asset, available }) => ({ asset, available })), before.map(({ asset, available }) => ({ asset, available })));
  assert.equal(restored.balances().find((b) => b.asset === L.tokenDigest).ticker, "MOON", "label recovered from the pool");
  // Encrypted backup: phrase + records; restoring gives the same wallet id and the labels.
  const text = await vault.exportBackup({ phrase: world.phrases.alice, walletId: alice.walletId, records: alice.backupRecords(), password: "backup pass 123", random: platformRandom, iterations: 100_000 });
  const back = await vault.importBackup(text, "backup pass 123");
  const s = await unlockWallet({ phrase: back.phrase, genesis: world.genesis, storage: memoryStorage(), http: makeHttp(world.node.fetch), prover: stubProver(), nodeUrl: "http://fake-node", records: back.records, sleep: async () => {} });
  assert.equal(s.walletId, alice.walletId);
  await s.wallet.sync();
  assert.equal(s.wallet.view().launches[0].ticker, "MOON");
  assert.equal(avail(s.wallet, N), avail(alice, N));
});

test("state at rest is encrypted: storage holds no key, phrase word or note opening in the clear", async () => {
  const world = await makeWorld();
  const { alice, bob } = world.wallets;
  await alice.pay({ to: bob.receivingCard().text, asset: N, amount: XLH });
  const dump = JSON.stringify(world.storages.alice.dump()),
    k = await keysFromPhrase(world.phrases.alice);
  for (const secret of [k.ask, k.nk, Buffer.from(k.kemSecret).toString("base64").slice(0, 40), alice.notes[0].salt, world.phrases.alice.split(" ").slice(0, 3).join(" ")])
    assert.ok(!dump.includes(secret), "secret found in storage");
});

test("genesis allocation: receiving key exported from a phrase funds the wallet restored from it", async () => {
  const { generatePhrase, receivingKeyFromPhrase } = await import("../js/wallet-core/index.mjs");
  const phrase = generatePhrase(platformRandom),
    to = await receivingKeyFromPhrase(phrase);
  assert.deepEqual(Object.keys(to).sort(), ["fingerprint", "kemPublic", "owner", "type"]);
  const { genesis, secretKeys } = makeGenesis({ allocations: [{ to, amount: "12345678901" }], seed: "alloc" }),
    node = new FakeNodeV5({ genesis, secretKeys });
  const s = await unlockWallet({ phrase, genesis, storage: memoryStorage(), http: makeHttp(node.fetch), prover: stubProver(), nodeUrl: "http://n" });
  assert.equal(s.wallet.balances()[0].display, "123.45678901");
  const k = await keysFromPhrase(phrase);
  assert.deepEqual(to, makeReceivingKey(k.owner, k.kemPublic));
});
