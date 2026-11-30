// Short addresses and several addresses per phrase: encoding, typing errors, the card directory,
// and a directory that lies.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { address, note, deriveKeys, mergeRecords, market, WalletCore, phraseSeed, generatePhrase, keysFromPhrase, platformRandom } from "../js/wallet-core/index.mjs";
import { chainIdFromSeed } from "../js/v5-codec.mjs";
import { createMediaServer } from "../media/media-server.mjs";

const chainId = chainIdFromSeed(platformRandom(32)), genesisHash = "ab".repeat(32);
const cardOf = (k) => note.makeCard({ chainId, genesisHash, name: "", owner: k.owner, kemPublic: k.kemPublic });
const P = generatePhrase(platformRandom);

test("a contract address fixes its pool: a node cannot answer with another token", async () => {
  const token = "11".repeat(32), other = "22".repeat(32), poolId = market.poolIdOf(chainId, token), P0 = (t, id) => ({ poolId: id, tokenAsset: t, ticker: "MOON", name: "Moon" });
  const answer = (routes) => ({ chainId, nodeUrl: "http://n", http: { get: async (url) => (Object.hasOwn(routes, url.slice(8)) ? { ok: true, status: 200, data: routes[url.slice(8)] } : { ok: false, status: 404 }) }, get: WalletCore.prototype.get });
  const find = (w, id) => WalletCore.prototype.findPool.call(w, id), list = (w) => WalletCore.prototype.pools.call(w);
  assert.equal((await find(answer({ ["/pools/" + poolId]: { pool: P0(token, poolId) } }), token)).tokenAsset, token);
  assert.equal((await find(answer({ ["/pools/" + poolId]: { pool: P0(token, poolId) } }), poolId)).tokenAsset, token, "a pool id works too");
  assert.equal(await find(answer({}), token), null);
  await assert.rejects(find(answer({ ["/pools/" + poolId]: { pool: P0(other, poolId) } }), token), /different token/);
  await assert.rejects(find(answer({ ["/pools/" + poolId]: { pool: P0(other, market.poolIdOf(chainId, other)) } }), token), /different token/);
  await assert.rejects(find(answer({}), "MOON"), /64 characters/);
  await assert.rejects(WalletCore.prototype.pool.call(answer({ ["/pools/" + poolId]: { pool: { ...P0(other, poolId), quoteAsset: "33".repeat(32), feeBps: "1", protocolFeeShareBps: "0", graduationQuote: "0", curveSupply: "9", tokenReserve: "9", quoteReserve: "9", virtualQuote: "9", decimals: 8 } } }), poolId), /different token/);
  // every page of the list is read; an entry under the wrong token is dropped
  const good = P0(other, market.poolIdOf(chainId, other));
  assert.deepEqual((await list(answer({ "/pools": { more: true, pools: [P0(token, poolId), P0(token, "44".repeat(32))] }, "/pools?after=2": { more: false, pools: [good] } }))).map((p) => p.tokenAsset), [token, other]);
});

test("two open pages of one wallet merge their records instead of overwriting each other", () => {
  const op = (id, state, createdAt = 1) => ({ id, state, createdAt });
  const base = { operations: [op("a", "submitted")], locks: [{ nullifier: "n", op: "a" }], contacts: { bob: 1, eve: 1 }, accounts: [{ index: 0, name: "Main" }] };
  const ours = { operations: [op("a", "submitted"), op("b", "included", 3)], locks: [{ nullifier: "n", op: "a" }], contacts: { bob: 1 }, accounts: [{ index: 0, name: "Main" }, { index: 1, name: "Savings" }] };
  const theirs = { operations: [op("a", "included"), op("c", "proving", 2)], locks: [{ nullifier: "m", op: "c" }], contacts: { bob: 2, eve: 1, zoe: 1 }, accounts: [{ index: 0, name: "Renamed" }] };
  const m = mergeRecords(base, ours, theirs);
  assert.deepEqual(m.operations.map((o) => [o.id, o.state]), [["a", "included"], ["c", "proving"], ["b", "included"]]);
  assert.deepEqual(m.locks, [{ nullifier: "m", op: "c" }]);
  assert.deepEqual(m.contacts, { bob: 2, zoe: 1 }, "our removal, their change and their addition all hold");
  assert.deepEqual(m.accounts, [{ index: 0, name: "Renamed" }, { index: 1, name: "Savings" }]);
  assert.equal(mergeRecords(base, { operations: [op("a", "abandoned")] }, { operations: [op("a", "included")] }).operations[0].state, "included");
});

test("address: 62 characters, round trip, every single-character error is refused, case rules", async () => {
  const card = cardOf(await keysFromPhrase(P)), a = address.encodeAddress(card.check);
  assert.match(a, /^xlh1[02-9ac-hj-np-z]{58}$/);
  assert.equal(address.decodeAddress(a), card.check);
  assert.equal(address.decodeAddress("  " + a.toUpperCase() + "\n"), card.check);
  for (let i = 4; i < a.length; i++) assert.throws(() => address.decodeAddress(a.slice(0, i) + (a[i] === "q" ? "p" : "q") + a.slice(i + 1)), /typing error/);
  for (const bad of [a.slice(0, -1), a + "q", a.slice(0, 10) + a.slice(10).toUpperCase(), "xlh1", "", "xlh1" + "q".repeat(58)]) assert.throws(() => address.decodeAddress(bad));
  for (let i = 0; i < 64; i++) {
    const check = Buffer.from(platformRandom(32)).toString("hex");
    assert.equal(address.decodeAddress(address.encodeAddress(check)), check);
  }
});

test("request links carry an address and an exact amount, and nothing malformed", async () => {
  const a = address.encodeAddress(cardOf(await keysFromPhrase(P)).check), asset = "cd".repeat(32);
  assert.deepEqual(address.parseAddressText(a), { address: a });
  assert.deepEqual(address.parseAddressText(address.encodeRequestUri({ address: a, amount: "12.5" })), { address: a, amount: "12.5" });
  assert.deepEqual(address.parseAddressText(address.encodeRequestUri({ address: a, units: "7", asset })), { address: a, units: "7", asset });
  assert.equal(address.parseAddressText("lathen-card-v5.abc"), null);
  for (const q of ["amount=-1", "amount=1e9", "amount=1.123456789", "units=5", "units=0&asset=" + asset, "units=5&asset=zz"]) assert.throws(() => address.parseAddressText(`xlh:${a}?${q}`), /malformed/, q);
});

test("one phrase, several addresses: address 0 is unchanged, all differ, all are deterministic", async () => {
  const seed = await phraseSeed(P), zero = await keysFromPhrase(P);
  const k = [0, 1, 2, 9].map((i) => deriveKeys(seed, i));
  assert.deepEqual([k[0].ask, k[0].nk, k[0].owner, k[0].walletId], [zero.ask, zero.nk, zero.owner, zero.walletId]);
  for (const f of ["ask", "nk", "owner", "walletId"]) assert.equal(new Set(k.map((x) => x[f])).size, 4, f);
  assert.equal(new Set(k.map((x) => Buffer.from(x.storageKey).toString("hex"))).size, 4);
  assert.equal(deriveKeys(seed, 2).owner, k[2].owner);
  for (const bad of [-1, 1.5, 65536, "1"]) assert.throws(() => deriveKeys(seed, bad));
});

test("card directory: stores by check, serves it back, refuses everything that is not a card", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "lathen-cards-"));
  const server = createMediaServer({ dir, allowOrigins: ["https://wallet.example"] });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const put = (body, origin = "https://wallet.example") => fetch(base + "/cards", { method: "PUT", headers: { "Content-Type": "application/json", Origin: origin }, body: typeof body === "string" ? body : JSON.stringify(body) });
  try {
    const card = cardOf(await keysFromPhrase(P)), entry = address.directoryEntry(card);
    assert.equal((await fetch(`${base}/cards/${card.check}`)).status, 404);
    for (let i = 0; i < 2; i++) assert.deepEqual(await (await put(entry)).json(), { check: card.check });
    const res = await fetch(`${base}/cards/${card.check}`);
    assert.equal(res.headers.get("access-control-allow-origin"), "*");
    assert.deepEqual(address.cardFromEntry(await res.json(), address.decodeAddress(address.encodeAddress(card.check)), { chainId, genesisHash }), card);
    assert.equal((await fetch(base + "/cards", { method: "OPTIONS", headers: { Origin: "https://wallet.example" } })).status, 204);
    assert.equal((await put(entry, "https://evil.example")).status, 403);
    for (const bad of ["{}", "not json", { ...entry, extra: 1 }, { ...entry, owner: "ff".repeat(32) }, { ...entry, kemPublic: entry.kemPublic.slice(4) }, { ...entry, chainId: "../../x" }]) assert.equal((await put(bad)).status, 415, JSON.stringify(bad).slice(0, 60));
    assert.equal((await put("x".repeat(5000))).status, 413);
    for (const p of ["/cards/..%2fblocklist.json", "/cards/zz", "/cards/"]) assert.equal((await fetch(base + p)).status, 404);
    assert.equal(fs.readdirSync(path.join(dir, "cards")).length, 1);
  } finally {
    server.closeAllConnections();
    await new Promise((r) => server.close(r));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("a directory that answers with another card, or one changed key, is refused", async () => {
  const seed = await phraseSeed(P), mine = cardOf(deriveKeys(seed, 0)), other = cardOf(deriveKeys(seed, 1));
  const ctx = { chainId, genesisHash };
  assert.equal(address.cardFromEntry(address.directoryEntry(mine), mine.check, ctx).owner, mine.owner);
  for (const e of [address.directoryEntry(other), { ...address.directoryEntry(mine), kemPublic: other.kemPublic }, { ...address.directoryEntry(mine), owner: other.owner }, {}, null]) assert.throws(() => address.cardFromEntry(e, mine.check, ctx), /does not belong/);
});
