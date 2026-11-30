// v5 wallet core: unit tests (phrase, keys, canonical digests, envelope compatibility, vault,
// note acceptance, witness checks, selection, slippage math, amounts, tree).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash, hkdfSync } from "node:crypto";
import * as core from "../js/wallet-core/index.mjs";
import { WORDS, BIP39_ENGLISH_SHA256 } from "../js/wallet-core/bip39-english.mjs";
import { deriveDigest, LABELS, KDF_SALT } from "../js/wallet-core/keys.mjs";
import { sealNote as coreSeal, openNote as coreOpen, ENVELOPE_BYTES } from "../js/wallet-core/envelope.mjs";
import { sealNote as researchSeal, openNote as researchOpen } from "../../privacy-research/src/note-envelope.mjs";
import { createVault, openVault, sealState, openState, exportBackup, importBackup, WRONG } from "../js/wallet-core/vault.mjs";
import { minOutFor, computeTrade, readPool, quotePool } from "../js/wallet-core/market.mjs";
import { minOutFor as v4MinOutFor } from "../js/v4-market.mjs";
import { parseUnits, formatUnits } from "../js/wallet-core/amount.mjs";
import { checkWitness } from "../js/wallet-core/relation.mjs";
import { encodeNotePlaintext, encodeDummyPlaintext, freshSalt, commitmentOf } from "../js/wallet-core/note.mjs";
import { sealEnvelope } from "../js/wallet-core/envelope.mjs";
import { FIELD_P, isCanonicalDigest, NATIVE_ASSET_ID, encodeWitness, decodeWitness, merkleRoot, randomDigest, KIND } from "../js/v5-codec.mjs";
import { makeWorld, XLH, avail } from "./helpers/wallet-v5-harness.mjs";

const { phraseToEntropy, entropyToPhrase, phraseSeed, keysFromPhrase, generatePhrase, platformRandom } = core;
const vectors = JSON.parse(readFileSync(new URL("./helpers/bip39-vectors-24.json", import.meta.url), "utf8")).vectors;
const hex = (b) => Buffer.from(b).toString("hex");
const ABANDON = "abandon ".repeat(23) + "art";

test("BIP-39 English list: official file hash, 2048 words, module identical to the file", () => {
  const text = readFileSync(new URL("../js/wallet-core/bip39-english.txt", import.meta.url), "utf8").replace(/\r\n/g, "\n");
  assert.equal(createHash("sha256").update(text).digest("hex"), BIP39_ENGLISH_SHA256);
  assert.equal(BIP39_ENGLISH_SHA256, "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda");
  assert.deepEqual(text.trim().split("\n"), [...WORDS]);
  assert.equal(WORDS.length, 2048);
});

test("phrase: every published 24-word BIP-39 vector (entropy <-> words, seed with passphrase TREZOR)", async () => {
  assert.equal(vectors.length, 8);
  for (const v of vectors) {
    assert.equal(entropyToPhrase(Buffer.from(v.entropy, "hex")), v.phrase);
    assert.equal(hex(phraseToEntropy(v.phrase)), v.entropy);
    assert.equal(hex(await phraseSeed(v.phrase, "TREZOR")), v.seedTrezor);
  }
});

test("phrase: checksum, unknown words by position, word count, normalisation", () => {
  const words = ABANDON.split(" ");
  assert.throws(() => phraseToEntropy(words.slice(0, 23).join(" ")), /has 24 words; this has 23/);
  const typo = [...words];
  typo[4] = "abandn";
  assert.throws(() => phraseToEntropy(typo.join(" ")), (e) => e.code === "word" && e.positions[0] === 4);
  const swapped = [...words];
  [swapped[22], swapped[23]] = [swapped[23], swapped[22]];
  assert.throws(() => phraseToEntropy(swapped.join(" ")), (e) => e.code === "checksum");
  assert.equal(hex(phraseToEntropy("  " + ABANDON.toUpperCase().replace(/ /g, "\n ") + " ")), "00".repeat(32));
  for (let i = 0; i < 50; i++) assert.equal(core.isValidPhrase(generatePhrase(platformRandom)), true);
});

test("keys: deterministic vectors (the same 24 words give the same keys in every wallet)", async () => {
  const k = await keysFromPhrase(ABANDON);
  assert.deepEqual(
    { ask: k.ask, nk: k.nk, owner: k.owner, kem: hex(createHash("sha256").update(k.kemPublic).digest()), storageKey: hex(k.storageKey), walletId: k.walletId },
    {
      ask: "8607082e6dc1f25ae56207516a44ec04bdc33a31214c5e729ba5b230480ddf4e",
      nk: "196e960f48b6bd62d8d5102777a21e352b4dde6e575649364d3a477bb12e3f21",
      owner: "4e0deb3236402d3aa04fae6af8bea06422ab260015f6cc50802ffa01e98b2639",
      kem: "9a18f5e8f51bda21ef9bad693d12248acf0b7ad4c957cd390065fb0f052161ab",
      storageKey: "787afd0d0e1d3828e592895e958c4248b426f40ce653099ae69bd0c7b9a6b728",
      walletId: "22c2a79b1a22e926d335",
    },
  );
  const again = await keysFromPhrase(ABANDON.replace(/ /g, "  "));
  assert.equal(again.ask, k.ask);
  assert.equal(hex(again.kemSecret), hex(k.kemSecret));
  const other = await keysFromPhrase("zoo ".repeat(23) + "vote");
  assert.notEqual(other.owner, k.owner);
  assert.notEqual(k.ask, k.nk);
});

test("keys: canonical digests by rejection sampling, matching an independent re-implementation", async () => {
  // Independent reference: node:crypto HKDF, 31-bit masking, accept < p, first 8 accepted.
  const ref = (seed, label) => {
    for (let c = 0; ; c++) {
      const okm = Buffer.from(hkdfSync("sha512", seed, Buffer.from(KDF_SALT), Buffer.from(`${label}/${c}`), 128)),
        limbs = [];
      for (let i = 0; i < 32 && limbs.length < 8; i++) {
        const x = okm.readUInt32LE(4 * i) & 0x7fffffff;
        if (x < FIELD_P) limbs.push(x);
      }
      if (limbs.length === 8) return Buffer.concat(limbs.map((x) => { const b = Buffer.alloc(4); b.writeUInt32LE(x); return b; })).toString("hex");
    }
  };
  const seed = await phraseSeed(ABANDON);
  assert.equal(deriveDigest(seed, LABELS.ask), ref(seed, LABELS.ask));
  let rejectedSomewhere = false;
  for (let i = 0; i < 300; i++) {
    const label = `test/${i}`,
      d = deriveDigest(seed, label);
    assert.equal(d, ref(seed, label));
    assert.ok(isCanonicalDigest(d));
    const okm = Buffer.from(hkdfSync("sha512", seed, Buffer.from(KDF_SALT), Buffer.from(`${label}/0`), 128));
    for (let j = 0; j < 8; j++) if ((okm.readUInt32LE(4 * j) & 0x7fffffff) >= FIELD_P) rejectedSomewhere = true;
  }
  assert.ok(rejectedSomewhere, "the sample includes labels where a word was rejected (not reduced)");
});

test("envelope: byte-compatible with privacy-research/src/note-envelope.mjs in both directions", async () => {
  const k = await keysFromPhrase(ABANDON),
    chain = randomDigest(),
    msg = new Uint8Array([1, 2, 3, 4, 5]);
  const a = coreSeal(msg, k.kemPublic, chain, platformRandom);
  assert.equal(a.length, ENVELOPE_BYTES);
  assert.deepEqual([...researchOpen(a, k.kemSecret, chain)], [...msg]);
  const b = researchSeal(msg, k.kemPublic, chain);
  assert.deepEqual([...coreOpen(new Uint8Array(b), k.kemSecret, chain)], [...msg]);
  const other = await keysFromPhrase("zoo ".repeat(23) + "vote");
  assert.equal(coreOpen(a, other.kemSecret, chain), null);
  assert.equal(coreOpen(a, k.kemSecret, randomDigest()), null);
  const flipped = Uint8Array.from(a);
  flipped[3000] ^= 1;
  assert.equal(coreOpen(flipped, k.kemSecret, chain), null);
});

test("vault: round trip, wrong password, tampered id, lowered iteration count, backup", async () => {
  const phrase = generatePhrase(platformRandom),
    v = await createVault({ phrase, password: "correct horse battery", walletId: "w1", random: platformRandom, iterations: 100_000 });
  assert.equal(v.kdf.iterations, 100_000);
  assert.ok(!JSON.stringify(v).includes(phrase.split(" ")[0] + " "), "no plaintext words");
  assert.equal(await openVault(v, "correct horse battery"), phrase);
  await assert.rejects(openVault(v, "wrong password!!"), { message: WRONG });
  await assert.rejects(openVault({ ...v, walletId: "w2" }, "correct horse battery"), { message: WRONG });
  await assert.rejects(openVault({ ...v, kdf: { ...v.kdf, iterations: 1000 } }, "correct horse battery"), { message: WRONG });
  await assert.rejects(createVault({ phrase, password: "short", walletId: "w1", random: platformRandom }), /at least 10/);
  const key = platformRandom(32),
    s = await sealState(key, "w1", { a: 1 }, platformRandom);
  assert.deepEqual(await openState(key, "w1", s), { a: 1 });
  await assert.rejects(openState(key, "w2", s), /does not belong/);
  const text = await exportBackup({ phrase, walletId: "w1", records: { labels: { x: 1 } }, password: "backup password", random: platformRandom, iterations: 100_000 });
  assert.match(text, /^lathen-backup-v5\./);
  const back = await importBackup(text, "backup password");
  assert.deepEqual(back, { phrase, walletId: "w1", records: { labels: { x: 1 } } });
  await assert.rejects(importBackup(text, "not the password"), { message: WRONG });
});

test("note acceptance: credited only when owner and recomputed leaf match; everything else counted", async () => {
  const world = await makeWorld({ names: ["alice", "bob"], funded: { alice: 10n * XLH } });
  const { alice, bob } = world.wallets,
    chain = alice.chainId,
    good = { asset: NATIVE_ASSET_ID, amount: "5", owner: bob.owner, salt: freshSalt(platformRandom) },
    seal = (pt) => sealEnvelope(pt, bob.keys.kemPublic, chain, platformRandom),
    leafOf = (n) => commitmentOf(chain, n);
  const tx = (leaf, env, n = 2) => ({ leaves: Array.from({ length: n }, (_, i) => (i === 0 ? leaf : randomDigest())), envelopes: Array.from({ length: n }, (_, i) => (i === 0 ? env : seal(encodeDummyPlaintext()))), output: null });
  assert.ok(bob.recognise(tx(leafOf(good), seal(encodeNotePlaintext(good))), 0)?.note, "valid note");
  assert.equal(bob.recognise(tx(randomDigest(), seal(encodeNotePlaintext(good))), 0), null, "signed leaf differs");
  const alices = { ...good, owner: alice.owner };
  assert.equal(bob.recognise(tx(leafOf(alices), seal(encodeNotePlaintext(alices))), 0), null, "another owner");
  assert.equal(bob.recognise(tx(randomDigest(), seal(new Uint8Array([9, 9, 9]))), 0), null, "garbage plaintext");
  assert.equal(bob.recognise(tx(randomDigest(), sealEnvelope(encodeNotePlaintext(good), alice.keys.kemPublic, chain, platformRandom)), 0), null, "not addressed to bob");
  assert.deepEqual(bob.rejected, { commitment: 1, owner: 1, format: 1 });
});

test("witness checks: tampering is caught with the FORMAT.md reason before any proof", async () => {
  const world = await makeWorld({ names: ["alice", "bob"], funded: { alice: 10n * XLH } });
  const { alice, bob } = world.wallets,
    note = alice.spendable(NATIVE_ASSET_ID)[0];
  const built = alice.build({ kind: KIND.SPEND, inputs: [note], outputs: [{ asset: NATIVE_ASSET_ID, amount: 3n, owner: bob.owner, kemPublic: bob.keys.kemPublic }, { asset: NATIVE_ASSET_ID, amount: BigInt(note.amount) - 3n, owner: alice.owner, kemPublic: alice.keys.kemPublic }], expires: 10 });
  const bytes = encodeWitness(built.witness);
  assert.equal(checkWitness(bytes).statement.kind, KIND.SPEND);
  assert.deepEqual(decodeWitness(bytes).inputs[0].note, built.witness.inputs[0].note);
  const mutate = (f) => {
    const w = structuredClone(built.witness);
    f(w);
    return () => checkWitness(encodeWitness(w, { canonical: false }));
  };
  assert.throws(mutate((w) => (w.inputs[0].path[3] = randomDigest())), /membership/);
  assert.throws(mutate((w) => (w.inputs[0].nk = randomDigest())), /ownership/);
  assert.throws(mutate((w) => (w.outputs[0].amount = String(BigInt(w.outputs[0].amount) + 1n))), /output binding/);
  assert.throws(mutate((w) => (w.public.root = randomDigest())), /membership/);
  assert.throws(mutate((w) => (w.public.envelopes[0] = "00".repeat(32))), /output binding/);
  assert.equal(merkleRoot(note.leaf, note.position, alice.tree.path(note.position)), alice.tree.rootHex());
});

test("selection and reservation: smallest covering note, two-note cover, reserved notes excluded", async () => {
  const world = await makeWorld({ names: ["alice", "bob"], funded: { alice: 100n * XLH } });
  const { alice } = world.wallets;
  await alice.split({ asset: NATIVE_ASSET_ID, amount: 10n * XLH });
  await alice.split({ asset: NATIVE_ASSET_ID, amount: 30n * XLH });
  const amounts = () => alice.spendable(NATIVE_ASSET_ID).map((n) => BigInt(n.amount)).sort((a, b) => (a < b ? -1 : 1));
  assert.deepEqual(amounts(), [10n * XLH, 30n * XLH, 60n * XLH]);
  assert.deepEqual(alice.select(NATIVE_ASSET_ID, 20n * XLH).map((n) => BigInt(n.amount)), [30n * XLH]);
  assert.deepEqual(alice.select(NATIVE_ASSET_ID, 80n * XLH).map((n) => BigInt(n.amount)).sort(), [30n * XLH, 60n * XLH].sort());
  assert.equal(alice.select(NATIVE_ASSET_ID, 95n * XLH), null, "three notes needed: no two cover it");
  const offer = await alice.createOffer({ giveAsset: NATIVE_ASSET_ID, giveAmount: String(50n * XLH), takeAsset: randomDigest(), takeAmount: "1" });
  assert.deepEqual(amounts(), [10n * XLH, 30n * XLH], "the offer reserves the 60 note");
  assert.equal(avail(alice, NATIVE_ASSET_ID), 40n * XLH);
  await alice.cancelExchange(offer.id);
  assert.equal(avail(alice, NATIVE_ASSET_ID), 100n * XLH);
});

test("slippage math: min_out rounds up, equals the v4 market helper, quote follows the curve", () => {
  for (const [q, bps, want] of [[1000n, 50, 995n], [1n, 50, 1n], [199n, 100, 198n], [10_000n, 0, 10_000n], [3n, 9999, 1n]]) assert.equal(minOutFor(q, bps), want);
  for (let i = 0; i < 200; i++) {
    const q = BigInt(1 + Math.floor(Math.random() * 1e12)), bps = Math.floor(Math.random() * 2000);
    assert.equal(minOutFor(q, bps).toString(), v4MinOutFor(q.toString(), bps));
  }
  const pool = readPool({ poolId: "11".repeat(32), tokenAsset: "22".repeat(32), params: { quoteAsset: NATIVE_ASSET_ID, feeBps: 100, protocolFeeShareBps: 0, graduationQuote: "0", curveSupply: "1000000", name: "T", ticker: "TT", decimals: 0 }, tokenReserve: "1000000", quoteReserve: "0", virtualQuote: "1000", sequence: "0" });
  const c = computeTrade(pool, "buy", 100n);
  assert.equal(c.fee, 1n);
  assert.equal(c.amountOut, (1000000n * 99n) / (1000n + 99n));
  const q = quotePool(pool, "buy", 100n, 50);
  assert.equal(q.minOut, minOutFor(c.amountOut, 50).toString());
  assert.equal(q.outputAsset, pool.tokenDigest);
});

test("amounts: 8-decimal XLH parse and format as BigInt", () => {
  assert.equal(parseUnits("12.5"), 1_250_000_000n);
  assert.equal(parseUnits("0.00000001"), 1n);
  assert.equal(formatUnits(1_250_000_000n), "12.5");
  assert.equal(formatUnits(100_000_000n), "1");
  assert.equal(formatUnits(1n), "0.00000001");
  assert.throws(() => parseUnits("1.000000001"), /At most 8/);
  assert.throws(() => parseUnits("-1"));
  assert.throws(() => parseUnits("1e5"));
  assert.throws(() => parseUnits("92233720368.54775808"), /too large/);
});
