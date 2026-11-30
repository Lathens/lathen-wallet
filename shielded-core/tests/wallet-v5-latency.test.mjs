// Guards the payment wait path: a payment must not sit behind a fixed sleep, a repeated no-op sync, or a
// wait for a block the person does not need to watch. (Cause of the ~6 s in-wallet payment: settle() polled
// with a fixed 1 s sleep after every full sync, and the web
// wallet's own pay call waited for inclusion instead of returning when the node accepted the transaction.)
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { NATIVE_ASSET_ID } from "../js/v5-codec.mjs";
import { makeWorld, XLH } from "./helpers/wallet-v5-harness.mjs";
import { pollDelay, POLL_FIRST_MS } from "../js/wallet-core/wallet.mjs";

const N = NATIVE_ASSET_ID;
const recordSleeps = (w) => {
  const sleeps = [];
  w.sleep = async (ms) => void sleeps.push(ms);
  return sleeps;
};

test("poll delays start small and grow to the cap: there is no fixed sleep", () => {
  assert.equal(POLL_FIRST_MS, 100);
  assert.deepEqual([0, 1, 2, 3, 4, 5, 30].map((i) => pollDelay(i, 1000)), [100, 200, 400, 800, 1000, 1000, 1000]);
  assert.equal(pollDelay(0, 50), 50);
});

test("a payment the node includes at once never sleeps", async () => {
  const { wallets: { alice, bob } } = await makeWorld();
  const sleeps = recordSleeps(alice);
  const r = await alice.pay({ to: bob.receivingCard().text, asset: N, amount: XLH });
  assert.equal(r.state, "included");
  assert.deepEqual(sleeps, [], "no sleep on the hot path");
});

test("settle waits 100 ms, then 200 ms for a block that is two polls away", async () => {
  const { wallets: { alice } } = await makeWorld();
  const sleeps = recordSleeps(alice);
  const op = { id: "x", state: "submitted" };
  let syncs = 0;
  alice.sync = async () => {
    if (++syncs === 3) op.state = "included";
  };
  const r = await alice.settle(op);
  assert.equal(r.state, "included");
  assert.equal(syncs, 3);
  assert.deepEqual(sleeps, [100, 200]);
});

test("pay with wait:false returns at submission; watch follows it without holding the queue", async () => {
  const { wallets: { alice, bob } } = await makeWorld();
  const sleeps = recordSleeps(alice);
  const r = await alice.pay({ to: bob.receivingCard().text, asset: N, amount: XLH, wait: false });
  assert.equal(r.state, "submitted");
  assert.deepEqual(sleeps, []);
  const watching = alice.watch(r.id);
  // the queue is free between polls: another queued call runs while watch is still going
  assert.equal(await alice.exclusive(async () => "ran"), "ran");
  assert.equal(await watching, "included");
  assert.equal(alice.view().operations.find((o) => o.id === r.id).state, "included");
  assert.equal(await alice.watch("nope"), null);
});

test("the web wallet's pay and pool calls return at submission and keep no timers of their own", () => {
  const worker = readFileSync(new URL("../../wallet-web/src/key-worker.js", import.meta.url), "utf8");
  assert.match(worker, /pay: \(w, a\) => submitAndWatch\(w, \(\) => w\.pay\(\{ \.\.\.a, wait: false \}\)\)/);
  assert.match(worker, /poolTrade: \(w, a\) => submitAndWatch\(w, \(\) => w\.poolTrade\(\{ \.\.\.a, wait: false \}\)\)/);
  assert.ok(!/setTimeout\([^)]*\d{3,}/.test(worker.replace(/lockTimer[^\n]*\n/g, "")), "no fixed waits in the worker besides the auto-lock");
  const core = readFileSync(new URL("../js/wallet-core/wallet.mjs", import.meta.url), "utf8");
  assert.ok(!/this\.sleep\(intervalMs\)/.test(core), "settle never sleeps a fixed interval");
});

test("amounts keep every significant decimal (up to 8) and never round value away", async () => {
  const { formatUnits, parseUnits, groupThousands } = await import("../js/wallet-core/amount.mjs");
  const show = (units) => groupThousands(formatUnits(BigInt(units), 8));
  assert.equal(show(100000000000n), "1,000");
  assert.equal(show(100000000001n), "1,000.00000001");
  assert.equal(show(1n), "0.00000001");
  assert.equal(show(123456789012345678n), "1,234,567,890.12345678");
  assert.equal(show(1250000000n), "12.5");
  for (const u of [1n, 99999999n, 100000001n, 100000000001n, 9007199254740993n]) assert.equal(parseUnits(formatUnits(u, 8), 8), u, `round trip ${u}`);
  assert.equal(groupThousands(formatUnits(1234567n, 6)), "1.234567");
});
