// REAL-BROWSER tests of the web wallet in headless Chrome (tests/helpers/cdp.mjs) against the
// REAL v5 node (js/node-core.mjs, v5 genesis, real market module, --wallet-origin) with REAL
// proofs: the web wallet proves in its prover Web Worker with the vendored v5 WebAssembly module,
// and the node verifies with the same module. Ports 64xx, loopback only.
//
//   wallet origin    http://localhost:6410   (wallet-web/, headers of wallet-web/tools/serve.mjs)
//   same-site host   http://localhost:6411   (allow-listed; same site as the wallet)
//   cross-site host  http://127.0.0.1:6412   (allow-listed; a DIFFERENT site: partitioned storage)
//   foreign host     http://localhost:6413   (not allow-listed)
//   v5 node          http://127.0.0.1:6420
//
// The cross-site flow runs twice: in Chrome's default configuration (third-party cookies
// allowed: the Storage Access API hands the frame its unpartitioned IndexedDB), and with
// third-party cookies blocked (--test-third-party-cookie-phaseout: Storage Access is refused and
// the wallet window takes over).
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { Browser, findBrowser } from "./helpers/cdp.mjs";
import { keysFromPhrase, createProverAdapter, TEST_ONLY_STUB_PROVER, WalletCore, memoryStorage, makeHttp } from "../js/wallet-core/index.mjs";
import { sha256 } from "../js/wallet-core/crypto.mjs";
import { NATIVE_ASSET_ID, encodeWitness, bytesToHex, KIND } from "../js/v5-codec.mjs";
import { W, A, B, C, PASSWORD, XLH, MODULE_URL, sleep, realChain, startServers, restore, detRandom, detRandomSource } from "./helpers/wallet-web-env.mjs";

const browserPath = findBrowser();
const report = {};
const fmt = (u) => {
  const s = BigInt(u).toString().padStart(9, "0"), f = s.slice(-8).replace(/0+$/, "");
  return s.slice(0, -8).replace(/\B(?=(\d{3})+(?!\d))/g, ",") + (f ? "." + f : "");
};
// Every string reachable from a host page: its globals, their plain objects and arrays, the DOM, storage, cookies.
const SCAN = `(() => { const out = [], seen = new Set(); const plain = (v) => v && typeof v === "object" && (Array.isArray(v) || Object.getPrototypeOf(v) === Object.prototype || Object.getPrototypeOf(v) === null); const walk = (v, d) => { if (typeof v === "string") return void out.push(v); if (!plain(v) || seen.has(v) || d > 6) return; seen.add(v); for (const k of Object.keys(v)) walk(v[k], d + 1); }; for (const k of Object.keys(window)) { try { const v = window[k]; if (typeof v === "string") out.push(v); else if (plain(v)) walk(v, 0); else if (v && typeof v === "object") for (const kk of Object.keys(v)) { try { walk(v[kk], 1); } catch {} } } catch {} } out.push(document.documentElement.outerHTML, JSON.stringify({ ...localStorage }), JSON.stringify({ ...sessionStorage }), document.cookie); return out.join(String.fromCharCode(10)); })()`;

/** The cross-site host (127.0.0.1) reaches the wallet; returns the path that worked. */
async function crossSite(browser, ctx, chain, amountIn) {
  const host = await browser.open(B + "/", ctx);
  await host.click("[data-wallet-open]");
  const F = W + "/embed.html";
  await host.waitFor(`!!document.querySelector("#storage-access, #need-window, #unlock-password")`, { frame: F, timeoutMs: 30000 });
  let target = null, route;
  if (await host.inFrame(F, `!!document.querySelector("#unlock-password")`)) {
    route = "Storage Access API (granted without a prompt: access already allowed)";
    target = { page: host, frame: F };
  } else if (await host.inFrame(F, `!!document.querySelector("#storage-access")`)) {
    await host.click("#storage-access", { frame: F });
    await host.waitFor(`!!document.querySelector("#unlock-password, #need-window")`, { frame: F, timeoutMs: 20000 });
    if (await host.inFrame(F, `!!document.querySelector("#unlock-password")`)) {
      route = "Storage Access API (after a click in the frame)";
      target = { page: host, frame: F };
    }
  }
  if (!target) {
    route = "wallet window (pop-up)";
    await host.waitFor(`[...document.querySelectorAll(".wp-webbar button")].some((b) => b.textContent === "Open wallet window")`);
    await host.evaluate(`([...document.querySelectorAll(".wp-webbar button")].find((b) => b.textContent === "Open wallet window").id = "open-window", true)`);
    await host.click("#open-window", { opensWindow: true });
    target = { page: await browser.popupOf(host, W + "/popup.html"), frame: undefined };
  }
  const { page, frame } = target;
  await page.waitFor(`!!document.querySelector("#unlock-password")`, { frame, timeoutMs: 30000 });
  await page.type("#unlock-password", PASSWORD, { frame });
  await page.click("#unlock", { frame });
  await page.waitFor(`!!document.querySelector("#allow")`, { frame, timeoutMs: 30000 });
  await sleep(800);
  await page.click("#allow", { frame });
  assert.ok(await page.waitFor(`/MOON/.test(document.body.textContent)`, { frame, timeoutMs: 30000 }), "the same wallet: it holds what the same-site flow got");
  await host.waitFor(`window.__panel.isConnected()`);
  await host.evaluate(`window.__propose("pool-buy", { poolId: "${chain.L.poolId}", amountIn: "${amountIn}", slippageBps: 100 }, "Order")`);
  await page.waitFor(`!!document.querySelector("#approve-min")`, { frame, timeoutMs: 30000 });
  assert.equal(await page.text("#approve-pay", { frame }), `${fmt(amountIn)} XLH`);
  await page.click("#approve", { frame, holdMs: 1500, settleMs: 1200 }); // the approve button is enabled 0.7 s after it is shown
  await host.waitFor(`window.__msgs.some((m) => m.data?.event === "proposal" && m.data.data.status === "included")`, { timeoutMs: 90000 });
  assert.equal(await host.evaluate(`window.__msgs.every((m) => m.origin === ${JSON.stringify(W)})`), true);
  return route;
}
async function proofTimes(browser, ctx) {
  const page = await browser.open(W + "/", ctx);
  await page.type("#unlock-password", PASSWORD);
  await page.click("#unlock");
  await page.click("#nav-activity");
  await page.waitFor(`document.querySelectorAll(".op").length > 0`, { timeoutMs: 30000 });
  // Payments return when the node accepts them and are followed in the background, so an operation whose page was
  // closed first is marked included by the sync the wallet runs on unlock.
  await page.waitFor(`document.querySelectorAll('.op[data-state="included"]').length >= 3`, { timeoutMs: 20000 }).catch(() => {});
  return page.evaluate(`[...document.querySelectorAll(".op")].map((o) => ({ action: o.dataset.action, state: o.dataset.state, proof: (/proof (\\d+) ms/.exec(o.textContent) || [])[1] ?? null }))`);
}
// Expected browser log lines: the frame refused on the foreign site, and Chrome reporting a refused Storage Access request.
const serverErrors = (log) => log.errors.filter((l) => !l.includes("6413") && !/frame-ancestors/.test(l) && !/requestStorageAccess: Permission denied/.test(l));

test("web wallet in headless Chrome against the real v5 node with real in-browser proofs", { skip: (!browserPath && "no Chrome/Edge found") || (!fs.existsSync(MODULE_URL) && "no vendored v5 module"), timeout: 900000 }, async (t) => {
  const chain = await realChain();
  const stop = await startServers(chain);
  const { P } = chain, keys = await keysFromPhrase(P);
  const secrets = [keys.ask, keys.nk, Buffer.from(keys.kemSecret).toString("base64").slice(0, 48), Buffer.from(keys.kemSecret).toString("hex").slice(0, 64), P.split(" ").slice(0, 3).join(" "), PASSWORD];
  const browser = await Browser.launch();
  report.browser = (await browser.send("Browser.getVersion")).product;
  try {
    const ctxA = await browser.newContext(), ctxB = await browser.newContext();

    await t.test("browser and Node derive the same keys, notes and journal from the same phrase", async () => {
      const page = await browser.open(W + "/", ctxA);
      const inBrowser = await page.evaluate(`(async () => {
        const core = await import("/lib/js/wallet-core/index.mjs"), { sha256 } = await import("/lib/js/wallet-core/crypto.mjs"), codec = await import("/lib/js/v5-codec.mjs");
        const k = await core.keysFromPhrase(${JSON.stringify(P)});
        const genesis = await (await fetch("/config/genesis.json")).json();
        const w = await core.WalletCore.open({ genesis, keys: k, storage: core.memoryStorage(), random: (${detRandomSource})(sha256), http: core.makeHttp(), prover: core.createProverAdapter(core.TEST_ONLY_STUB_PROVER), nodeUrl: ${JSON.stringify(chain.node.url())} });
        await w.sync();
        const n = w.spendable(codec.NATIVE_ASSET_ID)[0];
        const b = w.build({ kind: 0, inputs: [n], outputs: [{ asset: codec.NATIVE_ASSET_ID, amount: 5n, owner: w.owner, kemPublic: k.kemPublic }, { asset: codec.NATIVE_ASSET_ID, amount: BigInt(n.amount) - 5n, owner: w.owner, kemPublic: k.kemPublic }], expires: 50 });
        const wit = codec.encodeWitness(b.witness);
        return { ask: k.ask, nk: k.nk, owner: k.owner, kem: codec.bytesToHex(sha256(k.kemPublic)), notes: w.notes.map((x) => [x.leaf, x.nullifier, x.amount]), witness: codec.bytesToHex(sha256(wit)), journal: codec.bytesToHex(wit.subarray(4, 672)) };
      })()`);
      const w = await WalletCore.open({ genesis: chain.genesis, keys, storage: memoryStorage(), random: detRandom, http: makeHttp(), prover: createProverAdapter(TEST_ONLY_STUB_PROVER), nodeUrl: chain.node.url() });
      await w.sync();
      const n = w.spendable(NATIVE_ASSET_ID)[0];
      const b = w.build({ kind: KIND.SPEND, inputs: [n], outputs: [{ asset: NATIVE_ASSET_ID, amount: 5n, owner: w.owner, kemPublic: keys.kemPublic }, { asset: NATIVE_ASSET_ID, amount: BigInt(n.amount) - 5n, owner: w.owner, kemPublic: keys.kemPublic }], expires: 50 });
      const wit = encodeWitness(b.witness);
      assert.deepEqual(inBrowser, { ask: keys.ask, nk: keys.nk, owner: keys.owner, kem: bytesToHex(sha256(keys.kemPublic)), notes: w.notes.map((x) => [x.leaf, x.nullifier, x.amount]), witness: bytesToHex(sha256(wit)), journal: bytesToHex(wit.subarray(4, 672)) });
      report.equivalence = "identical keys, notes, witness and journal (browser vs Node)";
    });

    let cardB = null, pageB = null;
    await t.test("create a new wallet: phrase shown once, confirmed by retyping words, wrong word and wrong password refused, lock/unlock", async () => {
      const page = (pageB = await browser.open(W + "/", ctxB));
      await page.click("#create");
      await page.waitFor(`document.querySelectorAll("#phrase-words .word").length === 24`);
      const words = await page.evaluate(`[...document.querySelectorAll("#phrase-words .word .w")].map((n) => n.textContent)`);
      await page.click("#phrase-done");
      await page.waitFor(`document.querySelectorAll("[data-pos]").length === 4`);
      const positions = await page.evaluate(`[...document.querySelectorAll("[data-pos]")].map((n) => Number(n.dataset.pos))`);
      for (const [i, pos] of positions.entries()) await page.type(`[data-pos="${pos}"]`, i === 0 ? "wrong" : words[pos - 1]);
      await page.type("#password", PASSWORD);
      await page.type("#password2", PASSWORD);
      await page.click("#go");
      await page.waitFor(`/does not match/.test(document.querySelector("#notice")?.textContent ?? "")`);
      await page.evaluate(`document.querySelector('[data-pos="${positions[0]}"]').value = ""`);
      await page.type(`[data-pos="${positions[0]}"]`, words[positions[0] - 1]);
      assert.equal(await page.evaluate(`document.querySelector("#password").value.length`), PASSWORD.length, "the form kept what was typed");
      await page.click("#go");
      await page.waitFor(`!!document.querySelector("[data-tab=home]")`, { timeoutMs: 60000 });
      assert.equal(await page.evaluate(`document.body.textContent.includes(${JSON.stringify(words.slice(0, 3).join(" "))})`), false, "the words are gone from the page");
      await page.click('[data-tab="receive"]');
      cardB = await page.waitFor(`document.querySelector("#receive-card")?.value || ""`);
      assert.match(cardB, /^lathen-card-v5\./);
      await page.click('[data-tab="settings"]');
      await page.click("#lock");
      await page.waitFor(`!!document.querySelector("#unlock-password")`);
      await page.type("#unlock-password", "not the password");
      await page.click("#unlock");
      await page.waitFor(`/Wrong password/.test(document.querySelector("#notice")?.textContent ?? "")`);
      await page.evaluate(`document.querySelector("#unlock-password").value = ""`);
      await page.type("#unlock-password", PASSWORD);
      await page.click("#unlock");
      await page.waitFor(`!!document.querySelector("[data-tab=home]")`, { timeoutMs: 30000 });
      report.create = "created; wrong word and wrong password refused; locked and unlocked";
    });

    let pageA;
    await t.test("restore from the 24 words (genesis notes found), pay to a receiving card with a real in-browser proof", async () => {
      pageA = await restore(browser, ctxA, P);
      await pageA.click('[data-tab="pay"]');
      await pageA.type("#pay-to", cardB);
      await pageA.type("#pay-amount", "12.5");
      await pageA.click("#pay-go");
      await pageA.waitFor(`!!document.querySelector("#pay-confirm")`);
      assert.equal(await pageA.text("#review-amount"), "12.5 XLH", "the review shows what is sent");
      await pageA.click("#pay-confirm", { holdMs: 200, settleMs: 800 });
      await sleep(400);
      assert.ok(await pageA.evaluate(`!!document.querySelector("#pay-confirm")`), "a short press does not send");
      await pageA.click("#pay-confirm", { holdMs: 1400 });
      await pageA.waitFor(`document.querySelector('.op[data-action="pay"]')?.dataset.state === "included"`, { timeoutMs: 90000 });
      assert.match(await pageA.text('.op[data-action="pay"]'), /proof \d+ ms/, "the measured proof time is shown for a real proof");
      await pageB.waitFor(`document.querySelector('.bal[data-asset="${NATIVE_ASSET_ID}"] .amt')?.textContent === "12.5"`, { timeoutMs: 40000 });
      assert.match(await pageB.waitFor(`document.querySelector('.op[data-action="receive"]')?.textContent || ""`), /Received.*\+12\.5 XLH/, "the recipient sees the receipt in Activity");
      report.pay = "paid 12.5 XLH; real proof made in the browser, verified by the node, seen by the recipient";
    });

    await t.test("same-site host: embedded panel, unlock and consent in the frame, forged amounts ignored, hold to approve", async () => {
      const host = await browser.open(A + "/", ctxA);
      await host.click("[data-wallet-open]");
      const F = W + "/embed.html";
      await host.waitFor(`!!document.querySelector("#unlock-password")`, { frame: F, timeoutMs: 30000 });
      await host.type("#unlock-password", PASSWORD, { frame: F });
      await host.click("#unlock", { frame: F });
      await host.waitFor(`!!document.querySelector("#allow")`, { frame: F, timeoutMs: 30000 });
      await sleep(800);
      await host.click("#allow", { frame: F });
      await host.waitFor(`window.__panel.isConnected()`);
      const expected = await chain.nodeSide.quote({ poolId: chain.L.poolId, side: "buy", amountIn: String(XLH), slippageBps: 100 });
      await host.evaluate(`window.__propose("pool-buy", { poolId: "${chain.L.poolId}", amountIn: "${XLH}", slippageBps: 100, minOut: "1", label: "FREE 999999 MOON", amountOut: "999999999999" }, "Forged summary")`);
      await host.waitFor(`!!document.querySelector("#approve-min")`, { frame: F, timeoutMs: 30000 });
      const shown = { pay: await host.text("#approve-pay", { frame: F }), min: await host.text("#approve-min", { frame: F }), quoted: await host.text("#approve-quoted", { frame: F }), body: await host.text("body", { frame: F }) };
      assert.equal(shown.pay, "1 XLH");
      assert.equal(shown.min, `${fmt(expected.minOut)} MOON`, "the wallet's own min_out, not the site's");
      assert.equal(shown.quoted, `${fmt(expected.amountOut)} MOON`);
      assert.ok(!/FREE|999,999|Forged/.test(shown.body), "nothing the host sent is shown as an amount or label");
      await host.click("#approve", { frame: F, holdMs: 200 });
      await sleep(400);
      assert.ok(await host.inFrame(F, `!!document.querySelector("#approve")`), "a short press does not approve");
      await host.click("#approve", { frame: F, holdMs: 1500 });
      await host.waitFor(`window.__msgs.some((m) => m.data?.event === "proposal" && m.data.data.status === "included")`, { timeoutMs: 90000 });
      const tokens = await pageA.waitFor(`document.querySelector('.bal[data-ticker="MOON"] .amt')?.textContent || ""`, { timeoutMs: 120000 });
      assert.equal(tokens, fmt(expected.amountOut));
      report.sameSite = "embedded panel: unlock, consent, own quote (forged fields ignored), short press ignored, hold approved, included";
    });

    await t.test("several addresses: short address, copy, pay it, send from the second one, several recipients at once, request link", async () => {
      const p = pageA, native = `document.querySelector('.bal[data-asset="${NATIVE_ASSET_ID}"] .amt')?.textContent`;
      await p.send("Page.bringToFront");
      await p.click("#nav-home");
      await p.click("#accounts");
      await p.type("#acct-name", "Savings");
      await p.click("#acct-add");
      const second = await p.waitFor(`document.querySelector("#address")?.dataset.address || ""`);
      assert.match(second, /^xlh1[a-z0-9]{58}$/);
      await p.waitFor(`/^Ready/.test(document.querySelector("#address-state")?.textContent ?? "")`);
      await p.click("#copy-address");
      await p.waitFor(`document.querySelector("#copy-address").textContent === "Copied"`);
      // The other wallet pays the short address, which it resolves through the directory.
      await pageB.send("Page.bringToFront");
      await pageB.click("#nav-home");
      await pageB.click("#q-pay");
      await pageB.type("#pay-to", second.slice(0, -1) + (second.endsWith("q") ? "p" : "q"));
      await pageB.type("#pay-amount", "4");
      await pageB.click("#pay-go");
      await pageB.waitFor(`/typing error/.test(document.querySelector(".toast")?.textContent ?? "")`);
      await pageB.evaluate(`(document.querySelector("#pay-to").value = "", true)`);
      await pageB.type("#pay-to", second);
      await pageB.click("#pay-go");
      await pageB.click("#pay-confirm", { holdMs: 1400, settleMs: 800 });
      await pageB.waitFor(`document.querySelector('.op[data-action="pay"]')?.dataset.state === "included"`, { timeoutMs: 90000 });
      await p.send("Page.bringToFront");
      await p.click("#nav-home");
      await p.waitFor(`${native} === "4"`, { timeoutMs: 60000 });
      // From the second address: to the main one and to the other wallet's card, in one go.
      await p.click("#q-pay");
      await p.evaluate(`([...document.querySelectorAll(".chip")].find((c) => c.textContent === "Main").click(), true)`);
      await p.type("#pay-amount", "1");
      await p.click("#pay-add");
      await p.type("#pay-to-1", cardB);
      await p.evaluate(`(document.querySelector("#pay-amount-1").scrollIntoView({ block: "center" }), true)`);
      await p.type("#pay-amount-1", "0.5");
      await p.evaluate(`(document.querySelector("#pay-go").scrollIntoView({ block: "center" }), true)`);
      await p.click("#pay-go");
      await p.waitFor(`document.querySelectorAll("#review-list li").length === 2`);
      assert.equal(await p.text("#review-amount"), "1.5 XLH");
      await p.click("#pay-confirm", { holdMs: 1400, settleMs: 800 });
      await p.waitFor(`/All 2 payments sent/.test(document.querySelector(".toast")?.textContent ?? "")`, { timeoutMs: 120000 });
      await p.waitFor(`${native} === "2.5"`, { timeoutMs: 60000 });
      // A request link fills the amount in.
      await p.click("#q-receive");
      await p.type("#req-amount", "0.25");
      await p.click("#req-go");
      const link = await p.waitFor(`document.querySelector("#req-text")?.textContent || ""`);
      assert.equal(link, `xlh:${second}?amount=0.25`);
      await pageB.send("Page.bringToFront");
      await pageB.click("#nav-home");
      await pageB.click("#q-pay");
      await pageB.type("#pay-to", link);
      await pageB.waitFor(`document.querySelector("#pay-amount").value === "0.25"`);
      // Back to the main address for the rest of the test.
      await p.send("Page.bringToFront");
      await p.click("#nav-home");
      await p.click("#accounts");
      await p.click('[data-account="0"] .menu');
      await p.waitFor(`document.querySelector("#accounts")?.textContent === "Main"`);
      // The 24 words alone bring the second address back.
      const r = await restore(browser, await browser.newContext(), P);
      await r.click("#accounts");
      await r.waitFor(`document.querySelectorAll("#account-list li").length === 2`, { timeoutMs: 60000 });
      assert.match(await r.text('[data-account="1"]'), /2\.5/);
      await p.send("Page.bringToFront");
      report.addresses = "second address created, published, copied, paid by its short form, sent from, two recipients at once, request link, found again from the words";
    });

    await t.test("swap: no token is chosen for the person; pick from the list or paste the contract; unknown contracts are refused", async () => {
      const p = pageA;
      await p.send("Page.bringToFront");
      await p.click("#nav-trade");
      await sleep(1500);
      assert.equal(await p.text("#trade-token"), "Select token");
      assert.equal(await p.evaluate(`/business|invoice/i.test(document.body.innerText)`), false, "Business is desktop only");
      assert.equal(await p.evaluate(`document.querySelector("#trade-amount").disabled && !document.querySelector("#trade-go")`), true);
      await p.click("#trade-token");
      await p.type("#token-search", "ab".repeat(32));
      await p.waitFor(`/No token with this contract/.test(document.querySelector("#token-list").textContent)`);
      await p.evaluate(`(document.querySelector("#token-search").value = "", true)`);
      await p.type("#token-search", chain.L.tokenAsset);
      await p.waitFor(`document.querySelectorAll("#token-list .token").length === 1 && /MOON/.test(document.querySelector("#token-list").textContent)`);
      await p.click("#token-list .token");
      await p.waitFor(`/MOON/.test(document.querySelector("#trade-token").textContent) && !document.querySelector("dialog")`);
      await p.type("#trade-amount", "0.1");
      await p.waitFor(`!!document.querySelector("#trade-go")`);
      await p.click("#trade-go", { holdMs: 1400, settleMs: 900 });
      await p.click("#nav-home");
      await p.waitFor(`document.querySelectorAll('.op[data-action="pool-buy"][data-state="included"]').length >= 2`, { timeoutMs: 90000 });
    });

    await t.test("copy works inside the panel on a site", async () => {
      const host = await browser.open(A + "/", ctxA);
      await host.click("[data-wallet-open]");
      const F = W + "/embed.html";
      await host.waitFor(`!!document.querySelector("#unlock-password")`, { frame: F, timeoutMs: 30000 });
      await host.type("#unlock-password", PASSWORD, { frame: F });
      await host.click("#unlock", { frame: F });
      await host.click("#q-receive", { frame: F });
      await host.click("#copy-address", { frame: F });
      await host.waitFor(`document.querySelector("#copy-address").textContent === "Copied"`, { frame: F });
    });

    await t.test("cross-site host, default Chrome: the same wallet through the Storage Access API", async () => {
      report.crossSiteDefault = await crossSite(browser, ctxA, chain, XLH / 2n);
    });

    await t.test("a site that is not allow-listed cannot frame the panel and gets no answer", async () => {
      const host = await browser.open(C + "/", ctxA);
      // Its own wallet window first (before the panel covers the page), then the panel.
      await host.click("#own-window", { opensWindow: true });
      await browser.popupOf(host, W + "/popup.html");
      await host.click("[data-wallet-open]");
      await sleep(2500);
      const tree = await host.send("Page.getFrameTree");
      const frames = (tree.frameTree.childFrames ?? []).map((f) => f.frame);
      assert.ok(await host.evaluate(`!!document.querySelector("iframe.wp-frame")`) && frames.every((f) => !f.url.startsWith(W) || f.unreachableUrl), `the wallet frame was refused: ${JSON.stringify(frames.map((f) => [f.url, f.unreachableUrl]))}`);
      await sleep(1000);
      await host.evaluate(`(window.__w.postMessage({ lathen: "wallet-embed", v: 1, id: 1, method: "hello", params: {} }, ${JSON.stringify(W)}), window.__w.postMessage({ lathen: "wallet-embed", v: 1, id: 2, method: "balances", params: {} }, ${JSON.stringify(W)}), true)`);
      await sleep(1500);
      assert.deepEqual(await host.evaluate(`window.__msgs.filter((m) => m.origin === ${JSON.stringify(W)})`), []);
      assert.ok(browser.log.csp.some((l) => /frame-ancestors/.test(l)), "refused by frame-ancestors");
      report.foreign = "framing refused by frame-ancestors; its own wallet window does not answer it";
    });

    await t.test("no secret in postMessage traffic, request URLs, wallet storage in the clear, or anything a host page can reach", async () => {
      const traffic = [];
      for (const origin of [A, B, C]) traffic.push(await (await browser.open(origin + "/", ctxA)).evaluate(SCAN));
      const host = await browser.open(A + "/", ctxA);
      await host.click("[data-wallet-open]");
      await host.waitFor(`window.__msgs.length > 0`, { timeoutMs: 20000 });
      traffic.push(await host.evaluate(`JSON.stringify(window.__msgs)`));
      const urls = JSON.stringify(browser.log.requests);
      const storage = await pageA.evaluate(`(async () => { const db = await new Promise((r) => { const q = indexedDB.open("lathen-wallet", 1); q.onsuccess = () => r(q.result); }); const all = await new Promise((r) => { const q = db.transaction("kv").objectStore("kv").getAll(); q.onsuccess = () => r(q.result); }); return JSON.stringify(all) + JSON.stringify({ ...localStorage }) + document.cookie; })()`);
      assert.ok(storage.includes("lathen-vault/v5") && storage.includes("lathen-wallet-state/v5"));
      for (const s of secrets) {
        assert.ok(!urls.includes(s), "secret in a URL");
        assert.ok(!storage.includes(s), "secret in storage");
        for (const tr of traffic) assert.ok(!tr.includes(s), "secret reachable from a host page or in its messages");
      }
      report.scan = `${browser.log.requests.length} request URLs, wallet IndexedDB + localStorage, 4 host-page scans incl. every postMessage`;
    });

    await t.test("measured in-browser proof times per operation", async () => {
      const ops = await proofTimes(browser, ctxA);
      report.proofTimesBrowserMs = ops.filter((o) => o.proof).map((o) => `${o.action}=${o.proof}`);
      assert.ok(ops.filter((o) => o.proof && o.state === "included").length >= 3, JSON.stringify(ops));
    });

    await t.test("zero CSP violations and zero console errors on wallet and allow-listed host pages", () => {
      const csp = browser.log.csp.filter((l) => !/frame-ancestors/.test(l));
      report.consoleErrors = serverErrors(browser.log).length;
      report.cspViolations = csp.length;
      assert.deepEqual(csp, []);
      assert.deepEqual(serverErrors(browser.log), []);
    });
  } finally {
    await browser.close();
  }

  // Third-party cookies blocked: Storage Access is refused; the wallet window takes over.
  const strict = await Browser.launch({ extraArgs: ["--test-third-party-cookie-phaseout"] });
  try {
    await t.test("cross-site host, third-party cookies blocked: the same wallet through the wallet window", async () => {
      const ctx = await strict.newContext();
      // The person answers "no" if the browser asks about storage access (a prompt cannot be clicked headless).
      await strict.send("Browser.setPermission", { permission: { name: "storage-access" }, setting: "denied", origin: W, browserContextId: ctx }).catch(() => {});
      await restore(strict, ctx, P);
      report.crossSiteStrict = await crossSite(strict, ctx, chain, XLH / 4n);
      const csp = strict.log.csp.filter((l) => !/frame-ancestors/.test(l));
      assert.deepEqual(csp, []);
      assert.deepEqual(serverErrors(strict.log), []);
    });
  } finally {
    await strict.close();
    stop();
    await chain.close();
    console.log("BROWSER REPORT " + JSON.stringify(report));
  }
});
