// The desktop app itself (Electron) against the real v5 node with real proofs, driven over the
// DevTools protocol (development build only; the packaged app refuses to start with a debugger).
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { address, note } from "../../shielded-core/js/wallet-core/index.mjs";
import { realChain, startServers, PASSWORD, sleep } from "../../shielded-core/tests/helpers/wallet-web-env.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url)), APP = path.join(HERE, "..");
const { default: electron } = await import("electron").catch(() => ({ default: null }));

class Page {
  static async attach(port) {
    for (let i = 0; i < 100; i++) {
      const list = await fetch(`http://127.0.0.1:${port}/json`).then((r) => r.json(), () => []);
      const t = list.find((x) => x.type === "page" && x.url.startsWith("lathen://"));
      if (t) {
        const p = new Page();
        p.ws = new WebSocket(t.webSocketDebuggerUrl);
        await new Promise((r) => (p.ws.onopen = r));
        p.seq = 0;
        p.calls = new Map();
        p.errors = [];
        p.ws.onmessage = (e) => {
          const m = JSON.parse(e.data);
          if (m.id) return p.calls.get(m.id)?.(m);
          if (m.method === "Runtime.exceptionThrown") p.errors.push(m.params.exceptionDetails.exception?.description ?? m.params.exceptionDetails.text);
        };
        await p.send("Runtime.enable");
        return p;
      }
      await sleep(200);
    }
    throw Error("The app window did not open");
  }
  send(method, params = {}) {
    const id = ++this.seq;
    return Promise.race([sleep(15000).then(() => Promise.reject(Error(method + " timed out"))), new Promise((resolve, reject) => {
      this.calls.set(id, (m) => (m.error ? reject(Error(m.error.message)) : resolve(m.result)));
      this.ws.send(JSON.stringify({ id, method, params }));
    })]);
  }
  async eval(expression) {
    const r = await this.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true, userGesture: true });
    if (r.exceptionDetails) throw Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
    return r.result.value;
  }
  async until(expression, ms = 20000) {
    for (const end = Date.now() + ms; Date.now() < end; await sleep(150)) {
      const v = await this.eval(expression).catch(() => null);
      if (v) return v;
    }
    throw Error(`Timed out waiting for ${expression}; shown: ${await this.eval(`(document.querySelector(".toast, .notice, #own-node-state")?.textContent ?? "") + " | " + document.body.innerText.slice(0, 200)`)}`);
  }
  async click(sel, holdMs = 0) {
    await this.until(`!!document.querySelector(${JSON.stringify(sel)})`);
    if (holdMs) await sleep(900);
    const { x, y } = await this.eval(`(() => { const n = document.querySelector(${JSON.stringify(sel)}); n.scrollIntoView({ block: "center" }); const r = n.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })()`);
    await this.send("Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "left", clickCount: 1 });
    if (holdMs) await sleep(holdMs);
    await this.send("Input.dispatchMouseEvent", { type: "mouseReleased", x, y, button: "left", clickCount: 1 });
  }
  async type(sel, text) {
    await this.until(`!!document.querySelector(${JSON.stringify(sel)})`);
    await this.eval(`(() => { const n = document.querySelector(${JSON.stringify(sel)}); n.focus(); n.select?.(); })()`);
    await this.send("Input.insertText", { text });
  }
  text(sel) {
    return this.eval(`document.querySelector(${JSON.stringify(sel)})?.textContent ?? null`);
  }
  async shot(file) {
    const r = await this.send("Page.captureScreenshot", { format: "png" });
    fs.writeFileSync(file, Buffer.from(r.data, "base64"));
  }
}

/** Stands between the app and the node and counts every request: proves when nothing is contacted. */
function counter(target) {
  const c = { hits: 0, sockets: 0 };
  const server = http.createServer((req, res) => {
    c.hits++;
    const up = http.request(target + req.url, { method: req.method, headers: { ...req.headers, host: new URL(target).host } }, (r) => {
      res.writeHead(r.statusCode, r.headers);
      r.pipe(res);
    });
    up.on("error", () => res.destroy());
    req.pipe(up);
  });
  server.on("connection", () => c.sockets++);
  return new Promise((r) => server.listen(0, "127.0.0.1", () => r(Object.assign(c, { url: `http://127.0.0.1:${server.address().port}`, close: () => (server.closeAllConnections(), server.close()) }))));
}

test("desktop app", { skip: !electron && "electron is not installed", timeout: 500000 }, async (t) => {
  const chain = await realChain(), stop = await startServers(chain), dir = fs.mkdtempSync(path.join(os.tmpdir(), "lathen-desktop-")), net = await counter(chain.node.url());
  const userData = path.join(dir, "data"), cfg = path.join(dir, "test.json"), genesis = path.join(dir, "genesis.json"), shots = process.env.LATHEN_SHOTS;
  fs.writeFileSync(genesis, JSON.stringify(chain.genesis));
  fs.writeFileSync(cfg, JSON.stringify({ userData, genesis, kdfIterations: 100000, staged: process.env.LATHEN_STAGED === "1", operator: { nodeUrl: net.url, mediaUrl: "http://127.0.0.1:6430" } }));
  let child, page;
  const launch = async (port) => {
    const env = { ...process.env, LATHEN_DESKTOP_TEST: cfg };
    delete env.ELECTRON_RUN_AS_NODE;
    child = spawn(electron, [APP, `--remote-debugging-port=${port}`], { env, stdio: "ignore" });
    page = await Page.attach(port);
  };
  const quit = async () => {
    const gone = new Promise((r) => child.once("exit", r));
    page?.send("Browser.close").catch(() => {});
    await Promise.race([gone, sleep(15000)]);
    child.kill();
    page?.ws.close();
  };
  const nav = (name) => page.click("#nav-" + name);
  const shot = async (n) => shots && (await sleep(500), await page.shot(path.join(shots, n + ".png")));
  const title = (x) => page.until(`document.querySelector(".setup-body h1")?.textContent === ${JSON.stringify(x)}`);
  const set = (sel, v) => page.eval(`(() => { const n = document.querySelector(${JSON.stringify(sel)}); n.value = ${JSON.stringify(v)}; n.dispatchEvent(new Event("input")); n.dispatchEvent(new Event("change")); })()`);
  const chip = (name) => page.eval(`[...document.querySelectorAll(".chip")].find((c) => c.textContent === ${JSON.stringify(name)}).click()`);
  const balance = (v, ms = 60000) => page.until(`document.querySelector("#side-amt")?.textContent === ${JSON.stringify(v + " XLH")}`, ms);
  try {
    await launch(6491);
    await t.test("first start: asks how to connect before anything else; every step of the setup contacts nothing", async () => {
      await title("Welcome");
      await shot("d1-welcome");
      assert.match(await page.text("#offline-badge"), /Not connected/);
      await page.click("#setup-custom");
      await title("Connection");
      await shot("d2-connection");
      await page.click("#con-mode-own");
      await page.click("#con-route-proxy");
      await page.click("#setup-next");
      await page.until(`/proxy address/.test(document.querySelector(".toast")?.textContent ?? "")`);
      await page.click("#con-route-direct");
      await page.eval(`document.querySelector(".fold-card").open = true`);
      await page.click("#con-auto"); // off: stay disconnected after the setup
      await page.click("#setup-next");
      await title("Your wallet");
      await page.type("#wallet-name", "Main vault");
      await page.click("#new-restore");
      await page.type("#restore-phrase", chain.P);
      await page.click("#setup-next");
      await page.type("#password", "short");
      await page.click("#setup-next");
      await page.until(`/at least 10/.test(document.querySelector(".toast")?.textContent ?? "")`);
      await page.type("#password", PASSWORD);
      await page.type("#password2", PASSWORD);
      await page.click("#setup-next");
      await title("Summary");
      assert.match(await page.text(".setup-body"), /Run my own node.*Directly.*Stay disconnected/s);
      await shot("d3-summary");
      await page.click("#setup-finish");
      await page.until(`!!document.querySelector("#not-connected")`, 30000);
      await sleep(13000); // longer than a sync interval
      assert.match(await page.text("#link-text"), /Not connected/);
      assert.equal(await page.text("#side-amt"), "Not synced", "no balance before connecting");
      assert.deepEqual([net.hits, net.sockets], [0, 0], "nothing was contacted");
      assert.equal(await page.eval(`fetch("/net/node/headers?from=1&limit=1").then((r) => r.status)`), 503);
      await shot("d4-offline");
    });
    await t.test("Connect: the own node verifies the chain, then the wallet finds its balance from it", async () => {
      await page.click("#connect");
      await balance("1,000,000,000");
      assert.ok(net.hits > 0);
      assert.match(await page.text("#bar-node"), /Block 1/);
      await page.until(`/Connected$/.test(document.querySelector("#link-text").textContent)`);
      await shot("d5-overview");
    });
    await t.test("isolation: no Node, no network of its own, no other pages, only fixed calls", async () => {
      assert.equal(await page.eval(`typeof require + typeof process + typeof module`), "undefinedundefinedundefined");
      for (const url of ["https://node.lathens.org/state", net.url + "/state", "lathen://wallet/net/other/x", "lathen://wallet/main.mjs", "lathen://wallet/embed.html", "lathen://wallet/desktop/../package.json", "lathen://other/"]) assert.equal(await page.eval(`fetch(${JSON.stringify(url)}).then((r) => r.ok, () => false)`), false, url);
      assert.equal(await page.eval(`window.open("https://example.com") === null`), true);
      assert.match(await page.eval(`lathenDesktop.store.get("../../secret").then(() => "read", (e) => e.message)`), /Unknown record/);
      assert.match(await page.eval(`lathenDesktop.openWallet("../../x").then(() => "open", (e) => e.message)`), /Unknown wallet/);
      assert.match(await page.eval(`lathenDesktop.set({ nodeUrl: "http://evil.example" }).then(() => "set", (e) => e.message)`), /https/);
      assert.match(await page.eval(`fetch("/").then((r) => r.headers.get("content-security-policy"))`), /connect-src 'self';/);
    });
    await t.test("files on disk: wrapped by the system keychain, no secret in the clear", () => {
      const [id] = fs.readdirSync(path.join(userData, "wallets")), files = fs.readdirSync(path.join(userData, "wallets", id)).filter((f) => f.endsWith(".rec"));
      assert.ok(files.includes("vault.rec") && files.includes("state.rec"));
      for (const f of files) {
        const b = fs.readFileSync(path.join(userData, "wallets", id, f));
        if (process.platform === "win32") assert.equal(b.subarray(0, 4).toString(), "LKC1", f);
        for (const s of [chain.P.split(" ").slice(0, 3).join(" "), PASSWORD, "lathen-vault"]) assert.ok(!b.includes(s), f);
      }
    });
    await t.test("addresses: add, register only on request, send with a private note; details, search, note", async () => {
      await nav("receive");
      await page.type("#acct-name", "Savings");
      await page.click("#acct-add");
      const second = await page.until(`document.querySelectorAll("#account-list tbody tr").length === 2 && document.querySelector("#address").dataset.address`);
      assert.match(await page.text("#register-state"), /Registering lets/);
      await page.click("#register");
      await page.until(`/^Registered/.test(document.querySelector("#register-state")?.textContent ?? "")`);
      await shot("d6-receive");
      await page.click('[data-account="0"]');
      await nav("send");
      await page.type("#pay-to", second);
      await page.type("#pay-amount", "250");
      await page.type("#pay-note", "rent for december");
      await shot("d7-send");
      await page.click("#pay-go");
      await page.click("#pay-confirm", 1400);
      await page.until(`!!document.querySelector("#page-overview")`, 60000);
      await nav("history");
      await page.until(`document.querySelector('#history-list tr[data-type="Sent"]')?.dataset.state === "included"`, 90000).catch(async () => {
        await nav("overview");
        await nav("history");
        await page.until(`document.querySelector('#history-list tr[data-type="Sent"]')?.dataset.state === "included"`, 30000);
      });
      assert.match(await page.text('#history-list tr[data-type="Sent"]'), /Savings.*rent for december.*-250 XLH/);
      await page.type("#h-search", "december");
      await page.until(`document.querySelectorAll("#history-list tbody tr").length === 1`);
      await page.click("#history-list tbody tr");
      await page.until(`!!document.querySelector("#tx-details")`);
      assert.match(await page.text("#tx-details"), new RegExp(second));
      await page.type("#tx-note", "rent for january");
      await page.click("#note-save");
      await page.until(`!document.querySelector("dialog")`);
      await page.type("#h-search", "january");
      await page.until(`document.querySelectorAll("#history-list tbody tr").length === 1`);
      await page.type("#h-search", "");
      await page.eval(`document.activeElement.blur()`);
      await shot("d8-history");
    });
    await t.test("coins can be frozen; address book; password to send; rescan keeps names and notes", async () => {
      await nav("tools");
      await page.click("#tool-coins");
      await page.until(`document.querySelectorAll("[data-coin]").length >= 4`);
      await page.eval(`document.querySelector("[data-coin] .btn").click()`);
      await page.until(`/Frozen/.test(document.querySelector("#coin-list").textContent)`);
      assert.match(await page.text("#side-bal"), /available/);
      await shot("d9-coins");
      await page.eval(`document.querySelector("[data-coin] .btn").click()`);
      await page.until(`!/Frozen/.test(document.querySelector("#coin-list").textContent)`);
      const addr = await page.eval(`(async () => { document.querySelector("#nav-receive").click(); await new Promise((r) => setTimeout(r, 200)); document.querySelector('[data-account="1"]').click(); await new Promise((r) => setTimeout(r, 500)); const a = document.querySelector("#address").dataset.address; document.querySelector('[data-account="0"]').click(); await new Promise((r) => setTimeout(r, 500)); return a; })()`);
      await nav("book");
      await page.type("#c-name", "Landlord");
      await page.type("#c-card", addr);
      await page.click("#c-save");
      await page.until(`/Landlord/.test(document.querySelector("#contacts")?.textContent ?? "")`);
      await nav("settings");
      await page.click("#tab-security");
      await set("#set-rule", "always");
      await page.until(`/Saved/.test(document.querySelector(".toast")?.textContent ?? "") || true`);
      await nav("send");
      await page.type("#pay-to", "Landlord");
      await page.type("#pay-amount", "100");
      await page.click("#pay-go");
      await page.click("#pay-confirm", 1400);
      await page.type("#ask-password", "not the password");
      await page.click("#ask-ok");
      await page.until(`/Wrong password/.test(document.querySelector(".ask .error")?.textContent ?? "")`);
      await page.type("#ask-password", PASSWORD);
      await page.click("#ask-ok");
      await page.until(`!!document.querySelector("#page-overview")`, 60000);
      await balance("999,999,650");
      await nav("tools");
      await page.click("#tool-rescan");
      await page.click("#confirm-yes");
      await page.until(`!document.querySelector("dialog") && /Rescanning/.test(document.querySelector(".toast")?.textContent ?? "")`);
      await nav("overview");
      await balance("999,999,650");
      await nav("history");
      await page.until(`/rent for january/.test(document.querySelector("#history-list").textContent)`);
      await nav("settings");
      for (const tab of ["node", "log", "info", "wallet"]) {
        await page.click("#tab-" + tab);
        await sleep(400);
        await shot("d10-" + tab);
      }
      await page.click("#tab-log");
      await page.until(`/Node: verified to block/.test(document.querySelector("#log").textContent)`);
      const log = await page.text("#log");
      assert.ok(!/xlh1|Landlord|250|rent/.test(log), "the log names no address, contact, amount or note");
      assert.deepEqual(page.errors, []);
    });
    await t.test("business: an invoice is paid from another wallet and marked paid by itself; swap asks for the token first", async () => {
      await nav("business");
      await shot("e1-business");
      await page.click("#biz-create");
      await page.click("#biz-register");
      await page.until(`!document.querySelector("#biz-register")`);
      await page.type("#inv-amount", "12.5");
      await page.type("#inv-ref", "ORDER-1042");
      await page.type("#inv-text", "Two coffees");
      await page.click("#inv-create");
      const link = await page.until(`document.querySelector("#invoice-link")?.textContent`);
      assert.match(link, /^xlh:xlh1[a-z0-9]{58}\?amount=12\.5&ref=ORDER-1042$/);
      await shot("e2-invoice");
      await page.eval(`document.querySelector("#invoice-details").close(), document.querySelector("#invoice-details").remove()`);
      assert.equal(await page.until(`document.querySelector("#invoice-list tr[data-invoice]")?.dataset.state`), "waiting");
      const m = /^xlh:(xlh1[a-z0-9]+)/.exec(link)[1], check = address.decodeAddress(m);
      const entry = await (await fetch("http://127.0.0.1:6430/cards/" + check)).json();
      const card = note.encodeCard(address.cardFromEntry(entry, check, { chainId: chain.nodeSide.chainId, genesisHash: chain.nodeSide.card().genesisHash }));
      await chain.nodeSide.sync();
      const r = await chain.nodeSide.pay({ to: card, asset: chain.nodeSide.view().native, amount: "1250000000", reference: "ORDER-1042" });
      assert.equal(r.state, "included");
      await page.until(`document.querySelector("#invoice-list tr[data-invoice]")?.dataset.state === "paid"`, 60000);
      await shot("e3-paid");
      await page.click("#biz-payments");
      await page.until(`/ORDER-1042.*ORDER-1042.*12\\.5/.test(document.querySelector("#biz-payments-list")?.textContent ?? "")`);
      await page.click("#biz-platform");
      await shot("e4-platform");
      await page.type("#rk-password", "wrong password here");
      await page.click("#rk-export");
      await page.until(`/Wrong password/.test(document.querySelector(".toast")?.textContent ?? "")`);
      await nav("swap");
      await sleep(1200);
      assert.equal(await page.text("#trade-token"), "Select token");
      await page.click("#trade-token");
      await page.type("#token-search", chain.L.tokenAsset);
      await page.click("#token-list .token");
      await page.until(`/MOON/.test(document.querySelector("#trade-token").textContent)`);
      await shot("e5-swap");
      await nav("receive");
      await page.click('[data-account="0"]');
      assert.deepEqual(page.errors, []);
    });
    await t.test("Disconnect: everything stops; a second wallet; restart stays disconnected; wrong passwords are slowed down", async () => {
      await page.click("#disconnect");
      await page.until(`/Not connected/.test(document.querySelector("#link-text").textContent)`);
      await sleep(1500);
      const before = net.hits;
      await sleep(13000);
      assert.equal(net.hits, before, "nothing is contacted while disconnected");
      await nav("settings");
      await page.click("#tab-wallet");
      await page.click("#close-wallet");
      await page.click("#add-wallet");
      await page.type("#wallet-name", "Second");
      await page.click("#new-create");
      await page.until(`document.querySelectorAll("#phrase-words .word").length === 24`);
      const words = await page.eval(`[...document.querySelectorAll("#phrase-words .w")].map((n) => n.textContent)`);
      await page.click("#setup-next");
      for (const pos of await page.eval(`[...document.querySelectorAll("[data-pos]")].map((n) => Number(n.dataset.pos))`)) await page.type(`[data-pos="${pos}"]`, words[pos - 1]);
      await page.click("#setup-next");
      await page.type("#password", "the second password");
      await page.type("#password2", "the second password");
      await page.click("#setup-next");
      await page.click("#setup-finish");
      await page.until(`document.querySelector("#wallet-title")?.textContent === "Second"`, 30000);
      await nav("settings");
      await page.click("#tab-wallet");
      await page.click("#close-wallet");
      await page.until(`document.querySelectorAll("[data-wallet]").length === 2`);
      await page.eval(`[...document.querySelectorAll("[data-wallet]")].find((n) => /Main vault/.test(n.textContent)).click()`);
      await page.until(`!!document.querySelector("#unlock-password")`);
      await quit();
      await sleep(1500);
      const quiet = net.hits;
      await launch(6492);
      await page.until(`!!document.querySelector("#unlock-password")`);
      await shot("d11-unlock");
      for (let i = 0; i < 4; i++) { // the Business test already used one
        await page.type("#unlock-password", "wrong password " + i);
        await page.click("#unlock");
        await page.until(`/Wrong password/.test(document.querySelector(".toast")?.textContent ?? "") && !document.querySelector("#unlock").disabled`);
        await page.eval(`document.querySelector(".toast").remove()`);
      }
      await page.type("#unlock-password", PASSWORD);
      await page.click("#unlock");
      await page.until(`/Too many wrong passwords/.test(document.querySelector(".toast")?.textContent ?? "")`);
      await sleep(16000);
      await page.type("#unlock-password", PASSWORD);
      await page.click("#unlock");
      await balance("999,999,637.5");
      assert.equal(net.hits, quiet, "a restart contacts nothing when it is set to wait");
    });
  } finally {
    await quit().catch(() => {});
    net.close();
    stop();
    await chain.close();
    await sleep(500);
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
  }
});
