// REAL-BROWSER regression test (headless Chrome, tests/helpers/cdp.mjs): the embedded wallet frame
// must scroll inside #app, never at its root. Chromium's IntersectionObserver v2 treats a root
// scrollbar as covering the document, so a review taller than the frame left "Part of this window
// is covered" on screen and approvals disabled (seen live on lathens.fun with an 855 px viewport).
// Wallet origin http://localhost:6440, host page http://127.0.0.1:6441 (cross-site, as in production).
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { Browser, findBrowser } from "./helpers/cdp.mjs";
import { createWalletServer } from "../../wallet-web/tools/serve.mjs";

const W = "http://localhost:6440", H = "http://127.0.0.1:6441";
const browserPath = findBrowser();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

test("embedded wallet frame: tall content scrolls inside #app and the frame stays visible to IntersectionObserver v2", { skip: !browserPath && "no Chrome/Edge found", timeout: 120000 }, async () => {
  const wallet = createWalletServer({ config: { siteOrigins: [H] } });
  const host = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/html", "Cache-Control": "no-store" });
    res.end(`<!doctype html><html><body style="margin:0"><iframe id="f" src="${W}/embed.html" style="width:400px;height:330px;border:0"></iframe></body></html>`);
  });
  await new Promise((r) => wallet.listen(6440, "127.0.0.1", r));
  await new Promise((r) => host.listen(6441, "127.0.0.1", r));
  const browser = await Browser.launch();
  try {
    const page = await browser.open(H + "/");
    const F = W + "/embed.html";
    // Without a site hello the frame settles on "Waiting for the site…"; content added after that stays.
    await page.waitFor(`/Waiting for the site/.test(document.body.textContent)`, { frame: F, timeoutMs: 30000 });
    await page.inFrame(F, `(() => { const d = document.createElement("div"); d.style.height = "2000px"; d.textContent = "tall review"; document.getElementById("app").append(d); return true; })()`);
    await sleep(300);
    const layout = JSON.parse(await page.inFrame(F, `JSON.stringify({ root: document.documentElement.scrollHeight - document.documentElement.clientHeight, appScrolls: document.getElementById("app").scrollHeight > document.getElementById("app").clientHeight })`));
    assert.equal(layout.root, 0, "the frame's root does not scroll");
    assert.equal(layout.appScrolls, true, "#app scrolls instead");
    const visible = await page.inFrame(F, `new Promise((res) => { const io = new IntersectionObserver((es) => { io.disconnect(); res(es[0].isVisible ?? "unsupported"); }, { trackVisibility: true, delay: 100, threshold: [1] }); io.observe(document.documentElement); setTimeout(() => res("timeout"), 5000); })`);
    if (visible !== "unsupported") assert.equal(visible, true, "IntersectionObserver v2 reports the frame as visible");
  } finally {
    await browser.close();
    wallet.close();
    host.close();
  }
});
