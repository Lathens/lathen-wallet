// Static checks of the web wallet: served copies match their sources (and the pinned prover),
// no inline script or style, no HTML strings, no third-party URL, the headers it depends on.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { check, PROVER_PINS } from "../../wallet-web/tools/vendor.mjs";
import { headersFor } from "../../wallet-web/tools/serve.mjs";

const WEB = fileURLToPath(new URL("../../wallet-web/", import.meta.url));
const read = (rel) => fs.readFileSync(path.join(WEB, rel), "utf8");

test("served copies of the core, the codec, @noble and the v5 prover match their sources and pins", () => {
  const r = check();
  assert.deepEqual(r.problems, []);
  assert.match(r.releaseHash, /^[0-9a-f]{64}$/);
  const release = JSON.parse(read("release.json"));
  assert.equal(release.releaseHash, r.releaseHash);
  assert.equal(PROVER_PINS["pkg/lathen_stark_v5_bg.wasm"], "849d0592795472ab65b72c4e20594c7adbc5c86e44037fe8ff22dd38127a5ec1");
  assert.equal(release.files["vendor/lathen-v5/pkg/lathen_stark_v5_bg.wasm"], PROVER_PINS["pkg/lathen_stark_v5_bg.wasm"]);
  assert.equal(release.files["vendor/lathen-v5/pkg/lathen_stark_v5.js"], PROVER_PINS["pkg/lathen_stark_v5.js"]);
});

test("pages: no inline script or style, entry scripts carry integrity, phrase and password fields resist autofill", () => {
  for (const page of ["index.html", "embed.html", "popup.html"]) {
    const html = read(page);
    assert.ok(!/<script(?![^>]*\ssrc=)[^>]*>/.test(html), `${page}: inline script`);
    assert.ok(!/<style|\sstyle=|\son[a-z]+=/.test(html), `${page}: inline style or handler`);
    assert.match(html, /<script type="module" src="src\/[a-z]+\.js" integrity="sha384-[A-Za-z0-9+/=]+"><\/script>/);
  }
  const src = fs.readdirSync(path.join(WEB, "src")).map((f) => [f, read("src/" + f)]);
  for (const [f, text] of src) {
    assert.ok(!/innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function/.test(text), f);
    const urls = [...text.matchAll(/https?:\/\/[^\s"'`)]+/g)].map((m) => m[0]);
    assert.deepEqual(urls, [], `${f}: no hard-coded network target`);
  }
  const app = read("src/app.js") + read("src/ui.js");
  assert.match(app, /autocomplete: "off", spellcheck: "false", autocapitalize: "off"/);
  assert.match(app, /new-password/);
});

test("headers: strict CSP everywhere, framing only for the embed page and only by the allow-listed sites", () => {
  const config = { nodeUrl: "https://node.lathens.org", indexerUrl: "https://api.lathens.org", mediaUrl: "https://media.lathens.org", siteOrigins: ["https://lathens.org", "https://lathens.fun"], allowLoopbackNode: true };
  const app = headersFor("index.html", config), embed = headersFor("embed.html", config), popup = headersFor("popup.html", config), js = headersFor("src/key-worker.js", config);
  for (const h of [app, embed, popup, js]) {
    const csp = h["Content-Security-Policy"];
    assert.match(csp, /default-src 'none'/);
    assert.match(csp, /script-src 'self' 'wasm-unsafe-eval'(;|$)/);
    assert.ok(!/unsafe-inline|unsafe-eval'|(^|\s)\*(\s|;|$)|data:/.test(csp.replace("'wasm-unsafe-eval'", "")), csp);
    assert.match(csp, /connect-src 'self' https:\/\/node\.lathens\.org https:\/\/api\.lathens\.org https:\/\/media\.lathens\.org http:\/\/127\.0\.0\.1:\* http:\/\/localhost:\*/);
    assert.equal(h["Referrer-Policy"], "no-referrer");
  }
  assert.match(app["Content-Security-Policy"], /frame-ancestors 'none'/);
  assert.equal(app["X-Frame-Options"], "DENY");
  assert.equal(app["Cross-Origin-Opener-Policy"], "same-origin");
  assert.match(popup["Content-Security-Policy"], /frame-ancestors 'none'/);
  assert.equal(popup["Cross-Origin-Opener-Policy"], undefined, "the wallet window keeps its opener");
  assert.match(embed["Content-Security-Policy"], /frame-ancestors https:\/\/lathens\.org https:\/\/lathens\.fun$/);
  assert.equal(embed["X-Frame-Options"], undefined);
});

test("operator configuration names the wallet origin, the allowed sites, the public services and the real prover", () => {
  const c = JSON.parse(read("config/operator.json"));
  assert.equal(c.walletOrigin, "https://wallet.lathens.org");
  assert.deepEqual(c.siteOrigins, ["https://lathens.org", "https://lathens.fun"]);
  assert.equal(c.nodeUrl, "https://node.lathens.org");
  assert.equal(c.kdfIterations, 600000);
  assert.deepEqual(c.prover, { module: "vendor/lathen-v5/js/lathen-v5.mjs", testOnlyStub: false });
});
