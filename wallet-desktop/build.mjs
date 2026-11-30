// Stages what the app ships: the released wallet files (checked against release.json) and the node
// (the import closure of node-core.mjs and v5-verifier.mjs, with @noble imports made relative),
// and pins the wallet release hash.   node wallet-desktop/build.mjs
import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { loadRelease } from "./lib/release.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url)), REPO = path.join(HERE, ".."), APP = path.join(HERE, "app");
const { check } = await import("../wallet-web/tools/vendor.mjs");
const verdict = check();
if (!verdict.ok) throw Error("wallet-web is stale: run node wallet-web/tools/vendor.mjs\n" + verdict.problems.join("\n"));
fs.rmSync(APP, { recursive: true, force: true });
const { files, releaseHash } = loadRelease(path.join(REPO, "wallet-web"), null);
const write = (rel, data) => {
  const f = path.join(APP, rel);
  fs.mkdirSync(path.dirname(f), { recursive: true });
  fs.writeFileSync(f, data);
};
for (const [file, data] of files) write("wallet/" + file, data);
write("wallet/release.json", fs.readFileSync(path.join(REPO, "wallet-web", "release.json")));

// Repository-relative files; a bare @noble import resolves to that package root's node_modules.
const lf = (file) => fs.readFileSync(file, "utf8").replace(/\r\n/g, "\n");
const done = new Set(), queue = ["shielded-core/js/node-core.mjs", "shielded-core/js/v5-verifier.mjs", "shielded-core/js/v5-verifier-worker.mjs"];
const posix = (p) => p.split(path.sep).join("/");
const shipped = (rel) => rel.replace("/node_modules/@noble/", "/noble/"); // electron-builder drops nested node_modules
const licences = new Set();
while (queue.length) {
  const rel = queue.pop();
  if (done.has(rel)) continue;
  done.add(rel);
  const root = rel.split("/")[0];
  let text = lf(path.join(REPO, rel)); // the same bytes from any checkout
  text = text.replace(/(["'])@noble\/([a-z-]+\/[A-Za-z0-9_./-]+)\1/g, (all, q, spec) => {
    const target = `${root}/node_modules/@noble/${spec}`;
    if (!fs.existsSync(path.join(REPO, target))) throw Error(`${rel}: ${spec} is not installed`);
    queue.push(target);
    licences.add(target.split("/").slice(0, 4).join("/") + "/LICENSE");
    let to = posix(path.relative(path.dirname(shipped(rel)), shipped(target)));
    if (!to.startsWith(".")) to = "./" + to;
    return q + to + q;
  });
  for (const m of text.matchAll(/["'](\.{1,2}\/[A-Za-z0-9_./-]+\.m?js)["']/g)) {
    const target = posix(path.join(path.dirname(rel), m[1]));
    if (/^(shielded-core|privacy-research)\//.test(target) && fs.existsSync(path.join(REPO, target))) queue.push(target);
  }
  write("node/" + shipped(rel), text);
}
write("node/package.json", '{ "type": "module" }\n');
for (const l of licences) if (fs.existsSync(path.join(REPO, l))) write("node/" + shipped(l), lf(path.join(REPO, l)));
await import("../wallet-business/build.mjs"); // the platform connector the app can save
const ui = {};
for (const name of fs.readdirSync(path.join(HERE, "ui"))) {
  const data = Buffer.from(lf(path.join(HERE, "ui", name)));
  write("ui/" + name, data);
  ui[name] = createHash("sha256").update(data).digest("hex");
}
const torExe = path.join(HERE, "vendor-tor", "tor.exe");
if (!fs.existsSync(torExe)) throw Error("Run node wallet-desktop/fetch-tor.mjs first");
fs.writeFileSync(path.join(HERE, "release-pin.json"), JSON.stringify({ releaseHash, ui, torSha256: createHash("sha256").update(fs.readFileSync(torExe)).digest("hex"), torVersion: fs.readFileSync(path.join(HERE, "vendor-tor", "version.txt"), "utf8").trim() }) + String.fromCharCode(10));
console.log(`Staged wallet release ${releaseHash.slice(0, 16)}, ${done.size} node files, ${Object.keys(ui).length} app files`);
