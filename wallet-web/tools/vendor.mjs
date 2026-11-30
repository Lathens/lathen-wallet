#!/usr/bin/env node
// Regenerates (default) or checks (--check) the files the web wallet serves but does not author:
//
//   lib/js/…           the shared wallet core and the v5 codec from shielded-core/js/
//   vendor/@noble/…    the exact files of the pinned @noble packages the core needs, copied
//                      from shielded-core/node_modules (versions from its package-lock.json)
//
// Bare specifiers ("@noble/hashes/sha2.js") are rewritten to relative paths: module Web Workers
// do not use import maps, and the key worker loads the core directly. Nothing else in a file is
// changed. Then every served file is hashed into release.json (SHA-256 per file and one release
// hash over the list), and the integrity attribute (SHA-384) of each page's entry script is
// stamped into the HTML. `--check` regenerates everything in memory and fails on any difference,
// so a hand-edited or stale copy cannot be served unnoticed. No network access.
import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";

const WEB = path.resolve(fileURLToPath(new URL("..", import.meta.url)));
const CORE = path.resolve(WEB, "..", "shielded-core");
const MODULES = path.join(CORE, "node_modules");
const CORE_FILES = ["js/v5-codec.mjs", "js/poseidon2-koalabear.mjs", "js/sha256.mjs", ...fs.readdirSync(path.join(CORE, "js", "wallet-core")).filter((f) => f.endsWith(".mjs")).map((f) => `js/wallet-core/${f}`)];
const PAGES = ["index.html", "embed.html", "popup.html"];
// The staged v5 prover (shielded-core/staging/v5, owned by the proof work). Override the source
// directory with LATHEN_V5_PROVER_DIR; the pins never change without an edit here.
const PROVER_SOURCE = process.env.LATHEN_V5_PROVER_DIR ? path.resolve(process.env.LATHEN_V5_PROVER_DIR) : path.join(CORE, "staging", "v5");
export const PROVER_PINS = Object.freeze({
  "js/lathen-v5.mjs": "dc54e113c7a4727ba3c3d7d64bc2821be6e9318d88005dc8bd9c6f453f15ad48",
  "pkg/lathen_stark_v5.js": "99941e69071e6270995363e24326639b47284fa8c9f8d2f7f46be4792024b29b",
  "pkg/lathen_stark_v5_bg.wasm": "849d0592795472ab65b72c4e20594c7adbc5c86e44037fe8ff22dd38127a5ec1",
});
const SERVED_DIRS = ["src", "lib", "vendor", "config", "assets"];

const sha = (algo, data) => createHash(algo).update(data).digest();
const posix = (p) => p.split(path.sep).join("/");
const IMPORT = /^(\s*(?:import|export)\b[^;]*?\bfrom\s*|\s*import\s*)(['"])([^'"]+)\2/gm;

function nobleFile(spec) {
  const m = /^@noble\/([a-z-]+)\/(.+)$/.exec(spec);
  if (!m) throw Error(`unexpected bare import ${spec}`);
  return { pkg: m[1], file: m[2], src: path.join(MODULES, "@noble", m[1], m[2]), out: `vendor/@noble/${m[1]}/${m[2]}` };
}
/** Rewrites imports of `text` (served at `outRel`) and returns [text, dependencies]. */
function rewrite(text, outRel, srcAbs) {
  const deps = [];
  const out = text.replace(IMPORT, (all, head, q, spec) => {
    let targetOut;
    if (spec.startsWith("@noble/")) {
      const f = nobleFile(spec);
      deps.push(f);
      targetOut = f.out;
    } else if (spec.startsWith(".")) {
      if (outRel.startsWith("vendor/")) {
        const abs = path.resolve(path.dirname(srcAbs), spec),
          rel = posix(path.relative(path.join(MODULES, "@noble"), abs)),
          [pkg, ...rest] = rel.split("/");
        deps.push({ pkg, file: rest.join("/"), src: abs, out: `vendor/@noble/${rel}` });
      }
      return all; // relative imports keep their meaning in the copied layout
    } else if (spec.startsWith("node:")) throw Error(`${outRel}: Node-only import ${spec} cannot be served to a browser`);
    else throw Error(`${outRel}: unexpected import ${spec}`);
    let rel = posix(path.relative(path.dirname(outRel), targetOut));
    if (!rel.startsWith(".")) rel = "./" + rel;
    return head + q + rel + q;
  });
  return [out, deps];
}
export function generate() {
  const files = new Map(); // outRel -> Buffer
  const queue = [];
  for (const f of CORE_FILES) {
    const src = path.join(CORE, f),
      outRel = `lib/${f}`,
      [text, deps] = rewrite(fs.readFileSync(src, "utf8").replace(/\r\n/g, "\n"), outRel, src);
    files.set(outRel, Buffer.from(text));
    queue.push(...deps);
  }
  const versions = {};
  while (queue.length) {
    const d = queue.shift();
    if (files.has(d.out)) continue;
    const [text, deps] = rewrite(fs.readFileSync(d.src, "utf8").replace(/\r\n/g, "\n"), d.out, d.src);
    files.set(d.out, Buffer.from(text));
    queue.push(...deps);
    if (!versions[d.pkg]) {
      versions[`@noble/${d.pkg}`] = JSON.parse(fs.readFileSync(path.join(MODULES, "@noble", d.pkg, "package.json"), "utf8")).version;
      versions[d.pkg] = true;
      files.set(`vendor/@noble/${d.pkg}/LICENSE`, Buffer.from(fs.readFileSync(path.join(MODULES, "@noble", d.pkg, "LICENSE"), "utf8").replace(/\r\n/g, "\n")));
    }
  }
  for (const k of Object.keys(versions)) if (!k.startsWith("@")) delete versions[k];
  // The v5 prover/verifier (WebAssembly) from the proof work's staged build, byte-identical,
  // accepted only with the pinned hashes (a different build must be pinned here on purpose).
  for (const [rel, pin] of Object.entries(PROVER_PINS)) {
    // Without the staged sources (another checkout) the vendored copy itself must match the pin.
    const src = path.join(PROVER_SOURCE, rel),
      data = fs.readFileSync(fs.existsSync(src) ? src : path.join(WEB, "vendor", "lathen-v5", rel));
    const got = sha("sha256", data).toString("hex");
    if (got !== pin) throw Error(`${rel}: SHA-256 ${got} is not the pinned ${pin}`);
    files.set(`vendor/lathen-v5/${rel}`, data);
  }
  versions["lathen-v5 prover"] = PROVER_PINS["pkg/lathen_stark_v5_bg.wasm"];
  // Pages: stamp the integrity of each entry module.
  for (const page of PAGES) {
    const file = path.join(WEB, page);
    let html = fs.readFileSync(file, "utf8").replace(/\r\n/g, "\n");
    html = html.replace(/<script type="module" src="([^"]+)"(?: integrity="[^"]*")?><\/script>/g, (all, src) => {
      const body = fs.readFileSync(path.join(WEB, src), "utf8").replace(/\r\n/g, "\n");
      return `<script type="module" src="${src}" integrity="sha384-${sha("sha384", body).toString("base64")}"></script>`;
    });
    files.set(page, Buffer.from(html));
  }
  // Release manifest over every served file (authored ones included).
  const listed = new Map(files);
  for (const dir of SERVED_DIRS) {
    const walk = (d) => {
      if (!fs.existsSync(d)) return;
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        const abs = path.join(d, e.name), rel = posix(path.relative(WEB, abs));
        if (e.isDirectory()) walk(abs);
        else if (!listed.has(rel)) listed.set(rel, Buffer.from(fs.readFileSync(abs, "utf8").replace(/\r\n/g, "\n")));
      }
    };
    walk(path.join(WEB, dir));
  }
  for (const f of ["styles.css"]) if (!listed.has(f)) listed.set(f, Buffer.from(fs.readFileSync(path.join(WEB, f), "utf8").replace(/\r\n/g, "\n")));
  const entries = [...listed.keys()].filter((k) => k !== "release.json").sort().map((k) => [k, sha("sha256", listed.get(k)).toString("hex")]);
  const manifest = { format: "lathen-web-wallet-release/1", packages: versions, files: Object.fromEntries(entries), releaseHash: sha("sha256", entries.map(([k, h]) => `${h}  ${k}\n`).join("")).toString("hex") };
  files.set("release.json", Buffer.from(JSON.stringify(manifest, null, 1) + "\n"));
  return { files, manifest };
}

const norm = (b) => b.toString("utf8").replace(/\r\n/g, "\n");
export function check() {
  const { files, manifest } = generate(),
    problems = [];
  for (const [rel, data] of files) {
    const abs = path.join(WEB, rel);
    if (!fs.existsSync(abs)) problems.push(`missing ${rel}`);
    else if (rel.endsWith(".wasm") ? !fs.readFileSync(abs).equals(data) : norm(fs.readFileSync(abs)) !== norm(data)) problems.push(`differs ${rel}`);
  }
  for (const dir of ["lib", "vendor"]) {
    const walk = (d) => {
      for (const e of fs.existsSync(d) ? fs.readdirSync(d, { withFileTypes: true }) : []) {
        const abs = path.join(d, e.name), rel = posix(path.relative(WEB, abs));
        if (e.isDirectory()) walk(abs);
        else if (!files.has(rel)) problems.push(`unexpected ${rel}`);
      }
    };
    walk(path.join(WEB, dir));
  }
  return { ok: problems.length === 0, problems, releaseHash: manifest.releaseHash };
}

const entry = process.argv[1] && path.resolve(process.argv[1]).toLowerCase() === fileURLToPath(import.meta.url).toLowerCase();
if (entry) {
  if (process.argv.includes("--check")) {
    const r = check();
    if (!r.ok) {
      console.error("The served copies are stale or edited by hand:\n  " + r.problems.join("\n  ") + "\nRun: node wallet-web/tools/vendor.mjs");
      process.exit(1);
    }
    console.log(`Vendored and copied files match their sources. Release ${r.releaseHash}`);
  } else {
    // Generate first: without the staged prover sources the pinned vendored copy is the input.
    const { files } = generate();
    for (const dir of ["lib", "vendor"]) fs.rmSync(path.join(WEB, dir), { recursive: true, force: true });
    for (const [rel, data] of files) {
      fs.mkdirSync(path.dirname(path.join(WEB, rel)), { recursive: true });
      fs.writeFileSync(path.join(WEB, rel), data);
    }
    // The pages' stamped integrity depends on src/; the release hash covers everything.
    const again = generate();
    fs.writeFileSync(path.join(WEB, "release.json"), again.files.get("release.json"));
    console.log(`Wrote ${files.size} files. Release ${again.manifest.releaseHash}`);
  }
}
