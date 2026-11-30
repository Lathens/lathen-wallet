// Downloads the Tor Expert Bundle for Windows and unpacks tor.exe into vendor-tor/. The archive is
// accepted only with the SHA-256 below, taken from a download whose OpenPGP signature by the Tor
// Browser Developers (EF6E 286D DA85 EA2A 4BA7 DE68 4E2C 6E87 9329 8290) was verified.
//   node wallet-desktop/fetch-tor.mjs [already downloaded archive]
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

export const TOR_VERSION = "16.0.3";
const SHA256 = "b70cabe2b93b5b1fd144466e42afaabe7a1a470228912657b3b5776e9cb7a9f1";
const NAME = `tor-expert-bundle-windows-x86_64-${TOR_VERSION}.tar.gz`;
const HERE = path.dirname(fileURLToPath(import.meta.url)), OUT = path.join(HERE, "vendor-tor");
const data = process.argv[2] ? fs.readFileSync(process.argv[2]) : Buffer.from(await (await fetch(`https://dist.torproject.org/torbrowser/${TOR_VERSION}/${NAME}`)).arrayBuffer());
const got = createHash("sha256").update(data).digest("hex");
if (got !== SHA256) throw Error(`The Tor archive has SHA-256 ${got}, not the pinned one`);
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "lathen-tor-"));
fs.writeFileSync(path.join(tmp, "tor.tgz"), data);
execFileSync(process.platform === "win32" ? path.join(process.env.SystemRoot, "System32", "tar.exe") : "tar", ["-xzf", "tor.tgz"], { cwd: tmp });
fs.rmSync(OUT, { recursive: true, force: true });
fs.mkdirSync(OUT, { recursive: true });
fs.copyFileSync(path.join(tmp, "tor", "tor.exe"), path.join(OUT, "tor.exe"));
for (const f of fs.readdirSync(path.join(tmp, "docs"))) if (/^(tor|openssl|libevent|zlib)\.txt$/.test(f)) fs.copyFileSync(path.join(tmp, "docs", f), path.join(OUT, "LICENSE-" + f));
fs.writeFileSync(path.join(OUT, "version.txt"), TOR_VERSION + "\n");
fs.rmSync(tmp, { recursive: true, force: true });
console.log(`Tor bundle ${TOR_VERSION} ready in vendor-tor/`);
