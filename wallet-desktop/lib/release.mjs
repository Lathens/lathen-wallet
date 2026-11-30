// The wallet's own files: exactly those listed in release.json, each checked against its SHA-256,
// and the list checked against the release hash pinned when the app was built. Nothing else is
// ever served to the window, and a changed file stops the app.
import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";

const sha256 = (data) => createHash("sha256").update(data).digest("hex");
const TEXT = /\.(html|js|mjs|css|json|svg|txt)$|LICENSE$/;

/** Map of path -> bytes. Throws if anything is missing, changed, or not the pinned release. */
export function loadRelease(root, pin) {
  const manifest = JSON.parse(fs.readFileSync(path.join(root, "release.json"), "utf8"));
  if (manifest.format !== "lathen-web-wallet-release/1") throw Error("The wallet's file list is not readable");
  const entries = Object.entries(manifest.files).sort(([a], [b]) => (a < b ? -1 : 1));
  const hash = sha256(entries.map(([file, h]) => `${h}  ${file}\n`).join(""));
  if (hash !== manifest.releaseHash || (pin && hash !== pin)) throw Error("The wallet's file list is not the released one");
  const files = new Map();
  for (const [file, want] of entries) {
    if (file.split("/").some((p) => p === "" || p.startsWith(".")) || path.isAbsolute(file)) throw Error(`Unexpected file name ${file}`);
    let data = fs.readFileSync(path.join(root, file));
    if (TEXT.test(file) && sha256(data) !== want) data = Buffer.from(data.toString("utf8").replace(/\r\n/g, "\n")); // a Windows checkout
    if (sha256(data) !== want) throw Error(`${file} was changed`);
    files.set(file, data);
  }
  return { files, releaseHash: hash };
}
