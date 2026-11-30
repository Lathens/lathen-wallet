// Builds the platform connector as one folder and one zip with no dependencies: the connector plus
// the released wallet core (wallet-web/lib and vendor, checked by wallet-web/tools/vendor.mjs).
//   node wallet-business/build.mjs   -> wallet-business/dist/lathen-connector(.zip)
import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { deflateRawSync, crc32 } from "node:zlib";

const HERE = path.dirname(fileURLToPath(import.meta.url)), WEB = path.join(HERE, "..", "wallet-web"), OUT = path.join(HERE, "dist", "lathen-connector");
const { check } = await import("../wallet-web/tools/vendor.mjs");
if (!check().ok) throw Error("wallet-web is stale: run node wallet-web/tools/vendor.mjs");
const files = new Map(), read = (f) => fs.readFileSync(f, "utf8").replace(/\r\n/g, "\n");
for (const f of ["connector.mjs", "server.mjs"]) files.set(f, read(path.join(HERE, f)).replace('"@core/index.mjs"', '"./lib/js/wallet-core/index.mjs"').replace('"@codec"', '"./lib/js/v5-codec.mjs"'));
files.set("README.md", read(path.join(HERE, "README.md")));
files.set("genesis.json", read(path.join(WEB, "config", "genesis.json")));
files.set("package.json", JSON.stringify({ name: "lathen-connector", version: "1.0.0", private: true, type: "module", engines: { node: ">=20" }, scripts: { start: "node server.mjs" } }, null, 2) + "\n");
const walk = (dir, rel) => {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const r = rel + "/" + e.name;
    if (e.isDirectory()) walk(path.join(dir, e.name), r);
    else files.set(r, read(path.join(dir, e.name)));
  }
};
walk(path.join(WEB, "lib"), "lib");
walk(path.join(WEB, "vendor", "@noble"), "vendor/@noble");
fs.rmSync(path.join(HERE, "dist"), { recursive: true, force: true });
for (const [f, text] of files) {
  fs.mkdirSync(path.dirname(path.join(OUT, f)), { recursive: true });
  fs.writeFileSync(path.join(OUT, f), text);
}
// A plain zip (deflate, fixed timestamps): the same sources give the same bytes.
const parts = [], central = [];
let at = 0;
for (const [f, text] of [...files].sort(([a], [b]) => (a < b ? -1 : 1))) {
  const name = Buffer.from("lathen-connector/" + f), data = Buffer.from(text), z = deflateRawSync(data, { level: 9 }), head = Buffer.alloc(26);
  head.writeUInt16LE(20, 0);
  head.writeUInt16LE(0x800, 2);
  head.writeUInt16LE(8, 4);
  head.writeUInt32LE(0x21 << 16, 6);
  head.writeUInt32LE(crc32(data), 10);
  head.writeUInt32LE(z.length, 14);
  head.writeUInt32LE(data.length, 18);
  head.writeUInt16LE(name.length, 22);
  parts.push(Buffer.from("PK\x03\x04", "latin1"), head, name, z);
  const tail = Buffer.alloc(14);
  tail.writeUInt32LE(at, 10);
  central.push(Buffer.from("PK\x01\x02", "latin1"), Buffer.from([20, 0]), head, tail, name);
  at += 30 + name.length + z.length;
}
const dir = Buffer.concat(central), end = Buffer.alloc(22);
end.write("PK\x05\x06", 0, "latin1");
end.writeUInt16LE(files.size, 8);
end.writeUInt16LE(files.size, 10);
end.writeUInt32LE(dir.length, 12);
end.writeUInt32LE(at, 16);
const zip = Buffer.concat([...parts, dir, end]);
fs.writeFileSync(path.join(HERE, "dist", "lathen-connector.zip"), zip);
console.log(`lathen-connector.zip: ${files.size} files, ${(zip.length / 1024).toFixed(0)} KB, sha256 ${createHash("sha256").update(zip).digest("hex")}`);
