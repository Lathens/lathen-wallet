// Wallet records on disk. Everything the wallet stores is already encrypted under the password
// (vault) or the phrase (state); each file is wrapped once more by the operating system's
// keychain (`cipher`: Electron safeStorage, DPAPI on Windows), so a copied file opens neither on
// another computer nor for another user. Writes are atomic and keep the previous version.
import fs from "node:fs";
import path from "node:path";

const KEY = /^(vault|state(:[1-9])?|records|active|settings|fails)$/;
const MAX_BYTES = 64 * 1024 * 1024;

export function createStore(dir, cipher) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = (key) => {
    if (typeof key !== "string" || !KEY.test(key)) throw Error("Unknown record");
    return path.join(dir, key.replace(":", "-") + ".rec");
  };
  const decode = (bytes) => {
    const tag = bytes.subarray(0, 4).toString("latin1");
    if (tag === "LKC1") return JSON.parse(cipher.decrypt(bytes.subarray(4)));
    if (tag === "LPL1") return JSON.parse(bytes.subarray(4).toString("utf8"));
    throw Error("not a wallet record");
  };
  return {
    get(key) {
      const f = file(key);
      let first = null;
      for (const candidate of [f, f + ".old"]) {
        if (!fs.existsSync(candidate)) continue;
        try {
          return decode(fs.readFileSync(candidate));
        } catch (e) {
          first ??= e;
        }
      }
      if (first) throw Error(`The stored ${key} record cannot be read on this computer or user account. Restore from your 24 words`);
      return undefined;
    },
    put(key, value) {
      const f = file(key), text = JSON.stringify(value);
      if (text === undefined || text.length > MAX_BYTES) throw Error("Record missing or too large");
      const body = cipher.available() ? Buffer.concat([Buffer.from("LKC1"), cipher.encrypt(text)]) : Buffer.concat([Buffer.from("LPL1"), Buffer.from(text)]);
      const tmp = f + ".tmp", fd = fs.openSync(tmp, "w", 0o600);
      try {
        fs.writeSync(fd, body);
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
      if (fs.existsSync(f)) fs.copyFileSync(f, f + ".old");
      fs.renameSync(tmp, f);
    },
    del(key) {
      const f = file(key);
      for (const x of [f, f + ".old", f + ".tmp"]) fs.rmSync(x, { force: true });
    },
  };
}
