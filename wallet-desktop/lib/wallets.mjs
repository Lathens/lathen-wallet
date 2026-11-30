// Several wallets on one computer: each is a folder under wallets/ with its own records. The name
// shown to the person is in wallet.json (not secret); the folder name is a fixed random id.
import fs from "node:fs";
import path from "node:path";
import { randomBytes } from "node:crypto";
import { createStore } from "./store.mjs";

const ID = /^[a-z0-9]{12}$/;
export function createWallets(root, cipher) {
  const dir = path.join(root, "wallets");
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const at = (id) => {
    if (!ID.test(String(id))) throw Error("Unknown wallet");
    return path.join(dir, id);
  };
  const metaFile = (id) => path.join(at(id), "wallet.json");
  const readMeta = (id) => {
    try {
      return JSON.parse(fs.readFileSync(metaFile(id), "utf8"));
    } catch {
      return {};
    }
  };
  const writeMeta = (id, meta) => fs.writeFileSync(metaFile(id), JSON.stringify(meta));
  const cleanName = (v) => {
    const name = String(v ?? "").replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, 40);
    if (!name) throw Error("Give the wallet a name");
    return name;
  };
  const has = (id) => fs.existsSync(path.join(at(id), "vault.rec")) || fs.existsSync(path.join(at(id), "vault.rec.old"));
  // The first desktop release kept one wallet in wallet/: it becomes the first of several.
  const old = path.join(root, "wallet");
  if (fs.existsSync(path.join(old, "vault.rec"))) {
    const id = randomBytes(8).toString("hex").slice(0, 12);
    fs.renameSync(old, path.join(dir, id));
    writeMeta(id, { name: "My wallet", createdAt: Date.now() });
  }
  return {
    dir,
    list: () => fs.readdirSync(dir).filter((id) => ID.test(id) && has(id)).map((id) => ({ id, name: readMeta(id).name ?? "Wallet", openedAt: readMeta(id).openedAt ?? 0 })).sort((a, b) => b.openedAt - a.openedAt),
    /** A folder for a wallet being made; it appears in the list once it has a vault. */
    create(name) {
      const id = randomBytes(8).toString("hex").slice(0, 12);
      fs.mkdirSync(at(id), { mode: 0o700 });
      writeMeta(id, { name: cleanName(name), createdAt: Date.now() });
      return id;
    },
    open: (id) => {
      if (!fs.existsSync(at(id))) throw Error("Unknown wallet");
      return createStore(at(id), cipher);
    },
    touch: (id) => writeMeta(id, { ...readMeta(id), openedAt: Date.now() }),
    name: (id) => readMeta(id).name ?? "Wallet",
    rename: (id, name) => writeMeta(id, { ...readMeta(id), name: cleanName(name) }),
    /** Removes the folder of a wallet that no longer has a vault (after the wallet itself erased it). */
    discard(id) {
      if (fs.existsSync(at(id)) && !has(id)) fs.rmSync(at(id), { recursive: true, force: true });
    },
    sweep() {
      for (const id of fs.readdirSync(dir)) if (ID.test(id)) this.discard(id);
    },
  };
}
