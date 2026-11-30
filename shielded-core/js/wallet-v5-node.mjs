// The downloadable v5 wallet: the SAME core as the web wallet (js/wallet-core/), with a
// file-based encrypted store. The same 24 words restore the same keys and notes in either.
//
// Store directory:
//   wallet-v5.json   public metadata: format, walletId, name, createdAt
//   vault.json       the phrase's entropy under the passphrase (wallet-core/vault.mjs format,
//                    PBKDF2-SHA-256 600 000 iterations -> AES-256-GCM; identical to the web vault)
//   state.json       notes, witnesses, operations under the phrase-derived storage key
// Every write is a temp file + fsync + rename, so a crash leaves the old or the new document.
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import {
  generatePhrase, phraseToEntropy, keysFromPhrase, unlockWallet, makeHttp, createProverAdapter, platformRandom, vault, receivingKeyFromPhrase,
} from "./wallet-core/index.mjs";
import { sealGenesisNote } from "./wallet-core/note.mjs";

export const STORE_FORMAT = "lathen-wallet-store/v5";
export const FILES = Object.freeze({ meta: "wallet-v5.json", vault: "vault.json", state: "state.json" });

function writeAtomic(file, text) {
  const tmp = `${file}.${process.pid}.${Date.now()}.tmp`;
  const fd = fs.openSync(tmp, "wx", 0o600);
  try {
    fs.writeSync(fd, text);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, file);
}
/** Storage adapter for the core: one JSON file per key in the store directory. */
export function fileStorage(directory) {
  const file = (key) => {
    if (!/^[a-z][a-z0-9-]{0,31}$/.test(key)) throw Error("bad storage key");
    return path.join(directory, `${key}.json`);
  };
  return {
    get: async (key) => (fs.existsSync(file(key)) ? JSON.parse(fs.readFileSync(file(key), "utf8")) : undefined),
    put: async (key, value) => writeAtomic(file(key), JSON.stringify(value)),
    del: async (key) => fs.rmSync(file(key), { force: true }),
  };
}
function emptyDir(directory) {
  if (fs.existsSync(directory) && fs.readdirSync(directory).length) throw Error(`${directory} is not empty; nothing was written`);
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
}
/**
 * Creates a store. Without `phrase` a fresh one is generated from the OS CSPRNG and returned
 * ONCE to the caller (who shows it to the user). With `phrase` it restores that wallet.
 */
export async function createStoreV5({ directory, passphrase, phrase = null, name = "", iterations, records = null }) {
  const words = phrase ?? generatePhrase(platformRandom);
  phraseToEntropy(words);
  emptyDir(directory);
  const keys = await keysFromPhrase(words),
    record = await vault.createVault({ phrase: words, password: passphrase, walletId: keys.walletId, random: platformRandom, ...(iterations ? { iterations } : {}) });
  writeAtomic(path.join(directory, FILES.vault), JSON.stringify(record, null, 1));
  writeAtomic(path.join(directory, FILES.meta), JSON.stringify({ format: STORE_FORMAT, walletId: keys.walletId, name: String(name).slice(0, 64), createdAt: new Date().toISOString() }, null, 1));
  if (records) writeAtomic(path.join(directory, "records.json"), JSON.stringify(records));
  return { walletId: keys.walletId, phrase: phrase ? null : words };
}
export function readMeta(directory) {
  const file = path.join(directory, FILES.meta);
  if (!fs.existsSync(file)) throw Error(`No v5 wallet store in ${directory}`);
  const meta = JSON.parse(fs.readFileSync(file, "utf8"));
  if (meta.format !== STORE_FORMAT) throw Error("Not a v5 wallet store");
  return meta;
}
/** The phrase of a store (passphrase required). */
export async function openPhrase(directory, passphrase) {
  readMeta(directory);
  return vault.openVault(JSON.parse(fs.readFileSync(path.join(directory, FILES.vault), "utf8")), passphrase);
}
/**
 * The v5 prover for the Node wallet: the wasm module's JS wrapper, loaded from a path the
 * operator names (LATHEN_V5_PROVER or `--prover`). Without one, every proving operation is
 * refused with a clear message; synchronisation and reads still work.
 */
export async function loadProver(modulePath) {
  if (!modulePath)
    return {
      info: () => ({ real: false, missing: true }),
      prove: async () => {
        throw Error("The v5 prover module is not installed in this wallet yet; set LATHEN_V5_PROVER to its JavaScript wrapper");
      },
      verify: async () => false,
    };
  const mod = await import(pathToFileURL(path.resolve(modulePath)).href);
  // The staged wrapper (staging/v5/js/lathen-v5.mjs) exports init(), which loads its wasm build;
  // its prove()/info() refuse until then.
  if (typeof mod.init === "function") await mod.init();
  return createProverAdapter(mod.default ?? mod);
}
/** Opens the wallet of a store on a genesis document. */
export async function openWalletV5({ directory, passphrase, genesis, nodeUrl, prover, fetchImpl, name }) {
  const meta = readMeta(directory),
    words = await openPhrase(directory, passphrase),
    recordsFile = path.join(directory, "records.json"),
    records = fs.existsSync(recordsFile) && !fs.existsSync(path.join(directory, FILES.state)) ? JSON.parse(fs.readFileSync(recordsFile, "utf8")) : null;
  const session = await unlockWallet({ phrase: words, genesis, storage: fileStorage(directory), http: makeHttp(fetchImpl), prover: prover ?? (await loadProver(process.env.LATHEN_V5_PROVER)), nodeUrl, name: name ?? meta.name, records });
  if (records) fs.rmSync(recordsFile, { force: true });
  return session;
}
/**
 * For js/launch-v5-init.mjs --seal-module <absolute path of this file>: seals a genesis note in
 * this wallet's format (wallet-core/note.mjs sealGenesisNote) with the OS CSPRNG.
 */
export const sealNote = (args) => sealGenesisNote(args, platformRandom);
export const exportReceivingKey = async (directory, passphrase) => receivingKeyFromPhrase(await openPhrase(directory, passphrase));
