// Statement v4 wallet: keys, the store on disk, the public receiving card and backups.
//
// One store holds ONE party. Its secrets are
//   ask        32 bytes   spend authorisation secret (FORMAT.md 3.1)
//   nk         32 bytes   nullifier key: detects spends, cannot spend
//   kemSecret  ML-KEM-1024 secret key: opens note envelopes
//   storeKey   32 bytes   encrypts the wallet's own state file
// and the public values owner = TH("Lathen/v4/owner", ask ‖ nk) and kemPublic.
//
// At rest the key file is encrypted with a passphrase: scrypt (N = 2^17, r = 8, p = 1)
// derives a 256-bit key for AES-256-GCM, the construction js/wallet-backup.mjs uses. The
// header is authenticated. The wallet's state file (notes, pending operations) is encrypted
// with `storeKey`, so nothing in the store directory is readable without the passphrase.
//
// DEV-ONLY mode: `devUnencrypted: true` writes the keys in the clear, labelled as such in
// the file. It exists for automated tests. A store created that way opens only when the
// same explicit flag is given again; a normal store never opens without its passphrase.
//
// Errors raised here never contain a passphrase, a key or decrypted content.
import fs from "node:fs";
import path from "node:path";
import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
  scryptSync,
  timingSafeEqual,
} from "node:crypto";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { canonical } from "./primitives.mjs";
import { ownerOf, addressCheck } from "./v4-codec.mjs";
import { validateGenesisV4, genesisHashV4 } from "./v4-genesis.mjs";

export const STORE_FORMAT_V4 = "lathen-wallet-v4-store",
  KEYS_FORMAT_V4 = "lathen-wallet-v4-keys",
  STATE_FORMAT_V4 = "lathen-wallet-v4-state",
  BACKUP_FORMAT_V4 = "lathen-wallet-v4-backup",
  CARD_TYPE_V4 = "Lathen/receiving-card/v4",
  CARD_PREFIX_V4 = "lathen-card-v4.",
  STORE_VERSION_V4 = 1,
  DEV_UNENCRYPTED_LABEL = "DEV-ONLY-UNENCRYPTED-KEYS-NOT-FOR-FUNDS",
  DEFAULT_SCRYPT_V4 = Object.freeze({ N: 2 ** 17, r: 8, p: 1 }),
  MIN_PASSPHRASE_V4 = 12,
  KEM_PUBLIC_BYTES = 1568,
  KEM_SECRET_BYTES = 3168,
  MAX_SEALED_BYTES = 64 * 1024 * 1024;
export const STORE_FILES_V4 = Object.freeze({
  meta: "wallet-v4.json",
  keys: "keys-v4.json",
  state: "state-v4.json",
});
const WRONG = "Could not decrypt: wrong passphrase, or the file was modified",
  NAME = /^[A-Za-z][A-Za-z0-9_-]{0,31}$/,
  HEX32 = /^[0-9a-f]{64}$/;

// ---- passphrase sealing (scrypt + AES-256-GCM) ------------------------------------------
function passphraseBytes(passphrase) {
  if (typeof passphrase !== "string" || !passphrase.length) throw Error("A passphrase is required");
  return Buffer.from(passphrase.normalize("NFKC"), "utf8");
}
function checkScrypt({ N, r, p } = {}) {
  // Bounds refuse a hostile file that demands absurd work and parameters weaker than this
  // tool ever writes (the test suite uses the 2^15 floor to stay fast).
  if (
    !Number.isSafeInteger(N) ||
    N < 2 ** 15 ||
    N > 2 ** 20 ||
    (N & (N - 1)) !== 0 ||
    r !== 8 ||
    !Number.isSafeInteger(p) ||
    p < 1 ||
    p > 4
  )
    throw Error("Unsupported or unsafe key-derivation parameters");
  return { N, r, p };
}
function deriveKey(passphrase, salt, { N, r, p }) {
  const secret = passphraseBytes(passphrase);
  try {
    return scryptSync(secret, salt, 32, { N, r, p, maxmem: 256 * N * r + 32 * 1024 * 1024 });
  } finally {
    secret.fill(0);
  }
}
function b64(value, length, what) {
  const decoded = typeof value === "string" ? Buffer.from(value, "base64") : null;
  if (!decoded || (length !== null && decoded.length !== length) || decoded.toString("base64") !== value)
    throw Error(`${what} is malformed`);
  return decoded;
}
const HEADER_KEYS = ["format", "version", "kdf", "cipher", "meta"];
const headerAad = (doc) => Buffer.from(canonical(Object.fromEntries(HEADER_KEYS.map((k) => [k, doc[k]]))));

/** Encrypts `payload` (JSON) under a passphrase. `meta` is authenticated but NOT secret. */
export function sealWithPassphrase(format, payload, passphrase, { scrypt, meta = {} } = {}) {
  if (passphraseBytes(passphrase).length < MIN_PASSPHRASE_V4)
    throw Error(`The passphrase must be at least ${MIN_PASSPHRASE_V4} characters; use several random words`);
  const params = checkScrypt({ ...DEFAULT_SCRYPT_V4, ...scrypt }),
    salt = randomBytes(32),
    nonce = randomBytes(12),
    doc = {
      format,
      version: STORE_VERSION_V4,
      kdf: { name: "scrypt", ...params, keyBytes: 32, salt: salt.toString("base64") },
      cipher: { name: "aes-256-gcm", nonce: nonce.toString("base64") },
      meta,
    },
    key = deriveKey(passphrase, salt, params),
    plain = Buffer.from(JSON.stringify(payload));
  try {
    const cipher = createCipheriv("aes-256-gcm", key, nonce);
    cipher.setAAD(headerAad(doc));
    const ciphertext = Buffer.concat([cipher.update(plain), cipher.final()]);
    return { ...doc, ciphertext: ciphertext.toString("base64"), tag: cipher.getAuthTag().toString("base64") };
  } finally {
    key.fill(0);
    plain.fill(0);
  }
}
/** Authenticates and decrypts a document made by sealWithPassphrase. Fails closed. */
export function openWithPassphrase(format, doc, passphrase) {
  if (
    !doc ||
    typeof doc !== "object" ||
    doc.format !== format ||
    doc.version !== STORE_VERSION_V4 ||
    Object.keys(doc).sort().join(",") !== [...HEADER_KEYS, "ciphertext", "tag"].sort().join(",") ||
    !doc.kdf ||
    doc.kdf.name !== "scrypt" ||
    doc.kdf.keyBytes !== 32 ||
    Object.keys(doc.kdf).sort().join(",") !== "N,keyBytes,name,p,r,salt" ||
    !doc.cipher ||
    doc.cipher.name !== "aes-256-gcm" ||
    Object.keys(doc.cipher).sort().join(",") !== "name,nonce" ||
    !doc.meta ||
    typeof doc.meta !== "object"
  )
    throw Error("Encrypted file is malformed, unsupported or of a different kind");
  checkScrypt(doc.kdf);
  const salt = b64(doc.kdf.salt, 32, "Encrypted file salt"),
    nonce = b64(doc.cipher.nonce, 12, "Encrypted file nonce"),
    tag = b64(doc.tag, 16, "Encrypted file tag"),
    ciphertext = b64(doc.ciphertext, null, "Encrypted file body"),
    key = deriveKey(passphrase, salt, doc.kdf);
  let plain;
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, nonce);
    decipher.setAAD(headerAad(doc));
    decipher.setAuthTag(tag);
    plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw Error(WRONG);
  } finally {
    key.fill(0);
  }
  try {
    return JSON.parse(plain.toString("utf8"));
  } finally {
    plain.fill(0);
  }
}

// ---- state sealing with the in-memory store key (AES-256-GCM, fresh nonce per write) ------
function sealWithKey(keyHex, label, value) {
  const key = Buffer.from(keyHex, "hex"),
    nonce = randomBytes(12),
    cipher = createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(Buffer.from(label));
  const body = Buffer.concat([cipher.update(Buffer.from(JSON.stringify(value))), cipher.final()]);
  key.fill(0);
  return {
    format: label,
    cipher: "aes-256-gcm",
    nonce: nonce.toString("base64"),
    ciphertext: body.toString("base64"),
    tag: cipher.getAuthTag().toString("base64"),
  };
}
function openWithKey(keyHex, label, doc) {
  if (!doc || doc.format !== label || doc.cipher !== "aes-256-gcm")
    throw Error("Wallet state file is malformed or of a different kind");
  const key = Buffer.from(keyHex, "hex");
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, b64(doc.nonce, 12, "Wallet state nonce"));
    decipher.setAAD(Buffer.from(label));
    decipher.setAuthTag(b64(doc.tag, 16, "Wallet state tag"));
    return JSON.parse(
      Buffer.concat([decipher.update(b64(doc.ciphertext, null, "Wallet state body")), decipher.final()]).toString("utf8"),
    );
  } catch {
    throw Error("Wallet state file could not be decrypted with this store's key");
  } finally {
    key.fill(0);
  }
}

// ---- keys ---------------------------------------------------------------------------------
export function generateKeysV4() {
  const kem = ml_kem1024.keygen();
  return {
    ask: randomBytes(32).toString("hex"),
    nk: randomBytes(32).toString("hex"),
    kemPublic: Buffer.from(kem.publicKey).toString("base64"),
    kemSecret: Buffer.from(kem.secretKey).toString("base64"),
    storeKey: randomBytes(32).toString("hex"),
  };
}
export function validateKeysV4(keys) {
  if (
    !keys ||
    typeof keys !== "object" ||
    Object.keys(keys).sort().join(",") !== "ask,kemPublic,kemSecret,nk,storeKey" ||
    ![keys.ask, keys.nk, keys.storeKey].every((k) => typeof k === "string" && HEX32.test(k)) ||
    keys.ask === keys.nk
  )
    throw Error("Wallet key material has an unexpected shape");
  b64(keys.kemPublic, KEM_PUBLIC_BYTES, "Wallet KEM public key");
  b64(keys.kemSecret, KEM_SECRET_BYTES, "Wallet KEM secret key");
  return keys;
}
/** Public half of a key set. */
export function publicKeysV4(keys) {
  return { owner: ownerOf(keys.ask, keys.nk).toString("hex"), kemPublic: keys.kemPublic };
}

// ---- receiving card (public) ---------------------------------------------------------------
const cardCheck = (chainId, owner, kemPublic) =>
  addressCheck(chainId, 0, owner, Buffer.from(kemPublic, "base64")).toString("hex");
/** The public receiving card: everything a payer needs, nothing that can spend or detect. */
export function makeReceivingCardV4(genesis, name, publicKeys) {
  const card = {
    type: CARD_TYPE_V4,
    chainId: genesis.chainId,
    genesisHash: genesisHashV4(genesis),
    name,
    owner: publicKeys.owner,
    kemPublic: publicKeys.kemPublic,
  };
  card.check = cardCheck(card.chainId, card.owner, card.kemPublic);
  return card;
}
export const encodeReceivingCardV4 = (card) =>
  CARD_PREFIX_V4 + Buffer.from(JSON.stringify(validateReceivingCardV4(card)), "utf8").toString("base64url");
export function validateReceivingCardV4(card) {
  if (
    !card ||
    typeof card !== "object" ||
    Array.isArray(card) ||
    Object.keys(card).sort().join(",") !== "chainId,check,genesisHash,kemPublic,name,owner,type" ||
    card.type !== CARD_TYPE_V4
  )
    throw Error("Receiving card has unexpected or missing fields");
  if (
    typeof card.name !== "string" ||
    !NAME.test(card.name) ||
    !HEX32.test(card.chainId) ||
    !HEX32.test(card.owner) ||
    typeof card.genesisHash !== "string" ||
    !/^[0-9a-f]{128}$/.test(card.genesisHash) ||
    typeof card.check !== "string" ||
    !HEX32.test(card.check)
  )
    throw Error("Receiving card has a malformed field");
  b64(card.kemPublic, KEM_PUBLIC_BYTES, "Receiving card key");
  const expected = Buffer.from(cardCheck(card.chainId, card.owner, card.kemPublic), "hex");
  if (!timingSafeEqual(expected, Buffer.from(card.check, "hex")))
    throw Error("Receiving card check value does not match its contents (damaged or altered card)");
  return card;
}
/** Accepts the text form or the object form. The card must belong to `genesis`. */
export function parseReceivingCardV4(genesis, input) {
  let card = input;
  if (typeof input === "string") {
    const text = input.trim();
    if (text.length > 8192 || !text.startsWith(CARD_PREFIX_V4)) throw Error("This is not a v4 receiving card");
    try {
      card = JSON.parse(Buffer.from(text.slice(CARD_PREFIX_V4.length), "base64url").toString("utf8"));
    } catch {
      throw Error("Receiving card is damaged");
    }
  }
  validateReceivingCardV4(card);
  if (card.chainId !== genesis.chainId || card.genesisHash !== genesisHashV4(genesis))
    throw Error("Receiving card belongs to a different chain");
  return card;
}

// ---- store ---------------------------------------------------------------------------------
function writeAtomic(file, value) {
  const temporary = file + ".tmp-" + randomBytes(6).toString("hex");
  fs.writeFileSync(temporary, JSON.stringify(value), { flag: "wx", mode: 0o600 });
  fs.renameSync(temporary, file);
}
const readJson = (file, what) => {
  if (fs.statSync(file).size > MAX_SEALED_BYTES) throw Error(`${what} is too large`);
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    throw Error(`${what} is not valid JSON`);
  }
};
function storeHandle(directory, genesis, meta, keys, encrypted) {
  const stateFile = path.join(directory, STORE_FILES_V4.state);
  return {
    directory,
    genesis,
    name: meta.name,
    encrypted,
    keys,
    public: publicKeysV4(keys),
    card: () => makeReceivingCardV4(genesis, meta.name, publicKeysV4(keys)),
    /** The wallet's state document, or null when none was written yet. */
    readState() {
      if (!fs.existsSync(stateFile)) return null;
      const doc = readJson(stateFile, "Wallet state file"),
        state = encrypted ? openWithKey(keys.storeKey, STATE_FORMAT_V4, doc) : doc;
      if (
        !state ||
        state.format !== STATE_FORMAT_V4 ||
        state.version !== STORE_VERSION_V4 ||
        state.chainId !== genesis.chainId
      )
        throw Error("Unsupported or foreign v4 wallet state file");
      return state;
    },
    writeState(state) {
      const doc = { format: STATE_FORMAT_V4, version: STORE_VERSION_V4, chainId: genesis.chainId, ...state };
      writeAtomic(stateFile, encrypted ? sealWithKey(keys.storeKey, STATE_FORMAT_V4, doc) : doc);
    },
  };
}
function checkName(name) {
  if (typeof name !== "string" || !NAME.test(name))
    throw Error("Wallet names use 1-32 letters, digits, '-' or '_' and start with a letter");
  return name;
}
function writeStore(directory, genesis, name, keys, { passphrase, devUnencrypted, scrypt }) {
  validateGenesisV4(genesis);
  checkName(name);
  validateKeysV4(keys);
  const dir = path.resolve(directory);
  if (fs.existsSync(dir) && (!fs.statSync(dir).isDirectory() || fs.readdirSync(dir).length !== 0))
    throw Error("Refusing to create a wallet store in a non-empty directory");
  const dev = devUnencrypted === true;
  if (dev && passphrase !== undefined)
    throw Error("Choose either a passphrase or the development-only unencrypted mode, not both");
  const meta = {
      format: STORE_FORMAT_V4,
      version: STORE_VERSION_V4,
      statementVersion: 4,
      chainId: genesis.chainId,
      genesisHash: genesisHashV4(genesis),
      name,
      keyProtection: dev ? DEV_UNENCRYPTED_LABEL : "scrypt/aes-256-gcm",
      created: new Date().toISOString(),
    },
    // Sealed BEFORE anything is written: a weak passphrase leaves no directory behind.
    keyDoc = dev
      ? { format: KEYS_FORMAT_V4, version: STORE_VERSION_V4, protection: DEV_UNENCRYPTED_LABEL, chainId: genesis.chainId, keys }
      : sealWithPassphrase(KEYS_FORMAT_V4, keys, passphrase, { scrypt, meta: { chainId: genesis.chainId, name } });
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, STORE_FILES_V4.keys), JSON.stringify(keyDoc), { flag: "wx", mode: 0o600 });
  fs.writeFileSync(path.join(dir, STORE_FILES_V4.meta), JSON.stringify(meta), { flag: "wx", mode: 0o600 });
  return storeHandle(dir, genesis, meta, keys, !dev);
}
/**
 * Creates a new single-party v4 store with fresh keys in an empty or missing directory.
 * Exactly one of `passphrase` and `devUnencrypted: true` must be given.
 */
// `keys`: key material generated BEFORE the genesis (generateKeysV4), for a wallet that
// receives genesis notes (the XLH treasury): its public half is needed to build the genesis,
// and a store is bound to the finished genesis. Omitted: fresh keys.
export function createStoreV4({ directory, genesis, name, passphrase, devUnencrypted = false, scrypt, keys } = {}) {
  return writeStore(directory, genesis, name, keys ?? generateKeysV4(), { passphrase, devUnencrypted, scrypt });
}
/** Opens an existing store. An encrypted store needs its passphrase; a dev store needs the flag. */
export function openStoreV4({ directory, genesis, passphrase, devUnencrypted = false } = {}) {
  validateGenesisV4(genesis);
  const dir = path.resolve(directory),
    metaFile = path.join(dir, STORE_FILES_V4.meta),
    keyFile = path.join(dir, STORE_FILES_V4.keys);
  if (!fs.existsSync(metaFile) || !fs.existsSync(keyFile)) throw Error("No v4 wallet store in this directory");
  const meta = readJson(metaFile, "Wallet store description");
  if (
    !meta ||
    meta.format !== STORE_FORMAT_V4 ||
    meta.version !== STORE_VERSION_V4 ||
    meta.statementVersion !== 4 ||
    typeof meta.name !== "string" ||
    !NAME.test(meta.name)
  )
    throw Error("Unsupported v4 wallet store");
  if (meta.chainId !== genesis.chainId || meta.genesisHash !== genesisHashV4(genesis))
    throw Error("This wallet store belongs to a different chain");
  const doc = readJson(keyFile, "Wallet key file");
  let keys, encrypted;
  if (doc && doc.protection === DEV_UNENCRYPTED_LABEL) {
    // Fail closed: clear-text keys are never used unless the caller says so explicitly.
    if (devUnencrypted !== true)
      throw Error("This store holds unencrypted development keys; it opens only with the explicit development flag");
    if (doc.format !== KEYS_FORMAT_V4 || doc.chainId !== genesis.chainId) throw Error("Unsupported v4 wallet key file");
    keys = doc.keys;
    encrypted = false;
  } else {
    keys = openWithPassphrase(KEYS_FORMAT_V4, doc, passphrase);
    if (doc.meta.chainId !== genesis.chainId) throw Error("This wallet key file belongs to a different chain");
    encrypted = true;
  }
  return storeHandle(dir, genesis, meta, validateKeysV4(keys), encrypted);
}

// ---- backup --------------------------------------------------------------------------------
/**
 * An encrypted backup of everything that cannot be rebuilt from public chain data: the keys
 * and the wallet's private records (`records`: issuance secrets, labels, open payment
 * requests, open exchanges). Notes, balances and Merkle witnesses are NOT in it: a restored
 * wallet rebuilds them by scanning the chain from height 1.
 */
export function exportBackupV4(store, records, passphrase, { scrypt } = {}) {
  const payload = {
    format: BACKUP_FORMAT_V4 + "-payload",
    chainId: store.genesis.chainId,
    genesisHash: genesisHashV4(store.genesis),
    name: store.name,
    created: new Date().toISOString(),
    keys: store.keys,
    records,
  };
  return Buffer.from(
    JSON.stringify(
      sealWithPassphrase(BACKUP_FORMAT_V4, payload, passphrase, {
        scrypt,
        meta: { chainId: payload.chainId, name: payload.name, created: payload.created },
      }),
    ) + "\n",
  );
}
/**
 * Restores a backup into an EMPTY or missing directory and returns {store, records}. The
 * new store is protected with `newPassphrase` (default: the backup passphrase), or written
 * in the labelled development mode when `devUnencrypted` is true.
 */
export function importBackupV4({ backup, passphrase, directory, genesis, newPassphrase, devUnencrypted = false, scrypt } = {}) {
  if (!(backup instanceof Uint8Array)) throw Error("Backup must be file bytes");
  if (backup.length > MAX_SEALED_BYTES) throw Error("Backup file is too large");
  let doc;
  try {
    doc = JSON.parse(Buffer.from(backup).toString("utf8"));
  } catch {
    throw Error("Backup file is truncated or is not a v4 wallet backup");
  }
  const payload = openWithPassphrase(BACKUP_FORMAT_V4, doc, passphrase);
  if (
    !payload ||
    payload.format !== BACKUP_FORMAT_V4 + "-payload" ||
    payload.chainId !== doc.meta.chainId ||
    payload.name !== doc.meta.name
  )
    throw Error("Backup metadata does not match its contents");
  if (payload.chainId !== genesis.chainId || payload.genesisHash !== genesisHashV4(genesis))
    throw Error("This backup belongs to a different chain");
  const store = writeStore(directory, genesis, payload.name, validateKeysV4(payload.keys), {
    passphrase: devUnencrypted ? undefined : (newPassphrase ?? passphrase),
    devUnencrypted,
    scrypt,
  });
  return { store, records: payload.records ?? {} };
}
