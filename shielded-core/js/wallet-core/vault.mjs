// Encrypted storage formats, shared by the web wallet (IndexedDB) and the Node wallet (files).
//
// Vault (the recovery secret under the user's password):
//   { format: "lathen-vault/v5", walletId, kdf: { name: "PBKDF2", hash: "SHA-256", iterations, salt },
//     cipher: { name: "AES-256-GCM", iv }, ciphertext, createdAt }
//   key = PBKDF2-HMAC-SHA-256(password (UTF-8, NFC), salt 16 bytes, iterations, 32 bytes)
//   plaintext = JSON { entropy: 64 hex }          (the phrase's 32 bytes; words are re-derived)
//   AAD = "lathen-vault/v5|" ‖ walletId ‖ "|" ‖ iterations  (a swapped walletId or a lowered
//         iteration count fails authentication)
//   iterations: stored, default 600 000, refused below 100 000 on open.
// State (notes, witnesses, operations; everything the chain cannot give back) under the
// phrase-derived storage key, never under the password:
//   { format: "lathen-wallet-state/v5", iv, ciphertext }, AAD "lathen-wallet-state/v5|" ‖ walletId
// Backup (a portable file): the vault format with format "lathen-backup/v5" and plaintext
//   { entropy, records } where records = labels, contacts, issuance secrets, launch records.
// Wrong password, a modified record or weak parameters give one fixed message.
import { pbkdf2, aesGcmSeal, aesGcmOpen } from "./crypto.mjs";
import { utf8, fromUtf8, bytesToBase64, base64ToBytes, bytesToHex, hexToBytes, b64urlEncode, b64urlDecode } from "./bytes.mjs";
import { entropyToPhrase, phraseToEntropy } from "./phrase.mjs";

export const VAULT_FORMAT = "lathen-vault/v5", STATE_FORMAT = "lathen-wallet-state/v5", BACKUP_FORMAT = "lathen-backup/v5", BACKUP_PREFIX = "lathen-backup-v5.";
export const DEFAULT_ITERATIONS = 600_000, MIN_ITERATIONS = 100_000, MIN_PASSWORD = 10;
export const WRONG = "Wrong password, or the data was changed";

const aadFor = (format, walletId, iterations) => utf8(`${format}|${walletId}|${iterations}`);
async function sealSecret(format, walletId, password, plaintextObject, random, iterations) {
  if (typeof password !== "string" || password.length < MIN_PASSWORD) throw Error(`Use a password of at least ${MIN_PASSWORD} characters`);
  if (!Number.isSafeInteger(iterations) || iterations < MIN_ITERATIONS) throw Error("Too few key-derivation iterations");
  const salt = random(16),
    iv = random(12),
    key = await pbkdf2("SHA-256", password.normalize("NFC"), salt, iterations, 32),
    plain = utf8(JSON.stringify(plaintextObject));
  try {
    const ciphertext = await aesGcmSeal(key, iv, plain, aadFor(format, walletId, iterations));
    return { format, walletId, kdf: { name: "PBKDF2", hash: "SHA-256", iterations, salt: bytesToBase64(salt) }, cipher: { name: "AES-256-GCM", iv: bytesToBase64(iv) }, ciphertext: bytesToBase64(ciphertext), createdAt: Date.now() };
  } finally {
    key.fill(0);
    plain.fill(0);
  }
}
async function openSecret(format, record, password) {
  if (!record || record.format !== format || typeof record.walletId !== "string" || record.kdf?.name !== "PBKDF2" || record.kdf.hash !== "SHA-256" || record.cipher?.name !== "AES-256-GCM")
    throw Error(WRONG);
  const iterations = record.kdf.iterations;
  if (!Number.isSafeInteger(iterations) || iterations < MIN_ITERATIONS || iterations > 50_000_000) throw Error(WRONG);
  let salt, iv, ct;
  try {
    salt = base64ToBytes(record.kdf.salt);
    iv = base64ToBytes(record.cipher.iv);
    ct = base64ToBytes(record.ciphertext);
  } catch {
    throw Error(WRONG);
  }
  if (salt.length !== 16 || iv.length !== 12) throw Error(WRONG);
  const key = await pbkdf2("SHA-256", String(password).normalize("NFC"), salt, iterations, 32);
  const plain = await aesGcmOpen(key, iv, ct, aadFor(format, record.walletId, iterations));
  key.fill(0);
  if (!plain) throw Error(WRONG);
  try {
    return JSON.parse(fromUtf8(plain));
  } finally {
    plain.fill(0);
  }
}

/** Vault record for a phrase. */
export async function createVault({ phrase, password, walletId, random, iterations = DEFAULT_ITERATIONS }) {
  const entropy = phraseToEntropy(phrase);
  return sealSecret(VAULT_FORMAT, walletId, password, { entropy: bytesToHex(entropy) }, random, iterations);
}
/** The phrase in a vault record; throws WRONG for a wrong password or a changed record. */
export async function openVault(record, password) {
  const secret = await openSecret(VAULT_FORMAT, record, password);
  if (typeof secret.entropy !== "string" || !/^[0-9a-f]{64}$/.test(secret.entropy)) throw Error(WRONG);
  return entropyToPhrase(hexToBytes(secret.entropy));
}
/** Re-encrypts the vault under a new password (same phrase). */
export async function changeVaultPassword(record, oldPassword, newPassword, random) {
  const phrase = await openVault(record, oldPassword);
  return createVault({ phrase, password: newPassword, walletId: record.walletId, random, iterations: Math.max(record.kdf.iterations, DEFAULT_ITERATIONS) });
}

export async function sealState(storageKey, walletId, object, random) {
  const iv = random(12),
    ct = await aesGcmSeal(storageKey, iv, utf8(JSON.stringify(object)), utf8(`${STATE_FORMAT}|${walletId}`));
  return { format: STATE_FORMAT, iv: bytesToBase64(iv), ciphertext: bytesToBase64(ct) };
}
export async function openState(storageKey, walletId, record) {
  if (!record || record.format !== STATE_FORMAT) throw Error("Wallet state is missing or damaged");
  const plain = await aesGcmOpen(storageKey, base64ToBytes(record.iv), base64ToBytes(record.ciphertext), utf8(`${STATE_FORMAT}|${walletId}`));
  if (!plain) throw Error("Wallet state does not belong to this wallet or was changed");
  return JSON.parse(fromUtf8(plain));
}

/** Backup text (one line) under its own password. */
export async function exportBackup({ phrase, walletId, records, password, random, iterations = DEFAULT_ITERATIONS }) {
  const entropy = bytesToHex(phraseToEntropy(phrase)),
    sealed = await sealSecret(BACKUP_FORMAT, walletId, password, { entropy, records: records ?? {} }, random, iterations);
  return BACKUP_PREFIX + b64urlEncode(utf8(JSON.stringify(sealed)));
}
export async function importBackup(text, password) {
  let record;
  try {
    const t = String(text).trim();
    if (!t.startsWith(BACKUP_PREFIX)) throw Error();
    record = JSON.parse(fromUtf8(b64urlDecode(t.slice(BACKUP_PREFIX.length))));
  } catch {
    throw Error("This is not a Lathen v5 backup");
  }
  const secret = await openSecret(BACKUP_FORMAT, record, password);
  if (typeof secret.entropy !== "string" || !/^[0-9a-f]{64}$/.test(secret.entropy)) throw Error(WRONG);
  return { phrase: entropyToPhrase(hexToBytes(secret.entropy)), walletId: record.walletId, records: secret.records ?? {} };
}
