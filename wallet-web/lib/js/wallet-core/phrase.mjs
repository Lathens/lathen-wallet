// Recovery phrase: 24 words of the BIP-39 English list (256 bits of entropy + an 8-bit
// checksum = the first byte of SHA-256(entropy)), and the BIP-39 seed function
// PBKDF2-HMAC-SHA-512(NFKD(phrase), "mnemonic" ‖ NFKD(passphrase), 2048 iterations, 64 bytes).
// Using the standard seed function makes the phrase checkable against the published BIP-39
// vectors; what the wallet derives from the seed is Lathen-specific (keys.mjs), so a Lathen
// phrase does not open any other wallet's accounts and vice versa.
import { sha256, pbkdf2 } from "./crypto.mjs";
import { WORDS } from "./bip39-english.mjs";

export const PHRASE_WORDS = 24;
export const ENTROPY_BYTES = 32;
const INDEX = new Map(WORDS.map((w, i) => [w, i]));

export class PhraseError extends Error {
  constructor(message, detail = {}) {
    super(message);
    this.name = "PhraseError";
    Object.assign(this, detail);
  }
}

/** 24 words from 32 bytes of entropy. */
export function entropyToPhrase(entropy) {
  if (!(entropy instanceof Uint8Array) || entropy.length !== ENTROPY_BYTES) throw new PhraseError("Entropy must be 32 bytes");
  const check = sha256(entropy)[0];
  let bits = "";
  for (const b of entropy) bits += b.toString(2).padStart(8, "0");
  bits += check.toString(2).padStart(8, "0");
  const words = [];
  for (let i = 0; i < PHRASE_WORDS; i++) words.push(WORDS[parseInt(bits.slice(11 * i, 11 * i + 11), 2)]);
  return words.join(" ");
}
/** A fresh phrase from the injected CSPRNG. */
export const generatePhrase = (random) => entropyToPhrase(random(ENTROPY_BYTES));

/** Normalised word list: NFKD, lower case, single spaces. */
export function normalizePhrase(text) {
  if (typeof text !== "string") throw new PhraseError("The recovery phrase must be text");
  return text.normalize("NFKD").toLowerCase().trim().split(/\s+/).filter(Boolean);
}
/**
 * Entropy of a phrase. Refuses a wrong word count, an unknown word (reported by position, so
 * the page can mark it) and a wrong checksum.
 */
export function phraseToEntropy(text) {
  const words = normalizePhrase(text);
  if (words.length !== PHRASE_WORDS) throw new PhraseError(`A recovery phrase has ${PHRASE_WORDS} words; this has ${words.length}`, { code: "count" });
  const unknown = words.map((w, i) => (INDEX.has(w) ? -1 : i)).filter((i) => i >= 0);
  if (unknown.length) throw new PhraseError(`Word ${unknown[0] + 1} is not in the word list`, { code: "word", positions: unknown });
  let bits = "";
  for (const w of words) bits += INDEX.get(w).toString(2).padStart(11, "0");
  const entropy = new Uint8Array(ENTROPY_BYTES);
  for (let i = 0; i < ENTROPY_BYTES; i++) entropy[i] = parseInt(bits.slice(8 * i, 8 * i + 8), 2);
  if (parseInt(bits.slice(256), 2) !== sha256(entropy)[0]) throw new PhraseError("The words are all valid but the phrase does not check out; a word is wrong or two are swapped", { code: "checksum" });
  return entropy;
}
export const isValidPhrase = (text) => {
  try {
    phraseToEntropy(text);
    return true;
  } catch {
    return false;
  }
};
/** BIP-39 seed (64 bytes). `passphrase` is the optional BIP-39 extension word; the wallet uses "". */
export async function phraseSeed(text, passphrase = "") {
  phraseToEntropy(text);
  const phrase = normalizePhrase(text).join(" ");
  return pbkdf2("SHA-512", phrase, new TextEncoder().encode("mnemonic" + passphrase.normalize("NFKD")), 2048, 64);
}
/** Words of the list that start with `prefix` (for typing help; at most `limit`). */
export function completions(prefix, limit = 6) {
  const p = String(prefix || "").toLowerCase();
  if (!p) return [];
  const out = [];
  for (const w of WORDS) if (w.startsWith(p) && out.push(w) >= limit) break;
  return out;
}
export const isWord = (w) => INDEX.has(String(w).toLowerCase());
