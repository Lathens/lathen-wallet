// Cryptographic primitives of the wallet core. Pure JavaScript from the pinned @noble packages
// (the same versions the Node code uses; the web wallet loads hash-checked copies of the same
// files through an import map) plus Web Crypto for the slow password KDF and for AES-GCM at
// rest. Nothing here reads a clock, a file or the network.
//
// Randomness is ALWAYS passed in: `random(n) -> Uint8Array(n)`. The only implementation
// shipped is `platformRandom`, the platform CSPRNG (crypto.getRandomValues in browsers and in
// Node >= 19). Tests may inject a deterministic source; production code never does.
import { sha256, sha512 } from "../../../vendor/@noble/hashes/sha2.js";
import { sha3_512 } from "../../../vendor/@noble/hashes/sha3.js";
import { hkdf } from "../../../vendor/@noble/hashes/hkdf.js";
import { hmac } from "../../../vendor/@noble/hashes/hmac.js";
import { gcm } from "../../../vendor/@noble/ciphers/aes.js";
import { ml_kem1024 } from "../../../vendor/@noble/post-quantum/ml-kem.js";
import { ml_dsa87 } from "../../../vendor/@noble/post-quantum/ml-dsa.js";
import { utf8 } from "./bytes.mjs";

export { sha256, sha512, sha3_512, hkdf, hmac, gcm, ml_kem1024, ml_dsa87 };

export function platformRandom(n) {
  const c = globalThis.crypto;
  if (!c || typeof c.getRandomValues !== "function") throw Error("No platform random number generator");
  const out = new Uint8Array(n);
  for (let o = 0; o < n; o += 65536) c.getRandomValues(out.subarray(o, Math.min(n, o + 65536)));
  return out;
}
/** Uniform integer in [0, n) by rejection (n <= 2^32). */
export function randomBelow(random, n) {
  if (!Number.isInteger(n) || n < 1 || n > 2 ** 32) throw Error("range");
  const limit = Math.floor(2 ** 32 / n) * n;
  for (;;) {
    const b = random(4),
      x = (b[0] | (b[1] << 8) | (b[2] << 16)) + b[3] * 16777216;
    if (x < limit) return x % n;
  }
}

export function subtle() {
  const s = globalThis.crypto?.subtle;
  if (!s) throw Error("Web Crypto is not available in this context (a secure context is required)");
  return s;
}
/** PBKDF2 (Web Crypto). `hash` "SHA-256" or "SHA-512". Returns Uint8Array(bytes). */
export async function pbkdf2(hash, password, salt, iterations, bytes) {
  const key = await subtle().importKey("raw", typeof password === "string" ? utf8(password) : password, "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await subtle().deriveBits({ name: "PBKDF2", hash, salt, iterations }, key, bytes * 8));
}
/** AES-256-GCM (Web Crypto) with additional data. */
export async function aesGcmSeal(key, iv, plaintext, aad) {
  const k = await subtle().importKey("raw", key, "AES-GCM", false, ["encrypt"]);
  return new Uint8Array(await subtle().encrypt({ name: "AES-GCM", iv, additionalData: aad, tagLength: 128 }, k, plaintext));
}
/** Returns the plaintext, or null when the key, the data or the AAD is wrong. */
export async function aesGcmOpen(key, iv, ciphertext, aad) {
  try {
    const k = await subtle().importKey("raw", key, "AES-GCM", false, ["decrypt"]);
    return new Uint8Array(await subtle().decrypt({ name: "AES-GCM", iv, additionalData: aad, tagLength: 128 }, k, ciphertext));
  } catch {
    return null;
  }
}
/** HKDF-SHA-512 with a text `info` (domain separation label). */
export const hkdf512 = (ikm, salt, info, length) => hkdf(sha512, ikm, salt, typeof info === "string" ? utf8(info) : info, length);
