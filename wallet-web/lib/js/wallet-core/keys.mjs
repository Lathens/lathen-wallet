// Key derivation: recovery phrase -> BIP-39 seed (phrase.mjs) -> HKDF-SHA-512 with one label
// per purpose. Every key of a wallet follows from its 24 words, so the web wallet and the
// downloadable wallet restored from the same words hold the same keys and find the same notes.
//
//   salt  = "Lathen/v5/wallet/hkdf"
//   ask   = digest("Lathen/v5/wallet/spend-key/0")       spend authorisation secret (Digest)
//   nk    = digest("Lathen/v5/wallet/nullifier-key/0")   nullifier key (Digest)
//   kem   = ML-KEM-1024 keygen(HKDF(…"Lathen/v5/wallet/ml-kem-1024/0", 64 bytes))  (FIPS 203 d ‖ z)
//   store = HKDF(…"Lathen/v5/wallet/storage-key/0", 32 bytes)  AES-256-GCM key for the wallet state
//   owner = H_1(ask ‖ nk)                                  (public; in the receiving card)
//
// One phrase holds several independent addresses: address `index` uses the same labels ending in
// /index instead of /0. Address 0 is the wallet as it always was.
//
// digest(label): a canonical Digest is 8 KoalaBear elements, each uniform in 0..p-1
// (p = 2^31 - 2^24 + 1). For counter c = 0, 1, …: OKM_c = HKDF(seed, salt, label ‖ "/" ‖ c,
// 128 bytes) read as 32 little-endian u32 words; each word is masked to its low 31 bits and
// ACCEPTED only if it is < p, otherwise discarded (rejection sampling: an accepted value is
// uniform on 0..p-1 because the masked word is uniform on 0..2^31-1). The first 8 accepted
// words, in order, are the limbs. A word is rejected with probability (2^31 - p)/2^31 ≈ 0.78 %,
// so counter 0 almost always suffices; a further counter is used when it does not. A result of
// all zeros (probability ≈ 2^-248) would be rejected the same way. Values are never reduced
// modulo p (that would bias them) and a SHA-256 output is never used as a Digest directly.
import { hkdf512, ml_kem1024, sha256 } from "./crypto.mjs";
import { utf8, bytesToHex, concat, readLe32 } from "./bytes.mjs";
import { ownerOf, FIELD_P } from "../v5-codec.mjs";

export const KDF_SALT = utf8("Lathen/v5/wallet/hkdf");
export const LABELS = Object.freeze({
  ask: "Lathen/v5/wallet/spend-key/0",
  nk: "Lathen/v5/wallet/nullifier-key/0",
  kem: "Lathen/v5/wallet/ml-kem-1024/0",
  storage: "Lathen/v5/wallet/storage-key/0",
});

/** Canonical Digest (64 hex) derived from `seed` under `label`, method described above. */
export function deriveDigest(seed, label) {
  for (let counter = 0; counter < 1024; counter++) {
    const okm = hkdf512(seed, KDF_SALT, `${label}/${counter}`, 128),
      limbs = [];
    for (let i = 0; i < 32 && limbs.length < 8; i++) {
      const x = readLe32(okm, 4 * i) & 0x7fffffff;
      if (x < FIELD_P) limbs.push(x);
    }
    okm.fill(0);
    if (limbs.length < 8 || limbs.every((x) => x === 0)) continue;
    const out = new Uint8Array(32);
    limbs.forEach((x, i) => {
      out[4 * i] = x & 255;
      out[4 * i + 1] = (x >>> 8) & 255;
      out[4 * i + 2] = (x >>> 16) & 255;
      out[4 * i + 3] = x >>> 24;
    });
    return bytesToHex(out);
  }
  throw Error("digest derivation did not converge");
}

/**
 * All keys of one wallet from its 64-byte seed. The result holds secrets: keep it inside the
 * key worker (web) or the wallet process (Node); never serialise it.
 */
export function deriveKeys(seed, index = 0) {
  if (!(seed instanceof Uint8Array) || seed.length !== 64) throw Error("A 64-byte seed is required");
  if (!Number.isSafeInteger(index) || index < 0 || index > 0xffff) throw Error("Address index out of range");
  const label = (name) => LABELS[name].replace(/0$/, String(index)),
    ask = deriveDigest(seed, label("ask")),
    nk = deriveDigest(seed, label("nk")),
    kemSeed = hkdf512(seed, KDF_SALT, label("kem"), 64),
    kem = ml_kem1024.keygen(kemSeed),
    storageKey = hkdf512(seed, KDF_SALT, label("storage"), 32),
    owner = ownerOf(ask, nk);
  kemSeed.fill(0);
  return {
    ask,
    nk,
    owner,
    kemPublic: kem.publicKey,
    kemSecret: kem.secretKey,
    storageKey,
    walletId: walletIdOf(owner, kem.publicKey),
  };
}
/** A short PUBLIC fingerprint of a wallet (names its vault; shown to the user). */
export const walletIdOf = (owner, kemPublic) =>
  bytesToHex(sha256(concat(utf8("Lathen/v5/wallet/id"), utf8(owner), kemPublic))).slice(0, 20);
/** Wipes the secret byte arrays of a key set (hex strings cannot be wiped in JavaScript). */
export function wipeKeys(keys) {
  if (!keys) return;
  keys.kemSecret?.fill?.(0);
  keys.storageKey?.fill?.(0);
  keys.ask = keys.nk = null;
}
