// Note envelope, byte-compatible with privacy-research/src/note-envelope.mjs (that file uses
// node:crypto; this one runs in browsers too). 3680 bytes:
//   "LNR1" ‖ chain(32) ‖ ML-KEM-1024 ciphertext(1568) ‖ nonce(12) ‖ AES-256-GCM(payload 2048) ‖ tag(16)
//   payload = u32le(len) ‖ note bytes ‖ random padding
//   key     = HKDF-SHA-512(shared, salt = SHA3-512(kem ciphertext),
//                          info = "Lathen/note-envelope/research-v1" ‖ chain, 32 bytes)
// The header is the AES-GCM additional data. Trial decryption returns null for an envelope
// not addressed to the key (or damaged); it never throws on hostile input.
import { ml_kem1024, sha3_512, sha512, hkdf, gcm } from "./crypto.mjs";
import { concat, utf8, hexToBytes, bytesToBase64, base64ToBytes, bytesToHex, readLe32, le32 } from "./bytes.mjs";

const MAGIC = utf8("LNR1"),
  KEM_BYTES = 1568,
  PAYLOAD_BYTES = 2048,
  HEADER_BYTES = 4 + 32 + KEM_BYTES + 12,
  DOMAIN = utf8("Lathen/note-envelope/research-v1");
export const ENVELOPE_BYTES = HEADER_BYTES + PAYLOAD_BYTES + 16; // 3680
export const MAX_NOTE_BYTES = PAYLOAD_BYTES - 4;

const chainBytes = (chainId) => {
  if (typeof chainId !== "string" || !/^[0-9a-f]{64}$/.test(chainId)) throw Error("Expected a lowercase 32-byte chain id in hex");
  return hexToBytes(chainId);
};
const derive = (shared, kemCiphertext, chain) => hkdf(sha512, shared, sha3_512(kemCiphertext), concat(DOMAIN, chain), 32);

/** Seals `noteBytes` to an ML-KEM-1024 public key. `random` is the injected CSPRNG. */
export function sealNote(noteBytes, publicKey, chainId, random) {
  if (!(noteBytes instanceof Uint8Array) || noteBytes.length > MAX_NOTE_BYTES) throw Error("Note payload too large");
  const chain = chainBytes(chainId),
    { cipherText, sharedSecret } = ml_kem1024.encapsulate(publicKey, random(32)),
    nonce = random(12),
    header = concat(MAGIC, chain, cipherText, nonce),
    padded = random(PAYLOAD_BYTES);
  padded.set(le32(noteBytes.length), 0);
  padded.set(noteBytes, 4);
  const key = derive(sharedSecret, cipherText, chain);
  try {
    return concat(header, gcm(key, nonce, header).encrypt(padded));
  } finally {
    sharedSecret.fill(0);
    key.fill(0);
    padded.fill(0);
  }
}
/** Plaintext bytes, or null (not addressed to this key, wrong chain, damaged). */
export function openNote(envelope, secretKey, chainId) {
  let shared, key, padded;
  try {
    if (!(envelope instanceof Uint8Array) || envelope.length !== ENVELOPE_BYTES) return null;
    const chain = chainBytes(chainId);
    for (let i = 0; i < 4; i++) if (envelope[i] !== MAGIC[i]) return null;
    for (let i = 0; i < 32; i++) if (envelope[4 + i] !== chain[i]) return null;
    const kem = envelope.subarray(36, 36 + KEM_BYTES),
      nonce = envelope.subarray(36 + KEM_BYTES, HEADER_BYTES);
    shared = ml_kem1024.decapsulate(kem, secretKey);
    key = derive(shared, kem, chain);
    padded = gcm(key, nonce, envelope.subarray(0, HEADER_BYTES)).decrypt(envelope.subarray(HEADER_BYTES));
    const length = readLe32(padded, 0);
    if (length > MAX_NOTE_BYTES) return null;
    return padded.slice(4, 4 + length);
  } catch {
    return null;
  } finally {
    shared?.fill(0);
    key?.fill(0);
    padded?.fill(0);
  }
}
/** Envelope bytes of canonical base64 text of exactly ENVELOPE_BYTES starting "LNR1" ‖ chain, or null. */
export function envelopeBytesOf(text, chainId) {
  if (typeof text !== "string" || text.length > 2 * ENVELOPE_BYTES) return null;
  let data;
  try {
    data = base64ToBytes(text);
  } catch {
    return null;
  }
  if (data.length !== ENVELOPE_BYTES) return null;
  for (let i = 0; i < 4; i++) if (data[i] !== MAGIC[i]) return null;
  if (bytesToHex(data.subarray(4, 36)) !== chainId) return null;
  return data;
}
export const sealEnvelope = (plaintext, kemPublic, chainId, random) =>
  bytesToBase64(sealNote(plaintext, typeof kemPublic === "string" ? base64ToBytes(kemPublic) : kemPublic, chainId, random));
export function tryOpenEnvelope(text, kemSecret, chainId) {
  const data = envelopeBytesOf(text, chainId);
  return data ? openNote(data, kemSecret, chainId) : null;
}
