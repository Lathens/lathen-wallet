// Byte helpers for the isomorphic wallet core (browser and Node; no Buffer, no node:*).
import { bytesToHex, hexToBytes, bytesToBase64, base64ToBytes } from "../v5-codec.mjs";

export { bytesToHex, hexToBytes, bytesToBase64, base64ToBytes };
export const utf8 = (text) => new TextEncoder().encode(text);
export const fromUtf8 = (bytes) => new TextDecoder("utf-8", { fatal: true }).decode(bytes);
export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}
export const le16 = (n) => Uint8Array.of(n & 255, (n >>> 8) & 255);
export const le32 = (n) => Uint8Array.of(n & 255, (n >>> 8) & 255, (n >>> 16) & 255, n >>> 24);
export function le64(v) {
  const out = new Uint8Array(8);
  let x = BigInt(v);
  if (x < 0n || x >= 1n << 64n) throw Error("u64 out of range");
  for (let i = 0; i < 8; i++, x >>= 8n) out[i] = Number(x & 255n);
  return out;
}
export function readLe64(b, o) {
  let x = 0n;
  for (let i = 7; i >= 0; i--) x = (x << 8n) | BigInt(b[o + i]);
  return x;
}
export const readLe16 = (b, o) => b[o] | (b[o + 1] << 8);
export const readLe32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16)) + b[o + 3] * 16777216;
/** Constant-time comparison of two byte strings of equal length (length is not secret). */
export function equalBytes(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}
export const isHex = (v, n = 32) => typeof v === "string" && v.length === 2 * n && /^[0-9a-f]*$/.test(v);
/** base64url (no padding) of UTF-8 JSON; used for the copy-paste texts. */
export function b64urlEncode(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
export function b64urlDecode(text) {
  if (typeof text !== "string" || !/^[A-Za-z0-9_-]*$/.test(text)) throw Error("not base64url");
  let s = text.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  return base64ToBytes(s);
}
/** Overwrites a byte array (best effort: JS gives no guarantee about copies). */
export const wipe = (b) => {
  if (b instanceof Uint8Array) b.fill(0);
};
/** Canonical JSON: keys sorted, no whitespace (same rule as js/primitives.mjs `canonical`). */
export function canonical(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  return (
    "{" +
    Object.keys(value)
      .sort()
      .map((k) => JSON.stringify(k) + ":" + canonical(value[k]))
      .join(",") +
    "}"
  );
}
/** JSON with BigInt as decimal strings. */
export const toJson = (value) => JSON.stringify(value, (k, v) => (typeof v === "bigint" ? v.toString(10) : v));
