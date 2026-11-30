// Short addresses: "xlh1" + Bech32m (BIP-350) of the 32-byte check of a receiving card
//   check = TH("Lathen/v5/address", chain ‖ u32(0) ‖ owner ‖ kem_public)
// The check covers the whole ML-KEM key, so an address names exactly one card. The card itself is
// fetched from a card directory (media/media-server.mjs, /cards) and accepted only if it
// recomputes to the address: a directory can fail to answer, it cannot substitute a key.
import { makeCard } from "./note.mjs";
import { bytesToHex, hexToBytes } from "./bytes.mjs";

export const ADDRESS_HRP = "xlh";
export const ADDRESS_LENGTH = 62;
const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l", BECH32M = 0x2bc830a3;
const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
function polymod(values) {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= GEN[i];
  }
  return chk >>> 0;
}
const HRP_VALUES = [...[...ADDRESS_HRP].map((c) => c.charCodeAt(0) >> 5), 0, ...[...ADDRESS_HRP].map((c) => c.charCodeAt(0) & 31)];
function regroup(data, from, to, pad) {
  const out = [];
  let acc = 0, bits = 0;
  for (const v of data) {
    acc = ((acc << from) | v) & 0xfff;
    bits += from;
    while (bits >= to) {
      bits -= to;
      out.push((acc >>> bits) & ((1 << to) - 1));
    }
  }
  if (pad) {
    if (bits) out.push((acc << (to - bits)) & ((1 << to) - 1));
  } else if (bits >= from || (acc << (to - bits)) & ((1 << to) - 1)) return null;
  return out;
}
/** Address text of a card check (64 hex). */
export function encodeAddress(check) {
  const bytes = hexToBytes(check);
  if (bytes.length !== 32) throw Error("An address is made from a 32-byte check");
  const data = regroup(bytes, 8, 5, true),
    mod = polymod([...HRP_VALUES, ...data, 0, 0, 0, 0, 0, 0]) ^ BECH32M,
    sum = [0, 1, 2, 3, 4, 5].map((i) => (mod >>> (5 * (5 - i))) & 31);
  return ADDRESS_HRP + "1" + [...data, ...sum].map((v) => CHARSET[v]).join("");
}
export const looksLikeAddress = (text) => /^xlh1/i.test(String(text ?? "").trim());
/** The card check (64 hex) of an address; throws on a typing error. */
export function decodeAddress(text) {
  const raw = String(text ?? "").trim(),
    t = raw.toLowerCase(),
    bad = () => Error("This address is not complete or has a typing error");
  if ((raw !== t && raw !== raw.toUpperCase()) || t.length !== ADDRESS_LENGTH || !t.startsWith(ADDRESS_HRP + "1")) throw bad();
  const values = [...t.slice(4)].map((c) => CHARSET.indexOf(c));
  if (values.includes(-1) || polymod([...HRP_VALUES, ...values]) !== BECH32M) throw bad();
  const bytes = regroup(values.slice(0, -6), 5, 8, false);
  if (!bytes || bytes.length !== 32) throw bad();
  return bytesToHex(Uint8Array.from(bytes));
}
export const directoryEntry = (card) => ({ chainId: card.chainId, owner: card.owner, kemPublic: card.kemPublic });
/** The card behind `check`, from an untrusted directory entry. Throws unless it recomputes. */
export function cardFromEntry(entry, check, { chainId, genesisHash }) {
  let card = null;
  try {
    card = makeCard({ chainId, genesisHash, name: "", owner: entry.owner, kemPublic: String(entry.kemPublic) });
  } catch {
    card = null;
  }
  if (!card || card.check !== check) throw Error("The directory's answer does not belong to this address");
  return card;
}
/** "xlh:<address>?amount=12.5" (XLH) or "?units=<base units>&asset=<hex>" (a token). */
export function encodeRequestUri({ address, amount, units, asset, reference }) {
  return `xlh:${address}?${amount !== undefined ? `amount=${amount}` : `units=${units}&asset=${asset}`}${reference ? `&ref=${reference}` : ""}`;
}
/** { address, amount | units+asset } of an address or request link; null for anything else. */
export function parseAddressText(text) {
  const t = String(text ?? "").trim(),
    m = /^(?:xlh:(?:\/\/)?)?(xlh1[a-z0-9]+)(?:\?(.*))?$/i.exec(t);
  if (!m) return null;
  const out = { address: m[1].toLowerCase() },
    q = new URLSearchParams(m[2] ?? "");
  decodeAddress(m[1]);
  if (q.has("amount")) {
    if (!/^\d{1,11}(\.\d{1,8})?$/.test(q.get("amount"))) throw Error("This request has a malformed amount");
    out.amount = q.get("amount");
  } else if (q.has("units") || q.has("asset")) {
    if (!/^[1-9]\d{0,18}$/.test(q.get("units") ?? "") || !/^[0-9a-f]{64}$/.test(q.get("asset") ?? "")) throw Error("This request has a malformed amount");
    Object.assign(out, { units: q.get("units"), asset: q.get("asset") });
  }
  if (q.has("ref")) {
    if (!/^[A-Za-z0-9._-]{1,64}$/.test(q.get("ref"))) throw Error("This request has a malformed reference");
    out.reference = q.get("ref");
  }
  return out;
}
