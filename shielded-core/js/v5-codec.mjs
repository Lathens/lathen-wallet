// Statement v5 codec and hash helpers. Runs unchanged in Node 22 and in browsers: the only
// imports are js/poseidon2-koalabear.mjs (vendored Poseidon2 reference) and js/sha256.mjs
// (synchronous SHA-256); no Buffer, no node:* module.
//
// Implements shielded-core/staging/v5/FORMAT.md (first freeze):
//   section 2  Digest / Amount / Bytes32 types; a Digest is 8 KoalaBear elements sent as
//              32 bytes (8 x u32 LE, each < p = 0x7f000001). A non-canonical digest is
//              REJECTED everywhere, never reduced. SHA-256 outputs and random 32 bytes are not
//              digests; wallets draw secret digests with randomDigest().
//   section 3  in-proof Poseidon2 hashes (owner, binding, leaf, nullifier, plain asset id, cap,
//              exchange binding), byte hashes PB_t (domain, chain id, native asset, external
//              asset) and the SHA-256-family hashes that stay outside the proof
//              (envelope hash, transaction id, address check) with Lathen/v5/ tags
//   section 5  journal "LSV5", 668 bytes, v4 offsets; its decoder and refusal reasons
//   section 6  witness "LWV5", 3584 bytes, v4 offsets
//   section 7  the 192-element public-input vector (for cross-checks only)
//   section 8  the "V" rules: validateStatement(journal) = the public-only statement rules a
//              verifier runs before the STARK. Mirrored here for admission pre-checks; the
//              shipped wasm `validateStatement` is the authority and js/v5-verifier.mjs
//              cross-checks the two when the module is present.
//
// Nothing here verifies a proof. Decoding or validating a journal says nothing about whether a
// proof for it exists: consumers verify with the shipped `verify(journal, proof)`.
//
// JS object forms (same conventions as js/v4-codec.mjs):
//   every 32-byte value is a 64-character lowercase hex string; every u64 a canonical decimal
//   STRING; version / kind / role / index are numbers. Inputs may give 32-byte values as hex or
//   as a Uint8Array. Hash helpers return hex; journal / witness encoders return Uint8Array.
import * as P2 from "./poseidon2-koalabear.mjs";
import { Sha256 } from "./sha256.mjs";

export const V5_VERSION = 5;
export const JOURNAL_MAGIC = "LSV5";
export const WITNESS_MAGIC = "LWV5";
export const PROOF_MAGIC = "LPV5";
/** FORMAT.md section 11: a proof is at most 262,144 bytes; a node refuses a longer one before verifying. */
export const MAX_PROOF_BYTES = 262144;
/** The longest canonical base64 text of a proof within MAX_PROOF_BYTES. */
export const MAX_PROOF_CHARS = 4 * Math.ceil(MAX_PROOF_BYTES / 3);
export const JOURNAL_BYTES = 668;
export const WITNESS_BYTES = 3584;
export const INPUT_BYTES = 1196;
export const TREE_DEPTH = 32;
export const FIELD_P = P2.P; // 2130706433
export const MAX_AMOUNT = (1n << 63n) - 1n;
export const U64_MAX = (1n << 64n) - 1n;
export const PUBLIC_INPUT_COUNT = 192;
export const KIND = Object.freeze({
  SPEND: 0,
  ISSUANCE: 1,
  EXCHANGE_PRIVATE: 2,
  EXCHANGE_PUBLIC: 3,
  POOL_BUY: 4,
  POOL_SELL: 5,
  LAUNCH: 6,
});
export const KIND_NAMES = Object.freeze(["SPEND", "ISSUANCE", "EXCHANGE_PRIVATE", "EXCHANGE_PUBLIC", "POOL_BUY", "POOL_SELL", "LAUNCH"]);
export const ZERO32 = "00".repeat(32);
/** SHA-256-family tags (FORMAT.md 3.5). In-proof hashes use Poseidon2 tag ids, not strings. */
export const TAGS = Object.freeze({
  envelope: "Lathen/v5/envelope",
  transaction: "Lathen/v5/transaction",
  address: "Lathen/v5/address",
});
export const POSEIDON_TAGS = P2.TAG;

export class V5CodecError extends Error {
  constructor(message) {
    super(message);
    this.name = "V5CodecError";
  }
}
const fail = (message) => {
  throw new V5CodecError(message);
};

// ---------------------------------------------------------------------------
// Bytes, hex, base64 (no Buffer)
// ---------------------------------------------------------------------------
const HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));
export function bytesToHex(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += HEX[bytes[i]];
  return s;
}
export function hexToBytes(hex, label = "value") {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-f]*$/.test(hex)) fail(`${label} must be lowercase hex`);
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  return out;
}
/** n bytes (a copy) from lowercase hex or a Uint8Array of exactly n bytes. */
export function fixedBytes(value, label = "value", n = 32) {
  if (typeof value === "string") {
    if (value.length === 2 * n && /^[0-9a-f]*$/.test(value)) return hexToBytes(value, label);
  } else if (value instanceof Uint8Array && value.length === n) return Uint8Array.from(value);
  return fail(`${label} must be ${n} bytes`);
}
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_INDEX = new Int16Array(128).fill(-1);
for (let i = 0; i < 64; i++) B64_INDEX[B64.charCodeAt(i)] = i;
export function bytesToBase64(bytes) {
  // Chunked: a proof is about 140 KB, so build the text from bounded pieces.
  const parts = [];
  for (let start = 0; start < bytes.length; start += 3 * 4096) {
    const end = Math.min(bytes.length, start + 3 * 4096),
      codes = new Array(Math.ceil((end - start) / 3) * 4);
    let o = 0;
    for (let i = start; i < end; i += 3) {
      const a = bytes[i],
        b = i + 1 < bytes.length ? bytes[i + 1] : 0,
        c = i + 2 < bytes.length ? bytes[i + 2] : 0,
        n = (a << 16) | (b << 8) | c;
      codes[o++] = B64.charCodeAt(n >> 18);
      codes[o++] = B64.charCodeAt((n >> 12) & 63);
      codes[o++] = i + 1 < bytes.length ? B64.charCodeAt((n >> 6) & 63) : 61;
      codes[o++] = i + 2 < bytes.length ? B64.charCodeAt(n & 63) : 61;
    }
    parts.push(String.fromCharCode.apply(null, codes));
  }
  return parts.join("");
}
/**
 * Canonical (padded, standard alphabet) base64 only; anything else throws. Canonical means:
 * only alphabet characters, "=" padding only at the end, and zero unused bits in the last
 * group (exactly the texts bytesToBase64 produces).
 */
export function base64ToBytes(text, label = "base64") {
  const bad = () => fail(`${label} is not canonical base64`);
  if (typeof text !== "string" || text.length % 4 !== 0) bad();
  const pad = text.endsWith("==") ? 2 : text.endsWith("=") ? 1 : 0,
    out = new Uint8Array((text.length / 4) * 3 - pad),
    digit = (ch) => {
      const x = ch < 128 ? B64_INDEX[ch] : -1;
      if (x < 0) bad();
      return x;
    };
  let o = 0;
  for (let i = 0; i < text.length; i += 4) {
    const last = i + 4 === text.length,
      v0 = digit(text.charCodeAt(i)),
      v1 = digit(text.charCodeAt(i + 1)),
      v2 = last && pad === 2 ? 0 : digit(text.charCodeAt(i + 2)),
      v3 = last && pad >= 1 ? 0 : digit(text.charCodeAt(i + 3)),
      n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    out[o++] = n >> 16;
    if (o < out.length) out[o++] = (n >> 8) & 255;
    if (o < out.length) out[o++] = n & 255;
    if (last && ((pad === 2 && (n & 0xffff) !== 0) || (pad === 1 && (n & 0xff) !== 0))) bad();
  }
  return out;
}
const concat = (parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
};
const le32 = (n) => Uint8Array.of(n & 255, (n >>> 8) & 255, (n >>> 16) & 255, n >>> 24);
const le64 = (v) => {
  const out = new Uint8Array(8);
  let x = BigInt(v);
  for (let i = 0; i < 8; i++, x >>= 8n) out[i] = Number(x & 255n);
  return out;
};
const readU32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16)) + b[o + 3] * 16777216;
const readU64 = (b, o) => BigInt(readU32(b, o)) + (BigInt(readU32(b, o + 4)) << 32n);
function input(data, length, label) {
  if (typeof data === "string") data = hexToBytes(data, label);
  if (!(data instanceof Uint8Array)) fail(`${label} must be bytes`);
  if (length !== undefined && data.length !== length) fail(`${label} must be ${length} bytes`);
  return data;
}

// ---------------------------------------------------------------------------
// Scalars
// ---------------------------------------------------------------------------
const AMOUNT_TEXT = /^(0|[1-9][0-9]{0,18})$/;
const U64_TEXT = /^(0|[1-9][0-9]{0,19})$/;
/** Strict amount: canonical decimal string (or bigint) in 0..2^63-1. */
export function parseAmount(value, label = "amount") {
  if (typeof value === "bigint") {
    if (value < 0n || value > MAX_AMOUNT) fail("amount range");
    return value;
  }
  if (typeof value !== "string" || !AMOUNT_TEXT.test(value)) fail(`${label} must be a canonical decimal string`);
  const parsed = BigInt(value);
  if (parsed > MAX_AMOUNT) fail("amount range");
  return parsed;
}
/** Full-range u64 (what the wire can carry). */
export function parseU64(value, label = "u64") {
  if (typeof value === "bigint") {
    if (value < 0n || value > U64_MAX) fail(`${label} out of range`);
    return value;
  }
  if (typeof value !== "string" || !U64_TEXT.test(value)) fail(`${label} must be a canonical decimal string`);
  const parsed = BigInt(value);
  if (parsed > U64_MAX) fail(`${label} out of range`);
  return parsed;
}
function small(value, max, label) {
  if (!Number.isInteger(value) || value < 0 || value > max) fail(`${label} out of range`);
  return value;
}
function list(value, n, label) {
  if (!Array.isArray(value) || value.length !== n) fail(`${label} must have exactly ${n} entries`);
  return value;
}
function exactKeys(value, keys, label) {
  if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).sort().join(",") !== [...keys].sort().join(","))
    fail(`${label} has unexpected fields`);
}

// ---------------------------------------------------------------------------
// Digests (FORMAT.md 2.1, 2.2)
// ---------------------------------------------------------------------------
/** True for 32 bytes (hex or Uint8Array) whose eight u32 LE limbs are all < p. */
export function isCanonicalDigest(value) {
  try {
    return P2.isCanonicalDigest(fixedBytes(value));
  } catch {
    return false;
  }
}
/** Returns the digest as hex; throws `noncanonical field element` for a limb >= p. */
export function assertDigest(value, label = "digest") {
  const bytes = fixedBytes(value, label);
  if (!P2.isCanonicalDigest(bytes)) fail("noncanonical field element");
  return bytesToHex(bytes);
}
/** A uniformly random canonical Digest (hex) from a CSPRNG; default Web Crypto. */
export const randomDigest = (getRandomValues) => bytesToHex(P2.randomDigest(getRandomValues));
const dg = (value, label) => {
  const bytes = fixedBytes(value, label);
  if (!P2.isCanonicalDigest(bytes)) fail("noncanonical field element");
  return bytes;
};
const amt = (value, label) => parseAmount(typeof value === "number" ? fail(`${label} must not be a JS number`) : value, label);

// ---------------------------------------------------------------------------
// Poseidon2 hashes (FORMAT.md 3.3, 3.4, 4). Hex in (or bytes), hex out.
// ---------------------------------------------------------------------------
/** owner = H_1(ask ‖ nk) */
export const ownerOf = (ask, nk) => bytesToHex(P2.owner(dg(ask, "ask"), dg(nk, "nk")));
/** binding = H_2(chain ‖ owner ‖ salt) */
export const noteBinding = (chain, owner, salt) => bytesToHex(P2.binding(dg(chain, "chain"), dg(owner, "owner"), dg(salt, "salt")));
/**
 * leaf = H_3(binding ‖ asset ‖ amt(amount)): the note commitment and tree leaf; also the
 * LEDGER's formula for a pool-output note (recipient_binding) and a genesis note.
 * NOTE the v5 argument order (binding first), unlike v4's noteLeaf(asset, amount, binding).
 */
export const noteLeaf = (binding, asset, amount) =>
  bytesToHex(P2.leaf(dg(binding, "binding"), dg(asset, "asset"), amt(amount, "amount")));
/** Commitment of a note { asset, amount, owner, salt } on `chain`. */
export const noteCommitment = (chain, note) => noteLeaf(noteBinding(chain, note.owner, note.salt), note.asset, note.amount);
/** nullifier = H_4(nk ‖ leaf ‖ chain) (v5 order). */
export const noteNullifier = (nk, leaf, chain) => bytesToHex(P2.nullifier(dg(nk, "nk"), dg(leaf, "leaf"), dg(chain, "chain")));
/** Plain asset id = H_6(chain ‖ issuance_secret). */
export const assetId = (chain, issuanceSecret) => bytesToHex(P2.plainAssetId(dg(chain, "chain"), dg(issuanceSecret, "issuance secret")));
/** Issuance cap = H_7(issuance_salt ‖ asset ‖ amt(supply)) (v5 order). */
export const issuanceCap = (salt, asset, supply) => bytesToHex(P2.cap(dg(salt, "issuance salt"), dg(asset, "asset"), amt(supply, "supply")));
/** Exchange binding = H_8 of the 96-element preimage. `kind` 2 or 3; `role` is not hashed. */
export function exchangeBinding({ chain, domain, kind, assetA, amountA, assetB, amountB, expires, outputsRole0, outputsRole1, nonce }) {
  if (kind !== KIND.EXCHANGE_PRIVATE && kind !== KIND.EXCHANGE_PUBLIC) fail("exchange kind is 2 or 3");
  return bytesToHex(
    P2.exchangeBinding({
      chain: dg(chain, "chain"),
      domain: dg(domain, "domain"),
      kind,
      expires: amt(expires, "expires"),
      assetA: dg(assetA, "assetA"),
      amountA: amt(amountA, "amountA"),
      assetB: dg(assetB, "assetB"),
      amountB: amt(amountB, "amountB"),
      nonce: dg(nonce, "nonce"),
      outputsRole0: list(outputsRole0, 2, "outputsRole0").map((x) => dg(x, "output")),
      outputsRole1: list(outputsRole1, 2, "outputsRole1").map((x) => dg(x, "output")),
    }),
  );
}
/** Root from a leaf, a u32 position and 32 sibling digests (leaf level first). */
export function merkleRoot(leaf, index, path) {
  small(index, 0xffffffff, "index");
  list(path, TREE_DEPTH, "path");
  return bytesToHex(P2.merkleRoot(dg(leaf, "leaf"), index, path.map((p) => dg(p, "path sibling"))));
}
/** domain = PB_16(chain(32) ‖ genesis_hash(64)). */
export const statementDomain = (chain, genesisHash) =>
  bytesToHex(P2.statementDomain(dg(chain, "chain"), fixedBytes(genesisHash, "genesis hash", 64)));
/** Recommended chain id: PB_17(seed bytes). Always a canonical non-zero digest in practice. */
export function chainIdFromSeed(seed) {
  if (!(seed instanceof Uint8Array) || seed.length < 1) fail("chain seed must be bytes");
  return bytesToHex(P2.chainId(seed));
}
/** Asset Digest of a ledger-derived 32-byte asset id (launch token): PB_19(id). */
export const externalAsset = (id) => bytesToHex(P2.externalAsset(fixedBytes(id, "external asset id")));
/** PB_t(bytes) for a free ledger tag (20..255), hex. */
export function byteHashHex(tag, bytes) {
  if (!Number.isInteger(tag) || tag < 20 || tag > 255) fail("byte-hash tags 20..255 are the free range");
  if (!(bytes instanceof Uint8Array)) fail("bytes required");
  return bytesToHex(P2.byteHash(tag, bytes));
}
export const NATIVE_ASSET_LABEL = P2.NATIVE_ASSET_LABEL;
/** NATIVE_ASSET_ID = PB_18("Lathen native coin XLH"), hex. */
export const NATIVE_ASSET_ID = bytesToHex(P2.NATIVE_ASSET_ID);
export const EMPTY_LEAF = bytesToHex(P2.EMPTY[0]);
export const EMPTY_ROOT = bytesToHex(P2.EMPTY_ROOT);

// ---------------------------------------------------------------------------
// SHA-256-family hashes outside the proof (FORMAT.md 3.5)
// ---------------------------------------------------------------------------
/** TH(tag, data) = SHA-256(u8(len(tag)) ‖ ascii(tag) ‖ data...), Uint8Array(32). */
export function taggedHash(tag, ...data) {
  if (typeof tag !== "string" || !/^[\x21-\x7e]{1,255}$/.test(tag)) fail("invalid hash tag");
  const h = new Sha256().update(Uint8Array.of(tag.length)).update(Uint8Array.from(tag, (c) => c.charCodeAt(0)));
  for (const part of data) h.update(part);
  return h.digest();
}
/** Envelope bytes from a Uint8Array or its canonical base64 text, optionally of a fixed size. */
export function envelopeBytes(envelope, length) {
  const data = typeof envelope === "string" ? base64ToBytes(envelope, "envelope") : envelope;
  if (!(data instanceof Uint8Array) || data.length === 0) fail("envelope must be bytes");
  if (length !== undefined && data.length !== length) fail(`envelope must be exactly ${length} bytes`);
  return data;
}
/** TH("Lathen/v5/envelope", chain ‖ u8(slot) ‖ envelope): slots 0, 1 outputs, 2 pool output. Hex. */
export const envelopeHash = (chain, slot, envelope, length) =>
  bytesToHex(taggedHash(TAGS.envelope, dg(chain, "chain"), Uint8Array.of(small(slot, 2, "envelope slot")), envelopeBytes(envelope, length)));
/** Transaction id = TH("Lathen/v5/transaction", journal_0 [‖ journal_1]) over JOURNAL bytes only. Hex. */
export function transactionId(journals) {
  if (!Array.isArray(journals) || journals.length < 1 || journals.length > 2) fail("one or two journals required");
  return bytesToHex(taggedHash(TAGS.transaction, ...journals.map((j) => input(j, JOURNAL_BYTES, "journal"))));
}
/** TH("Lathen/v5/address", chain ‖ u32(index) ‖ owner ‖ kem_public). Hex. */
export function addressCheck(chain, index, owner, kemPublic) {
  if (!(kemPublic instanceof Uint8Array) || kemPublic.length === 0) fail("KEM public key must be bytes");
  return bytesToHex(taggedHash(TAGS.address, dg(chain, "chain"), le32(small(index, 0xffffffff, "address index")), dg(owner, "owner"), kemPublic));
}

// ---------------------------------------------------------------------------
// Statement (journal), FORMAT.md section 5
// ---------------------------------------------------------------------------
const J = Object.freeze({
  magic: 0, version: 4, kind: 8, role: 9, reserved: 10, expires: 12, chain: 20, domain: 52, root: 84,
  nullifiers: 116, outputs: 180, envelopes: 244, fee_asset: 308, fee_amount: 340, issuance_asset: 348,
  issuance_cap: 380, exchange_binding: 412, swap_asset_a: 444, swap_amount_a: 476, swap_asset_b: 484,
  swap_amount_b: 516, market_ref: 524, value_asset: 556, value_amount: 588, min_out: 596,
  recipient_binding: 604, market_envelope: 636,
});
export const JOURNAL_OFFSETS = J;
export const STATEMENT_KEYS = Object.freeze([
  "version", "kind", "role", "expires", "chain", "domain", "root", "nullifiers", "outputs", "envelopes",
  "fee_asset", "fee_amount", "issuance_asset", "issuance_cap", "exchange_binding", "swap_asset_a",
  "swap_amount_a", "swap_asset_b", "swap_amount_b", "market_ref", "value_asset", "value_amount", "min_out",
  "recipient_binding", "market_envelope",
]);
/** Scalar Digest fields of the journal (type D). `nullifiers` and `outputs` are D pairs. */
export const STATEMENT_DIGESTS = Object.freeze([
  "chain", "domain", "root", "fee_asset", "issuance_asset", "issuance_cap", "exchange_binding",
  "swap_asset_a", "swap_asset_b", "value_asset", "recipient_binding",
]);
export const STATEMENT_DIGEST_PAIRS = Object.freeze(["nullifiers", "outputs"]);
/** Opaque Bytes32 fields (type B): SHA-256-family values, never digests. `envelopes` is a B pair. */
export const STATEMENT_BYTES32 = Object.freeze(["market_ref", "market_envelope"]);
export const STATEMENT_AMOUNTS = Object.freeze(["expires", "fee_amount", "swap_amount_a", "swap_amount_b", "value_amount", "min_out"]);
const HASH_FIELDS = [...STATEMENT_DIGESTS, ...STATEMENT_BYTES32];
const PAIR_FIELDS = [...STATEMENT_DIGEST_PAIRS, "envelopes"];

/** Exact field set, hex for every 32-byte value, decimal u64 strings; no per-kind rules. */
export function normalizeStatement(s) {
  exactKeys(s, STATEMENT_KEYS, "statement");
  const out = {
    version: small(s.version, 0xffffffff, "version"),
    kind: small(s.kind, 255, "kind"),
    role: small(s.role, 255, "role"),
  };
  for (const key of STATEMENT_KEYS) {
    if (key in out) continue;
    if (HASH_FIELDS.includes(key)) out[key] = bytesToHex(fixedBytes(s[key], key));
    else if (STATEMENT_AMOUNTS.includes(key)) out[key] = parseU64(s[key], key).toString(10);
    else out[key] = list(s[key], 2, key).map((x) => bytesToHex(fixedBytes(x, key)));
  }
  return Object.fromEntries(STATEMENT_KEYS.map((k) => [k, out[k]]));
}
/** Decoder step: every D field canonical, every A field <= MAX_AMOUNT (journal order). */
function assertStatementFields(s) {
  for (const key of STATEMENT_KEYS) {
    if (STATEMENT_DIGESTS.includes(key)) {
      if (!isCanonicalDigest(s[key])) fail("noncanonical field element");
    } else if (STATEMENT_DIGEST_PAIRS.includes(key)) {
      if (!s[key].every(isCanonicalDigest)) fail("noncanonical field element");
    } else if (STATEMENT_AMOUNTS.includes(key) && BigInt(s[key]) > MAX_AMOUNT) fail("amount range");
  }
}
/** The v4 zero rules (FORMAT.md 5), on a normalised statement. */
function assertZeroRules(s) {
  const exchange = s.kind === KIND.EXCHANGE_PRIVATE || s.kind === KIND.EXCHANGE_PUBLIC,
    pool = s.kind === KIND.POOL_BUY || s.kind === KIND.POOL_SELL,
    market = pool || s.kind === KIND.LAUNCH;
  if (
    (s.role !== 0 && !exchange) ||
    (s.kind !== KIND.ISSUANCE && (s.issuance_asset !== ZERO32 || s.issuance_cap !== ZERO32)) ||
    (!exchange && s.exchange_binding !== ZERO32) ||
    (s.kind !== KIND.EXCHANGE_PUBLIC &&
      (s.swap_asset_a !== ZERO32 || s.swap_amount_a !== "0" || s.swap_asset_b !== ZERO32 || s.swap_amount_b !== "0")) ||
    (!market && (s.market_ref !== ZERO32 || s.value_asset !== ZERO32 || s.value_amount !== "0")) ||
    (!pool && (s.min_out !== "0" || s.recipient_binding !== ZERO32 || s.market_envelope !== ZERO32))
  )
    fail("noncanonical statement");
}
/**
 * The journal decoder's refusals on a normalised statement, in FORMAT.md section 5 order:
 * kind, role, field elements / amount range, zero rules.
 */
export function assertCanonicalStatement(s) {
  if (s.kind > 6) fail("noncanonical kind");
  if (s.role > 1) fail("noncanonical role");
  assertStatementFields(s);
  assertZeroRules(s);
  return s;
}
/** 668 journal bytes (Uint8Array). `canonical: false` skips every rule (negative test material). */
export function encodeJournal(statement, { canonical = true } = {}) {
  const s = normalizeStatement(statement);
  if (canonical) assertCanonicalStatement(s);
  const out = new Uint8Array(JOURNAL_BYTES);
  for (let i = 0; i < 4; i++) out[i] = JOURNAL_MAGIC.charCodeAt(i);
  out.set(le32(s.version), J.version);
  out[J.kind] = s.kind;
  out[J.role] = s.role;
  for (const key of HASH_FIELDS) out.set(hexToBytes(s[key]), J[key]);
  for (const key of STATEMENT_AMOUNTS) out.set(le64(s[key]), J[key]);
  for (const key of PAIR_FIELDS) for (let i = 0; i < 2; i++) out.set(hexToBytes(s[key][i]), J[key] + 32 * i);
  return out;
}
function readStatement(data, base) {
  const h = (o) => bytesToHex(data.subarray(base + o, base + o + 32)),
    q = (o) => readU64(data, base + o).toString(10);
  return {
    version: readU32(data, base + J.version),
    kind: data[base + J.kind],
    role: data[base + J.role],
    expires: q(J.expires),
    chain: h(J.chain),
    domain: h(J.domain),
    root: h(J.root),
    nullifiers: [h(J.nullifiers), h(J.nullifiers + 32)],
    outputs: [h(J.outputs), h(J.outputs + 32)],
    envelopes: [h(J.envelopes), h(J.envelopes + 32)],
    fee_asset: h(J.fee_asset),
    fee_amount: q(J.fee_amount),
    issuance_asset: h(J.issuance_asset),
    issuance_cap: h(J.issuance_cap),
    exchange_binding: h(J.exchange_binding),
    swap_asset_a: h(J.swap_asset_a),
    swap_amount_a: q(J.swap_amount_a),
    swap_asset_b: h(J.swap_asset_b),
    swap_amount_b: q(J.swap_amount_b),
    market_ref: h(J.market_ref),
    value_asset: h(J.value_asset),
    value_amount: q(J.value_amount),
    min_out: q(J.min_out),
    recipient_binding: h(J.recipient_binding),
    market_envelope: h(J.market_envelope),
  };
}
const magicAt = (data, at, magic) => [0, 1, 2, 3].every((i) => data[at + i] === magic.charCodeAt(i));
/**
 * Decodes 668 journal bytes (Uint8Array or lowercase hex). Refusals, first failing rule:
 * `truncated wire`, `trailing wire bytes`, `statement wire domain`, `noncanonical kind`,
 * `noncanonical role`, `noncanonical field element` / `amount range`, `noncanonical statement`.
 */
export function decodeJournal(data, { canonical = true } = {}) {
  data = input(data, undefined, "journal");
  if (data.length < JOURNAL_BYTES) fail("truncated wire");
  if (data.length > JOURNAL_BYTES) fail("trailing wire bytes");
  if (!magicAt(data, 0, JOURNAL_MAGIC)) fail("statement wire domain");
  const s = readStatement(data, 0);
  if (!canonical) return s;
  if (s.kind > 6) fail("noncanonical kind");
  if (s.role > 1) fail("noncanonical role");
  assertStatementFields(s);
  if (data[J.reserved] !== 0 || data[J.reserved + 1] !== 0) fail("noncanonical statement");
  assertZeroRules(s);
  return s;
}
/**
 * The "V" rules of FORMAT.md section 8 on journal bytes: the decoder (steps 1-4, 8 for public
 * amounts) and then, in order, `invalid domain` (6), `invalid fee` (7), `duplicate note` (11),
 * `output binding` (12), `duplicate output` (13), `issuance fee` (16), `exchange binding` (20),
 * `market terms` (22), `recipient binding` (23). Returns the statement; throws V5CodecError
 * with the reason. NOT a proof check: a valid statement may have no proof.
 */
export function validateStatement(journal) {
  const s = decodeJournal(journal),
    pool = s.kind === KIND.POOL_BUY || s.kind === KIND.POOL_SELL;
  if (s.version !== V5_VERSION || s.chain === ZERO32 || s.domain === ZERO32 || s.expires === "0") fail("invalid domain");
  if ((s.fee_amount === "0") !== (s.fee_asset === ZERO32)) fail("invalid fee");
  if (s.nullifiers[0] === s.nullifiers[1]) fail("duplicate note");
  if (s.envelopes[0] === ZERO32 || s.envelopes[1] === ZERO32) fail("output binding");
  if (s.outputs[0] === s.outputs[1]) fail("duplicate output");
  if (s.kind === KIND.ISSUANCE && s.fee_amount !== "0") fail("issuance fee");
  if ((s.kind === KIND.EXCHANGE_PRIVATE || s.kind === KIND.EXCHANGE_PUBLIC) && s.exchange_binding === ZERO32) fail("exchange binding");
  if (
    (pool && (s.market_ref === ZERO32 || s.value_asset === ZERO32 || s.value_amount === "0" || s.min_out === "0")) ||
    (s.kind === KIND.LAUNCH && (s.market_ref === ZERO32 || (s.value_amount === "0") !== (s.value_asset === ZERO32)))
  )
    fail("market terms");
  if (pool && s.market_envelope === ZERO32) fail("recipient binding");
  return s;
}

/** The 192-element public-input vector of FORMAT.md section 7 (diagnostics and cross-checks). */
export function publicInputs(journal) {
  const s = decodeJournal(journal),
    d = (h) => P2.digestFromBytes(hexToBytes(h)),
    b = (h) => P2.bytes32Elems(hexToBytes(h)),
    a = (q) => P2.amountLimbs(BigInt(q));
  const out = [
    s.version, s.kind, ...[0, 1, 2, 3, 4, 5, 6].map((i) => (s.kind === i ? 1 : 0)), s.role, ...a(s.expires),
    ...d(s.chain), ...d(s.domain), ...d(s.root), ...d(s.nullifiers[0]), ...d(s.nullifiers[1]),
    ...d(s.outputs[0]), ...d(s.outputs[1]), ...b(s.envelopes[0]), ...b(s.envelopes[1]),
    ...d(s.fee_asset), ...a(s.fee_amount), ...d(s.issuance_asset), ...d(s.issuance_cap), ...d(s.exchange_binding),
    ...d(s.swap_asset_a), ...a(s.swap_amount_a), ...d(s.swap_asset_b), ...a(s.swap_amount_b), ...b(s.market_ref),
    ...d(s.value_asset), ...a(s.value_amount), ...a(s.min_out), ...d(s.recipient_binding), ...b(s.market_envelope),
  ];
  if (out.length !== PUBLIC_INPUT_COUNT) throw Error("internal: public input count");
  return out;
}

// ---------------------------------------------------------------------------
// Witness, FORMAT.md section 6 (every 32-byte field is a Digest)
// ---------------------------------------------------------------------------
const WO = Object.freeze({
  statement: 4, inputs: 672, outputs: 3064, issuance_secret: 3272, issuance_supply: 3304, issuance_salt: 3312,
  terms: 3344, recipient_owner: 3520, recipient_salt: 3552,
});
export const WITNESS_OFFSETS = WO;
const WITNESS_KEYS = ["public", "inputs", "outputs", "issuance_secret", "issuance_supply", "issuance_salt", "terms", "recipient_owner", "recipient_salt"];
const NOTE_KEYS = ["asset", "amount", "owner", "salt"];
const INPUT_KEYS = ["note", "ask", "nk", "index", "path"];
const TERMS_KEYS = ["asset_a", "amount_a", "asset_b", "amount_b", "counter_outputs", "nonce"];
const hx = (v, label) => bytesToHex(fixedBytes(v, label));
function normalizeNote(n, label) {
  exactKeys(n, NOTE_KEYS, label);
  return {
    asset: hx(n.asset, `${label}.asset`),
    amount: parseU64(n.amount, `${label}.amount`).toString(10),
    owner: hx(n.owner, `${label}.owner`),
    salt: hx(n.salt, `${label}.salt`),
  };
}
/** Normalises the structured witness (FORMAT.md 14 / v4 FORMAT.md 9 form). */
export function normalizeWitness(w) {
  exactKeys(w, WITNESS_KEYS, "witness");
  exactKeys(w.terms, TERMS_KEYS, "terms");
  return {
    public: normalizeStatement(w.public),
    inputs: list(w.inputs, 2, "inputs").map((i, k) => {
      exactKeys(i, INPUT_KEYS, `inputs[${k}]`);
      return {
        note: normalizeNote(i.note, `inputs[${k}].note`),
        ask: hx(i.ask, "ask"),
        nk: hx(i.nk, "nk"),
        index: small(i.index, 0xffffffff, "index"),
        path: list(i.path, TREE_DEPTH, "path").map((p) => hx(p, "path sibling")),
      };
    }),
    outputs: list(w.outputs, 2, "outputs").map((o, k) => normalizeNote(o, `outputs[${k}]`)),
    issuance_secret: hx(w.issuance_secret, "issuance_secret"),
    issuance_supply: parseU64(w.issuance_supply, "issuance_supply").toString(10),
    issuance_salt: hx(w.issuance_salt, "issuance_salt"),
    terms: {
      asset_a: hx(w.terms.asset_a, "terms.asset_a"),
      amount_a: parseU64(w.terms.amount_a, "terms.amount_a").toString(10),
      asset_b: hx(w.terms.asset_b, "terms.asset_b"),
      amount_b: parseU64(w.terms.amount_b, "terms.amount_b").toString(10),
      counter_outputs: list(w.terms.counter_outputs, 2, "counter_outputs").map((x) => hx(x, "counter output")),
      nonce: hx(w.terms.nonce, "terms.nonce"),
    },
    recipient_owner: hx(w.recipient_owner, "recipient_owner"),
    recipient_salt: hx(w.recipient_salt, "recipient_salt"),
  };
}
/** Every 32-byte private field of a normalised witness, for the canonical-digest check. */
export function witnessDigests(w) {
  return [
    ...w.inputs.flatMap((i) => [i.note.asset, i.note.owner, i.note.salt, i.ask, i.nk, ...i.path]),
    ...w.outputs.flatMap((o) => [o.asset, o.owner, o.salt]),
    w.issuance_secret,
    w.issuance_salt,
    w.terms.asset_a,
    w.terms.asset_b,
    ...w.terms.counter_outputs,
    w.terms.nonce,
    w.recipient_owner,
    w.recipient_salt,
  ];
}
/**
 * FORMAT.md section 8 steps 3-5 on a normalised witness: statement zero rules
 * (`noncanonical statement`), every Digest canonical in journal and witness
 * (`noncanonical field element`), kind-dependent private zeros (`noncanonical witness`).
 */
export function assertCanonicalWitness(w) {
  const s = w.public,
    kind = s.kind,
    exchange = kind === KIND.EXCHANGE_PRIVATE || kind === KIND.EXCHANGE_PUBLIC,
    pool = kind === KIND.POOL_BUY || kind === KIND.POOL_SELL,
    t = w.terms;
  if (kind > 6) fail("noncanonical kind");
  if (s.role > 1) fail("noncanonical role");
  assertZeroRules(s);
  if (![...STATEMENT_DIGESTS.map((k) => s[k]), ...s.nullifiers, ...s.outputs, ...witnessDigests(w)].every(isCanonicalDigest))
    fail("noncanonical field element");
  if (
    (kind !== KIND.ISSUANCE && (w.issuance_secret !== ZERO32 || w.issuance_supply !== "0" || w.issuance_salt !== ZERO32)) ||
    (!exchange &&
      (t.asset_a !== ZERO32 || t.amount_a !== "0" || t.asset_b !== ZERO32 || t.amount_b !== "0" ||
        t.counter_outputs[0] !== ZERO32 || t.counter_outputs[1] !== ZERO32 || t.nonce !== ZERO32)) ||
    (!pool && (w.recipient_owner !== ZERO32 || w.recipient_salt !== ZERO32))
  )
    fail("noncanonical witness");
  return w;
}
function writeNote(out, offset, note) {
  out.set(hexToBytes(note.asset), offset);
  out.set(le64(note.amount), offset + 32);
  out.set(hexToBytes(note.owner), offset + 40);
  out.set(hexToBytes(note.salt), offset + 72);
}
/** 3584 witness bytes (Uint8Array). The statement is embedded byte-identically at 4..672. */
export function encodeWitness(witness, { canonical = true } = {}) {
  const w = normalizeWitness(witness);
  if (canonical) assertCanonicalWitness(w);
  const out = new Uint8Array(WITNESS_BYTES);
  for (let i = 0; i < 4; i++) out[i] = WITNESS_MAGIC.charCodeAt(i);
  out.set(encodeJournal(w.public, { canonical: false }), WO.statement);
  w.inputs.forEach((i, k) => {
    const base = WO.inputs + INPUT_BYTES * k;
    writeNote(out, base, i.note);
    out.set(hexToBytes(i.ask), base + 104);
    out.set(hexToBytes(i.nk), base + 136);
    out.set(le32(i.index), base + 168);
    i.path.forEach((p, l) => out.set(hexToBytes(p), base + 172 + 32 * l));
  });
  w.outputs.forEach((o, k) => writeNote(out, WO.outputs + 104 * k, o));
  out.set(hexToBytes(w.issuance_secret), WO.issuance_secret);
  out.set(le64(w.issuance_supply), WO.issuance_supply);
  out.set(hexToBytes(w.issuance_salt), WO.issuance_salt);
  const t = WO.terms;
  out.set(hexToBytes(w.terms.asset_a), t);
  out.set(le64(w.terms.amount_a), t + 32);
  out.set(hexToBytes(w.terms.asset_b), t + 40);
  out.set(le64(w.terms.amount_b), t + 72);
  out.set(hexToBytes(w.terms.counter_outputs[0]), t + 80);
  out.set(hexToBytes(w.terms.counter_outputs[1]), t + 112);
  out.set(hexToBytes(w.terms.nonce), t + 144);
  out.set(hexToBytes(w.recipient_owner), WO.recipient_owner);
  out.set(hexToBytes(w.recipient_salt), WO.recipient_salt);
  return out;
}
/**
 * Decodes 3584 witness bytes. Refusals (FORMAT.md 8 steps 0-5): `truncated wire` /
 * `trailing wire bytes`, `witness wire domain`, `statement wire domain`, `noncanonical kind`,
 * `noncanonical role`, `noncanonical statement`, `noncanonical field element`,
 * `noncanonical witness`. Private amounts are full-range u64 here (the range is a relation
 * rule, step 8).
 */
export function decodeWitness(data, { canonical = true } = {}) {
  data = input(data, undefined, "witness");
  if (data.length < WITNESS_BYTES) fail("truncated wire");
  if (data.length > WITNESS_BYTES) fail("trailing wire bytes");
  if (!magicAt(data, 0, WITNESS_MAGIC)) fail("witness wire domain");
  if (!magicAt(data, WO.statement, JOURNAL_MAGIC)) fail("statement wire domain");
  const h = (o) => bytesToHex(data.subarray(o, o + 32)),
    q = (o) => readU64(data, o).toString(10),
    note = (o) => ({ asset: h(o), amount: q(o + 32), owner: h(o + 40), salt: h(o + 72) }),
    t = WO.terms;
  const w = {
    public: readStatement(data, WO.statement),
    inputs: [0, 1].map((k) => {
      const base = WO.inputs + INPUT_BYTES * k;
      return {
        note: note(base),
        ask: h(base + 104),
        nk: h(base + 136),
        index: readU32(data, base + 168),
        path: Array.from({ length: TREE_DEPTH }, (_, l) => h(base + 172 + 32 * l)),
      };
    }),
    outputs: [0, 1].map((k) => note(WO.outputs + 104 * k)),
    issuance_secret: h(WO.issuance_secret),
    issuance_supply: q(WO.issuance_supply),
    issuance_salt: h(WO.issuance_salt),
    terms: {
      asset_a: h(t),
      amount_a: q(t + 32),
      asset_b: h(t + 40),
      amount_b: q(t + 72),
      counter_outputs: [h(t + 80), h(t + 112)],
      nonce: h(t + 144),
    },
    recipient_owner: h(WO.recipient_owner),
    recipient_salt: h(WO.recipient_salt),
  };
  if (!canonical) return w;
  const r = WO.statement + J.reserved;
  if (w.public.kind <= 6 && w.public.role <= 1 && (data[r] !== 0 || data[r + 1] !== 0)) fail("noncanonical statement");
  return assertCanonicalWitness(w);
}

// ---------------------------------------------------------------------------
// Strict JSON forms (FORMAT.md 14)
// ---------------------------------------------------------------------------
const HEX32 = /^[0-9a-f]{64}$/;
/** A statement exactly as a host prints it: hex, canonical digests, amounts <= MAX_AMOUNT. */
export function assertStatementForm(s) {
  exactKeys(s, STATEMENT_KEYS, "statement");
  small(s.version, 0xffffffff, "version");
  small(s.kind, 6, "kind");
  small(s.role, 1, "role");
  const hexOk = (v, label) => {
    if (typeof v !== "string" || !HEX32.test(v)) fail(`${label} must be 64 lowercase hex characters`);
  };
  for (const key of HASH_FIELDS) hexOk(s[key], key);
  for (const key of PAIR_FIELDS) list(s[key], 2, key).forEach((x) => hexOk(x, key));
  for (const key of STATEMENT_AMOUNTS) {
    if (typeof s[key] !== "string") fail(`${key} must be a decimal string`);
    parseAmount(s[key], key);
  }
  assertStatementFields(s);
  return s;
}
