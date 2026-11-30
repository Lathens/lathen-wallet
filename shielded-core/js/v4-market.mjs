// Statement v4 market state machine: launches and launch pools.
//
// Pure, deterministic and dependency-free (node:crypto only). The v4 ledger
// calls this module at block inclusion, after it has verified the proof and
// decoded the 668-byte journal. Nothing here verifies proofs, touches notes,
// reads a clock, draws randomness or performs I/O. Every function takes its
// whole input as arguments and returns new frozen values; a rejection throws a
// MarketError with a stable `code` and leaves the input state untouched.
//
// Sources: docs/protocol/phase3-markets.md (economics) and
// shielded-core/staging/v4/vectors/FORMAT.md (bytes). The curve arithmetic is
// a copy of shielded-core/market-model/market.mjs `computeBuy`, `computeSell`
// and `splitFee` (they are not exported there); tests/v4-market-model.test.mjs
// checks this copy against the model on worked examples and random runs.
//
// INTERFACE ADJUSTMENTS (see docs/protocol/v4-market-implementation.md):
//  1. createMarketState(config?) takes an OPTIONAL policy object (designated
//     quote asset, required launch fee, intent TTL). With no argument: any
//     quote asset, launch fee zero, TTL 64 blocks.
//  2. applyLaunch accepts `journal: null` only when the required launch fee is
//     zero (FORMAT.md 6.1: a fee-less launch may carry no proof).
//  3. ctx may carry `anchorHeight` (the height at which the ledger recorded the
//     journal's root). FORMAT.md 8.9 bounds expiry against it; the frozen ctx
//     has no such field, so without it only `height <= expires` and
//     `expires - height < maxIntentTtl` are enforced here and the ledger must
//     enforce the anchor rule itself.
//  4. `expires` is compared with ctx.height only (FORMAT.md 8.9). ctx.time is
//     recorded in public records and never used for admission.
//  5. Amounts cross this boundary as canonical decimal strings; the output
//     amount returned to the ledger is a decimal string.

import { createHash } from "node:crypto";

// ------------------------------------------------------------------ constants

export const MAX_AMOUNT = (1n << 63n) - 1n; // FORMAT.md section 1
export const U64_MAX = (1n << 64n) - 1n;
const U128_MAX = (1n << 128n) - 1n;
export const BPS_DENOMINATOR = 10_000n;
export const MAX_FEE_BPS = 1_000n;
export const MAX_PROTOCOL_FEE_SHARE_BPS = 10_000n;
export const MAX_DECIMALS = 18n;
export const DEFAULT_MAX_INTENT_TTL = 64n;
export const MAX_NAME_BYTES = 32;
export const MAX_DESCRIPTION_CHARS = 500; // Unicode code points
export const MAX_DESCRIPTION_BYTES = 2000; // UTF-8 bytes (4 per code point worst case)
export const MAX_IMAGE_BYTES = 512000;
export const IMAGE_MEDIA_TYPES = Object.freeze({ "image/png": 1, "image/jpeg": 2, "image/webp": 3 });
export const STATEMENT_VERSION = 4;
export const KIND_POOL_BUY = 4;
export const KIND_POOL_SELL = 5;
export const KIND_LAUNCH = 6;
export const PHASE_CURVE = 0;
export const PHASE_GRADUATED = 1;
export const ZERO_HASH = "00".repeat(32);
export const STATE_FORMAT = "lathen-v4-market-state";
export const STATE_LAYOUT_VERSION = 1;

// Tags fixed by FORMAT.md 2.1 / 6.1 (market model tags, ledger-computed).
export const MODEL_TAGS = Object.freeze({
  params: "Lathen/market/launch-params/v1",
  // Used instead of v1 only when the launch carries a description or an image.
  paramsMeta: "Lathen/market/launch-params/v2",
  asset: "Lathen/market/launch-asset/v1",
  pool: "Lathen/market/pool-id/v1",
});
// Tags introduced by this module for the market commitment.
export const MARKET_TAGS = Object.freeze({
  root: "Lathen/v4/market-root",
  config: "Lathen/v4/market-conf",
  list: "Lathen/v4/market-list",
  fold: "Lathen/v4/market-fold",
  pool: "Lathen/v4/market-pool",
  settle: "Lathen/v4/market-settle",
});

export const REASONS = Object.freeze([
  "E_STATE", // not a state produced by this module / malformed serialized state
  "E_ARGS", // malformed call arguments
  "E_CTX", // malformed block context
  "E_JOURNAL", // malformed or non-canonical journal object
  "E_KIND", // journal kind does not belong to this entry point
  "E_CHAIN", // chain / domain / version mismatch
  "E_PARAMS", // launch parameters invalid
  "E_PARAMS_HASH", // hash(params) != journal.market_ref
  "E_QUOTE_POLICY", // quote asset not allowed
  "E_LAUNCH_FEE", // launch fee leg != required fee
  "E_DUPLICATE", // launch asset / pool already exists
  "E_POOL", // unknown pool
  "E_ASSET", // value_asset does not match the pool and side
  "E_EXPIRED", // height > expires
  "E_WINDOW", // expiry window not admissible
  "E_AMOUNT", // zero or out-of-range input amount
  "E_DUST", // fee consumes the input or output would be zero
  "E_OVERFLOW", // a bounded counter would exceed its width
  "E_SUPPLY", // sell exceeds circulating supply
  "E_INSOLVENT", // real quote reserve cannot pay (unreachable, defence in depth)
  "E_SLIPPAGE", // amount_out < min_out
  "E_OUTPUT_RANGE", // amount_out > MAX_AMOUNT
  "E_INTERNAL", // arithmetic self-check failed (a bug)
  "E_INVARIANT", // state invariant failed (a bug or a forged serialized state)
]);

export class MarketError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = "MarketError";
    this.code = code;
  }
}
const fail = (code, message) => {
  throw new MarketError(code, message);
};

// ------------------------------------------------------------------ hashing

const HEX32 = /^[0-9a-f]{64}$/;
const isHex32 = (x) => typeof x === "string" && HEX32.test(x);

function u64le(x) {
  if (typeof x !== "bigint" || x < 0n || x > U64_MAX)
    fail("E_INTERNAL", "u64 encoding out of range");
  const out = Buffer.alloc(8);
  out.writeBigUInt64LE(x);
  return out;
}
function u32le(x) {
  const out = Buffer.alloc(4);
  out.writeUInt32LE(x);
  return out;
}
const hx = (x) => {
  if (!isHex32(x)) fail("E_INTERNAL", "hash encoding");
  return Buffer.from(x, "hex");
};
const lp = (text) => {
  const raw = Buffer.from(text, "utf8");
  if (raw.length === 0 || raw.length > 255) fail("E_INTERNAL", "length prefix");
  return Buffer.concat([Buffer.from([raw.length]), raw]);
};

// TH(tag, data) = SHA-256( u8(len(tag)) || ascii(tag) || data ), FORMAT.md 2.1.
export function taggedHash(tag, ...fields) {
  const h = createHash("sha256");
  h.update(lp(tag));
  for (const field of fields) h.update(field);
  return h.digest("hex");
}

// ------------------------------------------------------------------ input parsing

function plainObject(x, code, what) {
  if (x === null || typeof x !== "object" || Array.isArray(x))
    fail(code, `${what} must be an object`);
  const proto = Object.getPrototypeOf(x);
  if (proto !== Object.prototype && proto !== null)
    fail(code, `${what} must be a plain object`);
  return x;
}
// Exact-key check on untrusted objects. Own keys only (so a JSON-parsed
// "__proto__" key is an unknown field), no symbols, no accessors.
function checkKeys(obj, allowed, required, code, what) {
  for (const key of Reflect.ownKeys(obj)) {
    if (typeof key !== "string" || !allowed.has(key))
      fail(code, `${what} has an unknown field`);
    const d = Object.getOwnPropertyDescriptor(obj, key);
    if (!d || !("value" in d)) fail(code, `${what} has an accessor field`);
  }
  for (const key of required)
    if (!Object.hasOwn(obj, key)) fail(code, `${what} is missing ${key}`);
}
const own = (obj, key) => (Object.hasOwn(obj, key) ? obj[key] : undefined);

const DEC_U64 = /^(0|[1-9][0-9]{0,19})$/;
function decU64(x, max, code, what) {
  if (typeof x !== "string" || !DEC_U64.test(x))
    fail(code, `${what} must be a canonical decimal string`);
  const v = BigInt(x);
  if (v > max) fail(code, `${what} out of range`);
  return v;
}
// Small integers at the JSON boundary: a safe-integer number or its canonical
// decimal string.
function smallInt(x, max, code, what) {
  let v;
  if (typeof x === "number" && Number.isSafeInteger(x) && x >= 0) v = BigInt(x);
  else if (typeof x === "string" && DEC_U64.test(x)) v = BigInt(x);
  else fail(code, `${what} must be a non-negative integer`);
  if (v > max) fail(code, `${what} out of range`);
  return v;
}
// Ledger-internal integers (ctx): bigint, safe-integer number or decimal string.
function ctxU64(x, what) {
  if (typeof x === "bigint") {
    if (x < 0n || x > U64_MAX) fail("E_CTX", `${what} out of range`);
    return x;
  }
  return smallInt(x, U64_MAX, "E_CTX", what);
}
function hash32(x, code, what) {
  if (!isHex32(x)) fail(code, `${what} must be 32 bytes of lowercase hex`);
  return x;
}

function parseCtx(ctx) {
  if (ctx === null || typeof ctx !== "object") fail("E_CTX", "ctx must be an object");
  const height = ctxU64(own(ctx, "height"), "height");
  if (height === 0n) fail("E_CTX", "height must be positive");
  const time = ctxU64(own(ctx, "time"), "time");
  const chainId = hash32(own(ctx, "chainId"), "E_CTX", "chainId");
  const domain = hash32(own(ctx, "domain"), "E_CTX", "domain");
  const txId = hash32(own(ctx, "txId"), "E_CTX", "txId");
  if (chainId === ZERO_HASH || domain === ZERO_HASH || txId === ZERO_HASH)
    fail("E_CTX", "chainId, domain and txId must be non-zero");
  const rawAnchor = own(ctx, "anchorHeight");
  const anchorHeight =
    rawAnchor === undefined || rawAnchor === null
      ? null
      : ctxU64(rawAnchor, "anchorHeight");
  return { height, time, chainId, domain, txId, anchorHeight };
}

// Journal object, FORMAT.md section 9 field names.
const J_HASHES = [
  "chain",
  "domain",
  "root",
  "fee_asset",
  "issuance_asset",
  "issuance_cap",
  "exchange_binding",
  "swap_asset_a",
  "swap_asset_b",
  "market_ref",
  "value_asset",
  "recipient_binding",
  "market_envelope",
];
const J_AMOUNTS = [
  "expires",
  "fee_amount",
  "swap_amount_a",
  "swap_amount_b",
  "value_amount",
  "min_out",
];
const J_PAIRS = ["nullifiers", "outputs", "envelopes"];
const J_SMALL = ["version", "kind", "role"];
const J_ALLOWED = new Set([...J_HASHES, ...J_AMOUNTS, ...J_PAIRS, ...J_SMALL]);
const J_REQUIRED = [
  "version",
  "kind",
  "expires",
  "chain",
  "domain",
  "market_ref",
  "value_asset",
  "value_amount",
];
const J_ZERO_HASH_FOR_MARKET = [
  "issuance_asset",
  "issuance_cap",
  "exchange_binding",
  "swap_asset_a",
  "swap_asset_b",
];

// Type-checks every field that is present, requires the fields this module
// reads, and enforces the decoder's canonical-zero rules for market kinds.
function parseJournal(journal) {
  plainObject(journal, "E_JOURNAL", "journal");
  checkKeys(journal, J_ALLOWED, J_REQUIRED, "E_JOURNAL", "journal");
  // No prototype: a field absent from the journal must read as undefined even
  // if Object.prototype has been polluted with that name.
  const j = Object.create(null);
  for (const key of J_SMALL) {
    const v = own(journal, key);
    if (v === undefined) continue;
    if (typeof v !== "number" || !Number.isInteger(v) || v < 0 || v > 255)
      fail("E_JOURNAL", `${key} must be a small JSON number`);
    j[key] = v;
  }
  for (const key of J_HASHES) {
    const v = own(journal, key);
    if (v === undefined) continue;
    j[key] = hash32(v, "E_JOURNAL", key);
  }
  for (const key of J_AMOUNTS) {
    const v = own(journal, key);
    if (v === undefined) continue;
    j[key] = decU64(v, key === "expires" ? U64_MAX : MAX_AMOUNT, "E_JOURNAL", key);
  }
  for (const key of J_PAIRS) {
    const v = own(journal, key);
    if (v === undefined) continue;
    if (!Array.isArray(v) || v.length !== 2) fail("E_JOURNAL", `${key} must be two hashes`);
    for (let i = 0; i < 2; i++) hash32(v[i], "E_JOURNAL", `${key}[${i}]`);
  }
  if ((j.role ?? 0) !== 0) fail("E_JOURNAL", "role must be 0 for market kinds");
  for (const key of J_ZERO_HASH_FOR_MARKET)
    if ((j[key] ?? ZERO_HASH) !== ZERO_HASH)
      fail("E_JOURNAL", `${key} must be zero for market kinds`);
  for (const key of ["swap_amount_a", "swap_amount_b"])
    if ((j[key] ?? 0n) !== 0n) fail("E_JOURNAL", `${key} must be zero for market kinds`);
  return j;
}

function checkDomain(j, ctx, state) {
  if (j.version !== STATEMENT_VERSION) fail("E_CHAIN", "statement version is not 4");
  if (j.chain !== ctx.chainId) fail("E_CHAIN", "journal chain is not this chain");
  if (j.domain !== ctx.domain) fail("E_CHAIN", "journal domain is not this chain's domain");
  if (state.chainId !== null && state.chainId !== ctx.chainId)
    fail("E_CHAIN", "market state belongs to another chain");
}

// ------------------------------------------------------------------ launch parameters

const PARAM_KEYS = [
  "name",
  "ticker",
  "decimals",
  "metadataHash",
  "quoteAsset",
  "curveSupply",
  "virtualQuote",
  "feeBps",
  "protocolFeeShareBps",
  "graduationQuote",
  "launchSalt",
];
const PARAM_KEY_SET = new Set([...PARAM_KEYS, "description", "image"]);
// Description: controls other than LF, format, surrogate, private-use,
// unassigned, line and paragraph separators are refused.
const DESC_FORBIDDEN = /[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\p{Zl}\p{Zp}]/u;
const IMAGE_KEYS = new Set(["sha256", "mediaType", "bytes"]);

function validateDescription(d) {
  if (d === undefined) return "";
  if (typeof d !== "string") fail("E_PARAMS", "description must be a string");
  if (DESC_FORBIDDEN.test(d.replace(/\n/g, "")))
    fail("E_PARAMS", "description contains a control, format or unassigned character");
  if (d !== d.normalize("NFC")) fail("E_PARAMS", "description must be NFC-normalized");
  if ([...d].length > MAX_DESCRIPTION_CHARS || Buffer.byteLength(d, "utf8") > MAX_DESCRIPTION_BYTES)
    fail("E_PARAMS", "description is too long");
  if (d !== d.trim()) fail("E_PARAMS", "description must not start or end with whitespace");
  return d;
}

function validateImage(im) {
  if (im === undefined || im === null) return null;
  plainObject(im, "E_PARAMS", "image");
  checkKeys(im, IMAGE_KEYS, ["sha256", "mediaType", "bytes"], "E_PARAMS", "image");
  hash32(im.sha256, "E_PARAMS", "image.sha256");
  if (!Object.hasOwn(IMAGE_MEDIA_TYPES, im.mediaType))
    fail("E_PARAMS", "image.mediaType must be image/png, image/jpeg or image/webp");
  if (!Number.isSafeInteger(im.bytes) || im.bytes < 1 || im.bytes > MAX_IMAGE_BYTES)
    fail("E_PARAMS", "image.bytes must be an integer in 1..512000");
  return Object.freeze({ sha256: im.sha256, mediaType: im.mediaType, bytes: im.bytes });
}
// Control, format (bidi overrides, zero-width), surrogate, private-use,
// unassigned, line and paragraph separators are refused in names.
const NAME_FORBIDDEN = /[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\p{Zl}\p{Zp}]/u;
const TICKER = /^[A-Z][A-Z0-9]{1,11}$/;

// Public launch parameters at the JSON boundary:
//   name, ticker: strings; metadataHash, quoteAsset, launchSalt: 64 hex;
//   curveSupply, virtualQuote, graduationQuote: canonical decimal strings;
//   decimals, feeBps, protocolFeeShareBps: JSON integers (or decimal strings).
// Returns the internal form (BigInt quantities), frozen.
export function validateLaunchParams(params) {
  plainObject(params, "E_PARAMS", "params");
  checkKeys(params, PARAM_KEY_SET, PARAM_KEYS, "E_PARAMS", "params");
  const name = params.name;
  const ticker = params.ticker;
  if (typeof name !== "string" || typeof ticker !== "string")
    fail("E_PARAMS", "name and ticker must be strings");
  if (NAME_FORBIDDEN.test(name))
    fail("E_PARAMS", "name contains a control, format or unassigned character");
  if (name !== name.normalize("NFC")) fail("E_PARAMS", "name must be NFC-normalized");
  const nameBytes = Buffer.byteLength(name, "utf8");
  if (nameBytes < 1 || nameBytes > MAX_NAME_BYTES || name !== name.trim())
    fail("E_PARAMS", "name must be 1..32 UTF-8 bytes without outer spaces");
  if (!TICKER.test(ticker))
    fail("E_PARAMS", "ticker must be 2..12 characters A-Z0-9, letter first");
  const decimals = smallInt(params.decimals, MAX_DECIMALS, "E_PARAMS", "decimals");
  for (const key of ["metadataHash", "quoteAsset", "launchSalt"])
    hash32(params[key], "E_PARAMS", key);
  if (params.quoteAsset === ZERO_HASH) fail("E_PARAMS", "quote asset must be set");
  const curveSupply = decU64(params.curveSupply, MAX_AMOUNT, "E_PARAMS", "curveSupply");
  if (curveSupply < 2n) fail("E_PARAMS", "curve supply must be at least 2 units");
  const virtualQuote = decU64(params.virtualQuote, MAX_AMOUNT, "E_PARAMS", "virtualQuote");
  if (virtualQuote < 1n) fail("E_PARAMS", "virtual quote reserve must be positive");
  const feeBps = smallInt(params.feeBps, MAX_FEE_BPS, "E_PARAMS", "feeBps");
  const protocolFeeShareBps = smallInt(
    params.protocolFeeShareBps,
    MAX_PROTOCOL_FEE_SHARE_BPS,
    "E_PARAMS",
    "protocolFeeShareBps",
  );
  const graduationQuote = decU64(
    params.graduationQuote,
    MAX_AMOUNT,
    "E_PARAMS",
    "graduationQuote",
  );
  const description = validateDescription(params.description);
  const image = validateImage(params.image);
  return Object.freeze({
    name,
    ticker,
    decimals,
    description,
    image,
    metadataHash: params.metadataHash,
    quoteAsset: params.quoteAsset,
    curveSupply,
    virtualQuote,
    feeBps,
    protocolFeeShareBps,
    graduationQuote,
    launchSalt: params.launchSalt,
  });
}

// Params-hash preimage. Launches without a description and without an image
// keep the original v1 preimage (earlier vectors and ids are unchanged). Any
// launch with metadata uses tag ".../v2" and the v1 fields followed by:
// u16le(len(description_utf8)) || description_utf8 || u8(image_present)
// [|| sha256(32) || u8(media code: 1 png, 2 jpeg, 3 webp) || u32le(bytes)].
function paramsHashInternal(chainId, p) {
  const meta = p.description !== "" || p.image !== null;
  const tail = [];
  if (meta) {
    const d = Buffer.from(p.description, "utf8");
    const len = Buffer.alloc(2);
    len.writeUInt16LE(d.length);
    tail.push(len, d);
    if (p.image === null) tail.push(Buffer.from([0]));
    else {
      const n = Buffer.alloc(4);
      n.writeUInt32LE(p.image.bytes);
      tail.push(
        Buffer.from([1]),
        hx(p.image.sha256),
        Buffer.from([IMAGE_MEDIA_TYPES[p.image.mediaType]]),
        n,
      );
    }
  }
  return taggedHash(
    meta ? MODEL_TAGS.paramsMeta : MODEL_TAGS.params,
    hx(chainId),
    hx(p.quoteAsset),
    u64le(p.curveSupply),
    u64le(p.virtualQuote),
    u64le(p.feeBps),
    u64le(p.protocolFeeShareBps),
    u64le(p.graduationQuote),
    u64le(p.decimals),
    lp(p.ticker),
    lp(p.name),
    hx(p.metadataHash),
    hx(p.launchSalt),
    ...tail,
  );
}
const assetIdInternal = (chainId, paramsHash) =>
  taggedHash(MODEL_TAGS.asset, hx(chainId), hx(paramsHash));
const poolIdInternal = (chainId, tokenAsset) =>
  taggedHash(MODEL_TAGS.pool, hx(chainId), hx(tokenAsset));

// What a wallet puts in a kind 6 journal's market_ref, and the ids that follow.
export function launchIds(chainId, params) {
  if (!isHex32(chainId) || chainId === ZERO_HASH)
    fail("E_PARAMS", "chain must be 32 bytes of non-zero hex");
  const p = validateLaunchParams(params);
  const paramsHash = paramsHashInternal(chainId, p);
  const tokenAsset = assetIdInternal(chainId, paramsHash);
  if (tokenAsset === p.quoteAsset) fail("E_PARAMS", "token and quote asset must differ");
  return Object.freeze({
    paramsHash,
    tokenAsset,
    poolId: poolIdInternal(chainId, tokenAsset),
  });
}
export const launchParamsHash = (chainId, params) => launchIds(chainId, params).paramsHash;

const paramsToJson = (p) => ({
  curveSupply: p.curveSupply.toString(),
  decimals: Number(p.decimals),
  // Emitted only when set, so launches without metadata serialize as before.
  ...(p.description !== "" ? { description: p.description } : {}),
  feeBps: Number(p.feeBps),
  graduationQuote: p.graduationQuote.toString(),
  ...(p.image !== null ? { image: { ...p.image } } : {}),
  launchSalt: p.launchSalt,
  metadataHash: p.metadataHash,
  name: p.name,
  protocolFeeShareBps: Number(p.protocolFeeShareBps),
  quoteAsset: p.quoteAsset,
  ticker: p.ticker,
  virtualQuote: p.virtualQuote.toString(),
});

// ------------------------------------------------------------------ arithmetic
// Copied from market-model/market.mjs (computeBuy, computeSell, splitFee) with
// the v4 bounds added. Stored quantities are u64; products are asserted u128.

function u128(x) {
  if (typeof x !== "bigint" || x < 0n || x > U128_MAX)
    fail("E_INTERNAL", "intermediate does not fit u128");
  return x;
}
function mul(a, b) {
  if (a < 0n || a > U64_MAX || b < 0n || b > U64_MAX)
    fail("E_INTERNAL", "factor does not fit u64");
  return u128(a * b);
}
const divFloor = (n, d) => {
  if (d <= 0n) fail("E_INTERNAL", "division by zero");
  return n / d;
};
const divCeil = (n, d) => {
  if (d <= 0n) fail("E_INTERNAL", "division by zero");
  return n === 0n ? 0n : (n - 1n) / d + 1n;
};

function splitFee(base, params) {
  // Fee rounds up (pool's favour); the protocol's share of it rounds down, so
  // the remainder stays in the reserves.
  const fee = divCeil(u128(base * params.feeBps), BPS_DENOMINATOR);
  const protocolFee = divFloor(u128(fee * params.protocolFeeShareBps), BPS_DENOMINATOR);
  return { fee, protocolFee, poolFee: fee - protocolFee };
}

const effectiveQuote = (pool) => pool.quoteReserve + pool.virtualQuote;
const circulatingOf = (pool) => pool.params.curveSupply - pool.burned - pool.tokenReserve;

function computeBuy(pool, quoteIn) {
  if (typeof quoteIn !== "bigint" || quoteIn < 1n || quoteIn > MAX_AMOUNT)
    fail("E_AMOUNT", "quote input must be 1..2^63-1");
  const p = pool.params;
  const X = effectiveQuote(pool);
  const Y = pool.tokenReserve;
  // v4 bound: real quote held for the pool (reserve + accrued protocol fees)
  // never exceeds one note's maximum. In a sound ledger it cannot: a plain
  // asset's supply is at most MAX_AMOUNT. Implies X + quoteIn <= 2^64 - 2.
  if (pool.quoteReserve + pool.protocolFees + quoteIn > MAX_AMOUNT)
    fail("E_OVERFLOW", "quote reserve bound exceeded");
  const { fee, protocolFee, poolFee } = splitFee(quoteIn, p);
  const netIn = quoteIn - fee;
  if (netIn <= 0n) fail("E_DUST", "input does not cover the fee");
  // Output rounds down.
  const tokenOut = divFloor(mul(Y, netIn), X + netIn);
  if (tokenOut === 0n) fail("E_DUST", "input buys less than one token unit");
  let tokenReserve = Y - tokenOut;
  const quoteReserve = pool.quoteReserve + netIn + poolFee;
  if (tokenReserve < 1n) fail("E_INTERNAL", "token reserve emptied");
  if (mul(quoteReserve + pool.virtualQuote, tokenReserve) < mul(X, Y))
    fail("E_INTERNAL", "constant product decreased on buy");

  let phase = pool.phase;
  let virtualQuote = pool.virtualQuote;
  let burnedNow = 0n;
  let graduates = false;
  if (
    phase === PHASE_CURVE &&
    p.graduationQuote > 0n &&
    quoteReserve >= p.graduationQuote
  ) {
    // Graduation: drop the virtual reserve and burn the surplus tokens so the
    // marginal price is continuous. The kept reserve rounds UP, so the price
    // right after graduation is never above the price right before it.
    const kept = divCeil(mul(quoteReserve, tokenReserve), quoteReserve + virtualQuote);
    if (kept < 1n || kept > tokenReserve)
      fail("E_INTERNAL", "graduation reserve out of range");
    burnedNow = tokenReserve - kept;
    tokenReserve = kept;
    virtualQuote = 0n;
    phase = PHASE_GRADUATED;
    graduates = true;
  }
  return {
    amountIn: quoteIn,
    amountOut: tokenOut,
    fee,
    protocolFee,
    poolFee,
    burned: burnedNow,
    graduates,
    next: {
      phase,
      tokenReserve,
      quoteReserve,
      virtualQuote,
      protocolFees: pool.protocolFees + protocolFee,
      burned: pool.burned + burnedNow,
    },
  };
}

function computeSell(pool, tokenIn) {
  if (typeof tokenIn !== "bigint" || tokenIn < 1n || tokenIn > MAX_AMOUNT)
    fail("E_AMOUNT", "token input must be 1..2^63-1");
  const p = pool.params;
  const X = effectiveQuote(pool);
  const Y = pool.tokenReserve;
  // A sound ledger can never present more than the circulating supply, because
  // the notes do not exist. The pool still refuses, as defence in depth.
  if (tokenIn > circulatingOf(pool)) fail("E_SUPPLY", "sell exceeds circulating supply");
  // Gross proceeds round down; the fee on them rounds up.
  const gross = divFloor(mul(X, tokenIn), Y + tokenIn);
  const { fee, protocolFee, poolFee } = splitFee(gross, p);
  const quoteOut = gross - fee;
  if (quoteOut <= 0n) fail("E_DUST", "proceeds do not cover the fee");
  if (gross - poolFee > pool.quoteReserve)
    fail("E_INSOLVENT", "real quote reserve cannot pay this sell");
  const quoteReserve = pool.quoteReserve - gross + poolFee;
  const tokenReserve = Y + tokenIn;
  if (pool.phase === PHASE_GRADUATED && quoteReserve < 1n)
    fail("E_INTERNAL", "quote reserve emptied");
  if (mul(quoteReserve + pool.virtualQuote, tokenReserve) < mul(X, Y))
    fail("E_INTERNAL", "constant product decreased on sell");
  return {
    amountIn: tokenIn,
    amountOut: quoteOut,
    fee,
    protocolFee,
    poolFee,
    burned: 0n,
    graduates: false,
    next: {
      phase: pool.phase,
      tokenReserve,
      quoteReserve,
      virtualQuote: pool.virtualQuote,
      protocolFees: pool.protocolFees + protocolFee,
      burned: pool.burned,
    },
  };
}

// Wallet helper: minimum acceptable output for a tolerance in basis points.
// Rounds up, so the bound is never looser than requested, and is at least 1.
export function minOutFor(quotedOut, toleranceBps) {
  const q = typeof quotedOut === "bigint" ? quotedOut : decU64(quotedOut, MAX_AMOUNT, "E_AMOUNT", "quoted output");
  const t = typeof toleranceBps === "bigint" ? toleranceBps : smallInt(toleranceBps, BPS_DENOMINATOR, "E_AMOUNT", "tolerance");
  if (q < 1n || q > MAX_AMOUNT) fail("E_AMOUNT", "quoted output must be 1..2^63-1");
  if (t < 0n || t >= BPS_DENOMINATOR) fail("E_AMOUNT", "tolerance must be below 10000 bps");
  const min = divCeil(q * (BPS_DENOMINATOR - t), BPS_DENOMINATOR);
  return (min < 1n ? 1n : min).toString();
}

// ------------------------------------------------------------------ state

// States are frozen and branded: only values produced by this module are
// accepted, so no caller-built object (or polluted prototype) reaches the
// arithmetic, and no accepted state can be mutated.
const KNOWN_STATES = new WeakSet();
const POOL_HASH_CACHE = new WeakMap();
const ROOT_CACHE = new WeakMap();

function brand(state) {
  Object.freeze(state.config);
  Object.freeze(state.pools);
  Object.freeze(state);
  KNOWN_STATES.add(state);
  return state;
}
function requireState(state) {
  if (state === null || typeof state !== "object" || !KNOWN_STATES.has(state))
    fail("E_STATE", "not a market state produced by this module");
  return state;
}

const CONFIG_KEYS = new Set(["quoteAsset", "launchFee", "maxIntentTtl"]);
const LAUNCH_FEE_KEYS = new Set(["asset", "amount"]);

// config (all optional):
//   quoteAsset:   64 hex — the only asset pools may be priced in; null = any.
//   launchFee:    { asset: 64 hex, amount: decimal string } required from every
//                 launch as the kind 6 public value leg; omitted/null = none.
//   maxIntentTtl: blocks (default 64).
export function createMarketState(config = {}) {
  plainObject(config, "E_ARGS", "config");
  checkKeys(config, CONFIG_KEYS, [], "E_ARGS", "config");
  const rawQuote = own(config, "quoteAsset");
  let quoteAsset = null;
  if (rawQuote !== undefined && rawQuote !== null) {
    quoteAsset = hash32(rawQuote, "E_ARGS", "quoteAsset");
    if (quoteAsset === ZERO_HASH) fail("E_ARGS", "quoteAsset must be non-zero");
  }
  let launchFeeAsset = ZERO_HASH;
  let launchFeeAmount = 0n;
  const rawFee = own(config, "launchFee");
  if (rawFee !== undefined && rawFee !== null) {
    plainObject(rawFee, "E_ARGS", "launchFee");
    checkKeys(rawFee, LAUNCH_FEE_KEYS, ["asset", "amount"], "E_ARGS", "launchFee");
    launchFeeAmount = decU64(rawFee.amount, MAX_AMOUNT, "E_ARGS", "launchFee.amount");
    launchFeeAsset = hash32(rawFee.asset, "E_ARGS", "launchFee.asset");
    if ((launchFeeAmount === 0n) !== (launchFeeAsset === ZERO_HASH))
      fail("E_ARGS", "launch fee asset is zero exactly when the amount is zero");
  }
  const rawTtl = own(config, "maxIntentTtl");
  const maxIntentTtl =
    rawTtl === undefined || rawTtl === null
      ? DEFAULT_MAX_INTENT_TTL
      : smallInt(rawTtl, 1n << 32n, "E_ARGS", "maxIntentTtl");
  if (maxIntentTtl < 1n) fail("E_ARGS", "maxIntentTtl must be positive");
  return brand({
    chainId: null,
    config: { quoteAsset, launchFeeAsset, launchFeeAmount, maxIntentTtl },
    launchFeesCollected: 0n,
    pools: Object.create(null),
  });
}

const sortedPoolIds = (state) => Object.keys(state.pools).sort();
const poolsByLaunch = (state) =>
  Object.values(state.pools).sort((a, b) =>
    a.launchIndex < b.launchIndex ? -1 : a.launchIndex > b.launchIndex ? 1 : 0,
  );

function checkPoolInvariants(pool) {
  const bad = (m) => fail("E_INVARIANT", m);
  const p = pool.params;
  for (const key of ["tokenReserve", "quoteReserve", "virtualQuote", "protocolFees", "burned"])
    if (typeof pool[key] !== "bigint" || pool[key] < 0n || pool[key] > MAX_AMOUNT)
      bad(`${key} out of range`);
  for (const key of ["sequence", "launchIndex", "launchHeight", "launchTime", "graduationHeight"])
    if (typeof pool[key] !== "bigint" || pool[key] < 0n || pool[key] > U64_MAX)
      bad(`${key} out of range`);
  if (pool.tokenReserve < 1n) bad("token reserve emptied");
  if (pool.quoteReserve + pool.protocolFees > MAX_AMOUNT) bad("real quote exceeds the maximum");
  if (pool.tokenReserve + pool.burned > p.curveSupply) bad("token reserve plus burn exceeds supply");
  if (pool.launchHeight < 1n) bad("launch height");
  if (pool.phase === PHASE_CURVE) {
    if (pool.virtualQuote !== p.virtualQuote || pool.burned !== 0n) bad("curve phase fields changed");
    if (pool.graduationHeight !== 0n) bad("curve pool has a graduation height");
    if ((pool.quoteReserve + pool.virtualQuote) * pool.tokenReserve < p.virtualQuote * p.curveSupply)
      bad("curve product fell below its launch value");
    if (p.graduationQuote > 0n && pool.quoteReserve >= p.graduationQuote)
      bad("curve phase persisted past the graduation threshold");
  } else if (pool.phase === PHASE_GRADUATED) {
    if (pool.virtualQuote !== 0n) bad("graduated pool has a virtual reserve");
    if (pool.quoteReserve < 1n) bad("graduated quote reserve emptied");
    if (p.graduationQuote === 0n) bad("graduation was disabled");
    if (pool.graduationHeight < pool.launchHeight) bad("graduation height");
    if (pool.sequence < 1n) bad("graduated without a settlement");
  } else bad("unknown phase");
  if ((pool.sequence === 0n) !== (pool.lastSettlement === ZERO_HASH))
    bad("settlement chain does not match the sequence");
  if (pool.sequence === 0n && (pool.quoteReserve !== 0n || pool.protocolFees !== 0n || pool.tokenReserve !== p.curveSupply))
    bad("untouched pool differs from its launch state");
}

function poolHash(chainId, pool) {
  let cached = POOL_HASH_CACHE.get(pool);
  if (cached === undefined) {
    cached = taggedHash(
      MARKET_TAGS.pool,
      hx(chainId),
      hx(pool.poolId),
      hx(pool.paramsHash),
      hx(pool.tokenAsset),
      hx(pool.params.quoteAsset),
      u64le(pool.launchIndex),
      u64le(pool.launchHeight),
      u64le(pool.launchTime),
      Buffer.from([pool.phase]),
      u64le(pool.tokenReserve),
      u64le(pool.quoteReserve),
      u64le(pool.virtualQuote),
      u64le(pool.protocolFees),
      u64le(pool.burned),
      u64le(pool.sequence),
      u64le(pool.graduationHeight),
      hx(pool.lastSettlement),
    );
    POOL_HASH_CACHE.set(pool, cached);
  }
  return cached;
}

// 64-hex commitment to the whole market state. Exact preimage:
//   config_hash = TH("Lathen/v4/market-conf",
//       quote_asset(32, zero = any) || launch_fee_asset(32) ||
//       u64(launch_fee_amount) || u64(max_intent_ttl))
//   pool_hash   = TH("Lathen/v4/market-pool",
//       chain(32) || pool_id(32) || params_hash(32) || token_asset(32) ||
//       quote_asset(32) || u64(launch_index) || u64(launch_height) ||
//       u64(launch_time) || u8(phase) || u64(T) || u64(Q) || u64(V) || u64(F) ||
//       u64(B) || u64(sequence) || u64(graduation_height) || last_settlement(32))
//   d_0 = TH("Lathen/v4/market-list", u64(pool_count))
//   d_i = TH("Lathen/v4/market-fold", d_{i-1}(32) || pool_hash_i(32)),
//         pools in ascending pool_id byte order
//   root = TH("Lathen/v4/market-root",
//       u32(layout_version = 1) || chain(32, zero before the first launch) ||
//       config_hash(32) || u64(launch_fees_collected) || d_n(32))
export function marketRoot(state) {
  requireState(state);
  let root = ROOT_CACHE.get(state);
  if (root !== undefined) return root;
  const c = state.config;
  const configHash = taggedHash(
    MARKET_TAGS.config,
    hx(c.quoteAsset ?? ZERO_HASH),
    hx(c.launchFeeAsset),
    u64le(c.launchFeeAmount),
    u64le(c.maxIntentTtl),
  );
  const ids = sortedPoolIds(state);
  let digest = taggedHash(MARKET_TAGS.list, u64le(BigInt(ids.length)));
  for (const id of ids)
    digest = taggedHash(MARKET_TAGS.fold, hx(digest), hx(poolHash(state.chainId, state.pools[id])));
  root = taggedHash(
    MARKET_TAGS.root,
    u32le(STATE_LAYOUT_VERSION),
    hx(state.chainId ?? ZERO_HASH),
    hx(configHash),
    u64le(state.launchFeesCollected),
    hx(digest),
  );
  ROOT_CACHE.set(state, root);
  return root;
}

// ------------------------------------------------------------------ serialization
// Canonical JSON-safe form: keys in ascending order at every level, pools in
// ascending poolId order, u64 quantities as decimal strings. JSON.stringify of
// the result is byte-identical on every node for equal states.

function serializePool(pool) {
  return {
    burned: pool.burned.toString(),
    graduationHeight: pool.graduationHeight.toString(),
    lastSettlement: pool.lastSettlement,
    launchHeight: pool.launchHeight.toString(),
    launchIndex: pool.launchIndex.toString(),
    launchTime: pool.launchTime.toString(),
    params: paramsToJson(pool.params),
    paramsHash: pool.paramsHash,
    phase: pool.phase,
    poolId: pool.poolId,
    protocolFees: pool.protocolFees.toString(),
    quoteReserve: pool.quoteReserve.toString(),
    sequence: pool.sequence.toString(),
    tokenAsset: pool.tokenAsset,
    tokenReserve: pool.tokenReserve.toString(),
    virtualQuote: pool.virtualQuote.toString(),
  };
}

export function serializeMarketState(state) {
  requireState(state);
  const c = state.config;
  return {
    chainId: state.chainId,
    config: {
      launchFeeAmount: c.launchFeeAmount.toString(),
      launchFeeAsset: c.launchFeeAsset,
      maxIntentTtl: c.maxIntentTtl.toString(),
      quoteAsset: c.quoteAsset,
    },
    format: STATE_FORMAT,
    launchFeesCollected: state.launchFeesCollected.toString(),
    pools: sortedPoolIds(state).map((id) => serializePool(state.pools[id])),
    version: STATE_LAYOUT_VERSION,
  };
}

const S_TOP = ["chainId", "config", "format", "launchFeesCollected", "pools", "version"];
const S_CONFIG = ["launchFeeAmount", "launchFeeAsset", "maxIntentTtl", "quoteAsset"];
const S_POOL = [
  "burned",
  "graduationHeight",
  "lastSettlement",
  "launchHeight",
  "launchIndex",
  "launchTime",
  "params",
  "paramsHash",
  "phase",
  "poolId",
  "protocolFees",
  "quoteReserve",
  "sequence",
  "tokenAsset",
  "tokenReserve",
  "virtualQuote",
];
const S_TOP_SET = new Set(S_TOP);
const S_CONFIG_SET = new Set(S_CONFIG);
const S_POOL_SET = new Set(S_POOL);

// Strict inverse of serializeMarketState. Re-derives every identifier from the
// parameters and re-checks every invariant; anything else is E_STATE (or the
// more specific E_PARAMS / E_INVARIANT).
export function deserializeMarketState(obj) {
  const bad = (m) => fail("E_STATE", m);
  plainObject(obj, "E_STATE", "serialized state");
  checkKeys(obj, S_TOP_SET, S_TOP, "E_STATE", "serialized state");
  if (obj.format !== STATE_FORMAT || obj.version !== STATE_LAYOUT_VERSION)
    bad("unknown state format or version");
  plainObject(obj.config, "E_STATE", "config");
  checkKeys(obj.config, S_CONFIG_SET, S_CONFIG, "E_STATE", "config");
  const oc = obj.config;
  const quoteAsset = oc.quoteAsset === null ? null : hash32(oc.quoteAsset, "E_STATE", "config.quoteAsset");
  if (quoteAsset === ZERO_HASH) bad("config.quoteAsset must be null or non-zero");
  const launchFeeAsset = hash32(oc.launchFeeAsset, "E_STATE", "config.launchFeeAsset");
  const launchFeeAmount = decU64(oc.launchFeeAmount, MAX_AMOUNT, "E_STATE", "config.launchFeeAmount");
  if ((launchFeeAmount === 0n) !== (launchFeeAsset === ZERO_HASH)) bad("launch fee leg");
  const maxIntentTtl = decU64(oc.maxIntentTtl, 1n << 32n, "E_STATE", "config.maxIntentTtl");
  if (maxIntentTtl < 1n) bad("maxIntentTtl");
  const launchFeesCollected = decU64(obj.launchFeesCollected, U64_MAX, "E_STATE", "launchFeesCollected");
  if (!Array.isArray(obj.pools)) bad("pools must be an array");
  const chainId = obj.chainId === null ? null : hash32(obj.chainId, "E_STATE", "chainId");
  if (chainId === ZERO_HASH) bad("chainId must be null or non-zero");
  if (chainId === null && (obj.pools.length !== 0 || launchFeesCollected !== 0n))
    bad("pools without a chain");
  if (chainId !== null && obj.pools.length === 0) bad("chain set without a launch");
  if (launchFeesCollected !== launchFeeAmount * BigInt(obj.pools.length))
    bad("launch fees collected do not match the launches");

  const pools = Object.create(null);
  const seenIndex = new Set();
  let previousId = "";
  for (const raw of obj.pools) {
    plainObject(raw, "E_STATE", "pool");
    checkKeys(raw, S_POOL_SET, S_POOL, "E_STATE", "pool");
    const params = validateLaunchParams(raw.params);
    const ids = launchIds(chainId, raw.params);
    if (raw.paramsHash !== ids.paramsHash || raw.tokenAsset !== ids.tokenAsset || raw.poolId !== ids.poolId)
      bad("pool identifiers do not follow from its parameters");
    if (!(raw.poolId > previousId)) bad("pools are not in ascending unique poolId order");
    previousId = raw.poolId;
    if (quoteAsset !== null && params.quoteAsset !== quoteAsset) bad("pool quote asset violates the policy");
    if (raw.phase !== PHASE_CURVE && raw.phase !== PHASE_GRADUATED) bad("phase");
    const n = (key, max = MAX_AMOUNT) => decU64(raw[key], max, "E_STATE", key);
    const pool = Object.freeze({
      poolId: ids.poolId,
      paramsHash: ids.paramsHash,
      tokenAsset: ids.tokenAsset,
      params,
      launchIndex: n("launchIndex", U64_MAX),
      launchHeight: n("launchHeight", U64_MAX),
      launchTime: n("launchTime", U64_MAX),
      phase: raw.phase,
      tokenReserve: n("tokenReserve"),
      quoteReserve: n("quoteReserve"),
      virtualQuote: n("virtualQuote"),
      protocolFees: n("protocolFees"),
      burned: n("burned"),
      sequence: n("sequence", U64_MAX),
      graduationHeight: n("graduationHeight", U64_MAX),
      lastSettlement: hash32(raw.lastSettlement, "E_STATE", "lastSettlement"),
    });
    checkPoolInvariants(pool);
    if (pool.launchIndex >= BigInt(obj.pools.length) || seenIndex.has(pool.launchIndex))
      bad("launch indexes are not a permutation of 0..n-1");
    seenIndex.add(pool.launchIndex);
    pools[pool.poolId] = pool;
  }
  // Launch order must agree with launch heights.
  const ordered = Object.values(pools).sort((a, b) => (a.launchIndex < b.launchIndex ? -1 : 1));
  for (let i = 1; i < ordered.length; i++)
    if (ordered[i].launchHeight < ordered[i - 1].launchHeight) bad("launch order contradicts launch heights");
  return brand({
    chainId,
    config: { quoteAsset, launchFeeAsset, launchFeeAmount, maxIntentTtl },
    launchFeesCollected,
    pools,
  });
}

// ------------------------------------------------------------------ public read models

const priceOf = (pool) => ({
  numerator: effectiveQuote(pool).toString(),
  denominator: pool.tokenReserve.toString(),
});
const phaseName = (phase) => (phase === PHASE_CURVE ? "curve" : "graduated");

function launchRecord(pool, config) {
  const p = pool.params;
  return Object.freeze({
    kind: "launch",
    poolId: pool.poolId,
    tokenAsset: pool.tokenAsset,
    quoteAsset: p.quoteAsset,
    paramsHash: pool.paramsHash,
    name: p.name,
    ticker: p.ticker,
    decimals: Number(p.decimals),
    ...(p.description !== "" ? { description: p.description } : {}),
    ...(p.image !== null ? { image: { ...p.image } } : {}),
    metadataHash: p.metadataHash,
    curveSupply: p.curveSupply.toString(),
    virtualQuote: p.virtualQuote.toString(),
    feeBps: Number(p.feeBps),
    protocolFeeShareBps: Number(p.protocolFeeShareBps),
    graduationQuote: p.graduationQuote.toString(),
    launchSalt: p.launchSalt,
    launchIndex: pool.launchIndex.toString(),
    height: pool.launchHeight.toString(),
    time: pool.launchTime.toString(),
    launchFeeAsset: config.launchFeeAsset,
    launchFeeAmount: config.launchFeeAmount.toString(),
    assetClass: "launch",
  });
}

function poolView(pool) {
  const p = pool.params;
  let progress = null;
  if (p.graduationQuote > 0n)
    progress =
      pool.phase === PHASE_GRADUATED
        ? 10_000
        : Number((pool.quoteReserve * BPS_DENOMINATOR) / p.graduationQuote);
  return Object.freeze({
    poolId: pool.poolId,
    tokenAsset: pool.tokenAsset,
    quoteAsset: p.quoteAsset,
    paramsHash: pool.paramsHash,
    name: p.name,
    ticker: p.ticker,
    decimals: Number(p.decimals),
    ...(p.description !== "" ? { description: p.description } : {}),
    ...(p.image !== null ? { image: { ...p.image } } : {}),
    metadataHash: p.metadataHash,
    curveSupply: p.curveSupply.toString(),
    initialVirtualQuote: p.virtualQuote.toString(),
    feeBps: Number(p.feeBps),
    protocolFeeShareBps: Number(p.protocolFeeShareBps),
    graduationQuote: p.graduationQuote.toString(),
    launchIndex: pool.launchIndex.toString(),
    launchHeight: pool.launchHeight.toString(),
    launchTime: pool.launchTime.toString(),
    phase: phaseName(pool.phase),
    graduationHeight: pool.phase === PHASE_GRADUATED ? pool.graduationHeight.toString() : null,
    graduationProgressBps: progress,
    tokenReserve: pool.tokenReserve.toString(),
    quoteReserve: pool.quoteReserve.toString(),
    virtualQuote: pool.virtualQuote.toString(),
    protocolFees: pool.protocolFees.toString(),
    burned: pool.burned.toString(),
    circulatingSupply: circulatingOf(pool).toString(),
    sequence: pool.sequence.toString(),
    price: Object.freeze(priceOf(pool)),
    assetClass: "launch",
  });
}

export function listPools(state) {
  requireState(state);
  return poolsByLaunch(state).map(poolView);
}
export function getPool(state, poolId) {
  requireState(state);
  if (!isHex32(poolId)) fail("E_ARGS", "poolId must be 32 bytes of lowercase hex");
  const pool = state.pools[poolId];
  return pool === undefined ? null : poolView(pool);
}
export function listLaunches(state) {
  requireState(state);
  return poolsByLaunch(state).map((pool) => launchRecord(pool, state.config));
}

// ------------------------------------------------------------------ launch (kind 6)

function parseArgs(args, allowed) {
  if (args === null || typeof args !== "object" || Array.isArray(args))
    fail("E_ARGS", "arguments must be an object");
  for (const key of Reflect.ownKeys(args))
    if (typeof key !== "string" || !allowed.has(key)) fail("E_ARGS", "unknown argument");
  return args;
}
const LAUNCH_ARGS = new Set(["journal", "ctx", "params"]);
const INTENT_ARGS = new Set(["journal", "ctx"]);
const QUOTE_ARGS = new Set(["poolId", "side", "amountIn"]);

export function applyLaunch(state, args) {
  requireState(state);
  parseArgs(args, LAUNCH_ARGS);
  const ctx = parseCtx(own(args, "ctx"));
  const rawJournal = own(args, "journal");
  const cfg = state.config;
  if (state.chainId !== null && state.chainId !== ctx.chainId)
    fail("E_CHAIN", "market state belongs to another chain");

  const params = validateLaunchParams(own(args, "params"));
  const ids = launchIds(ctx.chainId, own(args, "params"));

  if (rawJournal === null || rawJournal === undefined) {
    // FORMAT.md 6.1: with a zero launch fee a launch may carry no proof.
    if (cfg.launchFeeAmount !== 0n)
      fail("E_LAUNCH_FEE", "a launch-fee proof (kind 6) is required");
  } else {
    const j = parseJournal(rawJournal);
    if (j.kind !== KIND_LAUNCH) fail("E_KIND", "journal is not a LAUNCH (kind 6)");
    checkDomain(j, ctx, state);
    if ((j.min_out ?? 0n) !== 0n) fail("E_JOURNAL", "min_out must be zero for kind 6");
    for (const key of ["recipient_binding", "market_envelope"])
      if ((j[key] ?? ZERO_HASH) !== ZERO_HASH) fail("E_JOURNAL", `${key} must be zero for kind 6`);
    if ((j.value_amount === 0n) !== (j.value_asset === ZERO_HASH))
      fail("E_JOURNAL", "launch fee asset is zero exactly when the amount is zero");
    if (j.market_ref !== ids.paramsHash)
      fail("E_PARAMS_HASH", "params do not hash to the journal's market_ref");
    if (j.value_asset !== cfg.launchFeeAsset || j.value_amount !== cfg.launchFeeAmount)
      fail("E_LAUNCH_FEE", "public value leg is not the required launch fee");
  }

  if (cfg.quoteAsset !== null && params.quoteAsset !== cfg.quoteAsset)
    fail("E_QUOTE_POLICY", "pools must be priced in the designated quote asset");
  if (state.pools[ids.poolId] !== undefined) fail("E_DUPLICATE", "this launch already exists");
  const launchFeesCollected = state.launchFeesCollected + cfg.launchFeeAmount;
  if (launchFeesCollected > U64_MAX) fail("E_OVERFLOW", "launch fee counter bound exceeded");

  const pool = Object.freeze({
    poolId: ids.poolId,
    paramsHash: ids.paramsHash,
    tokenAsset: ids.tokenAsset,
    params,
    launchIndex: BigInt(Object.keys(state.pools).length),
    launchHeight: ctx.height,
    launchTime: ctx.time,
    phase: PHASE_CURVE,
    tokenReserve: params.curveSupply,
    quoteReserve: 0n,
    virtualQuote: params.virtualQuote,
    protocolFees: 0n,
    burned: 0n,
    sequence: 0n,
    graduationHeight: 0n,
    lastSettlement: ZERO_HASH,
  });
  checkPoolInvariants(pool);
  const pools = Object.assign(Object.create(null), state.pools);
  pools[pool.poolId] = pool;
  const next = brand({
    chainId: ctx.chainId,
    config: state.config,
    launchFeesCollected,
    pools,
  });
  return { state: next, public: launchRecord(pool, cfg) };
}

// ------------------------------------------------------------------ pool intents (kinds 4, 5)

export function applyPoolIntent(state, args) {
  requireState(state);
  parseArgs(args, INTENT_ARGS);
  const ctx = parseCtx(own(args, "ctx"));
  const j = parseJournal(own(args, "journal"));
  if (j.kind !== KIND_POOL_BUY && j.kind !== KIND_POOL_SELL)
    fail("E_KIND", "journal is not a pool intent (kind 4 or 5)");
  checkDomain(j, ctx, state);
  for (const key of ["min_out", "recipient_binding", "market_envelope"])
    if (j[key] === undefined) fail("E_JOURNAL", `journal is missing ${key}`);
  if (j.market_ref === ZERO_HASH || j.value_asset === ZERO_HASH)
    fail("E_JOURNAL", "market_ref and value_asset must be non-zero");
  if (j.recipient_binding === ZERO_HASH || j.market_envelope === ZERO_HASH)
    fail("E_JOURNAL", "recipient_binding and market_envelope must be non-zero");
  if (j.value_amount < 1n) fail("E_AMOUNT", "amount_in must be at least 1");
  if (j.min_out < 1n) fail("E_AMOUNT", "min_out must be at least 1");
  if (j.expires < 1n) fail("E_JOURNAL", "expires must be non-zero");

  const pool = state.pools[j.market_ref];
  if (pool === undefined) fail("E_POOL", "unknown pool");
  const buy = j.kind === KIND_POOL_BUY;
  const inputAsset = buy ? pool.params.quoteAsset : pool.tokenAsset;
  const outputAsset = buy ? pool.tokenAsset : pool.params.quoteAsset;
  if (j.value_asset !== inputAsset)
    fail("E_ASSET", "value_asset is not this pool's input asset for this side");

  // FORMAT.md 8.9: anchor_height < height <= expires and
  // expires - anchor_height <= MAX_INTENT_TTL. Since anchor <= height - 1, any
  // admissible intent has expires - height < TTL; that weaker bound is checked
  // even when the ledger does not pass anchorHeight.
  const ttl = state.config.maxIntentTtl;
  if (ctx.height > j.expires) fail("E_EXPIRED", "intent expired");
  if (j.expires - ctx.height >= ttl) fail("E_WINDOW", "expiry is beyond the intent window");
  if (ctx.anchorHeight !== null) {
    if (ctx.anchorHeight >= ctx.height) fail("E_WINDOW", "anchor is not before this block");
    if (j.expires - ctx.anchorHeight > ttl) fail("E_WINDOW", "expiry is beyond the intent window");
  }

  const c = buy ? computeBuy(pool, j.value_amount) : computeSell(pool, j.value_amount);
  if (c.amountOut < j.min_out) fail("E_SLIPPAGE", "output is below the trader's minimum");
  if (c.amountOut < 1n) fail("E_DUST", "output would be zero");
  if (c.amountOut > MAX_AMOUNT) fail("E_OUTPUT_RANGE", "output exceeds the note maximum");
  const sequence = pool.sequence + 1n;
  if (sequence > U64_MAX) fail("E_OVERFLOW", "sequence bound exceeded");

  // Chains every settlement of the pool: the state commits to the ordered
  // history, not only to the reserves. tx_id = TH("Lathen/v4/transaction",
  // journal) binds the whole journal (FORMAT.md 8.9, markets Q1).
  const lastSettlement = taggedHash(
    MARKET_TAGS.settle,
    hx(ctx.chainId),
    hx(pool.poolId),
    u64le(sequence),
    u64le(ctx.height),
    u64le(ctx.time),
    Buffer.from([buy ? 0 : 1]),
    u64le(c.amountIn),
    u64le(c.amountOut),
    u64le(c.fee),
    u64le(c.protocolFee),
    u64le(c.burned),
    hx(pool.lastSettlement),
    hx(ctx.txId),
  );
  const nextPool = Object.freeze({
    poolId: pool.poolId,
    paramsHash: pool.paramsHash,
    tokenAsset: pool.tokenAsset,
    params: pool.params,
    launchIndex: pool.launchIndex,
    launchHeight: pool.launchHeight,
    launchTime: pool.launchTime,
    phase: c.next.phase,
    tokenReserve: c.next.tokenReserve,
    quoteReserve: c.next.quoteReserve,
    virtualQuote: c.next.virtualQuote,
    protocolFees: c.next.protocolFees,
    burned: c.next.burned,
    sequence,
    graduationHeight: c.graduates ? ctx.height : pool.graduationHeight,
    lastSettlement,
  });
  checkPoolInvariants(nextPool);
  const pools = Object.assign(Object.create(null), state.pools);
  pools[pool.poolId] = nextPool;
  const next = brand({
    chainId: state.chainId,
    config: state.config,
    launchFeesCollected: state.launchFeesCollected,
    pools,
  });

  const tokenAmount = buy ? c.amountOut : c.amountIn;
  const quoteAmount = buy ? c.amountIn : c.amountOut;
  return {
    state: next,
    // For the ledger only: leaf = TH("Lathen/v4/note-leaf",
    // asset || u64(amount) || recipientBinding). Never copy into a public record.
    output: Object.freeze({
      asset: outputAsset,
      amount: c.amountOut.toString(),
      recipientBinding: j.recipient_binding,
    }),
    tape: Object.freeze({
      kind: "pool-trade",
      poolId: pool.poolId,
      height: ctx.height.toString(),
      time: ctx.time.toString(),
      sequence: sequence.toString(),
      tokenAsset: pool.tokenAsset,
      quoteAsset: pool.params.quoteAsset,
      side: buy ? "buy" : "sell",
      tokenAmount: tokenAmount.toString(),
      quoteAmount: quoteAmount.toString(),
      fee: c.fee.toString(),
      protocolFee: c.protocolFee.toString(),
      phase: phaseName(nextPool.phase),
      graduated: c.graduates,
      burned: c.burned.toString(),
      tokenReserve: nextPool.tokenReserve.toString(),
      quoteReserve: nextPool.quoteReserve.toString(),
      virtualQuote: nextPool.virtualQuote.toString(),
      price: Object.freeze(priceOf(nextPool)),
    }),
  };
}

// ------------------------------------------------------------------ quote

// Pure quote against the given state. Throws the same reason the settlement
// would throw for an inadmissible amount. A quote is a statement about this
// exact pool state (`sequence`); it is not a price guarantee.
//   priceImpactBps: shortfall of the execution price against the pre-trade
//     marginal price, fee included, rounded up (0..10000).
export function quote(state, args) {
  requireState(state);
  parseArgs(args, QUOTE_ARGS);
  const poolId = own(args, "poolId");
  if (!isHex32(poolId)) fail("E_ARGS", "poolId must be 32 bytes of lowercase hex");
  const side = own(args, "side");
  if (side !== "buy" && side !== "sell") fail("E_ARGS", 'side must be "buy" or "sell"');
  const rawAmount = own(args, "amountIn");
  const amountIn =
    typeof rawAmount === "bigint" ? rawAmount : decU64(rawAmount, MAX_AMOUNT, "E_AMOUNT", "amountIn");
  const pool = state.pools[poolId];
  if (pool === undefined) fail("E_POOL", "unknown pool");
  const buy = side === "buy";
  const c = buy ? computeBuy(pool, amountIn) : computeSell(pool, amountIn);
  if (c.amountOut > MAX_AMOUNT) fail("E_OUTPUT_RANGE", "output exceeds the note maximum");
  const X = effectiveQuote(pool);
  const Y = pool.tokenReserve;
  // buy: 1 - (X/Y)/(in/out); sell: 1 - (out/in)/(X/Y).
  const ideal = buy ? Y * amountIn : X * amountIn;
  const got = buy ? X * c.amountOut : Y * c.amountOut;
  const impact = ideal === 0n ? 0n : divCeil((ideal - got) * BPS_DENOMINATOR, ideal);
  const after = { ...pool, ...c.next };
  return Object.freeze({
    poolId,
    side,
    inputAsset: buy ? pool.params.quoteAsset : pool.tokenAsset,
    outputAsset: buy ? pool.tokenAsset : pool.params.quoteAsset,
    amountIn: amountIn.toString(),
    amountOut: c.amountOut.toString(),
    fee: c.fee.toString(),
    protocolFee: c.protocolFee.toString(),
    poolFee: c.poolFee.toString(),
    feeAsset: pool.params.quoteAsset,
    priceImpactBps: Number(impact),
    priceBefore: Object.freeze(priceOf(pool)),
    priceAfter: Object.freeze(priceOf(after)),
    graduates: c.graduates,
    burned: c.burned.toString(),
    phaseAfter: phaseName(c.next.phase),
    tokenReserveAfter: c.next.tokenReserve.toString(),
    quoteReserveAfter: c.next.quoteReserve.toString(),
    sequence: pool.sequence.toString(),
  });
}
