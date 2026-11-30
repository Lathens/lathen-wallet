// Launch identifiers and pool quotes, isomorphic. The identifiers and the arithmetic are those
// of js/v4-market.mjs (market model tags "Lathen/market/…", constant product over a virtual
// quote reserve, fee rounded up, output rounded down, graduation), restated without node:*.
// For v5 the 32-byte launch asset id becomes the asset Digest PB_19(id) (FORMAT.md 3.4).
//
// ASSUMPTION: the v5 market module keeps these formulas. The wallet uses them for its OWN
// quote and to recompute what a proposal from a site would do; the ledger enforces min_out,
// so a quote computed from a dishonest node's pool state can only make a trade fail or lower
// the tolerance the user agreed to, never move more than amount_in.
import { taggedHash, externalAsset, bytesToHex, hexToBytes, MAX_AMOUNT, ZERO32, isCanonicalDigest } from "../v5-codec.mjs";
import { utf8, le64, le16, le32, concat, isHex } from "./bytes.mjs";

export const MODEL_TAGS = Object.freeze({
  params: "Lathen/market/launch-params/v1",
  paramsMeta: "Lathen/market/launch-params/v2",
  asset: "Lathen/market/launch-asset/v1",
  pool: "Lathen/market/pool-id/v1",
});
export const BPS = 10_000n;
export const IMAGE_MEDIA_TYPES = Object.freeze({ "image/png": 1, "image/jpeg": 2, "image/webp": 3 });
export const MAX_DESCRIPTION_CHARS = 500, MAX_IMAGE_BYTES = 512000;
const TICKER = /^[A-Z][A-Z0-9]{1,11}$/;
const NAME_FORBIDDEN = /[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\p{Zl}\p{Zp}]/u;
const PARAM_KEYS = ["name", "ticker", "decimals", "metadataHash", "quoteAsset", "curveSupply", "virtualQuote", "feeBps", "protocolFeeShareBps", "graduationQuote", "launchSalt"];
const OPTIONAL = ["description", "image"];

export class MarketError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.code = code;
  }
}
const fail = (code, m) => {
  throw new MarketError(code, m);
};
const dec = (v, what, max = MAX_AMOUNT) => {
  const s = typeof v === "bigint" ? v.toString() : typeof v === "number" && Number.isSafeInteger(v) ? String(v) : v;
  if (typeof s !== "string" || !/^(0|[1-9][0-9]{0,19})$/.test(s) || BigInt(s) > max) fail("E_PARAMS", `${what} must be a canonical decimal`);
  return BigInt(s);
};
const lp = (text) => {
  const raw = utf8(text);
  if (raw.length < 1 || raw.length > 255) fail("E_PARAMS", "length prefix");
  return concat(Uint8Array.of(raw.length), raw);
};
const th = (tag, ...parts) => bytesToHex(taggedHash(tag, ...parts));

export function validateLaunchParams(p) {
  if (!p || typeof p !== "object" || Array.isArray(p)) fail("E_PARAMS", "params must be an object");
  for (const k of Object.keys(p)) if (!PARAM_KEYS.includes(k) && !OPTIONAL.includes(k)) fail("E_PARAMS", `unexpected field ${k}`);
  for (const k of PARAM_KEYS) if (p[k] === undefined) fail("E_PARAMS", `missing ${k}`);
  const { name, ticker } = p;
  if (typeof name !== "string" || NAME_FORBIDDEN.test(name) || name !== name.normalize("NFC") || name !== name.trim() || utf8(name).length < 1 || utf8(name).length > 32) fail("E_PARAMS", "name must be 1..32 UTF-8 bytes of printable text");
  if (typeof ticker !== "string" || !TICKER.test(ticker)) fail("E_PARAMS", "ticker must be 2..12 characters A-Z0-9, letter first");
  for (const k of ["metadataHash", "launchSalt"]) if (!isHex(p[k])) fail("E_PARAMS", `${k} must be 64 hex`);
  if (!isHex(p.quoteAsset) || p.quoteAsset === ZERO32 || !isCanonicalDigest(p.quoteAsset)) fail("E_PARAMS", "quote asset must be a non-zero asset digest");
  const decimals = dec(p.decimals, "decimals", 18n),
    feeBps = dec(p.feeBps, "feeBps", 1000n),
    protocolFeeShareBps = dec(p.protocolFeeShareBps, "protocolFeeShareBps", 10000n),
    curveSupply = dec(p.curveSupply, "curveSupply"),
    virtualQuote = dec(p.virtualQuote, "virtualQuote"),
    graduationQuote = dec(p.graduationQuote, "graduationQuote");
  if (curveSupply < 2n) fail("E_PARAMS", "curve supply must be at least 2 units");
  if (virtualQuote < 1n) fail("E_PARAMS", "virtual quote reserve must be positive");
  const description = p.description === undefined ? "" : p.description;
  if (typeof description !== "string" || description !== description.trim() || [...description].length > MAX_DESCRIPTION_CHARS || NAME_FORBIDDEN.test(description.replace(/\n/g, "")))
    fail("E_PARAMS", "description must be at most 500 characters of text");
  let image = null;
  if (p.image != null) {
    const im = p.image;
    if (!im || !isHex(im.sha256) || !Object.hasOwn(IMAGE_MEDIA_TYPES, im.mediaType) || !Number.isSafeInteger(im.bytes) || im.bytes < 1 || im.bytes > MAX_IMAGE_BYTES || Object.keys(im).length !== 3)
      fail("E_PARAMS", "image must be { sha256, mediaType, bytes } of a png, jpeg or webp up to 512000 bytes");
    image = { sha256: im.sha256, mediaType: im.mediaType, bytes: im.bytes };
  }
  return { name, ticker, decimals, description, image, metadataHash: p.metadataHash, quoteAsset: p.quoteAsset, curveSupply, virtualQuote, feeBps, protocolFeeShareBps, graduationQuote, launchSalt: p.launchSalt };
}
/** JSON form of validated params (as the ledger stores them). */
export const paramsToJson = (p) => ({
  curveSupply: p.curveSupply.toString(), decimals: Number(p.decimals), ...(p.description ? { description: p.description } : {}), feeBps: Number(p.feeBps),
  graduationQuote: p.graduationQuote.toString(), ...(p.image ? { image: { ...p.image } } : {}), launchSalt: p.launchSalt, metadataHash: p.metadataHash, name: p.name,
  protocolFeeShareBps: Number(p.protocolFeeShareBps), quoteAsset: p.quoteAsset, ticker: p.ticker, virtualQuote: p.virtualQuote.toString(),
});
/** { paramsHash, tokenAsset (32-byte launch id), tokenDigest (PB_19 asset Digest), poolId } */
export function launchIds(chainId, params) {
  const p = validateLaunchParams(params),
    meta = p.description !== "" || p.image !== null,
    tail = [];
  if (meta) {
    const d = utf8(p.description);
    tail.push(le16(d.length), d);
    if (!p.image) tail.push(Uint8Array.of(0));
    else tail.push(Uint8Array.of(1), hexToBytes(p.image.sha256), Uint8Array.of(IMAGE_MEDIA_TYPES[p.image.mediaType]), le32(p.image.bytes));
  }
  const chain = hexToBytes(chainId),
    paramsHash = th(meta ? MODEL_TAGS.paramsMeta : MODEL_TAGS.params, chain, hexToBytes(p.quoteAsset), le64(p.curveSupply), le64(p.virtualQuote), le64(p.feeBps), le64(p.protocolFeeShareBps), le64(p.graduationQuote), le64(p.decimals), lp(p.ticker), lp(p.name), hexToBytes(p.metadataHash), hexToBytes(p.launchSalt), ...tail),
    tokenAsset = th(MODEL_TAGS.asset, chain, hexToBytes(paramsHash)),
    tokenDigest = externalAsset(tokenAsset);
  if (tokenDigest === p.quoteAsset) fail("E_PARAMS", "token and quote asset must differ");
  return { paramsHash, tokenAsset, tokenDigest, poolId: th(MODEL_TAGS.pool, chain, hexToBytes(tokenAsset)) };
}

/** The pool of a token (its contract address, the 32-byte launch id): fixed by the chain's rules. */
export const poolIdOf = (chainId, tokenAsset) => th(MODEL_TAGS.pool, hexToBytes(chainId), hexToBytes(tokenAsset));

// ---- arithmetic (js/v4-market.mjs computeBuy / computeSell) ----
const divCeil = (n, d) => (n === 0n ? 0n : (n - 1n) / d + 1n);
function splitFee(base, feeBps, shareBps) {
  const fee = divCeil(base * feeBps, BPS),
    protocolFee = (fee * shareBps) / BPS;
  return { fee, protocolFee, poolFee: fee - protocolFee };
}
/** Pool state from the node's JSON (decimal strings) into BigInt form. */
export function readPool(input) {
  // The node answers { marketRoot, pool } with the market module's flat pool view; a nested
  // { params } form is accepted too.
  const j = input?.pool && !input.poolId ? input.pool : input;
  if (j && !j.params) j.params = j;
  if (!j || !isHex(j.poolId) || !isHex(j.tokenAsset)) fail("E_POOL", "malformed pool");
  const b = (v, w) => dec(v, w, (1n << 64n) - 1n);
  return {
    poolId: j.poolId, tokenAsset: j.tokenAsset, tokenDigest: externalAsset(j.tokenAsset), quoteAsset: j.params.quoteAsset,
    feeBps: b(j.params.feeBps, "feeBps"), protocolFeeShareBps: b(j.params.protocolFeeShareBps, "share"), graduationQuote: b(j.params.graduationQuote, "graduation"),
    curveSupply: b(j.params.curveSupply, "curveSupply"), tokenReserve: b(j.tokenReserve, "tokenReserve"), quoteReserve: b(j.quoteReserve, "quoteReserve"),
    virtualQuote: b(j.virtualQuote, "virtualQuote"), protocolFees: b(j.protocolFees ?? "0", "protocolFees"), burned: b(j.burned ?? "0", "burned"),
    phase: j.phase === "graduated" ? 1 : 0, sequence: String(j.sequence ?? "0"), name: j.params.name, ticker: j.params.ticker, decimals: Number(j.params.decimals),
  };
}
export function computeTrade(pool, side, amountIn) {
  const a = typeof amountIn === "bigint" ? amountIn : dec(amountIn, "amountIn");
  if (a < 1n || a > MAX_AMOUNT) fail("E_AMOUNT", "amount must be 1..2^63-1");
  const X = pool.quoteReserve + pool.virtualQuote,
    Y = pool.tokenReserve;
  if (side === "buy") {
    if (pool.quoteReserve + pool.protocolFees + a > MAX_AMOUNT) fail("E_OVERFLOW", "quote reserve bound exceeded");
    const { fee, protocolFee, poolFee } = splitFee(a, pool.feeBps, pool.protocolFeeShareBps),
      netIn = a - fee;
    if (netIn <= 0n) fail("E_DUST", "input does not cover the fee");
    const out = (Y * netIn) / (X + netIn);
    if (out === 0n) fail("E_DUST", "input gets less than one token unit");
    let tokenReserve = Y - out, virtualQuote = pool.virtualQuote, phase = pool.phase, burned = 0n;
    const quoteReserve = pool.quoteReserve + netIn + poolFee;
    if (phase === 0 && pool.graduationQuote > 0n && quoteReserve >= pool.graduationQuote) {
      const kept = divCeil(quoteReserve * tokenReserve, quoteReserve + virtualQuote);
      burned = tokenReserve - kept;
      tokenReserve = kept;
      virtualQuote = 0n;
      phase = 1;
    }
    return { amountIn: a, amountOut: out, fee, protocolFee, poolFee, graduates: phase !== pool.phase, next: { ...pool, tokenReserve, quoteReserve, virtualQuote, phase, protocolFees: pool.protocolFees + protocolFee, burned: pool.burned + burned } };
  }
  if (side !== "sell") fail("E_ARGS", "side must be buy or sell");
  if (a > pool.curveSupply - pool.burned - pool.tokenReserve) fail("E_SUPPLY", "sell exceeds circulating supply");
  const gross = (X * a) / (Y + a),
    { fee, protocolFee, poolFee } = splitFee(gross, pool.feeBps, pool.protocolFeeShareBps),
    out = gross - fee;
  if (out <= 0n) fail("E_DUST", "proceeds do not cover the fee");
  if (gross - poolFee > pool.quoteReserve) fail("E_INSOLVENT", "real quote reserve cannot pay this sell");
  return { amountIn: a, amountOut: out, fee, protocolFee, poolFee, graduates: false, next: { ...pool, tokenReserve: Y + a, quoteReserve: pool.quoteReserve - gross + poolFee, protocolFees: pool.protocolFees + protocolFee } };
}
/** min_out = ceil(quoted × (10000 − bps) / 10000), at least 1. */
export function minOutFor(quotedOut, toleranceBps) {
  const q = BigInt(quotedOut), t = BigInt(toleranceBps);
  if (q < 1n || q > MAX_AMOUNT) fail("E_AMOUNT", "quoted output must be 1..2^63-1");
  if (t < 0n || t >= BPS) fail("E_AMOUNT", "tolerance must be below 10000 bps");
  const m = divCeil(q * (BPS - t), BPS);
  return m < 1n ? 1n : m;
}
/** The wallet's own quote: input/output asset Digests, amounts, fee, impact, min_out. */
export function quotePool(pool, side, amountIn, slippageBps) {
  const c = computeTrade(pool, side, amountIn),
    buy = side === "buy",
    X = pool.quoteReserve + pool.virtualQuote,
    Y = pool.tokenReserve,
    ideal = buy ? Y * c.amountIn : X * c.amountIn,
    got = buy ? X * c.amountOut : Y * c.amountOut,
    impact = ideal === 0n ? 0n : divCeil((ideal - got) * BPS, ideal);
  return {
    poolId: pool.poolId, side, inputAsset: buy ? pool.quoteAsset : pool.tokenDigest, outputAsset: buy ? pool.tokenDigest : pool.quoteAsset,
    amountIn: c.amountIn.toString(), amountOut: c.amountOut.toString(), fee: c.fee.toString(), priceImpactBps: Number(impact),
    slippageBps, minOut: minOutFor(c.amountOut, slippageBps).toString(), graduates: c.graduates, sequence: pool.sequence,
  };
}
