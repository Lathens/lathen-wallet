// The native coin XLH of a statement v4 chain: constants, the genesis allocation section
// and the supply read. Pure: no I/O, no randomness, no wallet code.
//
// Owner decisions (docs/economics/OWNER-DECISIONS.md): the native coin is XLH; the total
// supply is exactly 1,000,000,000 XLH, ALL created at genesis; nothing can mint it later.
// Design as built: docs/economics/native-coin-implementation.md.
//
// - The native asset id is defined by the LEDGER, not issued by a proof:
//     NATIVE_ASSET_ID = TH("Lathen/v4/native-asset", ascii "Lathen native coin XLH")
//   A constant, the same on every chain and genesis. An ISSUANCE asset id is
//   TH("Lathen/v4/asset", chain || secret) and a launch asset id uses the tag
//   "Lathen/market/launch-asset/v1": a different tag frame, so equality needs a SHA-256
//   collision. The ledger ALSO refuses explicitly an issuance or a launch that would name it.
// - Units: 8 decimals. 1 XLH = 10^8 base units; 10^9 XLH = 10^17 base units <= 2^63 - 1.
// - The genesis document carries `native.allocation`: PUBLIC (amount, binding) pairs plus one
//   ML-KEM envelope per note. Each note leaf is the ordinary leaf
//     leaf = TH("Lathen/v4/note-leaf", NATIVE_ASSET_ID || u64(amount) || binding)
//   computed by every node, wallet and store from the genesis document (exactly like a
//   ledger-created pool-output note). The leaves are the first positions of the note tree,
//   so the note root at height 0 is not the empty root. Amounts and the number of notes are
//   public and sum to the constant total; who holds each binding is not on chain.
// - The envelope carries the note opening (owner, salt) to the recipient's KEM key; the
//   recipient's wallet finds its genesis notes on first sync by trial decryption, as it does
//   for any payment. The genesis creator knows (owner, salt) like any payer, never the
//   spend key `ask` or the nullifier key `nk`: it can neither spend nor see a spend.
import { ZERO32, MAX_AMOUNT, taggedHash, noteLeaf, parseAmount } from "./v4-codec.mjs";

export const NATIVE_TAG = "Lathen/v4/native-asset";
export const NATIVE_ASSET_ID = taggedHash(NATIVE_TAG, Buffer.from("Lathen native coin XLH", "ascii")).toString("hex");
export const NATIVE_TICKER = "XLH";
export const NATIVE_NAME = "Lathen";
export const NATIVE_DECIMALS = 8;
export const NATIVE_UNIT = 10n ** BigInt(NATIVE_DECIMALS);
/** Exactly 1,000,000,000 XLH in base units. A constant of the protocol, not a parameter. */
export const NATIVE_TOTAL_SUPPLY = 1_000_000_000n * NATIVE_UNIT;
export const MAX_GENESIS_NOTES = 256;
export const DEFAULT_GENESIS_NOTES = 10;
const NATIVE_KEYS = ["asset", "ticker", "name", "decimals", "totalSupply", "allocation"];
const NOTE_KEYS = ["amount", "binding", "envelope"];
const HEX32 = /^[0-9a-f]{64}$/;

if (NATIVE_TOTAL_SUPPLY > MAX_AMOUNT) throw Error("Native supply exceeds the protocol amount maximum");

let label = "v4";
const bad = (message) => {
  throw Error(`Unsupported ${label} genesis: native coin: ${message}`);
};
const exact = (value, keys) =>
  !!value &&
  typeof value === "object" &&
  !Array.isArray(value) &&
  Object.keys(value).sort().join(",") === [...keys].sort().join(",");

/**
 * Strict validation of `genesis.native` against the chain id and envelope size of the same
 * genesis. Refuses: another asset id, ticker or decimals; a total other than 10^17 base
 * units; no note or more than MAX_GENESIS_NOTES; a zero, non-canonical or out-of-range
 * amount; a binding that is not 32 non-zero bytes or is repeated; a malformed envelope;
 * amounts that do not sum EXACTLY to the total. Returns the leaves (hex), in tree order.
 */
export function validateNativeV4(native, options) {
  return validateNativeWith(NATIVE_PROFILE_V4, native, options);
}
/** What differs between statement versions: the native asset id, the leaf formula, the binding rule. */
export const NATIVE_PROFILE_V4 = Object.freeze({
  label: "v4",
  assetId: NATIVE_ASSET_ID,
  leaf: (amount, binding) => noteLeaf(NATIVE_ASSET_ID, amount, binding).toString("hex"),
  bindingOk: () => true,
});
/** validateNativeV4 for a statement-version profile (js/v5-native.mjs has the v5 one). */
export function validateNativeWith(profile, native, options) {
  const previous = label;
  label = profile.label;
  try {
    return validateNativeBody(profile, native, options);
  } finally {
    label = previous;
  }
}
function validateNativeBody(profile, native, { chainId, envelopeBytes }) {
  if (!exact(native, NATIVE_KEYS)) bad("unexpected fields");
  if (native.asset !== profile.assetId) bad("asset id is not the ledger-defined native asset id");
  if (native.ticker !== NATIVE_TICKER || native.name !== NATIVE_NAME || native.decimals !== NATIVE_DECIMALS)
    bad("ticker, name or decimals");
  if (native.totalSupply !== NATIVE_TOTAL_SUPPLY.toString(10)) bad("total supply must be exactly 100000000000000000 base units");
  const list = native.allocation;
  if (!Array.isArray(list) || list.length < 1 || list.length > MAX_GENESIS_NOTES)
    bad(`the allocation needs 1..${MAX_GENESIS_NOTES} notes`);
  let sum = 0n;
  const bindings = new Set(),
    leaves = [];
  for (const note of list) {
    if (!exact(note, NOTE_KEYS)) bad("unexpected fields in an allocation note");
    let amount;
    try {
      if (typeof note.amount !== "string") throw Error();
      amount = parseAmount(note.amount);
    } catch {
      bad("an allocation amount is not a canonical decimal string");
    }
    if (amount < 1n || amount > MAX_AMOUNT) bad("an allocation amount is out of range");
    if (typeof note.binding !== "string" || !HEX32.test(note.binding) || note.binding === ZERO32)
      bad("an allocation binding must be 32 non-zero bytes of lowercase hex");
    if (!profile.bindingOk(note.binding)) bad("an allocation binding is not a canonical digest");
    if (bindings.has(note.binding)) bad("an allocation binding is repeated");
    bindings.add(note.binding);
    if (!envelopeOk(note.envelope, chainId, envelopeBytes)) bad("an allocation envelope is malformed");
    sum += amount;
    leaves.push(profile.leaf(amount, note.binding));
  }
  if (sum !== NATIVE_TOTAL_SUPPLY) bad(`the allocation sums to ${sum} base units, not exactly ${NATIVE_TOTAL_SUPPLY}`);
  if (new Set(leaves).size !== leaves.length) bad("two allocation notes have the same leaf");
  return leaves;
}
function envelopeOk(text, chainId, size) {
  if (typeof text !== "string" || text.length > 2 * size) return false;
  const data = Buffer.from(text, "base64");
  return (
    data.length === size &&
    data.toString("base64") === text &&
    data.toString("latin1", 0, 4) === "LNR1" &&
    data.toString("hex", 4, 36) === chainId
  );
}

/** The genesis note leaves (hex, tree order) of a VALIDATED genesis; [] without a native coin. */
export const genesisLeavesV4 = (genesis) =>
  genesis.native ? genesis.native.allocation.map((n) => noteLeaf(NATIVE_ASSET_ID, BigInt(n.amount), n.binding).toString("hex")) : [];

/**
 * The public supply read: a constant of the genesis. Nothing after genesis creates the native
 * asset (the ledger refuses an issuance or a launch of that id, pools only move existing
 * coins between notes and reserves), so this answer is the same at every height.
 */
export function nativeSupplyV4(genesis) {
  if (!genesis.native) return { native: false };
  const n = genesis.native;
  return {
    native: true,
    asset: n.asset,
    ticker: n.ticker,
    name: n.name,
    decimals: n.decimals,
    total: n.totalSupply,
    totalDisplay: formatNativeAmount(n.totalSupply),
    genesisNotes: n.allocation.length,
    genesisAmounts: n.allocation.map((a) => a.amount),
    mintable: false,
    emission: "none",
    notice:
      "Fixed supply. Nothing can mint more.",
  };
}

/**
 * `count` equal notes of floor(total / count) and, when total is not divisible by count, ONE
 * remainder note. Strings, base units, summing exactly to `total`.
 */
export function splitEqualV4(total = NATIVE_TOTAL_SUPPLY, count = DEFAULT_GENESIS_NOTES) {
  total = BigInt(total);
  if (!Number.isSafeInteger(count) || count < 1) throw Error("The number of genesis notes must be a positive integer");
  const part = total / BigInt(count),
    rest = total - part * BigInt(count);
  if (part < 1n) throw Error("Too many notes for the amount");
  const out = Array.from({ length: count }, () => part.toString(10));
  if (rest > 0n) out.push(rest.toString(10));
  if (out.length > MAX_GENESIS_NOTES) throw Error(`At most ${MAX_GENESIS_NOTES} genesis notes`);
  return out;
}

/** Base units -> "1234.56780000" (always 8 decimals). */
export function formatNativeAmount(amount) {
  const v = BigInt(amount),
    whole = v / NATIVE_UNIT,
    frac = (v % NATIVE_UNIT).toString(10).padStart(NATIVE_DECIMALS, "0");
  return `${whole.toString(10)}.${frac}`;
}
/** "1234.5678" or "1234" -> base units (bigint). Refuses more than 8 decimals. */
export function parseNativeAmount(text) {
  const m = /^(0|[1-9][0-9]{0,9})(?:\.([0-9]{1,8}))?$/.exec(String(text).trim());
  if (!m) throw Error("An XLH amount has at most 10 integer digits and 8 decimals");
  const value = BigInt(m[1]) * NATIVE_UNIT + BigInt((m[2] ?? "").padEnd(NATIVE_DECIMALS, "0") || "0");
  if (value > NATIVE_TOTAL_SUPPLY) throw Error("More than the total XLH supply");
  return value;
}
