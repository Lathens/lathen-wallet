// Statement v3 wallet helpers: pure functions, no I/O, no network.
//
// Covers the v3 note plaintext ("LNP3", spec 3.8), note selection (spec 3.7 rules 4 and 5),
// witness assembly for the fixed 2-in/2-out shape, the exchange intent and the copy-paste
// messages two independent wallets exchange (spec 4.5, 4.6), and payment requests (spec 6.4).
// Nothing in a message, intent or payment request is a spending secret or a KEM secret.
// Error messages never include note openings, secrets or message contents.
import { randomBytes, randomInt, createHash } from "node:crypto";
import { hex, bytes, owner, ZERO, DEPTH } from "./primitives.mjs";
import {
  KIND,
  ZERO32,
  MAX_AMOUNT,
  parseAmount,
  noteCommitment,
  noteNullifier,
  exchangeBinding,
  envelopeHashV3,
} from "./v3-codec.mjs";

export const PLAINTEXT_MAGIC = Buffer.from("LNP3"),
  PLAINTEXT_FIXED_BYTES = 111,
  MEMO_MAX = 512,
  FLAG_DUMMY = 1,
  FLAG_STATIC = 2,
  ENVELOPE_BYTES = 3680,
  EXCHANGE_EXPIRY_BLOCKS = 32,
  INTENT_TYPE = "Lathen/exchange-intent/v3",
  MESSAGE_TYPE = "Lathen/exchange-message/v3",
  MESSAGE_PREFIX = "lathen-exchange-v3.",
  REQUEST_TYPE = "Lathen/payment-request/v3",
  REQUEST_PREFIX = "lathen-payment-request-v3.",
  MAX_MESSAGE_CHARS = 4 * 1024 * 1024,
  MAX_HALF_PROOF_CHARS = 2 * 1024 * 1024;

export const V3_NOTE_REJECTIONS = Object.freeze({
  format: "not a valid v3 note plaintext",
  era: "plaintext format does not belong to this block's statement version",
  amount: "amount is not a positive amount in range",
  asset: "zero asset",
  owner: "owner does not belong to this wallet",
  commitment: "does not match the public commitment",
});

const HEX32 = /^[0-9a-f]{64}$/;
const isHex = (value, n = 32) =>
  typeof value === "string" && value.length === 2 * n && /^[0-9a-f]*$/.test(value);
const hex32 = (value) => hex(bytes(value));
function exactKeys(value, keys) {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Object.keys(value).sort().join(",") === [...keys].sort().join(",")
  );
}

// ---- note plaintext ------------------------------------------------------------------
/** LNP3 plaintext of one note. `note` has hex/array hashes and a bigint or decimal amount. */
export function encodePlaintextV3(note, flags = 0, memo = Buffer.alloc(0)) {
  if (!Number.isInteger(flags) || flags < 0 || flags > 3) throw Error("Invalid note flags");
  if (!(memo instanceof Uint8Array) || memo.length > MEMO_MAX) throw Error("Invalid note memo");
  const out = Buffer.alloc(PLAINTEXT_FIXED_BYTES + memo.length);
  PLAINTEXT_MAGIC.copy(out, 0);
  out[4] = flags;
  bytes(note.asset).copy(out, 5);
  out.writeBigUInt64LE(parseAmount(typeof note.amount === "bigint" ? note.amount : String(note.amount)), 37);
  bytes(note.owner).copy(out, 45);
  bytes(note.salt).copy(out, 77);
  out.writeUInt16LE(memo.length, 109);
  Buffer.from(memo).copy(out, 111);
  return out;
}
/** True when a decrypted plaintext claims to be the v3 binary form. */
export const isPlaintextV3 = (plaintext) =>
  plaintext.length >= 4 && Buffer.from(plaintext.subarray(0, 4)).equals(PLAINTEXT_MAGIC);
/**
 * Strict LNP3 parser. Returns {dummy: true} for the wallet's own zero-value padding,
 * {note, flags} for a valued note, or {reason}. Trailing bytes, unknown flag bits, an
 * oversized memo and out-of-range amounts are refused.
 */
export function parsePlaintextV3(plaintext) {
  const data = Buffer.from(plaintext);
  if (data.length < PLAINTEXT_FIXED_BYTES || !isPlaintextV3(data)) return { reason: "format" };
  const flags = data[4],
    memo = data.readUInt16LE(109);
  if (flags & ~(FLAG_DUMMY | FLAG_STATIC) || memo > MEMO_MAX) return { reason: "format" };
  if (data.length !== PLAINTEXT_FIXED_BYTES + memo) return { reason: "format" };
  const amount = data.readBigUInt64LE(37),
    asset = data.subarray(5, 37);
  if (flags & FLAG_DUMMY) return { dummy: true };
  if (amount === 0n && asset.equals(ZERO)) return { dummy: true };
  if (amount === 0n || amount > MAX_AMOUNT) return { reason: "amount" };
  if (asset.equals(ZERO)) return { reason: "asset" };
  return {
    flags,
    note: {
      asset: [...asset],
      amount,
      owner: [...data.subarray(45, 77)],
      salt: [...data.subarray(77, 109)],
    },
  };
}

// ---- notes ---------------------------------------------------------------------------
/** Witness/record form of a note: lowercase hex and a canonical decimal amount. */
export const plainNote = (note) => ({
  asset: hex32(note.asset),
  amount: BigInt(note.amount).toString(10),
  owner: hex32(note.owner),
  salt: hex32(note.salt),
});
export const commitmentHex = (chainId, note) =>
  noteCommitment(chainId, plainNote(note)).toString("hex");
export const nullifierHex = (chainId, secret, note) =>
  noteNullifier(chainId, bytes(secret), noteCommitment(chainId, plainNote(note))).toString("hex");
/** Canonical dummy input (spec 3.7): zero amount and asset, fresh secret, zero path. */
export function dummyInputV3() {
  const secret = randomBytes(32);
  return {
    note: { asset: ZERO32, amount: "0", owner: hex(owner(secret)), salt: hex(randomBytes(32)) },
    secret: hex(secret),
    index: 0,
    path: Array.from({ length: DEPTH }, () => ZERO32),
  };
}
/** Uniformly random order of a two-element list (spec 3.7 rule 1), from the OS CSPRNG. */
export const shuffled = (pair) => (randomInt(2) === 1 ? [pair[1], pair[0]] : [...pair]);

// ---- selection (spec 3.7 rules 4 and 5) -------------------------------------------------
/**
 * Chooses inputs for `quantity` among `notes` (each {amount: bigint, ...}, all one asset,
 * unspent and unreserved). Returns
 *   {inputs: [one or two notes], merges: 0}                 payable now, or
 *   {merge: [a, b], merges: n}                              n preparatory merge proofs needed;
 *                                                           [a, b] is the first pair to merge.
 * Throws when the total is insufficient.
 */
export function selectNotes(notes, quantity, { fold = true } = {}) {
  if (typeof quantity !== "bigint" || quantity <= 0n) throw Error("Invalid quantity");
  const list = [...notes].sort((a, b) => (a.amount < b.amount ? -1 : a.amount > b.amount ? 1 : 0));
  let total = 0n;
  for (const n of list) total += n.amount;
  if (total < quantity) throw Error("Insufficient unreserved funds for this amount");
  // (i) exact single, (ii) smallest single that covers it.
  const single = list.find((n) => n.amount === quantity) || list.find((n) => n.amount >= quantity);
  if (single) {
    // Rule 5: a free input slot folds the smallest other note into change. Not for an
    // exchange half (fold: false): there every input stays encumbered until settlement.
    const extra = fold ? list.find((n) => n !== single) : null;
    return { inputs: extra ? [single, extra] : [single], merges: 0 };
  }
  // (iii) the pair with the smallest sufficient sum.
  let best = null;
  for (let i = 0; i < list.length; i++)
    for (let j = i + 1; j < list.length; j++) {
      const sum = list[i].amount + list[j].amount;
      if (sum >= quantity && (!best || sum < best.sum)) best = { sum, pair: [list[i], list[j]] };
    }
  if (best) return { inputs: best.pair, merges: 0 };
  // (iv) merge the two largest until one of the rules applies.
  const amounts = list.map((n) => n.amount);
  let merges = 0;
  for (;;) {
    amounts.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const top = amounts.pop(),
      next = amounts.pop();
    amounts.push(top + next);
    merges++;
    const n = amounts.length,
      largest = amounts.reduce((m, a) => (a > m ? a : m), 0n);
    if (largest >= quantity) break;
    const sortedDesc = [...amounts].sort((a, b) => (a > b ? -1 : 1));
    if (n >= 2 && sortedDesc[0] + sortedDesc[1] >= quantity) break;
  }
  return { merge: [list.at(-1), list.at(-2)], merges };
}

// ---- witness -------------------------------------------------------------------------
const NO_TERMS = Object.freeze({
  asset_a: ZERO32,
  amount_a: "0",
  asset_b: ZERO32,
  amount_b: "0",
  counter_outputs: [ZERO32, ZERO32],
  nonce: ZERO32,
});
/**
 * Assembles a v3 witness. `inputs` are fully formed (real or dummy) in their final order;
 * `outputs` are [{note, envelope}] in journal order. Every u64 is a decimal string.
 */
export function buildWitnessV3({
  chainId,
  domain,
  root,
  expires,
  kind,
  role = 0,
  inputs,
  outputs,
  issuance = null,
  exchange = null,
}) {
  if (inputs.length !== 2 || outputs.length !== 2) throw Error("Exactly two inputs and outputs required");
  const publicSwap = kind === KIND.EXCHANGE_PUBLIC ? exchange.terms : null;
  const statement = {
    version: 3,
    chain: chainId,
    domain,
    root,
    nullifiers: inputs.map((i) => nullifierHex(chainId, i.secret, i.note)),
    outputs: outputs.map((o) => commitmentHex(chainId, o.note)),
    envelopes: outputs.map((o, j) => envelopeHashV3(chainId, j, o.envelope).toString("hex")),
    expires: String(expires),
    kind,
    role,
    fee_asset: ZERO32,
    fee_amount: "0",
    issuance_asset: issuance ? issuance.asset : ZERO32,
    issuance_cap: issuance ? issuance.cap : ZERO32,
    exchange_binding: exchange ? exchange.binding : ZERO32,
    swap_asset_a: publicSwap ? publicSwap.asset_a : ZERO32,
    swap_amount_a: publicSwap ? publicSwap.amount_a : "0",
    swap_asset_b: publicSwap ? publicSwap.asset_b : ZERO32,
    swap_amount_b: publicSwap ? publicSwap.amount_b : "0",
  };
  return {
    public: statement,
    inputs: inputs.map((i) => ({
      note: plainNote(i.note),
      secret: hex32(i.secret),
      index: i.index,
      path: i.path.map(hex32),
    })),
    outputs: outputs.map((o) => plainNote(o.note)),
    issuance_secret: issuance ? issuance.secret : ZERO32,
    issuance_supply: issuance ? issuance.supply : "0",
    issuance_salt: issuance ? issuance.salt : ZERO32,
    terms: exchange
      ? { ...exchange.terms, counter_outputs: [...exchange.counterOutputs], nonce: exchange.nonce }
      : { ...NO_TERMS, counter_outputs: [ZERO32, ZERO32] },
  };
}

// ---- exchange intent -------------------------------------------------------------------
const INTENT_KEYS = [
  "type",
  "chainId",
  "genesisHash",
  "statementVersion",
  "proofImageId",
  "kind",
  "assetA",
  "amountA",
  "assetB",
  "amountB",
  "initiatorRole",
  "expires",
  "nonce",
  "outputsRole0",
  "outputsRole1",
];
const commitmentPair = (value) =>
  Array.isArray(value) &&
  value.length === 2 &&
  value.every((c) => HEX32.test(c) && c !== ZERO32) &&
  value[0] !== value[1];
/**
 * Strict structural validation of an intent. `complete` requires both commitment pairs;
 * otherwise exactly the initiator's pair is present and the other is null. Says nothing about
 * whether the terms are acceptable or the chain matches: see the wallet's own checks.
 */
export function validateIntent(intent, { complete }) {
  if (!exactKeys(intent, INTENT_KEYS)) throw Error("Offer has unexpected or missing fields");
  if (intent.type !== INTENT_TYPE || intent.statementVersion !== 3)
    throw Error("Unsupported offer type or statement version");
  if (!isHex(intent.chainId) || !isHex(intent.genesisHash, 64) || !isHex(intent.proofImageId))
    throw Error("Offer has a malformed chain, genesis or image identifier");
  if (intent.kind !== "private" && intent.kind !== "public") throw Error("Offer kind must be private or public");
  if (!isHex(intent.assetA) || !isHex(intent.assetB) || !isHex(intent.nonce))
    throw Error("Offer has a malformed asset or nonce");
  if (intent.assetA === ZERO32 || intent.assetB === ZERO32 || intent.assetA === intent.assetB)
    throw Error("Offer assets must be two different non-zero assets");
  if (intent.nonce === ZERO32) throw Error("Offer has a malformed asset or nonce");
  let a, b;
  try {
    a = parseAmount(intent.amountA);
    b = parseAmount(intent.amountB);
    if (typeof intent.amountA !== "string" || typeof intent.amountB !== "string") throw Error();
  } catch {
    throw Error("Offer amounts must be canonical decimal strings");
  }
  if (a <= 0n || b <= 0n) throw Error("Offer amounts must be positive");
  if (intent.initiatorRole !== 0 && intent.initiatorRole !== 1) throw Error("Offer has an invalid role");
  if (!Number.isSafeInteger(intent.expires) || intent.expires < 1) throw Error("Offer has an invalid expiry");
  const mine = intent.initiatorRole === 0 ? intent.outputsRole0 : intent.outputsRole1,
    theirs = intent.initiatorRole === 0 ? intent.outputsRole1 : intent.outputsRole0;
  if (!commitmentPair(mine)) throw Error("Offer has invalid output commitments");
  if (complete ? !commitmentPair(theirs) : theirs !== null)
    throw Error(complete ? "Offer has invalid output commitments" : "Offer already carries a second party's outputs");
  if (complete && new Set([...mine, ...theirs]).size !== 4) throw Error("Offer output commitments must be distinct");
  return intent;
}
export const intentKind = (intent) => (intent.kind === "public" ? KIND.EXCHANGE_PUBLIC : KIND.EXCHANGE_PRIVATE);
/** exchange_binding of a complete intent (spec 3.5); `domain` is the chain's statement domain. */
export function intentBinding(intent, domain) {
  return exchangeBinding({
    chain: intent.chainId,
    domain,
    kind: intentKind(intent),
    assetA: intent.assetA,
    amountA: intent.amountA,
    assetB: intent.assetB,
    amountB: intent.amountB,
    expires: String(intent.expires),
    outputsRole0: intent.outputsRole0,
    outputsRole1: intent.outputsRole1,
    nonce: intent.nonce,
  }).toString("hex");
}
/** Local identifier of an exchange, the same for both parties; never appears on chain. */
export const exchangeId = (nonce) =>
  createHash("sha256").update("Lathen/wallet/exchange-id/v3").update(bytes(nonce)).digest("hex").slice(0, 32);
/** What the party with `role` gives and takes under an intent. Role 0 gives A and takes B. */
export function legs(intent, role) {
  const a = { asset: intent.assetA, amount: BigInt(intent.amountA) },
    b = { asset: intent.assetB, amount: BigInt(intent.amountB) };
  return role === 0 ? { give: a, take: b } : { give: b, take: a };
}
/** The fields both parties must agree on; outputs are compared separately. */
export const TERM_FIELDS = Object.freeze([
  "type",
  "chainId",
  "genesisHash",
  "statementVersion",
  "proofImageId",
  "kind",
  "assetA",
  "amountA",
  "assetB",
  "amountB",
  "initiatorRole",
  "expires",
  "nonce",
]);

// ---- messages --------------------------------------------------------------------------
function validHalf(half) {
  return (
    exactKeys(half, ["proof", "envelopes"]) &&
    typeof half.proof === "string" &&
    half.proof.length > 0 &&
    half.proof.length <= MAX_HALF_PROOF_CHARS &&
    Array.isArray(half.envelopes) &&
    half.envelopes.length === 2 &&
    half.envelopes.every((e) => {
      if (typeof e !== "string" || e.length > 2 * ENVELOPE_BYTES) return false;
      const data = Buffer.from(e, "base64");
      return data.length === ENVELOPE_BYTES && data.toString("base64") === e;
    })
  );
}
/**
 * A message one wallet hands to the other. PROPOSE carries an intent with the initiator's
 * two output commitments; ACCEPT and HALF carry the complete intent and one proven half
 * (a receipt and two ciphertexts: public data only). The text form is a prefix plus
 * base64url of the JSON, so it survives copy and paste; a transport can carry the same
 * object later.
 */
export function encodeMessage(step, intent, half) {
  const message = { type: MESSAGE_TYPE, step, intent, ...(half ? { half: { proof: half.proof, envelopes: [...half.envelopes] } } : {}) };
  validateMessage(message);
  return MESSAGE_PREFIX + Buffer.from(JSON.stringify(message), "utf8").toString("base64url");
}
export function validateMessage(message) {
  if (!message || typeof message !== "object" || Array.isArray(message)) throw Error("Exchange message is malformed");
  if (message.type !== MESSAGE_TYPE) throw Error("Unsupported exchange message type");
  if (message.step === "PROPOSE") {
    if (!exactKeys(message, ["type", "step", "intent"])) throw Error("Exchange message has unexpected or missing fields");
    validateIntent(message.intent, { complete: false });
  } else if (message.step === "ACCEPT" || message.step === "HALF") {
    if (!exactKeys(message, ["type", "step", "intent", "half"])) throw Error("Exchange message has unexpected or missing fields");
    validateIntent(message.intent, { complete: true });
    if (!validHalf(message.half)) throw Error("Exchange message carries a malformed half");
  } else throw Error("Unknown exchange message step");
  return message;
}
function decodeText(text, prefix, what) {
  if (typeof text !== "string" || text.length > MAX_MESSAGE_CHARS) throw Error(`${what} is missing or too large`);
  const trimmed = text.trim();
  if (!trimmed.startsWith(prefix)) throw Error(`This is not a ${what.toLowerCase()}`);
  const body = trimmed.slice(prefix.length);
  if (!/^[A-Za-z0-9_-]+$/.test(body)) throw Error(`${what} is damaged`);
  try {
    return JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
  } catch {
    throw Error(`${what} is damaged`);
  }
}
export const decodeMessage = (text) => validateMessage(decodeText(text, MESSAGE_PREFIX, "Exchange message"));

// ---- payment requests (recipient-supplied output template, spec 6.4) -----------------------
const REQUEST_KEYS = [
  "type",
  "chainId",
  "genesisHash",
  "asset",
  "amount",
  "owner",
  "salt",
  "commitment",
  "envelope",
  "requestId",
  "validUntilHeight",
];
export function encodePaymentRequest(request) {
  validatePaymentRequest(request);
  return REQUEST_PREFIX + Buffer.from(JSON.stringify(request), "utf8").toString("base64url");
}
export function validatePaymentRequest(request) {
  if (!exactKeys(request, REQUEST_KEYS) || request.type !== REQUEST_TYPE)
    throw Error("Payment request has unexpected or missing fields");
  if (
    !isHex(request.chainId) ||
    !isHex(request.genesisHash, 64) ||
    !isHex(request.asset) ||
    !isHex(request.owner) ||
    !isHex(request.salt) ||
    !isHex(request.commitment) ||
    !isHex(request.requestId, 16) ||
    request.asset === ZERO32
  )
    throw Error("Payment request has a malformed field");
  let amount;
  try {
    if (typeof request.amount !== "string") throw Error();
    amount = parseAmount(request.amount);
  } catch {
    throw Error("Payment request amount must be a canonical decimal string");
  }
  if (amount <= 0n) throw Error("Payment request amount must be positive");
  if (!Number.isSafeInteger(request.validUntilHeight) || request.validUntilHeight < 1)
    throw Error("Payment request has an invalid validity height");
  const envelope = typeof request.envelope === "string" ? Buffer.from(request.envelope, "base64") : null;
  if (!envelope || envelope.length !== ENVELOPE_BYTES || envelope.toString("base64") !== request.envelope)
    throw Error("Payment request carries a malformed envelope");
  // The sender recomputes the commitment; the supplied value is redundant and must agree.
  if (commitmentHex(request.chainId, request) !== request.commitment)
    throw Error("Payment request commitment does not match its note");
  return request;
}
export const decodePaymentRequest = (text) =>
  validatePaymentRequest(decodeText(text, REQUEST_PREFIX, "Payment request"));
